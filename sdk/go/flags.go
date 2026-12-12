package myst

// Feature flags for one application environment. The snapshot is plaintext and
// held in memory, so an evaluation is a map lookup and one sha256: it never
// touches the network and never waits on the stream. A new snapshot arrives
// over a WebSocket, and an unreachable server is never a startup error — the
// application starts with the fallback answer and the stream retries behind it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kiasaki/kai-secrets-sdks/protocol"
)

// FlagSource is the transport seam: the HTTP snapshot plus the WebSocket
// stream by default, and something else in a test or an application that has
// its own transport. Watch blocks until ctx is done or the stream fails, and
// calls update with every snapshot it receives, in order.
type FlagSource interface {
	Snapshot(ctx context.Context) (protocol.FlagSet, error)
	Watch(ctx context.Context, update func(protocol.FlagSet)) error
}

type FlagsConfig struct {
	DSN      string        // Required: application:environment:base64-key.
	APIURL   string        // Optional; same default and rules as Config.APIURL.
	Fallback bool          // Answer for a key the snapshot does not carry. Default false.
	Timeout  time.Duration // Snapshot fetch, construction and each reconnect. Default 2s.

	// ReconnectMin and ReconnectMax bound the wait between stream attempts:
	// ReconnectMin doubles to ReconnectMax. Defaults 500ms and 30s.
	ReconnectMin, ReconnectMax time.Duration
	ConnectTimeout             time.Duration // WebSocket dial. Default 5s.
	IdleTimeout                time.Duration // No frame from the server for this long is a dead stream. Default 60s.
	FlushInterval              time.Duration // Metrics. Default 30s.

	DisableMetrics bool
	Now            func() time.Time // Metrics day seam. nil uses time.Now.
	Source         FlagSource       // Transport seam. nil uses HTTP + WebSocket.
}

type flagState struct {
	set   protocol.FlagSet
	flags map[string]protocol.Flag
}

type Flags struct {
	config    FlagsConfig
	endpoint  string // Base URL plus this environment's path; carries no key.
	token     string
	source    FlagSource
	current   atomic.Pointer[flagState]
	metrics   *flagMetrics
	client    *http.Client
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewFlags builds a client and fetches the snapshot once. It returns an error
// only for a malformed DSN or URL and for bad durations: a server that cannot
// be reached is not an error, because an application that will not start
// without a flag service is worse than one that serves the fallback.
func NewFlags(config FlagsConfig) (*Flags, error) {
	connection, err := protocol.ParseDSN(config.DSN)
	if err != nil {
		return nil, err
	}
	config.DSN = "" // Do not retain a second key-bearing representation.
	if config.APIURL == "" {
		config.APIURL = os.Getenv(APIURLVariable)
	}
	if config.APIURL == "" {
		config.APIURL = protocol.DefaultAPIURL
	}
	apiURL, err := validURL(config.APIURL)
	if err != nil {
		return nil, err
	}
	if err = checkAPIURL(apiURL); err != nil {
		return nil, err
	}
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if config.ReconnectMin == 0 {
		config.ReconnectMin = 500 * time.Millisecond
	}
	if config.ReconnectMax == 0 {
		config.ReconnectMax = 30 * time.Second
	}
	if config.ConnectTimeout == 0 {
		config.ConnectTimeout = 5 * time.Second
	}
	if config.IdleTimeout == 0 {
		config.IdleTimeout = 60 * time.Second
	}
	if config.FlushInterval == 0 {
		config.FlushInterval = 30 * time.Second
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Timeout < 0 || config.ReconnectMin < 0 || config.ReconnectMax < 0 || config.ConnectTimeout < 0 || config.IdleTimeout < 0 || config.FlushInterval < 0 {
		return nil, errors.New("myst: flag durations must not be negative")
	}
	if config.ReconnectMin > config.ReconnectMax {
		return nil, errors.New("myst: flag ReconnectMin must not exceed ReconnectMax")
	}
	basePath := strings.TrimRight(apiURL.Path, "/") + "/api/v1/applications/" + connection.Application + "/environments/" + connection.Environment
	endpoint := apiURL.Scheme + "://" + apiURL.Host + basePath
	f := &Flags{
		config:   config,
		endpoint: endpoint,
		token:    protocol.FlagToken(connection.Application, connection.Environment, connection.Key),
		metrics:  newFlagMetrics(),
		client:   &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	if config.Source != nil {
		f.source = config.Source
	} else {
		f.source = &flagTransport{base: apiURL, path: basePath, token: f.token, client: f.client, connectTimeout: config.ConnectTimeout, idleTimeout: config.IdleTimeout}
	}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	ctx, done := context.WithTimeout(f.ctx, config.Timeout)
	snapshot, err := f.source.Snapshot(ctx)
	done()
	if err == nil {
		f.replace(snapshot, true)
	}
	if !config.DisableMetrics {
		f.wg.Add(1)
		go f.flushLoop()
	}
	f.wg.Add(1)
	go f.streamLoop()
	return f, nil
}

// Enabled answers for one subject. It does no I/O and takes no lock on the
// snapshot: one atomic load, one map lookup, one sha256 for a rollout.
func (f *Flags) Enabled(ctx context.Context, key, subject string) bool {
	// The context is accepted so callers can pass their request's; evaluation
	// is local and cannot be cancelled mid-way, so it is not consulted.
	_ = ctx
	state := f.current.Load()
	if state == nil {
		f.metrics.count(key, outcomeMissing)
		return f.config.Fallback
	}
	flag, ok := state.flags[key]
	if !ok {
		f.metrics.count(key, outcomeMissing)
		return f.config.Fallback
	}
	on := flag.EnabledFor(subject)
	if on {
		f.metrics.count(key, outcomeTrue)
	} else {
		f.metrics.count(key, outcomeFalse)
	}
	return on
}

// Version is the snapshot generation currently serving, 0 before the first one
// arrives.
func (f *Flags) Version() int64 {
	if state := f.current.Load(); state != nil {
		return state.set.Version
	}
	return 0
}

// Close stops the stream and flushes the counters once. It is safe to call
// twice, and Enabled keeps answering from the last snapshot afterwards.
func (f *Flags) Close() error {
	f.closeOnce.Do(func() {
		f.cancel()
		f.wg.Wait()
		f.flushMetrics()
	})
	return nil
}

// replace installs a snapshot. authoritative marks the first message of a
// connection, which wins even with a lower version, because an environment can
// be deleted and recreated underneath it; every other message must be newer.
func (f *Flags) replace(set protocol.FlagSet, authoritative bool) {
	next := &flagState{set: set, flags: make(map[string]protocol.Flag, len(set.Flags))}
	for _, flag := range set.Flags {
		next.flags[flag.Key] = flag
	}
	for {
		current := f.current.Load()
		if current != nil && !authoritative && set.Version <= current.set.Version {
			return
		}
		if f.current.CompareAndSwap(current, next) {
			return
		}
	}
}

func (f *Flags) streamLoop() {
	defer f.wg.Done()
	backoff := f.config.ReconnectMin
	for {
		ctx, done := context.WithTimeout(f.ctx, f.config.Timeout)
		snapshot, err := f.source.Snapshot(ctx)
		done()
		if err == nil {
			f.replace(snapshot, true)
		}
		if f.ctx.Err() != nil {
			return
		}
		var first atomic.Bool
		first.Store(true)
		connected := time.Now()
		_ = f.source.Watch(f.ctx, func(set protocol.FlagSet) {
			f.replace(set, first.Swap(false))
		})
		if f.ctx.Err() != nil {
			return
		}
		// A stream that lasted is a healthy server with a hiccup; start over
		// from the floor rather than from whatever the last outage climbed to.
		if time.Since(connected) >= 10*time.Second {
			backoff = f.config.ReconnectMin
		}
		f.pause(jitter(backoff))
		if backoff < f.config.ReconnectMax {
			backoff = min(backoff*2, f.config.ReconnectMax)
		}
	}
}

// pause waits for d or until the client closes.
func (f *Flags) pause(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
	case <-timer.C:
	}
}

// jitter spreads reconnects so a restarted server does not meet every client at
// the same instant. The floor of half the cap is deliberate: pure full jitter
// returns near-zero often enough to spin the loop against a server that refuses
// instantly.
func jitter(d time.Duration) time.Duration {
	if d <= 1 {
		return d
	}
	half := d / 2
	return half + rand.N(d-half+1)
}

// Outcomes a counter can hold. The metrics batch names them true/false/missing.
const (
	outcomeFalse = iota
	outcomeTrue
	outcomeMissing
)

// flagMetricsCap bounds distinct (flag, outcome) entries, so an outage or a bug
// that asks for a fresh key every call cannot grow the process. Past the cap a
// new entry is dropped and its count goes with it.
const flagMetricsCap = 512

// flagMetricsBatchMax is the intake's limit; a larger batch is refused whole, so
// a full buffer is trimmed rather than lost.
const flagMetricsBatchMax = 500

type flagMetricKey struct {
	key     string
	outcome int
}

type flagMetrics struct {
	mu       sync.RWMutex
	counters map[flagMetricKey]*atomic.Int64
}

func newFlagMetrics() *flagMetrics {
	return &flagMetrics{counters: make(map[flagMetricKey]*atomic.Int64)}
}

func (m *flagMetrics) count(key string, outcome int) {
	index := flagMetricKey{key: key, outcome: outcome}
	m.mu.RLock()
	counter := m.counters[index]
	m.mu.RUnlock()
	if counter == nil {
		if counter = m.observe(index); counter == nil {
			return
		}
	}
	counter.Add(1)
}

func (m *flagMetrics) observe(index flagMetricKey) *atomic.Int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if counter, ok := m.counters[index]; ok {
		return counter
	}
	if len(m.counters) >= flagMetricsCap {
		return nil
	}
	counter := new(atomic.Int64)
	m.counters[index] = counter
	return counter
}

type flagMetricCount struct {
	Key     string `json:"key"`
	True    int64  `json:"true"`
	False   int64  `json:"false"`
	Missing int64  `json:"missing"`
}

type flagMetricBatch struct {
	Day    string            `json:"day"`
	Counts []flagMetricCount `json:"counts"`
}

// take drains the counters. Entries that saw nothing since the last flush are
// removed so the cap tracks what is still being asked for.
func (m *flagMetrics) take() []flagMetricCount {
	byKey := make(map[string]*flagMetricCount)
	m.mu.Lock()
	for index, counter := range m.counters {
		n := counter.Swap(0)
		if n == 0 {
			delete(m.counters, index)
			continue
		}
		row := byKey[index.key]
		if row == nil {
			row = &flagMetricCount{Key: index.key}
			byKey[index.key] = row
		}
		switch index.outcome {
		case outcomeTrue:
			row.True += n
		case outcomeFalse:
			row.False += n
		default:
			row.Missing += n
		}
	}
	m.mu.Unlock()
	counts := make([]flagMetricCount, 0, len(byKey))
	for _, row := range byKey {
		counts = append(counts, *row)
	}
	sort.Slice(counts, func(i, j int) bool { return counts[i].Key < counts[j].Key })
	if len(counts) > flagMetricsBatchMax {
		counts = counts[:flagMetricsBatchMax]
	}
	return counts
}

func (f *Flags) flushLoop() {
	defer f.wg.Done()
	ticker := time.NewTicker(f.config.FlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-ticker.C:
			f.flushMetrics()
		}
	}
}

// flushMetrics posts the counters once. Every failure is dropped: a metric
// path that can fail an application is worse than a missing row.
func (f *Flags) flushMetrics() {
	if f.config.DisableMetrics {
		return
	}
	counts := f.metrics.take()
	if len(counts) == 0 {
		return
	}
	body, err := json.Marshal(flagMetricBatch{Day: f.config.Now().UTC().Format("2006-01-02"), Counts: counts})
	if err != nil {
		return
	}
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint+"/flag-metrics", bytes.NewReader(body))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+f.token)
	response, err := f.client.Do(request)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	_ = response.Body.Close()
}
