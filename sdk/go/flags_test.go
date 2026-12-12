package myst

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kiasaki/kai-secrets-sdks/protocol"
)

// flagTestKey is the fixture's public test key (32 zero bytes); flagTestDSN is
// the design document's worked example, application 42 in production.
const flagTestKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

const flagTestDSN = "42:production:" + flagTestKey

// fakeFlagSource is the FlagSource seam a test uses instead of a server.
type fakeFlagSource struct {
	mu        sync.Mutex
	set       protocol.FlagSet
	err       error
	snapshots int
	watch     func(ctx context.Context, update func(protocol.FlagSet)) error
}

func (s *fakeFlagSource) Snapshot(ctx context.Context) (protocol.FlagSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snapshots++
	if s.err != nil {
		return protocol.FlagSet{}, s.err
	}
	return s.set, nil
}

func (s *fakeFlagSource) Watch(ctx context.Context, update func(protocol.FlagSet)) error {
	s.mu.Lock()
	watch := s.watch
	s.mu.Unlock()
	if watch != nil {
		return watch(ctx, update)
	}
	<-ctx.Done()
	return ctx.Err()
}

func newFlagClient(t *testing.T, config FlagsConfig) *Flags {
	t.Helper()
	if config.DSN == "" {
		config.DSN = flagTestDSN
	}
	flags, err := NewFlags(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = flags.Close() })
	return flags
}

func flagSet(version int64, flags ...protocol.Flag) protocol.FlagSet {
	return protocol.FlagSet{Version: version, Flags: flags}
}

// A server that accepts and never answers must not stop the application: the
// snapshot fetch times out at Timeout and construction returns.
func TestFlagStartsWithoutServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var held sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held.Lock()
			conns = append(conns, conn)
			held.Unlock()
		}
	}()
	defer func() {
		held.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		held.Unlock()
	}()

	start := time.Now()
	flags, err := NewFlags(FlagsConfig{DSN: flagTestDSN, APIURL: "http://" + listener.Addr().String(), DisableMetrics: true})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("an unreachable server was an error: %v", err)
	}
	if flags == nil {
		t.Fatal("no client")
	}
	t.Logf("construction against a silent server took %v", elapsed)
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("construction took %v, want under the 2s default timeout plus a margin", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("construction overshot the timeout by more than a second: %v", elapsed)
	}
	if flags.Version() != 0 {
		t.Fatalf("Version = %d, want 0 without a snapshot", flags.Version())
	}
	for _, key := range []string{"checkout-v2", "new-nav", "never-declared"} {
		if flags.Enabled(context.Background(), key, "user-123") {
			t.Fatalf("%s answered true against an empty snapshot", key)
		}
	}
	t.Cleanup(func() { _ = flags.Close() })
}

func TestFlagEvaluation(t *testing.T) {
	source := &fakeFlagSource{set: flagSet(7,
		protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 5550, Allow: []string{"user-123"}},
		protocol.Flag{Key: "everyone", Enabled: true, Percentage: 10000},
		protocol.Flag{Key: "nobody", Enabled: true, Percentage: 0},
		protocol.Flag{Key: "retired", Enabled: false, Default: true},
		protocol.Flag{Key: "paused", Enabled: false, Default: false, Percentage: 10000},
	)}
	flags := newFlagClient(t, FlagsConfig{Source: source, DisableMetrics: true})
	ctx := context.Background()
	for _, c := range []struct {
		name         string
		key, subject string
		want         bool
	}{
		{name: "zero percent", key: "nobody", subject: "user-123", want: false},
		{name: "full percent", key: "everyone", subject: "user-456", want: true},
		{name: "full percent for the empty subject", key: "everyone", subject: "", want: true},
		{name: "allowlist beats the percentage", key: "checkout-v2", subject: "user-123", want: true},
		{name: "5550 excludes user-456", key: "checkout-v2", subject: "user-456", want: false},
		{name: "5550 excludes alice", key: "checkout-v2", subject: "alice@example.com", want: false},
		{name: "disabled serves the off variation", key: "retired", subject: "user-123", want: true},
		{name: "disabled and no off variation", key: "paused", subject: "user-123", want: false},
		{name: "missing key is the fallback", key: "never-declared", subject: "user-123", want: false},
	} {
		if got := flags.Enabled(ctx, c.key, c.subject); got != c.want {
			t.Errorf("%s: Enabled(%s, %s) = %v, want %v", c.name, c.key, c.subject, got, c.want)
		}
	}
	if flags.Version() != 7 {
		t.Fatalf("Version = %d, want 7", flags.Version())
	}

	permissive := newFlagClient(t, FlagsConfig{Source: &fakeFlagSource{}, Fallback: true, DisableMetrics: true})
	if !permissive.Enabled(ctx, "never-declared", "user-123") {
		t.Fatal("Fallback: true did not answer true for an unknown key")
	}
}

// A pushed snapshot reaches Enabled without a poll interval worth measuring.
func TestFlagLiveUpdate(t *testing.T) {
	server := newFlagTestServer(t, flagSet(7,
		protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 0},
	))
	flags := newFlagClient(t, FlagsConfig{APIURL: server.URL(), DisableMetrics: true, IdleTimeout: 5 * time.Second})
	select {
	case <-server.connected:
	case <-time.After(2 * time.Second):
		t.Fatal("the client never opened the stream")
	}
	ctx := context.Background()
	if flags.Enabled(ctx, "checkout-v2", "user-456") {
		t.Fatal("version 7 served the flag on")
	}

	// The server pings every 20s; the client must answer a pong with the same
	// payload, or a quiet stream would look dead.
	server.ping("keepalive")
	payload, err := server.lastPong(2 * time.Second)
	if err != nil {
		t.Fatalf("the client did not answer a ping: %v", err)
	}
	if string(payload) != "keepalive" {
		t.Fatalf("pong payload = %q, want keepalive", payload)
	}

	start := time.Now()
	server.push(flagSet(8, protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 10000}))
	for !flags.Enabled(ctx, "checkout-v2", "user-456") {
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("the pushed snapshot did not reach Enabled within %v", elapsed)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("a pushed snapshot reached Enabled in %v", time.Since(start))
	if flags.Version() != 8 {
		t.Fatalf("Version = %d, want 8", flags.Version())
	}
}

// A dropped stream refetches over HTTP and reopens; the new state serves.
func TestFlagReconnect(t *testing.T) {
	server := newFlagTestServer(t, flagSet(7,
		protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 0},
	))
	server.autoDrop = true // the first stream ends right after its first snapshot
	flags := newFlagClient(t, FlagsConfig{APIURL: server.URL(), DisableMetrics: true, IdleTimeout: 5 * time.Second})
	ctx := context.Background()
	select {
	case <-server.refetched:
	case <-time.After(3 * time.Second):
		snapshots, handshakes := server.counts()
		t.Fatalf("no snapshot refetch after the drop (snapshots %d, handshakes %d)", snapshots, handshakes)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		snapshots, handshakes := server.counts()
		if snapshots >= 3 && handshakes >= 2 {
			t.Logf("reconnected: %d snapshot fetches, %d handshakes", snapshots, handshakes)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no reconnect: %d snapshot fetches, %d handshakes", snapshots, handshakes)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !flags.Enabled(ctx, "checkout-v2", "user-456") {
		t.Fatal("the refetched snapshot (version 8) did not serve")
	}
	if flags.Version() != 8 {
		t.Fatalf("Version = %d, want 8", flags.Version())
	}
}

func TestFlagMetricsFlushOnClose(t *testing.T) {
	server := newFlagTestServer(t, flagSet(7, protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 5550}))
	flags := newFlagClient(t, FlagsConfig{APIURL: server.URL(), Source: &fakeFlagSource{set: flagSet(7, protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 5550})}})
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if !flags.Enabled(ctx, "checkout-v2", "user-123") {
			t.Fatal("user-123 should be inside 5550")
		}
	}
	for i := 0; i < 2; i++ {
		if flags.Enabled(ctx, "checkout-v2", "user-456") {
			t.Fatal("user-456 should be outside 5550")
		}
	}
	if flags.Enabled(ctx, "never-declared", "user-123") {
		t.Fatal("a missing key served true")
	}
	if err := flags.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	batches := server.metricBatches()
	if len(batches) != 1 {
		t.Fatalf("got %d metric batches, want 1", len(batches))
	}
	if want := time.Now().UTC().Format("2006-01-02"); batches[0].Day != want {
		t.Fatalf("day = %q, want %q", batches[0].Day, want)
	}
	want := []flagMetricCount{
		{Key: "checkout-v2", True: 3, False: 2},
		{Key: "never-declared", Missing: 1},
	}
	if fmt.Sprint(batches[0].Counts) != fmt.Sprint(want) {
		t.Fatalf("counts = %v, want %v", batches[0].Counts, want)
	}
	// Close stops the stream, not the answers.
	if !flags.Enabled(ctx, "checkout-v2", "user-123") {
		t.Fatal("Enabled stopped answering after Close")
	}
}

func TestFlagMetricsFlushOnInterval(t *testing.T) {
	server := newFlagTestServer(t, protocol.FlagSet{})
	flags := newFlagClient(t, FlagsConfig{APIURL: server.URL(), Source: &fakeFlagSource{}, FlushInterval: 20 * time.Millisecond})
	flags.Enabled(context.Background(), "never-declared", "user-123")
	deadline := time.Now().Add(2 * time.Second)
	for {
		if batches := server.metricBatches(); len(batches) > 0 {
			if got := batches[0].Counts; len(got) != 1 || got[0].Missing != 1 {
				t.Fatalf("counts = %v, want one missing entry", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the interval flush never posted")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFlagMetricsFailuresAreSilent(t *testing.T) {
	server := newFlagTestServer(t, protocol.FlagSet{})
	server.metricsStatus = 500
	flags := newFlagClient(t, FlagsConfig{APIURL: server.URL(), Source: &fakeFlagSource{set: flagSet(1, protocol.Flag{Key: "everyone", Enabled: true, Percentage: 10000})}})
	ctx := context.Background()
	if !flags.Enabled(ctx, "everyone", "user-123") {
		t.Fatal("an enabled flag served false")
	}
	if err := flags.Close(); err != nil {
		t.Fatalf("Close surfaced a refused metric flush: %v", err)
	}
	if len(server.metricBatches()) != 1 {
		t.Fatal("the refused batch was never sent")
	}
	if !flags.Enabled(ctx, "everyone", "user-123") {
		t.Fatal("a refused flush stopped evaluation")
	}
}

func TestFlagMetricsBufferIsCapped(t *testing.T) {
	flags := newFlagClient(t, FlagsConfig{Source: &fakeFlagSource{}, DisableMetrics: true})
	ctx := context.Background()
	for i := 0; i < 1500; i++ {
		flags.Enabled(ctx, fmt.Sprintf("flag-%d", i), "user-123")
	}
	flags.metrics.mu.RLock()
	size := len(flags.metrics.counters)
	flags.metrics.mu.RUnlock()
	if size != flagMetricsCap {
		t.Fatalf("buffer holds %d entries, want the cap of %d", size, flagMetricsCap)
	}
	for i := 1500; i < 1600; i++ {
		flags.Enabled(ctx, fmt.Sprintf("flag-%d", i), "user-123")
	}
	flags.metrics.mu.RLock()
	after := len(flags.metrics.counters)
	flags.metrics.mu.RUnlock()
	if after != flagMetricsCap {
		t.Fatalf("buffer grew past the cap: %d entries", after)
	}
}

func TestFlagsConfigValidation(t *testing.T) {
	for _, c := range []struct {
		name   string
		config FlagsConfig
		prefix bool
	}{
		{name: "empty DSN", config: FlagsConfig{}},
		{name: "bad application", config: FlagsConfig{DSN: "42/app:production:" + flagTestKey}},
		{name: "bad key", config: FlagsConfig{DSN: "42:production:short"}},
		{name: "plaintext remote URL", config: FlagsConfig{DSN: flagTestDSN, APIURL: "http://example.com"}, prefix: true},
		{name: "URL with a query", config: FlagsConfig{DSN: flagTestDSN, APIURL: "https://example.com?x=1"}, prefix: true},
		{name: "negative timeout", config: FlagsConfig{DSN: flagTestDSN, Timeout: -time.Second}, prefix: true},
		{name: "backoff inverted", config: FlagsConfig{DSN: flagTestDSN, ReconnectMin: time.Second, ReconnectMax: time.Millisecond}, prefix: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			flags, err := NewFlags(c.config)
			if err == nil {
				_ = flags.Close()
				t.Fatal("NewFlags accepted an invalid config")
			}
			if c.prefix && !strings.HasPrefix(err.Error(), "myst: ") {
				t.Fatalf("error %q does not carry the myst: prefix", err)
			}
			if strings.Contains(err.Error(), flagTestKey) {
				t.Fatalf("error %q repeats the key", err)
			}
		})
	}
	if _, err := NewFlags(FlagsConfig{DSN: flagTestDSN, APIURL: "https://myst.kiasaki.com"}); err != ErrRetiredAPIURL {
		t.Fatalf("retired URL error = %v, want ErrRetiredAPIURL", err)
	}
}

func BenchmarkEnabled(b *testing.B) {
	flags, err := NewFlags(FlagsConfig{DSN: flagTestDSN, Source: &fakeFlagSource{set: flagSet(7,
		protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 5550},
	)}})
	if err != nil {
		b.Fatal(err)
	}
	defer flags.Close()
	ctx := context.Background()
	if !flags.Enabled(ctx, "checkout-v2", "user-123") {
		b.Fatal("the fixture flag did not serve")
	}
	b.ReportAllocs()
	for b.Loop() {
		if !flags.Enabled(ctx, "checkout-v2", "user-123") {
			b.Fatal("a flag answered differently within one benchmark")
		}
	}
}

// BenchmarkEnabledParallel is the contention check: Enabled is read-mostly, and
// the snapshot is behind an atomic pointer, so parallel callers should not
// queue behind the metric counters.
func BenchmarkEnabledParallel(b *testing.B) {
	flags, err := NewFlags(FlagsConfig{DSN: flagTestDSN, Source: &fakeFlagSource{set: flagSet(7,
		protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 5550},
	)}})
	if err != nil {
		b.Fatal(err)
	}
	defer flags.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !flags.Enabled(ctx, "checkout-v2", "user-123") {
				b.Error("a flag answered differently within one benchmark")
				return
			}
		}
	})
}

// BenchmarkEnabledLongAllowlist is the worst case the model permits: the
// subject is not on a full allowlist, so the scan runs to its end before the
// rollout decides.
func BenchmarkEnabledLongAllowlist(b *testing.B) {
	allow := make([]string, 1000)
	for i := range allow {
		allow[i] = "member-" + strconv.Itoa(i)
	}
	flags, err := NewFlags(FlagsConfig{DSN: flagTestDSN, Source: &fakeFlagSource{set: flagSet(7,
		protocol.Flag{Key: "checkout-v2", Enabled: true, Percentage: 5550, Allow: allow},
	)}})
	if err != nil {
		b.Fatal(err)
	}
	defer flags.Close()
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		flags.Enabled(ctx, "checkout-v2", "not-on-the-list")
	}
}
