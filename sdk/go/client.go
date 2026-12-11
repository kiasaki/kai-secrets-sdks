// Package myst loads encrypted application configuration with API → S3 → local
// cache failover. It has no dependencies beyond the standard library and protocol.
package myst

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kiasaki/kai-secrets-sdks/protocol"
)

var ErrUnavailable = errors.New("myst: no valid configuration available from API, backup, or cache")

// APIURLVariable overrides the API base URL at startup, so an application can
// point at another kai secrets instance without a rebuild. Config.APIURL wins
// over it.
const APIURLVariable = "KAI_SECRETS_API_URL"

// ErrRetiredAPIURL reports a pinned API origin the service left behind. It is
// raised when the client is built, not when a load later fails against a host
// that no longer answers.
var ErrRetiredAPIURL = errors.New("myst: https://" + retiredHost + " is retired; use " + protocol.DefaultAPIURL + " or set " + APIURLVariable)

// retiredHost is where the hosted API answered before December 2026.
const retiredHost = "myst.kiasaki.com"

type Config struct {
	DSN                    string // Required: application:environment:base64-key, copied from kai secrets.
	APIURL, BackupURL      string // Optional base URL overrides for self-hosting/tests.
	CacheDir               string // Empty uses the OS cache directory. DisableDisk forbids disk I/O.
	DisableDisk            bool
	TTL, MaxStale, Timeout time.Duration // Defaults: 1 minute, 24 hours, 3 seconds per request.
}
type Result struct {
	Values    map[string]string
	Source    string // api, backup, memory, or disk
	Revision  int64
	FetchedAt time.Time
}
type cached struct {
	Snapshot  protocol.Snapshot `json:"snapshot"`
	FetchedAt time.Time         `json:"fetched_at"`
}
type Client struct {
	mu                     sync.Mutex
	config                 Config
	connection             protocol.Connection
	endpoint, backup, path string
	http                   *http.Client
	cached                 *cached
}

func validURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || !(u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return nil, errors.New("myst: URLs must use HTTPS (HTTP allowed only on loopback), without credentials or query")
	}
	return u, nil
}

// checkAPIURL refuses the origin the hosted service left, by host and not by
// string, so a path or an explicit port does not slip past it.
func checkAPIURL(u *url.URL) error {
	if strings.EqualFold(u.Hostname(), retiredHost) {
		return ErrRetiredAPIURL
	}
	return nil
}

func New(config Config) (*Client, error) {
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
	if config.BackupURL == "" {
		config.BackupURL = protocol.DefaultBackupURL
	}
	apiURL, err := validURL(config.APIURL)
	if err != nil {
		return nil, err
	}
	if err = checkAPIURL(apiURL); err != nil {
		return nil, err
	}
	if _, err = validURL(config.BackupURL); err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(config.APIURL, "/") + "/api/v1/applications/" + connection.Application + "/environments/" + connection.Environment
	backup := strings.TrimRight(config.BackupURL, "/") + "/" + protocol.ObjectKey(connection.Application, connection.Environment)
	if config.TTL == 0 {
		config.TTL = time.Minute
	}
	if config.MaxStale == 0 {
		config.MaxStale = 24 * time.Hour
	}
	if config.Timeout == 0 {
		config.Timeout = 3 * time.Second
	}
	if config.TTL < 0 || config.MaxStale < config.TTL || config.Timeout < 0 {
		return nil, errors.New("myst: require positive durations and MaxStale >= TTL")
	}
	c := &Client{config: config, connection: connection, endpoint: endpoint, backup: backup, http: &http.Client{Timeout: config.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if !config.DisableDisk {
		dir := config.CacheDir
		if dir == "" {
			if base, err := os.UserCacheDir(); err == nil {
				dir = filepath.Join(base, "myst")
			}
		}
		if dir != "" {
			sum := sha256.Sum256([]byte(endpoint + "\x00" + connection.Key))
			c.path = filepath.Join(dir, hex.EncodeToString(sum[:])+".json")
		}
	}
	return c, nil
}
func FromEnv() (*Client, error) {
	return New(Config{DSN: os.Getenv("MYST_DSN")})
}
func (c *Client) result(item *cached, source string) (Result, error) {
	values, err := item.Snapshot.Open(c.connection.Key, c.connection.Application, c.connection.Environment)
	if err != nil {
		return Result{}, err
	}
	return Result{Values: values, Source: source, Revision: item.Snapshot.Revision, FetchedAt: item.FetchedAt}, nil
}
func (c *Client) usable(item *cached) bool {
	if item == nil {
		return false
	}
	age := time.Since(item.FetchedAt)
	if age < 0 || age > c.config.MaxStale {
		return false
	}
	_, err := c.result(item, "")
	return err == nil
}
func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, protocol.MaxSnapshotBytes+1025))
	if err != nil || len(b) > protocol.MaxSnapshotBytes+1024 {
		return nil, ErrUnavailable
	}
	return b, nil
}
func (c *Client) disk() *cached {
	if c.path == "" {
		return nil
	}
	f, err := os.Open(c.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := readBounded(f)
	if err != nil {
		return nil
	}
	var item cached
	if json.Unmarshal(b, &item) != nil || !c.usable(&item) {
		return nil
	}
	return &item
}
func (c *Client) persist(item *cached) {
	if c.path == "" {
		return
	}
	dir := filepath.Dir(c.path)
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	f, err := os.CreateTemp(dir, ".myst-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	b, err := json.Marshal(item)
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil && closeErr == nil {
		_ = os.Rename(f.Name(), c.path)
	}
}
func (c *Client) fetch(ctx context.Context, endpoint string) (*cached, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	b, err := readBounded(response.Body)
	if err != nil {
		return nil, ErrUnavailable
	}
	snapshot, err := protocol.Decode(b)
	if err != nil {
		return nil, ErrUnavailable
	}
	item := &cached{Snapshot: snapshot, FetchedAt: time.Now().UTC()}
	if _, err = c.result(item, ""); err != nil {
		return nil, ErrUnavailable
	}
	return item, nil
}
func (c *Client) Load(ctx context.Context) (Result, error) { return c.load(ctx, false) }

// Refresh bypasses the memory TTL, but retains validated fallback on failure.
func (c *Client) Refresh(ctx context.Context) (Result, error) { return c.load(ctx, true) }
func (c *Client) load(ctx context.Context, refresh bool) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if !refresh && c.usable(c.cached) && time.Since(c.cached.FetchedAt) < c.config.TTL {
		return c.result(c.cached, "memory")
	}
	fallback, source := c.cached, "memory"
	if disk := c.disk(); disk != nil && (fallback == nil || disk.Snapshot.Revision > fallback.Snapshot.Revision) {
		fallback, source = disk, "disk"
	}
	for i, endpoint := range []string{c.endpoint, c.backup} {
		if endpoint == "" {
			continue
		}
		item, err := c.fetch(ctx, endpoint)
		if err != nil {
			continue
		}
		// Never regress a revision already observed with this key, including on restart.
		if fallback != nil && item.Snapshot.Revision < fallback.Snapshot.Revision {
			continue
		}
		c.cached = item
		c.persist(item)
		remote := "api"
		if i == 1 {
			remote = "backup"
		}
		return c.result(item, remote)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if c.usable(fallback) {
		c.cached = fallback
		return c.result(fallback, source)
	}
	return Result{}, ErrUnavailable
}

// Inject populates process-wide environment variables. Call during boot, before
// starting goroutines. Existing variables are retained unless overwrite is true.
func (c *Client) Inject(ctx context.Context, overwrite bool) (Result, error) {
	result, err := c.Load(ctx)
	if err != nil {
		return Result{}, err
	}
	for k, v := range result.Values {
		if _, exists := os.LookupEnv(k); !exists || overwrite {
			if err = os.Setenv(k, v); err != nil {
				return Result{}, errors.New("myst: unable to set environment variable")
			}
		}
	}
	return result, nil
}
