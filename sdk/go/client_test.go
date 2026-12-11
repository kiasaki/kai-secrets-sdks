package myst

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kiasaki/kai-secrets-sdks/protocol"
)

func fixture(t *testing.T) (string, protocol.Snapshot) {
	t.Helper()
	b, err := os.ReadFile("../../protocol/testdata/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Key      string
		Snapshot protocol.Snapshot
	}
	if err = json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Key, f.Snapshot
}
func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestFallbackAndDiskRestart(t *testing.T) {
	key, snapshot := fixture(t)
	var apiDown, backupDown atomic.Bool
	var requests atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.Contains(r.URL.String(), key) || strings.Contains(r.Header.Get("Authorization"), key) || r.URL.String() != "/api/v1/applications/fixture-app/environments/local" {
			t.Error("key sent over wire")
		}
		if apiDown.Load() {
			http.Error(w, "down", 503)
			return
		}
		json.NewEncoder(w).Encode(snapshot)
	}))
	defer api.Close()
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "/applications/fixture-app/local.json" || strings.Contains(r.Header.Get("Authorization"), key) {
			t.Error("incorrect backup request")
		}
		if backupDown.Load() {
			http.Error(w, "down", 503)
			return
		}
		json.NewEncoder(w).Encode(snapshot)
	}))
	defer backup.Close()
	cfg := Config{DSN: "fixture-app:local:" + key, APIURL: api.URL + "/", BackupURL: backup.URL + "/", CacheDir: t.TempDir()}
	c := newClient(t, cfg)
	result, err := c.Load(context.Background())
	if err != nil || result.Source != "api" {
		t.Fatal(result, err)
	}
	result.Values["DATABASE_URL"] = "mutated by caller"
	result, err = c.Load(context.Background())
	if err != nil || result.Source != "memory" || result.Values["DATABASE_URL"] == "mutated by caller" || requests.Load() != 1 {
		t.Fatal("memory cache not isolated", err)
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "postgres://") || strings.Contains(string(raw), key) {
		t.Fatal("plaintext cache")
	}
	stat, _ := os.Stat(c.path)
	if stat.Mode().Perm() != 0600 {
		t.Fatal("cache permissions", stat.Mode())
	}
	apiDown.Store(true)
	result, err = c.Refresh(context.Background())
	if err != nil || result.Source != "backup" {
		t.Fatal("S3 fallback", result, err)
	}
	backupDown.Store(true)
	restarted := newClient(t, cfg)
	result, err = restarted.Load(context.Background())
	if err != nil || result.Source != "disk" || result.Revision != 7 {
		t.Fatal("disk fallback", result, err)
	}
	result, err = c.Refresh(context.Background())
	if err != nil || result.Source != "memory" {
		t.Fatal("memory fallback", err)
	}
	var item cached
	json.Unmarshal(raw, &item)
	item.FetchedAt = time.Now().Add(-48 * time.Hour)
	raw, _ = json.Marshal(item)
	os.WriteFile(c.path, raw, 0600)
	if _, err = newClient(t, cfg).Load(context.Background()); err == nil {
		t.Fatal("expired disk cache accepted")
	}
	os.WriteFile(c.path, []byte(`{"snapshot":null}`), 0600)
	if _, err = newClient(t, cfg).Load(context.Background()); err == nil {
		t.Fatal("corrupt cache accepted")
	}
}
func TestInvalidRemoteFallsBackWithoutPoisoning(t *testing.T) {
	key, snapshot := fixture(t)
	var mode atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.Write([]byte(`{"version":1,"ciphertext":"corrupt"}`))
		case 2:
			older := snapshot
			older.Revision = 6
			json.NewEncoder(w).Encode(older)
		case 3:
			w.Write([]byte(strings.Repeat("x", protocol.MaxSnapshotBytes+1)))
		case 4:
			time.Sleep(80 * time.Millisecond)
		default:
			json.NewEncoder(w).Encode(snapshot)
		}
	}))
	defer api.Close()
	cfg := Config{DSN: "fixture-app:local:" + key, APIURL: api.URL, BackupURL: api.URL, CacheDir: t.TempDir(), Timeout: 20 * time.Millisecond}
	c := newClient(t, cfg)
	if _, err := c.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(c.path)
	for _, m := range []int64{1, 2, 3, 4} {
		mode.Store(m)
		res, err := c.Refresh(context.Background())
		if err != nil || res.Source != "memory" {
			t.Fatal("invalid response displaced valid cache", m, err)
		}
	}
	after, _ := os.ReadFile(c.path)
	if string(before) != string(after) {
		t.Fatal("invalid response poisoned disk")
	}
	bad := cfg
	bad.DSN = "fixture-app:local:" + protocol.NewKey()
	if _, err := newClient(t, bad).Load(context.Background()); err == nil {
		t.Fatal("wrong key worked")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Load(cancelled); err != context.Canceled {
		t.Fatal("cancellation ignored", err)
	}
}
func TestReadOnlyRuntimeAndCoalescing(t *testing.T) {
	key, snapshot := fixture(t)
	var count atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1); json.NewEncoder(w).Encode(snapshot) }))
	defer api.Close()
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, Config{DSN: "fixture-app:local:" + key, APIURL: api.URL, BackupURL: api.URL, CacheDir: blocked})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			res, err := c.Load(context.Background())
			if err != nil || res.Values["EMPTY"] != "" {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("loads not coalesced")
	}
	t.Setenv("DATABASE_URL", "existing")
	if _, err := c.Inject(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("DATABASE_URL") != "existing" {
		t.Fatal("overwrote existing variable")
	}
	t.Setenv("EMPTY", "")
	t.Setenv("UNICODE", "")
	if _, err := c.Inject(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("DATABASE_URL") == "existing" {
		t.Fatal("overwrite ignored")
	}
}
func TestDSNAndURLValidation(t *testing.T) {
	key, _ := fixture(t)
	t.Setenv("MYST_ENVIRONMENT", "production") // Cannot override the DSN's environment.
	c := newClient(t, Config{DSN: "fixture-app:local:" + key, DisableDisk: true})
	if c.endpoint != "https://secrets.kai.cafe/api/v1/applications/fixture-app/environments/local" {
		t.Fatal(c.endpoint)
	}
	if c.backup != "https://mystsecrets.s3.us-east-1.amazonaws.com/applications/fixture-app/local.json" {
		t.Fatal(c.backup)
	}
	c = newClient(t, Config{DSN: "fixture-app:production:" + key, DisableDisk: true})
	if !strings.HasSuffix(c.endpoint, "/production") || !strings.HasSuffix(c.backup, "/production.json") {
		t.Fatal("environment not taken from DSN")
	}
	dsn := "fixture-app:local:" + key
	for _, cfg := range []Config{{}, {DSN: "../x:local:" + key}, {DSN: "app:local:bad"}, {DSN: "https://old.example/api#key=" + key}, {DSN: dsn, APIURL: "http://example.com"}, {DSN: dsn, BackupURL: "https://user:pass@example.com/x"}, {DSN: dsn, BackupURL: "https://example.com/?key=secret"}, {DSN: dsn, TTL: time.Hour, MaxStale: time.Minute}} {
		if _, err := New(cfg); err == nil {
			t.Fatal("invalid config accepted")
		} else if strings.Contains(err.Error(), key) {
			t.Fatal("error leaked key")
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFromEnvAndDefaultFailover(t *testing.T) {
	key, snapshot := fixture(t)
	t.Setenv("MYST_DSN", "")
	if _, err := FromEnv(); err == nil {
		t.Fatal("missing DSN accepted")
	}
	t.Setenv("MYST_DSN", "fixture-app:local:"+key)
	c, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	c.path = "" // Test defaults without touching the real user's cache or the network.
	body, _ := json.Marshal(snapshot)
	var calls []string
	c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.String())
		if strings.Contains(r.URL.String(), key) || r.Header.Get("Authorization") != "" {
			t.Error("key transmitted")
		}
		status := 200
		data := string(body)
		if len(calls) == 1 {
			status = 503
			data = "unavailable"
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(data)), Header: make(http.Header)}, nil
	})
	result, err := c.Load(context.Background())
	if err != nil || result.Source != "backup" {
		t.Fatal("default fallback failed", err)
	}
	if len(calls) != 2 || calls[0] != "https://secrets.kai.cafe/api/v1/applications/fixture-app/environments/local" || calls[1] != "https://mystsecrets.s3.us-east-1.amazonaws.com/applications/fixture-app/local.json" {
		t.Fatal(calls)
	}
}
func TestValidOlderRemoteCannotRollBackCache(t *testing.T) {
	key, snapshot := fixture(t)
	old, err := protocol.Seal(key, "fixture-app", "local", 6, map[string]string{"OLD": "old"})
	if err != nil {
		t.Fatal(err)
	}
	var older atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if older.Load() {
			json.NewEncoder(w).Encode(old)
		} else {
			json.NewEncoder(w).Encode(snapshot)
		}
	}))
	defer s.Close()
	cfg := Config{DSN: "fixture-app:local:" + key, APIURL: s.URL, BackupURL: s.URL, CacheDir: t.TempDir()}
	c := newClient(t, cfg)
	c.Load(context.Background())
	older.Store(true)
	res, err := newClient(t, cfg).Load(context.Background())
	if err != nil || res.Source != "disk" || res.Revision != 7 {
		t.Fatal("rolled back", res, err)
	}
}

func TestAPIURLFromEnvironment(t *testing.T) {
	key, _ := fixture(t)
	dsn := "fixture-app:local:" + key
	t.Setenv(APIURLVariable, "https://secrets.example.test/")
	c := newClient(t, Config{DSN: dsn, DisableDisk: true})
	if c.endpoint != "https://secrets.example.test/api/v1/applications/fixture-app/environments/local" {
		t.Fatal(c.endpoint)
	}
	if c.backup != "https://mystsecrets.s3.us-east-1.amazonaws.com/applications/fixture-app/local.json" {
		t.Fatal("environment override moved the backup base", c.backup)
	}
	// A base URL passed in code wins over the environment.
	if c = newClient(t, Config{DSN: dsn, APIURL: "https://pinned.example.test", DisableDisk: true}); c.endpoint != "https://pinned.example.test/api/v1/applications/fixture-app/environments/local" {
		t.Fatal(c.endpoint)
	}
	// The override is validated like any other base URL.
	t.Setenv(APIURLVariable, "http://secrets.example.test")
	if _, err := New(Config{DSN: dsn, DisableDisk: true}); err == nil {
		t.Fatal("insecure environment override accepted")
	}
}

func TestRetiredAPIURLIsNamed(t *testing.T) {
	key, _ := fixture(t)
	dsn := "fixture-app:local:" + key
	for _, cfg := range []Config{
		{DSN: dsn, APIURL: "https://myst.kiasaki.com", DisableDisk: true},
		{DSN: dsn, APIURL: "https://MYST.kiasaki.com:8443/base", DisableDisk: true},
	} {
		_, err := New(cfg)
		if !errors.Is(err, ErrRetiredAPIURL) {
			t.Fatalf("retired URL accepted or reported without a name: %v", err)
		}
		if !strings.Contains(err.Error(), "https://secrets.kai.cafe") || !strings.Contains(err.Error(), APIURLVariable) {
			t.Fatal("retired endpoint error does not name the replacement and the override:", err)
		}
		if strings.Contains(err.Error(), key) {
			t.Fatal("retired endpoint error leaked the key")
		}
	}
	t.Setenv(APIURLVariable, "https://myst.kiasaki.com")
	if _, err := New(Config{DSN: dsn, DisableDisk: true}); !errors.Is(err, ErrRetiredAPIURL) {
		t.Fatalf("retired URL from the environment accepted unnamed: %v", err)
	}
}
