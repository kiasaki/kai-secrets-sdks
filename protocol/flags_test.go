package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// The vectors are the contract's: docs/feature-flags.md (kai secrets) and
// docs/protocol.md (this repo) print the same table, and the Ruby SDK will
// have to reproduce it byte for byte.
func TestFlagBucketVectors(t *testing.T) {
	for _, c := range []struct {
		flagKey, subject string
		value            uint64
		bucket           int
	}{
		{"checkout-v2", "user-123", 5140161448242440098, 98},
		{"checkout-v2", "user-456", 8475682109916789915, 9915},
		{"checkout-v2", "alice@example.com", 14123066575807576281, 6281},
		{"new-nav", "user-123", 15986794440699338610, 8610},
		{"new-nav", "tenant-42", 2390610086372472851, 2851},
		{"empty-subject", "", 10272727090555758478, 8478},
	} {
		sum := sha256.Sum256([]byte(c.flagKey + "\x00" + c.subject))
		if value := binary.BigEndian.Uint64(sum[:8]); value != c.value {
			t.Errorf("%s/%q value = %d, want %d", c.flagKey, c.subject, value, c.value)
		}
		if got := Bucket(c.flagKey, c.subject); got != c.bucket {
			t.Errorf("%s/%q bucket = %d, want %d", c.flagKey, c.subject, got, c.bucket)
		}
	}
}

func TestFlagBucketBoundaries(t *testing.T) {
	for _, c := range []struct {
		name         string
		key, subject string
		enabled, def bool
		pct          int
		allow        []string
		want         bool
	}{
		{name: "bucket 98 is out at 98", key: "checkout-v2", subject: "user-123", enabled: true, pct: 98, want: false},
		{name: "bucket 98 is in at 99", key: "checkout-v2", subject: "user-123", enabled: true, pct: 99, want: true},
		{name: "bucket 9915 is out at 9915", key: "checkout-v2", subject: "user-456", enabled: true, pct: 9915, want: false},
		{name: "bucket 9915 is in at 9916", key: "checkout-v2", subject: "user-456", enabled: true, pct: 9916, want: true},
		{name: "zero percent is off even at bucket 98", key: "checkout-v2", subject: "user-123", enabled: true, pct: 0, want: false},
		{name: "full percent is on", key: "checkout-v2", subject: "user-456", enabled: true, pct: 10000, want: true},
		{name: "5550 in for user-123", key: "checkout-v2", subject: "user-123", enabled: true, pct: 5550, want: true},
		{name: "5550 out for user-456", key: "checkout-v2", subject: "user-456", enabled: true, pct: 5550, want: false},
		{name: "5550 out for alice", key: "checkout-v2", subject: "alice@example.com", enabled: true, pct: 5550, want: false},
		{name: "allowlist beats the percentage", key: "checkout-v2", subject: "user-456", enabled: true, pct: 0, allow: []string{"user-456"}, want: true},
		{name: "allowlist does not reach another subject", key: "checkout-v2", subject: "user-123", enabled: true, pct: 0, allow: []string{"user-456"}, want: false},
		{name: "disabled serves the off variation on", key: "checkout-v2", subject: "user-123", enabled: false, def: true, pct: 10000, want: true},
		{name: "disabled serves the off variation off", key: "checkout-v2", subject: "user-123", enabled: false, def: false, pct: 10000, want: false},
		{name: "nil allowlist is empty", key: "new-nav", subject: "tenant-42", enabled: true, pct: 2851, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			flag := Flag{Key: c.key, Enabled: c.enabled, Default: c.def, Percentage: c.pct, Allow: c.allow}
			if got := flag.EnabledFor(c.subject); got != c.want {
				t.Fatalf("%s/%q at %d = %v, want %v", c.key, c.subject, c.pct, got, c.want)
			}
		})
	}
}

// One subject, two flags, independent rolls: the key is inside the hash.
func TestFlagBucketDecorrelatesFlags(t *testing.T) {
	if Bucket("checkout-v2", "user-123") == Bucket("new-nav", "user-123") {
		t.Fatal("one subject bucketed the same under two flags")
	}
}

func TestFlagTokenVector(t *testing.T) {
	// The key is the fixture's public test key: 32 zero bytes, standard padded
	// base64. HMAC key is that text, not the decoded bytes.
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if got, want := FlagToken("42", "production", key), "fl1_5moiI-gC8eMEdq9U6LwK2zqgyG7pe4MZ5_bjSt-VJ5s"; got != want {
		t.Fatalf("FlagToken = %q, want %q", got, want)
	}
	if FlagToken("42", "staging", key) == FlagToken("42", "production", key) {
		t.Fatal("token does not depend on the environment")
	}
	if FlagToken("43", "production", key) == FlagToken("42", "production", key) {
		t.Fatal("token does not depend on the application")
	}
}

func TestFlagSetLookup(t *testing.T) {
	set := FlagSet{Version: 7, Flags: []Flag{{Key: "checkout-v2", Enabled: true, Percentage: 5550}}}
	if flag, ok := set.Lookup("checkout-v2"); !ok || flag.Key != "checkout-v2" {
		t.Fatalf("Lookup(checkout-v2) = %+v, %v", flag, ok)
	}
	if _, ok := set.Lookup("new-nav"); ok {
		t.Fatal("Lookup(new-nav) found a flag the set does not carry")
	}
	if _, ok := (FlagSet{}).Lookup("checkout-v2"); ok {
		t.Fatal("Lookup on an empty set found a flag")
	}
}
