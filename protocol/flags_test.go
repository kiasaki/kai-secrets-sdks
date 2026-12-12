package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
)

// flagVectors is the shared contract with the other SDKs: the same file is
// read by protocol/flags_test.go here and sdk/ruby/test/flags_test.rb, so one
// artifact proves both languages bucket, evaluate and derive tokens alike. The
// values are the ones docs/protocol.md prints; a change is a wire change.
type flagVectors struct {
	BucketMax   int              `json:"bucket_max"`
	Buckets     []flagBucketCase `json:"buckets"`
	Evaluations []flagEvalCase   `json:"evaluations"`
	Tokens      []flagTokenCase  `json:"tokens"`
}

type flagBucketCase struct {
	FlagKey string `json:"flag_key"`
	Subject string `json:"subject"`
	Value   uint64 `json:"value"` // the first eight bytes, big-endian
	Bucket  int    `json:"bucket"`
}

type flagEvalCase struct {
	Name       string   `json:"name"`
	FlagKey    string   `json:"flag_key"`
	Subject    string   `json:"subject"`
	Enabled    bool     `json:"enabled"`
	Default    bool     `json:"default"`
	Percentage int      `json:"percentage"`
	Allow      []string `json:"allow"`
	Want       bool     `json:"want"`
}

type flagTokenCase struct {
	Application string `json:"application"`
	Environment string `json:"environment"`
	Key         string `json:"key"`
	Token       string `json:"token"`
}

func loadFlagVectors(t *testing.T) flagVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/flag-vectors.json")
	if err != nil {
		t.Fatalf("shared flag vectors: %v", err)
	}
	var vectors flagVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("shared flag vectors: %v", err)
	}
	if len(vectors.Buckets) == 0 || len(vectors.Evaluations) == 0 || len(vectors.Tokens) == 0 {
		t.Fatalf("shared flag vectors are empty: %d buckets, %d evaluations, %d tokens", len(vectors.Buckets), len(vectors.Evaluations), len(vectors.Tokens))
	}
	return vectors
}

func TestFlagBucketVectors(t *testing.T) {
	vectors := loadFlagVectors(t)
	if vectors.BucketMax != FlagBucketMax {
		t.Fatalf("vector bucket max = %d, want %d", vectors.BucketMax, FlagBucketMax)
	}
	for _, c := range vectors.Buckets {
		sum := sha256.Sum256([]byte(c.FlagKey + "\x00" + c.Subject))
		if value := binary.BigEndian.Uint64(sum[:8]); value != c.Value {
			t.Errorf("%s/%q value = %d, want %d", c.FlagKey, c.Subject, value, c.Value)
		}
		if got := Bucket(c.FlagKey, c.Subject); got != c.Bucket {
			t.Errorf("%s/%q bucket = %d, want %d", c.FlagKey, c.Subject, got, c.Bucket)
		}
	}
}

func TestFlagBucketBoundaries(t *testing.T) {
	for _, c := range loadFlagVectors(t).Evaluations {
		t.Run(c.Name, func(t *testing.T) {
			flag := Flag{Key: c.FlagKey, Enabled: c.Enabled, Default: c.Default, Percentage: c.Percentage, Allow: c.Allow}
			if got := flag.EnabledFor(c.Subject); got != c.Want {
				t.Fatalf("%s/%q at %d = %v, want %v", c.FlagKey, c.Subject, c.Percentage, got, c.Want)
			}
		})
	}
}

// One subject, two flags, independent rolls: the key is inside the hash.
func TestFlagBucketDecorrelatesFlags(t *testing.T) {
	vector := loadFlagVectors(t).Buckets[0]
	other := vector.FlagKey + "-other"
	if Bucket(vector.FlagKey, vector.Subject) == Bucket(other, vector.Subject) {
		t.Fatal("one subject bucketed the same under two flags")
	}
}

func TestFlagTokenVector(t *testing.T) {
	for _, c := range loadFlagVectors(t).Tokens {
		got := FlagToken(c.Application, c.Environment, c.Key)
		if got != c.Token {
			t.Fatalf("FlagToken(%s, %s) = %q, want %q", c.Application, c.Environment, got, c.Token)
		}
		if FlagToken(c.Application, c.Environment+"-other", c.Key) == got {
			t.Fatal("token does not depend on the environment")
		}
		if FlagToken(c.Application+"-other", c.Environment, c.Key) == got {
			t.Fatal("token does not depend on the application")
		}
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
