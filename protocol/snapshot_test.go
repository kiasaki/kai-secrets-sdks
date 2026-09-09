package protocol

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestRubyFixtureAndRoundTrip(t *testing.T) {
	b, err := os.ReadFile("testdata/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Key      string
		Snapshot Snapshot
		Values   map[string]string
	}
	if err = json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	values, err := f.Snapshot.Open(f.Key, "fixture-app", "local")
	if err != nil || !reflect.DeepEqual(values, f.Values) {
		t.Fatalf("Ruby/Go mismatch: %v", err)
	}
	s, err := Seal(f.Key, "fixture-app", "local", 8, values)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Open(f.Key, "fixture-app", "local")
	if err != nil || !reflect.DeepEqual(values, other) {
		t.Fatal("round trip", err)
	}
	for _, mutate := range []func(*Snapshot){func(s *Snapshot) { s.Version++ }, func(s *Snapshot) { s.Revision++ }, func(s *Snapshot) { s.Application = "other" }, func(s *Snapshot) { s.Environment = "production" }, func(s *Snapshot) { s.Nonce = "bad" }, func(s *Snapshot) { s.Ciphertext = "bad" }} {
		bad := s
		mutate(&bad)
		if _, err := bad.Open(f.Key, "fixture-app", "local"); err == nil {
			t.Fatal("tampering accepted")
		}
	}
	if _, err := s.Open(NewKey(), "fixture-app", "local"); err == nil {
		t.Fatal("wrong key accepted")
	}
	second, err := Seal(f.Key, "fixture-app", "local", 8, values)
	if err != nil {
		t.Fatal(err)
	}
	if second.Nonce == s.Nonce || second.Ciphertext == s.Ciphertext {
		t.Fatal("nonce reused")
	}
}
func TestValidateValues(t *testing.T) {
	for _, v := range []map[string]string{nil, {"BAD-NAME": "x"}, {"X": "bad\x00value"}, {"X": string([]byte{0xff})}} {
		if ValidateValues(v) == nil {
			t.Fatal("invalid values accepted")
		}
	}
	if ValidateValues(map[string]string{"EMPTY": "", "UNICODE": "héllo 🌿\nnext"}) != nil {
		t.Fatal("valid values rejected")
	}
}
