package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestDSN(t *testing.T) {
	raw, err := os.ReadFile("testdata/snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		DSN, Key string
		Snapshot Snapshot
		Values   map[string]string
	}
	if err = json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	connection, err := ParseDSN(f.DSN)
	if err != nil {
		t.Fatal(err)
	}
	if connection.Application != f.Snapshot.Application || connection.Environment != f.Snapshot.Environment || connection.Key != f.Key {
		t.Fatal("fixture connection mismatch")
	}
	dsn, err := DSN(connection.Application, connection.Environment, connection.Key)
	if err != nil || dsn != f.DSN {
		t.Fatal("DSN did not round trip", err)
	}
	if _, err = f.Snapshot.Open(connection.Key, connection.Application, connection.Environment); err != nil {
		t.Fatal(err)
	}
	// The delimiter is absent from standard base64, including '+' and '/'.
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))
	if !strings.ContainsAny(key, "+/") {
		t.Fatal("test key lacks base64 punctuation")
	}
	if _, err = ParseDSN("app:preview-123:" + key); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "app", "app:local", ":local:" + key, "app::" + key, "app:local:", "app:local:" + key + ":extra", "app:local:" + key + ":", "app:local:" + key + "\n", " app:local:" + key, "app:local:" + strings.TrimSuffix(key, "="), "app:local:" + base64.StdEncoding.EncodeToString(make([]byte, 16)), "../app:local:" + key, "app:../local:" + key, "app:local:bad", "https://old.example/api#key=" + key, strings.Repeat("a", 65) + ":local:" + key, "app:local:" + key[:42] + "9="} {
		if _, err := ParseDSN(bad); err == nil {
			t.Fatal("invalid DSN accepted")
		} else if strings.Contains(err.Error(), key) {
			t.Fatal("DSN error leaked the key")
		}
	}
	if _, err := DSN("app", "bad:env", key); err == nil {
		t.Fatal("invalid server-generated DSN accepted")
	}
}
