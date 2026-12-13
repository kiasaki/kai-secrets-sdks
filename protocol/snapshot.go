// Package protocol defines kai secrets' versioned, language-independent encrypted snapshot.
package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const MaxSnapshotBytes = 2 << 20

var Identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var Variable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var ErrInvalid = errors.New("invalid encrypted snapshot or decryption key")

type Snapshot struct {
	Version     int    `json:"version"`
	Application string `json:"application"`
	Environment string `json:"environment"`
	Revision    int64  `json:"revision"`
	Nonce       string `json:"nonce"`
	Ciphertext  string `json:"ciphertext"`
}

func NewKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}
func Key(s string) ([]byte, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrInvalid
	}
	return b, nil
}
func aead(key string) (cipher.AEAD, error) {
	b, e := Key(key)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(b)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}

// The wire format's prefix is sealed into every published snapshot's
// authenticator: it keeps the spelling the format was defined with, because a
// reader has to open what the writer already wrote.
func (s Snapshot) aad() []byte {
	return fmt.Appendf(nil, "myst:v1:%s:%s:%d", s.Application, s.Environment, s.Revision)
}
func ValidateValues(values map[string]string) error {
	if values == nil || len(values) > 1000 {
		return ErrInvalid
	}
	for k, v := range values {
		if !Variable.MatchString(k) || !utf8.ValidString(v) || strings.ContainsRune(v, 0) || len(v) > 64<<10 {
			return ErrInvalid
		}
	}
	return nil
}
func Seal(key, app, env string, revision int64, values map[string]string) (Snapshot, error) {
	s := Snapshot{Version: 1, Application: app, Environment: env, Revision: revision}
	if !Identifier.MatchString(app) || !Identifier.MatchString(env) || revision < 1 {
		return s, ErrInvalid
	}
	if err := ValidateValues(values); err != nil {
		return s, err
	}
	b, err := json.Marshal(values)
	if err != nil {
		return s, err
	}
	if len(b) > 1<<20 {
		return s, ErrInvalid
	}
	a, err := aead(key)
	if err != nil {
		return s, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return s, err
	}
	s.Nonce = base64.StdEncoding.EncodeToString(nonce)
	s.Ciphertext = base64.StdEncoding.EncodeToString(a.Seal(nil, nonce, b, s.aad()))
	return s, nil
}
func (s Snapshot) Open(key, app, env string) (map[string]string, error) {
	if s.Version != 1 || s.Application != app || s.Environment != env || s.Revision < 1 || !Identifier.MatchString(app) || !Identifier.MatchString(env) {
		return nil, ErrInvalid
	}
	a, err := aead(key)
	if err != nil {
		return nil, ErrInvalid
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(s.Nonce)
	if err != nil || len(nonce) != a.NonceSize() {
		return nil, ErrInvalid
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(s.Ciphertext)
	if err != nil || len(ciphertext) > MaxSnapshotBytes {
		return nil, ErrInvalid
	}
	b, err := a.Open(nil, nonce, ciphertext, s.aad())
	if err != nil {
		return nil, ErrInvalid
	}
	var values map[string]string
	if json.Unmarshal(b, &values) != nil || ValidateValues(values) != nil {
		return nil, ErrInvalid
	}
	return values, nil
}
func Decode(b []byte) (Snapshot, error) {
	var s Snapshot
	if len(b) > MaxSnapshotBytes || json.Unmarshal(b, &s) != nil {
		return s, ErrInvalid
	}
	return s, nil
}
func ObjectKey(app, env string) string { return "applications/" + app + "/" + env + ".json" }
