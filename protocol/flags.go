package protocol

// Feature flags are plaintext rules evaluated in the SDK, never on the server:
// kai secrets stores them, bumps a version and pushes the whole snapshot. The
// rules below are specified in docs/protocol.md under "Feature flags", together
// with the bucketing vectors every SDK has to reproduce; a change here is a
// wire change and lands in the Ruby SDK at the same time.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
)

// FlagBucketMax is the rollout denominator. Percentage is in basis points, so
// 55.5% is 5550 and no float decides anything.
const FlagBucketMax = 10000

const (
	flagTokenPrefix  = "fl1_"
	flagTokenMessage = "myst:flags:v1:"
)

// Flag is one rule for one environment. Allow may be nil; it is an allowlist
// of subject ids that serve true whatever the percentage says.
type Flag struct {
	Key         string   `json:"key"`
	Description string   `json:"description"`
	Enabled     bool     `json:"enabled"`
	Default     bool     `json:"default"`
	Percentage  int      `json:"percentage"`
	Allow       []string `json:"allow"`
}

// FlagSet is one environment's snapshot. Version is per environment, starts at
// 0 for one that never had a flag, and increases with every edit.
type FlagSet struct {
	Version int64  `json:"version"`
	Flags   []Flag `json:"flags"`
}

// Bucket maps a (flag key, subject) pair onto 0..9999:
//
//	h      = sha256(flagKey + "\x00" + subject)
//	bucket = big-endian uint64 of h[0:8] % 10000
//
// The key is inside the hash so one flag's rollout never reshuffles another
// flag's subjects. Renaming a key re-rolls it; that is why keys are the stable
// name. The empty subject is legal and buckets as the empty string.
func Bucket(flagKey, subject string) int {
	message := make([]byte, len(flagKey)+1+len(subject))
	copy(message, flagKey)
	copy(message[len(flagKey)+1:], subject)
	sum := sha256.Sum256(message)
	return int(binary.BigEndian.Uint64(sum[:8]) % FlagBucketMax)
}

// EnabledFor is the evaluation, in the one order every SDK must use: an
// allowlisted subject serves true even when the flag is off, a flag that is not
// enabled serves its off variation, and the percentage decides the rest with a
// strict `<`.
func (f Flag) EnabledFor(subject string) bool {
	for _, allowed := range f.Allow {
		if allowed == subject {
			return true
		}
	}
	if !f.Enabled {
		return f.Default
	}
	return Bucket(f.Key, subject) < f.Percentage
}

// Lookup finds a flag by key; ok is false for a key the snapshot does not
// carry, which is the application's own fallback to answer.
func (s FlagSet) Lookup(key string) (Flag, bool) {
	for _, flag := range s.Flags {
		if flag.Key == key {
			return flag, true
		}
	}
	return Flag{}, false
}

// FlagToken derives the bearer token the three flag endpoints accept. It is a
// PRF of the environment's DSN key, so the key itself never travels, and it
// opens nothing else:
//
//	"fl1_" + base64url-nopad(HMAC-SHA256(key, "myst:flags:v1:"+app+":"+env))
//
// key is the DSN's key field as written, standard padded base64.
func FlagToken(application, environment, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(flagTokenMessage + application + ":" + environment))
	return flagTokenPrefix + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
