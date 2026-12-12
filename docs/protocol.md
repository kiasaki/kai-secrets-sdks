# DSN, snapshot protocol and threat model

## One DSN

```text
APPLICATION_ID:ENVIRONMENT:BASE64_KEY
```

Exactly three colon-separated fields. SDK `FromEnv` / `from_env` reads only `MYST_DSN`; callers can also pass it directly in options. The environment always comes from the DSN, with no automatic environment detection or fallback to another environment.

Application/environment identifiers contain ASCII letters, digits, underscore or hyphen (1–64 bytes). The key is canonical standard padded base64 of 32 random bytes (44 ASCII characters). `+`, `/`, and `=` need no escaping because none conflicts with `:`. Empty fields, extra delimiters, surrounding whitespace, newlines, invalid padding, path components and URL formats are rejected. Total maximum DSN length is 174 bytes. Errors never echo the supplied string.

Default requests are:

```text
https://secrets.kai.cafe/api/v1/applications/{app}/environments/{env}
https://mystsecrets.s3.us-east-1.amazonaws.com/applications/{app}/{env}.json
```

Only app/environment enter the URL. The full DSN and key are never transmitted in request URLs, headers or bodies. SDK API/backup **base** URLs can be overridden explicitly for local development/self-hosting, and `KAI_SECRETS_API_URL` overrides the API base URL at startup. HTTPS is mandatory except on loopback; URL credentials, queries, fragments and redirects are rejected. No AWS credentials, presigned URL or API discovery is needed by a workload.

## Snapshot v1

The public API and backup object contain this envelope:

```json
{
  "version": 1,
  "application": "APP_ID",
  "environment": "local",
  "revision": 1,
  "nonce": "STANDARD_PADDED_BASE64",
  "ciphertext": "STANDARD_PADDED_BASE64"
}
```

- AES-256-GCM, 32-byte per-app/environment key, fresh 12-byte random nonce and 16-byte tag.
- AAD: exact UTF-8 `myst:v1:{application}:{environment}:{revision}`, with a positive decimal revision. The `myst:` prefix is part of the authenticated data of every stored snapshot, so it keeps its spelling across the service's rename; a client that renamed it could not open anything.
- Plaintext: one UTF-8 JSON map from variable names to string values. **Both names and values** are encrypted; there is no readable `values` field in the response.
- Ciphertext field: ciphertext followed by the GCM tag, standard base64 encoded, matching Go's `AEAD.Seal` output and Ruby OpenSSL.
- Names: `[A-Za-z_][A-Za-z0-9_]{0,127}`. Empty strings, Unicode and newlines are supported; NULs are not.
- Limits: 1,000 values, 64 KiB per value, 1 MiB serialized plaintext when sealing; SDK responses are bounded to 2 MiB.
- SDKs verify version, requested identity, revision, key/nonce sizes, authentication and plaintext shape before use/persistence. Tampering or wrong keys fail rather than returning invented configuration.

[`protocol/testdata/snapshot.json`](../protocol/testdata/snapshot.json) has a public test key only. Its Ruby-generated fixture is checked in both SDKs. Never use fixture keys in production.

## Caching

Memory TTL defaults to 60 seconds. On expiry, try API → S3 → the latest authenticated memory/disk snapshot. Per-source timeout defaults to 3 seconds. Maximum offline cache age defaults to 24 hours and is configurable. Successful local fallback does not reset last-fetch time; callers receive source, revision and fetch timestamp. An already-known cached revision prevents accepting an older remote revision.

Disk identity hashes the derived API URL together with the key. Content is `{ "snapshot": <envelope>, "fetched_at": <RFC3339 UTC> }`; the key/DSN and plaintext are never persisted. Only authenticated snapshots reach disk. Writes use 0600 temporary files, sync and same-directory atomic rename; new directories use 0700. Read, write, sync and rename failures are nonfatal if another valid source exists. Disk can be disabled entirely. A fresh process with no valid cache or network source must return an error.

Injection is explicit and intended for boot before threads/goroutines. Existing process variables are preserved by default; deleted keys are not automatically unset. Prefer returned maps when atomic application-level configuration is needed.

## Feature flags

Flags are rollout rules, plaintext and outside the snapshot envelope above: the
service stores them, and every SDK evaluates them locally from a snapshot held
in memory. `protocol/flags.go` holds the shared pieces — `Bucket`, `Flag`,
`FlagSet`, `FlagToken` — and the full model lives in kai secrets'
`docs/feature-flags.md`.

### Authorisation

The three flag endpoints take a bearer token derived from the environment's DSN
key, so the key itself never travels and the token opens nothing else:

```text
token = "fl1_" + base64url-nopad(HMAC-SHA256(key, "myst:flags:v1:" + application + ":" + environment))
```

`key` is the DSN's key field as written (standard padded base64). A worked
vector, for application `42`, environment `production`, and the public test key
`AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`:

```text
Authorization: Bearer fl1_5moiI-gC8eMEdq9U6LwK2zqgyG7pe4MZ5_bjSt-VJ5s
```

There is no rotation: an environment's key is fixed for its lifetime, so a new
DSN is a new environment and every stream for the old one drops.

### Endpoints

```text
GET  https://secrets.kai.cafe/api/v1/applications/{app}/environments/{env}/flags
GET  https://secrets.kai.cafe/api/v1/applications/{app}/environments/{env}/flags/stream
POST https://secrets.kai.cafe/api/v1/applications/{app}/environments/{env}/flag-metrics
```

The snapshot answers `{"version": 7, "flags": [{"key": "checkout-v2",
"description": "New checkout", "enabled": true, "default": false,
"percentage": 5550, "allow": ["user-123"]}]}`, sorted by key, `allow` always an
array. It carries `ETag: "7"`, and `If-None-Match` against the current version
answers `304` with no body. `version` is per application/environment, starts at
0 and is bumped by every create, update and delete.

The stream is a WebSocket upgrade on the same listener and port, with the same
bearer token on the handshake and no query-string credential. Every message is a
full snapshot, never a delta:

```json
{"type": "flags", "version": 8, "flags": []}
```

The first message after the handshake replaces the client's state whatever its
version (an environment can be deleted and recreated underneath it); every later
message applies only when `version` is greater. The server pings every 20 s
(the client answers a pong) and closes with 1000 on shutdown. Snapshots are
small (≤ 200 flags), which is why a delta is not worth the second state machine.

Metrics are counters the SDK accumulates locally:

```json
{"day": "2026-12-11",
 "counts": [{"key": "checkout-v2", "true": 120, "false": 41, "missing": 0}]}
```

`day` is the SDK's UTC date at flush time and `missing` counts calls for keys the
snapshot did not carry. The intake answers `204`, refuses more than 500 entries,
and a batch is never retried: a failed flush is dropped silently.

### Bucketing

The bucket is specified here rather than inherited from any language, because
every SDK has to agree to the bit:

```text
h      = sha256("<flag key>" + "\x00" + "<subject id>")
value  = the first 8 bytes of h, as an unsigned 64-bit big-endian integer
bucket = value % 10000
on     = bucket < percentage      // strict
```

The evaluation order is: a key missing from the snapshot answers the SDK's
fallback (`false` by default); an allowlisted subject serves `true`; a flag that
is not `enabled` serves its `default` (the off variation); otherwise the bucket
decides.

[`protocol/testdata/flag-vectors.json`](../protocol/testdata/flag-vectors.json)
is the shared artifact: the six bucket vectors (bucket 98, 9915, 6281, 8610,
2851, 8478) with the hash values behind them, the strict-boundary and allowlist
cases, and the worked token above. Both SDKs' suites read that one file —
`protocol/flags_test.go` and the Ruby SDK's `sdk/ruby/test/flags_test.rb` — so a
disagreement between Go and Ruby fails a test rather than surfacing as two
applications that rollout differently. A new SDK reproduces the same file.

## Boundaries encryption cannot solve

- **Server compromise:** Myst is not zero-knowledge. The server can unwrap keys to implement authorized value updates and administrator-only reveals. Protect the server, database and operator key separately.
- **Offline revocation:** revoked workloads may retain keys or plaintext. Removing values or access cannot erase caches. Rotate underlying credentials and provision a newly keyed application after compromise.
- **Freshness/replay:** GCM authenticates content, not recency. A fresh machine lacks an independent revision authority; an old valid snapshot can be replayed. Last-fetch time is not proof that a remote object is current.
- **Metadata:** ciphertext size, app/environment IDs and revision remain public. Snapshot variable names and values are encrypted.
- **Attribution:** IDs are not reader authentication. The server cannot observe S3, memory or disk reads.
- **Credential handling:** protect keys/DSNs from source control, logs, clipboard history, terminals and browser state. Do not log loaded values.
