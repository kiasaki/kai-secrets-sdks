# kai secrets Ruby SDK

Ruby 3.2+ with OpenSSL. Runtime uses Ruby's standard libraries and the `base64` gem (no longer a default gem in Ruby 3.4); no Rails dependency. The gem is not published yet.

```ruby
# Gemfile
gem "myst-config", git: "https://github.com/kiasaki/kai-secrets-sdks", glob: "sdk/ruby/*.gemspec"
```

For local SDK development: `gem "myst-config", path: "/path/to/kai/sdks/secrets/sdk/ruby"` (a checkout of the Kai monorepo, where the source lives).

In kai secrets, click **Connect → Copy DSN** for an application/environment, then store the copied string as `MYST_DSN`:

```text
APPLICATION_ID:ENVIRONMENT:BASE64_KEY
```

```ruby
require "myst"
client = Myst::Client.from_env # Reads only MYST_DSN.
config = client.load
config.values.fetch("DATABASE_URL")
```

Or pass the string explicitly: `Myst::Client.new(dsn: dsn)`. It is the only required field. The SDK splits it on `:`, validates the three fields, and keeps the DSN/key out of HTTP requests and disk caches.

## Built-in endpoints

- API: `https://secrets.kai.cafe/api/v1/applications/{app}/environments/{env}`
- Backup: `https://mystsecrets.s3.us-east-1.amazonaws.com/applications/{app}/{env}.json`

No AWS credentials, endpoint setup, or API discovery is needed for normal use. The DSN selects the exact environment: use the Local Development DSN for local values, or the Production DSN for production values. No cross-environment fallback occurs.

`KAI_SECRETS_API_URL` sets the API base URL at startup, so an application can point at another instance without a code change; `api_url:` in the constructor wins over it. `https://myst.kiasaki.com` is retired: a client built with it raises `Myst::RetiredEndpointError`, naming `https://secrets.kai.cafe` and `KAI_SECRETS_API_URL`, instead of failing later as a network error.

## Optional configuration

For a local or self-hosted kai secrets instance, override the **base** URLs in code:

```ruby
client = Myst::Client.new(
  dsn: ENV.fetch("MYST_DSN"),
  api_url: "http://127.0.0.1:3000", # Defaults to KAI_SECRETS_API_URL, then https://secrets.kai.cafe
  backup_url: "https://your-bucket.example", # Defaults to the mystsecrets bucket
  cache_dir: "/var/cache/my-app/myst", # Otherwise XDG_CACHE_HOME or ~/.cache/myst (name kept)
  ttl: 60, max_stale: 86_400, timeout: 3 # seconds
)
```

The SDK appends the application/environment paths. URLs require HTTPS except on loopback; query parameters, credentials, fragments, and redirects are rejected. `from_env` reads `MYST_DSN` and `KAI_SECRETS_API_URL`, and no separate app/environment/key variables.

- `load` uses the memory TTL; `load(refresh: true)` bypasses it but retains fallback.
- `inject!(overwrite: false)` explicitly populates `ENV` at boot. It preserves existing variables unless requested otherwise and does not unset deleted entries. Do not inject during concurrent execution.
- `disable_disk: true` prevents disk I/O. Disk failures otherwise never prevent successful network/memory loads. Cache files contain encrypted snapshots only, with atomic 0600 writes.
- Positive `max_stale` must be at least `ttl`; fallback does not reset last-fetch time.
- `source` is `:api`, `:backup`, `:memory`, or `:disk`. Each result contains a new map, isolated from caller mutation.
- One client serializes concurrent loads; use one instance per application/environment. Observe `source`, `revision`, and `fetched_at`, not secret values or DSNs.

API → S3 → validated local cache failover never changes environments. No valid source raises `Myst::Error`; do not boot with invented defaults for required secrets. Errors never echo the DSN or fetched response bodies.


## Feature flags

Feature flags are the environment's rollout rules, plaintext and evaluated in
this SDK from a snapshot held in memory. They come from three endpoints under
the environment path the DSN already names:

```text
GET  {api}/api/v1/applications/{app}/environments/{env}/flags
GET  {api}/api/v1/applications/{app}/environments/{env}/flags/stream   (WebSocket)
POST {api}/api/v1/applications/{app}/environments/{env}/flag-metrics
```

All three take `Authorization: Bearer fl1_…`, a token derived from the DSN key
(`Myst::Flags.token(app, env, key)`), so the key itself never travels:

```ruby
require "myst"

flags = Myst::Flags.new(dsn: ENV.fetch("MYST_DSN"))
at_exit { flags.close }

if flags.enabled?("checkout-v2", current_user.id) # no I/O: a lookup and one SHA-256
  # new checkout
end
```

`enabled?(key, subject = "")` is the whole read path. `subject` is any stable id
the application chooses (a user, tenant or device id — never an email or a
name); the empty subject is legal and buckets as the empty string. A key the
snapshot does not carry answers `fallback:` (`false` unless set).
`Myst::Flags.bucket(key, subject)` and `Myst::Flags.evaluate(flag, subject)` are
the two pieces the evaluation is made of, exposed the way `protocol/flags.go`
exposes them.

An unreachable service never stops startup: construction gives up after
`timeout:` and every key answers the fallback, so the application runs and the
stream retries behind it. While the stream is down the last snapshot keeps
serving indefinitely — stale beats failed.

Updates arrive on the WebSocket, in the standard library only: `socket`,
`openssl`, `digest` and `base64`, no `websocket`, `eventmachine` or `faye` gem.
Each connection sends the whole snapshot, the first message of a connection
wins whatever its version, and later ones apply only when the version is
greater. A dropped stream refetches over HTTP before it reopens, and the wait
between attempts starts at `reconnect_min:` and doubles to `reconnect_max:`.

```ruby
flags = Myst::Flags.new(
  dsn: ENV.fetch("MYST_DSN"),
  api_url: "http://127.0.0.1:3000", # Defaults to KAI_SECRETS_API_URL, then https://secrets.kai.cafe
  fallback: false,                  # Answer for a key the snapshot does not carry
  timeout: 2,                       # Snapshot fetch, construction and each reconnect, in seconds
  reconnect_min: 0.5, reconnect_max: 30,
  flush_interval: 30,               # Metrics
  disable_metrics: false
)
```

Evaluation counts are kept locally per flag and outcome, and posted every
`flush_interval:` and once more by `close` as
`{"day": "YYYY-MM-DD", "counts": [{"key": …, "true": …, "false": …, "missing": …}]}`,
where `missing` counts calls for keys the snapshot did not carry and `day` is the
UTC date at flush time. A failed flush is dropped silently, never retried. The
buffer holds 512 distinct entries and a batch is trimmed to 500.

`close` stops both threads and flushes once; it is safe to call twice, and
`enabled?` keeps answering from the last snapshot afterwards. `version` is the
snapshot generation currently serving, `0` before the first one arrives.

The bucketing and token vectors live in
[`protocol/testdata/flag-vectors.json`](../../protocol/testdata/flag-vectors.json),
which the Go and Ruby tests both read, so the two SDKs cannot drift apart
quietly.

See [protocol](../../docs/protocol.md). Run tests from the repo root with `bundle exec ruby sdk/ruby/test/client_test.rb` and `bundle exec ruby sdk/ruby/test/flags_test.rb` (Minitest is development-only).
