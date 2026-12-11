# kai secrets Ruby SDK

Ruby 3.2+ with OpenSSL. Runtime uses Ruby's standard libraries and the `base64` gem (no longer a default gem in Ruby 3.4); no Rails dependency. The gem is not published yet.

```ruby
# Gemfile
gem "myst-config", git: "https://github.com/kiasaki/kai-secrets-sdks", glob: "sdk/ruby/*.gemspec"
```

For local SDK development: `gem "myst-config", path: "/path/to/kai-secrets-sdks/sdk/ruby"`.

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

See [protocol](../../docs/protocol.md). Run tests from the repo root with `bundle exec ruby sdk/ruby/test/client_test.rb` (Minitest is development-only).
