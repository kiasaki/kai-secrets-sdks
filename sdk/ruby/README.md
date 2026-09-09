# Myst Ruby SDK

Ruby 3.2+ with OpenSSL. Runtime uses Ruby's standard libraries and the `base64` gem (no longer a default gem in Ruby 3.4); no Rails dependency. The gem is not published yet.

```ruby
# Gemfile
gem "myst-config", git: "https://github.com/kiasaki/myst-sdks", glob: "sdk/ruby/*.gemspec"
```

For local SDK development: `gem "myst-config", path: "/path/to/myst-sdks/sdk/ruby"`.

In Myst, click **Connect → Copy DSN** for an application/environment, then store the copied string as `MYST_DSN`:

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

- API: `https://myst.kiasaki.com/api/v1/applications/{app}/environments/{env}`
- Backup: `https://mystsecrets.s3.us-east-1.amazonaws.com/applications/{app}/{env}.json`

No AWS credentials, endpoint setup, or API discovery is needed for normal use. The DSN selects the exact environment: use the Local Development DSN for local values, or the Production DSN for production values. No environment-variable override or cross-environment fallback occurs.

## Optional configuration

For local/self-hosted Myst, override **base** URLs in code:

```ruby
client = Myst::Client.new(
  dsn: ENV.fetch("MYST_DSN"),
  api_url: "http://127.0.0.1:3000", # Defaults to https://myst.kiasaki.com
  backup_url: "https://your-bucket.example", # Defaults to the mystsecrets bucket
  cache_dir: "/var/cache/my-app/myst", # Otherwise XDG_CACHE_HOME or ~/.cache/myst
  ttl: 60, max_stale: 86_400, timeout: 3 # seconds
)
```

The SDK appends the application/environment paths. URLs require HTTPS except on loopback; query parameters, credentials, fragments, and redirects are rejected. `from_env` reads no endpoint overrides or separate app/environment/key variables.

- `load` uses the memory TTL; `load(refresh: true)` bypasses it but retains fallback.
- `inject!(overwrite: false)` explicitly populates `ENV` at boot. It preserves existing variables unless requested otherwise and does not unset deleted entries. Do not inject during concurrent execution.
- `disable_disk: true` prevents disk I/O. Disk failures otherwise never prevent successful network/memory loads. Cache files contain encrypted snapshots only, with atomic 0600 writes.
- Positive `max_stale` must be at least `ttl`; fallback does not reset last-fetch time.
- `source` is `:api`, `:backup`, `:memory`, or `:disk`. Each result contains a new map, isolated from caller mutation.
- One client serializes concurrent loads; use one instance per application/environment. Observe `source`, `revision`, and `fetched_at`, not secret values or DSNs.

API → S3 → validated local cache failover never changes environments. No valid source raises `Myst::Error`; do not boot with invented defaults for required secrets. Errors never echo the DSN or fetched response bodies.

See [protocol](../../docs/protocol.md). Run tests from the repo root with `bundle exec ruby sdk/ruby/test/client_test.rb` (Minitest is development-only).
