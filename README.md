# Myst SDKs

Go and Ruby clients for [Myst](https://myst.kiasaki.com), an encrypted application secrets and configuration manager.

This repository contains only the SDKs, their shared snapshot protocol, documentation, and tests. No server code or runtime credentials are included.

## Go

Requires Go 1.26.1+; no third-party dependencies.

```sh
go get github.com/kiasaki/myst-sdks/sdk/go
```

```go
import myst "github.com/kiasaki/myst-sdks/sdk/go"

client, err := myst.FromEnv()
if err != nil { return err }
result, err := client.Load(ctx)
if err != nil { return err }
databaseURL := result.Values["DATABASE_URL"]
_ = databaseURL
```

[Go SDK documentation](sdk/go/README.md)

## Ruby

Requires Ruby 3.2+ with OpenSSL; no Rails dependency. Install from GitHub (the gem is not published to RubyGems):

```ruby
# Gemfile
gem "myst-config", git: "https://github.com/kiasaki/myst-sdks", glob: "sdk/ruby/*.gemspec"
```

```ruby
require "myst"

client = Myst::Client.from_env
config = client.load
database_url = config.values.fetch("DATABASE_URL")
```

[Ruby SDK documentation](sdk/ruby/README.md)

## Configuration and security

Copy an application/environment DSN from Myst's **Connect** page and store it as `MYST_DSN` in your runtime's secret manager:

```text
APPLICATION_ID:ENVIRONMENT:BASE64_KEY
```

Both clients retrieve encrypted snapshots from the hosted API, then S3, then a validated local cache. The DSN's key is used only for local decryption; it is never transmitted or saved in the cache. Endpoint overrides for self-hosting are documented in each SDK's README.

Defaults: a one-minute memory TTL, three-second timeout per source, and a 24-hour maximum offline cache age. Environment injection is explicit and intended for boot, before starting threads or goroutines. Without a valid source, loading returns an error.

See the [wire protocol and security boundaries](docs/protocol.md). The checked-in fixture contains a **public test key**, never a production credential.

## Development

```sh
bundle install
make test
```

Tests run locally without a Myst server, PostgreSQL, AWS credentials, or production DSNs. Both SDKs verify the same encrypted fixture.
