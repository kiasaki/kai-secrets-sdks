# kai secrets SDKs

Go and Ruby clients for [kai secrets](https://secrets.kai.cafe), an encrypted application secrets and configuration manager.

The service and these SDKs were called Myst until December 2026. The repository and the Go module path moved with the rename; a short list of names stayed, because a stored secret depends on them. See [what did not move](#what-did-not-move).

This repository contains only the SDKs, their shared snapshot protocol, documentation, and tests. No server code or runtime credentials are included. It is a mirror: the source lives in `sdks/secrets/` of the Kai monorepo, which publishes every change on its `main` here and tags a release `vX.Y.Z` here when it tags `sdks/secrets/vX.Y.Z`. Do not open changes against this repository.

## Go

Requires Go 1.26.1+; no third-party dependencies.

```sh
go get github.com/kiasaki/kai-secrets-sdks/sdk/go
```

```go
import myst "github.com/kiasaki/kai-secrets-sdks/sdk/go"

client, err := myst.FromEnv()
if err != nil { return err }
result, err := client.Load(ctx)
if err != nil { return err }
databaseURL := result.Values["DATABASE_URL"]
_ = databaseURL
```

The package is still named `myst`, and so is the import alias, so the rename is an import path and nothing else. [Go SDK documentation](sdk/go/README.md)

## Ruby

Requires Ruby 3.2+ with OpenSSL; no Rails dependency. Install from GitHub (the gem is not published to RubyGems):

```ruby
# Gemfile
gem "myst-config", git: "https://github.com/kiasaki/kai-secrets-sdks", glob: "sdk/ruby/*.gemspec"
```

```ruby
require "myst"

client = Myst::Client.from_env
config = client.load
database_url = config.values.fetch("DATABASE_URL")
```

[Ruby SDK documentation](sdk/ruby/README.md)

## Configuration and security

Copy an application/environment DSN from kai secrets' **Connect** page and store it as `MYST_DSN` in your runtime's secret manager:

```text
APPLICATION_ID:ENVIRONMENT:BASE64_KEY
```

Both clients retrieve encrypted snapshots from the hosted API, then S3, then a validated local cache. The DSN's key is used only for local decryption; it is never transmitted or saved in the cache. Endpoint overrides for self-hosting are documented in each SDK's README.

Defaults: a one-minute memory TTL, three-second timeout per source, and a 24-hour maximum offline cache age. Environment injection is explicit and intended for boot, before starting threads or goroutines. Without a valid source, loading returns an error.

See the [wire protocol and security boundaries](docs/protocol.md). The checked-in fixture contains a **public test key**, never a production credential.

## Endpoints

The API base URL defaults to `https://secrets.kai.cafe`. An application that must reach a different kai secrets instance sets `KAI_SECRETS_API_URL` in its runtime environment (the Go SDK also accepts `Config.APIURL`, which wins over the variable; the Ruby SDK accepts `api_url:`). The base URL needs no rebuild, and the backup bucket is unchanged.

`https://myst.kiasaki.com` is retired. A client built with it refuses at construction, with a Go `myst.ErrRetiredAPIURL` or a Ruby `Myst::RetiredEndpointError` naming the replacement, rather than failing later as a network error.

## What did not move

These names are part of a published artifact or of stored ciphertext, so the rename left them alone:

- The AES-GCM associated data `myst:v1:{application}:{environment}:{revision}`. It is sealed into every stored snapshot; renaming it makes existing secrets unreadable.
- `MYST_DSN`, the variable every consuming application already stores in its own secret manager.
- The Go package name `myst` and the `myst:` error prefixes.
- The Ruby gem `myst-config` and the `Myst` module, which are published client artifacts.
- The backup bucket `mystsecrets.s3.us-east-1.amazonaws.com`.
- The disk cache directory `myst` under the OS cache directory.

## Development

```sh
bundle install
make test
```

Tests run locally without a kai secrets server, PostgreSQL, AWS credentials, or production DSNs. Both SDKs verify the same encrypted fixture.

## Migrating from `myst-sdks` v0.1.0

v0.2.0 changes the module path and the default endpoint, so it is not a patch release:

```sh
go get github.com/kiasaki/kai-secrets-sdks/sdk/go@v0.2.0
```

Then replace `github.com/kiasaki/myst-sdks` with `github.com/kiasaki/kai-secrets-sdks` in the imports. Callers that pass `APIURL: "https://myst.kiasaki.com"` must drop the override (the new default is the same service) or point at their own instance.
