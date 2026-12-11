# kai secrets Go SDK

```sh
go get github.com/kiasaki/kai-secrets-sdks/sdk/go
```

In kai secrets, click **Connect → Copy DSN** for an application/environment. Save the string as `MYST_DSN` in your runtime's secret manager:

```text
APPLICATION_ID:ENVIRONMENT:BASE64_KEY
```

```go
import myst "github.com/kiasaki/kai-secrets-sdks/sdk/go" // package myst, unchanged by the rename

client, err := myst.FromEnv() // Reads only MYST_DSN.
if err != nil { return err }
result, err := client.Load(ctx)
if err != nil { return err }
databaseURL := result.Values["DATABASE_URL"]
_ = databaseURL
```

Or pass the DSN explicitly: `myst.New(myst.Config{DSN: dsn})`. It is the only required field. The SDK splits it on `:` and validates all three fields. The DSN itself and its key are never transmitted or saved in the disk cache.

## Built-in endpoints

- API: `https://secrets.kai.cafe/api/v1/applications/{app}/environments/{env}`
- Backup: `https://mystsecrets.s3.us-east-1.amazonaws.com/applications/{app}/{env}.json`

No AWS credentials, endpoint configuration, or API discovery is needed in a normal client. The environment always comes from the DSN; copy the Local Development DSN for local values or the Production DSN for production values. There is no cross-environment fallback.

## Changing the API endpoint without a rebuild

`KAI_SECRETS_API_URL` sets the API base URL at startup. `Config.APIURL` wins over it, and the hosted default is used when neither is set:

```go
// KAI_SECRETS_API_URL=https://secrets.internal.example
client, err := myst.New(myst.Config{DSN: os.Getenv("MYST_DSN")})
```

The variable holds a base URL, so it goes through the same validation as `Config.APIURL`: HTTPS unless the host is loopback, and no credentials, query or fragment.

`https://myst.kiasaki.com` is retired. `New` returns `myst.ErrRetiredAPIURL`, whose message names `https://secrets.kai.cafe` and `KAI_SECRETS_API_URL`, for a pinned `Config.APIURL` or environment variable on that host. Check it with `errors.Is`.

## Optional configuration

For a local or self-hosted kai secrets instance, explicitly override the **base** URLs in code (or set `KAI_SECRETS_API_URL` for the API alone):

```go
client, err := myst.New(myst.Config{
    DSN:        os.Getenv("MYST_DSN"),
    APIURL:     "http://127.0.0.1:3000", // Defaults to KAI_SECRETS_API_URL, then https://secrets.kai.cafe
    BackupURL:  "https://your-bucket.example", // Defaults to the mystsecrets bucket
    CacheDir:   "/var/cache/my-app/myst", // Otherwise OS user cache / myst (name kept through the rename)
    TTL:        time.Minute,
    MaxStale:   24 * time.Hour,
    Timeout:    3 * time.Second,
})
```

Both URLs are bases; the SDK appends the application/environment path. HTTPS is required except on loopback. URL credentials, query parameters, fragments, and redirects are refused. `FromEnv` reads `MYST_DSN` and `KAI_SECRETS_API_URL`, and no separate app/environment/key variables.

- `Load(ctx)` uses the memory TTL. `Refresh(ctx)` attempts remote retrieval immediately while preserving fallback.
- `Inject(ctx, overwrite)` explicitly populates the process environment. Call at boot before goroutines. Existing variables are retained unless `overwrite` is true; deleted entries are not unset.
- `DisableDisk: true` forbids disk I/O. Disk failures otherwise remain best-effort.
- Zero durations select defaults. Positive `MaxStale` must be at least `TTL`; local fallback does not reset last-fetch time.
- A shared client serializes concurrent loads. Use one instance per application/environment.
- `result.Values` is a new map, isolated from caller mutation. Observe `Source`, `Revision`, and `FetchedAt` without logging values or DSNs.

Default failure order: API, backup, last valid memory/disk cache. Invalid or oversized responses cannot poison the cache. No valid source returns `ErrUnavailable`, never an invented empty configuration. Context cancellation and per-source timeouts are honored.

Requires Go 1.26.1+. The SDK and its shared `protocol` package use only the standard library. See [protocol](../../docs/protocol.md) for encryption, freshness, and offline-revocation boundaries.
