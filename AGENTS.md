# kai secrets SDKs

The public Go and Ruby clients for kai secrets (`https://secrets.kai.cafe`) and the
`protocol` package both implement. The repository was `myst-sdks` until December
2026; the README lists the names that deliberately did not move.

- `protocol/` is the wire format: AES-256-GCM snapshots, DSN parsing, and the AAD
  `myst:v1:{application}:{environment}:{revision}`. `sdk/go` and `sdk/ruby` mirror
  each other, and both verify `protocol/testdata/snapshot.json` and read the
  shared flag vectors in `protocol/testdata/flag-vectors.json`, so a protocol
  change lands in the three of them together.
- `make test` runs gofmt, vet, the Go suites with `-race` and the Ruby suite. CI
  (`.github/workflows/check.yml`) runs the same, then `gem build`.
- The module path is `github.com/kiasaki/kai-secrets-sdks`. A change to it is a
  breaking release: bump the minor version at 0.x and update every consumer's
  import in the same wave.
- The endpoint default is `protocol.DefaultAPIURL`; `KAI_SECRETS_API_URL`
  overrides it at startup, and `ErrRetiredAPIURL` (Go) and
  `Myst::RetiredEndpointError` (Ruby) refuse the retired `myst.kiasaki.com` host at
  construction.
- Do not rename the `myst:` names: the `myst:v1:` AAD is inside stored
  ciphertext, and `MYST_DSN`, the `myst` package, the `myst-config` gem, the
  `mystsecrets` bucket and the cache directory are published artifacts.
- Neither SDK logs, and neither may: DSNs, keys and fetched values stay out of
  errors, logs and the cache.
