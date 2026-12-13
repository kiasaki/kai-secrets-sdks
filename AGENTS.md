# kai secrets SDKs

The public Go and Ruby clients for kai secrets (`https://secrets.kai.cafe`) and the
`protocol` package both implement. The repository was `myst-sdks` until December
2026; the README lists the names that deliberately did not move.

- This directory is `sdks/secrets/` in the `kaicafe/kai` monorepo; the public
  `kiasaki/kai-secrets-sdks` is a one-way mirror of it. Never edit or push to the
  mirror. A push to the monorepo's `main` publishes this directory's split
  history to the mirror's `main`; a release is a monorepo tag
  `sdks/secrets/vX.Y.Z`, published to the mirror as `vX.Y.Z`.
- `protocol/` is the wire format: AES-256-GCM snapshots, DSN parsing, and the AAD
  `myst:v1:{application}:{environment}:{revision}`. It is the only Go copy: the
  kai secrets server (`secrets/` in the monorepo) imports it too. `sdk/go` uses
  it and `sdk/ruby` mirrors it; both verify `protocol/testdata/snapshot.json` and
  read the shared flag vectors in `protocol/testdata/flag-vectors.json`, so a
  protocol change lands in `protocol`, the Ruby SDK and the server together.
- Every service's `go.mod` replaces the module with `../sdks/secrets`, so an SDK
  change and its consumers' changes land in one commit, with no tag-and-bump step.
- `make test-ci` runs gofmt, vet, the Go suites and the Ruby suites;
  `make test-race` runs the Go suites with `-race`; `make test` runs both. CI
  (`.github/workflows/sdk-secrets.yml` at the monorepo root) runs `make test-ci`,
  then `gem build`, and `make test-race` weekly.
- Changes land on the monorepo's `main` by fast-forward; never force-push or
  rewrite it, and never move a tag.
- The module path is `github.com/kiasaki/kai-secrets-sdks`. A change to it is a
  breaking release: bump the minor version at 0.x and update every consumer's
  import in the same commit.
- The endpoint default is `protocol.DefaultAPIURL`; `KAI_SECRETS_API_URL`
  overrides it at startup, and `ErrRetiredAPIURL` (Go) and
  `Myst::RetiredEndpointError` (Ruby) refuse the retired `myst.kiasaki.com` host at
  construction.
- Do not rename the `myst:` names: the `myst:v1:` AAD is inside stored
  ciphertext, and `MYST_DSN`, the `myst` package, the `myst-config` gem, the
  `mystsecrets` bucket and the cache directory are published artifacts.
- Neither SDK logs, and neither may: DSNs, keys and fetched values stay out of
  errors, logs and the cache.
