# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - Unreleased

A rewrite. See the [migration guide](guides/migrating-from-1x.md) for how each
1.x module and option maps to 2.0.

### BREAKING CHANGES

- `JokenJwks.DefaultStrategyTemplate`, `JokenJwks.SignerMatchStrategy`,
  `JokenJwks.HttpFetcher` and the 1.x ETS cache are removed. A JWKS is now a
  `JokenJwks.Source` process that you start in your supervision tree, and the
  hook takes `sources:` (or `resolver:`) instead of `strategy:`.
- There is no default HTTP client, and `tesla` is no longer a required
  dependency. A source needs either `fetch:` (a function of your own) or
  `http: {adapter, opts}` with `JokenJwks.HTTP.Req` or `JokenJwks.HTTP.Tesla`,
  whose client you add to your own dependencies.
- The strategy options `jwks_url`, `time_interval`, `first_fetch_sync`,
  `explicit_alg`, `should_start`, `http_adapter`, `http_middlewares`,
  `http_max_retries_per_fetch` and `http_delay_per_retry`, the `init_opts/1`
  callback and `config :joken_jwks, MyStrategy` are gone.
- The signing algorithm comes from the token's `alg` header, checked against
  the key, instead of from the key's `alg` or `explicit_alg`. Keys without an
  `alg` are used. Restrict algorithms with the hook's `allowed_algs:`.
- Resolution errors are renamed: `:kid_does_not_match` is now
  `:no_matching_key` and `:no_signers_fetched` is now `:jwks_not_ready`. Tokens
  without a `kid` are no longer rejected with `:no_kid_in_token_header`.
- The telemetry events are replaced: `[:joken_jwks, :default_strategy, ...]`
  and `[:joken_jwks, :http_fetcher, ...]` become `[:joken_jwks, :source, ...]`
  and `[:joken_jwks, :http, :request, ...]`, with different metadata.
- Requires `telemetry ~> 1.1` and `jose >= 1.11.12`. If your project depends
  on `tesla`, it must be 1.18.3 or later; on `req`, 0.5, 0.6 or 0.7.
- No longer depends on hackney, and has no default Tesla adapter: name one
  with `tesla_adapter:` or `config :tesla, adapter: ...`.

### Added

- `JokenJwks.Source`: one process per JWKS, with its ETS table owned by the
  process, so a restarted source never collides with its old table. Lookups
  read ETS without calling the process.
- Periodic refresh (`:refresh_interval`), refresh from `Cache-Control`
  headers (`:min_refresh_interval`), exponential backoff with jitter after a
  failure (`:failure_retry_interval`), key expiry (`:max_age`), a cooldown for
  refreshes triggered by unknown kids (`:unknown_kid_cooldown`) and a fetch
  timeout (`:fetch_timeout`).
- A lookup of an unknown kid waits for the refresh it triggers, so a token
  signed with a newly published key verifies on its first attempt.
- `JokenJwks.Source.refresh/2` for manual refreshes. Concurrent refreshes,
  manual or triggered, join the one in flight.
- `JokenJwks.Source.status/1` and `ready?/1`, and `initial_fetch: :sync` to
  wait for the first fetch in `start_link/1`.
- Tokens without a `kid` (`kidless: :single` or `:any`), and several keys
  sharing a `kid`, told apart by key type and algorithm.
- Several sources per hook, and sources started at runtime under any
  GenServer name, including `{:via, Registry, ...}`.
- `JokenJwks.HTTP`, a behaviour for HTTP adapters, with adapters for Req and
  Tesla.
- `JokenJwks.Resolver`, a behaviour for choosing the signer yourself, and
  `JokenJwks.DefaultResolver`.
- X.509 certificate checks of `x5c`, `x5t` and `x5t#S256`: the
  `:thumbprint` and `{:chain, trust_anchors: ...}` policies.
- Telemetry events for refreshes, status changes, lookups, skipped
  refreshes, HTTP requests and rejected certificates.
- Guides: sources, HTTP adapters, resolution and certificates, testing,
  telemetry, migration from 1.x and compatibility.

## [1.8.0] - 2026-08-28

### BREAKING CHANGES

- Minimum version of Elixir & Erlang are raised to 1.16 and OTP26

### Changed

- Allow updating hackney 4.x (thanks @andreasknoepfle)
- Update to Joken 2.7.0

## [1.7.0] - 2025-01-19

- All the changes in the 1.7 RCs!
- CI housekeeping (thanks @kianmeng)

## [1.7.0-rc.1]

- fix: `:first_fetch_sync` default is `false`

## [1.7.0-rc.0]

### BREAKING CHANGES

- No more custom logging (use Logger facilities)

If you need to disable specific logging from the library, you can use default `Logger` facilities like `Logger.put_application_level/2` (which accepts `:none`) and so on. There is no need to use custom logging here anymore.

- No more custom telemetry (use Teslas built-in)

Tesla has its own middleware for telemetry events. We should just use that :) 

- Different process strategy (thanks @lovebes)


## [1.6.0] - 2021-10-26

This release brings a more resilient parsing of JWK sets. If the provider has encryption keys along with signing keys, we skip them.

Also, since JWS specification has some algorithms that are not natively available to all installations (Edwards curves for example) we also skip those. This aims to avoid a server not loading other keys if one is not supported.

### Changed

- Update Hackney spec to include 1.18 versions (thanks to @J3RN)
- Add patch level to 1.18 spec (thanks to @J3RN)
- More resilient parsing of JWKs (#28)

## [1.5.0] - 2020-12-23

### Changed

- Use hackney v1.17.4
- Documentation re-organization (#22 thanks to @kianmeng)
- Conditional telemetry version (#23 thanks to @J3RN)

## [1.4.0] - 2020-09-27

### Changed

- (Emil Bostijancic) upgrades hackney dependency to 1.16.0 (#17)
- Updated deps

### Fixed

- (@seancribbs) Address unmatched return warnings from Dialyzer (#16)

## [1.3.1] - 2020-03-02

### Fixed

- (@duzzifelipe) #13 fix: change fetch signers spec

## [1.3.0] - 2020-03-02

### Added

- (@duzzifelipe) #12 feat: telemetry middleware for tesla

## [1.2.0] - 2019-11-08

### Added

- (René Mygind Andersen) #7 Adds support for parsing JWKS returned with content-type 'applicat…

### Changed

- (@ltj) Use hackney v1.15.2

## [1.1.0] - 2019-03-05

### Added

- Options for explicitly telling which algorithm will use for the parsed signers;
- HTTP options for retry and adapter;
- Integration tests for Google and Microsoft JWKS endpoints.

### Fixed

- Fixed docs about how to use DefaultStrategyTemplate and Fixed spelling (#4 thanks to @bforchhammer)

## [1.0.0] - 2019-01-02

### Added

- First version of the library with a default time window strategy for refetching signers.

