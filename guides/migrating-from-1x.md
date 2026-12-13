# Migrating from 1.x

Version 2.0 is a rewrite. The strategy modules of 1.x are gone: a JWKS is now
a `JokenJwks.Source` process that you start with options, and the hook names
sources instead of a strategy. This guide maps every 1.x module, option and
event to its 2.0 equivalent.

## A typical strategy, before and after

In 1.x, you defined a strategy module, started it, and named it in the hook:

```elixir
# 1.x
defmodule MyApp.Strategy do
  use JokenJwks.DefaultStrategyTemplate

  def init_opts(opts) do
    Keyword.merge(opts, jwks_url: System.fetch_env!("JWKS_URL"))
  end
end

children = [
  {MyApp.Strategy, time_interval: 60_000, first_fetch_sync: true, explicit_alg: "RS256"}
]

defmodule MyApp.Token do
  use Joken.Config

  add_hook(JokenJwks, strategy: MyApp.Strategy)
end
```

In 2.0 there is no module to define. Start a source with the URL and an HTTP
adapter, and name it in the hook:

```elixir
# 2.0
children = [
  {JokenJwks.Source,
   name: MyApp.Keys,
   http:
     {JokenJwks.HTTP.Tesla,
      url: System.fetch_env!("JWKS_URL"), tesla_adapter: Tesla.Adapter.Hackney},
   initial_fetch: :sync}
]

defmodule MyApp.Token do
  use Joken.Config

  add_hook(JokenJwks, sources: MyApp.Keys, allowed_algs: ["RS256"])
end
```

`MyApp.Token` is otherwise unchanged, and so are the calls to
`MyApp.Token.verify_and_validate/1`. Build the `children` list where you
start your application's supervisor, so that `System.fetch_env!/1` runs at
runtime as `init_opts/1` did.

## Dependencies

In 1.x, Tesla was a required dependency, and the Tesla adapter was
`http_adapter:`, else a configured one, else `Tesla.Adapter.Hackney`. In 2.0
Tesla is optional, and there is no default HTTP client or Tesla adapter. To
keep using Tesla, add it to your own dependencies with the client your
adapter needs:

```elixir
{:tesla, "~> 1.18"},
{:hackney, "~> 1.21"}
```

and name the adapter, either per source with `tesla_adapter:` as in the
examples here, or for every Tesla client in your application:

```elixir
config :tesla, adapter: Tesla.Adapter.Hackney
```

or switch to `JokenJwks.HTTP.Req` and `{:req, "~> 0.7"}`. See
[HTTP adapters](http-adapters.md) and [Compatibility](compatibility.md).

## Modules

| 1.x | 2.0 |
| --- | --- |
| `use JokenJwks.DefaultStrategyTemplate` | `{JokenJwks.Source, opts}` in your supervision tree. No module of your own. |
| `init_opts/1` callback | Build the options where you build the child list, at runtime. A `fetch:` function can also read configuration on every fetch. |
| `JokenJwks.SignerMatchStrategy` and `match_signer_for_kid/2` | `JokenJwks.Resolver` and `resolve/2`, passed as `resolver: {module, opts}`. A resolver receives the whole protected header, not only the `kid`, and may return several candidate signers. |
| `JokenJwks.HttpFetcher` and `fetch_signers/2` | `JokenJwks.HTTP.Fetcher`, which returns the decoded document rather than signers, and the `JokenJwks.HTTP` adapter behaviour. |
| `DefaultStrategyTemplate.fetch_signers/3` (for debugging) | `JokenJwks.Source.refresh/2`, `lookup/3` and `status/1`. |
| `JokenJwks.DefaultStrategyTemplate.EtsCache` | Internal to each source. The table is owned by the source process and dies with it. |
| Hook option `strategy:` | `sources:` (one name or a list) or `resolver:`. |

## Options

| 1.x | 2.0 |
| --- | --- |
| `config :joken_jwks, MyStrategy, ...` | Gone. Pass the options in the child spec; read them from your own application's configuration if you like. |
| `jwks_url` | `http: {adapter, url: url}`. |
| `time_interval` (default 1 minute) | `:unknown_kid_cooldown` (default 5 minutes) and `:refresh_interval` (default 1 hour). See below. |
| `first_fetch_sync: true` | `initial_fetch: :sync`. The default is still asynchronous. |
| `should_start: false` | Gone. In tests, start the source with a `fetch:` function that returns a fixed document; see [Testing](testing.md). |
| `explicit_alg` | Gone. The algorithm comes from the token's `alg` header and must fit the key. Keys without an `alg` are used. To accept only some algorithms, use the hook's `allowed_algs:`. |
| `http_adapter` | `tesla_adapter:` in the options of `JokenJwks.HTTP.Tesla`. |
| `config :tesla, JokenJwks.HttpFetcher, adapter: ...` | Gone. `config :tesla, adapter: ...` is still honoured, or pass `tesla_adapter:`. |
| `http_middlewares` | `middleware:` in the options of `JokenJwks.HTTP.Tesla`. Do not add `Tesla.Middleware.JSON`; the fetcher decodes the body. |
| `http_max_retries_per_fetch`, `http_delay_per_retry` | Gone. A fetch is not retried in place: a failed refresh is retried by the source with exponential backoff from `:failure_retry_interval` (default 10 seconds), capped at `:refresh_interval`. To retry within a fetch as well, add `Tesla.Middleware.Retry` to `middleware:` or set Req's `retry:` in `req_options:`. |
| `log_level`, `telemetry_prefix` (removed in 1.7) | Still gone. Failures are logged at the warning level; filter them with `Logger.put_module_level/2`. Event names are fixed. |

### `time_interval`, refreshes and `max_age`

In 1.x, `time_interval` was how often the strategy checked whether a token
with an unknown `kid` had arrived (or the last fetch had failed), and only
then did it fetch. Keys were never refreshed otherwise, and the token with
the unknown `kid` was rejected with `:kid_does_not_match` before the fetch.

In 2.0:

  * a lookup of an unknown `kid` triggers a refresh at once, waits for it and
    reads again, so a token signed with a newly published key verifies on its
    first attempt. `:unknown_kid_cooldown` limits how often that happens;
    set it to 60 seconds to keep the 1.x rate;
  * keys are also refreshed every `:refresh_interval`, or sooner when the
    response's `Cache-Control` header says so (no sooner than
    `:min_refresh_interval`);
  * keys are discarded `:max_age` (default 24 hours) after the last
    successful refresh, and the source becomes `:unready`. 1.x kept the last
    keys forever.

`:max_age` must be greater than `:refresh_interval`, or the source fails to
start. A `:refresh_interval` above 24 hours therefore needs `:max_age`
raised with it, or set to `:infinity` for the 1.x behaviour:

```elixir
{JokenJwks.Source,
 name: MyApp.Keys,
 http: {JokenJwks.HTTP.Tesla, url: url, tesla_adapter: Tesla.Adapter.Hackney},
 refresh_interval: :timer.hours(48),
 max_age: :timer.hours(72)}
```

## Behaviour changes

  * **Tokens without a `kid`.** 1.x rejected them with
    `:no_kid_in_token_header`. 2.0 resolves them when exactly one key fits
    (`kidless: :single`, the default), or tries each fitting key with
    `kidless: :any`.
  * **Keys without a `kid` or an `alg`.** In 1.x, one key without a `kid`,
    or without an `alg` when `explicit_alg` was not set, failed the whole
    fetch. 2.0 keeps such keys. Keys it cannot use (encryption keys,
    symmetric keys, unsupported curves or algorithms) are skipped without
    affecting the others; see `JokenJwks.KeySet` for the rules.
  * **Keys sharing a `kid`.** 1.x kept the last key for each `kid`. 2.0
    keeps them all and tells them apart by key type and algorithm.
  * **Errors.** `:kid_does_not_match` is now `:no_matching_key`, and
    `:no_signers_fetched` is now `:jwks_not_ready`. The new errors are listed
    in [Resolution and certificates](resolution.md#errors).
  * **Process names.** A 1.x strategy was registered under its module name.
    A 2.0 source is registered under its `:name`, which can be any GenServer
    name, so several sources and sources started at runtime are possible.
  * **Restarts.** 1.x strategies were `restart: :transient`. Sources use the
    default `:permanent`.

## Telemetry

| 1.x | 2.0 |
| --- | --- |
| `[:joken_jwks, :default_strategy, :refetch]` | `[:joken_jwks, :source, :refresh, :start]`, with the refresh's `trigger`. |
| `[:joken_jwks, :default_strategy, :signers]` | `[:joken_jwks, :source, :refresh, :stop]`, with `outcome` and `key_count`. The keys themselves are not in the metadata. |
| `[:joken_jwks, :http_fetcher, :start \| :stop \| :exception]` | `[:joken_jwks, :http, :request, :start \| :stop \| :exception]`, with `adapter`, `url` and `status`. |

The 1.x events carried the strategy module as `module`; the 2.0 events carry
the source's name as `source`. See [Telemetry](telemetry.md) for every event.

## FIPS

Applications that restore algorithms in JOSE at runtime, for example a shim
that makes RS256 available when OpenSSL runs in FIPS mode, must do so before
any source fetches. The source reads
`JOSE.JWA.supports/0` when it parses a document, on every fetch, and skips
keys whose declared `alg`, or whose curve, JOSE does not support at that
moment. A source whose first fetch runs before the shim has started
therefore has none of the keys that declare `"alg": "RS256"` until its next
successful refresh. Start the shim's process before the
sources in your supervision tree, or start the sources with
`initial_fetch: :sync` after it.
