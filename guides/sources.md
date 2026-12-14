# Sources

A `JokenJwks.Source` is a process that fetches one JWKS, keeps its keys in
an ETS table and refreshes them. You start one per JWKS in your own
supervision tree; the library starts no processes of its own. Tokens are
then verified by the `JokenJwks` hook, which reads keys from the sources you
name in its `:sources` option.

## Starting a source

A source needs a `:name` and exactly one of `:fetch` and `:http`.

With `:http`, the source fetches the document over HTTP through an adapter
(see [HTTP adapters](http-adapters.md)):

```elixir
children = [
  {JokenJwks.Source,
   name: MyApp.Auth0Keys,
   http: {JokenJwks.HTTP.Req, url: "https://example.auth0.com/.well-known/jwks.json"}}
]
```

With `:fetch`, the source calls a function of yours, either a zero-arity
function or an `{module, function, args}` tuple:

```elixir
defmodule MyApp.Keys do
  def fetch_jwks do
    with {:ok, body} <- File.read("/etc/my_app/jwks.json") do
      {:ok, JOSE.decode(body)}
    end
  end
end

children = [
  {JokenJwks.Source, name: MyApp.FileKeys, fetch: {MyApp.Keys, :fetch_jwks, []}}
]
```

The function must return `{:ok, jwks}`, where `jwks` is the decoded JWKS
document with string keys, `{:ok, jwks, %{max_age: ms}}` to say how long the
document may be cached, or `{:error, reason}`. Anything else, and a raise,
throw or exit inside the function, is a failed refresh; the source itself
does not crash. The function runs in a separate process for every refresh.

Choose between them by where the document comes from:

  * One `GET` of a URL: use `:http`. The fetcher maps the status, decodes the
    JSON, turns the cache headers into `max_age` and emits the HTTP telemetry
    events. For an HTTP client other than Req or Tesla, write an adapter (see
    [Writing an adapter](http-adapters.md#writing-an-adapter)) rather than a
    `:fetch` function, which would have to do all of that itself.
  * Anything else: a file, a secret store, several requests (OIDC discovery,
    then the `jwks_uri` it names) or a request that first needs a token. Use
    `:fetch`.
  * In tests, a `:fetch` function that returns a fixed document is the
    simplest seam (see [Testing](testing.md)).

`child_spec/1` uses `{JokenJwks.Source, name}` as the child ID, so several
sources fit in one supervisor without setting `:id`. Invalid options raise
`ArgumentError` from `start_link/1` and `child_spec/1`, so a misconfigured
source fails when your application starts, not when the first token
arrives.

## Options

| Option                    | Default    | Meaning |
| ------------------------- | ---------- | ------- |
| `:name`                   | required   | An atom, `{:global, term}` or `{:via, module, term}`. |
| `:fetch` or `:http`       | required   | How to get the document (see above). |
| `:refresh_interval`       | 1 hour     | Milliseconds between successful refreshes. |
| `:min_refresh_interval`   | 1 minute   | The shortest delay the cache headers can schedule. |
| `:failure_retry_interval` | 10 seconds | The base of the backoff after a failed refresh. |
| `:max_age`                | 24 hours   | Milliseconds after the last successful refresh at which the keys are discarded, or `:infinity`. Must be greater than `:refresh_interval`. |
| `:unknown_kid_cooldown`   | 5 minutes  | The shortest time between two refreshes triggered by unknown kids. `0` disables it. |
| `:fetch_timeout`          | 10 seconds | How long one fetch may run before it is killed and counted as failed with reason `:timeout`. |
| `:initial_fetch`          | `:async`   | `:sync` makes `start_link/1` wait for the first fetch. |
| `:timer`                  | `nil`      | A test seam for scheduling; see `JokenJwks.Source`. |

`:max_age` has to be greater than `:refresh_interval` (`:infinity` is always
accepted), so that keys outlive the next scheduled refresh. If you raise
`:refresh_interval` above 24 hours, raise `:max_age` with it:

```elixir
{JokenJwks.Source,
 name: MyApp.SlowKeys,
 http: {JokenJwks.HTTP.Req, url: "https://idp.example.com/jwks.json"},
 refresh_interval: :timer.hours(48),
 max_age: :timer.hours(96)}
```

## Statuses

`JokenJwks.Source.status/1` returns one of:

  * `:loading` - the first fetch has not ended yet;
  * `:ready` - keys are available and the last refresh succeeded;
  * `:degraded` - keys are available but the last refresh failed. The keys
    of the last successful refresh are still used, until `:max_age`;
  * `:unready` - there are no keys: the first fetch failed, or the keys
    outlived `:max_age`. A source that is not running is also `:unready`.

`JokenJwks.Source.ready?/1` is `true` for `:ready` and `:degraded`. A
refresh that succeeds with a document holding no usable keys is still
`:ready`; every lookup then misses.

## The first fetch

By default a source starts at once and fetches in the background
(`initial_fetch: :async`). Lookups made while it is `:loading` wait for the
first fetch, up to their `:timeout` (15 seconds), so tokens that arrive
early are not rejected for that reason alone.

With `initial_fetch: :sync`, `start_link/1` returns only when the first
fetch has ended, at most `:fetch_timeout` later. A failed first fetch still
starts the source, in status `:unready`, and it retries with backoff. Your
application therefore starts even when the identity provider is down.

## When a source refreshes

At most one refresh runs at a time. Manual refreshes, lookups that miss and
lookups made while loading all join the refresh in flight instead of
starting another, so a burst of callers causes one fetch.

  * **Periodically.** After a successful refresh, the next one is scheduled
    after `:refresh_interval`, or, when the fetch returned a `max_age`,
    after `min(refresh_interval, max(max_age, min_refresh_interval))`.
  * **After a failure.** The n-th consecutive failure waits a random delay
    between half and all of `failure_retry_interval * 2^(n - 1)`, capped at
    `:refresh_interval`. A success resets the backoff. While the source
    retries, its old keys stay in use until `:max_age`.
  * **On an unknown kid.** A lookup of a `kid` that is not in the table
    triggers a refresh, waits for it and reads the table again once. Such
    refreshes start at most once per `:unknown_kid_cooldown`; within the
    cooldown the lookup returns `:miss` at once, and a lookup through the
    source's name does so without calling the source process. This bounds the requests that tokens with made-up kids can
    cause to the identity provider. A miss still joins a refresh that is
    already in flight.
  * **Manually.** `JokenJwks.Source.refresh/2` refreshes now and waits for
    the result. It is not limited by the cooldown.

Any finished refresh, manual ones included, replaces the scheduled one.

### Cache headers

A source with `:http` reads the response's `Cache-Control` and `Age`
headers into the document's `max_age`. Only this subset is interpreted, and
only on `200` responses:

  * `no-store` or `no-cache`, with or without a value (`no-cache="field"`
    counts), gives `max_age: 0`, so the next refresh waits
    `:min_refresh_interval`. These win over any `max-age`;
  * otherwise `max-age=N` gives `N` seconds minus the `Age` header's
    seconds, never below 0. `max-age=0` therefore also gives `max_age: 0`.

`Expires`, `s-maxage`, `must-revalidate`, `stale-while-revalidate`, `ETag`
revalidation and the rest of HTTP caching are ignored. Without a usable
directive the source waits its `:refresh_interval`. The cache headers can
make refreshes more frequent than `:refresh_interval`, never less frequent,
and never more frequent than `:min_refresh_interval`. See
`JokenJwks.HTTP.Fetcher` for the parsing details.

## Reading keys

The hook reads keys for you. To read them yourself, use
`JokenJwks.Source.lookup/3`:

```elixir
{:ok, [%JokenJwks.Key{kid: "k1"}]} = JokenJwks.Source.lookup(MyApp.Auth0Keys, "k1")
```

`lookup(source, nil)` returns every usable key, with or without a `kid`. A
lookup by kid returns only the keys carrying that kid. A lookup returns
`:miss` when no key matches and `:unready` when the source has no keys.

The source's table ID is kept in `:persistent_term` under a key derived from
the name, so a lookup that finds its keys reads ETS directly and never calls
the source process. Address a source by the name it was started with; a pid,
or a `{:global, term}` source on another node, falls back to a call to the
process.

## Dynamic sources

Any GenServer name works, so sources can be started at runtime, for example
one per tenant, under a `DynamicSupervisor` and named through a `Registry`:

```elixir
defmodule MyApp.TenantKeys do
  def child_specs do
    [
      {Registry, keys: :unique, name: MyApp.KeyRegistry},
      {DynamicSupervisor, name: MyApp.KeySupervisor}
    ]
  end

  def start(tenant, url) do
    DynamicSupervisor.start_child(
      MyApp.KeySupervisor,
      {JokenJwks.Source, name: name(tenant), http: {JokenJwks.HTTP.Req, url: url}}
    )
  end

  def verify(tenant, token) do
    Joken.verify(token, nil, [{JokenJwks, sources: name(tenant)}])
  end

  defp name(tenant), do: {:via, Registry, {MyApp.KeyRegistry, tenant}}
end
```

Lookups through a `{:via, Registry, ...}` name read ETS without calling the
source, as for an atom name. For `{:via, Registry, {registry, key, value}}`
names, `{:via, Registry, {registry, key}}` also works.

Starting and stopping a source writes to `:persistent_term`, which triggers
a global garbage collection pass. That is cheap for sources started and
stopped occasionally, but not for thousands per second.

A `{:via, Registry, ...}` name whose registry is not running makes
`JokenJwks.Source.lookup/3`, and with it token verification, raise
`ArgumentError` (from `Registry`), rather than return `:unready`. Start the
registry before anything verifies tokens against it.

## Several sources

The hook accepts a list of sources, tried in order:

```elixir
add_hook(JokenJwks, sources: [MyApp.Auth0Keys, MyApp.LegacyKeys])
```

The first source with a key that fits the token decides. One fitting key
resolves; several are `:ambiguous_key`, and later sources are not consulted.
Keys are never pooled across sources, so when two sources publish the same
`kid`, the earlier one wins. A source with no fitting key (the kid is
unknown, the source is not ready, or its keys for the kid do not fit the
`alg`) is skipped.

To keep the common case free of process calls, the resolver first reads every
source's table without refreshing. Only when none has a fitting key does it
look again, in order, at the sources that missed or were loading, this time
letting each run its cooldown-limited unknown-kid refresh. A source whose
table already has the key therefore wins over an earlier source that would
only gain the same `kid` by refreshing. A source that misses in the first
pass is looked up twice, and emits two `[:joken_jwks, :source, :lookup]`
events for that token (see [Telemetry](telemetry.md)).

See [Resolution and certificates](resolution.md) for how a key is matched to
a token and which error a token fails with.
