# Telemetry

The library emits `:telemetry` events for refreshes, status changes, key
lookups, skipped refreshes, HTTP requests and rejected certificates. It has
no logging configuration of its own: failed refreshes and discarded keys are
logged with `Logger` at the warning level, with the source's name, and can
be filtered with Logger's own tools, such as
`Logger.put_module_level(JokenJwks.Source, :error)`.

Durations are in native time units; convert them with
`System.convert_time_unit/3`. Events without measurements are emitted with
an empty map.

## Sources

In the metadata of these events, `source` is the source's `:name`, except
where noted.

### `[:joken_jwks, :source, :refresh, :start]`

A refresh started. Emitted in the source process.

  * Measurements: `monotonic_time`, `system_time`.
  * Metadata: `source`, `reason` (`:initial`, `:periodic`, `:manual`,
    `:unknown_kid` or `:retry`), `telemetry_span_context`.

### `[:joken_jwks, :source, :refresh, :stop]`

A refresh ended with a result, successful or not. Emitted in the source
process. A fetch that runs past `:fetch_timeout` ends with this event and
`error: :timeout`.

  * Measurements: `monotonic_time`, `duration`.
  * Metadata: as for `:start`, plus `outcome` (`:ok` or `:error`),
    `key_count` (the number of usable keys, or `nil` on error) and `error`
    (the reason, or `nil` on success).

### `[:joken_jwks, :source, :refresh, :exception]`

The fetch raised, threw or exited, or its process died. Emitted in the
source process, instead of `:stop`.

  * Measurements: `monotonic_time`, `duration`.
  * Metadata: `source`, `telemetry_span_context`, `kind`, `reason` and
    `stacktrace`. Here `reason` is the exception's reason; the refresh's
    reason from `:start` is not included. `stacktrace` is `[]` when the
    fetch process died without raising, for example when it was killed.

### `[:joken_jwks, :source, :status]`

The source's status changed. Emitted in the source process.

  * Measurements: none.
  * Metadata: `source`, `from`, `to` (each `:loading`, `:ready`,
    `:degraded` or `:unready`).

### `[:joken_jwks, :source, :lookup]`

`JokenJwks.Source.lookup/3` returned. Emitted in the caller's process.

  * Measurements: none.
  * Metadata: `source` (as passed to `lookup/3`, which may be a pid or a
    `{:via, ...}` tuple), `kid` (a string, or `nil` for the kid-less
    lookup), `result` (`:hit`, `:miss` or `:unready`).

This event is on the hot path: the hook looks up keys for every token it
verifies, so a handler attached to it runs synchronously in the verifying
process for every token. Keep such handlers cheap, or attach them only while
investigating.

With a single source there is one event per token. With a list of sources,
the resolver first reads the sources without refreshing and stops at the
first that has a fitting key; a source that misses in that pass is looked up
again, with a refresh allowed, so it emits a second event for the same
token. For example, a token whose `kid` only the second of two sources has,
with both caches warm, emits `:miss` for the first source and `:hit` for the
second; a token whose `kid` neither source has emits two `:miss` events for
each.

### `[:joken_jwks, :source, :refresh_skipped]`

A refresh for an unknown kid was not started because of the
`:unknown_kid_cooldown`.

  * Measurements: none.
  * Metadata: `source`, `reason` (`:cooldown`).

A lookup through the source's name usually detects the cooldown from the
source's table and emits this event in the caller's process, with `source`
as passed to `lookup/3`. Otherwise the source process emits it, with
`source` as its `:name`: for a lookup through a pid or a remote
`{:global, term}` name, and for a lookup that read the table while a refresh
was in flight and reached the source process after that refresh ended.

## HTTP

Each request a source with `:http` makes runs in a `:telemetry.span/3`.
These events are emitted in the source's fetch process.

### `[:joken_jwks, :http, :request, :start]`

  * Measurements: `monotonic_time`, `system_time`.
  * Metadata: `adapter` (the adapter module), `url`,
    `telemetry_span_context`.

### `[:joken_jwks, :http, :request, :stop]`

  * Measurements: `monotonic_time`, `duration`.
  * Metadata: as for `:start`, plus `status` (the response status, or `nil`
    when there was no valid response) and `error` (the reason the fetch
    fails with, such as `{:http_status, 503}` or `:invalid_json`, or `nil`
    on success).

### `[:joken_jwks, :http, :request, :exception]`

The adapter raised, threw or exited. The refresh then also ends with
`[:joken_jwks, :source, :refresh, :exception]`.

  * Measurements: `monotonic_time`, `duration`.
  * Metadata: as for `:start`, plus `kind`, `reason` and `stacktrace`.

## Resolver

### `[:joken_jwks, :resolver, :certificate_rejected]`

A key that fits the token was not used because it failed the
`:certificates` policy. Emitted in the caller's process, once per rejected
key, and only when a key is rejected.

  * Measurements: none.
  * Metadata: `source` (as given in `:sources`), `kid` (the key's, possibly
    `nil`), `kty`, `policy` (`:thumbprint` or `:chain`) and `reason`, one
    of `:no_certificate`, `:x5c_missing`, `:x5c_malformed`, `:key_mismatch`,
    `:x5t_mismatch`, `:x5t_s256_mismatch`, `:untrusted`,
    `{:invalid_path, reason}`, `:expired` and `:not_yet_valid`. See
    `JokenJwks.DefaultResolver` for what each means.

## Example

This handler logs every refresh that does not succeed:

```elixir
defmodule MyApp.JwksTelemetry do
  require Logger

  def attach do
    :telemetry.attach_many(
      "my-app-jwks",
      [
        [:joken_jwks, :source, :refresh, :stop],
        [:joken_jwks, :source, :refresh, :exception]
      ],
      &__MODULE__.handle_event/4,
      nil
    )
  end

  def handle_event([_, _, _, :stop], _measurements, %{outcome: :ok}, _config), do: :ok

  def handle_event([_, _, _, kind], %{duration: duration}, metadata, _config) do
    ms = System.convert_time_unit(duration, :native, :millisecond)
    error = if kind == :stop, do: metadata.error, else: {metadata.kind, metadata.reason}
    Logger.error("JWKS refresh of #{inspect(metadata.source)} failed after #{ms} ms: #{inspect(error)}")
  end
end
```

For `Telemetry.Metrics`, the refresh and HTTP events fit `summary` or
`distribution` metrics on `duration`, tagged by `source`, `reason` and
`outcome`, or `adapter` and `status`.
