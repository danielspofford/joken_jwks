# HTTP adapters

A source started with `http: {adapter, adapter_opts}` fetches its document
through `JokenJwks.HTTP.Fetcher`, which calls the adapter. The library ships
adapters for Req and Tesla. Neither client is a required dependency: add the
one you use to your own `mix.exs`. Any other client works through an adapter
of your own.

The fetcher sends `GET` with `accept: application/jwk-set+json,
application/json`, decodes a `200` body with JOSE (`JOSE.decode/1`, so with
the JSON module JOSE is configured with), turns the cache headers into the
document's `max_age` (see [Sources](sources.md)) and emits the HTTP
telemetry events. Other statuses fail the refresh with
`{:error, {:http_status, status}}` for `4xx` and `5xx`, and
`{:error, {:unexpected_status, status}}` otherwise. A body that is not JSON
fails it with `{:error, :invalid_json}`.

The fetcher does not retry, and neither do the built-in adapters: a failed
fetch is a failed refresh, and the source retries it with backoff (see
`:failure_retry_interval`).

Adapters are checked when the source starts. An adapter must be loadable and
export `request/5`. A built-in adapter whose client is not in your
dependencies fails the start with a message naming the dependency to add,
and an adapter's `validate/1`, when it has one, checks its options.

## Req

Needs `{:req, "~> 0.7"}` (0.5 and 0.6 also work) in your dependencies.

```elixir
{JokenJwks.Source,
 name: MyApp.Keys,
 http:
   {JokenJwks.HTTP.Req,
    url: "https://idp.example.com/.well-known/jwks.json",
    req_options: [receive_timeout: 5_000, connect_options: [timeout: 2_000]]}}
```

  * `:url` (required) - the JWKS URL.
  * `:req_options` - options merged into the request, as `Req.new/1` accepts
    them: timeouts, `:connect_options`, `:finch`, extra `:headers`, `:plug`
    and so on.

The adapter sets `decode_body: false`, because the fetcher decodes the JSON,
and `retry: false`, because the source retries. `:req_options` may override
both. The `accept` header the fetcher sends replaces any `accept` header in
`:req_options`. A `:req_options` that is not a keyword list of options Req
knows fails the source's start.

## Tesla

Needs `{:tesla, "~> 1.18"}` (1.18.3 or later) and the HTTP client behind the
Tesla adapter you use.

```elixir
{JokenJwks.Source,
 name: MyApp.Keys,
 http:
   {JokenJwks.HTTP.Tesla,
    url: "https://idp.example.com/.well-known/jwks.json",
    tesla_adapter: {Tesla.Adapter.Mint, timeout: 5_000},
    middleware: [Tesla.Middleware.Logger]}}
```

  * `:url` (required) - the JWKS URL.
  * `:tesla_adapter` - the Tesla adapter: a module, `{module, opts}` or a
    one-arity function.
  * `:middleware` - extra Tesla middleware, run before the adapter. Do not
    add a JSON decoding middleware: the fetcher expects the body undecoded.

The Tesla adapter is the `:tesla_adapter` option or, without it, the global
`config :tesla, adapter: ...`. There is no default: Tesla's own,
`Tesla.Adapter.Httpc`, is never used implicitly; pass it as `:tesla_adapter`
to use it. A source fails to start when neither names an adapter, or
when the adapter is a module that is not available (for example
`Tesla.Adapter.Finch` without `:finch`).

## Writing an adapter

Write an adapter to fetch with an HTTP client other than Req or Tesla. The
adapter only performs the request: the fetcher still maps the status,
decodes the body, reads the cache headers and emits the telemetry events,
which a `:fetch` function would have to do itself. Use `:fetch` when the
document does not come from one `GET` (see [Sources](sources.md)).

An adapter is a module implementing the `JokenJwks.HTTP` behaviour:

  * `c:JokenJwks.HTTP.request/5` performs one request. It receives the
    method (`:get`), the URL, the request headers, the body (`nil` for a
    `GET`) and the full `adapter_opts` keyword list, `:url` included. It
    returns `{:ok, %{status: status, headers: headers, body: body}}` for any
    response, whatever its status, and `{:error, reason}` when no response
    was received. `body` is the binary as it came off the wire, not decoded.
    `headers` is a list of `{name, value}` string tuples, names lower-cased,
    one tuple per value.
  * `c:JokenJwks.HTTP.validate/1` is optional. The source calls it with
    `adapter_opts` when it starts. Returning `{:error, message}` makes
    `start_link/1` and `child_spec/1` raise `ArgumentError` with `message`.
    It runs once per start, so it may check that modules are loaded, but it
    should not perform requests.

An adapter should not retry, follow the JSON content type or interpret
caching; the fetcher and the source do that. A reply of any other shape fails
the refresh with `{:error, {:invalid_response, reply}}`, and a raise in the
adapter fails it with an `[:joken_jwks, :source, :refresh, :exception]`
event; neither crashes the source.

This adapter uses OTP's `:httpc`, verifying the server's certificate against
the operating system's trust store:

```elixir
defmodule MyApp.HttpcAdapter do
  @behaviour JokenJwks.HTTP

  @impl true
  def request(method, url, headers, nil, adapter_opts) do
    headers = for {name, value} <- headers, do: {to_charlist(name), to_charlist(value)}
    timeout = Keyword.get(adapter_opts, :timeout, 5_000)

    http_options = [
      timeout: timeout,
      ssl: [verify: :verify_peer, cacerts: :public_key.cacerts_get()]
    ]

    case :httpc.request(method, {to_charlist(url), headers}, http_options, body_format: :binary) do
      {:ok, {{_version, status, _reason}, response_headers, body}} ->
        response_headers =
          for {name, value} <- response_headers,
              do: {name |> to_string() |> String.downcase(), to_string(value)}

        {:ok, %{status: status, headers: response_headers, body: body}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @impl true
  def validate(adapter_opts) do
    case Keyword.get(adapter_opts, :timeout, 5_000) do
      timeout when is_integer(timeout) and timeout > 0 -> :ok
      other -> {:error, "expected :timeout to be a positive integer, got: #{inspect(other)}"}
    end
  end
end
```

`:httpc` is part of the `:inets` application, which must be started (add it
to `extra_applications`). Use it like the built-in adapters:

```elixir
{JokenJwks.Source,
 name: MyApp.Keys,
 http: {MyApp.HttpcAdapter, url: "https://idp.example.com/.well-known/jwks.json", timeout: 2_000}}
```
