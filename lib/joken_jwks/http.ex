defmodule JokenJwks.HTTP do
  @moduledoc """
  The behaviour of an HTTP adapter for `JokenJwks.Source`.

  A source started with `http: {adapter, adapter_opts}` fetches its JWKS
  through `JokenJwks.HTTP.Fetcher`, which calls `c:request/5` on `adapter`.
  The library ships two adapters, `JokenJwks.HTTP.Req` and
  `JokenJwks.HTTP.Tesla`; implement this behaviour to use any other client.

  An adapter only performs the request. It returns the response body as it
  came off the wire, without JSON decoding, and the response headers with
  lower-cased names, one tuple per header value. Status handling, JSON
  decoding, cache headers and telemetry are the fetcher's job, and retries
  are the source's: an adapter should not retry on its own.

  `adapter_opts` is the keyword list given in the `:http` option. It always
  contains `:url`, which the fetcher also passes as the `url` argument;
  everything else is up to the adapter.
  """

  @type method :: :get

  @type headers :: [{String.t(), String.t()}]

  @type response :: %{status: non_neg_integer(), headers: headers(), body: binary()}

  @doc """
  Performs one HTTP request.

  `body` is `nil` for requests without a body. Returns `{:ok, response}` for
  any response, whatever its status, and `{:error, reason}` when no response
  was received.
  """
  @callback request(
              method(),
              url :: String.t(),
              headers(),
              body :: iodata() | nil,
              adapter_opts :: keyword()
            ) :: {:ok, response()} | {:error, term()}
end
