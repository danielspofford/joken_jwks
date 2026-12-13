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

  An adapter may also implement the optional `c:validate/1` callback to
  check `adapter_opts` when the source starts, so that a misconfiguration
  fails `JokenJwks.Source.start_link/1` instead of every fetch.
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

  @doc """
  Checks `adapter_opts` before the source starts.

  `JokenJwks.Source` calls it, when the adapter exports it, while it validates
  its options in `start_link/1` and `child_spec/1`. Returning
  `{:error, message}` makes them raise `ArgumentError` with `message`, so the
  message should say what is wrong and how to fix it. The check runs once per
  start, not per fetch, so it may do work such as checking that a module is
  loaded, but it should not perform requests.
  """
  @callback validate(adapter_opts :: keyword()) :: :ok | {:error, String.t()}

  @optional_callbacks validate: 1
end
