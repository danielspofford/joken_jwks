defmodule JokenJwks.HttpAdapter do
  @moduledoc """
  Behaviour for the HTTP client that fetches a JWKS document.

  `JokenJwks.HttpFetcher` makes the request through the module in the
  `:http_client` strategy option. It handles the rest: telemetry, JSON
  decoding, and mapping the status to an error. The default adapter is
  `JokenJwks.HttpAdapter.Tesla`.

  Set `:http_client` to a module, or to `{module, adapter_opts}`, to fetch with
  another HTTP client, for example to reuse the client, configuration and test
  tools that the rest of an application already uses:

      defmodule MyApp.ReqJwksAdapter do
        @behaviour JokenJwks.HttpAdapter

        @impl JokenJwks.HttpAdapter
        def request(method, url, headers, body, opts) do
          req_opts = [method: method, url: url, headers: headers, body: body, decode_body: false]

          case Req.request(Keyword.merge(req_opts, Keyword.get(opts, :req_options, []))) do
            {:ok, resp} -> {:ok, %{status: resp.status, headers: resp.headers, body: resp.body}}
            {:error, exception} -> {:error, exception}
          end
        end
      end

      {MyStrategy, http_client: {MyApp.ReqJwksAdapter, req_options: [receive_timeout: 5_000]}}

  The adapter returns the body undecoded. It owns retries: the Tesla adapter
  retries with `Tesla.Middleware.Retry`, and an adapter for another client can
  use that client's retries.
  """

  @typedoc "An HTTP response. `body` is the raw response body."
  @type response :: %{
          required(:status) => non_neg_integer(),
          required(:body) => binary(),
          optional(:headers) => term()
        }

  @doc """
  Makes one HTTP request.

  `opts` holds the strategy options, merged with the `adapter_opts` of
  `{module, adapter_opts}`, so an adapter can read its own options from them.
  """
  @callback request(
              method :: atom(),
              url :: binary(),
              headers :: [{binary(), binary()}],
              body :: iodata() | nil,
              opts :: keyword()
            ) :: {:ok, response()} | {:error, term()}
end
