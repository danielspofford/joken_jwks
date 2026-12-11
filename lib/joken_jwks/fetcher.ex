defmodule JokenJwks.Fetcher do
  @moduledoc """
  Behaviour for fetching the keys of a JWKS endpoint.

  `JokenJwks.DefaultStrategyTemplate` fetches keys with the module in its
  `:fetcher` option. The default is `JokenJwks.HttpFetcher`, which uses Tesla.

  Implement this behaviour to fetch with another HTTP client, for example to
  reuse the client, configuration and test tools that the rest of an
  application already uses:

      defmodule MyApp.ReqJwksFetcher do
        @behaviour JokenJwks.Fetcher

        @impl JokenJwks.Fetcher
        def fetch_signers(url, opts) do
          case Req.get(url, Keyword.get(opts, :req_options, [])) do
            {:ok, %Req.Response{status: 200, body: %{"keys" => keys}}} -> {:ok, keys}
            {:ok, %Req.Response{status: status}} -> {:error, {:http_status, status}}
            {:error, exception} -> {:error, exception}
          end
        end
      end

      {MyStrategy, fetcher: MyApp.ReqJwksFetcher}
  """

  @doc """
  Fetches the keys of the JWKS document at `url`.

  `opts` are the options of the strategy, so a fetcher can read its own
  options from them. Return the list under the `"keys"` member of the JWKS
  document, or `{:error, reason}`.
  """
  @callback fetch_signers(url :: binary(), opts :: keyword()) ::
              {:ok, [map()]} | {:error, term()}
end
