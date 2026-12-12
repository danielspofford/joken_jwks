defmodule JokenJwks.HttpAdapter.Tesla do
  @moduledoc """
  The default `JokenJwks.HttpAdapter`. It makes the request with `Tesla`.

  Options:

  - `:http_adapter`: the Tesla adapter (default: `Tesla.Adapter.Hackney`, or
    the `:adapter` of `config :tesla, JokenJwks.HttpFetcher` or `config :tesla`)
  - `:http_middlewares`: a list of extra `Tesla.Middleware` configurations
  - `:http_max_retries_per_fetch` (default `10`) and `:http_delay_per_retry`
    (default `500`): passed to `Tesla.Middleware.Retry`
  """

  @behaviour JokenJwks.HttpAdapter

  alias Tesla.Middleware, as: M

  @default_adapter Tesla.Adapter.Hackney

  @impl JokenJwks.HttpAdapter
  def request(method, url, headers, body, opts) do
    case Tesla.request(client(opts), method: method, url: url, headers: headers, body: body) do
      {:ok, env} -> {:ok, %{status: env.status, headers: env.headers, body: env.body}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp client(opts) do
    adapter =
      Application.get_env(:tesla, JokenJwks.HttpFetcher)[:adapter] ||
        Application.get_env(:tesla, :adapter, @default_adapter)

    adapter = opts[:http_adapter] || adapter

    middleware =
      [
        {M.Retry,
         delay: opts[:http_delay_per_retry] || 500,
         max_retries: opts[:http_max_retries_per_fetch] || 10}
      ] ++ (opts[:http_middlewares] || [])

    Tesla.client(middleware, adapter)
  end
end
