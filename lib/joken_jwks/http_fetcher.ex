defmodule JokenJwks.HttpFetcher do
  @moduledoc """
  Makes a GET request to an OpenID Connect certificates endpoint.

  This must be a standard JWKS URI as per the specification here:
  https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata

  The request goes through the `JokenJwks.HttpAdapter` in the `:http_client`
  option: a module, or `{module, adapter_opts}`. The default is
  `JokenJwks.HttpAdapter.Tesla`, whose options are `:http_adapter`,
  `:http_middlewares`, `:http_max_retries_per_fetch` and `:http_delay_per_retry`.

  See our tests for examples of mocking the HTTP fetching.
  """

  @default_client JokenJwks.HttpAdapter.Tesla

  @doc """
  Fetches the JWKS signers from the given url.

  We only perform a GET request that is idempotent. The adapter retries it:
  the default Tesla adapter retries up to 10 times with a delay of 500 ms.
  """
  @spec fetch_signers(binary, keyword()) :: {:ok, list} | {:error, term()}
  def fetch_signers(url, opts) do
    metadata = %{url: url, opts: opts}

    :telemetry.span([:joken_jwks, :http_fetcher], metadata, fn ->
      {do_fetch(url, opts), %{}}
    end)
  end

  defp do_fetch(url, opts) do
    {client, client_opts} = http_client(opts)

    with {:ok, resp} <- client.request(:get, url, [], nil, Keyword.merge(opts, client_opts)),
         {:status, 200} <- {:status, resp.status},
         {:json, {:ok, %{} = jwks}} <- {:json, decode(resp.body)},
         {:keys, keys} when is_list(keys) <- {:keys, jwks["keys"]} do
      {:ok, keys}
    else
      {:status, status} when is_integer(status) and status >= 400 and status < 500 ->
        {:error, :jwks_client_http_error}

      {:status, status} when is_integer(status) and status >= 500 ->
        {:error, :jwks_server_http_error}

      {:status, _status} ->
        {:error, :status_not_200}

      {:json, _not_a_json_object} ->
        {:error, :invalid_jwks_json}

      {:keys, _not_a_list} ->
        {:error, :no_keys_on_response}

      {:error, :econnrefused} ->
        {:error, :could_not_reach_jwks_url}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp http_client(opts) do
    case Keyword.get(opts, :http_client, @default_client) do
      {module, client_opts} when is_atom(module) and is_list(client_opts) -> {module, client_opts}
      module when is_atom(module) -> {module, []}
    end
  end

  # A client that decodes JSON itself, as Tesla.Middleware.JSON would, hands back a map.
  defp decode(body) when is_binary(body), do: Jason.decode(body)
  defp decode(%{} = body), do: {:ok, body}
  defp decode(_body), do: :error
end
