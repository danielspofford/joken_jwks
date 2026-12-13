if Code.ensure_loaded?(Tesla) do
  defmodule JokenJwks.HTTP.Tesla do
    @moduledoc """
    A `JokenJwks.HTTP` adapter for [Tesla](https://hexdocs.pm/tesla).

    Needs `{:tesla, "~> 1.4"}` in your dependencies, and the HTTP client
    behind the Tesla adapter you use.

        {JokenJwks.Source,
         name: MyApp.Keys,
         http: {JokenJwks.HTTP.Tesla, url: "https://example.com/.well-known/jwks.json"}}

    ## Options

      * `:url` (required) - the JWKS URL.

      * `:tesla_adapter` - the Tesla adapter, as `module` or
        `{module, opts}`.

      * `:middleware` - extra Tesla middleware, run before the adapter. Do
        not add a JSON decoding middleware: the fetcher decodes the body
        itself and expects it undecoded.

    ## Choosing the Tesla adapter

    The adapter is, in order of preference:

      1. the `:tesla_adapter` option;
      2. the global `config :tesla, adapter: ...`;
      3. `Tesla.Adapter.Hackney`, which needs `{:hackney, ...}` in your
         dependencies.

    Tesla's own default, `Tesla.Adapter.Httpc`, is never used implicitly. To
    use it, pass it as `:tesla_adapter`.

    When neither option nor config names an adapter and `:hackney` is not
    a dependency, every fetch fails with an error that says so.
    """

    @behaviour JokenJwks.HTTP

    @impl true
    def request(method, url, headers, body, adapter_opts) do
      client = Tesla.client(Keyword.get(adapter_opts, :middleware, []), adapter(adapter_opts))

      case Tesla.request(client, method: method, url: url, headers: headers, body: body) do
        {:ok, %Tesla.Env{status: status, headers: headers, body: body}} ->
          {:ok, %{status: status, headers: downcase(headers), body: body || ""}}

        {:error, reason} ->
          {:error, reason}
      end
    end

    @doc false
    # The Tesla adapter for `adapter_opts`; see "Choosing the Tesla adapter".
    @spec adapter(keyword()) :: Tesla.Client.adapter()
    def adapter(adapter_opts) do
      Keyword.get(adapter_opts, :tesla_adapter) ||
        Application.get_env(:tesla, :adapter) ||
        default_adapter()
    end

    defp default_adapter do
      if Code.ensure_loaded?(Tesla.Adapter.Hackney) do
        Tesla.Adapter.Hackney
      else
        raise ArgumentError,
              "JokenJwks.HTTP.Tesla found no Tesla adapter: pass :tesla_adapter, " <>
                "set `config :tesla, adapter: ...` or add {:hackney, \"~> 4.0\"} to your deps"
      end
    end

    defp downcase(headers) do
      for {name, value} <- headers, do: {String.downcase(name), value}
    end
  end
else
  defmodule JokenJwks.HTTP.Tesla do
    @moduledoc false
    use JokenJwks.HTTP.Missing, app: :tesla, requirement: "~> 1.4"
  end
end
