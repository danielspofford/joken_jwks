if Code.ensure_loaded?(Tesla) do
  defmodule JokenJwks.HTTP.Tesla do
    @moduledoc """
    A `JokenJwks.HTTP` adapter for [Tesla](https://hexdocs.pm/tesla).

    Needs Tesla 1.18.3 or later in your dependencies, for example
    `{:tesla, "~> 1.18"}`, and the HTTP client behind the Tesla adapter you
    choose (see below).

        {JokenJwks.Source,
         name: MyApp.Keys,
         http: {JokenJwks.HTTP.Tesla, url: "https://example.com/.well-known/jwks.json"}}

    ## Options

      * `:url` (required) - the JWKS URL.

      * `:tesla_adapter` - the Tesla adapter, as `module`, `{module, opts}`
        or a one-arity function, as `Tesla.client/2` accepts it.

      * `:middleware` - extra Tesla middleware, run before the adapter. Do
        not add a JSON decoding middleware: the fetcher decodes the body
        itself and expects it undecoded.

    ## Choosing the Tesla adapter

    The adapter is the `:tesla_adapter` option or, without it, the global
    `config :tesla, adapter: ...`. There is no default: Tesla's own,
    `Tesla.Adapter.Httpc`, is never used implicitly. To use it, pass it as
    `:tesla_adapter`.

    The source checks this when it starts (see `c:JokenJwks.HTTP.validate/1`):
    it fails to start when neither option nor config names an adapter, when
    the adapter is a module that is not
    available (for example `Tesla.Adapter.Finch` without `:finch`), or when
    `:middleware` is not a list. Should the configured adapter disappear
    later (`config :tesla, adapter:` deleted at runtime), each fetch fails
    with `{:error, message}` instead.
    """

    @behaviour JokenJwks.HTTP

    @no_adapter "JokenJwks.HTTP.Tesla found no Tesla adapter: pass :tesla_adapter " <>
                  "or set `config :tesla, adapter: ...`"

    @impl true
    def request(method, url, headers, body, adapter_opts) do
      with {:ok, adapter} <- adapter(adapter_opts),
           client = Tesla.client(Keyword.get(adapter_opts, :middleware, []), adapter),
           {:ok, %Tesla.Env{} = env} <-
             Tesla.request(client, method: method, url: url, headers: headers, body: body) do
        {:ok, %{status: env.status, headers: downcase(env.headers), body: env.body || ""}}
      end
    end

    @impl true
    def validate(adapter_opts) do
      with {:ok, adapter} <- adapter(adapter_opts),
           :ok <- check_adapter(adapter) do
        check_middleware(Keyword.get(adapter_opts, :middleware, []))
      end
    end

    @doc false
    # The Tesla adapter for `adapter_opts`; see "Choosing the Tesla adapter".
    @spec adapter(keyword()) :: {:ok, Tesla.Client.adapter()} | {:error, String.t()}
    def adapter(adapter_opts) do
      cond do
        adapter = Keyword.get(adapter_opts, :tesla_adapter) -> {:ok, adapter}
        adapter = Application.get_env(:tesla, :adapter) -> {:ok, adapter}
        true -> {:error, @no_adapter}
      end
    end

    defp check_adapter({module, _opts}) when is_atom(module), do: check_adapter(module)
    defp check_adapter(fun) when is_function(fun, 1), do: :ok

    defp check_adapter(module) when is_atom(module) do
      if Code.ensure_loaded?(module) and function_exported?(module, :call, 2) do
        :ok
      else
        {:error,
         "the Tesla adapter #{inspect(module)} is not available: check that the HTTP " <>
           "client it needs is in your deps"}
      end
    end

    defp check_adapter(other) do
      {:error,
       "expected the Tesla adapter to be a module, {module, opts} or a one-arity " <>
         "function, got: #{inspect(other)}"}
    end

    defp check_middleware(middleware) when is_list(middleware), do: :ok

    defp check_middleware(other) do
      {:error,
       "expected the :middleware option of JokenJwks.HTTP.Tesla to be a list, " <>
         "got: #{inspect(other)}"}
    end

    defp downcase(headers) do
      for {name, value} <- headers, do: {String.downcase(name), value}
    end
  end
else
  defmodule JokenJwks.HTTP.Tesla do
    @moduledoc false
    use JokenJwks.HTTP.Missing, app: :tesla, requirement: "~> 1.18"
  end
end
