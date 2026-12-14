if Code.ensure_loaded?(Req) do
  defmodule JokenJwks.HTTP.Req do
    @moduledoc """
    A `JokenJwks.HTTP` adapter for [Req](https://hexdocs.pm/req).

    Needs Req 0.5, 0.6 or 0.7 in your dependencies, for example
    `{:req, "~> 0.7"}`.

        {JokenJwks.Source,
         name: MyApp.Keys,
         http: {JokenJwks.HTTP.Req, url: "https://example.com/.well-known/jwks.json"}}

    ## Options

      * `:url` (required) - the JWKS URL.

      * `:req_options` - options merged into the request, as accepted by
        `Req.new/1`: timeouts, `:connect_options`, `:finch`, extra
        `:headers`, `:plug` and so on. For tests, `plug: {Req.Test, MyStub}`
        routes the request to a `Req.Test` stub.

    The adapter sets `decode_body: false`, because the fetcher decodes the
    JSON itself, and `retry: false`, because the source retries failed
    refreshes with its own backoff. `:req_options` may override both.
    The `accept` header the fetcher sends replaces any `accept` header in
    `:req_options`.

    The source checks `:req_options` when it starts (see
    `c:JokenJwks.HTTP.validate/1`): it must be a keyword list of options
    that Req knows, so a misspelt option fails the start rather than every
    fetch.
    """

    @behaviour JokenJwks.HTTP

    @defaults [decode_body: false, retry: false]

    @impl true
    def request(method, url, headers, body, adapter_opts) do
      request =
        adapter_opts
        |> new()
        |> Req.merge(method: method, url: url, headers: headers)

      request = if body, do: Req.merge(request, body: body), else: request

      case Req.request(request) do
        {:ok, %Req.Response{status: status, headers: headers, body: body}} ->
          {:ok, %{status: status, headers: flatten(headers), body: body}}

        {:error, reason} ->
          {:error, reason}
      end
    end

    @impl true
    def validate(adapter_opts) do
      options = Keyword.get(adapter_opts, :req_options, [])

      if Keyword.keyword?(options) do
        check_options(adapter_opts)
      else
        {:error,
         "expected the :req_options option of JokenJwks.HTTP.Req to be a keyword list, " <>
           "got: #{inspect(options)}"}
      end
    end

    defp check_options(adapter_opts) do
      _ = new(adapter_opts)
      :ok
    rescue
      error in ArgumentError ->
        {:error, "invalid :req_options for JokenJwks.HTTP.Req: " <> Exception.message(error)}
    end

    defp new(adapter_opts) do
      @defaults
      |> Req.new()
      |> Req.merge(Keyword.get(adapter_opts, :req_options, []))
    end

    defp flatten(headers) do
      for {name, values} <- headers,
          value <- List.wrap(values),
          do: {String.downcase(name), value}
    end
  end
else
  defmodule JokenJwks.HTTP.Req do
    @moduledoc false
    use JokenJwks.HTTP.Missing, app: :req, requirement: "~> 0.7"
  end
end
