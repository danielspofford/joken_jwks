if Code.ensure_loaded?(Req) do
  defmodule JokenJwks.HTTP.Req do
    @moduledoc """
    A `JokenJwks.HTTP` adapter for [Req](https://hexdocs.pm/req).

    Needs `{:req, "~> 0.5"}` in your dependencies.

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
    """

    @behaviour JokenJwks.HTTP

    @defaults [decode_body: false, retry: false]

    @impl true
    def request(method, url, headers, body, adapter_opts) do
      request =
        @defaults
        |> Req.new()
        |> Req.merge(Keyword.get(adapter_opts, :req_options, []))
        |> Req.merge(method: method, url: url, headers: headers)

      request = if body, do: Req.merge(request, body: body), else: request

      case Req.request(request) do
        {:ok, %Req.Response{status: status, headers: headers, body: body}} ->
          {:ok, %{status: status, headers: flatten(headers), body: body}}

        {:error, reason} ->
          {:error, reason}
      end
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
    use JokenJwks.HTTP.Missing, app: :req, requirement: "~> 0.5"
  end
end
