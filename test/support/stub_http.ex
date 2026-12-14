defmodule JokenJwks.StubHTTP do
  @moduledoc false
  # A JokenJwks.HTTP adapter for tests. Options:
  #
  #   * `:respond` - the reply of request/5, or a zero-arity function
  #     returning it;
  #   * `:test` - a pid that receives `{:request, method, url, headers, body, opts}`.

  @behaviour JokenJwks.HTTP

  @impl true
  def request(method, url, headers, body, opts) do
    if pid = opts[:test], do: send(pid, {:request, method, url, headers, body, opts})

    case Keyword.fetch!(opts, :respond) do
      fun when is_function(fun, 0) -> fun.()
      reply -> reply
    end
  end

  @doc "A 200 response with a JSON body and the given extra headers."
  def ok(document, headers \\ []) do
    {:ok, %{status: 200, headers: headers, body: JOSE.encode(document)}}
  end
end
