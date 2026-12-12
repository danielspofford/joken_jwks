defmodule JokenJwks.Test.ReqHttpAdapter do
  @moduledoc false
  # An example JokenJwks.HttpAdapter that uses Req instead of Tesla. The :req_options adapter
  # option goes to Req, so a test can route the request to a Req.Test stub with `plug:`. Req
  # returns the body undecoded, because JokenJwks.HttpFetcher decodes it.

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
