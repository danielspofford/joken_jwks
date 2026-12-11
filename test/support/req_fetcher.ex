defmodule JokenJwks.Test.ReqFetcher do
  @moduledoc false
  # An example JokenJwks.Fetcher that uses Req instead of Tesla. The :req_options strategy option
  # goes to Req, so a test can route the request to a Req.Test stub with `plug:`.

  @behaviour JokenJwks.Fetcher

  @impl JokenJwks.Fetcher
  def fetch_signers(url, opts) do
    case Req.get(url, Keyword.get(opts, :req_options, [])) do
      {:ok, %Req.Response{status: 200, body: %{"keys" => keys}}} -> {:ok, keys}
      {:ok, %Req.Response{status: 200}} -> {:error, :no_keys_on_response}
      {:ok, %Req.Response{status: status}} -> {:error, {:http_status, status}}
      {:error, exception} -> {:error, exception}
    end
  end
end
