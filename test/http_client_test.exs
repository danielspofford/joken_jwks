defmodule JokenJwks.HttpClientTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Mox

  alias JokenJwks.TestUtils

  # Answers with the :test_response option and reports each request to :test_pid. It never calls
  # Tesla, so TeslaAdapterMock, which has no expectations here, fails the test if anything does.
  defmodule StaticAdapter do
    @behaviour JokenJwks.HttpAdapter

    @impl JokenJwks.HttpAdapter
    def request(method, url, _headers, _body, opts) do
      send(opts[:test_pid], {:request, method, url, opts[:adapter_marker]})
      Keyword.fetch!(opts, :test_response)
    end
  end

  setup :set_mox_global
  setup :verify_on_exit!

  defp jwks_body, do: Jason.encode!(%{"keys" => [TestUtils.build_key("id2")]})

  defp start_strategy(http_client, response) do
    capture_log(fn ->
      start_supervised!(
        {TestToken.Strategy,
         jwks_url: "http://jwks",
         first_fetch_sync: true,
         http_client: http_client,
         test_pid: self(),
         test_response: response}
      )
    end)
  end

  defp verify_token do
    token = TestToken.generate_and_sign!(%{}, TestUtils.create_signer_with_kid("id2"))
    TestToken.verify_and_validate(token)
  end

  test "the strategy makes the request through the :http_client module" do
    start_strategy(StaticAdapter, {:ok, %{status: 200, body: jwks_body()}})

    assert_receive {:request, :get, "http://jwks", nil}
    assert {:ok, %{}} == verify_token()
  end

  test "{module, adapter_opts} passes the adapter options to the adapter" do
    start_strategy(
      {StaticAdapter, adapter_marker: :from_tuple},
      {:ok, %{status: 200, body: jwks_body()}}
    )

    assert_receive {:request, :get, "http://jwks", :from_tuple}
    assert {:ok, %{}} == verify_token()
  end

  test "the fetcher maps the status and body of the adapter response to its errors" do
    for {response, error} <- [
          {{:ok, %{status: 404, body: ""}}, :jwks_client_http_error},
          {{:ok, %{status: 503, body: ""}}, :jwks_server_http_error},
          {{:ok, %{status: 200, body: "not json"}}, :invalid_jwks_json},
          {{:ok, %{status: 200, body: ~s({"no_keys": []})}}, :no_keys_on_response},
          {{:error, :econnrefused}, :could_not_reach_jwks_url},
          {{:error, :timeout}, :timeout}
        ] do
      opts = [test_pid: self(), test_response: response]

      assert {:error, error} ==
               JokenJwks.HttpFetcher.fetch_signers(
                 "http://jwks",
                 [http_client: StaticAdapter] ++ opts
               )
    end
  end

  test "an adapter error leaves the strategy without signers" do
    log = start_strategy(StaticAdapter, {:error, :timeout})

    assert log =~ "Failed to fetch signers. Reason: {:error, :timeout}"
    assert {:error, :no_signers_fetched} == verify_token()
  end
end
