defmodule JokenJwks.ReqFetcherTest do
  # The stubs are private to each test. The strategy fetches in its own process, which
  # start_supervised! starts under the test, so the test process is in the strategy's
  # $ancestors, and Req.Test finds the test's stub through them.
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog
  import Mox

  alias JokenJwks.Test.ReqFetcher
  alias JokenJwks.TestUtils

  setup {Req.Test, :set_req_test_to_private}
  setup :verify_on_exit!

  defp start_strategy do
    start_supervised!(
      {TestToken.Strategy,
       jwks_url: "http://jwks",
       first_fetch_sync: true,
       fetcher: ReqFetcher,
       req_options: [plug: {Req.Test, __MODULE__}, retry: false]}
    )
  end

  test "a Req fetcher with a Req.Test stub serves the keys to the strategy" do
    Req.Test.stub(__MODULE__, fn conn ->
      assert conn.method == "GET"
      Req.Test.json(conn, %{"keys" => [TestUtils.build_key("id1"), TestUtils.build_key("id2")]})
    end)

    start_strategy()

    token = TestToken.generate_and_sign!(%{}, TestUtils.create_signer_with_kid("id2"))
    assert {:ok, %{}} == TestToken.verify_and_validate(token)
  end

  test "a 500 from the Req.Test stub leaves the strategy without signers" do
    Req.Test.stub(__MODULE__, fn conn -> Plug.Conn.send_resp(conn, 500, "") end)

    log = capture_log(fn -> start_strategy() end)
    assert log =~ "{:http_status, 500}"

    token = TestToken.generate_and_sign!(%{}, TestUtils.create_signer_with_kid("id2"))
    assert {:error, :no_signers_fetched} == TestToken.verify_and_validate(token)
  end
end
