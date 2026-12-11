defmodule JokenJwks.FetcherTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Mox

  alias JokenJwks.TestUtils

  # Serves the keys in the :test_keys option and reports each call to :test_pid. It never calls
  # Tesla, so TeslaAdapterMock, which has no expectations here, fails the test if anything does.
  defmodule StaticFetcher do
    @behaviour JokenJwks.Fetcher

    @impl JokenJwks.Fetcher
    def fetch_signers(url, opts) do
      send(opts[:test_pid], {:fetched, url})
      Keyword.fetch!(opts, :test_result)
    end
  end

  setup :set_mox_global
  setup :verify_on_exit!

  test "the strategy fetches keys with the :fetcher module" do
    keys = [TestUtils.build_key("id1"), TestUtils.build_key("id2")]

    start_supervised!(
      {TestToken.Strategy,
       jwks_url: "http://jwks",
       first_fetch_sync: true,
       fetcher: StaticFetcher,
       test_pid: self(),
       test_result: {:ok, keys}}
    )

    assert_receive {:fetched, "http://jwks"}

    token = TestToken.generate_and_sign!(%{}, TestUtils.create_signer_with_kid("id2"))
    assert {:ok, %{}} == TestToken.verify_and_validate(token)
  end

  test "an error from the :fetcher module leaves the strategy without signers" do
    log =
      capture_log(fn ->
        start_supervised!(
          {TestToken.Strategy,
           jwks_url: "http://jwks",
           first_fetch_sync: true,
           fetcher: StaticFetcher,
           test_pid: self(),
           test_result: {:error, :boom}}
        )
      end)

    assert_receive {:fetched, "http://jwks"}
    assert log =~ "Failed to fetch signers. Reason: {:error, :boom}"

    token = TestToken.generate_and_sign!(%{}, TestUtils.create_signer_with_kid("id2"))
    assert {:error, :no_signers_fetched} == TestToken.verify_and_validate(token)
  end
end
