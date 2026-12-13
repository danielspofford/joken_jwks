defmodule JokenJwks.SourceOptionsTest do
  use ExUnit.Case, async: true

  alias JokenJwks.Source

  @fetch {__MODULE__, :fetch, []}

  def fetch, do: {:ok, %{"keys" => []}}

  defp start(opts), do: Source.start_link(opts)

  defmodule MissingClientAdapter do
    use JokenJwks.HTTP.Missing, app: :some_client, requirement: "~> 1.0"
  end

  defmodule ValidatingAdapter do
    @behaviour JokenJwks.HTTP

    @impl true
    def request(_method, _url, _headers, _body, _opts), do: {:error, :unused}

    @impl true
    def validate(opts), do: Keyword.fetch!(opts, :validate)
  end

  test "requires a keyword list" do
    assert_raise ArgumentError, ~r/keyword list/, fn -> start([:nope]) end
  end

  test "rejects unknown options" do
    assert_raise ArgumentError, ~r/unknown keys \[:nope\]/, fn ->
      start(name: :x, fetch: @fetch, nope: 1)
    end
  end

  test "requires a valid name" do
    assert_raise ArgumentError, ~r/:name option is required/, fn -> start(fetch: @fetch) end

    for name <- [nil, "string", {:local, :x}, {:via, "mod", :x}, 1] do
      assert_raise ArgumentError, ~r/expected :name to be/, fn ->
        start(name: name, fetch: @fetch)
      end
    end
  end

  test "requires exactly one of :fetch and :http" do
    assert_raise ArgumentError, ~r/one of the :fetch and :http options is required/, fn ->
      start(name: :x)
    end

    assert_raise ArgumentError, ~r/mutually exclusive/, fn ->
      start(name: :x, fetch: @fetch, http: {SomeAdapter, url: "https://example.com"})
    end
  end

  test "validates :fetch" do
    for fetch <- [fn _ -> :ok end, {__MODULE__, :fetch}, {__MODULE__, :fetch, :args}, "f"] do
      assert_raise ArgumentError, ~r/expected :fetch to be/, fn ->
        start(name: :x, fetch: fetch)
      end
    end
  end

  test "validates :http" do
    for http <- [SomeAdapter, {SomeAdapter, []}, {SomeAdapter, url: :x}, {"a", url: "u"}] do
      assert_raise ArgumentError, ~r/expected :http to be/, fn -> start(name: :x, http: http) end
    end
  end

  test "requires a loadable :http adapter" do
    assert_raise ArgumentError, "the :http adapter NoSuchAdapter is not available", fn ->
      start(name: :x, http: {NoSuchAdapter, url: "https://example.com/jwks"})
    end
  end

  test "requires the :http adapter to export request/5" do
    assert_raise ArgumentError, ~r/the :http adapter String does not implement/, fn ->
      start(name: :x, http: {String, url: "https://example.com/jwks"})
    end
  end

  test "rejects a built-in adapter whose client is missing, with the dependency to add" do
    assert_raise ArgumentError,
                 ~r/needs the :some_client package.*\{:some_client, "~> 1.0"\}/,
                 fn ->
                   start(name: :x, http: {MissingClientAdapter, url: "https://example.com/jwks"})
                 end

    assert_raise ArgumentError, ~r/needs the :some_client package/, fn ->
      Source.child_spec(name: :x, http: {MissingClientAdapter, url: "https://example.com/jwks"})
    end
  end

  test "validate/1 is optional for :http adapters" do
    refute function_exported?(JokenJwks.StubHTTP, :validate, 1)

    assert %{id: {Source, :x}} =
             Source.child_spec(name: :x, http: {JokenJwks.StubHTTP, url: "u", respond: nil})
  end

  describe "an :http adapter with validate/1" do
    defp http(validate),
      do: {ValidatingAdapter, url: "https://example.com/jwks", validate: validate}

    test "fails the start with the message it returns" do
      assert_raise ArgumentError, "bad adapter config", fn ->
        start(name: :x, http: http({:error, "bad adapter config"}))
      end

      assert_raise ArgumentError, "bad adapter config", fn ->
        Source.child_spec(name: :x, http: http({:error, "bad adapter config"}))
      end
    end

    test "lets the start go ahead when it returns :ok" do
      assert %{id: {Source, :x}} = Source.child_spec(name: :x, http: http(:ok))
    end

    test "must return :ok or {:error, message}" do
      for reply <- [:error, {:error, :atom}, nil] do
        assert_raise ArgumentError,
                     ~r/ValidatingAdapter.validate\/1 must return :ok or \{:error, message\}, got: /,
                     fn -> start(name: :x, http: http(reply)) end
      end
    end
  end

  test "accepts the built-in adapters, whose clients are test dependencies" do
    for {adapter, opts} <- [
          {JokenJwks.HTTP.Req, url: "u"},
          {JokenJwks.HTTP.Tesla, url: "u", tesla_adapter: Tesla.Adapter.Httpc}
        ] do
      refute function_exported?(adapter, :__missing_dependency__, 0)
      assert %{id: {Source, :x}} = Source.child_spec(name: :x, http: {adapter, opts})
    end
  end

  test "validates intervals and modes" do
    invalid = [
      refresh_interval: 0,
      refresh_interval: :infinity,
      min_refresh_interval: -1,
      failure_retry_interval: 0,
      max_age: 0,
      max_age: :never,
      unknown_kid_cooldown: -1,
      fetch_timeout: 0,
      initial_fetch: :lazy,
      timer: :erlang
    ]

    for {key, value} <- invalid do
      assert_raise ArgumentError, ~r/expected #{inspect(key)} to be/, fn ->
        start([{key, value}, name: :x, fetch: @fetch])
      end
    end
  end

  test "requires max_age to be greater than refresh_interval" do
    for opts <- [
          [max_age: 1_000, refresh_interval: 1_000],
          [max_age: 999, refresh_interval: 1_000],
          [refresh_interval: :timer.hours(25)]
        ] do
      assert_raise ArgumentError,
                   ~r/expected :max_age \(\d+\) to be greater than :refresh_interval/,
                   fn ->
                     Source.child_spec([name: :x, fetch: @fetch] ++ opts)
                   end
    end

    assert %{} =
             Source.child_spec(name: :x, fetch: @fetch, max_age: 1_001, refresh_interval: 1_000)

    assert %{} =
             Source.child_spec(
               name: :x,
               fetch: @fetch,
               max_age: :infinity,
               refresh_interval: :timer.hours(48)
             )
  end

  test "child_spec/1 validates and uses the name in the id" do
    spec = Source.child_spec(name: {:global, :abc}, fetch: @fetch)
    assert spec.id == {Source, {:global, :abc}}
    assert {Source, :start_link, [opts]} = spec.start
    assert opts[:refresh_interval] == :timer.hours(1)

    assert_raise ArgumentError, fn -> Source.child_spec(fetch: @fetch) end
  end

  test "fills in the documented defaults" do
    %{start: {_, _, [opts]}} = Source.child_spec(name: :x, fetch: @fetch)

    assert opts[:refresh_interval] == 3_600_000
    assert opts[:min_refresh_interval] == 60_000
    assert opts[:failure_retry_interval] == 10_000
    assert opts[:max_age] == 86_400_000
    assert opts[:unknown_kid_cooldown] == 300_000
    assert opts[:fetch_timeout] == 10_000
    assert opts[:initial_fetch] == :async
  end
end
