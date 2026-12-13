defmodule JokenJwks.HTTP.TeslaTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestKeys
  import JokenJwks.Timers

  alias JokenJwks.{FakeTimer, Key, Source}
  alias JokenJwks.HTTP.Tesla, as: TeslaAdapter

  @moduletag :capture_log

  @url "https://idp.example.com/.well-known/jwks.json"

  setup do
    %{a: jwk(:rsa, %{"kid" => "a"})}
  end

  # Starts a source fetching through JokenJwks.HTTP.Tesla and Tesla.Mock. The
  # mock is set in the test process; the fetch process finds it through its
  # $ancestors.
  def start(adapter_opts \\ [], opts \\ []) do
    adapter_opts = Keyword.merge([url: @url, tesla_adapter: Tesla.Mock], adapter_opts)
    name = :"tesla_source_#{System.unique_integer([:positive])}"

    source_opts =
      Keyword.merge(
        [
          name: name,
          http: {JokenJwks.HTTP.Tesla, adapter_opts},
          timer: {FakeTimer, self()},
          initial_fetch: :sync
        ],
        opts
      )

    pid = start_supervised!({Source, source_opts})
    {name, pid}
  end

  # Mocks every request with `reply`, reporting each request to the test.
  def mock(reply) do
    test = self()

    Tesla.Mock.mock(fn env ->
      send(test, {:request, env})
      reply
    end)
  end

  test "serves the keys of the document", %{a: a} do
    mock({200, [{"content-type", "application/json"}], JOSE.encode(jwks([a]))})
    {name, _pid} = start()

    assert_received {:request, %Tesla.Env{method: :get, url: @url, headers: headers, body: nil}}
    assert headers == [{"accept", "application/jwk-set+json, application/json"}]
    assert {:ok, [%Key{kid: "a"}]} = Source.lookup(name, "a")
  end

  test "an error status fails the refresh" do
    mock({404, [], "not found"})
    {name, _pid} = start()

    assert Source.status(name) == :unready
    assert Source.refresh(name) == {:error, {:http_status, 404}}
  end

  test "an adapter error fails the refresh" do
    mock({:error, :econnrefused})
    {name, _pid} = start()

    assert Source.refresh(name) == {:error, :econnrefused}
  end

  test "an empty body is invalid JSON" do
    mock({200, [], nil})
    {name, _pid} = start()

    assert Source.refresh(name) == {:error, :invalid_json}
  end

  test "mixed-case cache headers apply", %{a: a} do
    mock({200, [{"Cache-Control", "max-age=120"}, {"Age", "30"}], JOSE.encode(jwks([a]))})
    start()

    assert {_, _, 90_000} = next_timer(:refresh)
  end

  test "runs the extra middleware", %{a: a} do
    mock({200, [], JOSE.encode(jwks([a]))})
    start(middleware: [{Tesla.Middleware.Headers, [{"authorization", "Bearer t"}]}])

    assert_received {:request, %Tesla.Env{headers: headers}}
    assert {"authorization", "Bearer t"} in headers
  end

  test "request/5 returns lower-cased header names and the raw body" do
    mock({203, [{"Cache-Control", "max-age=9"}, {"X-Custom", "1"}], ~s({"keys": [})})

    assert TeslaAdapter.request(:get, @url, [], nil, tesla_adapter: Tesla.Mock) ==
             {:ok,
              %{
                status: 203,
                headers: [{"cache-control", "max-age=9"}, {"x-custom", "1"}],
                body: ~s({"keys": [})
              }}

    mock({204, [], nil})

    assert {:ok, %{status: 204, body: ""}} =
             TeslaAdapter.request(:get, @url, [], nil, tesla_adapter: Tesla.Mock)
  end

  describe "validate/1" do
    test "accepts an available adapter in any form Tesla takes" do
      for adapter <- [Tesla.Mock, {Tesla.Mock, []}, fn env -> {:ok, env} end] do
        assert TeslaAdapter.validate(url: @url, tesla_adapter: adapter) == :ok
      end

      assert TeslaAdapter.validate(url: @url, tesla_adapter: Tesla.Mock, middleware: []) == :ok
    end

    test "rejects an adapter module that is not available" do
      for {adapter, module} <- [
            {Tesla.Adapter.NoSuchClient, Tesla.Adapter.NoSuchClient},
            {{Tesla.Adapter.NoSuchClient, []}, Tesla.Adapter.NoSuchClient},
            # Loaded, but not a Tesla adapter.
            {String, String}
          ] do
        assert {:error, message} = TeslaAdapter.validate(url: @url, tesla_adapter: adapter)
        assert message =~ "the Tesla adapter #{inspect(module)} is not available"
      end
    end

    test "rejects an adapter that is not a module, {module, opts} or a function" do
      for adapter <- ["hackney", {"m", []}, fn -> :ok end] do
        assert {:error, message} = TeslaAdapter.validate(url: @url, tesla_adapter: adapter)

        assert message =~
                 "expected the Tesla adapter to be a module, {module, opts} or a one-arity function"
      end
    end

    test "rejects :middleware that is not a list" do
      assert {:error, message} =
               TeslaAdapter.validate(
                 url: @url,
                 tesla_adapter: Tesla.Mock,
                 middleware: Tesla.Middleware.Headers
               )

      assert message =~ "expected the :middleware option of JokenJwks.HTTP.Tesla to be a list"
    end

    test "fails the source at start" do
      assert_raise ArgumentError,
                   ~r/the Tesla adapter Tesla.Adapter.NoSuchClient is not available/,
                   fn ->
                     Source.start_link(
                       name: :x,
                       http: {TeslaAdapter, url: @url, tesla_adapter: Tesla.Adapter.NoSuchClient}
                     )
                   end
    end
  end

  test "accepts the adapter as {module, opts}", %{a: a} do
    mock({200, [], JOSE.encode(jwks([a]))})
    {name, _pid} = start(tesla_adapter: {Tesla.Mock, []})

    assert Source.ready?(name)
  end
end

defmodule JokenJwks.HTTP.TeslaAdapterSelectionTest do
  # Changes the global :tesla application environment.
  use ExUnit.Case, async: false

  import JokenJwks.TestKeys

  alias JokenJwks.HTTP.Tesla, as: Adapter
  alias JokenJwks.HTTP.TeslaTest
  alias JokenJwks.Source

  @moduletag :capture_log

  setup do
    previous = Application.fetch_env(:tesla, :adapter)

    on_exit(fn ->
      case previous do
        {:ok, adapter} -> Application.put_env(:tesla, :adapter, adapter)
        :error -> Application.delete_env(:tesla, :adapter)
      end
    end)

    Application.delete_env(:tesla, :adapter)
    TeslaTest.mock({200, [], JOSE.encode(jwks([jwk(:ec, %{"kid" => "a"})]))})
    :ok
  end

  test "the :tesla_adapter option comes first" do
    Application.put_env(:tesla, :adapter, Tesla.Adapter.Httpc)
    assert Adapter.adapter(tesla_adapter: Tesla.Mock) == {:ok, Tesla.Mock}

    {name, _pid} = TeslaTest.start(tesla_adapter: Tesla.Mock)
    assert Source.ready?(name)
  end

  test "then config :tesla, adapter:" do
    Application.put_env(:tesla, :adapter, {Tesla.Mock, []})
    assert Adapter.adapter([]) == {:ok, {Tesla.Mock, []}}

    {name, _pid} = TeslaTest.start(tesla_adapter: nil)
    assert Source.ready?(name)
  end

  test "the configured adapter is validated too" do
    Application.put_env(:tesla, :adapter, Tesla.Adapter.NoSuchClient)

    assert_raise ArgumentError,
                 ~r/the Tesla adapter Tesla.Adapter.NoSuchClient is not available/,
                 fn ->
                   TeslaTest.start(tesla_adapter: nil)
                 end
  end

  test "then Tesla.Adapter.Hackney, never Tesla's httpc default" do
    assert Adapter.adapter([]) == {:ok, Tesla.Adapter.Hackney}

    # A real request to a closed local port: hackney reports :econnrefused,
    # where httpc would report {:failed_connect, _}.
    assert Adapter.request(:get, "http://127.0.0.1:1/jwks", [], nil, []) ==
             {:error, :econnrefused}
  end

  test "without option, config or hackney, the error names the three fixes" do
    assert {:error, message} = Adapter.adapter([], Tesla.Adapter.NoSuchHackney)

    assert message ==
             "JokenJwks.HTTP.Tesla found no Tesla adapter: pass :tesla_adapter, " <>
               "set `config :tesla, adapter: ...` or add {:hackney, \"~> 4.0\"} to your deps"
  end
end
