defmodule JokenJwks.SourceTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog
  import JokenJwks.TestKeys

  alias JokenJwks.{FakeTimer, Key, Source, TelemetryHelper}

  @moduletag :capture_log

  setup_all do
    %{
      a: jwk(:rsa, %{"kid" => "a"}),
      a_ec: jwk(:ec, %{"kid" => "a"}),
      b: jwk(:ec, %{"kid" => "b"}),
      c: jwk(:ed25519, %{"kid" => "c"}),
      nokid: jwk(:rsa)
    }
  end

  ## Helpers

  defp unique_name, do: :"source_#{System.unique_integer([:positive])}"

  # Starts a source under the test supervisor, with the fake timer by default.
  defp start(opts) do
    opts = Keyword.merge([name: unique_name(), timer: {FakeTimer, self()}], opts)
    pid = start_supervised!({Source, opts})
    {opts[:name], pid}
  end

  # A fetch that reports itself to the test and waits for the result.
  defp gated_fetch do
    test = self()

    fn ->
      send(test, {:fetch, self()})

      receive do
        {:respond, result} -> result
      end
    end
  end

  defp respond(result) do
    assert_receive {:fetch, worker}
    send(worker, {:respond, result})
    worker
  end

  defp static(document), do: fn -> {:ok, document} end

  # A fetch that returns whatever the agent currently holds.
  defp agent_fetch(result) do
    agent = start_supervised!({Agent, fn -> result end}, id: make_ref())
    {fn -> Agent.get(agent, & &1) end, agent}
  end

  # Waits until no refresh is in flight and the source has processed
  # everything sent to it so far.
  defp sync(pid), do: wait_until(fn -> :sys.get_state(pid).refresh == nil end)

  defp wait_until(fun) do
    if fun.(), do: :ok, else: wait_until(fun)
  end

  defp waiters(pid) do
    case :sys.get_state(pid).refresh do
      nil -> 0
      refresh -> length(refresh.waiters)
    end
  end

  # Returns the most recent timer of `kind` the source has set.
  defp last_timer(kind) do
    assert_receive {:timer_set, _ref, dest, {Source, ^kind, _} = message, delay}
    drain_timer(kind, {dest, message, delay})
  end

  defp drain_timer(kind, last) do
    receive do
      {:timer_set, _ref, dest, {Source, ^kind, _} = message, delay} ->
        drain_timer(kind, {dest, message, delay})
    after
      0 -> last
    end
  end

  defp fire({dest, message, _delay}), do: send(dest, message)

  defp kids({:ok, keys}), do: Enum.map(keys, & &1.kid)

  defp assert_refresh_started(reason) do
    assert_receive {:telemetry, [:joken_jwks, :source, :refresh, :start], _, %{trigger: ^reason}}
  end

  ## Start-up

  describe "initial fetch" do
    test "async start returns at once and loads in the background", ctx do
      {name, pid} = start(fetch: gated_fetch())
      TelemetryHelper.attach(name)

      assert Source.status(name) == :loading
      refute Source.ready?(name)

      respond({:ok, jwks([ctx.a])})
      sync(pid)

      assert Source.status(name) == :ready
      assert Source.ready?(name)

      assert_receive {:telemetry, [:joken_jwks, :source, :status], _,
                      %{from: :loading, to: :ready}}
    end

    test "sync start waits for the first fetch", ctx do
      {name, _pid} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync)
      assert Source.status(name) == :ready
      assert {:ok, [%Key{kid: "a"}]} = Source.lookup(name, "a")
    end

    test "sync start still starts the source when the first fetch fails" do
      {name, pid} = start(fetch: fn -> {:error, :down} end, initial_fetch: :sync)
      assert Process.alive?(pid)
      assert Source.status(name) == :unready
      assert Source.lookup(name, "a") == :unready
    end

    test "sync start gives up after fetch_timeout" do
      fetch = fn -> Process.sleep(:infinity) end
      {name, _pid} = start(fetch: fetch, initial_fetch: :sync, fetch_timeout: 50)
      assert Source.status(name) == :unready
    end

    test "a failed async first fetch makes the source unready" do
      {name, pid} = start(fetch: gated_fetch())
      respond({:error, :down})
      sync(pid)
      assert Source.status(name) == :unready
    end

    test "the first refresh has reason :initial" do
      name = unique_name()
      TelemetryHelper.attach(name)
      start(name: name, fetch: static(jwks([])))
      assert_refresh_started(:initial)
    end

    test "accepts an MFA fetch", ctx do
      document = jwks([ctx.a])

      {name, _pid} =
        start(fetch: {Function, :identity, [{:ok, document}]}, initial_fetch: :sync)

      assert {:ok, [_]} = Source.lookup(name, "a")
    end
  end

  ## Lookups

  describe "lookup/2" do
    setup ctx do
      document = jwks([ctx.a, ctx.a_ec, ctx.b, ctx.nokid])
      {name, pid} = start(fetch: static(document), initial_fetch: :sync)
      TelemetryHelper.attach(name)
      %{name: name, pid: pid}
    end

    test "returns every key with the kid, in document order", %{name: name} do
      assert {:ok, [%Key{kid: "a", kty: "RSA"}, %Key{kid: "a", kty: "EC"}]} =
               Source.lookup(name, "a")

      assert {:ok, [%Key{kid: "b"}]} = Source.lookup(name, "b")
    end

    test "returns every usable key for nil, kid-less ones included", %{name: name} do
      assert kids(Source.lookup(name, nil)) == ["a", "a", "b", nil]
    end

    test "reads ETS without calling the source", %{name: name, pid: pid} do
      :sys.suspend(pid)
      assert {:ok, _} = Source.lookup(name, "b")
      assert Source.status(name) == :ready
      :sys.resume(pid)
    end

    test "falls back to the source process when addressed by pid", %{pid: pid} do
      assert {:ok, [_]} = Source.lookup(pid, "b")
      assert Source.status(pid) == :ready
    end

    test "emits a lookup event per call", %{name: name} do
      Source.lookup(name, "b")
      assert_receive {:telemetry, [:joken_jwks, :source, :lookup], _, %{kid: "b", result: :hit}}

      Source.lookup(name, "zzz")

      assert_receive {:telemetry, [:joken_jwks, :source, :lookup], _,
                      %{kid: "zzz", result: :miss}}
    end

    test "a kid that stays unknown is a miss", %{name: name} do
      assert Source.lookup(name, "zzz") == :miss
    end

    test "refresh: false misses without calling the source", %{name: name, pid: pid} do
      :sys.suspend(pid)
      assert Source.lookup(name, "zzz", refresh: false) == :miss
      assert {:ok, [%Key{kid: "b"}]} = Source.lookup(name, "b", refresh: false)
      :sys.resume(pid)
      refute_received {:telemetry, [:joken_jwks, :source, :refresh, :start], _, _}
    end
  end

  describe "lookup/3 with refresh: false" do
    test "does not wait while loading", ctx do
      {name, pid} = start(fetch: gated_fetch())
      assert Source.lookup(name, "a", refresh: false) == :unready
      assert waiters(pid) == 0
      respond({:ok, jwks([ctx.a])})
      sync(pid)
      assert {:ok, [_]} = Source.lookup(name, "a", refresh: false)
    end

    test "is unready when the source is unready" do
      {name, pid} = start(fetch: gated_fetch())
      respond({:error, :down})
      sync(pid)
      assert Source.lookup(name, "a", refresh: false) == :unready
    end
  end

  describe "lookup/2 on sources without keys" do
    test "is unready for a source that is not running" do
      TelemetryHelper.attach(:no_such_source)
      assert Source.lookup(:no_such_source, "a") == :unready
      assert Source.status(:no_such_source) == :unready

      assert_receive {:telemetry, [:joken_jwks, :source, :lookup], _, %{result: :unready}}
    end

    test "is unready without fetching when the source is unready" do
      {name, _pid} = start(fetch: gated_fetch())
      respond({:error, :down})
      assert Source.lookup(name, "a") == :unready
      refute_received {:fetch, _}
    end

    test "waits for the first fetch while loading", ctx do
      {name, _pid} = start(fetch: gated_fetch())
      task = Task.async(fn -> Source.lookup(name, "a") end)
      respond({:ok, jwks([ctx.a])})
      assert {:ok, [%Key{kid: "a"}]} = Task.await(task)
    end

    test "is unready when the first fetch fails while waiting" do
      {name, _pid} = start(fetch: gated_fetch())
      task = Task.async(fn -> Source.lookup(name, "a") end)
      respond({:error, :down})
      assert Task.await(task) == :unready
    end

    test "misses on an empty but successful set" do
      {name, _pid} = start(fetch: static(jwks([])), initial_fetch: :sync, unknown_kid_cooldown: 0)
      assert Source.status(name) == :ready
      assert Source.lookup(name, nil) == :miss
    end
  end

  describe "unknown kids" do
    test "a miss refreshes and finds a rotated-in key", ctx do
      {fetch, agent} = agent_fetch({:ok, jwks([ctx.a])})
      {name, _pid} = start(fetch: fetch, initial_fetch: :sync)
      TelemetryHelper.attach(name)

      Agent.update(agent, fn _ -> {:ok, jwks([ctx.a, ctx.b])} end)
      assert {:ok, [%Key{kid: "b"}]} = Source.lookup(name, "b")
      assert_refresh_started(:unknown_kid)
    end

    test "rotated-out kids disappear", ctx do
      {fetch, agent} = agent_fetch({:ok, jwks([ctx.a, ctx.b])})
      {name, _pid} = start(fetch: fetch, initial_fetch: :sync)

      Agent.update(agent, fn _ -> {:ok, jwks([ctx.b, ctx.c])} end)
      assert :ok = Source.refresh(name)
      assert {:ok, [_]} = Source.lookup(name, "c")
      assert Source.lookup(name, "a") == :miss
    end

    test "concurrent misses cause a single fetch", ctx do
      {name, pid} = start(fetch: gated_fetch())
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      tasks = for _ <- 1..20, do: Task.async(fn -> Source.lookup(name, "b") end)
      assert_receive {:fetch, worker}
      wait_until(fn -> waiters(pid) == 20 end)
      send(worker, {:respond, {:ok, jwks([ctx.a, ctx.b])}})

      for task <- tasks, do: assert({:ok, [%Key{kid: "b"}]} = Task.await(task))
      sync(pid)
      refute_received {:fetch, _}
    end

    test "are rate limited by the cooldown", ctx do
      {name, pid} = start(fetch: gated_fetch(), unknown_kid_cooldown: 5_000)
      TelemetryHelper.attach(name)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      task = Task.async(fn -> Source.lookup(name, "b") end)
      respond({:ok, jwks([ctx.a])})
      assert Task.await(task) == :miss
      {_, _, delay} = cooldown = last_timer(:cooldown)
      assert delay == 5_000

      assert Source.lookup(name, "b") == :miss

      assert_receive {:telemetry, [:joken_jwks, :source, :refresh_skipped], _,
                      %{reason: :cooldown}}

      refute_received {:fetch, _}

      fire(cooldown)
      sync(pid)
      task = Task.async(fn -> Source.lookup(name, "b") end)
      respond({:ok, jwks([ctx.a, ctx.b])})
      assert {:ok, _} = Task.await(task)
    end

    test "a zero cooldown refreshes on every miss", ctx do
      {name, pid} = start(fetch: gated_fetch(), unknown_kid_cooldown: 0)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      for _ <- 1..2 do
        task = Task.async(fn -> Source.lookup(name, "b") end)
        respond({:ok, jwks([ctx.a])})
        assert Task.await(task) == :miss
      end

      refute_received {:timer_set, _, _, {Source, :cooldown, _}, _}
    end

    test "a miss joins a refresh in flight even during the cooldown", ctx do
      {name, pid} = start(fetch: gated_fetch())
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      task = Task.async(fn -> Source.lookup(name, "b") end)
      respond({:ok, jwks([ctx.a])})
      assert Task.await(task) == :miss

      refresh = Task.async(fn -> Source.refresh(name) end)
      assert_receive {:fetch, worker}
      lookup = Task.async(fn -> Source.lookup(name, "b") end)
      wait_until(fn -> waiters(pid) == 2 end)
      send(worker, {:respond, {:ok, jwks([ctx.a, ctx.b])}})

      assert :ok = Task.await(refresh)
      assert {:ok, _} = Task.await(lookup)
    end

    test "a lookup within the cooldown does not call the source", ctx do
      {name, pid} = start(fetch: gated_fetch(), unknown_kid_cooldown: 5_000)
      TelemetryHelper.attach(name)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      task = Task.async(fn -> Source.lookup(name, "b") end)
      respond({:ok, jwks([ctx.a])})
      assert Task.await(task) == :miss

      # A call to the suspended source would time out.
      :ok = :sys.suspend(pid)
      assert Source.lookup(name, "b", timeout: 100) == :miss

      assert_received {:telemetry, [:joken_jwks, :source, :refresh_skipped], _,
                       %{source: ^name, reason: :cooldown}}

      :ok = :sys.resume(pid)

      # A refresh within the cooldown leaves it in force once it ends.
      refresh = Task.async(fn -> Source.refresh(name) end)
      respond({:ok, jwks([ctx.a])})
      assert Task.await(refresh) == :ok
      :ok = :sys.suspend(pid)
      assert Source.lookup(name, "c", timeout: 100) == :miss

      assert_received {:telemetry, [:joken_jwks, :source, :refresh_skipped], _,
                       %{source: ^name, reason: :cooldown}}

      :ok = :sys.resume(pid)
      refute_received {:fetch, _}
    end

    test "a pid source applies the cooldown in the source process", ctx do
      {name, pid} = start(fetch: gated_fetch(), unknown_kid_cooldown: 5_000)
      TelemetryHelper.attach(name)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      task = Task.async(fn -> Source.lookup(pid, "b") end)
      respond({:ok, jwks([ctx.a])})
      assert Task.await(task) == :miss

      assert Source.lookup(pid, "b") == :miss

      assert_received {:telemetry, [:joken_jwks, :source, :refresh_skipped], _,
                       %{source: ^name, reason: :cooldown}}

      refute_received {:fetch, _}
    end

    test "do not fetch for a kid that another refresh added meanwhile", ctx do
      {name, pid} = start(fetch: gated_fetch(), unknown_kid_cooldown: 0)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      refresh = Task.async(fn -> Source.refresh(name) end)
      respond({:ok, jwks([ctx.a, ctx.b])})
      assert Task.await(refresh) == :ok

      # The call a lookup of "b" makes when it read the table before that refresh.
      assert GenServer.call(pid, {:refresh, {:unknown_kid, {:kid, "b"}}}) == :ok
      assert :sys.get_state(pid).refresh == nil
    end
  end

  ## Refreshing

  describe "refresh/2" do
    test "refreshes and returns :ok", ctx do
      {name, pid} = start(fetch: gated_fetch())
      TelemetryHelper.attach(name)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      task = Task.async(fn -> Source.refresh(name) end)
      respond({:ok, jwks([ctx.a, ctx.b])})
      assert Task.await(task) == :ok
      assert_refresh_started(:manual)

      assert_receive {:telemetry, [:joken_jwks, :source, :refresh, :stop], %{duration: _},
                      %{trigger: :manual, outcome: :ok, key_count: 2, error: nil}}
    end

    test "joins a refresh in flight", ctx do
      {name, pid} = start(fetch: gated_fetch())
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      first = Task.async(fn -> Source.refresh(name) end)
      assert_receive {:fetch, worker}
      second = Task.async(fn -> Source.refresh(name) end)
      wait_until(fn -> waiters(pid) == 2 end)
      send(worker, {:respond, {:ok, jwks([ctx.a])}})

      assert Task.await(first) == :ok
      assert Task.await(second) == :ok
      sync(pid)
      refute_received {:fetch, _}
    end

    test "joins the initial fetch" do
      {name, pid} = start(fetch: gated_fetch())
      task = Task.async(fn -> Source.refresh(name) end)
      wait_until(fn -> waiters(pid) == 1 end)
      respond({:error, :down})
      assert Task.await(task) == {:error, :down}
    end

    test "is not limited by the unknown-kid cooldown", ctx do
      {fetch, _agent} = agent_fetch({:ok, jwks([ctx.a])})
      {name, _pid} = start(fetch: fetch, initial_fetch: :sync)
      assert Source.lookup(name, "b") == :miss
      assert Source.refresh(name) == :ok
      assert Source.refresh(name) == :ok
    end

    test "returns :timeout when the refresh takes too long" do
      {name, _pid} = start(fetch: gated_fetch())
      assert Source.refresh(name, timeout: 10) == {:error, :timeout}
    end

    test "returns :noproc when the source is not running" do
      assert Source.refresh(:no_such_source) == {:error, :noproc}
    end
  end

  describe "failed refreshes" do
    setup do
      name = unique_name()
      TelemetryHelper.attach(name)
      %{name: name}
    end

    test "never crash the source", %{name: name} = ctx do
      document = jwks([ctx.a])

      cases = [
        {fn -> raise "boom" end, {:error, {:crash, :error, %RuntimeError{message: "boom"}}}},
        {fn -> throw(:ball) end, {:error, {:crash, :throw, :ball}}},
        {fn -> exit(:bye) end, {:error, {:crash, :exit, :bye}}},
        {fn -> :garbage end, {:error, {:invalid_result, :garbage}}},
        {fn -> {:ok, "not a map"} end, {:error, :invalid_jwks}},
        {fn -> {:ok, document, :meta} end, {:error, {:invalid_result, {:ok, document, :meta}}}},
        {fn -> {:ok, document, %{max_age: -1}} end,
         {:error, {:invalid_result, {:ok, document, %{max_age: -1}}}}},
        {fn -> {:error, :nope} end, {:error, :nope}}
      ]

      for {fetch, expected} <- cases do
        {_, pid} = start(name: name, fetch: fetch, initial_fetch: :sync)
        assert Source.refresh(name) == expected
        assert Process.alive?(pid)
        assert Source.status(name) == :unready
        stop_supervised!({Source, name})
      end
    end

    test "emit an exception event when the fetch raises", %{name: name} do
      start(name: name, fetch: fn -> raise "boom" end, initial_fetch: :sync)

      assert_receive {:telemetry, [:joken_jwks, :source, :refresh, :exception], %{duration: _},
                      %{
                        trigger: :initial,
                        kind: :error,
                        reason: %RuntimeError{},
                        stacktrace: [_ | _]
                      }}

      refute_received {:telemetry, [:joken_jwks, :source, :refresh, :stop], _, _}
    end

    test "emit a stop event with the error", %{name: name} do
      start(name: name, fetch: fn -> {:error, :nope} end, initial_fetch: :sync)

      assert_receive {:telemetry, [:joken_jwks, :source, :refresh, :stop], _,
                      %{outcome: :error, error: :nope, key_count: nil}}
    end

    test "are logged with the source name", %{name: name} do
      log =
        capture_log(fn ->
          start(name: name, fetch: fn -> {:error, :nope} end, initial_fetch: :sync)
        end)

      assert log =~ inspect(name)
      assert log =~ "failed to refresh: :nope"
    end

    test "a killed fetch process is a failure", %{name: name} do
      {_, pid} = start(name: name, fetch: gated_fetch())
      task = Task.async(fn -> Source.refresh(name) end)
      assert_receive {:fetch, worker}
      wait_until(fn -> waiters(pid) == 1 end)
      Process.exit(worker, :kill)
      assert Task.await(task) == {:error, {:crash, :exit, :killed}}
      assert Source.status(name) == :unready
    end

    test "a fetch that outlives fetch_timeout is killed", %{name: name} do
      {_, pid} = start(name: name, fetch: gated_fetch(), fetch_timeout: 1_000)
      assert_receive {:fetch, worker}
      monitor = Process.monitor(worker)
      {_, _, delay} = timeout = last_timer(:fetch_timeout)
      assert delay == 1_000

      fire(timeout)
      assert_receive {:DOWN, ^monitor, :process, ^worker, :killed}
      sync(pid)
      assert Source.status(name) == :unready

      assert_receive {:telemetry, [:joken_jwks, :source, :refresh, :stop], _,
                      %{outcome: :error, error: :timeout}}
    end

    test "do not drop keys and make the source degraded", ctx do
      {fetch, agent} = agent_fetch({:ok, jwks([ctx.a])})
      {name, _pid} = start(fetch: fetch, initial_fetch: :sync)
      TelemetryHelper.attach(name)

      Agent.update(agent, fn _ -> {:error, :down} end)
      assert Source.refresh(name) == {:error, :down}
      assert Source.status(name) == :degraded
      assert Source.ready?(name)
      assert {:ok, _} = Source.lookup(name, "a")

      assert_receive {:telemetry, [:joken_jwks, :source, :status], _,
                      %{from: :ready, to: :degraded}}

      Agent.update(agent, fn _ -> {:ok, jwks([ctx.a])} end)
      assert Source.refresh(name) == :ok
      assert Source.status(name) == :ready

      assert_receive {:telemetry, [:joken_jwks, :source, :status], _,
                      %{from: :degraded, to: :ready}}
    end

    test "an unready source recovers on the next success", ctx do
      {fetch, agent} = agent_fetch({:error, :down})
      {name, _pid} = start(fetch: fetch, initial_fetch: :sync)
      assert Source.status(name) == :unready

      Agent.update(agent, fn _ -> {:ok, jwks([ctx.a])} end)
      assert Source.refresh(name) == :ok
      assert Source.status(name) == :ready
    end
  end

  ## Scheduling

  describe "scheduling" do
    test "refreshes periodically after a success", ctx do
      {name, pid} = start(fetch: gated_fetch(), refresh_interval: 1_000)
      TelemetryHelper.attach(name)
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      {_, _, delay} = timer = last_timer(:refresh)
      assert delay == 1_000

      fire(timer)
      respond({:ok, jwks([ctx.a])})
      assert_refresh_started(:periodic)
    end

    test "honours meta.max_age between the floor and refresh_interval", ctx do
      cases = [{5_000, 5_000}, {10, 1_000}, {0, 1_000}, {1_000_000_000, 60_000}]

      for {max_age, expected} <- cases do
        {_, pid} =
          start(
            fetch: static_meta(jwks([ctx.a]), %{max_age: max_age}),
            initial_fetch: :sync,
            refresh_interval: 60_000,
            min_refresh_interval: 1_000
          )

        sync(pid)
        assert {_, _, ^expected} = last_timer(:refresh)
      end
    end

    test "backs off exponentially with jitter, capped at refresh_interval", ctx do
      name = unique_name()
      TelemetryHelper.attach(name)

      {_, pid} =
        start(
          name: name,
          fetch: gated_fetch(),
          failure_retry_interval: 100,
          refresh_interval: 1_000
        )

      respond({:error, :down})

      for cap <- [100, 200, 400, 800, 1_000, 1_000] do
        sync(pid)
        {_, _, delay} = timer = last_timer(:refresh)
        assert delay in div(cap, 2)..cap, "delay #{delay} outside #{div(cap, 2)}..#{cap}"
        fire(timer)
        respond({:error, :down})
        assert_refresh_started(:retry)
      end

      # The last retry is answered above; a success resets the backoff.
      sync(pid)
      fire(last_timer(:refresh))
      respond({:ok, jwks([ctx.a])})
      sync(pid)
      assert {_, _, 1_000} = last_timer(:refresh)
    end

    test "a success resets the backoff", ctx do
      {name, pid} = start(fetch: gated_fetch(), failure_retry_interval: 100)
      respond({:error, :down})
      sync(pid)

      for _ <- 1..3 do
        sync(pid)
        fire(last_timer(:refresh))
        respond({:error, :down})
      end

      sync(pid)
      fire(last_timer(:refresh))
      respond({:ok, jwks([ctx.a])})
      sync(pid)

      task = Task.async(fn -> Source.refresh(name) end)
      respond({:error, :down})
      Task.await(task)
      {_, _, delay} = last_timer(:refresh)
      assert delay in 50..100
    end

    test "jitter varies the retry delay" do
      delays =
        for _ <- 1..10 do
          {name, pid} =
            start(
              fetch: fn -> {:error, :down} end,
              initial_fetch: :sync,
              failure_retry_interval: 1_000_000
            )

          sync(pid)
          {_, _, delay} = last_timer(:refresh)
          stop_supervised!({Source, name})
          delay
        end

      assert length(Enum.uniq(delays)) > 1
    end

    test "a manual refresh replaces the scheduled one", ctx do
      {name, pid} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync)
      TelemetryHelper.attach(name)
      stale = last_timer(:refresh)

      assert Source.refresh(name) == :ok
      fresh = last_timer(:refresh)

      fire(stale)
      sync(pid)

      refute_received {:telemetry, [:joken_jwks, :source, :refresh, :start], _,
                       %{trigger: :periodic}}

      fire(fresh)
      assert_refresh_started(:periodic)
    end

    test "a refresh timer firing during a refresh does not start another", ctx do
      {name, pid} = start(fetch: gated_fetch())
      respond({:ok, jwks([ctx.a])})
      sync(pid)
      timer = last_timer(:refresh)

      task = Task.async(fn -> Source.refresh(name) end)
      assert_receive {:fetch, worker}
      fire(timer)
      _ = :sys.get_state(pid)
      refute_received {:fetch, _}

      send(worker, {:respond, {:ok, jwks([ctx.a])}})
      assert Task.await(task) == :ok
    end
  end

  describe "max_age" do
    test "discards keys that outlive max_age", ctx do
      {name, pid} = start(fetch: gated_fetch(), max_age: 5_000, refresh_interval: 1_000)
      TelemetryHelper.attach(name)
      respond({:ok, jwks([ctx.a, ctx.nokid])})
      sync(pid)

      {_, _, delay} = expire = last_timer(:expire)
      assert delay == 5_000

      log =
        capture_log(fn ->
          fire(expire)
          sync(pid)
        end)

      assert log =~ "discarded its keys"
      assert Source.status(name) == :unready
      assert Source.lookup(name, "a") == :unready
      assert Source.lookup(name, nil) == :unready

      assert_receive {:telemetry, [:joken_jwks, :source, :status], _,
                      %{from: :ready, to: :unready}}

      assert [{:status, :unready}] = :ets.tab2list(:sys.get_state(pid).table)
    end

    test "restarts the clock on every success", ctx do
      {name, pid} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync)
      stale = last_timer(:expire)
      assert Source.refresh(name) == :ok

      fire(stale)
      sync(pid)
      assert Source.status(name) == :ready
    end

    test "does not expire keys with max_age: :infinity", ctx do
      {_, pid} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync, max_age: :infinity)
      sync(pid)
      refute_received {:timer_set, _, _, {Source, :expire, _}, _}
    end
  end

  ## Process structure

  describe "process structure" do
    test "a killed source takes its fetch down" do
      {_name, pid} = start(fetch: gated_fetch())
      assert_receive {:fetch, worker}
      ref = Process.monitor(worker)

      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^worker, :killed}
    end

    test "a restarted source gets a fresh table and no collision (#40)", ctx do
      name = unique_name()

      pid =
        start_supervised!(
          {Source, name: name, fetch: static(jwks([ctx.a])), initial_fetch: :sync}
        )

      old_table = :sys.get_state(pid).table

      ref = Process.monitor(pid)
      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}

      wait_until(fn -> GenServer.whereis(name) not in [nil, pid] end)
      new_pid = GenServer.whereis(name)
      new_table = :sys.get_state(new_pid).table

      assert new_table != old_table
      assert :ets.info(old_table) == :undefined
      assert {:ok, _} = Source.lookup(name, "a")
    end

    test "can be stopped and started again under the same name", ctx do
      name = unique_name()
      spec = {Source, name: name, fetch: static(jwks([ctx.a])), initial_fetch: :sync}

      for _ <- 1..3 do
        start_supervised!(spec)
        assert {:ok, _} = Source.lookup(name, "a")
        stop_supervised!({Source, name})
        assert :persistent_term.get({Source, name}, nil) == nil
      end
    end

    test "tolerates a stale table entry after a brutal kill", ctx do
      name = unique_name()
      spec = {Source, name: name, fetch: static(jwks([ctx.a])), initial_fetch: :sync}
      pid = start_supervised!(Supervisor.child_spec(spec, restart: :temporary))

      ref = Process.monitor(pid)
      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}

      assert :persistent_term.get({Source, name}, nil) != nil
      assert Source.lookup(name, "a") == :unready
      assert Source.status(name) == :unready

      # Certificate memo reads and writes find no table either.
      assert Source.cached(name, {:chain, "chain", "policy"}) == :error
      assert Source.cache(name, {:chain, "chain", "policy"}, :result) == :ok
    end

    test "stopping the source kills a refresh in flight" do
      {name, _pid} = start(fetch: gated_fetch())
      assert_receive {:fetch, worker}
      ref = Process.monitor(worker)
      stop_supervised!({Source, name})
      assert_receive {:DOWN, ^ref, :process, ^worker, :killed}
    end

    test "the fetch process carries $callers and $ancestors like a Task" do
      test = self()

      fetch = fn ->
        send(test, {:lineage, Process.get(:"$callers"), Process.get(:"$ancestors")})
        {:ok, jwks([])}
      end

      {_name, pid} = start(fetch: fetch)
      assert_receive {:lineage, [^pid], [^pid | ancestors]}
      assert test in ancestors
    end

    test "a wait with nothing in flight returns at once", ctx do
      # A lookup that saw :loading can reach the source after the first fetch
      # ended; the wait must then return instead of starting a fetch.
      {_name, pid} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync)
      _initial = last_timer(:fetch_timeout)
      assert GenServer.call(pid, {:refresh, :wait}) == :ok
      refute_received {:timer_set, _, _, {Source, :fetch_timeout, _}, _}
    end

    test "ignores unknown messages and stale timers", ctx do
      {name, pid} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync)
      send(pid, :junk)
      send(pid, {Source, :refresh, make_ref()})
      send(pid, {Source, :nope, make_ref()})
      sync(pid)
      assert Source.status(name) == :ready
    end

    test "works with the default timer", ctx do
      {name, pid} =
        start(
          fetch: static(jwks([ctx.a])),
          initial_fetch: :sync,
          timer: nil,
          refresh_interval: 1
        )

      TelemetryHelper.attach(name)
      assert_refresh_started(:periodic)
      assert Process.alive?(pid)
    end
  end

  describe "names" do
    test "supports Registry via names, with and without a value", ctx do
      registry = :"registry_#{System.unique_integer([:positive])}"
      start_supervised!({Registry, keys: :unique, name: registry})
      document = jwks([ctx.a])

      plain = {:via, Registry, {registry, "tenant-1"}}
      start(name: plain, fetch: static(document), initial_fetch: :sync)
      assert {:ok, _} = Source.lookup(plain, "a")

      start(name: {:via, Registry, {registry, "tenant-2", :value}}, fetch: static(document))
      tenant2 = {:via, Registry, {registry, "tenant-2"}}
      wait_until(fn -> Source.ready?(tenant2) end)

      # The key-only form must hit the fast path, not just the call fallback.
      pid = GenServer.whereis(tenant2)
      :sys.suspend(pid)
      assert {:ok, _} = Source.lookup(tenant2, "a")
      :sys.resume(pid)
    end

    test "supports dynamic sources under a DynamicSupervisor", ctx do
      registry = :"registry_#{System.unique_integer([:positive])}"
      start_supervised!({Registry, keys: :unique, name: registry})
      sup = start_supervised!(DynamicSupervisor)

      names =
        for tenant <- 1..3 do
          name = {:via, Registry, {registry, tenant}}
          spec = {Source, name: name, fetch: static(jwks([ctx.a])), initial_fetch: :sync}
          {:ok, _} = DynamicSupervisor.start_child(sup, spec)
          name
        end

      for name <- names, do: assert({:ok, _} = Source.lookup(name, "a"))

      [first | _] = names
      :ok = DynamicSupervisor.terminate_child(sup, GenServer.whereis(first))
      assert :persistent_term.get({Source, first}, nil) == nil
      assert Source.lookup(first, "a") == :unready
    end

    test "supports global names", ctx do
      name = {:global, {__MODULE__, System.unique_integer()}}
      {_, pid} = start(name: name, fetch: static(jwks([ctx.a])), initial_fetch: :sync)

      # A local global source is read from its table, not through a call.
      :ok = :sys.suspend(pid)
      assert {:ok, _} = Source.lookup(name, "a", timeout: 100)
      :ok = :sys.resume(pid)
    end

    test "several sources fit in one supervisor", ctx do
      {first, _} = start(fetch: static(jwks([ctx.a])), initial_fetch: :sync)
      {second, _} = start(fetch: static(jwks([ctx.b])), initial_fetch: :sync)
      assert {:ok, _} = Source.lookup(first, "a")
      assert {:ok, _} = Source.lookup(second, "b")
    end
  end

  defp static_meta(document, meta), do: fn -> {:ok, document, meta} end
end
