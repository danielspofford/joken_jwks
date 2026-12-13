defmodule JokenJwks.DynamicSourcesTest do
  # Sources started at runtime under a DynamicSupervisor and addressed through
  # a Registry, with no code beyond what JokenJwks.Source already offers.
  use ExUnit.Case, async: true

  import JokenJwks.TestKeys

  alias JokenJwks.Source

  @moduletag :capture_log

  setup do
    id = System.unique_integer([:positive])
    registry = :"dynamic_registry_#{id}"
    supervisor = :"dynamic_supervisor_#{id}"
    start_supervised!({Registry, keys: :unique, name: registry})
    start_supervised!({DynamicSupervisor, name: supervisor, strategy: :one_for_one})
    %{registry: registry, supervisor: supervisor}
  end

  ## Helpers

  defp via(ctx, tenant), do: {:via, Registry, {ctx.registry, tenant}}

  defp start_source(ctx, tenant, pairs, opts \\ []) do
    keys = Enum.map(pairs, &elem(&1, 1))

    spec =
      {Source,
       Keyword.merge(
         [name: via(ctx, tenant), fetch: fn -> {:ok, jwks(keys)} end, initial_fetch: :sync],
         opts
       )}

    {:ok, pid} = DynamicSupervisor.start_child(ctx.supervisor, spec)
    pid
  end

  defp verify(token, sources) do
    Joken.verify(token, nil, [{JokenJwks, sources: sources}])
  end

  defp signed({private, public}, claims \\ %{"sub" => "test"}) do
    token(private, "RS256", Map.take(public, ["kid"]), claims)
  end

  test "tokens verify against sources started at runtime", ctx do
    a = keypair(:rsa, %{"kid" => "a"})
    b = keypair(:rsa, %{"kid" => "b"})
    start_source(ctx, "tenant-a", [a])
    start_source(ctx, "tenant-b", [b])

    assert {:ok, _} = verify(signed(a), via(ctx, "tenant-a"))
    assert {:ok, _} = verify(signed(b), via(ctx, "tenant-b"))
    assert verify(signed(a), via(ctx, "tenant-b")) == {:error, :no_matching_key}
    assert {:ok, _} = verify(signed(b), [via(ctx, "tenant-a"), via(ctx, "tenant-b")])
  end

  test "lookups through a via name read ETS without calling the source", ctx do
    a = keypair(:rsa, %{"kid" => "a"})
    pid = start_source(ctx, "tenant-a", [a])

    :sys.suspend(pid)
    assert {:ok, _} = verify(signed(a), via(ctx, "tenant-a"))
    :sys.resume(pid)
  end

  test "a via name with a Registry value resolves like the plain key", ctx do
    a = keypair(:rsa, %{"kid" => "a"})
    name = {:via, Registry, {ctx.registry, "tenant-a", :meta}}

    {:ok, pid} =
      DynamicSupervisor.start_child(
        ctx.supervisor,
        {Source, name: name, fetch: fn -> {:ok, jwks([elem(a, 1)])} end, initial_fetch: :sync}
      )

    # Both forms reach the table directly, without calling the source.
    :sys.suspend(pid)
    assert {:ok, _} = verify(signed(a), name)
    assert {:ok, _} = verify(signed(a), via(ctx, "tenant-a"))
    :sys.resume(pid)
  end

  test "a stopped source is not ready, and a new one can take its name", ctx do
    old = keypair(:rsa, %{"kid" => "old"})
    new = keypair(:rsa, %{"kid" => "new"})
    pid = start_source(ctx, "tenant", [old])
    assert {:ok, _} = verify(signed(old), via(ctx, "tenant"))

    :ok = DynamicSupervisor.terminate_child(ctx.supervisor, pid)
    # The published table ID goes with the source, so nothing leaks per name.
    assert :persistent_term.get({Source, via(ctx, "tenant")}, nil) == nil
    assert verify(signed(old), via(ctx, "tenant")) == {:error, :jwks_not_ready}
    assert Source.status(via(ctx, "tenant")) == :unready

    start_source(ctx, "tenant", [new])
    assert {:ok, _} = verify(signed(new), via(ctx, "tenant"))
    assert verify(signed(old), via(ctx, "tenant")) == {:error, :no_matching_key}
  end

  test "a killed source is restarted under its name with a fresh table", ctx do
    a = keypair(:rsa, %{"kid" => "a"})
    pid = start_source(ctx, "tenant", [a])
    table = :sys.get_state(pid).table
    ref = Process.monitor(pid)

    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^ref, :process, ^pid, :killed}

    new_pid = wait_for_restart(ctx, "tenant", pid)
    assert :sys.get_state(new_pid).table != table
    assert {:ok, _} = verify(signed(a), via(ctx, "tenant"))
  end

  test "starting a second source with a taken name fails without disturbing the first", ctx do
    a = keypair(:rsa, %{"kid" => "a"})
    pid = start_source(ctx, "tenant", [a])

    assert {:error, {:already_started, ^pid}} =
             DynamicSupervisor.start_child(
               ctx.supervisor,
               {Source, name: via(ctx, "tenant"), fetch: fn -> {:ok, jwks([])} end}
             )

    assert {:ok, _} = verify(signed(a), via(ctx, "tenant"))
  end

  test "many sources start, stop and restart under the same names", ctx do
    tenants = for i <- 1..25, do: "tenant-#{i}"
    first = Map.new(tenants, &{&1, keypair(:rsa, %{"kid" => &1})})
    second = Map.new(tenants, &{&1, keypair(:rsa, %{"kid" => &1})})

    pids =
      tenants
      |> Task.async_stream(&start_source(ctx, &1, [first[&1]]))
      |> Enum.map(fn {:ok, pid} -> pid end)

    for tenant <- tenants, do: assert({:ok, _} = verify(signed(first[tenant]), via(ctx, tenant)))

    for pid <- pids, do: :ok = DynamicSupervisor.terminate_child(ctx.supervisor, pid)

    tenants
    |> Task.async_stream(&start_source(ctx, &1, [second[&1]]))
    |> Stream.run()

    for tenant <- tenants do
      assert {:ok, _} = verify(signed(second[tenant]), via(ctx, tenant))
      assert verify(signed(first[tenant]), via(ctx, tenant)) == {:error, :signature_error}
    end
  end

  defp wait_for_restart(ctx, tenant, old_pid) do
    case Registry.lookup(ctx.registry, tenant) do
      [{pid, _}] when pid != old_pid -> pid
      _ -> wait_for_restart(ctx, tenant, old_pid)
    end
  end
end
