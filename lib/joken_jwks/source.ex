defmodule JokenJwks.Source do
  @moduledoc """
  A process that fetches one JWKS, caches its keys and keeps them fresh.

  Start one source per JWKS in your own supervision tree. The library starts
  no processes of its own.

      children = [
        {JokenJwks.Source, name: MyApp.Auth0Keys, fetch: {MyApp.Auth0, :fetch_jwks, []}}
      ]

  Any GenServer name works, including `{:via, Registry, ...}`, so sources can
  also be started on demand under a `DynamicSupervisor`. `child_spec/1` uses
  `{JokenJwks.Source, name}` as the child ID, so several sources fit in one
  supervisor.

  ## Options

    * `:name` (required) - the GenServer name: an atom, `{:global, term}` or
      `{:via, module, term}`.

    * `:fetch` - how to get the JWKS document: a zero-arity function or an
      `{module, function, args}` tuple. It must return one of:

        * `{:ok, jwks}` - `jwks` is the decoded JWKS document (string keys);
        * `{:ok, jwks, meta}` - `meta` is a map; its optional `:max_age` is
          how long, in milliseconds, the document may be cached (for example
          from HTTP cache headers);
        * `{:error, reason}`.

      Anything else, and any raise, throw or exit inside the function, is a
      failed refresh. The source itself never crashes because of a fetch.

    * `:http` - fetch over HTTP with `{adapter, adapter_opts}`, where
      `adapter` implements `JokenJwks.HTTP` (for example
      `JokenJwks.HTTP.Req` or `JokenJwks.HTTP.Tesla`) and `adapter_opts`
      is a keyword list with the document's `:url` (required) and the
      adapter's own options. The source fetches through
      `JokenJwks.HTTP.Fetcher`, which also turns `Cache-Control` headers into
      `meta.max_age`. The adapter is checked when the source starts: it must
      be loadable and export `request/5`, a built-in adapter whose HTTP
      client is not in your dependencies fails the start with a message
      naming the dependency to add, and an adapter that implements
      `c:JokenJwks.HTTP.validate/1` has `adapter_opts` checked by it.
      Exactly one of `:fetch` and `:http` is required.

    * `:refresh_interval` - milliseconds between successful refreshes.
      Defaults to one hour.

    * `:min_refresh_interval` - the shortest delay a `meta.max_age` can
      schedule. Defaults to one minute.

    * `:failure_retry_interval` - the base delay of the retry backoff after a
      failed refresh. Defaults to 10 seconds.

    * `:max_age` - milliseconds after the last successful refresh at which the
      keys are discarded, or `:infinity`. It must be greater than
      `:refresh_interval`. Defaults to 24 hours.

    * `:unknown_kid_cooldown` - the shortest time between two refreshes
      triggered by lookups of unknown kids. `0` disables the cooldown.
      Defaults to 5 minutes.

    * `:fetch_timeout` - milliseconds a single fetch may run before it is
      killed and counted as failed with reason `:timeout`. Defaults to 10
      seconds.

    * `:initial_fetch` - `:async` (default) starts the source at once and
      fetches in the background. `:sync` makes `start_link/1` wait until the
      first fetch ends. A failed first fetch still starts the source, in
      status `:unready`.

    * `:timer` - a `{module, arg}` that schedules the source's timers instead
      of `Process.send_after/3`. `module.send_after(arg, pid, message, delay)`
      must arrange for `message` to reach `pid` and return a reference that
      `module.cancel(arg, reference)` accepts. Meant for tests that drive
      scheduling without waiting.

  Invalid options raise `ArgumentError` from `start_link/1` and `child_spec/1`.

  ## Reading keys

  `init/1` creates the source's ETS table. The table is owned by the source
  process, so it dies with it and a restarted source never collides with
  its previous table. The table ID is published in `:persistent_term` under
  a key derived from the source name, and readers go straight to ETS: a
  lookup that finds its keys never calls the source process.

  Use the same name to read that you used to start the source. For
  `{:via, Registry, {registry, key, value}}` names, `{:via, Registry,
  {registry, key}}` also works. Any other way of addressing the source (a
  pid, or a `{:global, term}` source on another node) falls back to a call
  to the source process.

  `:persistent_term` is updated when a source starts and erased when it
  stops, which triggers a global garbage collection pass. That is cheap for
  sources started and stopped occasionally, including dynamic ones, but not
  for thousands of starts per second.

  ## Status

  `status/1` returns one of:

    * `:loading` - the first fetch has not ended yet;
    * `:ready` - keys are available and the last refresh succeeded;
    * `:degraded` - keys are available but the last refresh failed;
    * `:unready` - there are no keys: the first fetch failed, or the keys
      outlived `:max_age`. A source that is not running is also `:unready`.

  A successful refresh with no usable keys is still `:ready`; every lookup
  then misses.

  ## Refreshing

  A refresh runs in a separate process that the source spawns and monitors,
  so a crashing or hanging fetch cannot take the source down. Like a `Task`,
  that process has `$callers` and `$ancestors` set to the source followed by
  the source's own callers and ancestors, so test doubles that look up their
  owner through `$ancestors`, such as `Req.Test`, work from the process that
  started the source. `Mox` (which `Tesla.Test` uses) looks only at
  `$callers`, so a test that starts a source must allow it, before the
  source starts: `Mox.allow(MyMock, self(), fn -> GenServer.whereis(name) end)`.

  At most one refresh runs at a time. Manual refreshes, lookups that miss and
  lookups made while loading all join the refresh in flight instead of
  starting another.

  After a successful refresh the next one is scheduled after
  `:refresh_interval`, or, when the fetch returned `meta.max_age`, after
  `min(refresh_interval, max(max_age, min_refresh_interval))`.

  After a failed refresh the source retries with exponential backoff: the
  n-th consecutive failure waits a random delay between half and all of
  `failure_retry_interval * 2^(n - 1)`, capped at `:refresh_interval`. The
  jitter spreads retries from many nodes; the lower bound of half keeps a
  retry from firing immediately. A success resets the backoff. Any finished
  refresh, manual ones included, replaces the scheduled one.

  A lookup of a kid that is not in the table triggers a refresh with reason
  `:unknown_kid`, waits for it and reads again once. Such refreshes start at
  most once per `:unknown_kid_cooldown`; within the cooldown the lookup
  returns `:miss` without fetching (it still joins a refresh already in
  flight). Outside a refresh, a lookup within the cooldown reads that from
  the table and does not call the source process. A refresh for an unknown
  kid that another refresh has added since the lookup read the table does
  not fetch again.

  ## Telemetry

  The source emits these events. `source` in the metadata is the `:name`.

    * `[:joken_jwks, :source, :refresh, :start]` - a refresh started.
      Measurements: `monotonic_time`, `system_time`. Metadata: `source`,
      `reason` (`:initial`, `:periodic`, `:manual`, `:unknown_kid` or
      `:retry`), `telemetry_span_context`.

    * `[:joken_jwks, :source, :refresh, :stop]` - a refresh ended with a
      result. Measurements: `monotonic_time`, `duration` (native units).
      Metadata: as for `:start`, plus `outcome` (`:ok` or `:error`),
      `key_count` (the number of usable keys, or `nil` on error) and `error`
      (the reason, or `nil` on success).

    * `[:joken_jwks, :source, :refresh, :exception]` - the fetch raised,
      threw, exited or its process died. No `:stop` event follows.
      Measurements: `monotonic_time`, `duration`. Metadata: `source`,
      `telemetry_span_context`, `kind`, `reason` and `stacktrace`. Here
      `reason` is the exception's reason, which replaces the refresh reason
      of `:start`; `stacktrace` is `[]` when the process died without
      raising.

    * `[:joken_jwks, :source, :status]` - the status changed. Measurements:
      none. Metadata: `source`, `from`, `to`.

    * `[:joken_jwks, :source, :lookup]` - `lookup/2` returned. Emitted in the
      caller's process. Measurements: none. Metadata: `source` (as passed to
      `lookup/2`), `kid`, `result` (`:hit`, `:miss` or `:unready`).

    * `[:joken_jwks, :source, :refresh_skipped]` - an unknown-kid refresh was
      not started because of the cooldown. Measurements: none. Metadata:
      `source`, `reason` (`:cooldown`).

  Failed refreshes and discarded keys are also logged with `Logger` at the
  warning level.
  """

  use GenServer

  require Logger

  alias JokenJwks.{Key, KeySet}

  @typedoc "A source name, as given in the `:name` option, or a pid."
  @type source :: GenServer.server()

  @type status :: :loading | :ready | :degraded | :unready

  @type fetch_result ::
          {:ok, map()}
          | {:ok, map(), %{optional(:max_age) => non_neg_integer()}}
          | {:error, term()}

  @defaults [
    refresh_interval: :timer.hours(1),
    min_refresh_interval: :timer.minutes(1),
    failure_retry_interval: :timer.seconds(10),
    max_age: :timer.hours(24),
    unknown_kid_cooldown: :timer.minutes(5),
    fetch_timeout: :timer.seconds(10),
    initial_fetch: :async,
    timer: nil
  ]

  @call_timeout :timer.seconds(15)
  @result_tag :"$joken_jwks_result"
  @ready [:ready, :degraded]

  ## Public API

  @doc """
  Returns a child specification with `{JokenJwks.Source, name}` as its ID.
  """
  @spec child_spec(keyword()) :: Supervisor.child_spec()
  def child_spec(opts) do
    opts = validate!(opts)

    %{
      id: {__MODULE__, Keyword.fetch!(opts, :name)},
      start: {__MODULE__, :start_link, [opts]}
    }
  end

  @doc """
  Starts a source linked to the caller. See the moduledoc for the options.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    opts = validate!(opts)
    GenServer.start_link(__MODULE__, opts, name: Keyword.fetch!(opts, :name))
  end

  @doc """
  Returns the keys for `kid`, or every usable key when `kid` is `nil`.

  On the happy path this reads the source's ETS table without calling the
  source process. When `kid` is not in the table, the lookup triggers a
  refresh limited by `:unknown_kid_cooldown`, waits for it and reads again
  once. While the source is `:loading`, the lookup waits for the first fetch.

  Lookups by kid return only keys carrying that kid, possibly several. Kid-less
  keys appear only in the `nil` lookup.

  Returns `:miss` when no key matches and `:unready` when the source has no
  keys (or is not running).

  ## Options

    * `:timeout` - how long to wait for a refresh. Defaults to 15 seconds.

    * `:refresh` - `false` makes the lookup read the table only: a miss
      returns `:miss` without triggering a refresh, and a `:loading` source
      returns `:unready` without waiting. Such a lookup never calls a local
      source process. `JokenJwks.DefaultResolver` uses it to read several
      sources before refreshing any. Defaults to `true`.
  """
  @spec lookup(source(), String.t() | nil, keyword()) :: {:ok, [Key.t()]} | :miss | :unready
  def lookup(source, kid, opts \\ []) when is_binary(kid) or is_nil(kid) do
    opts = Keyword.validate!(opts, timeout: @call_timeout, refresh: true)
    entry = if kid, do: {:kid, kid}, else: :all
    refresh? = opts[:refresh] != false

    result =
      case snapshot(source, entry) do
        {status, [_ | _] = keys} when status in @ready ->
          {:ok, keys}

        {status, _} when status in @ready and refresh? ->
          unknown(source, entry, opts)

        {status, _} when status in @ready ->
          :miss

        {:loading, _} when refresh? ->
          read_after(source, :wait, entry, opts)

        _unready ->
          :unready
      end

    :telemetry.execute([:joken_jwks, :source, :lookup], %{}, %{
      source: source,
      kid: kid,
      result: lookup_result(result)
    })

    result
  end

  @doc """
  Refreshes the keys now and waits for the result.

  Joins the refresh in flight if there is one. Not limited by the unknown-kid
  cooldown. Returns `{:error, :timeout}` if the refresh does not end within
  the timeout and `{:error, :noproc}` if the source is not running.

  ## Options

    * `:timeout` - how long to wait. Defaults to 15 seconds.
  """
  @spec refresh(source(), keyword()) :: :ok | {:error, term()}
  def refresh(source, opts \\ []) do
    opts = Keyword.validate!(opts, timeout: @call_timeout)
    request(source, :manual, opts[:timeout])
  end

  @doc """
  Returns the status of the source. See "Status" in the moduledoc.
  """
  @spec status(source()) :: status()
  def status(source) do
    {status, _} = snapshot(source, :status)
    status
  end

  @doc """
  Returns `true` when the source has keys (status `:ready` or `:degraded`).
  """
  @spec ready?(source()) :: boolean()
  def ready?(source), do: status(source) in @ready

  @doc false
  # Reads a certificate check result memoized by JokenJwks.Certificates.
  # Only local sources (those whose table is in :persistent_term) memoize.
  @spec cached(source(), {:chain, binary(), binary()}) :: {:ok, term()} | :error
  def cached(source, {:chain, _, _} = entry) do
    with {:ok, table} <- local_table(source),
         [{_, result}] <- safe_lookup(table, entry) do
      {:ok, result}
    else
      _ -> :error
    end
  end

  @doc false
  # Asks a local source to memoize a certificate check result. The source
  # keeps it only while it holds a key with that certificate chain.
  @spec cache(source(), {:chain, binary(), binary()}, term()) :: :ok
  def cache(source, {:chain, _, _} = entry, result) do
    case local_table(source) do
      {:ok, _table} -> GenServer.cast(source, {:cache, entry, result})
      :error -> :ok
    end
  end

  defp safe_lookup(table, entry) do
    :ets.lookup(table, entry)
  rescue
    ArgumentError -> []
  end

  # Within the cooldown a local lookup answers from the table, so a flood of
  # tokens with unknown kids never queues calls on the source process.
  defp unknown(source, entry, opts) do
    if cooling_down?(source) do
      :telemetry.execute([:joken_jwks, :source, :refresh_skipped], %{}, %{
        source: source,
        reason: :cooldown
      })

      :miss
    else
      read_after(source, {:unknown_kid, entry}, entry, opts)
    end
  end

  defp cooling_down?(source) do
    case local_table(source) do
      {:ok, table} -> :ets.member(table, :cooldown)
      :error -> false
    end
  rescue
    ArgumentError -> false
  end

  defp read_after(source, reason, entry, opts) do
    _ = request(source, reason, opts[:timeout])

    case snapshot(source, entry) do
      {status, [_ | _] = keys} when status in @ready -> {:ok, keys}
      {status, _} when status in @ready -> :miss
      _ -> :unready
    end
  end

  defp lookup_result({:ok, _}), do: :hit
  defp lookup_result(other), do: other

  defp request(source, reason, timeout) do
    GenServer.call(source, {:refresh, reason}, timeout)
  catch
    :exit, {:timeout, _} -> {:error, :timeout}
    :exit, _ -> {:error, :noproc}
  end

  # Returns {status, keys | nil} for an ETS entry, reading ETS directly when the
  # table is published locally.
  defp snapshot(source, entry) do
    with {:ok, table} <- local_table(source),
         {:ok, snapshot} <- read_table(table, entry) do
      snapshot
    else
      :error -> remote_snapshot(source, entry)
    end
  end

  defp local_table(source) do
    case :persistent_term.get(table_key(source), nil) do
      nil -> :error
      table -> {:ok, table}
    end
  end

  defp read_table(table, entry) do
    [{:status, status}] = :ets.lookup(table, :status)

    case :ets.lookup(table, entry) do
      [{_, keys}] when is_list(keys) -> {:ok, {status, keys}}
      _ -> {:ok, {status, nil}}
    end
  rescue
    # The table is gone: the source died and its successor has not started yet.
    ArgumentError -> :error
  end

  defp remote_snapshot(source, entry) do
    GenServer.call(source, {:snapshot, entry})
  catch
    :exit, _ -> {:unready, nil}
  end

  defp table_key({:via, Registry, {registry, key, _value}}),
    do: table_key({:via, Registry, {registry, key}})

  defp table_key(name), do: {__MODULE__, name}

  ## Options

  defp validate!(opts) do
    unless Keyword.keyword?(opts) do
      raise ArgumentError,
            "expected JokenJwks.Source options to be a keyword list, got: #{inspect(opts)}"
    end

    opts = Keyword.validate!(opts, [:name, :fetch, :http | @defaults])

    check!(opts, :name, &valid_name?/1, "an atom, {:global, term} or {:via, module, term}")
    check_fetch_or_http!(opts)
    check!(opts, :refresh_interval, &pos_integer?/1, "a positive integer")
    check!(opts, :min_refresh_interval, &non_neg_integer?/1, "a non-negative integer")
    check!(opts, :failure_retry_interval, &pos_integer?/1, "a positive integer")

    check!(
      opts,
      :max_age,
      &(&1 == :infinity or pos_integer?(&1)),
      "a positive integer or :infinity"
    )

    check_max_age!(opts)
    check!(opts, :unknown_kid_cooldown, &non_neg_integer?/1, "a non-negative integer")
    check!(opts, :fetch_timeout, &pos_integer?/1, "a positive integer")
    check!(opts, :initial_fetch, &(&1 in [:async, :sync]), ":async or :sync")
    check!(opts, :timer, &valid_timer?/1, "nil or {module, arg}")
    opts
  end

  # Keys that expire before the next scheduled refresh leave the source without
  # keys for the rest of every interval, because an :unready source refreshes
  # only on its schedule.
  defp check_max_age!(opts) do
    max_age = Keyword.fetch!(opts, :max_age)
    interval = Keyword.fetch!(opts, :refresh_interval)

    if max_age != :infinity and max_age <= interval do
      raise ArgumentError,
            "expected :max_age (#{max_age}) to be greater than :refresh_interval " <>
              "(#{interval}), so keys outlive the next scheduled refresh"
    end
  end

  defp check!(opts, key, valid?, expected) do
    case Keyword.fetch(opts, key) do
      {:ok, value} ->
        unless valid?.(value) do
          raise ArgumentError,
                "expected #{inspect(key)} to be #{expected}, got: #{inspect(value)}"
        end

      :error ->
        raise ArgumentError, "the #{inspect(key)} option is required"
    end
  end

  defp check_fetch_or_http!(opts) do
    case {Keyword.has_key?(opts, :fetch), Keyword.has_key?(opts, :http)} do
      {true, false} ->
        check!(opts, :fetch, &valid_fetch?/1, "a zero-arity function or {module, function, args}")

      {false, true} ->
        check!(opts, :http, &valid_http?/1, "{adapter_module, adapter_opts} with a :url")
        check_adapter!(Keyword.fetch!(opts, :http))

      {false, false} ->
        raise ArgumentError, "one of the :fetch and :http options is required"

      {true, true} ->
        raise ArgumentError, "the :fetch and :http options are mutually exclusive"
    end
  end

  defp check_adapter!({adapter, adapter_opts}) do
    cond do
      not Code.ensure_loaded?(adapter) ->
        raise ArgumentError, "the :http adapter #{inspect(adapter)} is not available"

      function_exported?(adapter, :__missing_dependency__, 0) ->
        raise ArgumentError, adapter.__missing_dependency__()

      not function_exported?(adapter, :request, 5) ->
        raise ArgumentError,
              "the :http adapter #{inspect(adapter)} does not implement the " <>
                "JokenJwks.HTTP behaviour (it does not export request/5)"

      function_exported?(adapter, :validate, 1) ->
        check_adapter_opts!(adapter, adapter_opts)

      true ->
        :ok
    end
  end

  defp check_adapter_opts!(adapter, adapter_opts) do
    case adapter.validate(adapter_opts) do
      :ok ->
        :ok

      {:error, message} when is_binary(message) ->
        raise ArgumentError, message

      other ->
        raise ArgumentError,
              "#{inspect(adapter)}.validate/1 must return :ok or {:error, message}, " <>
                "got: #{inspect(other)}"
    end
  end

  defp valid_name?(name) when is_atom(name), do: name != nil
  defp valid_name?({:global, _}), do: true
  defp valid_name?({:via, module, _}), do: is_atom(module)
  defp valid_name?(_), do: false

  defp valid_fetch?(fun) when is_function(fun, 0), do: true
  defp valid_fetch?({m, f, a}), do: is_atom(m) and is_atom(f) and is_list(a)
  defp valid_fetch?(_), do: false

  defp valid_http?({adapter, opts}) when is_atom(adapter) and is_list(opts) do
    Keyword.keyword?(opts) and is_binary(opts[:url])
  end

  defp valid_http?(_), do: false

  defp valid_timer?(nil), do: true
  defp valid_timer?({module, _arg}), do: is_atom(module)
  defp valid_timer?(_), do: false

  defp pos_integer?(value), do: is_integer(value) and value > 0
  defp non_neg_integer?(value), do: is_integer(value) and value >= 0

  ## Server

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    name = Keyword.fetch!(opts, :name)
    table = :ets.new(__MODULE__, [:set, :protected, read_concurrency: true])
    :ets.insert(table, {:status, :loading})
    key = table_key(name)
    :persistent_term.put(key, table)

    state = %{
      name: name,
      key: key,
      table: table,
      fetch: fetch_fun(opts),
      opts: Map.new(opts),
      status: :loading,
      kids: [],
      chains: MapSet.new(),
      refresh: nil,
      timers: %{},
      failures: 0
    }

    case opts[:initial_fetch] do
      :async -> {:ok, state, {:continue, :initial}}
      :sync -> {:ok, sync_initial(state)}
    end
  end

  defp fetch_fun(opts) do
    case Keyword.fetch(opts, :http) do
      {:ok, http} -> {JokenJwks.HTTP.Fetcher, :fetch, [http]}
      :error -> Keyword.fetch!(opts, :fetch)
    end
  end

  @impl true
  def handle_continue(:initial, state), do: {:noreply, start_refresh(state, :initial)}

  @impl true
  def handle_call({:snapshot, entry}, _from, state) do
    {:ok, snapshot} = read_table(state.table, entry)
    {:reply, snapshot, state}
  end

  # A lookup missed its kid. Another refresh may have added it since the lookup
  # read the table; then no new fetch is needed.
  def handle_call({:refresh, {:unknown_kid, entry}}, from, state) do
    case read_table(state.table, entry) do
      {:ok, {status, [_ | _]}} when status in @ready -> {:reply, :ok, state}
      _ -> handle_call({:refresh, :unknown_kid}, from, state)
    end
  end

  def handle_call({:refresh, reason}, from, state) do
    cond do
      state.refresh != nil ->
        {:noreply, add_waiter(state, from)}

      reason == :wait ->
        {:reply, :ok, state}

      reason == :unknown_kid and Map.has_key?(state.timers, :cooldown) ->
        emit(state, [:refresh_skipped], %{}, %{reason: :cooldown})
        {:reply, {:error, :cooldown}, state}

      true ->
        {:noreply, state |> start_refresh(reason) |> add_waiter(from)}
    end
  end

  @impl true
  def handle_cast({:cache, {:chain, chain, _policy} = entry, result}, state) do
    if MapSet.member?(state.chains, chain), do: :ets.insert(state.table, {entry, result})
    {:noreply, state}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, reason}, %{refresh: %{ref: ref}} = state) do
    {:noreply, finish_refresh(state, worker_result(reason))}
  end

  def handle_info({__MODULE__, kind, token}, state) do
    case state.timers do
      %{^kind => {^token, _}} ->
        {:noreply, timer_fired(kind, %{state | timers: Map.delete(state.timers, kind)})}

      _stale ->
        {:noreply, state}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.refresh, do: Process.exit(state.refresh.pid, :kill)
    if :persistent_term.get(state.key, nil) == state.table, do: :persistent_term.erase(state.key)
    :ok
  end

  defp sync_initial(state) do
    state = start_refresh(state, :initial)
    %{pid: pid, ref: ref} = state.refresh

    receive do
      {:DOWN, ^ref, :process, ^pid, reason} -> finish_refresh(state, worker_result(reason))
    after
      state.opts.fetch_timeout -> timeout_refresh(state)
    end
  end

  defp timer_fired(:refresh, %{refresh: nil} = state) do
    start_refresh(state, if(state.failures > 0, do: :retry, else: :periodic))
  end

  # A refresh is already in flight; its completion schedules the next one.
  defp timer_fired(:refresh, state), do: state

  defp timer_fired(:fetch_timeout, state), do: timeout_refresh(state)

  defp timer_fired(:cooldown, state) do
    :ets.delete(state.table, :cooldown)
    state
  end

  defp timer_fired(:expire, state) do
    Logger.warning(
      "JokenJwks.Source #{inspect(state.name)} discarded its keys: no successful refresh " <>
        "within max_age (#{state.opts.max_age} ms)"
    )

    state = set_status(state, :unready)
    Enum.each(state.kids, &:ets.delete(state.table, {:kid, &1}))
    :ets.delete(state.table, :all)
    :ets.match_delete(state.table, {{:chain, :_, :_}, :_})
    %{state | kids: [], chains: MapSet.new()}
  end

  ## Refresh lifecycle

  defp start_refresh(state, reason) do
    fetch = state.fetch
    callers = [self() | Process.get(:"$callers", [])]
    ancestors = [self() | Process.get(:"$ancestors", [])]

    # Linked as well as monitored: the source traps exits, so a crashed fetch
    # only sends it a message, while a source that is killed takes the fetch
    # down with it.
    {pid, ref} =
      :erlang.spawn_opt(
        fn ->
          Process.put(:"$callers", callers)
          Process.put(:"$ancestors", ancestors)
          exit({@result_tag, run_fetch(fetch)})
        end,
        [:link, :monitor]
      )

    # Lookups skip the source process only while no refresh is in flight, so a
    # miss during a refresh still joins it.
    :ets.delete(state.table, :cooldown)
    span = make_ref()
    metadata = %{reason: reason, telemetry_span_context: span}

    emit(
      state,
      [:refresh, :start],
      %{monotonic_time: now(), system_time: System.system_time()},
      metadata
    )

    state =
      if reason == :unknown_kid and state.opts.unknown_kid_cooldown > 0 do
        schedule(state, :cooldown, state.opts.unknown_kid_cooldown)
      else
        state
      end

    state
    |> schedule(:fetch_timeout, state.opts.fetch_timeout)
    |> Map.put(:refresh, %{
      pid: pid,
      ref: ref,
      started: now(),
      metadata: metadata,
      waiters: []
    })
  end

  defp add_waiter(state, from) do
    update_in(state.refresh.waiters, &[from | &1])
  end

  defp timeout_refresh(%{refresh: %{pid: pid, ref: ref}} = state) do
    Process.demonitor(ref, [:flush])
    Process.exit(pid, :kill)
    finish_refresh(state, {:error, :timeout})
  end

  defp run_fetch(fetch) do
    fetch |> call_fetch() |> normalize()
  catch
    kind, reason -> {:crash, kind, reason, __STACKTRACE__}
  end

  defp call_fetch({m, f, a}), do: apply(m, f, a)
  defp call_fetch(fun), do: fun.()

  defp normalize({:ok, jwks}), do: normalize({:ok, jwks, %{}})

  defp normalize({:ok, jwks, meta} = result) when is_map(meta) do
    with {:ok, max_age} <- meta_max_age(meta, result),
         {:ok, keys} <- KeySet.parse(jwks) do
      {:ok, keys, max_age}
    end
  end

  defp normalize({:error, reason}), do: {:error, reason}
  defp normalize(other), do: {:error, {:invalid_result, other}}

  defp meta_max_age(meta, result) do
    case Map.fetch(meta, :max_age) do
      :error -> {:ok, nil}
      {:ok, max_age} when is_integer(max_age) and max_age >= 0 -> {:ok, max_age}
      {:ok, _} -> {:error, {:invalid_result, result}}
    end
  end

  defp worker_result({@result_tag, result}), do: result
  defp worker_result(reason), do: {:crash, :exit, reason, []}

  defp finish_refresh(state, result) do
    %{refresh: refresh} = state
    state = state |> drop_timer(:fetch_timeout) |> Map.put(:refresh, nil)
    duration = now() - refresh.started
    measurements = %{monotonic_time: now(), duration: duration}

    {reply, state} =
      case result do
        {:ok, keys, max_age} ->
          emit(
            state,
            [:refresh, :stop],
            measurements,
            stop_metadata(refresh, :ok, length(keys), nil)
          )

          {:ok, succeed(state, keys, max_age)}

        {:error, reason} ->
          emit(
            state,
            [:refresh, :stop],
            measurements,
            stop_metadata(refresh, :error, nil, reason)
          )

          {{:error, reason}, fail(state, reason)}

        {:crash, kind, reason, stacktrace} ->
          metadata =
            Map.merge(refresh.metadata, %{kind: kind, reason: reason, stacktrace: stacktrace})

          emit(state, [:refresh, :exception], measurements, metadata)
          {{:error, {:crash, kind, reason}}, fail(state, {:crash, kind, reason})}
      end

    if Map.has_key?(state.timers, :cooldown), do: :ets.insert(state.table, {:cooldown, true})
    Enum.each(refresh.waiters, &GenServer.reply(&1, reply))
    state
  end

  defp stop_metadata(refresh, outcome, key_count, error) do
    Map.merge(refresh.metadata, %{outcome: outcome, key_count: key_count, error: error})
  end

  defp succeed(state, keys, max_age) do
    by_kid = keys |> Enum.filter(& &1.kid) |> Enum.group_by(& &1.kid)
    kids = Map.keys(by_kid)

    # New rows go in before stale ones go out, so a rotation never misses.
    :ets.insert(state.table, [
      {:all, keys} | Enum.map(by_kid, fn {kid, ks} -> {{:kid, kid}, ks} end)
    ])

    Enum.each(state.kids -- kids, &:ets.delete(state.table, {:kid, &1}))

    # Memoized certificate checks outlive a refresh only for chains still
    # published.
    chains = for %Key{certificates: {:ok, %{id: id}}} <- keys, into: MapSet.new(), do: id

    Enum.each(
      MapSet.difference(state.chains, chains),
      &:ets.match_delete(state.table, {{:chain, &1, :_}, :_})
    )

    state = %{state | kids: kids, chains: chains, failures: 0}
    state = set_status(state, :ready)
    state = schedule(state, :refresh, next_interval(state.opts, max_age))

    case state.opts.max_age do
      :infinity -> state
      max_age -> schedule(state, :expire, max_age)
    end
  end

  defp fail(state, reason) do
    Logger.warning(
      "JokenJwks.Source #{inspect(state.name)} failed to refresh: #{inspect(reason)}"
    )

    status =
      case state.status do
        :loading -> :unready
        :ready -> :degraded
        other -> other
      end

    state = %{state | failures: state.failures + 1}

    state
    |> set_status(status)
    |> schedule(:refresh, backoff(state.opts, state.failures))
  end

  defp next_interval(opts, nil), do: opts.refresh_interval

  defp next_interval(opts, max_age) do
    min(opts.refresh_interval, max(max_age, opts.min_refresh_interval))
  end

  defp backoff(opts, failures) do
    cap =
      min(
        opts.failure_retry_interval * Integer.pow(2, min(failures - 1, 32)),
        opts.refresh_interval
      )

    half = div(cap, 2)
    half + :rand.uniform(cap - half + 1) - 1
  end

  defp set_status(%{status: status} = state, status), do: state

  defp set_status(state, status) do
    :ets.insert(state.table, {:status, status})
    emit(state, [:status], %{}, %{from: state.status, to: status})
    %{state | status: status}
  end

  ## Timers

  defp schedule(state, kind, delay) do
    state = drop_timer(state, kind)
    token = make_ref()
    message = {__MODULE__, kind, token}

    timer_ref =
      case state.opts.timer do
        nil -> Process.send_after(self(), message, delay)
        {module, arg} -> module.send_after(arg, self(), message, delay)
      end

    put_in(state.timers[kind], {token, timer_ref})
  end

  defp drop_timer(state, kind) do
    case Map.pop(state.timers, kind) do
      {nil, _} ->
        state

      {{_token, timer_ref}, timers} ->
        case state.opts.timer do
          nil -> Process.cancel_timer(timer_ref, async: true, info: false)
          {module, arg} -> module.cancel(arg, timer_ref)
        end

        %{state | timers: timers}
    end
  end

  defp emit(state, event, measurements, metadata) do
    :telemetry.execute(
      [:joken_jwks, :source | event],
      measurements,
      Map.put(metadata, :source, state.name)
    )
  end

  defp now, do: System.monotonic_time()
end
