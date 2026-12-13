defmodule JokenJwks.Timers do
  @moduledoc false
  # Assertions on the timers a source sets through JokenJwks.FakeTimer.

  import ExUnit.Assertions

  @doc """
  Waits for the next timer of `kind` the source sets, skipping other kinds,
  and returns `{dest, message, delay}`. Send `message` to `dest` to fire it.
  """
  def next_timer(kind) do
    assert_receive {:timer_set, _ref, dest, {JokenJwks.Source, timer_kind, _} = message, delay}

    if timer_kind == kind, do: {dest, message, delay}, else: next_timer(kind)
  end

  @doc """
  Fires a timer returned by `next_timer/1`, and returns once the source has
  handled it (lookups read state the source writes to its table).
  """
  def fire({dest, message, _delay}) do
    send(dest, message)
    _ = :sys.get_state(dest)
    :ok
  end
end
