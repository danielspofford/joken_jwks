defmodule JokenJwks.FakeTimer do
  @moduledoc false
  # A `:timer` for JokenJwks.Source that reports every timer to a test process
  # instead of scheduling it. The test fires a timer by sending its message.

  def send_after(test_pid, dest, message, delay) do
    ref = make_ref()
    send(test_pid, {:timer_set, ref, dest, message, delay})
    ref
  end

  def cancel(test_pid, ref) do
    send(test_pid, {:timer_cancel, ref})
    :ok
  end
end
