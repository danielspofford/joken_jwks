defmodule JokenJwks.TelemetryHelper do
  @moduledoc false

  @events [
    [:joken_jwks, :source, :refresh, :start],
    [:joken_jwks, :source, :refresh, :stop],
    [:joken_jwks, :source, :refresh, :exception],
    [:joken_jwks, :source, :status],
    [:joken_jwks, :source, :lookup],
    [:joken_jwks, :source, :refresh_skipped]
  ]

  @doc "Forwards the source events for `source` to the calling process."
  def attach(source) do
    id = {__MODULE__, make_ref()}
    :ok = :telemetry.attach_many(id, @events, &__MODULE__.handle/4, {self(), source})
    ExUnit.Callbacks.on_exit(fn -> :telemetry.detach(id) end)
  end

  def handle(event, measurements, %{source: source} = metadata, {pid, source}) do
    send(pid, {:telemetry, event, measurements, metadata})
  end

  def handle(_event, _measurements, _metadata, _config), do: :ok
end
