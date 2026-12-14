defmodule JokenJwks.TelemetryHelper do
  @moduledoc false

  @events [
    [:joken_jwks, :source, :refresh, :start],
    [:joken_jwks, :source, :refresh, :stop],
    [:joken_jwks, :source, :refresh, :exception],
    [:joken_jwks, :source, :status],
    [:joken_jwks, :source, :lookup],
    [:joken_jwks, :source, :refresh_skipped],
    [:joken_jwks, :resolver, :certificate_rejected]
  ]

  @doc "Forwards the source events for `source` to the calling process."
  def attach(source) do
    id = {__MODULE__, make_ref()}
    :ok = :telemetry.attach_many(id, @events, &__MODULE__.handle/4, {self(), source})
    ExUnit.Callbacks.on_exit(fn -> :telemetry.detach(id) end)
  end

  @http_events [
    [:joken_jwks, :http, :request, :start],
    [:joken_jwks, :http, :request, :stop],
    [:joken_jwks, :http, :request, :exception]
  ]

  @doc "Forwards the HTTP request events for `url` to the calling process."
  def attach_http(url) do
    id = {__MODULE__, make_ref()}
    :ok = :telemetry.attach_many(id, @http_events, &__MODULE__.handle_http/4, {self(), url})
    ExUnit.Callbacks.on_exit(fn -> :telemetry.detach(id) end)
  end

  def handle_http(event, measurements, %{url: url} = metadata, {pid, url}) do
    send(pid, {:telemetry, event, measurements, metadata})
  end

  def handle_http(_event, _measurements, _metadata, _config), do: :ok

  def handle(event, measurements, %{source: source} = metadata, {pid, source}) do
    send(pid, {:telemetry, event, measurements, metadata})
  end

  def handle(_event, _measurements, _metadata, _config), do: :ok
end
