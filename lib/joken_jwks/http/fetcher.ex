defmodule JokenJwks.HTTP.Fetcher do
  @moduledoc """
  Fetches a JWKS document over HTTP through a `JokenJwks.HTTP` adapter.

  A `JokenJwks.Source` started with `http: {adapter, adapter_opts}` uses
  `fetch/1` as its fetch function. You do not normally call it yourself.

  The fetcher sends `GET` to `adapter_opts[:url]` with the header
  `accept: application/jwk-set+json, application/json` and maps the
  response:

    * `200` - the body is decoded with `JOSE.decode/1`, so it uses the JSON
      module JOSE is configured with. Returns `{:ok, jwks}`, or
      `{:ok, jwks, %{max_age: ms}}` when the cache headers give a lifetime
      (see below), or `{:error, :invalid_json}`;
    * `4xx` and `5xx` - `{:error, {:http_status, status}}`;
    * any other status - `{:error, {:unexpected_status, status}}`.

  An adapter error is returned unchanged as `{:error, reason}`. A reply that
  is not a valid `t:JokenJwks.HTTP.response/0` is
  `{:error, {:invalid_response, reply}}`.

  The fetcher does not retry. A failed fetch is a failed refresh, and the
  source retries with backoff.

  ## Cache headers

  Only a small subset of HTTP caching is interpreted, and only on `200`
  responses:

    * `Cache-Control: no-store` or `no-cache` (with or without a value)
      gives `max_age: 0`, so the next refresh waits only the source's
      `:min_refresh_interval`. These win over any `max-age`;
    * otherwise, `Cache-Control: max-age=N` gives `N` seconds minus the
      `Age` header's seconds (if any), in milliseconds, and never below 0.
      `max-age=0` therefore also gives `max_age: 0`.

  Directive names are case-insensitive, whitespace around directives and
  around `=` is ignored, several `Cache-Control` headers are read as one
  list, and a quoted value (`max-age="60"`) is accepted. When there are
  several `max-age` directives the first valid one is used. A malformed
  `max-age` (not a non-negative integer) is ignored, as is a malformed
  `Age`. Everything else (`Expires`, `s-maxage`, `must-revalidate`,
  `stale-while-revalidate`, `ETag` revalidation and so on) is ignored. Without
  a usable directive the result carries no `max_age`, and the source waits
  its `:refresh_interval`.

  The source bounds the result: the next refresh happens after
  `min(refresh_interval, max(max_age, min_refresh_interval))`.

  ## Telemetry

  Each request runs in a `:telemetry.span/3`:

    * `[:joken_jwks, :http, :request, :start]` - measurements:
      `monotonic_time`, `system_time`. Metadata: `adapter`, `url`,
      `telemetry_span_context`.

    * `[:joken_jwks, :http, :request, :stop]` - measurements:
      `monotonic_time`, `duration` (native units). Metadata: as for `:start`,
      plus `status` (the response status, or `nil` when there was no valid
      response) and `error` (the reason `fetch/1` returns, or `nil` on
      success).

    * `[:joken_jwks, :http, :request, :exception]` - the adapter raised,
      threw or exited. Measurements: `monotonic_time`, `duration`. Metadata:
      as for `:start`, plus `kind`, `reason` and `stacktrace`.

  These events are emitted in the source's fetch process.
  """

  @accept "application/jwk-set+json, application/json"

  @doc """
  Fetches and decodes the JWKS document at `adapter_opts[:url]`.
  """
  @spec fetch({module(), keyword()}) :: JokenJwks.Source.fetch_result()
  def fetch({adapter, adapter_opts}) do
    url = Keyword.fetch!(adapter_opts, :url)
    metadata = %{adapter: adapter, url: url}

    :telemetry.span([:joken_jwks, :http, :request], metadata, fn ->
      {status, result} =
        case adapter.request(:get, url, [{"accept", @accept}], nil, adapter_opts) do
          {:ok, %{status: status, headers: headers, body: body}}
          when is_integer(status) and is_list(headers) and is_binary(body) ->
            {status, handle(status, headers, body)}

          {:error, reason} ->
            {nil, {:error, reason}}

          other ->
            {nil, {:error, {:invalid_response, other}}}
        end

      {result, Map.merge(metadata, %{status: status, error: error(result)})}
    end)
  end

  defp error({:error, reason}), do: reason
  defp error(_ok), do: nil

  defp handle(200, headers, body) do
    with {:ok, jwks} <- decode(body) do
      case max_age(headers) do
        nil -> {:ok, jwks}
        max_age -> {:ok, jwks, %{max_age: max_age}}
      end
    end
  end

  defp handle(status, _headers, _body) when status in 400..599,
    do: {:error, {:http_status, status}}

  defp handle(status, _headers, _body), do: {:error, {:unexpected_status, status}}

  defp decode(body) do
    {:ok, JOSE.decode(body)}
  catch
    _kind, _reason -> {:error, :invalid_json}
  end

  ## Cache headers

  defp max_age(headers) do
    directives =
      headers
      |> values("cache-control")
      |> Enum.flat_map(&String.split(&1, ","))
      |> Enum.map(&directive/1)

    cond do
      :no_store in directives or :no_cache in directives ->
        0

      seconds = Enum.find_value(directives, &max_age_seconds/1) ->
        max(seconds - age(headers), 0) * 1000

      true ->
        nil
    end
  end

  defp max_age_seconds({:max_age, seconds}), do: seconds
  defp max_age_seconds(_directive), do: nil

  defp values(headers, name) do
    for {key, value} <- headers,
        is_binary(key) and is_binary(value),
        String.downcase(key) == name,
        do: value
  end

  defp directive(text) do
    {name, value} =
      case String.split(text, "=", parts: 2) do
        [name] -> {name, nil}
        [name, value] -> {name, value}
      end

    case {name |> String.trim() |> String.downcase(), value} do
      {"no-store", _} -> :no_store
      {"no-cache", _} -> :no_cache
      {"max-age", value} when is_binary(value) -> max_age_directive(value)
      _other -> :other
    end
  end

  defp max_age_directive(value) do
    case delta_seconds(value) do
      {:ok, seconds} -> {:max_age, seconds}
      :error -> :other
    end
  end

  defp age(headers) do
    with [value | _] <- values(headers, "age"),
         {:ok, seconds} <- delta_seconds(value) do
      seconds
    else
      _ -> 0
    end
  end

  defp delta_seconds(text) do
    case Regex.run(~r/\A(?:([0-9]+)|"([0-9]+)")\z/, String.trim(text), capture: :all_but_first) do
      [digits] -> {:ok, String.to_integer(digits)}
      ["", digits] -> {:ok, String.to_integer(digits)}
      nil -> :error
    end
  end
end
