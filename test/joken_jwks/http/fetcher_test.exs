defmodule JokenJwks.HTTP.FetcherTest do
  use ExUnit.Case, async: true

  alias JokenJwks.HTTP.Fetcher
  alias JokenJwks.{StubHTTP, TelemetryHelper}

  @jwks %{"keys" => [%{"kty" => "RSA", "kid" => "a"}]}

  defp url, do: "https://example.com/jwks/#{System.unique_integer([:positive])}"

  defp fetch(reply, opts \\ []) do
    Fetcher.fetch({StubHTTP, Keyword.merge([url: url(), respond: reply], opts)})
  end

  defp response(status, headers \\ [], body \\ "") do
    {:ok, %{status: status, headers: headers, body: body}}
  end

  # The max_age the fetcher derives from `headers` on a 200 response.
  defp max_age(headers) do
    case fetch(StubHTTP.ok(@jwks, headers)) do
      {:ok, @jwks} -> nil
      {:ok, @jwks, %{max_age: max_age}} -> max_age
    end
  end

  describe "the request" do
    test "is a GET to the url with the accept header, no body and the adapter options" do
      url = url()
      opts = [url: url, respond: StubHTTP.ok(@jwks), test: self(), extra: 1]
      assert {:ok, @jwks} = Fetcher.fetch({StubHTTP, opts})

      assert_receive {:request, :get, ^url, headers, nil, ^opts}
      assert headers == [{"accept", "application/jwk-set+json, application/json"}]
    end

    test "requires :url" do
      assert_raise KeyError, fn -> Fetcher.fetch({StubHTTP, respond: StubHTTP.ok(@jwks)}) end
    end
  end

  describe "status mapping" do
    test "200 decodes the body" do
      assert fetch(StubHTTP.ok(@jwks)) == {:ok, @jwks}
    end

    test "200 keeps any JSON value for the source to judge" do
      assert fetch(response(200, [], "[1, 2]")) == {:ok, [1, 2]}
    end

    test "other 2xx, 1xx and 3xx are unexpected" do
      for status <- [100, 201, 204, 206, 301, 302, 304, 399] do
        assert fetch(response(status, [], JOSE.encode(@jwks))) ==
                 {:error, {:unexpected_status, status}}
      end
    end

    test "4xx and 5xx are HTTP status errors" do
      for status <- [400, 401, 403, 404, 429, 499, 500, 502, 503, 599] do
        assert fetch(response(status)) == {:error, {:http_status, status}}
      end
    end

    test "statuses outside 100..599 are unexpected" do
      for status <- [0, 600, 999] do
        assert fetch(response(status)) == {:error, {:unexpected_status, status}}
      end
    end

    test "invalid JSON is an error" do
      for body <- ["", "{", "not json", "{\"keys\": [}", <<0xFF, 0xFE>>] do
        assert fetch(response(200, [], body)) == {:error, :invalid_json}
      end
    end

    test "cache headers on an error status are ignored" do
      assert fetch(response(503, [{"cache-control", "max-age=60"}])) ==
               {:error, {:http_status, 503}}
    end
  end

  describe "adapter results" do
    test "an adapter error is returned unchanged" do
      assert fetch({:error, :econnrefused}) == {:error, :econnrefused}
      assert fetch({:error, %{reason: :timeout}}) == {:error, %{reason: :timeout}}
    end

    test "a malformed reply is an invalid response" do
      for reply <- [
            :ok,
            {:ok, %{status: 200}},
            {:ok, %{status: "200", headers: [], body: ""}},
            {:ok, %{status: 200, headers: [], body: nil}},
            nil
          ] do
        assert fetch(reply) == {:error, {:invalid_response, reply}}
      end
    end

    test "an adapter that raises propagates the exception" do
      assert_raise RuntimeError, "boom", fn -> fetch(fn -> raise "boom" end) end
    end
  end

  describe "cache headers" do
    test "no cache headers give no max_age" do
      assert max_age([]) == nil
      assert max_age([{"content-type", "application/json"}]) == nil
    end

    test "max-age gives milliseconds" do
      assert max_age([{"cache-control", "max-age=60"}]) == 60_000
      assert max_age([{"cache-control", "public, max-age=3600"}]) == 3_600_000
    end

    test "max-age=0 gives 0" do
      assert max_age([{"cache-control", "max-age=0"}]) == 0
    end

    test "Age is subtracted, never going below 0" do
      assert max_age([{"cache-control", "max-age=60"}, {"age", "15"}]) == 45_000
      assert max_age([{"cache-control", "max-age=60"}, {"age", "60"}]) == 0
      assert max_age([{"cache-control", "max-age=60"}, {"age", "600"}]) == 0
    end

    test "Age without max-age gives no max_age" do
      assert max_age([{"age", "15"}]) == nil
    end

    test "a malformed Age is ignored" do
      for age <- ["", "-5", "abc", "1.5", "+5", "1 2"] do
        assert max_age([{"cache-control", "max-age=60"}, {"age", age}]) == 60_000
      end
    end

    test "the first Age header is used" do
      assert max_age([{"cache-control", "max-age=60"}, {"age", "10"}, {"age", "20"}]) == 50_000
    end

    test "no-store and no-cache give 0 and win over max-age" do
      for value <- [
            "no-store",
            "no-cache",
            "max-age=600, no-store",
            "no-cache, max-age=600",
            "no-cache=\"set-cookie\", max-age=600",
            "private, no-store, max-age=600"
          ] do
        assert max_age([{"cache-control", value}]) == 0, value
      end
    end

    test "directives and header names are case-insensitive" do
      assert max_age([{"Cache-Control", "Max-Age=60"}]) == 60_000
      assert max_age([{"CACHE-CONTROL", "MAX-AGE=60"}, {"AGE", "10"}]) == 50_000
      assert max_age([{"cache-control", "NO-STORE"}]) == 0
      assert max_age([{"cache-control", "No-Cache"}]) == 0
    end

    test "whitespace is ignored" do
      assert max_age([{"cache-control", "  max-age=60  "}]) == 60_000
      assert max_age([{"cache-control", "public ,max-age = 60 , must-revalidate"}]) == 60_000
      assert max_age([{"cache-control", "max-age=60"}, {"age", " 10 "}]) == 50_000
      assert max_age([{"cache-control", "\tno-store\t"}]) == 0
    end

    test "several Cache-Control headers are read as one list" do
      assert max_age([{"cache-control", "public"}, {"cache-control", "max-age=60"}]) == 60_000
      assert max_age([{"cache-control", "max-age=60"}, {"cache-control", "no-cache"}]) == 0
    end

    test "the first valid max-age wins" do
      assert max_age([{"cache-control", "max-age=60, max-age=10"}]) == 60_000
      assert max_age([{"cache-control", "max-age=abc, max-age=10"}]) == 10_000
      assert max_age([{"cache-control", "max-age=60"}, {"cache-control", "max-age=10"}]) == 60_000
    end

    test "a quoted max-age is accepted" do
      assert max_age([{"cache-control", "max-age=\"60\""}]) == 60_000
    end

    test "a malformed max-age is ignored" do
      for value <- [
            "max-age",
            "max-age=",
            "max-age=-1",
            "max-age=+60",
            "max-age=1.5",
            "max-age=abc",
            "max-age=60s",
            "max-age=\"60",
            "max-age=60\"",
            "max-age=6 0",
            "max-age==60",
            ",,,",
            ""
          ] do
        assert max_age([{"cache-control", value}]) == nil, value
      end
    end

    test "other directives and headers are ignored" do
      for headers <- [
            [{"cache-control", "s-maxage=60"}],
            [{"cache-control", "public, must-revalidate, stale-while-revalidate=30"}],
            [{"cache-control", "x-max-age=60"}],
            [{"cache-control", "max-agent=60"}],
            [{"expires", "Thu, 01 Dec 2094 16:00:00 GMT"}],
            [{"etag", "\"abc\""}, {"last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"}],
            [{"pragma", "no-cache"}]
          ] do
        assert max_age(headers) == nil, inspect(headers)
      end
    end

    test "large max-age values are kept" do
      assert max_age([{"cache-control", "max-age=31536000000"}]) == 31_536_000_000_000
    end
  end

  describe "telemetry" do
    setup do
      url = url()
      TelemetryHelper.attach_http(url)
      %{url: url}
    end

    test "a successful request emits start and stop", %{url: url} do
      Fetcher.fetch({StubHTTP, url: url, respond: StubHTTP.ok(@jwks)})

      assert_received {:telemetry, [:joken_jwks, :http, :request, :start], start, meta}
      assert %{monotonic_time: _, system_time: _} = start
      assert %{adapter: StubHTTP, url: ^url, telemetry_span_context: ctx} = meta

      assert_received {:telemetry, [:joken_jwks, :http, :request, :stop], stop, meta}
      assert %{monotonic_time: _, duration: duration} = stop
      assert duration >= 0

      assert %{
               adapter: StubHTTP,
               url: ^url,
               status: 200,
               error: nil,
               telemetry_span_context: ^ctx
             } =
               meta
    end

    test "an error status is in the stop metadata", %{url: url} do
      Fetcher.fetch({StubHTTP, url: url, respond: response(404)})

      assert_received {:telemetry, [:joken_jwks, :http, :request, :stop], _,
                       %{status: 404, error: {:http_status, 404}}}
    end

    test "invalid JSON is in the stop metadata", %{url: url} do
      Fetcher.fetch({StubHTTP, url: url, respond: response(200, [], "{")})

      assert_received {:telemetry, [:joken_jwks, :http, :request, :stop], _,
                       %{status: 200, error: :invalid_json}}
    end

    test "an adapter error has no status", %{url: url} do
      Fetcher.fetch({StubHTTP, url: url, respond: {:error, :nxdomain}})

      assert_received {:telemetry, [:joken_jwks, :http, :request, :stop], _,
                       %{status: nil, error: :nxdomain}}
    end

    test "a raising adapter emits an exception event", %{url: url} do
      assert_raise RuntimeError, fn ->
        Fetcher.fetch({StubHTTP, url: url, respond: fn -> raise "boom" end})
      end

      assert_received {:telemetry, [:joken_jwks, :http, :request, :start], _, _}

      assert_received {:telemetry, [:joken_jwks, :http, :request, :exception], %{duration: _},
                       %{
                         kind: :error,
                         reason: %RuntimeError{message: "boom"},
                         stacktrace: [_ | _]
                       }}

      refute_received {:telemetry, [:joken_jwks, :http, :request, :stop], _, _}
    end
  end
end
