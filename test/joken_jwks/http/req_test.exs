defmodule JokenJwks.HTTP.ReqTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestKeys
  import JokenJwks.Timers

  alias JokenJwks.{FakeTimer, Key, Source}
  alias JokenJwks.HTTP.Req, as: ReqAdapter

  @moduletag :capture_log

  @url "https://idp.example.com/.well-known/jwks.json"

  setup do
    %{stub: {__MODULE__, make_ref()}, a: jwk(:rsa, %{"kid" => "a"}), b: jwk(:ec, %{"kid" => "b"})}
  end

  # Starts a source fetching through JokenJwks.HTTP.Req and the Req.Test
  # stub. The stub is owned by the test process; the fetch process finds it
  # through its $ancestors.
  defp start(stub, opts \\ []) do
    {req_options, opts} = Keyword.pop(opts, :req_options, [])
    req_options = Keyword.merge([plug: {Req.Test, stub}], req_options)
    name = :"req_source_#{System.unique_integer([:positive])}"

    source_opts =
      Keyword.merge(
        [
          name: name,
          http: {JokenJwks.HTTP.Req, url: @url, req_options: req_options},
          timer: {FakeTimer, self()},
          initial_fetch: :sync
        ],
        opts
      )

    pid = start_supervised!({Source, source_opts})
    {name, pid}
  end

  # A stub plug that reports each request to the test and replies with the
  # JWKS for `keys` and the given response headers.
  defp serve(stub, keys, headers \\ []) do
    test = self()

    Req.Test.stub(stub, fn conn ->
      send(test, {:request, conn.method, conn.request_path, conn.req_headers})

      conn
      |> Plug.Conn.prepend_resp_headers(headers)
      |> Req.Test.json(jwks(keys))
    end)
  end

  defp serve_status(stub, status) do
    test = self()

    Req.Test.stub(stub, fn conn ->
      send(test, :request)
      Plug.Conn.send_resp(conn, status, "oops")
    end)
  end

  test "serves the keys of the document", %{stub: stub, a: a} do
    serve(stub, [a])
    {name, _pid} = start(stub)

    assert_received {:request, "GET", "/.well-known/jwks.json", headers}
    assert {"accept", "application/jwk-set+json, application/json"} in headers
    assert Source.status(name) == :ready
    assert {:ok, [%Key{kid: "a", kty: "RSA"}]} = Source.lookup(name, "a")
  end

  test "an error status fails the refresh", %{stub: stub} do
    serve_status(stub, 500)
    {name, _pid} = start(stub)

    assert Source.status(name) == :unready
    assert Source.refresh(name) == {:error, {:http_status, 500}}
  end

  test "does not retry on its own", %{stub: stub} do
    serve_status(stub, 503)
    {name, _pid} = start(stub)

    assert_received :request
    refute_received :request
    assert Source.status(name) == :unready
  end

  test "a transport error fails the refresh", %{stub: stub} do
    Req.Test.stub(stub, &Req.Test.transport_error(&1, :econnrefused))
    {name, _pid} = start(stub)

    assert {:error, %Req.TransportError{reason: :econnrefused}} = Source.refresh(name)
  end

  test "cache headers schedule the next refresh", %{stub: stub, a: a, b: b} do
    serve(stub, [a], [{"cache-control", "public, max-age=120"}, {"age", "20"}])
    {name, _pid} = start(stub)

    timer = next_timer(:refresh)
    assert {_, _, 100_000} = timer

    serve(stub, [b], [{"cache-control", "no-store"}])
    fire(timer)

    assert {_, _, 60_000} = next_timer(:refresh)
    assert {:ok, [%Key{kid: "b"}]} = Source.lookup(name, "b")
  end

  test "without cache headers the refresh interval applies", %{stub: stub, a: a} do
    serve(stub, [a])
    start(stub, refresh_interval: 5_000)

    assert {_, _, 5_000} = next_timer(:refresh)
  end

  test "passes req_options through", %{stub: stub, a: a} do
    serve(stub, [a])
    {name, _pid} = start(stub, req_options: [headers: [{"authorization", "Bearer t"}]])

    assert_received {:request, "GET", _path, headers}
    assert {"authorization", "Bearer t"} in headers
    assert Source.ready?(name)
  end

  test "the fetcher's accept header wins over one in req_options", %{stub: stub, a: a} do
    serve(stub, [a])
    start(stub, req_options: [headers: [{"accept", "text/html"}]])

    assert_received {:request, "GET", _path, headers}
    assert {"accept", "application/jwk-set+json, application/json"} in headers
    refute {"accept", "text/html"} in headers
  end

  test "req_options can override retry", %{stub: stub} do
    serve_status(stub, 503)
    start(stub, req_options: [retry: :transient, max_retries: 2, retry_delay: 0])

    assert_received :request
    assert_received :request
    assert_received :request
    refute_received :request
  end

  test "req_options can override decode_body", %{stub: stub, a: a} do
    serve(stub, [a])
    {name, _pid} = start(stub, req_options: [decode_body: true])

    # A decoded body is no longer the raw binary the fetcher expects.
    assert {:error, {:invalid_response, {:ok, %{body: %{"keys" => _}}}}} = Source.refresh(name)
  end

  describe "request/5" do
    test "returns the raw body and every header value with a lower-case name", %{stub: stub} do
      Req.Test.stub(stub, fn conn ->
        conn
        |> Plug.Conn.prepend_resp_headers([
          {"cache-control", "public"},
          {"cache-control", "max-age=9"}
        ])
        |> Plug.Conn.put_resp_header("x-custom", "1")
        |> Plug.Conn.send_resp(203, ~s({"keys": []}))
      end)

      assert {:ok, %{status: 203, headers: headers, body: ~s({"keys": []})}} =
               ReqAdapter.request(:get, @url, [], nil, req_options: [plug: {Req.Test, stub}])

      assert {"cache-control", "public"} in headers
      assert {"cache-control", "max-age=9"} in headers
      assert {"x-custom", "1"} in headers
      assert Enum.all?(headers, fn {name, _} -> name == String.downcase(name) end)
    end

    test "sends a body when given one", %{stub: stub} do
      Req.Test.stub(stub, fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        Plug.Conn.send_resp(conn, 200, "got " <> body)
      end)

      assert {:ok, %{status: 200, body: "got hello"}} =
               ReqAdapter.request(:get, @url, [], "hello", req_options: [plug: {Req.Test, stub}])
    end

    test "works without req_options" do
      # No plug: a real request to a closed local port.
      assert {:error, %Req.TransportError{}} =
               ReqAdapter.request(:get, "http://127.0.0.1:1/jwks", [], nil, url: "u")
    end
  end
end
