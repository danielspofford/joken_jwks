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
  # stub. The stub is owned by the test process. Req.Test finds it from the
  # fetch process through $ancestors from Req 0.7 on; for older versions the
  # source is allowed lazily by name (`allow: false` skips that).
  defp start(stub, opts \\ []) do
    {req_options, opts} = Keyword.pop(opts, :req_options, [])
    {allow?, opts} = Keyword.pop(opts, :allow, true)
    req_options = Keyword.merge([plug: {Req.Test, stub}], req_options)
    name = :"req_source_#{System.unique_integer([:positive])}"
    if allow?, do: Req.Test.allow(stub, self(), fn -> GenServer.whereis(name) end)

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

  @req_version :req |> Application.spec(:vsn) |> to_string()

  @tag skip: Version.match?(@req_version, "< 0.7.0") && "Req.Test reads $ancestors from 0.7.0"
  test "the stub needs no allowance on Req >= 0.7", %{stub: stub, a: a} do
    serve(stub, [a])
    {name, _pid} = start(stub, allow: false)

    assert {:ok, [%Key{kid: "a"}]} = Source.lookup(name, "a")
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

  describe "validate/1" do
    test "accepts known req_options, or none" do
      assert ReqAdapter.validate(url: @url) == :ok

      assert ReqAdapter.validate(
               url: @url,
               req_options: [receive_timeout: 1_000, retry: :transient]
             ) == :ok
    end

    test "rejects req_options that are not a keyword list" do
      for options <- [%{retry: false}, [:retry], "retry"] do
        assert {:error, message} = ReqAdapter.validate(url: @url, req_options: options)

        assert message =~
                 "expected the :req_options option of JokenJwks.HTTP.Req to be a keyword list"
      end
    end

    test "rejects options Req does not know" do
      assert {:error, message} = ReqAdapter.validate(url: @url, req_options: [recieve_timeout: 1])

      assert message =~
               "invalid :req_options for JokenJwks.HTTP.Req: unknown option :recieve_timeout"
    end

    test "fails the source at start" do
      assert_raise ArgumentError, ~r/unknown option :nope/, fn ->
        Source.start_link(name: :x, http: {ReqAdapter, url: @url, req_options: [nope: 1]})
      end
    end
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
      # No plug: a real request to a closed local port. The error is
      # Req.TransportError, or Finch's own with Req 0.5 and a recent Finch.
      assert {:error, %{reason: :econnrefused}} =
               ReqAdapter.request(:get, "http://127.0.0.1:1/jwks", [], nil, url: "u")
    end
  end
end
