# Testing

Tests of code that verifies tokens need a key pair, a JWKS document with the
public key, and a source serving that document. This guide shows three ways
to serve it, from the simplest: a `fetch:` function, a `Req.Test` stub, and a
Mox mock for Tesla.

The examples sign a token with a key generated once per test module:

```elixir
setup_all do
  jwk = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.merge(%{"kid" => "test-key"})
  {_, public} = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()

  signer = Joken.Signer.create("RS256", jwk, %{"kid" => "test-key"})
  {:ok, token, _claims} = Joken.encode_and_sign(%{"sub" => "user-1"}, signer)

  %{jwks: %{"keys" => [public]}, token: token}
end
```

Generating an RSA key takes tens of milliseconds, so do it in `setup_all`
or once per suite rather than in every test.

Start sources with `initial_fetch: :sync` in tests. `start_supervised!/1`
then returns after the first fetch, so the source's status and keys are
settled before the test goes on. Give each source a unique name, so that
tests can run with `async: true`.

## A `fetch:` function

A source with a `fetch:` function needs no HTTP at all. This is the simplest
seam, and the right one for tests of your own code rather than of the
library's HTTP handling:

```elixir
test "verifies a token signed with a published key", %{jwks: jwks, token: token} do
  name = :"keys_#{System.unique_integer([:positive])}"

  start_supervised!(
    {JokenJwks.Source, name: name, fetch: fn -> {:ok, jwks} end, initial_fetch: :sync}
  )

  assert {:ok, %{"sub" => "user-1"}} = Joken.verify(token, nil, [{JokenJwks, sources: name}])
end
```

When the token module names its source at compile time
(`add_hook(JokenJwks, sources: MyApp.Keys)`), start the source under that
name in the test environment instead. One way is to make the source's
options configurable and give the test environment a `fetch:` function:

```elixir
# lib/my_app/application.ex
children = [
  {JokenJwks.Source, [name: MyApp.Keys] ++ Application.fetch_env!(:my_app, :jwks_source)}
]

# config/runtime.exs
config :my_app, :jwks_source, http: {JokenJwks.HTTP.Req, url: System.fetch_env!("JWKS_URL")}

# config/test.exs
config :my_app, :jwks_source, fetch: {MyApp.TestKeys, :jwks, []}, initial_fetch: :sync
```

Put `config/runtime.exs`'s line inside `if config_env() != :test` so that the
test environment keeps its own value. `MyApp.TestKeys.jwks/0` returns
`{:ok, jwks}` for a key pair the test support code holds, for example in a
module attribute or `:persistent_term`.

## Req.Test

`JokenJwks.HTTP.Req` passes `:req_options` to Req, so `plug: {Req.Test, stub}`
routes the source's requests to a `Req.Test` stub. That exercises the HTTP
path too: status handling, JSON decoding and cache headers.

```elixir
test "verifies a token with a key served over HTTP", %{jwks: jwks, token: token} do
  Req.Test.stub(MyApp.JwksStub, &Req.Test.json(&1, jwks))
  name = :"keys_#{System.unique_integer([:positive])}"

  start_supervised!(
    {JokenJwks.Source,
     name: name,
     http:
       {JokenJwks.HTTP.Req,
        url: "https://idp.test/.well-known/jwks.json",
        req_options: [plug: {Req.Test, MyApp.JwksStub}]},
     initial_fetch: :sync}
  )

  assert {:ok, _claims} = Joken.verify(token, nil, [{JokenJwks, sources: name}])
end
```

The stub belongs to the test process, but the request is made by a fetch
process the source spawns. Like a `Task`, that process carries `$callers`
and `$ancestors` with the source first, followed by the source's own
ancestors, and the test process is among those. From Req 0.7.0 on,
`Req.Test` finds the stub's owner through `$ancestors`, so no allowance is
needed and the test can be `async: true`.

With Req 0.5 and 0.6, `Req.Test` looks only at the calling process and its
`$callers`, which do not include the test process. Allow the source before starting it; the function
form is resolved at the first request, once the source is registered:

```elixir
Req.Test.allow(MyApp.JwksStub, self(), fn -> GenServer.whereis(name) end)
```

## Mox and Tesla.Test

Tesla's recommended way to test, `Tesla.Test`, uses a Mox mock of
`Tesla.Adapter`. Define the mock once:

```elixir
# test/test_helper.exs
Mox.defmock(MyApp.TeslaMock, for: Tesla.Adapter)
```

and pass it as the source's `:tesla_adapter`:

```elixir
import Mox

setup :verify_on_exit!

test "verifies a token with a key served through Tesla", %{jwks: jwks, token: token} do
  name = :"keys_#{System.unique_integer([:positive])}"
  Mox.allow(MyApp.TeslaMock, self(), fn -> GenServer.whereis(name) end)

  Tesla.Test.expect_tesla_call(
    times: 1,
    returns: %Tesla.Env{status: 200, body: JOSE.encode(jwks)},
    adapter: MyApp.TeslaMock
  )

  start_supervised!(
    {JokenJwks.Source,
     name: name,
     http:
       {JokenJwks.HTTP.Tesla,
        url: "https://idp.test/.well-known/jwks.json", tesla_adapter: MyApp.TeslaMock},
     initial_fetch: :sync}
  )

  assert {:ok, _claims} = Joken.verify(token, nil, [{JokenJwks, sources: name}])
end
```

Unlike `Req.Test`, Mox finds the owner of an expectation only through
`$callers`, and falls back to the process's parents only when `$callers` is
not set. In the fetch process `$callers` is the source followed by the
source's own callers, and a source started by a test (with
`start_supervised!/1` or `start_link/1`) has none, so the test process is not
among them. A test that starts a source therefore always needs the
allowance above, set before the source starts. The alternative is Mox's
global mode (`setup :set_mox_global`), which needs `async: false`.

## Scheduling

Refreshes are scheduled with timers of minutes and hours. To test what
happens at the next refresh, call `JokenJwks.Source.refresh/2`, which runs one
now and waits for it, rather than waiting for the timer. The `:timer` option
replaces the source's timers altogether, for tests that need to drive the
schedule; see `JokenJwks.Source`.
