# Joken JWKS

[![CI](https://github.com/joken-elixir/joken_jwks/actions/workflows/ci.yaml/badge.svg)](https://github.com/joken-elixir/joken_jwks/actions/workflows/ci.yaml)
[![Module Version](https://img.shields.io/hexpm/v/joken_jwks.svg)](https://hex.pm/packages/joken_jwks)
[![Hex Docs](https://img.shields.io/badge/hex-docs-lightgreen.svg)](https://hexdocs.pm/joken_jwks/)
[![Total Download](https://img.shields.io/hexpm/dt/joken_jwks.svg)](https://hex.pm/packages/joken_jwks)
[![License](https://img.shields.io/hexpm/l/joken_jwks.svg)](https://github.com/joken-elixir/joken_jwks/blob/master/LICENSE)
[![Last Updated](https://img.shields.io/github/last-commit/joken-elixir/joken_jwks.svg)](https://github.com/joken-elixir/joken_jwks/commits/master)

Verifies [Joken](https://hexdocs.pm/joken) tokens with the public keys an
identity provider publishes as a JWKS (JSON Web Key Set, RFC 7517), such as
`https://www.googleapis.com/oauth2/v3/certs`.

The library has two parts:

  * `JokenJwks.Source`, a process you start in your supervision tree, one per
    JWKS. It fetches the key set, caches it in ETS and keeps it fresh: on a
    schedule, as the HTTP cache headers allow, and when a token names a key
    it does not know yet.
  * `JokenJwks`, a `Joken.Hooks` implementation that picks the key for each
    token from its header (`alg` and `kid`) and hands Joken the signer.

Tokens without a `kid`, several keys sharing a `kid`, several sources, sources
started at runtime and X.509 certificate checks (`x5c`, `x5t`) are supported.
The library starts no processes of its own.

## Installation

The library has no default HTTP client. Add it together with the client you
want the sources to use, either Req:

```elixir
def deps do
  [
    {:joken_jwks, "~> 2.0"},
    {:req, "~> 0.7"}
  ]
end
```

or Tesla, with hackney (the Tesla adapter used unless you configure another
one):

```elixir
def deps do
  [
    {:joken_jwks, "~> 2.0"},
    {:tesla, "~> 1.18"},
    {:hackney, "~> 4.0"}
  ]
end
```

A source can also fetch with a function of your own, in which case neither
is needed. See [Compatibility](guides/compatibility.md) for the supported
versions.

## Usage

Start a source in your application's supervision tree:

```elixir
children = [
  {JokenJwks.Source,
   name: MyApp.GoogleKeys,
   http: {JokenJwks.HTTP.Req, url: "https://www.googleapis.com/oauth2/v3/certs"}}
]

Supervisor.start_link(children, strategy: :one_for_one)
```

and add the hook to your token configuration:

```elixir
defmodule MyApp.Token do
  use Joken.Config

  add_hook(JokenJwks, sources: MyApp.GoogleKeys)

  @impl Joken.Config
  def token_config do
    default_claims(iss: "https://accounts.google.com", aud: "my-client-id")
  end
end

{:ok, claims} = MyApp.Token.verify_and_validate(token)
```

The hook replaces any signer Joken was given with the one it resolves from
the token's header, so the token configuration needs no signer of its own.

## Guides

  * [Sources](guides/sources.md): fetching, refreshing, statuses, dynamic and
    multiple sources.
  * [HTTP adapters](guides/http-adapters.md): Req, Tesla and writing your own.
  * [Resolution and certificates](guides/resolution.md): how a token's key is
    chosen, and the certificate policies.
  * [Testing](guides/testing.md): stubbing the JWKS in your tests.
  * [Telemetry](guides/telemetry.md): every event the library emits.
  * [Migrating from 1.x](guides/migrating-from-1x.md).
  * [Compatibility](guides/compatibility.md): Elixir, OTP and dependency
    versions.

## Copyright and License

Copyright (c) 2018 Victor Nascimento

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at [http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0)

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
