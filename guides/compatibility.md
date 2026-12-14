# Compatibility

## Elixir and OTP

The library requires Elixir 1.16 or later (`elixir: "~> 1.16"` in
`mix.exs`) and runs on the OTP releases those Elixir versions support. CI
runs the full test suite on each of these combinations:

| Elixir | OTP |
| ------ | --- |
| 1.16   | 26  |
| 1.17   | 27  |
| 1.18   | 27  |
| 1.19   | 28  |
| 1.20   | 28  |
| 1.20   | 29  |

The last one also runs the format check, Credo, Dialyzer and the
documentation build. A separate CI job compiles the library in a project that
has none of the optional dependencies, with warnings as errors.

## Dependencies

| Package     | Requirement                    | Needed for |
| ----------- | ------------------------------ | ---------- |
| `joken`     | `~> 2.7`                       | always |
| `jose`      | `~> 1.11 and >= 1.11.12`       | always |
| `telemetry` | `~> 1.1`                       | always |
| `req`       | `~> 0.5.0 or ~> 0.6.0 or ~> 0.7.0` | `JokenJwks.HTTP.Req` |
| `tesla`     | `~> 1.18 and >= 1.18.3`        | `JokenJwks.HTTP.Tesla` |

`req` and `tesla` are optional: they are not installed with the library, and
you add the one you use to your own dependencies. Mix still applies the
requirements above to them when your project depends on them. The library
does not depend on the HTTP client behind a Tesla adapter (hackney, Mint,
Finch and so on): which versions work is Tesla's requirement, not this
library's.

Req minor versions before 1.0 can break, so each tested minor is listed
rather than `~> 0.5`. `JokenJwks.HTTP.Req` works with all three; only the
testing story differs (see [Testing](testing.md)).

No other dependency is needed: the JSON is decoded by JOSE, and the
certificate checks use OTP's `:public_key`.
