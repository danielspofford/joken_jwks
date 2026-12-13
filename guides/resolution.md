# Resolution and certificates

For each token, the `JokenJwks` hook peeks at the unverified protected
header, asks a resolver for the signer and replaces the signer Joken was
given, if any, with it. Joken then verifies the signature and the claims as
usual. The hook uses `JokenJwks.DefaultResolver` unless it is given
`resolver: {module, opts}`.

## Hook options

```elixir
add_hook(JokenJwks,
  sources: [MyApp.Auth0Keys, MyApp.LegacyKeys],
  allowed_algs: ["RS256", "ES256"],
  kidless: :single,
  certificates: :ignore
)
```

  * `:sources` (required) - a source name or a non-empty list of names.
  * `:allowed_algs` - the header `alg` values to accept. Defaults to every
    algorithm in the table below.
  * `:kidless` - `:single` (default) or `:any`, for tokens without a `kid`.
  * `:certificates` - `:ignore` (default), `:thumbprint`,
    `{:thumbprint, opts}` or `{:chain, opts}`.

Or, instead of all of those, `resolver: {module, opts}`, where `module`
implements `JokenJwks.Resolver`.

`add_hook/2` stores the options in the token module at compile time, and the
hook has no earlier point at which to check them, so invalid options raise
`ArgumentError` when a token is verified, not when the application starts.
Cover at least one verification per token module in your tests. The same
applies to a `{:via, Registry, ...}` source whose registry is not running:
verification raises `ArgumentError` (see [Sources](sources.md)).

## Matching a key

The header `alg` is required (`:missing_alg` otherwise) and decides the key
type:

| `alg`                               | `kty`   |
| ----------------------------------- | ------- |
| `RS256`, `RS384`, `RS512`           | `"RSA"` |
| `PS256`, `PS384`, `PS512`           | `"RSA"` |
| `ES256`, `ES384`, `ES512`, `ES256K` | `"EC"`  |
| `EdDSA`, `Ed25519`, `Ed448`         | `"OKP"` |

`none`, the HMAC algorithms and anything not in the table fail with
`:alg_not_allowed`, as does an `alg` outside `:allowed_algs`. A JWKS publishes
public keys, so a token signed with a shared secret can never resolve.

A key fits a token when its own `alg`, if it has one, equals the token's
`alg`, and JOSE can verify that `alg` with the key. That also rules out a
curve that does not belong to the algorithm, such as a `P-384` key for an
`ES256` token. Keys without an `alg` are used for any algorithm their type
supports; restrict that with `:allowed_algs`.

With a `kid` in the header, only the keys with that `kid` are candidates, and
exactly one of them must fit; several fitting keys are `:ambiguous_key`. A
token `kid` never falls back to keys without a `kid`. Providers that publish
several keys under one `kid` (an RSA and an EC key, say) are handled, as long
as only one of them fits the token's `alg`.

### Tokens without a `kid`

Every key of the source is a candidate, with or without a `kid`. With
`kidless: :single` (the default), exactly one must fit, which suits a
provider that publishes a single key.

With `kidless: :any`, every fitting key is a candidate. The hook verifies the
token's signature with each in turn and hands Joken the first that succeeds,
which Joken then verifies again. That is up to `n + 1` signature
verifications for `n` fitting keys, and all `n` for every token that fails,
which anyone who can send you a token can trigger. Use `:any` only for
providers that publish several keys without a `kid`, ideally with a short
`:allowed_algs`. A token that verifies with none of the keys fails with
`:signature_error`, as a bad signature does in Joken.

### ES256K

`ES256K` keys (curve `secp256k1`) are parsed and matched, but Joken cannot
build an `ES256K` signer (`Joken.Signer.create/3` does not accept the
algorithm as of Joken 2.7), so a token that resolves to one fails with
`:incompatible_key`.

### Several sources

The first source with a fitting key decides, and keys are never pooled across
sources; see [Sources](sources.md#several-sources).

## Errors

A token whose signer cannot be resolved fails verification with
`{:error, reason}`:

  * `:missing_alg` - the header has no `alg`, or it is not a string.
  * `:alg_not_allowed` - the `alg` is not in `:allowed_algs`, or not in the
    table above.
  * `:no_matching_key` - no source has a key with the token's `kid` (or,
    without a `kid`, any key), or the header `kid` is not a string.
  * `:incompatible_key` - there are candidates, but none fits the `alg`; or
    the fitting key's algorithm is not supported by Joken (`ES256K`).
  * `:ambiguous_key` - several keys fit and the token does not say which.
  * `:certificate_invalid` - keys fit the token, but none passes the
    `:certificates` policy.
  * `:jwks_not_ready` - no key was found and at least one source has no keys
    (its first fetch failed, its keys outlived `:max_age`, or it is not
    running).
  * `:token_malformed` - the header cannot be read.

When several sources are tried and none decides, `:jwks_not_ready` wins over
`:incompatible_key`, which wins over `:no_matching_key`.

## Certificates

A JWK may carry an X.509 certificate chain (`x5c`) and the SHA-1 and SHA-256
thumbprints of its first certificate (`x5t`, `x5t#S256`). By default
(`certificates: :ignore`) these members are ignored. Two policies check them;
OTP's `:public_key` does the work, and no extra dependency is needed.

`:thumbprint` uses a key with `x5c` only when every `x5c` entry is a base64
DER certificate, the leaf holds the same public key as the JWK, and `x5t` and
`x5t#S256`, when present, are the leaf's thumbprints. A key with a thumbprint
but no `x5c` is not used. Keys without any certificate member are used, unless
you pass `{:thumbprint, require: true}`. This proves only that the key and its
certificate agree, not that the certificate is trustworthy.

`{:chain, opts}` also validates the `x5c` chain to one of your trust anchors
with `:public_key.pkix_path_validation/3`, including the validity period of
every certificate in the path:

```elixir
add_hook(JokenJwks,
  sources: MyApp.Keys,
  certificates: {:chain, trust_anchors: [File.read!("priv/idp-root.pem")]}
)
```

  * `:trust_anchors` (required) - DER binaries or PEM strings (a PEM string
    may hold several certificates).
  * `:require` - defaults to `true`: only keys with a chain to an anchor are
    used. With `false`, keys without any certificate member are used too.
  * `:now` - the time to check validity at, a `DateTime` or a zero-arity
    function. Meant for tests.

`add_hook/2` evaluates its options when the token module compiles, so the
example above reads the anchor at compile time. To read anchors at runtime,
pass the hook to Joken yourself, for example
`Joken.verify(token, nil, [{JokenJwks, sources: MyApp.Keys, certificates: policy}])`.

A source whose fitting keys all fail the policy decides with
`:certificate_invalid`; later sources are not consulted. Fitting keys that
fail are dropped, so when one passes it resolves. Each rejected key emits a
`[:joken_jwks, :resolver, :certificate_rejected]` event with the reason (see
[Telemetry](telemetry.md)).

Certificates are decoded and checked against the key once, when the source
parses the document. A chain is validated once per key and set of trust
anchors and remembered in the source's table while the source holds the key;
per token only the current time is compared with the validity periods. The
trust anchors are decoded on every verification, a few microseconds each,
because the hook validates its options then. `UTCTime` validity dates are read
as RFC 5280 says: two-digit years from 50 are 19xx, below 50 are 20xx.

See `JokenJwks.DefaultResolver` for how the path is built from `x5c`.

### Not checked

These are outside the library's scope:

  * revocation: neither CRLs nor OCSP are consulted;
  * the leaf certificate's key usage and extended key usage;
  * `x5u`: certificate URLs are never fetched;
  * a minimum RSA key size. Joken has none either. Which keys are acceptable
    is the publisher's decision; a JWKS you trust enough to fetch is trusted
    with that too.

## Writing a resolver

To choose keys some other way, implement `JokenJwks.Resolver` and pass
`resolver: {module, opts}`. `c:JokenJwks.Resolver.resolve/2` receives the
decoded, unverified header and `opts`, and returns `{:ok, signer}`,
`{:ok, [signer, ...]}` (tried in turn, as with `kidless: :any`) or
`{:error, reason}`:

```elixir
defmodule MyApp.PinnedResolver do
  @behaviour JokenJwks.Resolver

  @impl true
  def resolve(%{"alg" => "RS256"}, config_key) do
    pem = Application.fetch_env!(:my_app, config_key)
    {:ok, Joken.Signer.create("RS256", %{"pem" => pem})}
  end

  def resolve(_header, _config_key), do: {:error, :alg_not_allowed}
end

add_hook(JokenJwks, resolver: {MyApp.PinnedResolver, :token_public_key})
```

The header is chosen by whoever made the token, so a resolver must only
return keys the application trusts for every token it verifies with that
hook.
