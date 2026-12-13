defmodule JokenJwks.Key do
  @moduledoc """
  A public key from a JWKS document that can verify signatures.

  `JokenJwks.KeySet.parse/1` builds these from a decoded JWKS document. Only
  keys that are usable for signature verification in the running system
  become a `Key`; see `JokenJwks.KeySet` for the rules.

  The fields are:

    * `:kid` - the key ID, or `nil` when the key has none.
    * `:kty` - the key type: `"RSA"`, `"EC"` or `"OKP"`.
    * `:alg` - the algorithm the key is restricted to, or `nil`.
    * `:use` - the declared public key use (always `"sig"` when present), or `nil`.
    * `:jwk` - the public part of the key as a `JOSE.JWK`. Private members in
      the document are dropped.
    * `:x5c` - the certificate chain as a list of base64 strings, or `nil`.
    * `:x5t` - the SHA-1 certificate thumbprint, or `nil`.
    * `:x5t_s256` - the SHA-256 certificate thumbprint (`x5t#S256`), or `nil`.
    * `:raw` - the key's map exactly as it appeared in the document.

  The certificate fields are captured as they appear in the document. They are
  checked for type only; certificate validation is a resolver concern.
  """

  @enforce_keys [:kty, :jwk, :raw]
  defstruct [:kid, :kty, :alg, :use, :jwk, :x5c, :x5t, :x5t_s256, :raw]

  @type t :: %__MODULE__{
          kid: String.t() | nil,
          kty: String.t(),
          alg: String.t() | nil,
          use: String.t() | nil,
          jwk: JOSE.JWK.t(),
          x5c: [String.t()] | nil,
          x5t: String.t() | nil,
          x5t_s256: String.t() | nil,
          raw: %{optional(String.t()) => term()}
        }
end
