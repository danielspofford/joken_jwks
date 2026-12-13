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
    * `:certificates` - the result of checking the certificate members
      against the key when the document was parsed (see below).
    * `:raw` - the key's map exactly as it appeared in the document.

  `:x5c`, `:x5t` and `:x5t_s256` are captured as they appear in the
  document. A key whose certificate members do not check out is still a
  `Key`; whether it may be used is up to the resolver's `:certificates`
  policy (see `JokenJwks.DefaultResolver`).

  `:certificates` is one of:

    * `nil` - the key has none of `x5c`, `x5t` and `x5t#S256`;
    * `{:ok, %{ders: ders, id: id}}` - every `x5c` entry is a base64 DER
      certificate, the first one (the leaf) holds the key's public key, and
      `x5t` and `x5t#S256`, when present, are its SHA-1 and SHA-256
      thumbprints. `ders` are the DER certificates, leaf first; `id`
      identifies the chain;
    * `{:error, reason}` - the members do not check out. `reason` is
      `:x5c_missing` (a thumbprint without `x5c`), `:x5c_malformed` (an
      empty `x5c`, or an entry that is not base64 DER of a certificate),
      `:key_mismatch` (the leaf holds another key), `:x5t_mismatch` or
      `:x5t_s256_mismatch`.

  The chain itself (signatures, trust anchors, validity periods) is not
  checked here; that depends on the resolver's policy.
  """

  @type certificates ::
          nil
          | {:ok, %{ders: [binary(), ...], id: binary()}}
          | {:error,
             :x5c_missing | :x5c_malformed | :key_mismatch | :x5t_mismatch | :x5t_s256_mismatch}

  @enforce_keys [:kty, :jwk, :raw]
  defstruct [:kid, :kty, :alg, :use, :jwk, :x5c, :x5t, :x5t_s256, :certificates, :raw]

  @type t :: %__MODULE__{
          kid: String.t() | nil,
          kty: String.t(),
          alg: String.t() | nil,
          use: String.t() | nil,
          jwk: JOSE.JWK.t(),
          x5c: [String.t()] | nil,
          x5t: String.t() | nil,
          x5t_s256: String.t() | nil,
          certificates: certificates(),
          raw: %{optional(String.t()) => term()}
        }
end
