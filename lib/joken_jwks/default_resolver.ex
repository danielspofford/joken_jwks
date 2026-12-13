defmodule JokenJwks.DefaultResolver do
  @moduledoc """
  Resolves a token's signer from the keys of one or more `JokenJwks.Source`s.

  This is the resolver the `JokenJwks` hook uses when it is given `:sources`.
  It can also be called directly with a decoded protected header:

      JokenJwks.DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "k1"},
        sources: MyApp.Keys
      )

  ## Options

    * `:sources` (required) - a source name, or a non-empty list of names,
      as given to `JokenJwks.Source`'s `:name` option. See "Several sources".

    * `:allowed_algs` - the header `alg` values to accept, as a list of
      strings. Defaults to `nil`, which accepts every algorithm in the table
      below. `"none"` and the HMAC algorithms are never accepted, because a
      JWKS publishes only public keys.

    * `:kidless` - what to do with a token whose header has no `kid`:
      `:single` (default) resolves only when exactly one key fits; `:any`
      returns every fitting key and lets the hook try each. See
      `JokenJwks` for the cost of `:any`.

    * `:certificates` - what to check of the certificates a key carries in
      `x5c`, `x5t` and `x5t#S256`: `:ignore` (default), `:thumbprint`,
      `{:thumbprint, opts}` or `{:chain, opts}`. See "Certificates".

  Invalid options raise `ArgumentError`.

  ## Matching

  The header `alg` is required. It determines the key type a key must have:

  | `alg`                                | `kty`   |
  | ------------------------------------ | ------- |
  | `RS256`, `RS384`, `RS512`            | `"RSA"` |
  | `PS256`, `PS384`, `PS512`            | `"RSA"` |
  | `ES256`, `ES384`, `ES512`, `ES256K`  | `"EC"`  |
  | `EdDSA`, `Ed25519`, `Ed448`          | `"OKP"` |

  A key fits a token when its own `alg` (when the key has one) equals the
  token's `alg` and JOSE can verify that `alg` with the key
  (`JOSE.JWK.verifier/1`). The second check implies the `kty` above and also
  rules out a curve that does not belong to the algorithm (a `P-384` key for
  an `ES256` token, say).

  With a `kid` in the header, only the keys with that `kid` are candidates,
  and exactly one of them must fit; several fitting keys are
  `:ambiguous_key`. A token `kid` never falls back to keys without a `kid`.

  Without a `kid`, every key of the source is a candidate (with or without a
  `kid`). With `kidless: :single` exactly one must fit, as above; with
  `kidless: :any` every fitting key is returned.

  `ES256K` keys are parsed and matched, but Joken cannot build an `ES256K`
  signer (`Joken.Signer.create/3` does not accept the algorithm), so a token
  that resolves to one fails with `:incompatible_key`. The same applies to
  any algorithm in the table that the installed Joken does not support.

  ## Several sources

  With a list, the sources are tried in order and the first source that has
  a fitting key decides: one fitting key resolves, several are
  `:ambiguous_key`, and later sources are not consulted. Keys are never
  pooled across sources. A source with no fitting key (the kid is unknown,
  the source is not ready, or its keys for the kid do not fit the `alg`) is
  skipped. So when two sources publish the same `kid`, the earlier one in
  the list wins, and a later source cannot make an earlier one ambiguous.

  To keep the happy path free of process calls, the resolver first reads
  every source's cache without refreshing (`refresh: false` in
  `JokenJwks.Source.lookup/3`). Only when no source has a fitting key does
  it look again, in order, at the sources that missed or were loading, this
  time letting each run its cooldown-limited unknown-kid refresh (and
  waiting for a loading source's first fetch). The first source to then
  have a fitting key decides. This means that a source whose cache already
  has the key wins over an earlier source that would only gain the same
  `kid` by refreshing.

  A single source is read once, with the refresh allowed.

  ## Certificates

  A JWK may carry an X.509 certificate chain (`x5c`, RFC 7517 section 4.7)
  and the thumbprints of its first certificate (`x5t`, SHA-1, and
  `x5t#S256`, SHA-256, sections 4.8 and 4.9). The `:certificates` option
  decides how much of that is checked before a key is used:

    * `:ignore` (default) - nothing is checked; the members are ignored.

    * `:thumbprint` or `{:thumbprint, opts}` - a key with `x5c` is used only
      when every `x5c` entry is a base64 (not base64url) DER certificate,
      the first one (the leaf) holds the same public key as the JWK, and
      `x5t` and `x5t#S256`, when present, are the leaf's thumbprints. A key
      with `x5t` or `x5t#S256` but no `x5c` is not used: the thumbprint
      claims a certificate that cannot be checked. Options:

        * `:require` - when `true`, a key without any certificate member is
          not used either. Defaults to `false`, which uses such keys as
          `:ignore` would.

      This proves only that the JWK and its certificate agree, not that the
      certificate is trustworthy: anyone who can publish a key can publish
      a self-signed certificate for it.

    * `{:chain, opts}` - everything `:thumbprint` checks, and the `x5c`
      chain must lead to one of your trust anchors, validated with
      `:public_key.pkix_path_validation/3`: signatures, issuer names, CA
      basic constraints, key usage for certificate signing, path length and
      critical extensions, and the validity period of every certificate in
      the path, the anchor included. Options:

        * `:trust_anchors` (required) - a non-empty list of certificates,
          each a DER binary or a PEM string (which may hold several
          certificates). They are tried in order and the first one that
          validates the chain is used.

        * `:require` - when `false`, a key without any certificate member is
          used as `:ignore` would. Defaults to `true`, so only keys with a
          chain to an anchor are used.

        * `:now` - the time to check validity periods at: a `DateTime`, or
          a zero-arity function returning one. Defaults to
          `&DateTime.utc_now/0`. Meant for tests.

      The `x5c` entries are leaf first, each certified by the next
      (RFC 7517). The path for an anchor runs from the leaf to the first
      entry the anchor issued, or to the entry before the anchor itself when
      `x5c` includes it; any entries after that are ignored (they are often
      the root, or cross-signatures). A leaf that is itself an anchor is
      trusted directly, within its validity period. Revocation (CRLs, OCSP)
      and the leaf's key usage and extended key usage are not checked.

  A key that fails its policy is not used. With several keys, the policy
  applies after the `alg` matching above: a source that has keys fitting the
  token, none of which pass the policy, decides with `:certificate_invalid`,
  and later sources are not consulted. Fitting keys that fail are dropped,
  so when one fitting key passes it resolves (and when several pass they are
  still `:ambiguous_key` with `kidless: :single`).

  The certificates of a key are decoded and checked against the JWK once,
  when the source parses the document (see the `:certificates` field of
  `JokenJwks.Key`), so `:thumbprint` costs nothing per token. Chain
  validation is done once per key and set of trust anchors and memoized in
  the source's table until the key leaves the source; per token only the
  current time is compared with the chain's validity periods. Sources that
  are not addressed by the name they were started with (a pid, or a
  `{:global, term}` source on another node) do not memoize, so the chain is
  validated for every token. The options, trust anchors included, are
  validated once per verification (see `JokenJwks`); decoding the anchors
  is the bulk of that, a few microseconds per anchor.

  ## Telemetry

    * `[:joken_jwks, :resolver, :certificate_rejected]` - a key that fits
      the token was not used because it failed the `:certificates` policy.
      Emitted in the caller's process, once per rejected key, and only when
      a key is rejected, so it costs nothing on tokens that resolve.
      Measurements: none. Metadata: `source` (as given in `:sources`),
      `kid` (the key's, possibly `nil`), `kty`, `policy` (`:thumbprint` or
      `:chain`) and `reason`, one of:

        * `:no_certificate` - the key has no certificate member and the
          policy requires one;
        * `:x5c_missing` - the key has `x5t` or `x5t#S256` but no `x5c`;
        * `:x5c_malformed` - an `x5c` entry is not a base64 DER
          certificate;
        * `:key_mismatch` - the leaf certificate holds another public key;
        * `:x5t_mismatch`, `:x5t_s256_mismatch` - a thumbprint is not the
          leaf's;
        * `:untrusted` - no trust anchor issued any certificate in `x5c`;
        * `{:invalid_path, reason}` - path validation to an anchor failed,
          with the reason from `:public_key.pkix_path_validation/3`;
        * `:expired`, `:not_yet_valid` - the current time is outside the
          validity period of a certificate in the path.

    A token that fails with `:certificate_invalid` is preceded by one such
    event per fitting key of the source that decided. Attach a handler to
    see why, for example:

        :telemetry.attach(
          "log-rejected-certificates",
          [:joken_jwks, :resolver, :certificate_rejected],
          fn _event, _measurements, meta, _config ->
            Logger.info("key \#{inspect(meta.kid)} of \#{inspect(meta.source)} " <>
              "rejected: \#{inspect(meta.reason)}")
          end,
          nil
        )

  ## Errors

    * `:missing_alg` - the header has no `alg`, or it is not a string.
    * `:alg_not_allowed` - the `alg` is not in `:allowed_algs`, or is not an
      algorithm from the table above.
    * `:no_matching_key` - no source has a key with the token's `kid` (or,
      without a `kid`, any key at all), or the header `kid` is not a string.
    * `:incompatible_key` - there are candidates, but none fits the `alg`;
      or the fitting key's algorithm is not supported by Joken (`ES256K`).
    * `:ambiguous_key` - several keys fit and the token does not say which.
    * `:certificate_invalid` - keys fit the token, but none passes the
      `:certificates` policy.
    * `:jwks_not_ready` - no key was found and at least one source has no
      keys yet (still loading after its first fetch failed, its keys outlived
      `:max_age`, or it is not running).

  When several sources are tried and none decides, `:jwks_not_ready` wins
  over `:incompatible_key`, which wins over `:no_matching_key`.
  """

  @behaviour JokenJwks.Resolver

  alias JokenJwks.{Certificates, Key, Source}

  # The algorithms in the table in the moduledoc. Which kty (and curve) fits
  # each is left to JOSE.JWK.verifier/1, which lists exactly the algorithms a
  # key can verify.
  @algs ~w(RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 ES256K EdDSA Ed25519 Ed448)

  @type reason ::
          :missing_alg
          | :alg_not_allowed
          | :no_matching_key
          | :incompatible_key
          | :ambiguous_key
          | :jwks_not_ready
          | :certificate_invalid

  @doc """
  Resolves the signer for a decoded protected header. See the moduledoc.
  """
  @impl true
  @spec resolve(map(), keyword()) ::
          {:ok, Joken.Signer.t() | [Joken.Signer.t(), ...]} | {:error, reason()}
  def resolve(header, opts) when is_map(header), do: resolve_validated(header, validate!(opts))

  @doc false
  # resolve/2 with options already returned by validate!/1. The JokenJwks
  # hook validates its options once per verification and calls this, so
  # they (and the trust anchors) are not decoded twice.
  @spec resolve_validated(map(), map()) ::
          {:ok, Joken.Signer.t() | [Joken.Signer.t(), ...]} | {:error, reason()}
  def resolve_validated(header, opts) when is_map(header) do
    with {:ok, alg} <- fetch_alg(header, opts.allowed_algs),
         {:ok, kid} <- fetch_kid(header),
         {:ok, keys} <- find(opts.sources, kid, alg, opts.certificates),
         :ok <- check_joken(alg) do
      select(keys, alg, kid, opts.kidless)
    end
  end

  @doc false
  # Validates and normalizes resolver options for resolve_validated/2.
  @spec validate!(term()) :: map()
  def validate!(opts) do
    unless is_list(opts) and Keyword.keyword?(opts) do
      raise ArgumentError,
            "expected JokenJwks.DefaultResolver options to be a keyword list, got: #{inspect(opts)}"
    end

    opts =
      Keyword.validate!(opts, [
        :sources,
        kidless: :single,
        allowed_algs: nil,
        certificates: :ignore
      ])

    %{
      sources: sources!(Keyword.get(opts, :sources)),
      kidless: kidless!(opts[:kidless]),
      allowed_algs: allowed_algs!(opts[:allowed_algs]),
      certificates: certificates!(opts[:certificates])
    }
  end

  defp sources!(nil), do: raise(ArgumentError, "the :sources option is required")

  defp sources!([_ | _] = sources) do
    Enum.each(sources, fn source ->
      unless source_name?(source) do
        raise ArgumentError,
              "expected every element of :sources to be a source name, got: #{inspect(source)}"
      end
    end)

    sources
  end

  defp sources!(source) do
    if source_name?(source) do
      [source]
    else
      raise ArgumentError,
            "expected :sources to be a source name or a non-empty list of names, " <>
              "got: #{inspect(source)}"
    end
  end

  defp source_name?(name) when is_atom(name), do: name != nil
  defp source_name?(pid) when is_pid(pid), do: true
  defp source_name?({:global, _}), do: true
  defp source_name?({:via, module, _}), do: is_atom(module)
  defp source_name?(_), do: false

  defp kidless!(kidless) when kidless in [:single, :any], do: kidless

  defp kidless!(other) do
    raise ArgumentError, "expected :kidless to be :single or :any, got: #{inspect(other)}"
  end

  defp allowed_algs!(nil), do: nil

  defp allowed_algs!([_ | _] = algs) do
    case Enum.reject(algs, &(&1 in @algs)) do
      [] ->
        algs

      unknown ->
        raise ArgumentError,
              "unsupported algorithms in :allowed_algs: #{inspect(unknown)}; " <>
                "expected a subset of #{inspect(Enum.sort(@algs))}"
    end
  end

  defp allowed_algs!(other) do
    raise ArgumentError,
          "expected :allowed_algs to be nil or a non-empty list of algorithms, got: #{inspect(other)}"
  end

  defp certificates!(policy), do: Certificates.policy!(policy)

  ## Header

  defp fetch_alg(%{"alg" => alg}, allowed) when is_binary(alg) do
    cond do
      alg not in @algs -> {:error, :alg_not_allowed}
      allowed != nil and alg not in allowed -> {:error, :alg_not_allowed}
      true -> {:ok, alg}
    end
  end

  defp fetch_alg(_header, _allowed), do: {:error, :missing_alg}

  defp fetch_kid(header) do
    case Map.get(header, "kid") do
      nil -> {:ok, nil}
      kid when is_binary(kid) -> {:ok, kid}
      _other -> {:error, :no_matching_key}
    end
  end

  ## Sources

  defp find(sources, kid, alg, policy) do
    first = if match?([_], sources), do: [], else: [refresh: false]
    match = %{kid: kid, alg: alg, policy: policy}

    with {:none, outcomes} <- scan(sources, match, first),
         {:none, outcomes} <- rescan(outcomes, first, match) do
      {:error, none_error(outcomes)}
    else
      {:found, keys} -> {:ok, keys}
      {:decided, reason} -> {:error, reason}
    end
  end

  # Looks the sources up in order; the first with fitting keys decides.
  defp scan(sources, match, lookup_opts) do
    Enum.reduce_while(sources, {:none, []}, fn source, {:none, outcomes} ->
      case outcome(source, match, lookup_opts) do
        {:found, _keys} = found -> {:halt, found}
        {:decided, _reason} = decided -> {:halt, decided}
        outcome -> {:cont, {:none, outcomes ++ [{source, outcome}]}}
      end
    end)
  end

  # A single source was already read with the refresh allowed.
  defp rescan(outcomes, [], _match), do: {:none, outcomes}

  defp rescan(outcomes, _first, match) do
    {settled, again} = Enum.split_with(outcomes, fn {_, outcome} -> outcome == :incompatible end)

    case scan(Enum.map(again, &elem(&1, 0)), match, []) do
      {:none, more} -> {:none, settled ++ more}
      decision -> decision
    end
  end

  # Keys that fit the alg but fail the certificate policy are dropped; when
  # every fitting key fails, the source still decides.
  defp outcome(source, match, lookup_opts) do
    case Source.lookup(source, match.kid, lookup_opts) do
      {:ok, keys} ->
        case Enum.filter(keys, &fits?(&1, match.alg)) do
          [] -> :incompatible
          fitting -> certify(fitting, match.policy, source)
        end

      other ->
        other
    end
  end

  defp certify(keys, :ignore, _source), do: {:found, keys}

  defp certify(keys, policy, source) do
    case Enum.filter(keys, &certified?(&1, policy, source)) do
      [] -> {:decided, :certificate_invalid}
      usable -> {:found, usable}
    end
  end

  defp certified?(key, policy, source) do
    case Certificates.check(key, policy, source) do
      :ok ->
        true

      {:error, reason} ->
        :telemetry.execute([:joken_jwks, :resolver, :certificate_rejected], %{}, %{
          source: source,
          kid: key.kid,
          kty: key.kty,
          policy: policy.check,
          reason: reason
        })

        false
    end
  end

  defp none_error(outcomes) do
    outcomes = Enum.map(outcomes, &elem(&1, 1))

    cond do
      :unready in outcomes -> :jwks_not_ready
      :incompatible in outcomes -> :incompatible_key
      true -> :no_matching_key
    end
  end

  defp fits?(%Key{} = key, alg) do
    key.alg in [nil, alg] and alg in JOSE.JWK.verifier(key.jwk)
  end

  ## Signers

  defp check_joken(alg) do
    if alg in Joken.Signer.map_key_algorithms(), do: :ok, else: {:error, :incompatible_key}
  end

  defp select(keys, alg, nil, :any), do: {:ok, Enum.map(keys, &signer(&1, alg))}
  defp select([key], alg, _kid, _kidless), do: {:ok, signer(key, alg)}
  defp select(_keys, _alg, _kid, _kidless), do: {:error, :ambiguous_key}

  defp signer(%Key{jwk: jwk}, alg), do: Joken.Signer.create(alg, jwk)
end
