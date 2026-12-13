defmodule JokenJwks.Certificates do
  @moduledoc false
  # Certificate checks for keys carrying x5c, x5t or x5t#S256 (RFC 7517,
  # sections 4.7 to 4.9). The policies are documented in
  # JokenJwks.DefaultResolver.
  #
  # The work is split by what it depends on:
  #
  #   * bind/4 runs once per key, when JokenJwks.KeySet parses a document.
  #     It decodes every x5c entry and checks the leaf against the JWK and the
  #     thumbprints. The result is stored on the key, so :thumbprint costs a
  #     field read per token.
  #
  #   * policy!/1 runs on every resolution (resolver options are validated on
  #     every verification). It decodes the trust anchors, a few microseconds
  #     each.
  #
  #   * Path validation depends on the key and the trust anchors, but not on
  #     the time: the validity periods are taken out of OTP's check (see
  #     verify_fun/0) and turned into a window. The result is memoized in the
  #     source's ETS table under {:chain, chain_id, policy_id}, so each chain is
  #     validated once per anchor set while the source holds it, and a token compares
  #     only the current time with the window.

  require Record

  alias JokenJwks.{Key, Source}

  @hrl "public_key/include/public_key.hrl"
  Record.defrecordp(
    :otp_certificate,
    :OTPCertificate,
    Record.extract(:OTPCertificate, from_lib: @hrl)
  )

  Record.defrecordp(
    :otp_tbs_certificate,
    :OTPTBSCertificate,
    Record.extract(:OTPTBSCertificate, from_lib: @hrl)
  )

  Record.defrecordp(:validity, :Validity, Record.extract(:Validity, from_lib: @hrl))

  Record.defrecordp(
    :otp_spki,
    :OTPSubjectPublicKeyInfo,
    Record.extract(:OTPSubjectPublicKeyInfo, from_lib: @hrl)
  )

  Record.defrecordp(
    :public_key_algorithm,
    :PublicKeyAlgorithm,
    Record.extract(:PublicKeyAlgorithm, from_lib: @hrl)
  )

  @ed25519 {1, 3, 101, 112}
  @ed448 {1, 3, 101, 113}

  # Seconds from year 0 (the Gregorian calendar of :calendar) to 1970.
  @unix_epoch 62_167_219_200

  @type binding_error ::
          :x5c_missing | :x5c_malformed | :key_mismatch | :x5t_mismatch | :x5t_s256_mismatch

  @type chain :: %{ders: [binary(), ...], id: binary()}

  @type binding :: nil | {:ok, chain()} | {:error, binding_error()}

  @type policy ::
          :ignore
          | %{check: :thumbprint, require: boolean()}
          | %{
              check: :chain,
              require: boolean(),
              anchors: [{binary(), tuple()}, ...],
              id: binary(),
              now: DateTime.t() | (-> DateTime.t())
            }

  @type error ::
          binding_error()
          | :no_certificate
          | :untrusted
          | {:invalid_path, term()}
          | :expired
          | :not_yet_valid

  ## Binding

  @doc """
  Checks a key's certificate members against its JWK.

  Returns `nil` when the key has none of `x5c`, `x5t` and `x5t#S256`.
  """
  @spec bind([String.t()] | nil, String.t() | nil, String.t() | nil, JOSE.JWK.t()) :: binding()
  def bind(nil, nil, nil, _jwk), do: nil
  def bind(nil, _x5t, _x5t_s256, _jwk), do: {:error, :x5c_missing}

  def bind(x5c, x5t, x5t_s256, jwk) do
    with {:ok, [leaf | _] = ders} <- decode_chain(x5c),
         :ok <- check_key(leaf, jwk),
         :ok <- check_thumbprint(x5t, :sha, leaf, :x5t_mismatch),
         :ok <- check_thumbprint(x5t_s256, :sha256, leaf, :x5t_s256_mismatch) do
      {:ok, %{ders: ders, id: :crypto.hash(:sha256, :erlang.term_to_binary(ders))}}
    end
  end

  # x5c entries are base64 (RFC 4648 section 4, not base64url) DER.
  defp decode_chain([_ | _] = x5c) do
    ders =
      Enum.map(x5c, fn entry ->
        with {:ok, der} <- Base.decode64(entry, padding: false),
             {:ok, _cert} <- decode_cert(der) do
          der
        else
          _ -> nil
        end
      end)

    if Enum.all?(ders), do: {:ok, ders}, else: {:error, :x5c_malformed}
  end

  defp decode_chain(_x5c), do: {:error, :x5c_malformed}

  defp decode_cert(der) do
    {:ok, :public_key.pkix_decode_cert(der, :otp)}
  rescue
    _ -> :error
  end

  # Compares RFC 7638 thumbprints, which cover exactly the public key members.
  defp check_key(leaf, jwk) do
    if JOSE.JWK.thumbprint(leaf_jwk(leaf)) == JOSE.JWK.thumbprint(jwk),
      do: :ok,
      else: {:error, :key_mismatch}
  rescue
    # A public key JOSE cannot read (X25519, DSA) cannot be the JWK's key.
    _ -> {:error, :key_mismatch}
  end

  defp leaf_jwk(leaf) do
    otp_certificate(tbsCertificate: tbs) = :public_key.pkix_decode_cert(leaf, :otp)

    otp_spki(
      algorithm: public_key_algorithm(algorithm: oid, parameters: params),
      subjectPublicKey: key
    ) =
      otp_tbs_certificate(tbs, :subjectPublicKeyInfo)

    case {oid, key} do
      {@ed25519, {:ECPoint, x}} -> JOSE.JWK.from_okp({:Ed25519, x})
      {@ed448, {:ECPoint, x}} -> JOSE.JWK.from_okp({:Ed448, x})
      {_, {:ECPoint, _}} -> JOSE.JWK.from_key({key, params})
      _ -> JOSE.JWK.from_key(key)
    end
  end

  defp check_thumbprint(nil, _digest, _leaf, _error), do: :ok

  defp check_thumbprint(thumbprint, digest, leaf, error) do
    expected = :crypto.hash(digest, leaf)

    case Base.url_decode64(thumbprint, padding: false) do
      {:ok, ^expected} -> :ok
      _ -> {:error, error}
    end
  end

  ## Policies

  @doc """
  Validates and normalizes a `:certificates` option. Raises `ArgumentError`.
  """
  @spec policy!(term()) :: policy()
  def policy!(:ignore), do: :ignore
  def policy!(:thumbprint), do: policy!({:thumbprint, []})

  def policy!({:thumbprint, opts}) do
    opts = keyword!(opts, :thumbprint, require: false)
    %{check: :thumbprint, require: boolean!(opts[:require], :thumbprint)}
  end

  def policy!({:chain, opts}) do
    opts = keyword!(opts, :chain, [:trust_anchors, require: true, now: &DateTime.utc_now/0])
    anchors = anchors!(opts[:trust_anchors])

    %{
      check: :chain,
      require: boolean!(opts[:require], :chain),
      anchors: anchors,
      id: :crypto.hash(:sha256, :erlang.term_to_binary(Enum.map(anchors, &elem(&1, 0)))),
      now: now!(opts[:now])
    }
  end

  def policy!(other) do
    raise ArgumentError,
          "expected :certificates to be :ignore, :thumbprint, {:thumbprint, opts} or " <>
            "{:chain, opts}, got: #{inspect(other)}"
  end

  defp keyword!(opts, policy, allowed) do
    unless is_list(opts) and Keyword.keyword?(opts) do
      raise ArgumentError,
            "expected the #{inspect(policy)} certificate options to be a keyword list, " <>
              "got: #{inspect(opts)}"
    end

    Keyword.validate!(opts, allowed)
  end

  defp boolean!(value, _policy) when is_boolean(value), do: value

  defp boolean!(value, policy) do
    raise ArgumentError,
          "expected the :require option of #{inspect(policy)} to be a boolean, " <>
            "got: #{inspect(value)}"
  end

  defp anchors!(nil), do: raise(ArgumentError, "the :chain policy needs :trust_anchors")

  defp anchors!([_ | _] = anchors) do
    anchors
    |> Enum.flat_map(&anchor!/1)
    |> Enum.uniq_by(&elem(&1, 0))
  end

  defp anchors!(other) do
    raise ArgumentError,
          "expected :trust_anchors to be a non-empty list of DER or PEM certificates, " <>
            "got: #{inspect(other)}"
  end

  defp anchor!(anchor) when is_binary(anchor) do
    ders = if pem?(anchor), do: pem_ders!(anchor), else: [anchor]

    Enum.map(ders, fn der ->
      case decode_cert(der) do
        {:ok, cert} -> {der, cert}
        :error -> invalid_anchor!(anchor)
      end
    end)
  end

  defp anchor!(anchor), do: invalid_anchor!(anchor)

  defp pem?(anchor), do: anchor |> String.trim_leading() |> String.starts_with?("-----BEGIN")

  defp pem_ders!(pem) do
    case :public_key.pem_decode(pem) do
      [_ | _] = entries ->
        Enum.map(entries, fn
          {:Certificate, der, :not_encrypted} -> der
          _other -> invalid_anchor!(pem)
        end)

      [] ->
        invalid_anchor!(pem)
    end
  end

  defp invalid_anchor!(anchor) do
    raise ArgumentError,
          "expected every :trust_anchors entry to be a DER certificate or a PEM string of " <>
            "certificates, got: #{inspect(anchor, limit: 5, printable_limit: 80)}"
  end

  defp now!(%DateTime{} = now), do: now
  defp now!(fun) when is_function(fun, 0), do: fun

  defp now!(other) do
    raise ArgumentError,
          "expected the :now option of :chain to be a DateTime or a zero-arity function, " <>
            "got: #{inspect(other)}"
  end

  ## Checks

  @doc """
  Checks a key against a policy. `source` is where the key came from; chain
  results are memoized in its table when it is a local source, and not at all
  when it is `nil`.
  """
  @spec check(Key.t(), policy(), Source.source() | nil) :: :ok | {:error, error()}
  def check(_key, :ignore, _source), do: :ok
  def check(%Key{certificates: nil}, %{require: false}, _source), do: :ok
  def check(%Key{certificates: nil}, _policy, _source), do: {:error, :no_certificate}
  def check(%Key{certificates: {:error, reason}}, _policy, _source), do: {:error, reason}
  def check(%Key{certificates: {:ok, _}}, %{check: :thumbprint}, _source), do: :ok

  def check(%Key{certificates: {:ok, chain}}, %{check: :chain} = policy, source) do
    with {:ok, {from, to}} <- path(chain, policy, source) do
      now = now(policy.now)

      cond do
        now < from -> {:error, :not_yet_valid}
        now > to -> {:error, :expired}
        true -> :ok
      end
    end
  end

  defp now(fun) when is_function(fun, 0), do: now(fun.())
  defp now(%DateTime{} = now), do: DateTime.to_unix(now) + @unix_epoch

  defp now(other) do
    raise ArgumentError,
          "expected the :now function of :chain to return a DateTime, got: #{inspect(other)}"
  end

  defp path(chain, policy, nil), do: validate_path(chain.ders, policy.anchors)

  defp path(chain, policy, source) do
    entry = {:chain, chain.id, policy.id}

    case Source.cached(source, entry) do
      {:ok, result} ->
        result

      :error ->
        result = validate_path(chain.ders, policy.anchors)
        Source.cache(source, entry, result)
        result
    end
  end

  ## Path validation

  # Tries each anchor in order. For an anchor, the path is the x5c entries
  # from the leaf up to the first one the anchor issued (or up to the anchor
  # itself, when x5c includes it); entries above that are ignored. Returns
  # the validity window of the first anchor that validates, as Gregorian
  # seconds.
  @spec validate_path([binary(), ...], [{binary(), tuple()}, ...]) ::
          {:ok, {integer(), integer()}} | {:error, error()}
  defp validate_path(ders, anchors) do
    certs = Enum.map(ders, fn der -> {der, :public_key.pkix_decode_cert(der, :otp)} end)

    anchors
    |> Enum.flat_map(fn anchor ->
      case path_to(certs, anchor) do
        nil -> []
        path -> [{anchor, path}]
      end
    end)
    |> Enum.reduce_while({:error, :untrusted}, fn {anchor, path}, error ->
      case validate(anchor, path) do
        {:ok, window} -> {:halt, {:ok, window}}
        {:error, _} = new when error == {:error, :untrusted} -> {:cont, new}
        {:error, _} -> {:cont, error}
      end
    end)
  end

  defp path_to(certs, {anchor_der, anchor_cert}) do
    certs
    |> Enum.with_index()
    |> Enum.find_value(fn {{der, cert}, index} ->
      cond do
        der == anchor_der -> Enum.take(certs, index)
        :public_key.pkix_is_issuer(cert, anchor_cert) -> Enum.take(certs, index + 1)
        true -> nil
      end
    end)
  end

  defp validate({_anchor_der, anchor_cert} = anchor, path) do
    chain = path |> Enum.reverse() |> Enum.map(&elem(&1, 0))

    case :public_key.pkix_path_validation(anchor_cert, chain, verify_fun: verify_fun()) do
      {:ok, _} -> window([anchor | path])
      {:error, {:bad_cert, reason}} -> {:error, {:invalid_path, reason}}
    end
  end

  # OTP's default verify_fun, except that an expired or not yet valid
  # certificate passes: the validity periods are checked per token against
  # the window, so that the memoized result does not depend on the time.
  defp verify_fun do
    {fn
       _cert, {:bad_cert, :cert_expired}, state -> {:valid, state}
       _cert, {:bad_cert, _} = reason, _state -> {:fail, reason}
       _cert, {:extension, _}, state -> {:unknown, state}
       _cert, valid, state when valid in [:valid, :valid_peer] -> {:valid, state}
     end, nil}
  end

  defp window(certs) do
    periods =
      Enum.map(certs, fn {_der, otp_certificate(tbsCertificate: tbs)} ->
        validity(notBefore: from, notAfter: to) = otp_tbs_certificate(tbs, :validity)
        {seconds(from), seconds(to)}
      end)

    {from, to} = Enum.unzip(periods)
    {:ok, {Enum.max(from), Enum.min(to)}}
  end

  # RFC 5280 section 4.1.2.5. OTP has already accepted these times.
  defp seconds({:utcTime, [y1, y2 | rest]}) do
    year = List.to_integer([y1, y2])
    seconds(if(year >= 50, do: 1900 + year, else: 2000 + year), rest)
  end

  defp seconds({:generalTime, [y1, y2, y3, y4 | rest]}) do
    seconds(List.to_integer([y1, y2, y3, y4]), rest)
  end

  defp seconds(year, [m1, m2, d1, d2, h1, h2, i1, i2, s1, s2, ?Z]) do
    date = {year, List.to_integer([m1, m2]), List.to_integer([d1, d2])}
    time = {List.to_integer([h1, h2]), List.to_integer([i1, i2]), List.to_integer([s1, s2])}
    :calendar.datetime_to_gregorian_seconds({date, time})
  end
end
