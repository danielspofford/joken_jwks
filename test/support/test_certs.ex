defmodule JokenJwks.TestCerts do
  @moduledoc false
  # Real X.509 chains for certificate tests, built with
  # :public_key.pkix_test_data/1.

  @wide {{2020, 1, 1}, {2040, 1, 1}}

  @doc """
  Issues a chain for a fresh key of `type` (`:rsa`, `:ec` or `:ed25519`).

  Options:

    * `:intermediates` - how many intermediate CAs (default 1);
    * `:root_key` - the root's key option for `pkix_test_data/1`
      (default a P-256 key);
    * `:leaf_validity`, `:intermediate_validity`, `:root_validity` -
      `{from_date, to_date}` (default 2020-01-01 to 2040-01-01; times are
      13:00:00Z).

  Returns `%{jwk: JOSE.JWK.t(), chain: [der], root: der}` with `chain`
  leaf first and ending with the root.
  """
  def issue(type, opts \\ []) do
    jwk = generate(type)

    intermediate = [
      key: {:namedCurve, :secp256r1},
      validity: opts[:intermediate_validity] || @wide
    ]

    conf = %{
      root: [
        key: Keyword.get(opts, :root_key, {:namedCurve, :secp256r1}),
        validity: opts[:root_validity] || @wide
      ],
      intermediates: List.duplicate(intermediate, Keyword.get(opts, :intermediates, 1)),
      peer: [key: otp_key(jwk), validity: opts[:leaf_validity] || @wide]
    }

    data = :public_key.pkix_test_data(conf)
    chain = order(data[:cert], Enum.uniq(data[:cacerts]))
    %{jwk: jwk, chain: chain, root: List.last(chain)}
  end

  @doc """
  Returns `{private, public}` JWK maps for an issued chain, with `x5c` set to
  `x5c_ders` (default: the chain without the root), `x5t` and `x5t#S256` of
  the leaf, and `extra` merged last (a `nil` value removes a member).
  """
  def keypair(issued, extra \\ %{}, x5c_ders \\ nil) do
    ders = x5c_ders || Enum.drop(issued.chain, -1)
    leaf = hd(issued.chain)

    members = %{
      "x5c" => x5c(ders),
      "x5t" => x5t(leaf),
      "x5t#S256" => x5t_s256(leaf)
    }

    {_, private} = JOSE.JWK.to_map(issued.jwk)
    {_, public} = JOSE.JWK.to_public_map(issued.jwk)
    {merge(private, members, extra), merge(public, members, extra)}
  end

  def x5c(ders), do: Enum.map(ders, &Base.encode64/1)
  def x5t(der), do: Base.url_encode64(:crypto.hash(:sha, der), padding: false)
  def x5t_s256(der), do: Base.url_encode64(:crypto.hash(:sha256, der), padding: false)

  def pem(ders) do
    ders
    |> Enum.map(&{:Certificate, &1, :not_encrypted})
    |> :public_key.pem_encode()
  end

  defp merge(map, members, extra) do
    map
    |> Map.merge(members)
    |> Map.merge(extra)
    |> Map.reject(fn {_, value} -> value == nil end)
  end

  # Leaf first, each certificate followed by its issuer, ending with the root.
  defp order(cert, cas) do
    if :public_key.pkix_is_self_signed(cert) do
      [cert]
    else
      issuer = Enum.find(cas, &:public_key.pkix_is_issuer(cert, &1))
      [cert | order(issuer, List.delete(cas, issuer))]
    end
  end

  defp generate(:rsa), do: JOSE.JWK.generate_key({:rsa, 1024})
  defp generate(:ec), do: JOSE.JWK.generate_key({:ec, "P-256"})
  defp generate(:ed25519), do: JOSE.JWK.generate_key({:okp, :Ed25519})

  defp otp_key(jwk) do
    case JOSE.JWK.to_map(jwk) do
      {_, %{"kty" => "OKP", "crv" => "Ed25519", "d" => d, "x" => x}} ->
        # pkix_test_data/1 takes OTP's record for Ed25519 keys. Its version
        # field is 1 before OTP 28 and :ecPrivkeyVer1 from OTP 28, so it is
        # taken from a record this OTP generates.
        {:ECPrivateKey, version, _, _, _, _} = :public_key.generate_key({:namedCurve, :ed25519})

        {:ECPrivateKey, version, Base.url_decode64!(d, padding: false),
         {:namedCurve, {1, 3, 101, 112}}, Base.url_decode64!(x, padding: false), :asn1_NOVALUE}

      _ ->
        jwk |> JOSE.JWK.to_key() |> elem(1)
    end
  end
end
