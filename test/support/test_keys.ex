defmodule JokenJwks.TestKeys do
  @moduledoc false

  @doc "Returns the public JWK map for a freshly generated key, merged with `extra`."
  def jwk(type, extra \\ %{}) do
    {_, map} = type |> generate() |> JOSE.JWK.to_public_map()
    Map.merge(map, extra)
  end

  @doc "Returns the full JWK map, including private members."
  def private_jwk(type, extra \\ %{}) do
    {_, map} = type |> generate() |> JOSE.JWK.to_map()
    Map.merge(map, extra)
  end

  @doc """
  Returns `{private, public}` JWK maps for a freshly generated key, both
  merged with `extra`.
  """
  def keypair(type, extra \\ %{}) do
    jwk = generate(type)
    {_, private} = JOSE.JWK.to_map(jwk)
    {_, public} = JOSE.JWK.to_public_map(jwk)
    {Map.merge(private, extra), Map.merge(public, extra)}
  end

  @doc """
  Signs `claims` with a private JWK map through Joken. `header` holds extra
  protected header members, such as `"kid"`.
  """
  def token(private, alg, header \\ %{}, claims \\ %{"sub" => "test"}) do
    {:ok, token} = Joken.Signer.sign(claims, Joken.Signer.create(alg, private, header))
    token
  end

  @doc "Wraps key maps in a JWKS document."
  def jwks(keys), do: %{"keys" => keys}

  defp generate(:rsa), do: JOSE.JWK.generate_key({:rsa, 1024})
  defp generate(:ec), do: JOSE.JWK.generate_key({:ec, "P-256"})
  defp generate(:ec384), do: JOSE.JWK.generate_key({:ec, "P-384"})
  defp generate(:ed25519), do: JOSE.JWK.generate_key({:okp, :Ed25519})
  defp generate(:x25519), do: JOSE.JWK.generate_key({:okp, :X25519})
  defp generate(:secp256k1), do: JOSE.JWK.generate_key({:ec, "secp256k1"})
  defp generate(:oct), do: JOSE.JWK.generate_key({:oct, 32})
end
