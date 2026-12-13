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
