defmodule JokenJwks.KeySet do
  @moduledoc """
  Parses a decoded JWKS document into `JokenJwks.Key` structs.

  The input is the decoded JSON document with string keys, as JOSE or any JSON
  library produces it. The document must be a map with a `"keys"` list, or
  parsing fails with `{:error, :invalid_jwks}`.

  Each entry in `"keys"` is checked on its own. An entry that cannot verify
  signatures in this runtime is skipped rather than failing the whole set, so
  one odd key published by a provider does not take the others down. An entry
  is skipped when:

    * it is not a map;
    * `"use"` is present and is not `"sig"`;
    * `"key_ops"` is present and does not contain `"verify"`;
    * `"kty"` is missing, is `"oct"` (symmetric keys are never published for
      verification), or is not one of `"RSA"`, `"EC"` and `"OKP"`;
    * `"kid"`, `"alg"` or `"use"` is present but not a string;
    * the key material is missing or malformed (for example `"n"` or `"x"` is
      not base64url, or an EC point has the wrong length for its curve);
    * the curve is not supported by JOSE in this runtime (for example
      `Ed448` without a curve448 backend), or the key is an OKP key for key
      agreement (`X25519`, `X448`);
    * `"alg"` is present but the key cannot verify with it, or JOSE does not
      support it in this runtime;
    * `"x5c"` is present but not a list of strings, or `"x5t"` or `"x5t#S256"`
      is present but not a string.

  A key whose certificate members (`"x5c"`, `"x5t"`, `"x5t#S256"`) do not
  match it is kept; the check's result is in `JokenJwks.Key`'s
  `:certificates` field, and the resolver's `:certificates` policy decides
  whether the key is used. Certificates are decoded and checked here, once
  per key, rather than for every token.

  Keys without a `"kid"` are kept with `kid: nil`. Several keys may share a
  `"kid"`; they are all kept in document order and the resolver tells them
  apart by `kty` and `alg`.
  """

  alias JokenJwks.{Certificates, Key}

  # Curve name => {JWS alg JOSE must support for the curve, coordinate size}
  @ec_curves %{
    "P-256" => {"ES256", 32},
    "P-384" => {"ES384", 48},
    "P-521" => {"ES512", 66},
    "secp256k1" => {"ES256K", 32}
  }

  @okp_curves %{
    "Ed25519" => {"Ed25519", 32},
    "Ed448" => {"Ed448", 57}
  }

  @doc """
  Parses a decoded JWKS document.

  Returns the usable keys in document order. The list may be empty when the
  document has no usable keys.
  """
  @spec parse(term()) :: {:ok, [Key.t()]} | {:error, :invalid_jwks}
  def parse(%{"keys" => keys}) when is_list(keys) do
    {:ok, for(entry <- keys, {:ok, key} <- [parse_key(entry)], do: key)}
  end

  def parse(_document), do: {:error, :invalid_jwks}

  defp parse_key(map) when is_map(map) do
    with :ok <- check_use(map),
         :ok <- check_key_ops(map),
         {:ok, kid} <- optional_string(map, "kid"),
         {:ok, alg} <- optional_string(map, "alg"),
         {:ok, use} <- optional_string(map, "use"),
         {:ok, x5c} <- optional_strings(map, "x5c"),
         {:ok, x5t} <- optional_string(map, "x5t"),
         {:ok, x5t_s256} <- optional_string(map, "x5t#S256"),
         {:ok, kty} <- check_material(map),
         {:ok, jwk} <- to_jwk(map),
         :ok <- check_alg(jwk, alg) do
      {:ok,
       %Key{
         kid: kid,
         kty: kty,
         alg: alg,
         use: use,
         jwk: jwk,
         x5c: x5c,
         x5t: x5t,
         x5t_s256: x5t_s256,
         certificates: Certificates.bind(x5c, x5t, x5t_s256, jwk),
         raw: map
       }}
    end
  end

  defp parse_key(_entry), do: :skip

  defp check_use(%{"use" => "sig"}), do: :ok
  defp check_use(%{"use" => _}), do: :skip
  defp check_use(_map), do: :ok

  defp check_key_ops(%{"key_ops" => ops}) do
    if is_list(ops) and "verify" in ops, do: :ok, else: :skip
  end

  defp check_key_ops(_map), do: :ok

  defp optional_string(map, member) do
    case Map.fetch(map, member) do
      :error -> {:ok, nil}
      {:ok, value} when is_binary(value) -> {:ok, value}
      {:ok, _} -> :skip
    end
  end

  defp optional_strings(map, member) do
    case Map.fetch(map, member) do
      :error ->
        {:ok, nil}

      {:ok, values} when is_list(values) ->
        if Enum.all?(values, &is_binary/1), do: {:ok, values}, else: :skip

      {:ok, _} ->
        :skip
    end
  end

  defp check_material(%{"kty" => "RSA", "n" => n, "e" => e}) do
    if non_empty_b64?(n) and non_empty_b64?(e), do: {:ok, "RSA"}, else: :skip
  end

  defp check_material(%{"kty" => "EC", "crv" => crv, "x" => x, "y" => y}) do
    with {:ok, {curve_alg, size}} <- Map.fetch(@ec_curves, crv),
         true <- curve_alg in supported_algs(),
         true <- b64_size?(x, size) and b64_size?(y, size) do
      {:ok, "EC"}
    else
      _ -> :skip
    end
  end

  defp check_material(%{"kty" => "OKP", "crv" => crv, "x" => x}) do
    with {:ok, {curve_alg, size}} <- Map.fetch(@okp_curves, crv),
         true <- curve_alg in supported_algs(),
         true <- b64_size?(x, size) do
      {:ok, "OKP"}
    else
      _ -> :skip
    end
  end

  defp check_material(_map), do: :skip

  defp non_empty_b64?(value) do
    match?({:ok, <<_, _::binary>>}, decode64(value))
  end

  defp b64_size?(value, size) do
    case decode64(value) do
      {:ok, bytes} -> byte_size(bytes) == size
      :error -> false
    end
  end

  defp decode64(value) when is_binary(value), do: Base.url_decode64(value, padding: false)
  defp decode64(_value), do: :error

  defp to_jwk(map) do
    {:ok, map |> JOSE.JWK.from_map() |> JOSE.JWK.to_public()}
  rescue
    _ -> :skip
  end

  defp check_alg(_jwk, nil), do: :ok

  defp check_alg(jwk, alg) do
    if alg in JOSE.JWK.verifier(jwk) and alg in supported_algs(), do: :ok, else: :skip
  end

  defp supported_algs do
    {:jws, {:alg, algs}} = List.keyfind(JOSE.JWA.supports(), :jws, 0)
    algs
  end
end
