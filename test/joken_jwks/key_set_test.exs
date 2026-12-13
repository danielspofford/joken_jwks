defmodule JokenJwks.KeySetTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestKeys

  alias JokenJwks.{Key, KeySet}

  describe "parse/1 document shape" do
    test "rejects documents without a keys list" do
      for document <- [nil, "keys", [], %{}, %{"keys" => %{}}, %{"keys" => nil}, %{keys: []}] do
        assert KeySet.parse(document) == {:error, :invalid_jwks}, inspect(document)
      end
    end

    test "accepts an empty key list" do
      assert KeySet.parse(%{"keys" => []}) == {:ok, []}
    end

    test "ignores unknown top-level members" do
      assert {:ok, [_]} = KeySet.parse(%{"keys" => [jwk(:rsa)], "extra" => 1})
    end

    test "skips entries that are not maps" do
      key = jwk(:rsa, %{"kid" => "a"})
      assert {:ok, [%Key{kid: "a"}]} = KeySet.parse(jwks(["nope", 1, nil, [], key]))
    end
  end

  describe "parse/1 key fields" do
    test "builds a key with every field" do
      raw =
        jwk(:rsa, %{
          "kid" => "k1",
          "alg" => "RS256",
          "use" => "sig",
          "x5c" => ["MIIB", "MIIC"],
          "x5t" => "thumb",
          "x5t#S256" => "thumb256"
        })

      assert {:ok, [key]} = KeySet.parse(jwks([raw]))

      assert %Key{
               kid: "k1",
               kty: "RSA",
               alg: "RS256",
               use: "sig",
               x5c: ["MIIB", "MIIC"],
               x5t: "thumb",
               x5t_s256: "thumb256",
               raw: ^raw
             } = key

      assert %JOSE.JWK{} = key.jwk
      assert "RS256" in JOSE.JWK.verifier(key.jwk)
    end

    test "leaves optional fields nil when absent" do
      assert {:ok, [key]} = KeySet.parse(jwks([jwk(:ec)]))

      assert %Key{kid: nil, kty: "EC", alg: nil, use: nil, x5c: nil, x5t: nil, x5t_s256: nil} =
               key
    end

    test "keeps kid-less keys" do
      assert {:ok, [%Key{kid: nil}, %Key{kid: "b"}]} =
               KeySet.parse(jwks([jwk(:rsa), jwk(:ec, %{"kid" => "b"})]))
    end

    test "keeps duplicated kids in document order" do
      rsa = jwk(:rsa, %{"kid" => "same"})
      ec = jwk(:ec, %{"kid" => "same"})

      assert {:ok, [%Key{kid: "same", kty: "RSA"}, %Key{kid: "same", kty: "EC"}]} =
               KeySet.parse(jwks([rsa, ec]))
    end

    test "drops private members from the JWK" do
      assert {:ok, [key]} = KeySet.parse(jwks([private_jwk(:rsa)]))
      {_, public} = JOSE.JWK.to_map(key.jwk)
      refute Map.has_key?(public, "d")
      assert Map.has_key?(key.raw, "d")
    end

    test "accepts every supported key type" do
      for type <- [:rsa, :ec, :ec384, :secp256k1, :ed25519] do
        assert {:ok, [%Key{}]} = KeySet.parse(jwks([jwk(type)])), inspect(type)
      end
    end

    test "accepts a matching alg for each key type" do
      for {type, alg} <- [rsa: "PS256", ec: "ES256", ec384: "ES384", ed25519: "EdDSA"] do
        assert {:ok, [%Key{alg: ^alg}]} = KeySet.parse(jwks([jwk(type, %{"alg" => alg})]))
      end
    end
  end

  describe "parse/1 skip rules" do
    test "skips keys whose use is not sig" do
      assert {:ok, []} = KeySet.parse(jwks([jwk(:rsa, %{"use" => "enc"})]))
      assert {:ok, []} = KeySet.parse(jwks([jwk(:rsa, %{"use" => 1})]))
    end

    test "skips keys whose key_ops lack verify" do
      assert {:ok, []} = KeySet.parse(jwks([jwk(:rsa, %{"key_ops" => ["encrypt"]})]))
      assert {:ok, []} = KeySet.parse(jwks([jwk(:rsa, %{"key_ops" => "verify"})]))
      assert {:ok, [_]} = KeySet.parse(jwks([jwk(:rsa, %{"key_ops" => ["sign", "verify"]})]))
    end

    test "skips symmetric keys" do
      assert {:ok, []} = KeySet.parse(jwks([private_jwk(:oct)]))
    end

    test "skips unknown or missing key types" do
      assert {:ok, []} = KeySet.parse(jwks([%{"kty" => "foo"}, %{"n" => "AQAB", "e" => "AQAB"}]))
    end

    test "skips keys with non-string kid, alg, use or thumbprints" do
      for extra <- [
            %{"kid" => 1},
            %{"alg" => :RS256},
            %{"x5t" => 1},
            %{"x5t#S256" => []},
            %{"x5c" => "MIIB"},
            %{"x5c" => ["MIIB", 1]}
          ] do
        assert {:ok, []} = KeySet.parse(jwks([jwk(:rsa, extra)])), inspect(extra)
      end
    end

    test "skips keys with missing or malformed material" do
      rsa = jwk(:rsa)
      ec = jwk(:ec)
      ed = jwk(:ed25519)

      for bad <- [
            Map.delete(rsa, "n"),
            Map.put(rsa, "n", "!!not base64!!"),
            Map.put(rsa, "e", ""),
            Map.put(rsa, "n", 123),
            Map.delete(ec, "y"),
            Map.put(ec, "x", "AA"),
            Map.put(ec, "x", "!!not base64!!"),
            Map.put(ec, "crv", "P-999"),
            Map.put(ec, "crv", "P-384"),
            Map.delete(ed, "x"),
            Map.put(ed, "x", "AA"),
            Map.put(ed, "crv", "Ed9")
          ] do
        assert {:ok, []} = KeySet.parse(jwks([bad])), inspect(bad)
      end
    end

    test "keeps Ed448 keys only when the runtime supports them" do
      x = Base.url_encode64(:crypto.strong_rand_bytes(57), padding: false)
      ed448 = %{"kty" => "OKP", "crv" => "Ed448", "x" => x}
      {:jws, {:alg, algs}} = List.keyfind(JOSE.JWA.supports(), :jws, 0)
      expected = if "Ed448" in algs, do: 1, else: 0

      assert {:ok, keys} = KeySet.parse(jwks([ed448]))
      assert length(keys) == expected
    end

    test "skips key agreement OKP keys" do
      assert {:ok, []} = KeySet.parse(jwks([jwk(:x25519)]))
    end

    test "skips keys whose alg does not fit the key" do
      for {type, alg} <- [rsa: "ES256", ec: "ES384", ec: "RS256", ed25519: "RS256", rsa: "HS256"] do
        assert {:ok, []} = KeySet.parse(jwks([jwk(type, %{"alg" => alg})])), alg
      end
    end

    test "skips keys whose alg is unknown" do
      assert {:ok, []} = KeySet.parse(jwks([jwk(:rsa, %{"alg" => "RS999"})]))
    end

    test "skips keys that JOSE cannot load" do
      # Passes the structural checks, but the private member is malformed.
      assert {:ok, []} = KeySet.parse(jwks([jwk(:ed25519, %{"d" => "AA"})]))
    end

    test "keeps the usable keys when others are skipped" do
      good = jwk(:ec, %{"kid" => "good"})

      assert {:ok, [%Key{kid: "good"}]} =
               KeySet.parse(jwks([jwk(:rsa, %{"use" => "enc"}), good, private_jwk(:oct)]))
    end
  end
end
