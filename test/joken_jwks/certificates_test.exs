defmodule JokenJwks.CertificatesTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestCerts
  import JokenJwks.TestKeys, only: [jwks: 1, jwk: 1]
  import JokenJwks.Timers

  alias JokenJwks.{Certificates, FakeTimer, Key, KeySet, Source}

  @moduletag :capture_log

  # Inside every default validity period; tests pass it as :now.
  @now ~U[2030-01-01 00:00:00Z]

  setup_all do
    %{
      ec: issue(:ec),
      rsa: issue(:rsa, root_key: {:rsa, 1024, 65_537}),
      ed: issue(:ed25519, intermediates: 0),
      deep: issue(:ec, intermediates: 2),
      other: issue(:ec),
      expired: issue(:ec, leaf_validity: {{2021, 1, 1}, {2022, 1, 1}}),
      future: issue(:ec, leaf_validity: {{2038, 1, 1}, {2039, 1, 1}}),
      expired_root: issue(:ec, root_validity: {{2020, 1, 1}, {2023, 1, 1}}),
      # Dates from 2050 on are GeneralizedTime rather than UTCTime.
      long:
        issue(:ec,
          root_validity: {{2020, 1, 1}, {2052, 1, 1}},
          intermediate_validity: {{2020, 1, 1}, {2052, 1, 1}},
          leaf_validity: {{2020, 1, 1}, {2051, 1, 1}}
        )
    }
  end

  ## Helpers

  defp key(public) do
    assert {:ok, [key]} = KeySet.parse(jwks([public]))
    key
  end

  defp public(issued, extra \\ %{}, x5c_ders \\ nil) do
    issued |> keypair(extra, x5c_ders) |> elem(1)
  end

  defp chain(anchors, opts \\ []) do
    Certificates.policy!({:chain, Keyword.merge([trust_anchors: anchors, now: @now], opts)})
  end

  defp check(key, policy), do: Certificates.check(key, policy, nil)

  defp leaf(issued), do: hd(issued.chain)

  ## Binding (KeySet)

  describe "keys with x5c" do
    test "bind when the leaf holds the JWK's key and the thumbprints match", ctx do
      for issued <- [ctx.ec, ctx.rsa, ctx.ed, ctx.deep] do
        key = key(public(issued))
        ders = Enum.drop(issued.chain, -1)
        assert {:ok, %{ders: ^ders, id: id}} = key.certificates
        assert is_binary(id)
      end
    end

    test "bind without thumbprints", ctx do
      key = key(public(ctx.ec, %{"x5t" => nil, "x5t#S256" => nil}))
      assert {:ok, _} = key.certificates
    end

    test "give equal chains equal ids and different chains different ids", ctx do
      a = key(public(ctx.ec))
      b = key(public(ctx.ec, %{"kid" => "other"}))
      c = key(public(ctx.ec, %{}, ctx.ec.chain))
      assert {:ok, %{id: id}} = a.certificates
      assert {:ok, %{id: ^id}} = b.certificates
      assert {:ok, %{id: other}} = c.certificates
      assert other != id
    end

    test "do not bind when the leaf holds another key", ctx do
      # The other chain's certificates, thumbprints included, on this JWK.
      wrong = Map.take(public(ctx.other), ["x5c", "x5t", "x5t#S256"])
      assert key(public(ctx.ec, wrong)).certificates == {:error, :key_mismatch}

      # A leaf of another key type.
      wrong = Map.take(public(ctx.rsa), ["x5c", "x5t", "x5t#S256"])
      assert key(public(ctx.ec, wrong)).certificates == {:error, :key_mismatch}
    end

    test "do not bind with a wrong x5t", ctx do
      for x5t <- [x5t(leaf(ctx.other)), x5t_s256(leaf(ctx.ec)), "not base64url!", ""] do
        assert key(public(ctx.ec, %{"x5t" => x5t})).certificates == {:error, :x5t_mismatch}
      end
    end

    test "do not bind with a wrong x5t#S256", ctx do
      for x5t_s256 <- [x5t_s256(leaf(ctx.other)), x5t(leaf(ctx.ec)), "not base64url!"] do
        assert key(public(ctx.ec, %{"x5t#S256" => x5t_s256})).certificates ==
                 {:error, :x5t_s256_mismatch}
      end
    end

    test "accept padded thumbprints", ctx do
      padded = Base.url_encode64(:crypto.hash(:sha, leaf(ctx.ec)))
      assert String.ends_with?(padded, "=")
      assert {:ok, _} = key(public(ctx.ec, %{"x5t" => padded})).certificates
    end

    test "do not bind with a malformed x5c", ctx do
      url_safe = Base.url_encode64(leaf(ctx.ec))
      assert url_safe =~ ~r/[-_]/

      for x5c <- [
            [],
            ["not base64!"],
            [url_safe],
            [Base.encode64("not a certificate")],
            [Base.encode64(leaf(ctx.ec)), "garbage!"]
          ] do
        key = key(public(ctx.ec, %{"x5c" => x5c}))
        assert key.certificates == {:error, :x5c_malformed}, inspect(x5c)
      end
    end

    test "do not bind a leaf whose key JOSE cannot read", ctx do
      # An X25519 leaf: a key-agreement key that cannot be a signing JWK.
      data =
        :public_key.pkix_test_data(%{
          root: [key: {:namedCurve, :secp256r1}],
          intermediates: [],
          peer: [key: {:namedCurve, :x25519}]
        })

      x5c = [Base.encode64(data[:cert])]

      assert key(public(ctx.ec, %{"x5c" => x5c, "x5t" => nil, "x5t#S256" => nil})).certificates ==
               {:error, :key_mismatch}
    end
  end

  describe "keys without x5c" do
    test "with a thumbprint cannot bind", ctx do
      assert key(public(ctx.ec, %{"x5c" => nil})).certificates == {:error, :x5c_missing}

      assert key(public(ctx.ec, %{"x5c" => nil, "x5t" => nil})).certificates ==
               {:error, :x5c_missing}

      assert key(public(ctx.ec, %{"x5c" => nil, "x5t#S256" => nil})).certificates ==
               {:error, :x5c_missing}
    end

    test "without certificate members have nothing to bind" do
      assert key(jwk(:ec)).certificates == nil
    end
  end

  ## Policies

  describe ":ignore" do
    test "accepts every key", ctx do
      for public <- [public(ctx.ec), public(ctx.ec, %{"x5c" => []}), jwk(:ec)] do
        assert check(key(public), :ignore) == :ok
      end
    end
  end

  describe ":thumbprint" do
    test "accepts bound keys and keys without certificates", ctx do
      policy = Certificates.policy!(:thumbprint)
      assert check(key(public(ctx.ec)), policy) == :ok
      assert check(key(public(ctx.rsa)), policy) == :ok
      assert check(key(jwk(:ec)), policy) == :ok

      # Not a chain check: an untrusted chain is fine.
      assert check(key(public(ctx.expired)), policy) == :ok
    end

    test "rejects keys that do not bind", ctx do
      policy = Certificates.policy!(:thumbprint)
      wrong = Map.take(public(ctx.other), ["x5c"])

      assert check(key(public(ctx.ec, wrong)), policy) == {:error, :key_mismatch}
      assert check(key(public(ctx.ec, %{"x5c" => nil})), policy) == {:error, :x5c_missing}
      assert check(key(public(ctx.ec, %{"x5c" => []})), policy) == {:error, :x5c_malformed}
    end

    test "with require: true rejects keys without certificates", ctx do
      policy = Certificates.policy!({:thumbprint, require: true})
      assert check(key(jwk(:ec)), policy) == {:error, :no_certificate}
      assert check(key(public(ctx.ec)), policy) == :ok
      assert Certificates.policy!({:thumbprint, require: false}).require == false
    end
  end

  describe "{:chain, opts}" do
    test "accepts a chain to the anchor", ctx do
      for issued <- [ctx.ec, ctx.rsa, ctx.ed, ctx.deep] do
        assert check(key(public(issued)), chain([issued.root])) == :ok
      end
    end

    test "rejects a chain to a different anchor", ctx do
      # pkix_test_data/1 gives every root the same name, so the path is
      # tried and fails on the signature.
      assert check(key(public(ctx.ec)), chain([ctx.other.root])) ==
               {:error, {:invalid_path, :invalid_signature}}

      # An anchor that issued nothing in the chain.
      assert check(key(public(ctx.ec)), chain([leaf(ctx.other)])) == {:error, :untrusted}
    end

    test "tries every anchor in order", ctx do
      assert check(key(public(ctx.ec)), chain([ctx.other.root, ctx.ec.root])) == :ok
      assert check(key(public(ctx.ec)), chain([leaf(ctx.other), ctx.ec.root])) == :ok

      assert check(key(public(ctx.ec)), chain([leaf(ctx.other), ctx.other.root])) ==
               {:error, {:invalid_path, :invalid_signature}}

      # The first failure is reported.
      assert check(key(public(ctx.ec)), chain([ctx.other.root, ctx.expired_root.root])) ==
               {:error, {:invalid_path, :invalid_signature}}
    end

    test "rejects an expired leaf", ctx do
      assert check(key(public(ctx.expired)), chain([ctx.expired.root])) == {:error, :expired}

      # The same chain is fine while the leaf is valid.
      assert check(
               key(public(ctx.expired)),
               chain([ctx.expired.root], now: ~U[2021-06-01 00:00:00Z])
             ) ==
               :ok
    end

    test "rejects a leaf that is not valid yet", ctx do
      assert check(key(public(ctx.future)), chain([ctx.future.root])) ==
               {:error, :not_yet_valid}
    end

    test "checks the validity period of the anchor", ctx do
      assert check(key(public(ctx.expired_root)), chain([ctx.expired_root.root])) ==
               {:error, :expired}
    end

    test "checks validity periods inclusively, to the second", ctx do
      key = key(public(ctx.expired))
      anchors = [ctx.expired.root]
      assert check(key, chain(anchors, now: ~U[2021-01-01 13:00:00Z])) == :ok
      assert check(key, chain(anchors, now: ~U[2021-01-01 12:59:59Z])) == {:error, :not_yet_valid}
      assert check(key, chain(anchors, now: ~U[2022-01-01 13:00:00Z])) == :ok
      assert check(key, chain(anchors, now: ~U[2022-01-01 13:00:01Z])) == {:error, :expired}
    end

    test "reads both time formats", ctx do
      key = key(public(ctx.long))
      anchors = [ctx.long.root]
      assert check(key, chain(anchors, now: ~U[2045-01-01 00:00:00Z])) == :ok
      assert check(key, chain(anchors, now: ~U[2051-01-01 13:00:00Z])) == :ok
      assert check(key, chain(anchors, now: ~U[2051-01-01 13:00:01Z])) == {:error, :expired}
      assert check(key, chain(anchors, now: ~U[2020-01-01 12:59:59Z])) == {:error, :not_yet_valid}
    end

    test "rejects a chain missing an intermediate", ctx do
      [leaf, _intermediate] = Enum.drop(ctx.ec.chain, -1)
      key = key(public(ctx.ec, %{}, [leaf]))
      assert check(key, chain([ctx.ec.root])) == {:error, :untrusted}

      [leaf, _lower, upper] = Enum.drop(ctx.deep.chain, -1)
      key = key(public(ctx.deep, %{}, [leaf, upper]))
      assert check(key, chain([ctx.deep.root])) == {:error, {:invalid_path, :invalid_issuer}}
    end

    test "ignores x5c entries from the anchor on", ctx do
      # x5c with the root itself.
      assert check(key(public(ctx.ec, %{}, ctx.ec.chain)), chain([ctx.ec.root])) == :ok

      # An intermediate as the anchor: the entries above it are not checked.
      [leaf, intermediate] = Enum.drop(ctx.ec.chain, -1)
      junk = leaf(ctx.other)
      key = key(public(ctx.ec, %{}, [leaf, intermediate, junk]))
      assert check(key, chain([intermediate])) == :ok
    end

    test "trusts a leaf that is itself an anchor", ctx do
      key = key(public(ctx.ec, %{}, [leaf(ctx.ec)]))
      assert check(key, chain([leaf(ctx.ec)])) == :ok

      key = key(public(ctx.expired, %{}, [leaf(ctx.expired)]))
      assert check(key, chain([leaf(ctx.expired)])) == {:error, :expired}
    end

    test "accepts PEM anchors, including bundles", ctx do
      assert check(key(public(ctx.ec)), chain([pem([ctx.ec.root])])) == :ok
      assert check(key(public(ctx.ec)), chain([pem([ctx.other.root, ctx.ec.root])])) == :ok
      assert check(key(public(ctx.ec)), chain(["\n" <> pem([ctx.ec.root])])) == :ok
    end

    test "checks the binding first", ctx do
      wrong = Map.take(public(ctx.ec), ["x5c"])
      key = key(public(ctx.other, wrong))
      assert check(key, chain([ctx.ec.root])) == {:error, :key_mismatch}

      key = key(public(ctx.ec, %{"x5c" => nil}))
      assert check(key, chain([ctx.ec.root])) == {:error, :x5c_missing}
    end

    test "rejects keys without certificates unless require: false", ctx do
      assert check(key(jwk(:ec)), chain([ctx.ec.root])) == {:error, :no_certificate}
      assert check(key(jwk(:ec)), chain([ctx.ec.root], require: false)) == :ok

      # require: false does not let a thumbprint without x5c through.
      key = key(public(ctx.ec, %{"x5c" => nil}))
      assert check(key, chain([ctx.ec.root], require: false)) == {:error, :x5c_missing}
    end

    test "takes :now as a function", ctx do
      now = fn -> ~U[2021-06-01 00:00:00Z] end
      assert check(key(public(ctx.expired)), chain([ctx.expired.root], now: now)) == :ok
    end

    test "uses the current time by default", ctx do
      policy = Certificates.policy!({:chain, trust_anchors: [ctx.ec.root]})
      assert check(key(public(ctx.ec)), policy) == :ok

      policy = Certificates.policy!({:chain, trust_anchors: [ctx.expired.root]})
      assert check(key(public(ctx.expired)), policy) == {:error, :expired}
    end

    test "raises when :now returns something else", ctx do
      policy = chain([ctx.ec.root], now: fn -> :tomorrow end)

      assert_raise ArgumentError, ~r/the :now function of :chain to return a DateTime/, fn ->
        check(key(public(ctx.ec)), policy)
      end
    end
  end

  ## Options

  describe "policy!/1" do
    defp assert_invalid(policy, message) do
      error = assert_raise ArgumentError, fn -> Certificates.policy!(policy) end
      assert error.message =~ message
    end

    test "rejects unknown policies" do
      for policy <- [:strict, :chain, {:pin, []}, {:chain, [], []}, nil] do
        assert_invalid(policy, "expected :certificates to be :ignore, :thumbprint")
      end
    end

    test "rejects invalid :thumbprint options" do
      assert_invalid({:thumbprint, :nope}, "expected the :thumbprint certificate options")
      assert_invalid({:thumbprint, [:require]}, "expected the :thumbprint certificate options")
      assert_invalid({:thumbprint, require: :yes}, "the :require option of :thumbprint")
      assert_invalid({:thumbprint, trust_anchors: []}, "unknown keys [:trust_anchors]")
    end

    test "rejects invalid :chain options", ctx do
      assert_invalid({:chain, :nope}, "expected the :chain certificate options")
      assert_invalid({:chain, []}, "the :chain policy needs :trust_anchors")
      assert_invalid({:chain, trust_anchors: nil}, "the :chain policy needs :trust_anchors")

      for anchors <- [[], "pem", ctx.ec.root] do
        assert_invalid({:chain, trust_anchors: anchors}, "expected :trust_anchors to be")
      end

      key_pem =
        :public_key.pem_encode([
          :public_key.pem_entry_encode(
            :ECPrivateKey,
            :public_key.generate_key({:namedCurve, :secp256r1})
          )
        ])

      for anchor <- [
            1,
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n",
            "-----BEGIN nothing",
            key_pem,
            pem([ctx.ec.root]) <> key_pem
          ] do
        assert_invalid(
          {:chain, trust_anchors: [ctx.ec.root, anchor]},
          "expected every :trust_anchors entry"
        )
      end

      anchors = [trust_anchors: [ctx.ec.root]]
      assert_invalid({:chain, anchors ++ [require: nil]}, "the :require option of :chain")
      assert_invalid({:chain, anchors ++ [now: "now"]}, "the :now option of :chain")
      assert_invalid({:chain, anchors ++ [now: fn _ -> @now end]}, "the :now option of :chain")
      assert_invalid({:chain, anchors ++ [anchors: []]}, "unknown keys [:anchors]")
    end

    test "deduplicates anchors and identifies the set", ctx do
      a = Certificates.policy!({:chain, trust_anchors: [ctx.ec.root, pem([ctx.ec.root])]})
      assert [{der, _cert}] = a.anchors
      assert der == ctx.ec.root

      b = Certificates.policy!({:chain, trust_anchors: [ctx.ec.root], require: false})
      c = Certificates.policy!({:chain, trust_anchors: [ctx.other.root]})
      assert a.id == b.id
      assert a.id != c.id
    end
  end

  ## Memoization

  describe "chain results" do
    defp start_source(publics, opts \\ []) do
      test = self()
      name = :"cert_source_#{System.unique_integer([:positive])}"
      agent = start_supervised!({Agent, fn -> publics end}, id: {:agent, name})

      fetch = fn ->
        send(test, :fetched)
        {:ok, jwks(Agent.get(agent, & &1))}
      end

      pid =
        start_supervised!(
          {Source,
           Keyword.merge(
             [name: name, fetch: fetch, timer: {FakeTimer, self()}, initial_fetch: :sync],
             opts
           )},
          id: name
        )

      %{name: name, pid: pid, agent: agent}
    end

    defp source_key(source) do
      {:ok, [key]} = Source.lookup(source.name, nil)
      key
    end

    defp entry(%Key{certificates: {:ok, %{id: id}}}, policy), do: {:chain, id, policy.id}

    defp settle(source), do: :sys.get_state(source.pid)

    test "are memoized in the source's table", ctx do
      source = start_source([public(ctx.ec)])
      key = source_key(source)
      policy = chain([ctx.ec.root])

      assert Source.cached(source.name, entry(key, policy)) == :error
      assert Certificates.check(key, policy, source.name) == :ok
      settle(source)
      assert {:ok, {:ok, {from, to}}} = Source.cached(source.name, entry(key, policy))
      assert from < to

      # Another anchor set is a separate entry.
      other = chain([ctx.other.root])
      assert {:error, {:invalid_path, _}} = Certificates.check(key, other, source.name)
      settle(source)

      assert Source.cached(source.name, entry(key, other)) ==
               {:ok, {:error, {:invalid_path, :invalid_signature}}}
    end

    test "are read from the memo", ctx do
      source = start_source([public(ctx.ec)])
      key = source_key(source)
      policy = chain([ctx.ec.root])

      Source.cache(source.name, entry(key, policy), {:error, :untrusted})
      settle(source)
      assert Certificates.check(key, policy, source.name) == {:error, :untrusted}

      # The validity window is still checked per call.
      Source.cache(source.name, entry(key, policy), {:ok, {0, 1}})
      settle(source)
      assert Certificates.check(key, policy, source.name) == {:error, :expired}
    end

    test "are kept only for chains the source holds", ctx do
      source = start_source([public(ctx.ec)])
      policy = chain([ctx.ec.root])
      stray = entry(key(public(ctx.other)), policy)

      Source.cache(source.name, stray, {:ok, {0, 1}})
      settle(source)
      assert Source.cached(source.name, stray) == :error
    end

    test "are dropped when the key leaves the source", ctx do
      source = start_source([public(ctx.ec), public(ctx.rsa, %{"kid" => "rsa"})])
      {:ok, keys} = Source.lookup(source.name, nil)
      [ec, rsa] = keys
      policy = chain([ctx.ec.root, ctx.rsa.root])

      for key <- keys, do: assert(Certificates.check(key, policy, source.name) == :ok)
      settle(source)

      Agent.update(source.agent, fn _ -> [public(ctx.rsa, %{"kid" => "rsa"})] end)
      assert :ok = Source.refresh(source.name)

      assert Source.cached(source.name, entry(ec, policy)) == :error
      assert {:ok, {:ok, _}} = Source.cached(source.name, entry(rsa, policy))

      # A late result for the departed chain is not stored.
      Source.cache(source.name, entry(ec, policy), {:ok, {0, 1}})
      settle(source)
      assert Source.cached(source.name, entry(ec, policy)) == :error
    end

    test "are dropped with the keys at max_age", ctx do
      source = start_source([public(ctx.ec)], max_age: 1_000, refresh_interval: 500)
      key = source_key(source)
      policy = chain([ctx.ec.root])

      assert Certificates.check(key, policy, source.name) == :ok
      settle(source)
      assert {:ok, _} = Source.cached(source.name, entry(key, policy))

      fire(next_timer(:expire))
      settle(source)
      assert Source.cached(source.name, entry(key, policy)) == :error
    end

    test "are not memoized for sources read through a pid", ctx do
      source = start_source([public(ctx.ec)])
      key = source_key(source)
      policy = chain([ctx.ec.root])

      assert Certificates.check(key, policy, source.pid) == :ok
      assert Source.cache(source.pid, entry(key, policy), {:error, :untrusted}) == :ok
      settle(source)
      assert Source.cached(source.pid, entry(key, policy)) == :error
      assert Source.cached(source.name, entry(key, policy)) == :error
    end

    test "are not memoized for sources that are not running", ctx do
      key = key(public(ctx.ec))
      policy = chain([ctx.ec.root])
      assert Certificates.check(key, policy, :no_such_source) == :ok
      assert Source.cached(:no_such_source, entry(key, policy)) == :error
    end
  end
end
