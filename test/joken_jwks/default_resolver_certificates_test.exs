defmodule JokenJwks.DefaultResolverCertificatesTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestCerts
  import JokenJwks.TestKeys, only: [jwks: 1, token: 3]

  alias JokenJwks.{DefaultResolver, FakeTimer, Source}

  @moduletag :capture_log

  @now ~U[2030-01-01 00:00:00Z]

  setup_all do
    ec = issue(:ec)
    rsa = issue(:rsa, root_key: {:rsa, 1024, 65_537})
    other = issue(:ec)
    expired = issue(:ec, leaf_validity: {{2021, 1, 1}, {2022, 1, 1}})

    %{
      ec: ec,
      rsa: rsa,
      other: other,
      expired: expired,
      ec_key: keypair(ec, %{"kid" => "ec"}),
      rsa_key: keypair(rsa, %{"kid" => "rsa"}),
      # A key under another root.
      foreign_key: keypair(other, %{"kid" => "ec"}),
      expired_key: keypair(expired, %{"kid" => "ec"}),
      # The ec chain on another key.
      mismatched_key:
        keypair(
          other,
          ec
          |> keypair(%{"kid" => "ec"})
          |> elem(1)
          |> Map.take(["kid", "x5c", "x5t", "x5t#S256"])
        ),
      thumbprint_only: keypair(ec, %{"kid" => "ec", "x5c" => nil}),
      plain_key: JokenJwks.TestKeys.keypair(:ec, %{"kid" => "ec"}),
      plain_rsa: JokenJwks.TestKeys.keypair(:rsa, %{"kid" => "ec"})
    }
  end

  ## Helpers

  defp source(pairs) do
    name = :"cert_resolver_source_#{System.unique_integer([:positive])}"

    start_supervised!(
      {Source,
       name: name,
       fetch: fn -> {:ok, jwks(Enum.map(pairs, &elem(&1, 1)))} end,
       timer: {FakeTimer, self()},
       initial_fetch: :sync},
      id: name
    )

    name
  end

  defp chain(ctx, opts \\ []) do
    {:chain, Keyword.merge([trust_anchors: [ctx.ec.root, ctx.rsa.root], now: @now], opts)}
  end

  defp sign({private, _public}, alg, header), do: token(private, alg, header)

  defp header(token) do
    {:ok, header} = Joken.peek_header(token)
    header
  end

  # Resolves a token signed by `pair` with kid "ec" (or `header`).
  defp resolve(pair, alg, opts, header \\ %{"kid" => "ec"}) do
    token = sign(pair, alg, header)
    {token, DefaultResolver.resolve(header(token), opts)}
  end

  defp assert_resolves(pair, alg, opts, header \\ %{"kid" => "ec"}) do
    {token, result} = resolve(pair, alg, opts, header)
    assert {:ok, %Joken.Signer{} = signer} = result
    assert {:ok, %{"sub" => "test"}} = Joken.Signer.verify(token, signer)
  end

  defp assert_invalid(pair, alg, opts, header \\ %{"kid" => "ec"}) do
    assert {_token, {:error, :certificate_invalid}} = resolve(pair, alg, opts, header)
  end

  ## Policies

  describe ":ignore" do
    test "uses keys whatever their certificates", ctx do
      for pair <- [ctx.mismatched_key, ctx.thumbprint_only, ctx.expired_key, ctx.plain_key] do
        assert_resolves(pair, "ES256", sources: source([pair]))
        assert_resolves(pair, "ES256", sources: source([pair]), certificates: :ignore)
      end
    end
  end

  describe ":thumbprint" do
    test "uses keys whose certificate holds their key", ctx do
      assert_resolves(ctx.ec_key, "ES256",
        sources: source([ctx.ec_key]),
        certificates: :thumbprint
      )

      assert_resolves(
        ctx.rsa_key,
        "RS256",
        [sources: source([ctx.rsa_key]), certificates: :thumbprint],
        %{"kid" => "rsa"}
      )

      # Untrusted and expired chains are fine: only the binding is checked.
      for pair <- [ctx.foreign_key, ctx.expired_key] do
        assert_resolves(pair, "ES256", sources: source([pair]), certificates: :thumbprint)
      end
    end

    test "rejects keys whose certificate does not hold their key", ctx do
      opts = [sources: source([ctx.mismatched_key]), certificates: :thumbprint]
      assert_invalid(ctx.mismatched_key, "ES256", opts)
    end

    test "rejects keys with a thumbprint but no x5c", ctx do
      opts = [sources: source([ctx.thumbprint_only]), certificates: :thumbprint]
      assert_invalid(ctx.thumbprint_only, "ES256", opts)
    end

    test "uses keys without certificates unless required", ctx do
      name = source([ctx.plain_key])
      assert_resolves(ctx.plain_key, "ES256", sources: name, certificates: :thumbprint)

      assert_resolves(ctx.plain_key, "ES256",
        sources: name,
        certificates: {:thumbprint, require: false}
      )

      assert_invalid(ctx.plain_key, "ES256",
        sources: name,
        certificates: {:thumbprint, require: true}
      )
    end
  end

  describe "{:chain, opts}" do
    test "uses keys with a chain to an anchor", ctx do
      name = source([ctx.ec_key, ctx.rsa_key])
      assert_resolves(ctx.ec_key, "ES256", sources: name, certificates: chain(ctx))

      assert_resolves(ctx.rsa_key, "PS256", [sources: name, certificates: chain(ctx)], %{
        "kid" => "rsa"
      })

      # Again, from the memo.
      assert_resolves(ctx.ec_key, "ES256", sources: name, certificates: chain(ctx))
    end

    test "rejects keys under another root, expired or not bound", ctx do
      for pair <- [ctx.foreign_key, ctx.expired_key, ctx.mismatched_key, ctx.thumbprint_only] do
        header = Map.take(elem(pair, 1), ["kid"])
        assert_invalid(pair, "ES256", [sources: source([pair]), certificates: chain(ctx)], header)
      end
    end

    test "checks the time on every token", ctx do
      name = source([ctx.expired_key])
      in_time = chain(ctx, trust_anchors: [ctx.expired.root], now: ~U[2021-06-01 00:00:00Z])
      late = chain(ctx, trust_anchors: [ctx.expired.root])

      assert_resolves(ctx.expired_key, "ES256", sources: name, certificates: in_time)
      assert_invalid(ctx.expired_key, "ES256", sources: name, certificates: late)
      assert_resolves(ctx.expired_key, "ES256", sources: name, certificates: in_time)
    end

    test "rejects keys without certificates unless require: false", ctx do
      name = source([ctx.plain_key])
      assert_invalid(ctx.plain_key, "ES256", sources: name, certificates: chain(ctx))

      assert_resolves(ctx.plain_key, "ES256",
        sources: name,
        certificates: chain(ctx, require: false)
      )
    end
  end

  ## Several keys and sources

  describe "keys failing their policy" do
    test "are dropped when another fitting key passes", ctx do
      name = source([ctx.foreign_key, ctx.ec_key, ctx.plain_key])
      assert_resolves(ctx.ec_key, "ES256", sources: name, certificates: chain(ctx))

      # With :ignore the same kid is ambiguous.
      assert {_, {:error, :ambiguous_key}} = resolve(ctx.ec_key, "ES256", sources: name)
    end

    test "leave several passing keys ambiguous", ctx do
      twin = keypair(ctx.ec, %{"kid" => "ec"})
      name = source([ctx.ec_key, twin])

      assert {_, {:error, :ambiguous_key}} =
               resolve(ctx.ec_key, "ES256", sources: name, certificates: chain(ctx))
    end

    test "do not turn an unfitting key into :certificate_invalid", ctx do
      # The only "ec" key is RSA: the alg decides first.
      name = source([ctx.plain_rsa])

      assert {_, {:error, :incompatible_key}} =
               resolve(ctx.plain_key, "ES256", sources: name, certificates: chain(ctx))
    end

    test "are dropped from the candidates of kid-less tokens", ctx do
      bad = keypair(ctx.other, %{"x5c" => nil})
      good = keypair(ctx.ec)
      name = source([bad, good])
      opts = [sources: name, certificates: chain(ctx)]

      assert_resolves(good, "ES256", opts, %{})
      assert_invalid(bad, "ES256", [sources: source([bad]), certificates: chain(ctx)], %{})

      {token, {:ok, [signer]}} = resolve(good, "ES256", [kidless: :any] ++ opts, %{})
      assert {:ok, _} = Joken.Signer.verify(token, signer)
    end
  end

  describe "with several sources" do
    test "a source whose fitting keys all fail decides with :certificate_invalid", ctx do
      first = source([ctx.foreign_key])
      second = source([ctx.ec_key])

      assert_invalid(ctx.ec_key, "ES256", sources: [first, second], certificates: chain(ctx))

      # Kid-less tokens too.
      first = source([keypair(ctx.other, %{})])
      second = source([keypair(ctx.ec, %{})])

      assert {_, {:error, :certificate_invalid}} =
               resolve(
                 ctx.ec_key,
                 "ES256",
                 [sources: [first, second], certificates: chain(ctx)],
                 %{}
               )
    end

    test "a later source is consulted when earlier ones have no fitting key", ctx do
      without_kid = source([ctx.rsa_key])
      unfitting = source([ctx.plain_rsa])
      good = source([ctx.ec_key])

      assert_resolves(ctx.ec_key, "ES256",
        sources: [without_kid, unfitting, good],
        certificates: chain(ctx)
      )
    end

    test "an earlier source with a passing key wins", ctx do
      good = source([ctx.ec_key])
      bad = source([ctx.foreign_key])

      assert_resolves(ctx.ec_key, "ES256", sources: [good, bad], certificates: chain(ctx))
    end

    test "a source that gains a failing key on refresh decides", ctx do
      # The first source misses in the cache-only pass, refreshes and then
      # has the kid, with a failing chain.
      test = self()
      first = :"cert_resolver_late_#{System.unique_integer([:positive])}"
      {:ok, agent} = Agent.start_link(fn -> [] end)

      start_supervised!(
        {Source,
         name: first,
         fetch: fn ->
           send(test, :fetched)
           {:ok, jwks(Agent.get(agent, & &1))}
         end,
         timer: {FakeTimer, self()},
         initial_fetch: :sync,
         unknown_kid_cooldown: 0},
        id: first
      )

      assert_receive :fetched
      Agent.update(agent, fn _ -> [elem(ctx.foreign_key, 1)] end)
      missing = source([])

      assert_invalid(ctx.ec_key, "ES256", sources: [first, missing], certificates: chain(ctx))
      assert_receive :fetched
    end
  end

  ## Telemetry

  describe "the certificate_rejected event" do
    defp attach(source) do
      JokenJwks.TelemetryHelper.attach(source)
      source
    end

    defp assert_rejected(source, kid, policy, reason) do
      assert_received {:telemetry, [:joken_jwks, :resolver, :certificate_rejected], measurements,
                       metadata}

      assert measurements == %{}
      assert metadata == %{source: source, kid: kid, kty: "EC", policy: policy, reason: reason}
    end

    test "says why each fitting key was rejected", ctx do
      name = attach(source([ctx.foreign_key, ctx.expired_key, ctx.thumbprint_only]))
      policy = chain(ctx, trust_anchors: [ctx.ec.root, ctx.expired.root])
      assert_invalid(ctx.ec_key, "ES256", sources: name, certificates: policy)

      # The other root has the same name as the anchors, so the path is tried
      # and its signature fails.
      assert_rejected(name, "ec", :chain, {:invalid_path, :invalid_signature})
      assert_rejected(name, "ec", :chain, :expired)
      assert_rejected(name, "ec", :chain, :x5c_missing)
    end

    test "reports :thumbprint rejections and kid-less keys", ctx do
      required = attach(source([ctx.plain_key]))

      assert_invalid(ctx.plain_key, "ES256",
        sources: required,
        certificates: {:thumbprint, require: true}
      )

      assert_rejected(required, "ec", :thumbprint, :no_certificate)

      mismatched = keypair(ctx.other, Map.take(elem(ctx.ec_key, 1), ["x5c"]))
      kidless = attach(source([mismatched]))
      assert_invalid(mismatched, "ES256", [sources: kidless, certificates: :thumbprint], %{})
      assert_rejected(kidless, nil, :thumbprint, :key_mismatch)
    end

    test "is not emitted for keys that pass or do not fit", ctx do
      name = attach(source([ctx.ec_key, ctx.plain_rsa]))
      assert_resolves(ctx.ec_key, "ES256", sources: name, certificates: chain(ctx))

      refute_received {:telemetry, [:joken_jwks, :resolver, :certificate_rejected], _, _}
    end
  end

  ## Hook

  describe "through the JokenJwks hook" do
    defp verify(token, hook_opts), do: Joken.verify(token, nil, [{JokenJwks, hook_opts}])

    test "verifies tokens only from keys that pass the policy", ctx do
      name = source([ctx.ec_key, ctx.rsa_key])
      hook = [sources: name, certificates: chain(ctx)]

      assert {:ok, %{"sub" => "test"}} = verify(sign(ctx.ec_key, "ES256", %{"kid" => "ec"}), hook)

      assert {:ok, %{"sub" => "test"}} =
               verify(sign(ctx.rsa_key, "RS256", %{"kid" => "rsa"}), hook)

      bad = source([ctx.foreign_key])
      token = sign(ctx.foreign_key, "ES256", %{"kid" => "ec"})

      assert verify(token, sources: bad, certificates: chain(ctx)) ==
               {:error, :certificate_invalid}

      assert {:ok, _} = verify(token, sources: bad)
    end

    test "verifies tokens with keys served over HTTP", ctx do
      stub = {__MODULE__, make_ref()}

      Req.Test.stub(
        stub,
        &Req.Test.json(&1, jwks([elem(ctx.ec_key, 1), elem(ctx.foreign_key, 1)]))
      )

      name = :"cert_resolver_http_#{System.unique_integer([:positive])}"
      # Needed with Req < 0.7, whose Req.Test does not read $ancestors.
      Req.Test.allow(stub, self(), fn -> GenServer.whereis(name) end)

      start_supervised!(
        {Source,
         name: name,
         http:
           {JokenJwks.HTTP.Req,
            url: "https://idp.example.com/.well-known/jwks.json",
            req_options: [plug: {Req.Test, stub}]},
         timer: {FakeTimer, self()},
         initial_fetch: :sync}
      )

      hook = [sources: name, certificates: chain(ctx, trust_anchors: [pem([ctx.ec.root])])]

      # Two keys share the kid; only the one with a trusted chain is used.
      assert {:ok, _} = verify(sign(ctx.ec_key, "ES256", %{"kid" => "ec"}), hook)

      assert verify(sign(ctx.foreign_key, "ES256", %{"kid" => "ec"}), hook) ==
               {:error, :signature_error}

      assert verify(sign(ctx.ec_key, "ES256", %{"kid" => "ec"}), sources: name) ==
               {:error, :ambiguous_key}
    end
  end
end
