defmodule JokenJwksTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestKeys
  import JokenJwks.Timers

  alias JokenJwks.{FakeTimer, Source}

  @moduletag :capture_log

  @config_source JokenJwksTest.ConfigSource

  defmodule Token do
    use Joken.Config

    add_hook(JokenJwks, sources: JokenJwksTest.ConfigSource)

    @impl true
    def token_config, do: default_claims(skip: [:aud, :iss, :jti, :nbf])
  end

  defmodule StaticResolver do
    @moduledoc false
    @behaviour JokenJwks.Resolver

    @impl true
    def resolve(header, test) do
      send(test, {:resolve, header})

      receive do
        {:resolution, result} -> result
      end
    end
  end

  setup_all do
    %{
      rsa: keypair(:rsa, %{"kid" => "rsa"}),
      ec: keypair(:ec, %{"kid" => "ec"}),
      nokid: for(_ <- 1..3, do: keypair(:rsa)),
      k1: keypair(:secp256k1, %{"kid" => "k1"})
    }
  end

  ## Helpers

  defp unique_name, do: :"hook_source_#{System.unique_integer([:positive])}"

  defp source(pairs, opts \\ []) do
    {name, opts} = Keyword.pop(opts, :name, unique_name())

    fetch =
      if Keyword.has_key?(opts, :http),
        do: [],
        else: [fetch: fn -> {:ok, jwks(Enum.map(pairs, &elem(&1, 1)))} end]

    source_opts =
      [name: name, timer: {FakeTimer, self()}, initial_fetch: :sync]
      |> Keyword.merge(fetch)
      |> Keyword.merge(opts)

    start_supervised!({Source, source_opts}, id: name)
    name
  end

  defp verify(token, hook_opts, signer \\ nil) do
    Joken.verify(token, signer, [{JokenJwks, hook_opts}])
  end

  defp sign({private, _public}, alg, header \\ %{}), do: token(private, alg, header)

  ## Verification

  describe "before_verify/2" do
    test "verifies a token with the key from the source", ctx do
      name = source([ctx.rsa, ctx.ec])

      assert {:ok, %{"sub" => "test"}} =
               verify(sign(ctx.rsa, "RS256", %{"kid" => "rsa"}), sources: name)

      assert {:ok, %{"sub" => "test"}} =
               verify(sign(ctx.ec, "ES256", %{"kid" => "ec"}), sources: name)
    end

    test "replaces the signer Joken was given", ctx do
      name = source([ctx.rsa])
      wrong = Joken.Signer.create("HS256", "secret")

      assert {:ok, _} = verify(sign(ctx.rsa, "RS256", %{"kid" => "rsa"}), [sources: name], wrong)
    end

    test "works in a Joken.Config module", ctx do
      source([ctx.rsa], name: @config_source)
      {:ok, token, _claims} = Token.generate_and_sign(%{"sub" => "x"}, rsa_signer(ctx.rsa))

      assert {:ok, %{"sub" => "x"}} = Token.verify_and_validate(token)
    end

    test "a bad signature fails as in Joken", ctx do
      name = source([ctx.rsa])
      {other, _} = keypair(:rsa)
      token = token(other, "RS256", %{"kid" => "rsa"})

      assert verify(token, sources: name) == {:error, :signature_error}
    end

    test "resolver errors halt verification", ctx do
      name = source([ctx.rsa, ctx.ec])

      assert verify(sign(ctx.rsa, "RS256", %{"kid" => "nope"}), sources: name) ==
               {:error, :no_matching_key}

      assert verify(sign(ctx.rsa, "RS256", %{"kid" => "rsa"}),
               sources: name,
               allowed_algs: ["ES256"]
             ) ==
               {:error, :alg_not_allowed}

      assert verify(sign(ctx.rsa, "RS256", %{"kid" => "ec"}), sources: name) ==
               {:error, :incompatible_key}

      {:ok, hs} = Joken.Signer.sign(%{}, Joken.Signer.create("HS256", "secret"))
      assert verify(hs, sources: name) == {:error, :alg_not_allowed}

      assert verify(sign(ctx.rsa, "RS256"), sources: source([])) == {:error, :no_matching_key}
      assert verify(sign(ctx.rsa, "RS256"), sources: :not_running) == {:error, :jwks_not_ready}
    end

    test "a token without alg fails with :missing_alg", ctx do
      name = source([ctx.rsa])

      [_header, payload, signature] =
        ctx.rsa |> sign("RS256", %{"kid" => "rsa"}) |> String.split(".")

      header = Base.url_encode64(~s({"kid":"rsa"}), padding: false)

      assert verify(Enum.join([header, payload, signature], "."), sources: name) ==
               {:error, :missing_alg}
    end

    test "a malformed token fails with :token_malformed", ctx do
      name = source([ctx.rsa])
      not_a_map = Base.url_encode64("[1]", padding: false)

      for token <- ["", "garbage", "a.b.c", not_a_map <> ".e30.sig"] do
        assert verify(token, sources: name) == {:error, :token_malformed}
      end
    end

    test "ES256K tokens fail with :incompatible_key", ctx do
      name = source([ctx.k1])
      {private, _} = ctx.k1

      {_, token} =
        private
        |> JOSE.JWK.from_map()
        |> JOSE.JWT.sign(%{"alg" => "ES256K", "kid" => "k1"}, %{"sub" => "test"})
        |> JOSE.JWS.compact()

      assert verify(token, sources: name) == {:error, :incompatible_key}
    end
  end

  ## Kid-less tokens

  describe "tokens without a kid" do
    test "kidless: :single verifies with the only fitting key", ctx do
      [one | _] = ctx.nokid
      name = source([one, ctx.ec])

      assert {:ok, _} = verify(sign(one, "RS256"), sources: name)
    end

    test "kidless: :single refuses several fitting keys", ctx do
      name = source(ctx.nokid)

      assert verify(sign(hd(ctx.nokid), "RS256"), sources: name) == {:error, :ambiguous_key}
    end

    test "kidless: :any tries each fitting key and verifies with the one that works", ctx do
      name = source(ctx.nokid ++ [ctx.ec])

      for pair <- ctx.nokid do
        assert {:ok, %{"sub" => "test"}} =
                 verify(sign(pair, "RS256"), sources: name, kidless: :any)
      end
    end

    test "kidless: :any hands Joken the winning signer", ctx do
      name = source(ctx.nokid)
      [_, _, {_, winner}] = ctx.nokid
      token = sign(List.last(ctx.nokid), "RS256")

      assert {:cont, {^token, signer}} =
               JokenJwks.before_verify([sources: name, kidless: :any], {token, %Joken.Signer{}})

      assert JOSE.JWK.to_public_map(signer.jwk) ==
               JOSE.JWK.to_public_map(JOSE.JWK.from_map(winner))
    end

    test "kidless: :any fails when no key verifies", ctx do
      name = source(ctx.nokid)
      {other, _} = keypair(:rsa)

      assert verify(token(other, "RS256"), sources: name, kidless: :any) ==
               {:error, :signature_error}
    end
  end

  ## Several sources

  describe "several sources" do
    test "resolve from whichever source has the kid", ctx do
      first = source([ctx.ec])
      second = source([ctx.rsa])

      assert {:ok, _} =
               verify(sign(ctx.rsa, "RS256", %{"kid" => "rsa"}), sources: [first, second])

      assert {:ok, _} = verify(sign(ctx.ec, "ES256", %{"kid" => "ec"}), sources: [first, second])
    end

    test "an unready source does not block a ready one", ctx do
      unready = source([], fetch: fn -> {:error, :down} end)
      ready = source([ctx.rsa])

      assert {:ok, _} =
               verify(sign(ctx.rsa, "RS256", %{"kid" => "rsa"}), sources: [unready, ready])
    end
  end

  ## Unknown kids

  describe "unknown kids" do
    test "refresh at most once per cooldown and verify once the key appears", ctx do
      {:ok, agent} = Agent.start_link(fn -> [elem(ctx.ec, 1)] end)
      test = self()

      fetch = fn ->
        send(test, :fetched)
        {:ok, jwks(Agent.get(agent, & &1))}
      end

      name = source([], fetch: fetch, unknown_kid_cooldown: 60_000)
      assert_receive :fetched
      token = sign(ctx.rsa, "RS256", %{"kid" => "rsa"})

      # Not published yet: the miss refreshes once, then the cooldown holds.
      assert verify(token, sources: name) == {:error, :no_matching_key}
      assert_receive :fetched
      cooldown = next_timer(:cooldown)

      Agent.update(agent, &[elem(ctx.rsa, 1) | &1])
      assert verify(token, sources: name) == {:error, :no_matching_key}
      refute_received :fetched

      # Once the cooldown ends, the next miss refreshes and finds the key.
      fire(cooldown)
      assert {:ok, _} = verify(token, sources: name)
      assert_receive :fetched
      assert {:ok, _} = verify(token, sources: name)
      refute_received :fetched
    end
  end

  ## Custom resolvers

  describe "resolver: {module, opts}" do
    test "uses the resolver's signer", ctx do
      token = sign(ctx.rsa, "RS256", %{"kid" => "rsa"})
      send(self(), {:resolution, {:ok, rsa_signer(ctx.rsa)}})

      assert {:ok, _} = verify(token, resolver: {StaticResolver, self()})
      assert_received {:resolve, %{"alg" => "RS256", "kid" => "rsa"}}
    end

    test "tries a list of signers", ctx do
      [a, b, c] = Enum.map(ctx.nokid, &rsa_signer/1)
      send(self(), {:resolution, {:ok, [a, b, c]}})

      assert {:ok, _} =
               verify(sign(Enum.at(ctx.nokid, 1), "RS256"), resolver: {StaticResolver, self()})
    end

    test "passes errors through", ctx do
      send(self(), {:resolution, {:error, :nope}})
      assert verify(sign(ctx.rsa, "RS256"), resolver: {StaticResolver, self()}) == {:error, :nope}
    end

    test "raises on an invalid result", ctx do
      for result <- [:ok, {:ok, []}, {:ok, [:not_a_signer]}, {:ok, "key"}] do
        send(self(), {:resolution, result})

        assert_raise RuntimeError, ~r/StaticResolver.resolve\/2 must return/, fn ->
          verify(sign(ctx.rsa, "RS256"), resolver: {StaticResolver, self()})
        end
      end
    end
  end

  ## Options

  describe "hook options" do
    setup ctx do
      %{token: sign(ctx.rsa, "RS256", %{"kid" => "rsa"}), name: source([ctx.rsa])}
    end

    defp assert_invalid(token, opts, message) do
      error = assert_raise ArgumentError, fn -> verify(token, opts) end
      assert error.message =~ message
    end

    test "must be a keyword list", ctx do
      assert_invalid(ctx.token, :nope, "expected JokenJwks hook options to be a keyword list")

      assert_invalid(
        ctx.token,
        [ctx.name],
        "expected JokenJwks hook options to be a keyword list"
      )
    end

    test "need :sources or :resolver", ctx do
      assert_invalid(ctx.token, [], "needs the :sources or the :resolver option")
      assert_invalid(ctx.token, [kidless: :any], "the :sources option is required")
    end

    test "do not combine :resolver with resolver options", ctx do
      assert_invalid(
        ctx.token,
        [resolver: {StaticResolver, self()}, sources: ctx.name],
        "cannot be combined with other hook options, got: [:sources]"
      )
    end

    test "need a valid :resolver", ctx do
      assert_invalid(
        ctx.token,
        [resolver: StaticResolver],
        "expected :resolver to be {module, opts}"
      )

      assert_invalid(
        ctx.token,
        [resolver: {"mod", []}],
        "expected :resolver to be {module, opts}"
      )

      assert_invalid(ctx.token, [resolver: {Enum, []}], "does not implement JokenJwks.Resolver")

      assert_invalid(
        ctx.token,
        [resolver: {NoSuchModule, []}],
        "does not implement JokenJwks.Resolver"
      )
    end

    test "check the default resolver's options even for malformed tokens", ctx do
      error =
        assert_raise ArgumentError, fn -> verify("garbage", sources: ctx.name, kidless: :all) end

      assert error.message =~ "expected :kidless"
    end

    test "check the certificate policy", ctx do
      assert_invalid(
        ctx.token,
        [sources: ctx.name, certificates: {:chain, []}],
        "needs :trust_anchors"
      )
    end
  end

  ## Req end to end

  describe "over HTTP with Req" do
    test "verifies a token with a key served by a Req.Test stub", ctx do
      stub = {__MODULE__, make_ref()}
      Req.Test.stub(stub, &Req.Test.json(&1, jwks([elem(ctx.rsa, 1)])))
      name = unique_name()
      # Needed with Req < 0.7, whose Req.Test does not read $ancestors.
      Req.Test.allow(stub, self(), fn -> GenServer.whereis(name) end)

      name =
        source([],
          name: name,
          http:
            {JokenJwks.HTTP.Req,
             url: "https://idp.example.com/.well-known/jwks.json",
             req_options: [plug: {Req.Test, stub}]}
        )

      assert {:ok, %{"sub" => "test"}} =
               verify(sign(ctx.rsa, "RS256", %{"kid" => "rsa"}), sources: name)
    end
  end

  defp rsa_signer({private, _public}) do
    header = Map.take(private, ["kid"])
    Joken.Signer.create("RS256", private, header)
  end
end
