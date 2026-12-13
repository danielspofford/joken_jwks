defmodule JokenJwks.DefaultResolverTest do
  use ExUnit.Case, async: true

  import JokenJwks.TestKeys

  alias JokenJwks.{DefaultResolver, FakeTimer, Source}

  @moduletag :capture_log

  setup_all do
    %{
      rsa: keypair(:rsa, %{"kid" => "rsa"}),
      ec: keypair(:ec, %{"kid" => "ec"}),
      ed: keypair(:ed25519, %{"kid" => "ed"}),
      p384: keypair(:ec384, %{"kid" => "p384"}),
      dup_rsa: keypair(:rsa, %{"kid" => "dup"}),
      dup_ec: keypair(:ec, %{"kid" => "dup"}),
      two_a: keypair(:rsa, %{"kid" => "two"}),
      two_b: keypair(:rsa, %{"kid" => "two"}),
      rs_only: keypair(:rsa, %{"kid" => "algs", "alg" => "RS256"}),
      ps_only: keypair(:rsa, %{"kid" => "algs", "alg" => "PS256"}),
      nokid_rsa: keypair(:rsa),
      nokid_rsa2: keypair(:rsa),
      nokid_ec: keypair(:ec),
      k1: keypair(:secp256k1, %{"kid" => "k1"})
    }
  end

  ## Helpers

  defp unique_name, do: :"resolver_source_#{System.unique_integer([:positive])}"

  # Starts a ready source serving the public halves of `pairs`.
  defp source(pairs, opts \\ []) do
    fetch = Keyword.get(opts, :fetch, fn -> {:ok, jwks(Enum.map(pairs, &elem(&1, 1)))} end)
    name = unique_name()

    source_opts =
      Keyword.merge(
        [name: name, fetch: fetch, timer: {FakeTimer, self()}, initial_fetch: :sync],
        Keyword.drop(opts, [:fetch])
      )

    pid = start_supervised!({Source, source_opts}, id: name)
    {name, pid}
  end

  defp gated_fetch do
    test = self()

    fn ->
      send(test, {:fetch, self()})

      receive do
        {:respond, result} -> result
      end
    end
  end

  defp header(token) do
    {:ok, header} = Joken.peek_header(token)
    header
  end

  # Signs a token with `pair`'s private key and resolves it.
  defp resolve_token({private, _public}, alg, header, opts) do
    token = token(private, alg, header)
    {token, DefaultResolver.resolve(header(token), opts)}
  end

  defp assert_verifies(token, signer) do
    assert {:ok, %{"sub" => "test"}} = Joken.Signer.verify(token, signer)
  end

  defp refute_verifies(token, signer) do
    assert {:error, :signature_error} = Joken.Signer.verify(token, signer)
  end

  ## Matching by kid

  describe "tokens with a kid" do
    setup ctx do
      pairs = [
        ctx.rsa,
        ctx.ec,
        ctx.ed,
        ctx.p384,
        ctx.dup_rsa,
        ctx.dup_ec,
        ctx.two_a,
        ctx.two_b,
        ctx.rs_only,
        ctx.ps_only,
        ctx.nokid_rsa
      ]

      {name, _pid} = source(pairs)
      %{name: name}
    end

    test "resolve to the key with that kid", ctx do
      for {pair, alg, kid} <- [
            {ctx.rsa, "RS256", "rsa"},
            {ctx.rsa, "PS384", "rsa"},
            {ctx.ec, "ES256", "ec"},
            {ctx.p384, "ES384", "p384"},
            {ctx.ed, "EdDSA", "ed"},
            {ctx.ed, "Ed25519", "ed"}
          ] do
        {token, result} = resolve_token(pair, alg, %{"kid" => kid}, sources: ctx.name)
        assert {:ok, %Joken.Signer{alg: ^alg} = signer} = result
        assert_verifies(token, signer)
      end
    end

    test "tell keys sharing a kid apart by kty", ctx do
      {token, {:ok, signer}} =
        resolve_token(ctx.dup_ec, "ES256", %{"kid" => "dup"}, sources: ctx.name)

      assert_verifies(token, signer)

      {token, {:ok, signer}} =
        resolve_token(ctx.dup_rsa, "RS256", %{"kid" => "dup"}, sources: ctx.name)

      assert_verifies(token, signer)
    end

    test "tell keys sharing a kid and kty apart by the key's alg", ctx do
      {token, {:ok, signer}} =
        resolve_token(ctx.rs_only, "RS256", %{"kid" => "algs"}, sources: ctx.name)

      assert_verifies(token, signer)

      {token, {:ok, signer}} =
        resolve_token(ctx.ps_only, "PS256", %{"kid" => "algs"}, sources: ctx.name)

      assert_verifies(token, signer)
    end

    test "are incompatible when no key with the kid fits the alg", ctx do
      opts = [sources: ctx.name]

      # wrong kty
      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "rsa"}, opts) ==
               {:error, :incompatible_key}

      # wrong curve for the alg
      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "p384"}, opts) ==
               {:error, :incompatible_key}

      # the key's alg differs
      assert DefaultResolver.resolve(%{"alg" => "RS384", "kid" => "algs"}, opts) ==
               {:error, :incompatible_key}

      assert DefaultResolver.resolve(%{"alg" => "EdDSA", "kid" => "dup"}, opts) ==
               {:error, :incompatible_key}
    end

    test "are ambiguous when several keys with the kid fit", ctx do
      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "two"}, sources: ctx.name) ==
               {:error, :ambiguous_key}
    end

    test "do not match an unknown kid", ctx do
      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "nope"}, sources: ctx.name) ==
               {:error, :no_matching_key}
    end

    test "never fall back to kid-less keys", ctx do
      {name, _pid} = source([ctx.nokid_rsa])

      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "rsa"}, sources: name) ==
               {:error, :no_matching_key}
    end

    test "a kid that is not a string matches nothing", ctx do
      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => 1}, sources: ctx.name) ==
               {:error, :no_matching_key}
    end

    test "a nil kid is the same as no kid", ctx do
      {name, _pid} = source([ctx.nokid_rsa])

      {token, {:ok, signer}} =
        resolve_token(ctx.nokid_rsa, "RS256", %{}, sources: name)

      assert_verifies(token, signer)

      assert {:ok, _} = DefaultResolver.resolve(%{"alg" => "RS256", "kid" => nil}, sources: name)
    end
  end

  ## alg

  describe "the header alg" do
    setup ctx do
      {name, _pid} = source([ctx.rsa, ctx.ec])
      %{name: name}
    end

    test "is required", ctx do
      assert DefaultResolver.resolve(%{"kid" => "rsa"}, sources: ctx.name) ==
               {:error, :missing_alg}

      assert DefaultResolver.resolve(%{"alg" => 256, "kid" => "rsa"}, sources: ctx.name) ==
               {:error, :missing_alg}
    end

    test "must be an asymmetric algorithm", ctx do
      for alg <- ["none", "HS256", "HS512", "Ed25519ph", "XYZ"] do
        assert DefaultResolver.resolve(%{"alg" => alg, "kid" => "rsa"}, sources: ctx.name) ==
                 {:error, :alg_not_allowed}
      end
    end

    test "must be in :allowed_algs when given", ctx do
      opts = [sources: ctx.name, allowed_algs: ["RS256"]]

      assert {:ok, _} = DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "rsa"}, opts)

      assert DefaultResolver.resolve(%{"alg" => "PS256", "kid" => "rsa"}, opts) ==
               {:error, :alg_not_allowed}

      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "ec"}, opts) ==
               {:error, :alg_not_allowed}
    end
  end

  ## Kid-less tokens

  describe "tokens without a kid" do
    test "resolve with kidless: :single when exactly one key fits", ctx do
      {name, _pid} = source([ctx.nokid_rsa, ctx.nokid_ec])

      {token, {:ok, signer}} = resolve_token(ctx.nokid_rsa, "RS256", %{}, sources: name)
      assert_verifies(token, signer)

      {token, {:ok, signer}} = resolve_token(ctx.nokid_ec, "ES256", %{}, sources: name)
      assert_verifies(token, signer)
    end

    test "consider keys with a kid too", ctx do
      {name, _pid} = source([ctx.rsa])
      {token, {:ok, signer}} = resolve_token(ctx.rsa, "RS256", %{}, sources: name)
      assert_verifies(token, signer)
    end

    test "are ambiguous with kidless: :single when several keys fit", ctx do
      {name, _pid} = source([ctx.nokid_rsa, ctx.nokid_rsa2])

      assert DefaultResolver.resolve(%{"alg" => "RS256"}, sources: name, kidless: :single) ==
               {:error, :ambiguous_key}
    end

    test "return every fitting key with kidless: :any", ctx do
      {name, _pid} = source([ctx.nokid_rsa, ctx.nokid_ec, ctx.nokid_rsa2])
      token = token(elem(ctx.nokid_rsa2, 0), "RS256")

      assert {:ok, [first, second]} =
               DefaultResolver.resolve(header(token), sources: name, kidless: :any)

      refute_verifies(token, first)
      assert_verifies(token, second)

      assert {:ok, [_]} =
               DefaultResolver.resolve(%{"alg" => "ES256"}, sources: name, kidless: :any)
    end

    test "kidless: :any does not change tokens with a kid", ctx do
      {name, _pid} = source([ctx.two_a, ctx.two_b])

      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "two"},
               sources: name,
               kidless: :any
             ) == {:error, :ambiguous_key}
    end

    test "are incompatible when no key fits", ctx do
      {name, _pid} = source([ctx.nokid_rsa])

      for kidless <- [:single, :any] do
        assert DefaultResolver.resolve(%{"alg" => "ES256"}, sources: name, kidless: kidless) ==
                 {:error, :incompatible_key}
      end
    end

    test "do not match an empty set" do
      {name, _pid} = source([], unknown_kid_cooldown: 0)

      assert DefaultResolver.resolve(%{"alg" => "RS256"}, sources: name) ==
               {:error, :no_matching_key}
    end
  end

  ## Source states

  describe "sources without keys" do
    test "are not ready when the first fetch failed" do
      {name, _pid} = source([], fetch: fn -> {:error, :down} end)

      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "a"}, sources: name) ==
               {:error, :jwks_not_ready}
    end

    test "are not ready when not running" do
      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "a"}, sources: :not_running) ==
               {:error, :jwks_not_ready}
    end

    test "a loading source is waited for", ctx do
      name = unique_name()

      start_supervised!(
        {Source, name: name, fetch: gated_fetch(), timer: {FakeTimer, self()}},
        id: name
      )

      task =
        Task.async(fn ->
          DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "rsa"}, sources: name)
        end)

      assert_receive {:fetch, worker}
      send(worker, {:respond, {:ok, jwks([elem(ctx.rsa, 1)])}})
      assert {:ok, %Joken.Signer{}} = Task.await(task)
    end
  end

  ## Unknown kids

  describe "unknown kids" do
    test "trigger a refresh that finds a rotated-in key", ctx do
      {:ok, agent} = Agent.start_link(fn -> [elem(ctx.ec, 1)] end)
      {name, _pid} = source([], fetch: fn -> {:ok, jwks(Agent.get(agent, & &1))} end)

      Agent.update(agent, &[elem(ctx.rsa, 1) | &1])

      {token, {:ok, signer}} = resolve_token(ctx.rsa, "RS256", %{"kid" => "rsa"}, sources: name)
      assert_verifies(token, signer)
    end
  end

  ## ES256K

  describe "ES256K" do
    test "JOSE can sign and verify it, but Joken cannot build a signer", ctx do
      {private, public} = ctx.k1

      {_, token} =
        private
        |> JOSE.JWK.from_map()
        |> JOSE.JWT.sign(%{"alg" => "ES256K", "kid" => "k1"}, %{"sub" => "test"})
        |> JOSE.JWS.compact()

      assert {true, _, _} = JOSE.JWT.verify_strict(JOSE.JWK.from_map(public), ["ES256K"], token)

      assert_raise Joken.Error, fn -> Joken.Signer.create("ES256K", public) end
      refute "ES256K" in Joken.Signer.map_key_algorithms()

      {name, _pid} = source([ctx.k1])

      assert DefaultResolver.resolve(header(token), sources: name) == {:error, :incompatible_key}

      assert DefaultResolver.resolve(%{"alg" => "ES256K"}, sources: name, kidless: :any) ==
               {:error, :incompatible_key}
    end

    test "an ES256K key does not fit an ES256 token", ctx do
      {name, _pid} = source([ctx.k1])

      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "k1"}, sources: name) ==
               {:error, :incompatible_key}
    end
  end

  ## Several sources

  describe "several sources" do
    test "a kid only in a later source resolves from it", ctx do
      {first, _} = source([ctx.ec])
      {second, _} = source([ctx.rsa])

      {token, {:ok, signer}} =
        resolve_token(ctx.rsa, "RS256", %{"kid" => "rsa"}, sources: [first, second])

      assert_verifies(token, signer)
    end

    test "the first source with the kid wins", ctx do
      {other_private, other_public} = keypair(:rsa, %{"kid" => "rsa"})
      {first, _} = source([ctx.rsa])
      {second, _} = source([{other_private, other_public}])
      token = token(other_private, "RS256", %{"kid" => "rsa"})

      assert {:ok, signer} = DefaultResolver.resolve(header(token), sources: [first, second])
      refute_verifies(token, signer)

      assert {:ok, signer} = DefaultResolver.resolve(header(token), sources: [second, first])
      assert_verifies(token, signer)
    end

    test "reads every cache before calling any source", ctx do
      {first, first_pid} = source([ctx.ec])
      {second, _} = source([ctx.rsa])

      :sys.suspend(first_pid)

      assert {:ok, _} =
               DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "rsa"},
                 sources: [first, second]
               )

      :sys.resume(first_pid)
    end

    test "a cached key in a later source wins over refreshing an earlier one", ctx do
      {:ok, agent} = Agent.start_link(fn -> [] end)
      test = self()

      fetch = fn ->
        send(test, :first_fetched)
        {:ok, jwks(Agent.get(agent, & &1))}
      end

      {first, _} = source([], fetch: fetch)
      assert_receive :first_fetched
      {second, _} = source([ctx.rsa])
      Agent.update(agent, fn _ -> [elem(keypair(:rsa, %{"kid" => "rsa"}), 1)] end)

      {token, {:ok, signer}} =
        resolve_token(ctx.rsa, "RS256", %{"kid" => "rsa"}, sources: [first, second])

      assert_verifies(token, signer)
      refute_received :first_fetched
    end

    test "misses everywhere refresh the sources in order", ctx do
      {:ok, agent} = Agent.start_link(fn -> [] end)
      test = self()

      fetch = fn ->
        send(test, :second_fetched)
        {:ok, jwks(Agent.get(agent, & &1))}
      end

      {first, _} = source([ctx.ec])
      {second, _} = source([], fetch: fetch)
      assert_receive :second_fetched
      Agent.update(agent, fn _ -> [elem(ctx.rsa, 1)] end)

      {token, {:ok, signer}} =
        resolve_token(ctx.rsa, "RS256", %{"kid" => "rsa"}, sources: [first, second])

      assert_verifies(token, signer)
      assert_received :second_fetched
    end

    test "an unready source is skipped", ctx do
      {unready, _} = source([], fetch: fn -> {:error, :down} end)
      {ready, _} = source([ctx.rsa])

      for sources <- [[unready, ready], [ready, unready], [:not_running, ready]] do
        {token, {:ok, signer}} =
          resolve_token(ctx.rsa, "RS256", %{"kid" => "rsa"}, sources: sources)

        assert_verifies(token, signer)
      end
    end

    test "not finding the key with an unready source is not ready", ctx do
      {unready, _} = source([], fetch: fn -> {:error, :down} end)
      {ready, _} = source([ctx.dup_rsa])

      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "rsa"},
               sources: [ready, unready]
             ) == {:error, :jwks_not_ready}

      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "dup"},
               sources: [unready, ready]
             ) == {:error, :jwks_not_ready}
    end

    test "a source whose keys do not fit is skipped", ctx do
      {first, _} = source([ctx.dup_rsa])
      {second, _} = source([ctx.dup_ec])

      {token, {:ok, signer}} =
        resolve_token(ctx.dup_ec, "ES256", %{"kid" => "dup"}, sources: [first, second])

      assert_verifies(token, signer)
    end

    test "an ambiguous source decides", ctx do
      {first, _} = source([ctx.two_a, ctx.two_b])
      {second, _} = source([keypair(:rsa, %{"kid" => "two"})])

      assert DefaultResolver.resolve(%{"alg" => "RS256", "kid" => "two"},
               sources: [first, second]
             ) == {:error, :ambiguous_key}
    end

    test "keys are not pooled across sources for kid-less tokens", ctx do
      {first, _} = source([ctx.nokid_rsa])
      {second, _} = source([ctx.nokid_rsa2])

      {token, {:ok, signer}} =
        resolve_token(ctx.nokid_rsa, "RS256", %{}, sources: [first, second])

      assert_verifies(token, signer)

      assert {:ok, [_]} =
               DefaultResolver.resolve(%{"alg" => "RS256"},
                 sources: [first, second],
                 kidless: :any
               )
    end

    test "incompatible keys and misses are incompatible", ctx do
      {first, _} = source([ctx.ec], unknown_kid_cooldown: 0)
      {second, _} = source([ctx.dup_rsa], unknown_kid_cooldown: 0)

      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "dup"},
               sources: [first, second]
             ) == {:error, :incompatible_key}

      assert DefaultResolver.resolve(%{"alg" => "ES256", "kid" => "nope"},
               sources: [first, second]
             ) == {:error, :no_matching_key}
    end
  end

  ## Options

  describe "options" do
    setup ctx do
      {name, _pid} = source([ctx.rsa])
      %{name: name, header: %{"alg" => "RS256", "kid" => "rsa"}}
    end

    defp assert_invalid(header, opts, message) do
      error = assert_raise ArgumentError, fn -> DefaultResolver.resolve(header, opts) end
      assert error.message =~ message
    end

    test "accept the defaults explicitly", ctx do
      assert {:ok, _} =
               DefaultResolver.resolve(ctx.header,
                 sources: [ctx.name],
                 kidless: :single,
                 allowed_algs: nil,
                 certificates: :ignore
               )
    end

    test "accept any GenServer name", ctx do
      pid = GenServer.whereis(ctx.name)
      assert {:ok, _} = DefaultResolver.resolve(ctx.header, sources: pid)

      registry = :"registry_#{System.unique_integer([:positive])}"
      start_supervised!({Registry, keys: :unique, name: registry})

      for name <- [{:global, :nobody}, {:via, Registry, {registry, 1}}] do
        assert DefaultResolver.resolve(ctx.header, sources: name) == {:error, :jwks_not_ready}
      end
    end

    test "require a keyword list", ctx do
      assert_invalid(ctx.header, :nope, "keyword list")
      assert_invalid(ctx.header, [:sources], "keyword list")
    end

    test "require :sources", ctx do
      assert_invalid(ctx.header, [], "the :sources option is required")
      assert_invalid(ctx.header, [kidless: :any], "the :sources option is required")
    end

    test "reject invalid :sources", ctx do
      for sources <- [[], "name", {:via, "Registry", 1}, 1] do
        assert_invalid(ctx.header, [sources: sources], "expected :sources")
      end

      assert_invalid(ctx.header, [sources: [ctx.name, "x"]], "every element of :sources")
    end

    test "reject an invalid :kidless", ctx do
      assert_invalid(ctx.header, [sources: ctx.name, kidless: :all], "expected :kidless")
    end

    test "reject an invalid :allowed_algs", ctx do
      assert_invalid(ctx.header, [sources: ctx.name, allowed_algs: []], "expected :allowed_algs")

      assert_invalid(
        ctx.header,
        [sources: ctx.name, allowed_algs: "RS256"],
        "expected :allowed_algs"
      )

      assert_invalid(
        ctx.header,
        [sources: ctx.name, allowed_algs: ["RS256", "HS256", "none"]],
        ~s(unsupported algorithms in :allowed_algs: ["HS256", "none"])
      )
    end

    test "only support certificates: :ignore for now", ctx do
      for policy <- [:thumbprint, {:chain, trust_anchors: []}] do
        assert_invalid(ctx.header, [sources: ctx.name, certificates: policy], "later stage")
      end

      for policy <- [:strict, {:chain, :nope}] do
        assert_invalid(
          ctx.header,
          [sources: ctx.name, certificates: policy],
          "expected :certificates"
        )
      end
    end

    test "reject unknown options", ctx do
      assert_invalid(ctx.header, [sources: ctx.name, kid: "x"], "unknown keys [:kid]")
    end
  end
end
