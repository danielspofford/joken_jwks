defmodule JokenJwks.HTTP.MissingTest do
  # The adapters' `else` branches only compile without their HTTP client, which
  # the test environment always has. These tests compile each adapter file with
  # its `Code.ensure_loaded?/1` check forced to `false`, under a probe module
  # name, and check what an application without the client would get.
  use ExUnit.Case, async: true

  alias JokenJwks.Source

  defp compile_fallback(file, client, probe) do
    adapter = [:JokenJwks, :HTTP, client]
    probe_alias = probe |> Module.split() |> Enum.map(&String.to_atom/1)

    file
    |> File.read!()
    |> Code.string_to_quoted!()
    |> Macro.prewalk(fn
      {{:., _, [{:__aliases__, _, [:Code]}, :ensure_loaded?]}, _, [{:__aliases__, _, [^client]}]} ->
        false

      {:__aliases__, meta, ^adapter} ->
        {:__aliases__, meta, probe_alias}

      other ->
        other
    end)
    |> Code.eval_quoted([], file: file)

    probe
  end

  for {client, file, dep} <- [
        {:Req, "lib/joken_jwks/http/req.ex", ~S({:req, "~> 0.7"})},
        {:Tesla, "lib/joken_jwks/http/tesla.ex", ~S({:tesla, "~> 1.18"})}
      ] do
    describe "#{client} without its client" do
      setup do
        probe =
          Module.concat(
            __MODULE__,
            "#{unquote(client)}Probe#{System.unique_integer([:positive])}"
          )

        %{probe: compile_fallback(unquote(file), unquote(client), probe)}
      end

      test "is a stand-in that names the dependency", %{probe: probe} do
        assert probe.__missing_dependency__() =~ "#{inspect(probe)} needs the"
        assert probe.__missing_dependency__() =~ "Add #{unquote(dep)} to the deps"
      end

      test "fails the source at start", %{probe: probe} do
        message = probe.__missing_dependency__()

        assert_raise ArgumentError, message, fn ->
          Source.start_link(name: :x, http: {probe, url: "https://example.com/jwks"})
        end
      end

      test "raises the same message when called directly", %{probe: probe} do
        message = probe.__missing_dependency__()

        assert_raise RuntimeError, message, fn ->
          probe.request(:get, "https://example.com/jwks", [], nil, [])
        end
      end
    end
  end
end
