#!/usr/bin/env bash
# Compiles joken_jwks as a path dependency of a scratch project that depends
# only on joken, jose and telemetry, so none of the optional dependencies
# (req, tesla, hackney) is present. Fails on any compiler warning in the
# library, then checks that the built-in adapters fail with the
# missing-dependency message.
#
# Usage: compile-without-optional-deps.sh CHECKOUT SCRATCH_DIR
set -euo pipefail

checkout=$(cd "$1" && pwd)
scratch=$2

mkdir -p "$scratch/lib"
cd "$scratch"

cat > mix.exs <<MIX
defmodule Scratch.MixProject do
  use Mix.Project

  def project do
    [app: :scratch, version: "0.1.0", deps: deps()]
  end

  defp deps do
    [
      {:joken, "~> 2.7"},
      {:jose, "~> 1.11"},
      {:telemetry, "~> 1.1"},
      {:joken_jwks, path: "$checkout"}
    ]
  end
end
MIX

cat > lib/scratch.ex <<'ELIXIR'
defmodule Scratch do
  def adapters, do: [JokenJwks.HTTP.Req, JokenJwks.HTTP.Tesla]
end
ELIXIR

mix deps.get

for app in req tesla hackney; do
  if [ -d "deps/$app" ]; then
    echo "error: $app was fetched, but it must not be a dependency here" >&2
    exit 1
  fi
done

mix deps.compile
mix deps.compile joken_jwks --force 2>&1 | tee joken_jwks.log

if grep -q "warning:" joken_jwks.log; then
  echo "error: joken_jwks compiles with warnings without its optional dependencies" >&2
  exit 1
fi

mix compile --warnings-as-errors

mix run -e '
for {adapter, app} <- [{JokenJwks.HTTP.Req, ":req"}, {JokenJwks.HTTP.Tesla, ":tesla"}] do
  try do
    JokenJwks.Source.child_spec(name: :scratch, http: {adapter, url: "https://example.com/jwks"})
    raise "expected #{inspect(adapter)} to fail without #{app}"
  rescue
    error in ArgumentError ->
      unless error.message =~ "needs the #{app} package", do: reraise(error, __STACKTRACE__)
      IO.puts("#{inspect(adapter)}: #{error.message}")
  end
end
'
