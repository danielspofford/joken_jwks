defmodule JokenJwks.MixProject do
  use Mix.Project

  @source_url "https://github.com/joken-elixir/joken_jwks"
  @version "2.0.0-dev"

  def project do
    [
      app: :joken_jwks,
      version: @version,
      name: "Joken JWKS",
      elixir: "~> 1.16",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      consolidate_protocols: Mix.env() != :test,
      package: package(),
      deps: deps(),
      docs: docs(),
      test_coverage: [tool: ExCoveralls],
      # CI runs dialyzer in the test env, where test/support calls ExUnit.
      dialyzer: [
        plt_local_path: "priv/plts",
        plt_core_path: "priv/plts",
        plt_add_apps: [:ex_unit]
      ]
    ]
  end

  def cli do
    [
      preferred_envs: [
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.post": :test,
        "coveralls.html": :test
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :public_key]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:joken, "~> 2.7"},
      {:jose, "~> 1.11 and >= 1.11.12"},
      {:telemetry, "~> 1.1"},

      # optional: HTTP adapters
      {:req, "~> 0.5.0 or ~> 0.6.0 or ~> 0.7.0", optional: true},
      {:tesla, "~> 1.18 and >= 1.18.3", optional: true},

      # docs
      {:ex_doc, ">= 0.0.0", only: [:dev, :test], runtime: false},

      # linters & coverage
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:excoveralls, "~> 0.14", only: :test},

      # tests
      {:plug, "~> 1.14", only: :test},
      {:mox, "~> 1.2", only: :test}
    ]
  end

  defp package do
    [
      description: "JWKS (JSON Web Keys Set) support for Joken2",
      files: ["lib", "mix.exs", "README.md", "LICENSE", "CHANGELOG.md"],
      maintainers: ["Bryan Joseph", "Victor Nascimento"],
      licenses: ["Apache-2.0"],
      links: %{
        "Changelog" => "https://hexdocs.pm/joken_jwks/changelog.html",
        "GitHub" => @source_url
      }
    ]
  end

  defp docs do
    [
      extras: [
        "README.md": [title: "Overview"],
        "guides/sources.md": [title: "Sources"],
        "guides/http-adapters.md": [title: "HTTP adapters"],
        "guides/resolution.md": [title: "Resolution and certificates"],
        "guides/testing.md": [title: "Testing"],
        "guides/telemetry.md": [title: "Telemetry"],
        "guides/migrating-from-1x.md": [title: "Migrating from 1.x"],
        "guides/compatibility.md": [title: "Compatibility"],
        "CHANGELOG.md": [title: "Changelog"],
        LICENSE: [title: "License"]
      ],
      groups_for_extras: [
        Guides: ~r{^guides/}
      ],
      source_url: @source_url,
      source_ref: "v#{@version}",
      main: "readme",
      formatters: ["html"]
    ]
  end
end
