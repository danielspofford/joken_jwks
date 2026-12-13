defmodule JokenJwks.HTTP.Missing do
  @moduledoc false
  # Defines the stand-in for a built-in adapter whose HTTP client is not in the
  # application's dependencies:
  #
  #     use JokenJwks.HTTP.Missing, app: :req, requirement: "~> 0.5"
  #
  # `JokenJwks.Source` detects the stand-in through `__missing_dependency__/0`
  # and fails to start with its message; `request/5` raises the same message
  # for anyone calling the adapter directly.

  defmacro __using__(opts) do
    app = Keyword.fetch!(opts, :app)
    requirement = Keyword.fetch!(opts, :requirement)
    hint = Keyword.get(opts, :hint)

    quote bind_quoted: [app: app, requirement: requirement, hint: hint] do
      @behaviour JokenJwks.HTTP

      @missing_message Enum.join(
                         [
                           "#{inspect(__MODULE__)} needs the #{inspect(app)} package. " <>
                             "Add {#{inspect(app)}, #{inspect(requirement)}} to the deps " <>
                             "in your mix.exs and run `mix deps.get`."
                           | List.wrap(hint)
                         ],
                         " "
                       )

      @doc false
      def __missing_dependency__, do: @missing_message

      @impl JokenJwks.HTTP
      def request(_method, _url, _headers, _body, _adapter_opts), do: raise(@missing_message)
    end
  end
end
