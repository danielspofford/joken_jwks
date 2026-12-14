defmodule JokenJwks.Resolver do
  @moduledoc """
  A behaviour for choosing the signer that verifies a token.

  The `JokenJwks` hook peeks at the token's protected header and asks a
  resolver for a signer. `JokenJwks.DefaultResolver` resolves from one or more
  `JokenJwks.Source`s and is what the hook uses unless it is given
  `resolver: {module, opts}`.

  A resolver returns:

    * `{:ok, signer}` - the hook verifies the token with `signer`;
    * `{:ok, signers}` - a non-empty list of candidates. The hook verifies the
      token with each in turn and uses the first that succeeds;
    * `{:error, reason}` - verification fails with `{:error, reason}`.

  The resolver sees only the unverified header. Anything it returns must be a
  key the application trusts for every token it verifies with this hook,
  because the header is chosen by whoever made the token.
  """

  @doc """
  Returns the signer, or the candidate signers, for a token's protected header.

  `header` is the decoded protected header of a token that has not been
  verified. `opts` is the term given as `resolver: {module, opts}`.
  """
  @callback resolve(header :: map(), opts :: term()) ::
              {:ok, Joken.Signer.t() | [Joken.Signer.t(), ...]} | {:error, term()}
end
