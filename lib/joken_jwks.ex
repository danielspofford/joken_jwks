defmodule JokenJwks do
  @moduledoc """
  A `Joken.Hooks` implementation that verifies tokens with keys from a JWKS.

  Start a `JokenJwks.Source` for each JWKS in your supervision tree, then add
  the hook to a token configuration:

      defmodule MyApp.Token do
        use Joken.Config

        add_hook(JokenJwks, sources: MyApp.Auth0Keys)
      end

      MyApp.Token.verify_and_validate(token)

  or pass it to `Joken` directly:

      Joken.verify(token, nil, [{JokenJwks, sources: MyApp.Auth0Keys}])

  Before Joken verifies a token, the hook peeks at its protected header,
  resolves the signer from the header's `alg` and `kid`, and replaces the
  signer Joken was given (if any) with it. A token whose signer cannot be
  resolved fails verification with `{:error, reason}`, where `reason` comes
  from the resolver (see "Errors" in `JokenJwks.DefaultResolver`), or is
  `:token_malformed` when the header cannot be read.

  ## Options

  Either the options of `JokenJwks.DefaultResolver`:

    * `:sources` (required) - a source name or a list of names;
    * `:allowed_algs` - the accepted header `alg` values;
    * `:kidless` - `:single` (default) or `:any`, for tokens without a `kid`;
    * `:certificates` - the certificate policy: `:ignore` (default),
      `:thumbprint` or `{:chain, trust_anchors: [...]}`;

  or, instead of all of those:

    * `:resolver` - `{module, opts}`, where `module` implements
      `JokenJwks.Resolver`. The hook calls `module.resolve(header, opts)`.

  Invalid options raise `ArgumentError` when a token is verified. The
  options are validated once on every verification: `add_hook/2` stores them
  in the token module at compile time, and the hook has no earlier point at
  which to see them. With `{:chain, trust_anchors: ...}` that includes
  decoding the anchors, a few microseconds each.

  ## Tokens without a `kid`, and `kidless: :any`

  With `kidless: :any`, the resolver may return several candidate keys for a
  token without a `kid`. The hook verifies the token's signature with each
  candidate in turn, in source order, and hands Joken the first one that
  succeeds, which Joken then uses to verify the token again. A token that
  verifies with none of them fails with `{:error, :signature_error}`, as a
  bad signature does in Joken.

  The cost is one signature verification per candidate tried plus one more
  by Joken: up to `n + 1` verifications for `n` fitting keys, and all `n`
  for every token that fails, which anyone who can send you a token can
  trigger. Prefer the default `kidless: :single`, and use `:any` only for
  providers that publish several keys without a `kid`, ideally with a short
  `:allowed_algs`.

  ## Telemetry

  The library's `:telemetry` events are documented with the modules that
  emit them:

    * `[:joken_jwks, :source, ...]` - refreshes, status changes, lookups and
      skipped refreshes, in `JokenJwks.Source`;
    * `[:joken_jwks, :http, :request, ...]` - HTTP requests, in
      `JokenJwks.HTTP.Fetcher`;
    * `[:joken_jwks, :resolver, :certificate_rejected]` - keys rejected by
      the `:certificates` policy, in `JokenJwks.DefaultResolver`.
  """

  use Joken.Hooks

  alias JokenJwks.DefaultResolver

  @impl Joken.Hooks
  def before_verify(hook_options, {token, _signer}) do
    resolver = resolver!(hook_options)

    with {:ok, header} <- peek(token),
         {:ok, signer} <- resolve(resolver, header, token) do
      {:cont, {token, signer}}
    else
      {:error, reason} -> {:halt, {:error, reason}}
    end
  end

  defp peek(token) do
    case Joken.peek_header(token) do
      {:ok, header} when is_map(header) -> {:ok, header}
      _ -> {:error, :token_malformed}
    end
  end

  defp resolve({resolver, fun, opts}, header, token) do
    case apply(resolver, fun, [header, opts]) do
      {:ok, %Joken.Signer{} = signer} ->
        {:ok, signer}

      {:ok, [_ | _] = signers} = result ->
        if Enum.all?(signers, &is_struct(&1, Joken.Signer)),
          do: first_verifying(signers, token),
          else: invalid_result!(resolver, result)

      {:error, reason} ->
        {:error, reason}

      other ->
        invalid_result!(resolver, other)
    end
  end

  defp first_verifying(signers, token) do
    case Enum.find(signers, &match?({:ok, _}, Joken.Signer.verify(token, &1))) do
      nil -> {:error, :signature_error}
      signer -> {:ok, signer}
    end
  end

  defp invalid_result!(resolver, result) do
    raise "#{inspect(resolver)}.resolve/2 must return {:ok, signer}, {:ok, [signer, ...]} " <>
            "or {:error, reason}, got: #{inspect(result)}"
  end

  ## Options

  defp resolver!(opts) do
    unless is_list(opts) and Keyword.keyword?(opts) do
      raise ArgumentError,
            "expected JokenJwks hook options to be a keyword list, got: #{inspect(opts)}"
    end

    case Keyword.pop(opts, :resolver) do
      {nil, []} ->
        raise ArgumentError, "the JokenJwks hook needs the :sources or the :resolver option"

      {nil, default_opts} ->
        {DefaultResolver, :resolve_validated, DefaultResolver.validate!(default_opts)}

      {resolver, []} ->
        custom_resolver!(resolver)

      {_resolver, other} ->
        raise ArgumentError,
              "the :resolver option cannot be combined with other hook options, got: " <>
                inspect(Keyword.keys(other))
    end
  end

  defp custom_resolver!({module, opts}) when is_atom(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, :resolve, 2) do
      {module, :resolve, opts}
    else
      raise ArgumentError,
            "the :resolver #{inspect(module)} does not implement JokenJwks.Resolver " <>
              "(it does not export resolve/2)"
    end
  end

  defp custom_resolver!(other) do
    raise ArgumentError, "expected :resolver to be {module, opts}, got: #{inspect(other)}"
  end
end
