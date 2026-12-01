# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Release do
  @moduledoc """
  Указатели релизов публичных неймспейсов (Р307 KitsuLAN): «последний манифест такого-то названия в
  неймспейсе», с номером, подписанный издателем — подписантом неймспейса. Формат — `kitsunebi-core`
  (`release`) и контракт `docs/contracts/kitsunebi_release.md` в KitsuLAN: JWS `EdDSA` с
  `typ: kitsunebi-release`, поля `iss`, `namespace`, `name`, `seq`, `manifest` (адрес; у отозванного
  релиза — `null`), `withdrawn`, `iat`. Манифест — обычный файл неймспейса; указатель — единственное
  изменяемое.

  Указатель сам себя подтверждает, поэтому узел принимает его от кого угодно — издателя или зеркала:
  подпись доверенного подписанта, неймспейс публичный, номер больше прежнего, манифест лежит в
  неймспейсе. Отдаёт — как получил: подпись получатель проверяет сам.
  """

  alias Kitsunebi.{Index, Passport, Store}

  @type_header "kitsunebi-release"
  @max_token 4096
  @max_name 64
  @fields ~w(iss namespace name seq manifest withdrawn iat)

  @doc """
  Проверить указатель и сохранить его. `{:ok, номер}`; ошибки — `:invalid` (подпись, подписант,
  поля), `:not_public`, `:no_manifest` (манифеста нет в неймспейсе), `:stale` (номер не больше
  прежнего).
  """
  def put(token) when is_binary(token) and byte_size(token) <= @max_token do
    with {:ok, pointer} <- verify(token),
         ns = Index.ns_key(pointer.issuer, pointer.namespace),
         true <- Store.public?(ns) || {:error, :not_public},
         :ok <- manifest_present(ns, pointer.manifest) do
      store(ns, pointer, token)
    end
  end

  def put(_token), do: {:error, :invalid}

  @doc "Проверить подпись и поля указателя: `{:ok, указатель}` или `{:error, :invalid}`."
  def verify(token) do
    with {:ok, claims} <- Passport.signed(token, @type_header),
         [] <- Map.keys(claims) -- @fields,
         %{"iss" => issuer, "namespace" => namespace, "name" => name, "seq" => seq} <- claims,
         %{"withdrawn" => withdrawn, "iat" => iat} <- claims,
         true <- is_binary(namespace) and namespace != "" and is_integer(iat),
         true <- is_integer(seq) and seq > 0 and is_boolean(withdrawn),
         true <- name?(name),
         {:ok, manifest} <- manifest(claims["manifest"], withdrawn) do
      {:ok, %{issuer: issuer, namespace: namespace, name: name, seq: seq, manifest: manifest}}
    else
      _ -> {:error, :invalid}
    end
  end

  @doc "Указатели релиза `name` публичного неймспейса с именем `namespace` — по одному у подписанта."
  def find(namespace, name) do
    """
    SELECT r.token FROM releases r JOIN public_namespaces p ON p.ns = r.ns
    WHERE p.name = ?1 AND r.name = ?2 ORDER BY p.issuer
    """
    |> Index.query([namespace, name])
    |> Enum.map(&hd/1)
  end

  @doc "Указатели всех релизов публичного неймспейса с именем `namespace`, отозванные тоже."
  def list(namespace) do
    """
    SELECT r.token FROM releases r JOIN public_namespaces p ON p.ns = r.ns
    WHERE p.name = ?1 ORDER BY r.name, p.issuer
    """
    |> Index.query([namespace])
    |> Enum.map(&hd/1)
  end

  # Название — как в `kitsunebi-core`: до 64 символов, без «/», управляющих и пробелов по краям: оно
  # стоит в адресе страницы релиза.
  defp name?(name) when is_binary(name) do
    length = String.length(name)

    String.valid?(name) and length in 1..@max_name and String.trim(name) == name and
      not String.contains?(name, "/") and not String.match?(name, ~r/[[:cntrl:]]/u)
  end

  defp name?(_name), do: false

  defp manifest(nil, true), do: {:ok, nil}

  defp manifest(hex, false) when is_binary(hex) and byte_size(hex) == 64 do
    if hex =~ ~r/\A[0-9a-f]{64}\z/, do: {:ok, Base.decode16!(hex, case: :lower)}, else: :error
  end

  defp manifest(_hex, _withdrawn), do: :error

  defp manifest_present(_ns, nil), do: :ok

  defp manifest_present(ns, manifest) do
    if match?({:ok, _}, Store.stat(ns, manifest)), do: :ok, else: {:error, :no_manifest}
  end

  # Тот же указатель ещё раз — не ошибка: издатель повторяет отправку после обрыва.
  defp store(ns, pointer, token) do
    Index.transaction(fn query ->
      case query.("SELECT seq, token FROM releases WHERE ns = ?1 AND name = ?2", [
             ns,
             pointer.name
           ]) do
        [[_seq, ^token]] ->
          {:ok, pointer.seq}

        [[seq, _token]] when seq >= pointer.seq ->
          {:error, :stale}

        _ ->
          query.(
            """
            INSERT INTO releases (ns, name, seq, manifest, token, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT (ns, name) DO UPDATE SET seq = excluded.seq, manifest = excluded.manifest,
              token = excluded.token, updated_at = excluded.updated_at
            """,
            [
              ns,
              pointer.name,
              pointer.seq,
              pointer.manifest && {:blob, pointer.manifest},
              token,
              System.system_time(:second)
            ]
          )

          {:ok, pointer.seq}
      end
    end)
  end
end
