# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Release do
  @moduledoc """
  Указатели релизов публичных неймспейсов (Р307 KitsuLAN): «последний манифест такого-то названия в
  неймспейсе», с номером, подписанный издателем — подписантом неймспейса. Формат — `kitsunebi-core`
  (`release`) и контракт `docs/contracts/README.md`: JWS `EdDSA` с
  `typ: kitsunebi-release`, поля `iss`, `namespace`, `name`, `seq`, `manifest` (адрес; у отозванного
  релиза — `null`), `withdrawn`, `iat`. Манифест — обычный файл неймспейса; указатель — единственное
  изменяемое.

  Указатель сам себя подтверждает, поэтому узел принимает его от кого угодно — издателя или зеркала:
  подпись доверенного подписанта, неймспейс публичный, номер больше прежнего, манифест лежит в
  неймспейсе. Отдаёт — как получил: подпись получатель проверяет сам.

  Так же — список источников неймспейса (В3, `typ: kitsunebi-sources`): `iss`, `namespace`, `sources`
  (адреса узлов без `/` в конце), `seq`, `iat`. Подписанта узел принимает и из тех, за кем следит
  (`Kitsunebi.Follow`): зеркало хранит и отдаёт их документы.
  """

  alias Kitsunebi.{Index, Passport, Store}

  @type_header "kitsunebi-release"
  @max_token 4096
  @max_name 64
  @fields ~w(iss namespace name seq manifest withdrawn iat)
  @sources_type "kitsunebi-sources"
  @sources_fields ~w(iss namespace sources seq iat)
  @max_sources 16
  @max_source_url 512

  @doc """
  Проверить указатель и сохранить его. `{:ok, номер}`; ошибки — `:invalid` (подпись, подписант,
  поля), `:not_public`, `:no_manifest` (манифеста нет в неймспейсе), `:stale` (номер не больше
  прежнего).
  """
  def put(token), do: put(token, fn _ -> :ok end)

  @doc "Для зеркала: обновить ссылки в той же транзакции, что и принятый указатель."
  def put(token, on_accept) when is_binary(token) and byte_size(token) <= @max_token do
    with {:ok, pointer} <- verify(token),
         ns = Index.ns_key(pointer.issuer, pointer.namespace),
         true <- Store.public?(ns) || {:error, :not_public},
         :ok <- manifest_present(ns, pointer.manifest) do
      store(ns, pointer, token, on_accept)
    end
  end

  def put(_token, _on_accept), do: {:error, :invalid}

  @doc "Проверить подпись и поля указателя: `{:ok, указатель}` или `{:error, :invalid}`."
  def verify(token) do
    with {:ok, claims} <- Passport.signed(token, @type_header, issuers()),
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

  @doc """
  Проверить список источников и сохранить его. `{:ok, номер}`; ошибки — `:invalid`, `:not_public`,
  `:stale`.
  """
  def put_sources(token) when is_binary(token) and byte_size(token) <= @max_token do
    with {:ok, sources} <- verify_sources(token),
         ns = Index.ns_key(sources.issuer, sources.namespace),
         true <- Store.public?(ns) || {:error, :not_public} do
      Index.transaction(fn query ->
        case query.("SELECT seq, token FROM release_sources WHERE ns = ?1", [ns]) do
          [[_seq, ^token]] ->
            {:ok, sources.seq}

          [[seq, _token]] when seq >= sources.seq ->
            {:error, :stale}

          _ ->
            query.(
              """
              INSERT INTO release_sources (ns, seq, token, updated_at) VALUES (?1, ?2, ?3, ?4)
              ON CONFLICT (ns) DO UPDATE SET seq = excluded.seq, token = excluded.token,
                updated_at = excluded.updated_at
              """,
              [ns, sources.seq, token, System.system_time(:second)]
            )

            {:ok, sources.seq}
        end
      end)
    end
  end

  def put_sources(_token), do: {:error, :invalid}

  @doc "Проверить подпись и поля списка источников: `{:ok, список}` или `{:error, :invalid}`."
  def verify_sources(token) do
    with {:ok, claims} <- Passport.signed(token, @sources_type, issuers()),
         [] <- Map.keys(claims) -- @sources_fields,
         %{"iss" => issuer, "namespace" => namespace, "sources" => sources} <- claims,
         %{"seq" => seq, "iat" => iat} <- claims,
         true <- is_binary(namespace) and namespace != "" and is_integer(iat),
         true <- is_integer(seq) and seq > 0,
         true <- is_list(sources) and length(sources) <= @max_sources,
         true <- Enum.all?(sources, &source?/1) do
      {:ok, %{issuer: issuer, namespace: namespace, sources: sources, seq: seq}}
    else
      _ -> {:error, :invalid}
    end
  end

  @doc "Списки источников публичного неймспейса с именем `namespace` — по одному у подписанта."
  def sources(namespace) do
    """
    SELECT s.token FROM release_sources s JOIN public_namespaces p ON p.ns = s.ns
    WHERE p.name = ?1 ORDER BY p.issuer
    """
    |> Index.query([namespace])
    |> Enum.map(&hd/1)
  end

  @doc "Номер указателя релиза `name` неймспейса `ns` на узле; `nil` — указателя нет."
  def seq(ns, name) do
    case Index.query("SELECT seq FROM releases WHERE ns = ?1 AND name = ?2", [ns, name]) do
      [[seq]] -> seq
      [] -> nil
    end
  end

  @doc "Публичные неймспейсы узла — `[{подписант, имя}]`; `issuer` — только его."
  def namespaces(issuer \\ nil) do
    case issuer do
      nil ->
        Index.query("SELECT issuer, name FROM public_namespaces ORDER BY issuer, name")

      issuer ->
        Index.query(
          "SELECT issuer, name FROM public_namespaces WHERE issuer = ?1 ORDER BY name",
          [issuer]
        )
    end
    |> Enum.map(fn [issuer, name] -> {issuer, name} end)
  end

  # Подписанты публичных документов: свои и те, за кем узел следит как зеркало.
  defp issuers, do: Passport.trusted_issuers() ++ Kitsunebi.Follow.issuers()

  # Адрес узла — как в `kitsunebi-core`: http(s), хост, без запроса, фрагмента, пробелов и `/` в конце.
  defp source?(url) when is_binary(url) do
    byte_size(url) <= @max_source_url and url =~ ~r{\Ahttps?://[^/\s?#]+[^\s?#]*\z} and
      not String.ends_with?(url, "/") and not String.match?(url, ~r/[[:cntrl:]]/u)
  end

  defp source?(_url), do: false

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
  defp store(ns, pointer, token, on_accept) do
    Index.transaction(fn query ->
      case query.(
             """
             SELECT seq,token FROM releases WHERE ns=?1 AND name=?2
             UNION ALL
             SELECT seq,token FROM replica_floors WHERE ns=?1 AND name=?2 AND token<>?3
             ORDER BY seq DESC LIMIT 1
             """,
             [ns, pointer.name, token]
           ) do
        [[_seq, ^token]] ->
          :ok = on_accept.(query)
          {:ok, pointer.seq}

        [[seq, _token]] when seq >= pointer.seq ->
          {:error, :stale}

        _ ->
          old =
            query.("SELECT manifest FROM releases WHERE ns=?1 AND name=?2", [ns, pointer.name])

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

          :ok = on_accept.(query)

          previous =
            case old do
              [[hash]] -> hash
              [] -> nil
            end

          :ok =
            Kitsunebi.Updates.published_in(
              query,
              ns,
              pointer.name,
              pointer.seq,
              previous,
              pointer.manifest
            )

          :accepted
      end
    end)
    |> case do
      :accepted ->
        Kitsunebi.Updates.wake()
        {:ok, pointer.seq}

      result ->
        result
    end
  end
end
