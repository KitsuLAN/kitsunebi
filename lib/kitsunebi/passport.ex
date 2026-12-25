# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Passport do
  @moduledoc """
  Паспорт — короткоживущее разрешение на действие с файлами одного неймспейса (контракт
  `docs/contracts/README.md`). JWT, подпись Ed25519 (`alg` — только `EdDSA`).

  - `iss` — `kitsulan:<hex открытого ключа, 64 символа>`; ключ берётся из самого `iss`, а доверяет
    узел только подписантам из своего списка (`trusted_issuers`).
  - `namespace` — имя неймспейса целиком; сверяется с адресом запроса по имени. Неймспейс принадлежит
    подписанту (Р300): ключ хранения — от `iss` и имени (`Kitsunebi.Index.ns_key/2`), поэтому паспорт
    одного инстанса не открывает одноимённый неймспейс другого.
  - `action` — `cas:upload`, `cas:download`, `cas:ref`, `cas:unref` или `cas:swarm4` (отзывной пропуск
    одного объекта или внешнего роя, К10.3); `resource` —
    `*` или `blake3:<hex>`; `max_bytes` — предел загрузки. `cas:preview` — превью ссылок (Ш6в), только
    ядру. `cas:copy` — ссылка ядра на файл (`blake3:<hex>`) из другого своего неймспейса, его имя — в
    `from` (пересылка, Р351): проверяет маршрут. `cas:track` — ссылка ядра на чужой торрент в рое
    неймспейса (`btih:<hex>` — хеш анонса, 20 байтов; Р357).
  - `ns:public` — сделать неймспейс публичным или снова закрытым (Р307 KitsuLAN): его файлы читаются
    без паспорта. Только подписанту неймспейса, без файла.
  - Без неймспейса и файла: расход издателя (`node:usage`), статистика наблюдателей
    и администраторов (`node:stats`), настройки администраторов (`node:settings`).
  - `iat` и `exp` обязательны; часы сверяются с допуском. Срок проверяется только в начале запроса:
    большая загрузка может длиться дольше паспорта.
  """

  @leeway 30

  @type claims :: %{required(String.t()) => term()}

  @doc """
  Проверить паспорт для действия `action` над неймспейсом `namespace` и файлом `hash` (32 байта или
  `nil`). Ошибки: `:invalid` (подпись, формат, подписант), `:expired`, `:forbidden` (не то действие,
  неймспейс или файл).
  """
  def verify(token, action, namespace, hash, now \\ System.system_time(:second))

  def verify(token, action, namespace, hash, now) when is_binary(token) do
    with {:ok, claims} <- signed(token, "JWT"),
         :ok <- check_time(claims, now) do
      scope(claims, action, namespace, hash)
    end
  end

  def verify(_token, _action, _namespace, _hash, _now), do: {:error, :invalid}

  @doc "Паспорта снимков принимаются только в заголовке. Ветвь обязательна, включая явное *."
  def snapshot(token, action, ns, branch) do
    with {:ok, claims} <- signed(token, "JWT"),
         :ok <- check_time(claims, System.system_time(:second)),
         :ok <- snapshot_scope(claims, action, ns),
         true <- branch == nil or claims["branch"] in ["*", branch] do
      {:ok, claims}
    else
      false -> {:error, :forbidden}
      error -> error
    end
  end

  defp snapshot_scope(claims, action, ns) do
    branch = claims["branch"]
    author = claims["sub"]

    if claims["action"] == action and claims["namespace"] == ns and
         (branch == "*" or Kitsunebi.Snapshots.valid?(branch)) and
         ((action in ["snapshot:read", "snapshot:preview", "retention:read"] and
             is_nil(claims["resource"])) or
            (action in ["snapshot:pin", "snapshot:prune", "retention:apply"] and branch != "*" and
               is_binary(claims["resource"])) or
            (action == "snapshot:write" and is_binary(author) and byte_size(author) in 1..128 and
               String.trim(author) != "")) do
      :ok
    else
      {:error, :forbidden}
    end
  end

  @doc "Обычное чтение или адрес из истории разрешённой ветви. Без обмена на короткий ключ."
  def download_header(token, ns, hash, q \\ &Kitsunebi.Index.query/2) do
    with {:ok, claims} <- download_grant(token, ns) do
      download_object(claims, ns, hash, q)
    end
  end

  @doc "Проверка паспорта чтения в начале запроса. Для каждого адреса обязателен download_object/3."
  def download_grant(token, ns) do
    with {:ok, claims} <- signed(token, "JWT"),
         :ok <- check_time(claims, System.system_time(:second)) do
      cond do
        claims["action"] == "snapshot:read" ->
          with :ok <- snapshot_scope(claims, "snapshot:read", ns), do: {:ok, claims}

        claims["action"] == "cas:download" and claims["namespace"] == ns and
            (claims["resource"] == "*" or file_resource?(claims["resource"])) ->
          {:ok, claims}

        true ->
          {:error, :forbidden}
      end
    end
  end

  def download_object(claims, ns, hash, q \\ &Kitsunebi.Index.query/2)

  def download_object(%{"action" => "snapshot:read", "namespace" => ns} = claims, ns, hash, q) do
    key = Kitsunebi.Index.ns_key(claims["iss"], ns)

    if Kitsunebi.Snapshots.contains?(key, claims["branch"], hash, q),
      do: {:ok, claims},
      else: {:error, :forbidden}
  end

  def download_object(claims, ns, hash, _q), do: scope(claims, "cas:download", ns, hash)

  @doc """
  Паспорт на обмен для короткого ключа узла (Р366 KitsuLAN, `Kitsunebi.NodeKey`): подпись, срок и
  неймспейс — как у `verify/5`; действие — то, что ходит в адресах: скачивание или пропуск в рой,
  файл — `*` или `blake3:<hex>`. Ошибки — как у `verify/5`.
  """
  def verify_exchange(token, namespace, now \\ System.system_time(:second))

  def verify_exchange(token, namespace, now) when is_binary(token) do
    with {:ok, claims} <- signed(token, "JWT"),
         :ok <- check_exchange_time(claims, now) do
      action = claims["action"]

      cond do
        action == "cas:swarm4" ->
          swarm_scope(claims, namespace, action, now)

        action == "cas:download" and claims["namespace"] == namespace and
            (claims["resource"] == "*" or file_resource?(claims["resource"])) ->
          {:ok, claims}

        true ->
          {:error, :forbidden}
      end
    end
  end

  def verify_exchange(_token, _namespace, _now), do: {:error, :invalid}

  def swarm(token, namespace, action) do
    now = System.system_time(:second)

    with {:ok, c} <- signed(token, "JWT"),
         :ok <- check_exchange_time(c, now),
         do: swarm_scope(c, namespace, action, now)
  end

  # Бессрочность должна быть явно подписана. Другие операции всегда требуют exp.
  defp check_exchange_time(
         %{"action" => "cas:swarm4", "permanent" => true, "iat" => iat} = c,
         now
       )
       when not is_map_key(c, "exp") and is_integer(iat) and iat >= 0 and iat <= now + @leeway,
       do: :ok

  defp check_exchange_time(c, now) do
    if Map.has_key?(c, "permanent"), do: {:error, :invalid}, else: check_time(c, now)
  end

  defp swarm_scope(c, ns, action, now) do
    lifetime =
      if action in ["cas:revoke_swarm", "cas:swarm_state"], do: 2_592_000, else: 0xFFFFFFFF

    valid =
      pseudonym?(c["sub"]) and
        is_integer(c["epoch"]) and c["epoch"] in 0..9_223_372_036_854_775_807 and
        (c["permanent"] == true or
           (c["exp"] in 1..0xFFFFFFFF and c["exp"] > now and (c["exp"] - c["iat"]) in 1..lifetime))

    scoped =
      action == "cas:revoke_swarm" or
        (c["serial"] in 1..9_223_372_036_854_775_807 and
           ((action == "cas:swarm4" and pseudonym?(c["source"])) or
              (action == "cas:swarm_state" and is_boolean(c["blocked"]) and
                 c["seq"] in 1..9_223_372_036_854_775_807)))

    if scoped and valid and c["namespace"] == ns and c["action"] == action and
         (action == "cas:revoke_swarm" or file_resource?(c["resource"]) or
            (is_binary(c["resource"]) and Regex.match?(~r/\Abtih:[a-f0-9]{40}\z/, c["resource"]))) do
      {:ok, c}
    else
      {:error, :forbidden}
    end
  end

  defp pseudonym?(s),
    do: is_binary(s) and byte_size(s) == 43 and Regex.match?(~r/\A[A-Za-z0-9_-]{43}\z/, s)

  defp file_resource?("blake3:" <> hex),
    do: match?({:ok, <<_::256>>}, Base.decode16(hex, case: :lower))

  defp file_resource?(_), do: false

  @doc """
  Проверить полномочия подписанта для маршрута узла. Старый паспорт `node:stats`
  принимается для расхода собственных пространств издателя (Р299).
  """
  def verify_node(token, action, now \\ System.system_time(:second))

  def verify_node(token, action, now)
      when is_binary(token) and action in ["node:usage", "node:stats", "node:settings"] do
    publishers = trusted_issuers()
    admins = role_issuers(:admin_issuers, :admin_issuers_file)
    observers = role_issuers(:stats_issuers, :stats_issuers_file)

    allowed =
      case action do
        "node:usage" -> publishers
        "node:stats" -> admins ++ observers
        "node:settings" -> admins
      end

    with {:ok, claims} <- signed(token, "JWT", publishers ++ admins ++ observers),
         :ok <- check_time(claims, now) do
      matches =
        claims["action"] == action or
          (action == "node:usage" and claims["action"] == "node:stats")

      if matches and claims["iss"] in allowed and claims["namespace"] in [nil, ""] and
           claims["resource"] in [nil, ""],
         do: {:ok, claims},
         else: {:error, :forbidden}
    end
  end

  def verify_node(_token, _action, _now), do: {:error, :invalid}

  @doc "Паспорт администратора для plan/apply одной ветви и версии политики."
  def verify_retention(token, issuer, ns, branch) do
    admins = role_issuers(:admin_issuers, :admin_issuers_file)
    now = System.system_time(:second)

    with {:ok, claims} <- signed(token, "JWT", admins),
         :ok <- check_time(claims, now),
         true <- claims["exp"] > now,
         %{
           "action" => "node:retention",
           "publisher" => ^issuer,
           "namespace" => ^ns,
           "branch" => ^branch,
           "etag" => tag
         }
         when is_binary(tag) and tag != "" <- claims do
      {:ok, claims}
    else
      _ -> {:error, :forbidden}
    end
  end

  # На редких запросах панели читаем списки заново, чтобы отзыв действовал
  # даже при двух заменах файла в одну секунду.
  def administrator?(issuer), do: issuer in role_issuers(:admin_issuers, :admin_issuers_file)

  defp role_issuers(key, file_key) do
    configured = Application.get_env(:kitsunebi, key, [])

    with path when is_binary(path) <- Application.get_env(:kitsunebi, file_key),
         {:ok, data} <- File.read(path) do
      configured ++ String.split(data, ~r/\s+/, trim: true)
    else
      _ -> configured
    end
  end

  @doc "Подписать паспорт ключом `private` (32 байта) — для тестов и инструментов."
  def sign(claims, private), do: sign(claims, private, "JWT")

  @doc "Подписать поля документа v1. Тип задаёт издатель, поля проверяет получатель."
  def sign(claims, private, typ) when typ in ["JWT", "kitsunebi-release", "kitsunebi-sources"] do
    header = encode(%{"alg" => "EdDSA", "typ" => typ})
    payload = encode(claims)
    input = header <> "." <> payload
    signature = :crypto.sign(:eddsa, :none, input, [private, :ed25519])
    input <> "." <> Base.url_encode64(signature, padding: false)
  end

  @doc "`iss` для открытого ключа."
  def issuer(public), do: "kitsulan:" <> Base.encode16(public, case: :lower)

  @doc """
  Проверить подпись JWS подписанта из `issuers` (по умолчанию — доверенных) с заголовком `typ` и
  вернуть поля. Общее у паспорта (`JWT`), указателя релиза (`kitsunebi-release`) и списка источников
  (`kitsunebi-sources`, `Kitsunebi.Release`): по `typ` одно не выдать за другое. Ошибка —
  `{:error, :invalid}`.
  """
  def signed(token, typ, issuers \\ trusted_issuers())

  def signed(token, typ, issuers) when is_binary(token) do
    with [header64, payload64, signature64] <- String.split(token, "."),
         {:ok, header} <- json(header64),
         %{"alg" => "EdDSA", "typ" => ^typ} <- header,
         {:ok, claims} <- json(payload64),
         {:ok, signature} <- Base.url_decode64(signature64, padding: false),
         {:ok, public} <- trusted_key(claims["iss"], issuers),
         true <-
           :crypto.verify(:eddsa, :none, header64 <> "." <> payload64, signature, [
             public,
             :ed25519
           ]) do
      {:ok, claims}
    else
      _ -> {:error, :invalid}
    end
  end

  def signed(_token, _typ, _issuers), do: {:error, :invalid}

  defp json(part) do
    with {:ok, raw} <- Base.url_decode64(part, padding: false),
         {:ok, %{} = map} <- Jason.decode(raw) do
      {:ok, map}
    else
      _ -> :error
    end
  end

  defp trusted_key("kitsulan:" <> hex = issuer, issuers) do
    with true <- issuer in issuers,
         {:ok, public} when byte_size(public) == 32 <- Base.decode16(hex, case: :lower) do
      {:ok, public}
    else
      _ -> :error
    end
  end

  defp trusted_key(_issuer, _issuers), do: :error

  defp check_time(%{"exp" => exp, "iat" => iat}, now) when is_integer(exp) and is_integer(iat) do
    cond do
      iat > now + @leeway -> {:error, :invalid}
      exp < now - @leeway -> {:error, :expired}
      true -> :ok
    end
  end

  defp check_time(_, _), do: {:error, :invalid}

  @doc """
  Разрешают ли поля паспорта (или ключа узла, `Kitsunebi.NodeKey`) действие `action` над неймспейсом
  `namespace` и файлом `hash`: `{:ok, claims}` или `{:error, :forbidden}`.
  """
  def scope(claims, action, namespace, hash) do
    if granted?(claims["action"], action) and claims["namespace"] == namespace and
         resource?(claims["resource"], action, hash) do
      {:ok, claims}
    else
      {:error, :forbidden}
    end
  end

  # Загрузка — без файла: хеш станет известен после неё. Скачивание — весь неймспейс или один файл.
  # Ссылки — только на свой файл.
  # Пропуск в рой (Ш6б, Р216) открывает и скачивание: веб-сид торрента — та же отдача файла.
  defp granted?("cas:swarm", _), do: false
  defp granted?(given, wanted), do: given == wanted

  defp resource?(resource, "cas:upload", _hash), do: resource in [nil, ""]
  defp resource?(resource, "ns:public", _hash), do: resource in [nil, ""]
  defp resource?("*", "cas:preview", _hash), do: true
  defp resource?("*", "cas:download", _hash), do: true

  # Чужой торрент (Р357): хеш анонса — 20 байтов, hex.
  defp resource?("btih:" <> hex, "cas:track", hash) when is_binary(hash),
    do: hex == Base.encode16(hash, case: :lower)

  defp resource?("blake3:" <> hex, _action, hash) when is_binary(hash),
    do: hex == Base.encode16(hash, case: :lower)

  defp resource?(_, _, _), do: false

  defp encode(map), do: map |> Jason.encode!() |> Base.url_encode64(padding: false)

  @doc """
  Подписанты — из настроек и из файла (`trusted_issuers_file`, по строке на подписанта): ядро
  KitsuLAN пишет туда свой `iss` при запуске, файл перечитывается, когда меняется.
  """
  def trusted_issuers do
    configured = Application.get_env(:kitsunebi, :trusted_issuers, [])

    case Application.get_env(:kitsunebi, :trusted_issuers_file) do
      nil -> configured
      path -> configured ++ issuers_from(path)
    end
  end

  defp issuers_from(path) do
    case File.stat(path, time: :posix) do
      {:ok, %{mtime: mtime}} ->
        case :persistent_term.get({__MODULE__, path}, nil) do
          {^mtime, issuers} ->
            issuers

          _ ->
            issuers = path |> File.read!() |> String.split(~r/\s+/, trim: true)
            :persistent_term.put({__MODULE__, path}, {mtime, issuers})
            issuers
        end

      {:error, _} ->
        []
    end
  end
end
