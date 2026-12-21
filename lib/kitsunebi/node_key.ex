# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.NodeKey do
  @moduledoc """
  Короткий ключ узла (Р366 KitsuLAN) — паспорт, обменянный на 64 символа для адресов: `?key=` у
  скачивания и торрентов, `/swarm/{ключ}/…` у трекера и веб-сида. Паспорт в адресе — сотни символов,
  постквантовый будет больше килобайта; ключ проверяется HMAC, а не подписью — тяжёлая подпись
  проверяется раз при обмене (`POST /v1/ns/{неймспейс}/key`).

  Ключ — base64url 48 байт:

  | Байты | Что |
  |---|---|
  | 0 | версия, 1 |
  | 1 | действие: 1 — `cas:download`. Старый код 2 отклоняется. Код 3 обрабатывает SwarmGrant |
  | 2 | файл: 0 — весь неймспейс (`*`), 1 — файл из адреса (`blake3:<hex>`) |
  | 3–6 | `exp` паспорта, секунды, u32 big-endian |
  | 7 | человек (`sub`): 0 — нет, 1 — `guest`, 2 — `core`, 3 — id |
  | 8–15 | id человека, u64 big-endian (иначе нули) |
  | 16–47 | HMAC-SHA256 секрета узла над меткой, `iss`, неймспейсом, байтами 0–15 и файлом |

  Неймспейс и файл в ключ не входят: они в адресе, и HMAC их проверяет. Подписанта узел подбирает
  из доверенных (`Kitsunebi.Passport.trusted_issuers/0`): их немного. Подписанта убрали из списка —
  его ключи не проходят, как и паспорта.

  Секрет — 32 байта в файле `node_key` каталога данных (0600), создаётся при первом старте. Узел
  потерял каталог — выданные ключи не проходят: клиент меняет паспорт на ключ снова.
  """

  alias Kitsunebi.Passport

  @file_name "node_key"
  @secret {__MODULE__, :secret}
  @version 1
  @label "kitsunebi node key v1"
  @leeway 30
  @key_chars 64

  @doc "Загрузить секрет или создать новый. Вызывается при старте."
  @spec load!(Path.t()) :: :ok
  def load!(data_dir) do
    path = Path.join(data_dir, @file_name)

    case read_or_create!(path) do
      <<secret::binary-size(32)>> ->
        :persistent_term.put(@secret, secret)

      other ->
        raise "#{path}: ожидалось 32 байта секрета ключей узла, найдено #{byte_size(other)}"
    end
  end

  # Новый файл ставится на место жёсткой ссылкой: существующий она не перезаписывает.
  defp read_or_create!(path) do
    case File.read(path) do
      {:ok, existing} ->
        existing

      {:error, :enoent} ->
        File.mkdir_p!(Path.dirname(path))
        tmp = "#{path}.#{System.unique_integer([:positive])}.tmp"
        secret = :crypto.strong_rand_bytes(32)
        File.write!(tmp, secret)
        File.chmod!(tmp, 0o600)

        try do
          case :file.make_link(tmp, path) do
            :ok -> secret
            {:error, :eexist} -> File.read!(path)
            {:error, reason} -> raise File.Error, reason: reason, action: "link", path: path
          end
        after
          File.rm(tmp)
        end

      {:error, reason} ->
        raise File.Error, reason: reason, action: "read", path: path
    end
  end

  @doc "Похоже ли на ключ (а не на паспорт — у JWT есть точки)."
  @spec key?(term()) :: boolean()
  def key?(token),
    do: is_binary(token) and byte_size(token) == @key_chars and not String.contains?(token, ".")

  @doc """
  Ключ по полям проверенного паспорта (`Passport.verify_exchange/3` или уже проверенного запроса).
  `{:error, :unsupported}` — действие не для адресов, `sub` не id, не `guest` и не `core`, срок за
  пределами u32.
  """
  @spec mint(map()) :: {:ok, String.t()} | {:error, :unsupported}
  def mint(claims) do
    with {:ok, code} <- action_code(claims["action"]),
         {:ok, scope, file} <- scope(claims["resource"]),
         {:ok, tag, id} <- person(claims["sub"]),
         exp when is_integer(exp) and exp in 0..0xFFFFFFFF <- claims["exp"],
         iss when is_binary(iss) <- claims["iss"],
         ns when is_binary(ns) <- claims["namespace"] do
      head = <<@version, code, scope, exp::32, tag, id::64>>
      {:ok, Base.url_encode64(head <> mac(iss, ns, head, file), padding: false)}
    else
      _ -> {:error, :unsupported}
    end
  end

  @doc """
  Проверить ключ для действия `action` над неймспейсом `namespace` и файлом `hash` (32 байта или
  `nil`) — как `Passport.verify/5`. Ответ — поля паспорта, из которого ключ выдан. Ошибки:
  `:invalid`, `:key_expired`, `:forbidden`.
  """
  @spec verify(String.t(), String.t(), String.t(), binary() | nil, integer()) ::
          {:ok, map()} | {:error, :invalid | :key_expired | :forbidden}
  def verify(token, action, namespace, hash, now \\ System.system_time(:second)) do
    with true <- key?(token),
         {:ok, <<head::binary-size(16), given::binary-size(32)>>} <-
           Base.url_decode64(token, padding: false),
         <<@version, code, scope, exp::32, tag, id::64>> <- head,
         {:ok, key_action} <- action_name(code),
         {:ok, resource, file} <- resource(scope, hash),
         {:ok, sub} <- sub(tag, id),
         {:ok, iss} <- issuer(namespace, head, file, given) do
      claims = %{
        "iss" => iss,
        "sub" => sub,
        "namespace" => namespace,
        "action" => key_action,
        "resource" => resource,
        "exp" => exp
      }

      if exp < now - @leeway,
        do: {:error, :key_expired},
        else: Passport.scope(claims, action, namespace, hash)
    else
      _ -> {:error, :invalid}
    end
  end

  defp issuer(namespace, head, file, given) do
    Enum.find_value(Passport.trusted_issuers(), :error, fn iss ->
      if :crypto.hash_equals(mac(iss, namespace, head, file), given), do: {:ok, iss}
    end)
  end

  defp mac(iss, namespace, head, file) do
    :crypto.mac(:hmac, :sha256, :persistent_term.get(@secret), [
      @label,
      <<byte_size(iss)::16>>,
      iss,
      <<byte_size(namespace)::16>>,
      namespace,
      head,
      file
    ])
  end

  # Привязка шифротекста к секрету этого узла и предъявленному ключу роя.
  def swarm_secret(key),
    do: :crypto.mac(:hmac, :sha256, :persistent_term.get(@secret), ["kitsunebi.swarm.v2", key])

  defp action_code("cas:download"), do: {:ok, 1}
  defp action_code(_), do: :error

  defp action_name(1), do: {:ok, "cas:download"}
  defp action_name(_), do: :error

  defp scope("*"), do: {:ok, 0, ""}

  defp scope("blake3:" <> hex) do
    case Base.decode16(hex, case: :lower) do
      {:ok, file} when byte_size(file) == 32 -> {:ok, 1, file}
      _ -> :error
    end
  end

  defp scope(_), do: :error

  defp resource(0, _hash), do: {:ok, "*", ""}

  defp resource(1, hash) when is_binary(hash),
    do: {:ok, "blake3:" <> Base.encode16(hash, case: :lower), hash}

  defp resource(_, _), do: :error

  defp person(nil), do: {:ok, 0, 0}
  defp person("guest"), do: {:ok, 1, 0}
  defp person("core"), do: {:ok, 2, 0}

  defp person(sub) when is_binary(sub) do
    case Integer.parse(sub) do
      {id, ""} when id in 0..0xFFFFFFFFFFFFFFFF ->
        if Integer.to_string(id) == sub, do: {:ok, 3, id}, else: :error

      _ ->
        :error
    end
  end

  defp person(_), do: :error

  defp sub(0, 0), do: {:ok, nil}
  defp sub(1, 0), do: {:ok, "guest"}
  defp sub(2, 0), do: {:ok, "core"}
  defp sub(3, id), do: {:ok, Integer.to_string(id)}
  defp sub(_, _), do: :error

  @doc false
  def snapshot_receipt(<<secret::binary-size(32)>>, ns, branch, history) do
    data =
      :erlang.term_to_binary({:kitsunebi_snapshot_restore_v1, ns, branch, history}, [
        :deterministic
      ])

    :crypto.mac(:hmac, :sha256, secret, data) |> Base.encode16(case: :lower)
  end

  def snapshot_verified?(ns, branch, history, receipt) do
    expected = snapshot_receipt(:persistent_term.get(@secret), ns, branch, history)
    :crypto.hash_equals(expected, receipt)
  end

  @doc false
  def trial_mac(<<secret::binary-size(32)>>, ns, branch, fields) do
    data =
      :erlang.term_to_binary({:kitsunebi_snapshot_trial_v1, ns, branch, fields}, [:deterministic])

    :crypto.mac(:hmac, :sha256, secret, data) |> Base.url_encode64(padding: false)
  end

  def valid_trial?(ns, branch, fields, mac) when is_binary(mac) and byte_size(mac) == 43 do
    :crypto.hash_equals(trial_mac(:persistent_term.get(@secret), ns, branch, fields), mac)
  end

  def valid_trial?(_, _, _, _), do: false
end
