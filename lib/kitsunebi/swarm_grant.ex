# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SwarmGrant do
  @moduledoc """
  K10.3. Один объект или один внешний рой. Номер поколения выдаёт издатель.
  Отзыв сохраняется и при смене процесса трекера, и при повторной доставке.
  """
  alias Plug.Crypto.MessageEncryptor
  alias Kitsunebi.{Index, NodeKey, Passport, Tracker}

  def schema do
    [
      "CREATE TABLE IF NOT EXISTS swarm_epochs (ns INTEGER NOT NULL, sub TEXT NOT NULL, epoch INTEGER NOT NULL, PRIMARY KEY(ns,sub)) WITHOUT ROWID",
      "CREATE TABLE IF NOT EXISTS swarm_state (ns INTEGER, sub TEXT, resource TEXT, epoch INTEGER NOT NULL, serial INTEGER NOT NULL, seq INTEGER NOT NULL, blocked INTEGER NOT NULL, PRIMARY KEY(ns,sub,resource)) WITHOUT ROWID",
      "CREATE TABLE IF NOT EXISTS swarm_aliases (ns INTEGER, resource TEXT, hash BLOB, swarm BLOB NOT NULL, PRIMARY KEY(ns,resource,hash)) WITHOUT ROWID",
      "CREATE TABLE IF NOT EXISTS swarm_keys (digest BLOB PRIMARY KEY, expires INTEGER NOT NULL, claims TEXT NOT NULL) WITHOUT ROWID",
      "CREATE INDEX IF NOT EXISTS swarm_keys_exp ON swarm_keys(expires)",
      "CREATE TABLE IF NOT EXISTS swarm_passes (digest BLOB PRIMARY KEY, owner BLOB NOT NULL, resource TEXT NOT NULL, epoch INTEGER NOT NULL, serial INTEGER NOT NULL, claims TEXT NOT NULL) WITHOUT ROWID",
      "CREATE INDEX IF NOT EXISTS swarm_passes_subject ON swarm_passes(owner,resource,epoch,serial)"
    ]
  end

  def verify(token, ns) do
    with {:ok, c} <- load(token, ns), :ok <- active(c), do: {:ok, c}
  end

  defp load(token, ns) do
    if NodeKey.key?(token) do
      case Index.query(
             "SELECT claims FROM swarm_keys WHERE digest=?1 UNION ALL SELECT claims FROM swarm_passes WHERE digest=?1",
             [digest(token)]
           ) do
        [[data]] ->
          case MessageEncryptor.decrypt(
                 data,
                 "kitsunebi.swarm.v2",
                 NodeKey.swarm_secret(token),
                 ""
               ) do
            {:ok, jwt} -> Passport.swarm(jwt, ns, "cas:swarm4")
            :error -> {:error, :invalid}
          end

        [] ->
          {:error, :invalid}
      end
    else
      Passport.swarm(token, ns, "cas:swarm4")
    end
  end

  def active(c), do: access(c, false)

  defp access(c, web) do
    ns = Index.ns_key(c["iss"], c["namespace"])

    case Index.query(
           """
             SELECT 1 FROM swarm_epochs WHERE ns=?1 AND sub=?2 AND epoch>?3
             UNION ALL SELECT 1 FROM swarm_state WHERE ns=?1 AND sub=?2 AND resource=?4
               AND (epoch>?3 OR (epoch=?3 AND (serial>?5 OR (serial=?5 AND blocked=1 AND ?6=1))))
           """,
           [ns, c["sub"], c["epoch"], c["resource"], c["serial"], if(web, do: 1, else: 0)]
         ) do
      [] -> :ok
      _ -> {:error, :forbidden}
    end
  end

  def revoke(token, ns) do
    case Passport.swarm(token, ns, "cas:revoke_swarm") do
      {:ok, c} ->
        key = Index.ns_key(c["iss"], ns)
        :ok = Tracker.revoke(key, c["sub"], c["epoch"])
        confirm(c, key)

      _ ->
        with {:ok, c} <- Passport.swarm(token, ns, "cas:swarm_state") do
          key = Index.ns_key(c["iss"], ns)
          :ok = Tracker.change_access(key, c)
          confirm(c, key)
        end
    end
  end

  # В режиме восстановления проверяем фактически записанное состояние.
  # Более свежую SQLite никогда не откатываем по запросу старого ядра.
  defp confirm(%{"verify" => true} = c, ns) do
    epoch = Index.query("SELECT epoch FROM swarm_epochs WHERE ns=? AND sub=?", [ns, c["sub"]])

    ok =
      epoch == [[c["epoch"]]] and
        (c["action"] == "cas:revoke_swarm" or
           Index.query(
             "SELECT epoch,serial,seq,blocked FROM swarm_state WHERE ns=? AND sub=? AND resource=?",
             [ns, c["sub"], c["resource"]]
           ) ==
             [[c["epoch"], c["serial"], c["seq"], if(c["blocked"], do: 1, else: 0)]])

    if ok, do: :verified, else: {:error, :forbidden}
  end

  defp confirm(_, _), do: :ok

  # Трекер упорядочивает смену доступа с регистрацией пира.
  def change_access(ns, c) do
    Index.query(
      """
        INSERT INTO swarm_state(ns,sub,resource,epoch,serial,seq,blocked) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(ns,sub,resource) DO UPDATE SET epoch=excluded.epoch,serial=excluded.serial,seq=excluded.seq,blocked=excluded.blocked
        WHERE (excluded.epoch,excluded.serial,excluded.seq) > (epoch,serial,seq)
      """,
      [
        ns,
        c["sub"],
        c["resource"],
        c["epoch"],
        c["serial"],
        c["seq"],
        if(c["blocked"], do: 1, else: 0)
      ]
    )

    args = [owner(ns, c["sub"]), c["resource"], c["epoch"], c["serial"]]
    where = "owner=? AND resource=? AND (epoch,serial)<(?,?)"

    Index.query("DELETE FROM swarm_passes WHERE " <> where, args)
  end

  # Маленькая привязка info_hash переживает сборку мусора самого файла.
  def remember(ns, resource, swarm, hashes) do
    for hash <- Enum.uniq(hashes), is_binary(hash) do
      Index.query(
        "INSERT OR IGNORE INTO swarm_aliases(ns,resource,hash,swarm) VALUES(?,?,?,?)",
        [ns, resource, {:blob, binary_part(hash, 0, 20)}, {:blob, swarm}]
      )
    end

    :ok
  end

  def resolve(ns, resource, <<_::160>> = hash) do
    case Index.query("SELECT swarm FROM swarm_aliases WHERE ns=? AND resource=? AND hash=?", [
           ns,
           resource,
           {:blob, hash}
         ]) do
      [[swarm]] ->
        {:ok, swarm}

      [] ->
        :unknown
    end
  end

  def resolve(_, _, _), do: :unknown

  def exchange(token, ns) do
    with {:ok, c} <- Passport.verify_exchange(token, ns) do
      if c["action"] == "cas:swarm4" do
        with :ok <- active(c), do: {:ok, c, key(token, c)}
      else
        with {:ok, k} <- NodeKey.mint(c), do: {:ok, c, k}
      end
    end
  end

  defp owner(ns, sub),
    do: {:blob, NodeKey.swarm_secret(["owner:", Integer.to_string(ns), ":", sub])}

  def forget(ns, sub, epoch) do
    Index.query("DELETE FROM swarm_passes WHERE owner=? AND epoch<?", [owner(ns, sub), epoch])
    Index.query("DELETE FROM swarm_state WHERE ns=? AND sub=? AND epoch<?", [ns, sub, epoch])
  end

  defp digest(key), do: {:blob, :crypto.hash(:sha256, key)}

  # Сохраняем совместимый с клиентом заголовок срока. В базе нет самого адресного ключа.
  def key(token, c) do
    if NodeKey.key?(token) do
      token
    else
      # iat меняется при повторном экспорте. Не объединяем разные области доступа.
      material =
        if c["permanent"] do
          fields = Enum.map(~w(iss namespace sub source epoch resource serial attachment), &c[&1])
          NodeKey.swarm_secret(["grant:", Jason.encode!(fields)])
        else
          token
        end

      <<tail::binary-size(41), _::binary>> = :crypto.hash(:sha384, material)
      expires = Map.get(c, "exp", 0)
      key = Base.url_encode64(<<1, 3, 0, expires::32, tail::binary>>, padding: false)

      encrypted =
        MessageEncryptor.encrypt(token, "kitsunebi.swarm.v2", NodeKey.swarm_secret(key), "")

      if expires == 0 do
        ns = Index.ns_key(c["iss"], c["namespace"])

        Index.query(
          """
            INSERT OR IGNORE INTO swarm_passes(digest,owner,epoch,resource,serial,claims)
            SELECT ?1,?2,?3,?4,?5,?8 WHERE NOT EXISTS (SELECT 1 FROM swarm_epochs WHERE ns=?6 AND sub=?7 AND epoch>?3)
            AND NOT EXISTS (SELECT 1 FROM swarm_state WHERE ns=?6 AND sub=?7 AND resource=?4 AND (epoch,serial)>(?3,?5))
          """,
          [
            digest(key),
            owner(ns, c["sub"]),
            c["epoch"],
            c["resource"],
            c["serial"],
            ns,
            c["sub"],
            encrypted
          ]
        )
      else
        Index.query(
          "INSERT OR IGNORE INTO swarm_keys(digest,expires,claims) VALUES (?,?,?)",
          [digest(key), expires, encrypted]
        )
      end

      key
    end
  end

  # Карточка вложения читает счётчики без выдачи пропуска трекера.
  def status(token, ns, hash, hex) do
    case Passport.verify(token, "cas:download", ns, hash) do
      {:ok, %{"resource" => "blake3:" <> ^hex} = c} -> {:ok, c}
      _ -> file(token, ns, hex, :file)
    end
  end

  def file(token, ns, hex, kind) do
    with {:ok, c} <- load(token, ns), :ok <- access(c, true) do
      allowed =
        case kind do
          :tracked -> c["attachment"] == hex and String.starts_with?(c["resource"], "btih:")
          :file -> c["resource"] == "blake3:" <> hex
        end

      if allowed, do: {:ok, c}, else: {:error, :forbidden}
    end
  end

  def matches?(c, nil, swarm), do: c["resource"] == "btih:" <> Base.encode16(swarm, case: :lower)
  def matches?(c, hash, _), do: c["resource"] == "blake3:" <> Base.encode16(hash, case: :lower)
end
