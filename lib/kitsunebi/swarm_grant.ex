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
      "CREATE TABLE IF NOT EXISTS swarm_keys (digest BLOB PRIMARY KEY, expires INTEGER NOT NULL, claims TEXT NOT NULL) WITHOUT ROWID",
      "CREATE INDEX IF NOT EXISTS swarm_keys_exp ON swarm_keys(expires)",
      "CREATE TABLE IF NOT EXISTS swarm_permanent (digest BLOB PRIMARY KEY, owner BLOB NOT NULL, epoch INTEGER NOT NULL, claims TEXT NOT NULL) WITHOUT ROWID",
      "CREATE INDEX IF NOT EXISTS swarm_permanent_owner ON swarm_permanent(owner,epoch)"
    ]
  end

  def verify(token, ns) do
    with {:ok, c} <- load(token, ns), :ok <- active(c), do: {:ok, c}
  end

  defp load(token, ns) do
    if NodeKey.key?(token) do
      case Index.query(
             "SELECT claims FROM swarm_keys WHERE digest=?1 UNION ALL SELECT claims FROM swarm_permanent WHERE digest=?1",
             [digest(token)]
           ) do
        [[data]] ->
          case MessageEncryptor.decrypt(
                 data,
                 "kitsunebi.swarm.v2",
                 NodeKey.swarm_secret(token),
                 ""
               ) do
            {:ok, jwt} -> Passport.swarm(jwt, ns, "cas:swarm2")
            :error -> {:error, :invalid}
          end

        [] ->
          {:error, :invalid}
      end
    else
      Passport.swarm(token, ns, "cas:swarm2")
    end
  end

  def active(c) do
    ns = Index.ns_key(c["iss"], c["namespace"])

    case Index.query("SELECT epoch FROM swarm_epochs WHERE ns=? AND sub=?", [ns, c["sub"]]) do
      [] -> :ok
      [[epoch]] -> if c["epoch"] >= epoch, do: :ok, else: {:error, :forbidden}
    end
  end

  def revoke(token, ns) do
    with {:ok, c} <- Passport.swarm(token, ns, "cas:revoke_swarm") do
      Tracker.revoke(Index.ns_key(c["iss"], ns), c["sub"], c["epoch"])
    end
  end

  def exchange(token, ns) do
    with {:ok, c} <- Passport.verify_exchange(token, ns) do
      if c["action"] == "cas:swarm2" do
        with :ok <- active(c), do: {:ok, c, key(token, c)}
      else
        with {:ok, k} <- NodeKey.mint(c), do: {:ok, c, k}
      end
    end
  end

  defp owner(ns, sub),
    do: {:blob, NodeKey.swarm_secret(["owner:", Integer.to_string(ns), ":", sub])}

  def forget(ns, sub, epoch) do
    Index.query("DELETE FROM swarm_permanent WHERE owner=? AND epoch<?", [owner(ns, sub), epoch])
  end

  defp digest(key), do: {:blob, :crypto.hash(:sha256, key)}

  # Сохраняем совместимый с клиентом заголовок срока. В базе нет самого адресного ключа.
  def key(token, c) do
    if NodeKey.key?(token) do
      token
    else
      <<tail::binary-size(41), _::binary>> = :crypto.hash(:sha384, token)
      expires = Map.get(c, "exp", 0)
      key = Base.url_encode64(<<1, 3, 0, expires::32, tail::binary>>, padding: false)

      encrypted =
        MessageEncryptor.encrypt(token, "kitsunebi.swarm.v2", NodeKey.swarm_secret(key), "")

      if expires == 0 do
        ns = Index.ns_key(c["iss"], c["namespace"])

        # Не оставляем бессрочную запись при гонке с отзывом.
        Index.query(
          "INSERT OR IGNORE INTO swarm_permanent(digest,owner,epoch,claims) SELECT ?1,?2,?3,?4 WHERE NOT EXISTS (SELECT 1 FROM swarm_epochs WHERE ns=?5 AND sub=?6 AND epoch>?3)",
          [digest(key), owner(ns, c["sub"]), c["epoch"], encrypted, ns, c["sub"]]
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
    with {:ok, c} <- verify(token, ns) do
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
