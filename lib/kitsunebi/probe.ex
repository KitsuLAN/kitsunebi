# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Probe do
  @moduledoc """
  Проба куска (Ш6д, Р235): раздающий проверяется, а не верится на слово (`left=0` в анонсе — его
  собственное заявление). Пир узла подключается только к нему, скачивает случайный кусок и сверяет
  хеш (`Kitsunebi.Peer.probe/2`); одна проба отвечает, есть ли у человека файл и можно ли до него
  достучаться.

  - Пробуются раздающие файлов, копию которых узел может отпустить (`run/1`, со сборщиком раз в час):
    человек — не чаще раза в сутки на файл; клиентов у человека несколько — пробуется один.
  - Итог — в индексе (`probes`): файл, человек (`sub` пропуска), когда, прошла ли.
  - Рой здоров от стольких разных людей с пройденной пробой за сутки, сколько велит правило
    размещения ядра (`healthy_people/1`, `Kitsunebi.Retention`);
    отправитель в счёте. Без пира узла проб нет — и рой здоровым не считается.
  """

  alias Kitsunebi.{Index, Peer, Torrent, Tracker}

  require Logger

  @valid 86_400

  @doc "Сколько разных людей прошли пробу файла за последние сутки."
  def healthy_people(hash, now \\ System.system_time(:second), q \\ &Index.query/2) do
    [[count]] =
      q.(
        "SELECT COUNT(*) FROM probes WHERE hash = ?1 AND ok = 1 AND at > ?2",
        [{:blob, hash}, now - @valid]
      )

    count
  end

  @doc "Записать итог пробы."
  def record(hash, person, ok, now \\ System.system_time(:second)) do
    Index.query(
      "INSERT OR REPLACE INTO probes (hash, person, at, ok) VALUES (?1, ?2, ?3, ?4)",
      [{:blob, hash}, person, now, if(ok, do: 1, else: 0)]
    )

    :ok
  end

  @doc """
  Пробы раздающих файлов `hashes`: по каждому человеку, у кого нет пробы за сутки, — один клиент.
  Без пира узла — ничего. Сколько проб сделано.
  """
  def run(hashes, now \\ System.system_time(:second)) do
    if Peer.configured?() do
      hashes |> Enum.map(&probe_file(&1, now)) |> Enum.sum()
    else
      0
    end
  end

  defp probe_file(hash, now) do
    named = Torrent.named_swarms(hash)
    names = Map.new(named, fn {name, swarm} -> {swarm, name} end)
    probed = recent(hash, now)

    named
    |> Enum.map(&elem(&1, 1))
    |> Tracker.peers()
    |> Enum.map(fn
      %{person: {issuer, sub}} = p -> %{p | person: Jason.encode!([issuer, sub])}
      p -> p
    end)
    |> Enum.filter(&(&1.left == 0 and not MapSet.member?(probed, &1.person)))
    |> Enum.uniq_by(& &1.person)
    |> Enum.count(fn peer ->
      with {:ok, torrent} <- Torrent.bare(hash, names[peer.swarm]),
           {:ok, ok, reason} <- Peer.probe(torrent, {peer.ip, peer.port}) do
        record(hash, peer.person, ok, now)
        unless ok, do: Logger.info("проба: #{Base.encode16(hash, case: :lower)} — #{reason}")
        true
      else
        _ -> false
      end
    end)
  end

  # Кого уже пробовали за сутки — удачно или нет: неудачного не мучить каждый час.
  defp recent(hash, now) do
    Index.query("SELECT person FROM probes WHERE hash = ?1 AND at > ?2", [
      {:blob, hash},
      now - @valid
    ])
    |> MapSet.new(fn [person] -> person end)
  end
end
