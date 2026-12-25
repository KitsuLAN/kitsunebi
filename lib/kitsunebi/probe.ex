# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Probe do
  @moduledoc """
  Проба куска (Ш6д, Р235): раздающий проверяется, а не верится на слово (`left=0` в анонсе — его
  собственное заявление). Пир узла подключается только к нему, скачивает случайный кусок и сверяет
  хеш (`Kitsunebi.Peer.probe/2`); одна проба отвечает, есть ли у человека файл и можно ли до него
  достучаться.

  - Пробуются раздающие файлов, копию которых узел может отпустить (`run/1`, в отдельном процессе):
    при непрерывной раздаче человек проверяется раз в сутки на файл; клиентов у человека несколько — пробуется один.
  - Статистика попыток живёт только в памяти. Для решения об отпуске нужны живые анонсы и пробы из ETS.
  - Рой здоров от стольких разных людей с пройденной пробой за сутки, сколько велит правило
    размещения ядра (`healthy_people/1`, `Kitsunebi.Retention`);
    отправитель в счёте. Без пира узла проб нет — и рой здоровым не считается.
  """

  alias Kitsunebi.{Peer, Torrent, Tracker}

  @doc "Число разных людей с действующей успешной пробой и живой полной раздачей."
  def healthy_people(hash, now \\ System.system_time(:second)) do
    Tracker.checked(hash, now)
    |> Enum.filter(&elem(&1, 1))
    |> MapSet.new(&elem(&1, 0))
    |> MapSet.size()
  end

  def record(hash, peer, ok, now \\ System.system_time(:second)) do
    Tracker.checked_peer(hash, peer, ok, now)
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
    probed = MapSet.new(Tracker.checked(hash, now), &elem(&1, 0))

    named
    |> Enum.map(&elem(&1, 1))
    |> Tracker.peers()
    |> Enum.filter(&(&1.left == 0 and not MapSet.member?(probed, &1.person)))
    |> Enum.uniq_by(& &1.person)
    |> Enum.shuffle()
    |> Enum.count(fn peer ->
      with {:ok, torrent} <- Torrent.bare(hash, names[peer.swarm]),
           {:ok, ok, _reason} <- Peer.probe(torrent, {peer.ip, peer.port}),
           :ok <- record(hash, peer, ok, now) do
        true
      else
        _ -> false
      end
    end)
  end
end
