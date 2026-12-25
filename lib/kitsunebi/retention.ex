# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Retention do
  @moduledoc """
  Удержание копий больших файлов на узле (Ш6г, Р227–Р229). Срок и закрепы ставит ядро
  (`Kitsunebi.Store.hold/3`); узел решает, когда отпустить копию.

  - До срока и с закрепом копия держится всегда — это гарантия.
  - После срока копия отпускается, когда рой здоров: столько разных людей, сколько велит правило
    размещения ядра (Ш6е; у старых файлов — два), непрерывно раздают с момента успешной пробы за последние сутки (Ш6д, Р235,
    `Kitsunebi.Probe`). Без пира узла проб нет — и рой
    здоровым не считается.
  - Узлу нужно место — бюджет (`max_bytes`) превышен или новая загрузка в него не входит: копии после
    срока отпускаются по очереди — сначала со здоровым роем, потом самые старые
    в режиме standard. Режим keep исключает отпуск.
  - Нет ни того, ни другого — копия остаётся: без нужды файл не теряется.

  Отпущенный файл живёт торрентом: объект, ссылки ядра, хеши кусков и трекер остаются, поэтому
  хеши торрента считаются до того, как копия уйдёт. Файл без торрента не отпускается.

  Бюджет — настройка узла (`Kitsunebi.Settings.max_bytes/0`, ставит администратор KitsuLAN из панели,
  Р299), без неё — 90 % диска с данными (Р228). Считаются байты кусков на узле: после отпуска их место
  освобождает компакция.

  Запас диска (`reserve/1`): загрузка принимается, только если после неё на диске останется запас —
  узел делит диск с базой ядра, а Postgres без места под журнал записи встаёт целиком, и чат вместе с
  ним (`docs/REVIEW_db_split.md` § 7 KitsuLAN).
  """

  alias Kitsunebi.{Native, Probe, Recall, Settings, Store, Torrent, Tracker}

  require Logger

  @default_share 0.9
  @gib 1024 * 1024 * 1024

  @doc """
  Сколько байтов кусков может держать узел: настройка узла из панели KitsuLAN; иначе на диске — 90 %
  диска, в S3 (Р345) — `KITSUNEBI_S3_BUDGET_BYTES`, а нет его — без предела.
  """
  def budget do
    case Settings.max_bytes() do
      bytes when is_integer(bytes) and bytes > 0 ->
        bytes

      _ ->
        if Kitsunebi.S3.configured?() do
          Application.get_env(:kitsunebi, :s3_budget_bytes, :infinity)
        else
          case Native.disk_space(data_dir()) do
            {total, _free} -> trunc(total * @default_share)
            nil -> :infinity
          end
        end
    end
  end

  @doc """
  Сколько оставить свободным на диске сверх загрузки, если на диске всего `total` байтов: 5 % диска, не
  меньше 2 ГиБ — место базе ядра и системе; но не больше четверти диска, чтобы маленький диск не закрыл
  загрузки совсем. Настройка `:disk_reserve_bytes` (`KITSUNEBI_DISK_RESERVE_BYTES`) — вместо расчёта.
  """
  @spec reserve(non_neg_integer()) :: non_neg_integer()
  def reserve(total) do
    case Application.get_env(:kitsunebi, :disk_reserve_bytes) do
      bytes when is_integer(bytes) and bytes >= 0 -> bytes
      _ -> total |> div(20) |> max(2 * @gib) |> min(div(total, 4))
    end
  end

  @doc "От скольких людей рой здоров, если правило ядра порога не дало (файлы до Ш6е)."
  defdelegate healthy_seeders(), to: Kitsunebi.Replication, as: :default_seeders

  @doc """
  Проход удержания (раз в час, со сборщиком): копии после срока со здоровым роем — прочь; узел выше
  бюджета — отпускает дальше, пока не войдёт в него. Сколько копий отпущено.
  """
  def run(now \\ System.system_time(:second)) do
    prepare(now)
    {healthy, rest} = now |> candidates() |> Enum.split_with(& &1.healthy)
    released = Enum.count(healthy, &release/1)
    released + free(rest, over_budget(0))
  end

  @doc """
  Место для загрузки `bytes` (Ш6г): `:ok` или `{:error, :no_space}` — даже отпустив все копии после
  срока, узел не уложится в бюджет, или на диске не останется запаса.
  """
  def make_room(bytes) do
    over = over_budget(bytes)

    cond do
      not disk_has?(bytes) ->
        {:error, :no_space}

      over <= 0 ->
        :ok

      true ->
        now = System.system_time(:second)
        prepare(now)
        {healthy, rest} = now |> candidates() |> Enum.split_with(& &1.healthy)
        free(healthy ++ rest, over)
        if over_budget(bytes) <= 0, do: :ok, else: {:error, :no_space}
    end
  end

  @doc """
  Состояние роя файла для клиента: есть ли копия на узле, сколько раздают и качают, ход сбора из роя
  (Ш6д) — `recall` с `progress` или `nil`.
  """
  def swarm_status(ns, hash, info, name \\ nil) do
    recall =
      case Recall.progress(hash) do
        nil -> nil
        job -> Map.take(job, [:progress])
      end

    # Без имени сохраняем контракт старых клиентов. Чтение статуса не создаёт
    # новый торрент и не раскрывает имён или числа пиров других пространств.
    named = Torrent.named_swarms(hash)
    counts = Tracker.counts(Enum.map(named, &elem(&1, 1)), ns)
    status = Map.merge(%{on_node: info.on_node, recall: recall}, counts)

    if is_binary(name) do
      clean = Torrent.clean_name(name)
      exact = for {^clean, swarm} <- named, do: swarm
      Map.put(status, :torrent, Tracker.counts(exact, ns))
    else
      status
    end
  end

  # Хеши торрента — до отпуска: копия без них ушла бы безвозвратно.
  defp prepare(now) do
    for {ns, hash} <- Store.without_torrent(now) do
      case Torrent.hashes(ns, hash) do
        {:ok, _} -> :ok
        other -> Logger.warning("удержание: торрент не посчитан — #{inspect(other)}")
      end
    end
  end

  # Отпускаемые копии с отметкой о здоровье роя; сроки — по возрастанию.
  defp candidates(now) do
    for candidate <- Store.releasable(now) do
      healthy = Probe.healthy_people(candidate.hash, now) >= candidate.healthy_people
      Map.merge(candidate, %{healthy: healthy, now: now})
    end
    |> Enum.reject(&(&1.verified and not &1.healthy))
  end

  # Отпускать по очереди, пока не освободится `over` байтов.
  defp free(candidates, over) do
    candidates
    |> Enum.reduce_while({0, over}, fn candidate, {released, over} ->
      if over <= 0 do
        {:halt, {released, over}}
      else
        before = Store.live_bytes()
        count = if release(candidate), do: released + 1, else: released
        {:cont, {count, over - (before - Store.live_bytes())}}
      end
    end)
    |> elem(0)
  end

  defp release(candidate) do
    reason = if candidate.healthy, do: :healthy, else: :pressure

    case Store.release_copy(candidate.hash, {reason, candidate.now}) do
      :protected ->
        false

      :ok ->
        Logger.info(
          "удержание: копия #{Base.encode16(candidate.hash, case: :lower)} отпущена" <>
            if(candidate.healthy, do: " — рой здоров", else: " — нужно место")
        )

        true
    end
  end

  # На сколько байтов узел выйдет за бюджет, добавив `extra`; не больше нуля — уложится.
  defp over_budget(extra) do
    case budget() do
      :infinity -> 0
      bytes -> Store.live_bytes() + extra - bytes
    end
  end

  defp disk_has?(bytes) do
    case Native.disk_space(data_dir()) do
      {total, free} -> free >= bytes + reserve(total)
      nil -> true
    end
  end

  defp data_dir, do: Application.fetch_env!(:kitsunebi, :data_dir)
end
