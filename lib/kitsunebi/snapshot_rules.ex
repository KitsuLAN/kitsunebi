# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotRules do
  @moduledoc """
  Настройки расчёта приватной истории. Пустое имя зарезервировано для
  шаблона пространства. Строка inherit остаётся после сброса правила,
  чтобы старая версия не стала актуальной повторно.
  """
  alias Kitsunebi.{Index, SnapshotPolicy, SnapshotPreview}

  @page 20
  @off %{"mode" => "off"}
  @inherit %{"mode" => "inherit"}

  def get(ns, branch), do: Index.readonly_snapshot(&read(&1, ns, branch))

  @doc false
  def read(q, ns, branch) do
    rows =
      q.(
        "SELECT branch,version,config,paused FROM snapshot_policies WHERE ns=?1 AND branch IN ('',?2)",
        [ns, branch]
      )

    settings =
      Map.new(rows, fn [name, v, json, p] -> {name, {v, Jason.decode!(json), p == 1}} end)

    {parent, default, paused} = Map.get(settings, "", {0, @off, false})

    {version, rule, local} =
      Map.get(settings, branch, {0, if(branch == "", do: @off, else: @inherit), false})

    inherited = rule == @inherit
    effective = if inherited, do: default, else: rule

    # Пауза пространства влияет даже на ветви с собственными правилами.
    tag =
      :crypto.hash(
        :sha256,
        :erlang.term_to_binary({ns, branch, version, if(inherited, do: parent, else: paused)})
      )
      |> Base.url_encode64(padding: false)

    %{
      branch: branch,
      version: version,
      rule: rule,
      effective: effective,
      source: if(inherited or branch == "", do: "default", else: "branch"),
      default_version: if(inherited, do: parent),
      paused: paused or local,
      local_paused: local,
      etag: ~s("#{tag}")
    }
  end

  def change(ns, branch, actor, condition, operation) do
    if valid?(operation, branch) do
      Index.transaction(fn q ->
        current = read(q, ns, branch)

        if condition == current.etag or (condition == :create and current.version == 0) do
          {config, paused} =
            case operation do
              :pause -> {current.rule, true}
              :resume -> {current.rule, false}
              rule -> {rule, current.local_paused}
            end

          q.(
            """
            INSERT INTO snapshot_policies(ns,branch,version,config,paused,updated_by,updated_at)
            VALUES (?1,?2,?3,?4,?5,?6,?7)
            ON CONFLICT(ns,branch) DO UPDATE SET version=excluded.version,config=excluded.config,
            paused=excluded.paused,updated_by=excluded.updated_by,updated_at=excluded.updated_at
            """,
            [
              ns,
              branch,
              current.version + 1,
              Jason.encode!(config),
              if(paused, do: 1, else: 0),
              actor,
              System.system_time(:second)
            ]
          )

          q.(
            "DELETE FROM snapshot_activations WHERE ns=?1 AND (branch=?2 OR (?2='' AND ?3=1))",
            [ns, branch, if(paused, do: 1, else: 0)]
          )

          # Смена шаблона отменяет только наследуемые задания.
          # Пауза пространства останавливает и самостоятельные ветви.
          q.(
            """
            UPDATE snapshot_runs SET status='skipped',reason='rule_changed',finished=?3
            WHERE ns=?1 AND finished IS NULL AND
              (branch=?2 OR (?2='' AND (default_version IS NOT NULL OR ?4=1)))
            """,
            [ns, branch, System.system_time(:second), if(paused, do: 1, else: 0)]
          )

          {:ok, read(q, ns, branch)}
        else
          {:error, :precondition_failed}
        end
      end)
    else
      {:error, :bad_request}
    end
  end

  defp valid?(op, _) when op in [:pause, :resume, @off], do: true
  defp valid?(@inherit = rule, branch), do: branch != "" and map_size(rule) == 1

  defp valid?(%{"mode" => "report", "policy" => policy} = rule, _) when is_map(policy) do
    Map.keys(rule) -- ~w(mode policy schedule guard) == [] and
      not Map.has_key?(policy, "protected") and
      match?({:ok, []}, SnapshotPolicy.plan([], policy, 0)) and
      schedule?(Map.get(rule, "schedule", :unset)) and guard?(Map.get(rule, "guard", :unset))
  end

  defp valid?(_, _), do: false

  defp schedule?(:unset), do: true

  defp schedule?(%{"period" => period, "at_utc" => time, "window_minutes" => window} = s) do
    is_binary(time) and Regex.match?(~r/\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z/, time) and
      window in 1..1440 and
      ((period == "daily" and map_size(s) == 3) or
         (period == "weekly" and map_size(s) == 4 and s["weekday"] in 1..7))
  end

  defp schedule?(_), do: false
  defp guard?(:unset), do: true

  defp guard?(%{"max_remove" => n, "max_percent" => percent} = guard),
    do: map_size(guard) == 2 and n in 1..50_000 and percent in 1..100

  defp guard?(_), do: false

  def preview(ns, branch, cursor) do
    now = System.system_time(:second)

    # Две короткие транзакции на страницу. Обход графов между ними
    # не держит снимок SQLite открытым во время чтения шардов.
    {initial, rules, next} =
      Index.readonly_snapshot(fn q ->
        {names, next} = page(q, ns, branch, cursor)
        {read(q, ns, branch), Enum.map(names, &read(q, ns, &1)), next}
      end)

    results =
      Enum.reduce_while(rules, [], fn rule, acc ->
        name = rule.branch

        case summary(ns, name, rule, branch == "", now) do
          {:ok, row} -> {:cont, [row | acc]}
          error -> {:halt, error}
        end
      end)

    with rows when is_list(rows) <- results do
      unchanged =
        Index.readonly_snapshot(fn q ->
          Enum.all?([initial | rules], fn rule -> read(q, ns, rule.branch).etag == rule.etag end)
        end)

      if unchanged do
        {:ok, Map.merge(initial, %{as_of: now, branches: Enum.reverse(rows), next: next})}
      else
        {:error, :rule_changed}
      end
    end
  end

  defp page(q, ns, "", cursor) do
    names =
      q.(
        """
        SELECT DISTINCT branch FROM snapshot_revisions
        WHERE ns=?1 AND branch>?2 ORDER BY branch LIMIT ?3
        """,
        [ns, cursor, @page + 1]
      )
      |> List.flatten()

    {page, rest} = Enum.split(names, @page)
    {page, if(rest != [], do: List.last(page))}
  end

  defp page(_, _, branch, _), do: {[branch], nil}

  @doc false
  def summary(ns, name, rule, template, now) do
    row = %{branch: name, etag: rule.etag}

    cond do
      template and rule.source == "branch" ->
        {:ok, Map.put(row, :status, "excluded")}

      rule.paused ->
        {:ok, Map.put(row, :status, "paused")}

      rule.effective == @off ->
        {:ok, Map.put(row, :status, "off")}

      true ->
        with {:ok, report} <-
               SnapshotPreview.run(ns, name, rule.effective["policy"], :publisher, now) do
          {:ok, Map.merge(row, totals(rule, report))}
        end
    end
  end

  def totals(rule, report) do
    count = length(report.candidates)
    total = count + length(report.kept)
    guard = rule.effective["guard"]

    review =
      guard != nil and
        (count > guard["max_remove"] or 100 * count > total * guard["max_percent"])

    %{
      status: if(review, do: "review_required", else: "reported"),
      head: report.head,
      revisions: total,
      candidates: count,
      quota_bytes: report.quota_bytes,
      quota_bytes_after_grace: report.quota_bytes_after_grace
    }
  end
end
