# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Archive do
  @moduledoc """
  Вспомогательные операции внешней службы Restic. Вызываются через
  release eval без старта сервера, миграций и фоновых задач.
  """
  alias Exqlite.Sqlite3
  alias Kitsunebi.{Index, Recovery, S3, Shards, Snapshots}

  def stage!(source, dest) do
    File.mkdir!(Path.join(dest, "shards"))
    if S3.configured?(), do: {:ok, _} = Application.ensure_all_started(:req)

    query(dest, "SELECT id,length,sealed FROM shards WHERE retired_at IS NULL AND length>0", [])
    |> Enum.each(fn [id, bytes, sealed] ->
      path = Shards.path(source, id)
      target = Shards.path(dest, id)

      File.open!(target, [:write, :binary, :raw, :exclusive], fn out ->
        case File.lstat(path) do
          {:ok, %{type: :regular, size: size}} when size >= bytes ->
            File.open!(path, [:read, :raw, :binary], fn io ->
              copy(out, bytes, fn offset, n -> :file.pread(io, offset, n) end)
            end)

          {:error, :enoent} when sealed == 1 ->
            true = S3.configured?()
            copy(out, bytes, fn offset, n -> S3.get_range(S3.shard_key(id), offset, n) end)

          _ ->
            raise "invalid source shard"
        end
      end)
    end)
  end

  defp copy(out, bytes, read) do
    for offset <- 0..(bytes - 1)//4_194_304 do
      n = min(4_194_304, bytes - offset)
      {:ok, part} = read.(offset, n)
      ^n = byte_size(part)
      :ok = :file.write(out, part)
    end

    :ok
  end

  def verify!(dir, targets, archive, created) do
    stats = Recovery.verify!(dir)

    receipts =
      Map.new(targets, fn {name,
                           %{"issuer" => issuer, "namespace" => namespace, "branch" => branch} =
                             target} ->
        true = map_size(target) == 3 and Regex.match?(~r/\A[A-Za-z0-9._-]{1,64}\z/, name)

        true =
          Regex.match?(~r/\Akitsulan:[a-f0-9]{64}\z/, issuer) and byte_size(namespace) in 1..256 and
            Snapshots.valid?(branch)

        ns = Index.ns_key(issuer, namespace)

        job =
          query(
            dir,
            """
            SELECT id FROM snapshot_runs WHERE ns=?1 AND branch=?2 AND window<=?3 AND deadline>?4
            AND status IN ('reported','no_changes','review_required') ORDER BY window DESC LIMIT 1
            """,
            [ns, branch, created, System.system_time(:second)]
          )

        receipt =
          case job do
            [] ->
              Recovery.snapshot_receipt!(dir, issuer, namespace, branch)
              nil

            [[id]] ->
              Recovery.snapshot_trial_receipt!(
                dir,
                issuer,
                namespace,
                branch,
                id,
                archive,
                created
              )
          end

        {name, receipt}
      end)

    %{stats: stats, receipts: receipts}
  end

  defp query(dir, sql, args) do
    {:ok, _} = Application.ensure_all_started(:exqlite)
    {:ok, db} = Sqlite3.open(Path.join(dir, "index.sqlite3"), mode: :readonly)

    try do
      {:ok, stmt} = Sqlite3.prepare(db, sql)

      try do
        :ok = Sqlite3.bind(stmt, args)
        {:ok, rows} = Sqlite3.fetch_all(db, stmt)
        rows
      after
        Sqlite3.release(db, stmt)
      end
    after
      Sqlite3.close(db)
    end
  end

  def main do
    job = IO.read(:stdio, :line) |> Jason.decode!()

    result =
      case job do
        %{"op" => "stage", "source" => source, "dest" => dest} ->
          stage!(source, dest)
          %{}

        %{
          "op" => "verify",
          "dest" => dest,
          "targets" => targets,
          "archive" => archive,
          "created" => created
        } ->
          verify!(dest, targets, archive, created)
      end

    IO.puts("ARCHIVE " <> Jason.encode!(result))
  end
end
