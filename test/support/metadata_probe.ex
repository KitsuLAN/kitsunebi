# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.MetadataProbe do
  @moduledoc false
  alias Kitsunebi.Index

  # Only on explicit request, in a newly created test database.
  def install do
    if System.get_env("METADATA_PROBE") == "1" do
      statements =
        Path.join(__DIR__, "metadata_probe.sql")
        |> File.read!()
        |> String.split(";", trim: true)
        |> Enum.map(&String.trim/1)
        |> Enum.reject(&(&1 == ""))

      :ok =
        Index.transaction(fn q ->
          [[14]] = q.("PRAGMA user_version", [])

          for table <-
                ~w(objects chunks outboards object_chunks snapshot_objects snapshot_revisions) do
            [[0]] = q.("SELECT count(*) FROM " <> table, [])
          end

          Enum.each(statements, &q.(&1, []))
        end)
    end
  end
end
