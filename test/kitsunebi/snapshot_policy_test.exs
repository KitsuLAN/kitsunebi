# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.SnapshotPolicyTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.{Index, Native, SnapshotPolicy, SnapshotPreview, Store}

  test "UTC boundaries, Monday weeks, clock skew and inclusive rolling days" do
    now = DateTime.to_unix(~U[2027-01-04 00:00:00Z])

    rows =
      for {at, i} <-
            Enum.with_index([
              now,
              now + 1,
              now - 1,
              now - 86400,
              now - 86401,
              now - 4 * 86400,
              now - 8 * 86400
            ]),
          do: [7 - i, at, nil]

    policy = %{"daily" => 2, "weekly" => 2, "monthly" => 2, "keep_days" => 1, "protected" => [1]}
    assert {:ok, items} = SnapshotPolicy.plan(rows, policy, now)

    assert Enum.map(items, & &1.reasons) == [
             ~w(head keep_days daily weekly monthly),
             ~w(keep_days future),
             ~w(keep_days daily weekly),
             ~w(keep_days),
             [],
             ~w(monthly),
             ~w(protected)
           ]

    assert {:ok, all} = SnapshotPolicy.plan(rows, %{"keep_last" => 0}, now)
    assert Enum.all?(all, &("all" in &1.reasons))
  end

  test "five years of daily manifests, subtraction across multiple chunk batches" do
    ns = Index.ns_key("synthetic", "history-#{System.unique_integer([:positive])}")
    now = DateTime.to_unix(~U[2026-12-20 12:00:00Z])

    entries =
      for rev <- 1..1827 do
        body =
          Jason.encode!(%{
            format: "kitsunebi-release/1",
            name: "history",
            version: String.pad_leading(to_string(rev), 4, "0"),
            files: []
          })

        {Native.blake3_hash(body), body}
      end

    for batch <- Enum.chunk_every(entries, 128), do: assert({:ok, _} = Store.put_batch(ns, batch))

    Index.transaction(fn q ->
      for {{hash, _}, rev} <- Enum.with_index(entries, 1) do
        q.(
          "INSERT INTO snapshot_revisions(ns,branch,revision,manifest,author,created_at,operation) VALUES (?1,'main',?2,?3,'test',?4,?5)",
          [ns, rev, {:blob, hash}, now - (1827 - rev) * 86400, to_string(rev)]
        )

        q.("INSERT INTO snapshot_objects(ns,branch,hash) VALUES (?1,'main',?2)", [
          ns,
          {:blob, hash}
        ])
      end

      :ok
    end)

    assert {:ok, %{retained_objects: 1827, quota_bytes_after_grace: 0}} =
             SnapshotPreview.run(ns, "main", %{}, :publisher, now)

    policy = %{"keep_last" => 100, "keep_days" => 90, "weekly" => 52, "monthly" => 60}
    assert {:ok, report} = SnapshotPreview.run(ns, "main", policy, :admin, now)
    assert length(report.kept) == 192
    assert length(report.candidates) == 1635
    assert report.unique_chunks == 1635
    assert report.unique_chunk_bytes == 1635 * byte_size(elem(hd(entries), 1))
    assert report.quota_bytes_after_grace == report.unique_chunk_bytes
    assert [[1827]] == Index.query("SELECT count(*) FROM snapshot_revisions WHERE ns=?1", [ns])
  end
end
