# SPDX-License-Identifier: AGPL-3.0-or-later
# Only loaded by the disposable K6.3.3 and K6.3.6 fixtures.
unless Mix.env() == :test, do: raise("isolated test only")

defmodule ScheduledPrune do
  alias Kitsunebi.{
    Index,
    Passport,
    Recovery,
    SnapshotApply,
    SnapshotRules,
    SnapshotRuns,
    SnapshotScheduler
  }

  def configure(issuer, epoch) do
    Application.put_env(:kitsunebi, :admin_issuers, [issuer])
    Application.put_env(:kitsunebi, :retention_apply, {epoch, 50000, 100})
  end

  def seed(ns, issuer, keep) do
    time = DateTime.utc_now() |> DateTime.add(-60, :second) |> Calendar.strftime("%H:%M")

    rule = %{
      "mode" => "report",
      "policy" => %{"keep_last" => keep},
      "guard" => %{"max_remove" => 50000, "max_percent" => 100},
      "schedule" => %{"period" => "daily", "at_utc" => time, "window_minutes" => 60}
    }

    {:ok, config} = SnapshotRules.change(ns, "main", issuer, :create, rule)
    Index.query("UPDATE snapshot_policies SET updated_at=0 WHERE ns=?1", [ns])
    :ok = SnapshotScheduler.tick()
    {:ok, %{runs: [%{id: id, status: "reported"}]}} = SnapshotRuns.list(ns, "main", "")

    {:ok, _} =
      SnapshotApply.enable(ns, "main", issuer, config.etag, %{
        "run" => id,
        "include_future" => false,
        "delegate" => false
      })

    %{id: id, created: System.system_time(:second)}
  end

  def receipt(dir, issuer, name, job) do
    Recovery.snapshot_trial_receipt!(
      dir,
      issuer,
      name,
      "main",
      job["id"],
      "isolated",
      job["created"]
    )
  end

  def request(base, issuer, key, name, receipt) do
    now = System.system_time(:second)

    token =
      Passport.sign(
        %{"iss" => issuer, "action" => "node:settings", "iat" => now, "exp" => now + 600},
        key
      )

    url = base <> "/v1/node/retention/#{issuer}/#{name}/branches/main/runs/#{receipt["run"]}/"

    post = fn path, body ->
      Req.post!(url <> path,
        headers: [{"authorization", "Bearer " <> token}],
        json: body,
        retry: false,
        redirect: false,
        receive_timeout: 180_000
      )
    end

    %{status: 200, body: plan} = post.("plan", receipt)
    body = %{plan: plan["plan"], as_of: plan["as_of"], receipt: receipt}
    fn -> post.("apply", body) end
  end

  # Process exit instead of an exception tests SQLite recovery on next boot.
  def fault(phase, issuer, ns, dir, receipt, body) do
    id = receipt["run"]
    calls = :atomics.new(1, [])

    authorize = fn ->
      n = :atomics.add_get(calls, 1, 1)
      if phase == "before_commit" and n == 4, do: :erlang.halt(81)
      true
    end

    case phase do
      "plan" ->
        {:ok, plan} = SnapshotApply.plan(ns, "main", id, receipt, authorize)
        %{plan: plan.plan, as_of: plan.as_of, receipt: receipt}

      "wal_full" ->
        [["wal"]] = Index.query("PRAGMA journal_mode")
        Index.query("PRAGMA cache_spill=OFF")
        Index.query("CREATE TABLE pressure(bytes BLOB)")

        Index.query(
          "CREATE TEMP TRIGGER fill_wal BEFORE INSERT ON snapshot_run_receipts BEGIN INSERT INTO pressure VALUES(zeroblob(3145728)); END"
        )

        [[0, 0, 0]] = Index.query("PRAGMA wal_checkpoint(TRUNCATE)")
        {:error, _} = SnapshotApply.execute(ns, "main", id, body, {:admin, issuer}, authorize)
        4 = :atomics.get(calls, 1)
        size = File.stat!(Path.join(dir, "index.sqlite3-wal")).size
        true = size in 2_093_056..2_097_152
        [[0]] = Index.query("SELECT count(*) FROM snapshot_run_receipts")

        [[2]] =
          Index.query("SELECT count(*) FROM snapshot_revisions WHERE ns=?1 AND branch='main'", [
            ns
          ])

        size

      crash when crash in ["before_commit", "after_commit", "replay"] ->
        {:ok, result} = SnapshotApply.execute(ns, "main", id, body, {:admin, issuer}, authorize)

        if phase == "after_commit" do
          false = result.replay
          :erlang.halt(82)
        end

        true = result.replay
        [[1]] = Index.query("SELECT count(*) FROM snapshot_run_receipts")
        [["ok"]] = Index.query("PRAGMA integrity_check")
        result.removed
    end
  end
end
