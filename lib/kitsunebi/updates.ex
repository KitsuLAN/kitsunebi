# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Updates do
  @moduledoc """
  Bounded, optional queue. Only local operators and accepted releases enqueue work.
  Reads never trigger generation. The durable catalogue owns one Store reference
  per artifact. Source objects retain their normal independent lifetime.
  """
  use GenServer
  alias Kitsunebi.{Index, Settings, Store}
  alias Kitsunebi.Updates.{Policy, Queue}

  def schema do
    Queue.schema() ++
      [
        "CREATE TABLE IF NOT EXISTS update_artifacts (
       ns INTEGER NOT NULL, a BLOB NOT NULL, b BLOB NOT NULL, kind TEXT NOT NULL,
       hash BLOB NOT NULL, size INTEGER NOT NULL, expires INTEGER NOT NULL,
       PRIMARY KEY(ns,a,b,kind)) WITHOUT ROWID",
        "CREATE INDEX IF NOT EXISTS updates_by_target ON update_artifacts(b,a)"
      ] ++ Policy.schema()
  end

  def start_link(_), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  defp option(key, default),
    do: Application.get_env(:kitsunebi, :updates, []) |> Keyword.get(key, default)

  def enabled? do
    case option(:worker, nil) do
      path when is_binary(path) -> System.find_executable(Path.expand(path)) != nil
      _ -> false
    end
  end

  defp generate?, do: option(:generate, true) and enabled?()

  defp root, do: Path.join(Application.fetch_env!(:kitsunebi, :data_dir), "update-work")
  defp now, do: System.system_time(:second)
  defp blob(hash), do: {:blob, hash}
  defp hex(hash), do: Base.encode16(hash, case: :lower)
  # This issuer cannot be a passport issuer. No ordinary public or namespace
  # endpoint can use the internal reference as an access grant.
  def storage(ns), do: Index.ns_key("internal:updates", Integer.to_string(ns))

  def enqueue(ns, <<_::256>> = a, <<_::256>> = b, mode \\ :delta)
      when is_integer(ns) and mode in [:map, :delta] do
    GenServer.call(__MODULE__, {:add, {ns, a, b, mode}})
  end

  def rolling(ns, <<_::256>> = b),
    do: GenServer.call(__MODULE__, {:add, {ns, b, b, :rolling}})

  def bootstrap(ns, <<_::256>> = b),
    do: GenServer.call(__MODULE__, {:add, {ns, b, b, :bootstrap}})

  def range(ns, <<_::256>> = a, <<_::256>> = b, at, n)
      when at in 0..9_223_372_036_854_775_807 and rem(at, 16384) == 0 and is_integer(n) and
             n in 1..2_097_152,
      do: GenServer.call(__MODULE__, {:add, {ns, a, b, {:range, at, n}}})

  def range(_, _, _, _, _), do: {:error, :invalid}

  def cancel(ns, a, b), do: GenServer.call(__MODULE__, {:cancel, {ns, a, b}})
  def status, do: GenServer.call(__MODULE__, :status)

  # Serialise changes with incoming publications. Accepted jobs finish normally.
  def configuration, do: GenServer.call(__MODULE__, :configuration)

  def set_automatic(enabled) when is_boolean(enabled),
    do: GenServer.call(__MODULE__, {:automatic, enabled})

  defp configuration(s) do
    mode =
      cond do
        not enabled?() -> "unavailable"
        not option(:generate, true) -> "apply-only"
        true -> "source"
      end

    %{
      mode: mode,
      automatic: mode == "source" and automatic?(),
      running: s.active != nil,
      queued: queued(s),
      statistics: Queue.stats(),
      bases: Policy.limit(),
      evict: Policy.eviction?(),
      bytes_per_ms: Policy.price(),
      cache_limit: option(:cache_bytes, 1_073_741_824)
    }
  end

  defp queued(s), do: max(0, Queue.count() - if(s.active, do: 1, else: 0))
  defp automatic?, do: Settings.automatic_knd1(option(:automatic, true))

  # Runs inside Release.store's existing SQLite transaction. Never call the
  # queue process or open a second connection while holding the writer.
  def published_in(q, ns, name, seq, old, new) do
    automatic = generate?() and Settings.automatic_knd1(option(:automatic, true), q)
    Queue.publication(q, ns, name, seq, old, new, automatic)
  end

  def wake, do: GenServer.cast(__MODULE__, :wake)

  def published(ns, old, new) do
    if generate?() and is_binary(old) and is_binary(new) and old != new and automatic?() do
      case GenServer.call(__MODULE__, {:add, {ns, old, new, :release}}) do
        :duplicate -> :ok
        result -> result
      end
    else
      :ok
    end
  end

  def command(id, action) when id > 0 and action in ["generate", "retry", "cancel"],
    do: GenServer.call(__MODULE__, {:command, id, action}, :infinity)

  @impl true
  def init(_) do
    Process.flag(:trap_exit, true)
    File.mkdir_p!(root())
    File.chmod!(root(), 0o700)
    for path <- Path.wildcard(Path.join(root(), "job-*")), do: File.rm_rf!(path)
    Process.send_after(self(), :expire, 60_000)
    {:ok, start(%{active: nil, last: nil})}
  end

  @impl true
  def terminate(_, %{active: %{task: task}}), do: Task.shutdown(task, :brutal_kill)
  def terminate(_, _), do: :ok

  @impl true
  def handle_call(:configuration, _, s), do: {:reply, configuration(s), s}

  def handle_call({:automatic, enabled}, _, s) do
    case configuration(s) do
      %{mode: "source", automatic: before} = config ->
        :ok = Settings.put_automatic_knd1(enabled)
        {:reply, {:ok, Map.put(%{config | automatic: enabled}, :previous, before)}, s}

      _ ->
        {:reply, {:error, :disabled}, s}
    end
  end

  def handle_call(:status, _, s),
    do: {:reply, %{running: s.active != nil, queued: queued(s), last: s.last}, s}

  def handle_call({:add, {_, a, b, mode} = job}, _, s) do
    result =
      cond do
        a == b and mode not in [:bootstrap, :rolling] -> :unchanged
        not generate?() -> {:error, :disabled}
        true -> Queue.add(job, option(:queue, 64), if(s.active, do: s.active.id, else: 0))
      end

    {:reply, result, start(s)}
  end

  def handle_call({:command, id, action}, _, s) do
    result =
      if generate?() or action == "cancel",
        do: Queue.command(id, action),
        else: {:error, :disabled}

    s =
      if result == :ok and action == "cancel" and match?(%{id: ^id}, s.active),
        do: abandon(s),
        else: s

    {:reply, result, start(s)}
  end

  def handle_call({:cancel, key}, _, s) do
    :ok = Queue.cancel(key)

    s =
      case s.active do
        %{job: {ns, a, b, _}, id: id} ->
          if {ns, a, b} == key or not Queue.pending?(id), do: abandon(s), else: s

        _ ->
          s
      end

    {:reply, :ok, start(s)}
  end

  @impl true
  def handle_cast(:wake, s), do: {:noreply, start(s)}

  defp start(%{active: nil} = s) do
    with true <- generate?(), {id, job} <- Queue.next() do
      dir = Path.join(root(), "job-#{System.unique_integer([:positive])}")

      task =
        Task.Supervisor.async(Kitsunebi.Updates.Tasks, fn ->
          try do
            perform(id, job, dir)
          rescue
            _ -> {:error, :generation}
          end
        end)

      timer = Process.send_after(self(), {:timeout, task.ref}, option(:timeout_ms, 600_000))

      %{
        s
        | active: %{
            id: id,
            task: task,
            timer: timer,
            job: job,
            dir: dir,
            since: System.monotonic_time(:millisecond)
          }
      }
    else
      _ -> s
    end
  end

  defp start(s), do: s

  defp clear(s, result) do
    Process.cancel_timer(s.active.timer)
    File.rm_rf(s.active.dir)
    %{s | active: nil, last: result}
  end

  defp abandon(s) do
    Task.shutdown(s.active.task, :brutal_kill)
    clear(s, {:error, :cancelled})
  end

  defp finish(%{active: active} = s, result) do
    result = if result == {:error, :unreferenced}, do: :unreferenced, else: result

    :ok =
      Queue.finish(
        active.id,
        active.job,
        result,
        System.monotonic_time(:millisecond) - active.since
      )

    start(clear(s, if(result == :planned, do: :ok, else: result)))
  end

  @impl true
  def handle_info(:expire, s) do
    prune()
    Process.send_after(self(), :expire, 60_000)
    {:noreply, start(s)}
  end

  def handle_info({:timeout, ref}, %{active: %{task: %{ref: ref}}} = s) do
    Task.shutdown(s.active.task, :brutal_kill)
    {:noreply, finish(s, {:error, :timeout})}
  end

  def handle_info({ref, result}, %{active: %{task: %{ref: ref}}} = s) do
    Process.demonitor(ref, [:flush])
    {:noreply, finish(s, result)}
  end

  def handle_info({:DOWN, ref, _, _, _}, %{active: %{task: %{ref: ref}}} = s),
    do: {:noreply, finish(s, {:error, :worker})}

  def handle_info(_, s), do: {:noreply, s}

  defp perform(id, {ns, a, b, :release}, _) do
    with true <- Queue.live?(&Index.query/2, id),
         {:ok, plan} <- Kitsunebi.UpdatePlan.compare(ns, a, b) do
      older =
        Stream.flat_map(Policy.older(id), fn [base] ->
          case Kitsunebi.UpdatePlan.compare(ns, base, b) do
            {:ok, extra} -> extra.entries
            _ -> []
          end
        end)

      Queue.stage(id, ns, Stream.concat(plan.entries, older))
    else
      false -> :unreferenced
      _ -> {:error, :plan}
    end
  end

  defp perform(id, {ns, a, b, :auto_delta}, dir) do
    cond do
      not Queue.allowed?(&Index.query/2, id, ns, a, b) -> :unreferenced
      match?({:ok, _, %{artifacts: %{"knd1" => _}}}, lookup(ns, a, b)) -> :cached
      Policy.uneconomic?(ns, a, b) -> :not_useful
      true -> delta(ns, a, b, :delta, dir, id)
    end
  end

  defp perform(_, job, dir), do: generate(job, dir)

  defp generate({ns, b, b, :rolling}, dir) do
    {:ok, %{size: n, on_node: true}} = Store.stat(ns, b)
    groups = div(n + 16383, 16384)
    bytes = 44 + 16 * groups

    if groups in 1..1_048_576 and n + bytes <= option(:work_bytes, 8 * 1024 * 1024 * 1024) do
      File.mkdir!(dir)
      copy(dir, "b", ns, b, n)
      run(dir, ["rolling", hex(b), to_string(n), hex(b), to_string(n)])
      path = Path.join(dir, "krs1")
      ^bytes = File.stat!(path).size
      save(ns, b, b, [{"rolling", path, bytes}])
    else
      {:error, :budget}
    end
  end

  defp generate({ns, a, b, mode}, dir) when mode == :bootstrap or is_tuple(mode) do
    {:ok, %{size: x, on_node: true}} = Store.stat(ns, a)
    {:ok, %{size: y, on_node: true}} = Store.stat(ns, b)

    {kind, command, start, len} =
      case mode do
        :bootstrap ->
          {"bootstrap", "bootstrap", 0, y}

        {:range, at, n} ->
          true = at + n <= min(x, y) and (rem(n, 16384) == 0 or at + n == y)
          {"range-#{at}-#{n}", "range", at, n}
      end

    true = len > 0 and len * 3 + 1_048_576 <= option(:work_bytes, 8 * 1024 * 1024 * 1024)
    File.mkdir!(dir)

    if mode == :bootstrap,
      do: File.write!(Path.join(dir, "a"), ""),
      else: copy(dir, "a", ns, a, len, start)

    copy(dir, "b", ns, b, len, start)
    run(dir, [command, hex(a), to_string(x), hex(b), to_string(y)])
    path = Path.join(dir, "knd1")
    n = File.stat!(path).size

    if n < len and n * 100 <= len * (100 - option(:min_saving, 15)) do
      entries = [{kind, path, n}]
      index = Path.join(dir, "kbi1")

      if mode == :bootstrap and File.regular?(index) do
        size = File.stat!(index).size
        true = size == 92 + 8 * div(len + 1_048_575, 1_048_576)

        case save(ns, a, b, [{"bootstrap-index", index, size} | entries]) do
          {:error, :budget} -> save(ns, a, b, entries)
          other -> other
        end
      else
        save(ns, a, b, entries)
      end
    else
      :not_useful
    end
  end

  defp generate({ns, a, b, mode}, dir), do: delta(ns, a, b, mode, dir, nil)

  defp delta(ns, a, b, mode, dir, id) do
    started = System.monotonic_time(:millisecond)
    {:ok, %{size: x, on_node: true}} = Store.stat(ns, a)
    {:ok, %{size: y, on_node: true}} = Store.stat(ns, b)
    # Reserve room for A, B, worst-case patch, and two bounded indexes.
    limit = option(:work_bytes, 8 * 1024 * 1024 * 1024)
    mode = if x + 2 * y + 96 * 1024 * 1024 <= limit, do: mode, else: :map
    if limit < 96 * 1024 * 1024, do: raise("work budget")
    File.mkdir!(dir)
    index(dir, "a", ns, a, x)
    index(dir, "b", ns, b, y)

    if mode == :delta do
      copy(dir, "a", ns, a, x)
      copy(dir, "b", ns, b, y)
    end

    command =
      if mode == :delta and x + 3 * y + 100 * 1024 * 1024 <= limit,
        do:
          Kitsunebi.UpdateAnalyzer.prepare(
            dir,
            x,
            y,
            Application.get_env(:kitsunebi, :update_analyzers, [])
          ),
        else: Atom.to_string(mode)

    run(dir, [command, hex(a), to_string(x), hex(b), to_string(y)])

    entries =
      for kind <- ["knm1", "knd1"],
          path = Path.join(dir, kind),
          {:ok, stat} <- [File.stat(path)],
          stat.size < y,
          kind == "knm1" or stat.size * 100 <= y * (100 - option(:min_saving, 15)),
          do: {kind, path, stat.size}

    ms = max(1, System.monotonic_time(:millisecond) - started)
    patch = List.keyfind(entries, "knd1", 0)
    managed = id != nil and patch != nil

    score =
      if managed do
        size = elem(patch, 2)
        ((y - size) * Policy.demand(ns, a) - ms * Policy.price()) / size
      end

    if managed and score <= 0 do
      :not_useful
    else
      save(ns, a, b, entries, {id, ms, score})
    end
  end

  defp index(dir, name, ns, hash, size) do
    File.open!(Path.join(dir, name <> ".idx"), [:write, :binary, :raw], fn f ->
      page(f, ns, hash, size, 0, 0)
    end)
  end

  defp page(_, _, _, size, _, size), do: :ok

  defp page(f, ns, hash, size, idx, start) do
    rows =
      Index.query(
        """
        SELECT m.idx,m.start,c.hash,c.size FROM object_chunks m JOIN chunks c ON c.hash=m.chunk
        WHERE m.ns=?1 AND m.object=?2 AND m.idx>=?3 ORDER BY m.idx LIMIT 1024
        """,
        [ns, blob(hash), idx]
      )

    true = rows != [] and idx + length(rows) <= 1_048_576

    {data, last} =
      Enum.map_reduce(rows, {idx, start}, fn [i, pos, key, n], {i, pos} ->
        true = n > 0 and pos + n <= size
        {<<key::binary-size(32), n::little-64>>, {i + 1, pos + n}}
      end)

    :ok = :file.write(f, data)
    {i, pos} = last
    page(f, ns, hash, size, i, pos)
  end

  @doc false
  def restore(ns, {a, x}, {b, y}, {hash, patch}) do
    size = byte_size(patch)
    dir = Path.join(root(), "job-#{System.unique_integer([:positive])}")

    with true <- x + y + size <= option(:work_bytes, 8 * 1024 * 1024 * 1024),
         {:ok, %{size: ^x, on_node: true}} <- Store.stat(ns, a),
         :ok <- File.mkdir(dir) do
      try do
        copy(dir, "a", ns, a, x)
        File.write!(Path.join(dir, "knd1"), patch)

        run(dir, ["apply", hex(a), to_string(x), hex(b), to_string(y), hex(hash), to_string(size)])

        up =
          File.stream!(Path.join(dir, "b"), 262_144, [])
          |> Enum.reduce(Store.upload(ns, y), fn block, acc ->
            Kitsunebi.Resources.take("write_bps", byte_size(block))
            {:ok, next} = Store.feed(acc, block)
            next
          end)

        {:ok, %{size: ^y}} = Store.finish(up, expect: b)
        :ok
      after
        File.rm_rf(dir)
      end
    else
      _ -> :skip
    end
  rescue
    _ -> :skip
  end

  defp copy(dir, name, ns, hash, size, offset \\ 0) do
    File.open!(Path.join(dir, name), [:write, :binary, :raw], fn out ->
      for pos <- 0..(size - 1)//8_388_608 do
        Store.stream(ns, hash, offset + pos, offset + min(size, pos + 8_388_608) - 1)
        |> Enum.each(fn bytes -> :ok = :file.write(out, bytes) end)
      end
    end)
  end

  defp run(dir, args) do
    port =
      Port.open({:spawn_executable, Path.expand(option(:worker, nil))}, [
        :binary,
        :exit_status,
        :use_stdio,
        :stderr_to_stdout,
        {:cd, dir},
        {:args, args}
      ])

    deadline = System.monotonic_time(:millisecond) + option(:timeout_ms, 600_000)
    wait(port, deadline)
  end

  defp wait(port, deadline) do
    receive do
      {^port, {:data, _}} -> wait(port, deadline)
      {^port, {:exit_status, 0}} -> :ok
      {^port, {:exit_status, _}} -> raise "update worker failed"
    after
      max(0, deadline - System.monotonic_time(:millisecond)) ->
        Port.close(port)
        raise "worker timeout"
    end
  end

  defp save(ns, a, b, entries, policy \\ {nil, 0, nil}) do
    {id, ms, score} = policy
    evict = is_number(score) and Policy.eviction?()
    prune()
    cap = option(:cache_bytes, 1024 * 1024 * 1024)
    [[used]] = Index.query("SELECT coalesce(sum(size),0) FROM update_artifacts")

    # A legacy worker or a tight budget may replace only the patch.
    # Retire its old index in the same transaction, even if the digest changed.
    remove_index = match?([{"bootstrap", _, _}], entries)
    replacements = if remove_index, do: [{"bootstrap-index", nil, 0} | entries], else: entries

    credit =
      Enum.sum_by(replacements, fn {kind, _, _} ->
        case Index.query(
               "SELECT size FROM update_artifacts WHERE ns=?1 AND a=?2 AND b=?3 AND kind=?4",
               [ns, blob(a), blob(b), kind]
             ) do
          [[size]] -> size
          [] -> 0
        end
      end)

    bytes = Enum.sum(for {_, _, size} <- entries, do: size)

    cond do
      entries == [] ->
        :not_useful

      bytes > cap or (bytes + used - credit > cap and not evict) ->
        {:error, :budget}

      true ->
        internal = storage(ns)

        artifacts =
          for {kind, path, size} <- entries do
            upload =
              File.stream!(path, 262_144, [])
              |> Enum.reduce(Store.upload(internal, size), fn block, acc ->
                {:ok, next} = Store.feed(acc, block)
                next
              end)

            {:ok, %{hash: hash, size: ^size}} = Store.finish(upload)
            {kind, hash, size}
          end

        expires = now() + option(:ttl, 7 * 86400)

        Index.transaction(fn q ->
          if id && !Queue.allowed?(q, id, ns, a, b), do: throw({:rollback, :unreferenced})

          if bytes + used - credit > cap do
            Policy.make_room(q, internal, ns, a, b, bytes + used - credit - cap, score)
          end

          if remove_index do
            args = [ns, blob(a), blob(b)]
            where = "ns=?1 AND a=?2 AND b=?3 AND kind='bootstrap-index'"

            for [prev] <- q.("SELECT hash FROM update_artifacts WHERE " <> where, args),
                do: Store.unref_in(q, internal, prev)

            q.("DELETE FROM update_artifacts WHERE " <> where, args)
          end

          for {kind, hash, size} <- artifacts do
            {:ok, %{on_node: true}} = Store.stat(internal, hash, q)
            args = [ns, blob(a), blob(b), kind]

            for [prev] <-
                  q.(
                    "SELECT hash FROM update_artifacts WHERE ns=?1 AND a=?2 AND b=?3 AND kind=?4",
                    args
                  ),
                do: Store.unref_in(q, internal, prev)

            Store.ref_in(q, internal, hash)

            q.(
              "INSERT OR REPLACE INTO update_artifacts(ns,a,b,kind,hash,size,expires) VALUES(?,?,?,?,?,?,?)",
              args ++ [blob(hash), size, expires]
            )

            if kind == "knd1", do: Policy.record(q, ns, a, b, ms, id != nil)
          end

          :ok
        end)
    end
  end

  def prune(time \\ now()) do
    Index.transaction(fn q ->
      rows =
        q.(
          """
          SELECT row.ns,row.a,row.b,row.kind,row.hash FROM update_artifacts row
          WHERE expires<=?1 OR NOT EXISTS (SELECT 1 FROM objects o WHERE o.ns=row.ns AND o.hash=row.a)
             OR NOT EXISTS (SELECT 1 FROM objects o WHERE o.ns=row.ns AND o.hash=row.b)
          LIMIT 256
          """,
          [time]
        )

      for [ns, a, b, kind, hash] <- rows do
        Store.unref_in(q, storage(ns), hash)

        q.("DELETE FROM update_artifacts WHERE ns=?1 AND a=?2 AND b=?3 AND kind=?4", [
          ns,
          blob(a),
          blob(b),
          kind
        ])
      end

      length(rows)
    end)
  end

  def lookup(scope, a, b, kind \\ nil) do
    {filter, args} =
      case scope do
        :public ->
          {"a.refs>0 AND b.refs>0 AND EXISTS (SELECT 1 FROM public_namespaces p WHERE p.ns=u.ns)",
           []}

        ns when is_integer(ns) ->
          {"u.ns=?4", [ns]}
      end

    {extra, params} =
      case kind do
        nil ->
          {"u.kind IN ('knm1','knd1')", []}

        "bootstrap-index" ->
          {"u.kind IN ('bootstrap','bootstrap-index') AND EXISTS (SELECT 1 FROM update_artifacts i WHERE i.ns=u.ns AND i.a=u.a AND i.b=u.b AND i.expires>?3 AND i.kind='bootstrap-index')",
           []}

        _ ->
          {"u.kind=?", [kind]}
      end

    rows =
      Index.query(
        """
        SELECT u.ns,a.size,b.size,u.kind,u.hash,u.size FROM update_artifacts u
        JOIN objects a ON a.ns=u.ns AND a.hash=u.a
        JOIN objects b ON b.ns=u.ns AND b.hash=u.b
        WHERE u.a=?1 AND u.b=?2 AND u.expires>?3 AND #{filter} AND #{extra}
        ORDER BY u.ns LIMIT 2
        """,
        [blob(a), blob(b), now()] ++ args ++ params
      )

    case rows do
      [] ->
        :not_found

      [[ns, x, y | _] | _] ->
        artifacts =
          for [^ns, _, _, kind, hash, size] <- rows,
              match?({:ok, %{on_node: true}}, Store.stat(storage(ns), hash)),
              into: %{},
              do: {kind, %{blake3: hex(hash), size: size}}

        if map_size(artifacts) > 0 and (kind != "bootstrap-index" or map_size(artifacts) == 2) do
          {:ok, ns,
           %{
             format: "kitsunebi-update/1",
             from: %{blake3: hex(a), size: x},
             to: %{blake3: hex(b), size: y},
             artifacts: artifacts
           }}
        else
          :not_found
        end
    end
  end
end
