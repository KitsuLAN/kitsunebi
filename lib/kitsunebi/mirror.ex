# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Mirror do
  @moduledoc """
  Зеркало публичного (Р307 KitsuLAN, В3): узел следит за издателями (`Kitsunebi.Follow`) и держит у
  себя копию их публичных неймспейсов — списки источников, указатели релизов, манифесты и файлы
  последних версий. Отдаёт их так же, как узел инстанса: `/v1/public/…`; клиент находит зеркало в
  подписанном списке источников.

  Проход — раз в `mirror_interval_ms` (5 минут), по каждому издателю:

  1. публичные неймспейсы издателя у источника — они становятся публичными и здесь;
  2. список источников — как есть, если новее своего;
  3. указатели новее своих: манифест и файлы версии скачиваются целиком, адрес проверяет сам узел при
     приёме (BLAKE3 всего файла) — не сошёлся, файл не принимается; затем ссылки на файлы версии,
     прежняя версия отпускается, указатель сохраняется. Снятый релиз — ссылки снимаются, сборщик
     убирает файлы.

  Источники — только из настройки (`издатель@источник`, у издателя их может быть несколько): по
  адресам из подписанного списка зеркало не ходит — издатель не направит узел друга в чужую сеть. Не
  скачалось — версия ждёт следующего прохода, копия прежней остаётся.

  Что держит релиз зеркала — таблица `mirror_files`: по ней снимаются ссылки.
  """

  use GenServer

  require Logger

  alias Kitsunebi.{Follow, Index, Release, ReleaseGroup, Store}

  @interval 300_000
  @first_pass 10_000
  @timeout 60_000
  @max_json 4 * 1024 * 1024
  # Предел одного файла зеркала (1 ТиБ): файлы релиза приняты издателем, узел просто их держит.
  @max_file 1_099_511_627_776
  @user_agent "Kitsunebi-mirror/1"

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
    ReleaseGroup.init()

    # Первый проход — вскоре после запуска; без проходов (`:infinity`, тесты) — никогда.
    case interval() do
      :infinity -> :ok
      _ -> schedule(@first_pass)
    end

    {:ok, nil}
  end

  @impl true
  def handle_info(:sync, state) do
    sync_all()
    schedule(interval())
    {:noreply, state}
  end

  defp interval, do: Application.get_env(:kitsunebi, :mirror_interval_ms, @interval)

  defp schedule(:infinity), do: :ok
  defp schedule(ms), do: Process.send_after(self(), :sync, ms)

  @doc "Проход по всем издателям, за которыми узел следит."
  def sync_all do
    groups = ReleaseGroup.groups()
    Enum.each(groups, fn {issuer, rule} -> ReleaseGroup.sync(issuer, rule) end)

    Follow.followed()
    |> Enum.reject(fn {issuer, _} -> Map.has_key?(groups, issuer) end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Enum.each(fn {issuer, sources} -> sync(issuer, sources) end)
  end

  @doc "Проход по издателю `issuer` с источниками `sources` (адреса узлов, по порядку)."
  def sync(issuer, sources) do
    case get_json(sources, "/v1/public/namespaces?issuer=" <> URI.encode_www_form(issuer)) do
      {:ok, %{"namespaces" => list}} when is_list(list) ->
        for %{"issuer" => ^issuer, "name" => name} when is_binary(name) <- list,
            do: sync_namespace(issuer, name, sources)

        :ok

      _ ->
        Logger.warning("зеркало: источники издателя не ответили")
        :error
    end
  end

  defp sync_namespace(issuer, name, sources) do
    ns = Kitsunebi.Quota.bind(issuer, name)

    with :ok <- Store.set_public(ns, issuer, name, true) do
      sync_public(ns, issuer, name, sources)
    end
  end

  defp sync_public(ns, issuer, name, sources) do
    path = URI.encode(name, &URI.char_unreserved?/1)

    with {:ok, %{"sources" => tokens}} when is_list(tokens) <-
           get_json(sources, "/v1/public/sources/" <> path) do
      for token <- tokens,
          mine?(Release.verify_sources(token), issuer),
          do: Release.put_sources(token)
    end

    with {:ok, %{"pointers" => tokens}} when is_list(tokens) <-
           get_json(sources, "/v1/public/releases/" <> path) do
      for token <- tokens,
          {:ok, %{issuer: ^issuer, namespace: ^name} = pointer} <- [Release.verify(token)],
          needs_sync?(ns, pointer, token),
          do: take(ns, pointer, token, sources)
    end

    :ok
  end

  # Старое зеркало могло принять тот же подписанный указатель, удерживая
  # только корень и прямые файлы. Один раз достраиваем граф без перевыпуска.
  defp needs_sync?(ns, pointer, token) do
    case Index.query(
           """
           SELECT r.seq, r.token, g.seq FROM releases r
           LEFT JOIN mirror_graphs g ON g.ns = r.ns AND g.name = r.name
           WHERE r.ns = ?1 AND r.name = ?2
           """,
           [ns, pointer.name]
         ) do
      [] -> true
      [[seq, ^token, done]] -> pointer.manifest != nil and seq != done
      [[seq, _, _]] -> pointer.seq > seq
    end
  end

  defp mine?({:ok, %{issuer: issuer}}, issuer), do: true
  defp mine?(_verified, _issuer), do: false

  # Указатель, ссылки и отметку о полном графе меняем одной транзакцией.
  defp take(ns, %{manifest: nil} = pointer, token, _sources) do
    Release.put(token, fn q ->
      hold(q, ns, pointer.name, MapSet.new())
      q.("DELETE FROM mirror_graphs WHERE ns = ?1 AND name = ?2", [ns, pointer.name])
      :ok
    end)
  end

  defp take(ns, pointer, token, sources) do
    with {:ok, objects} <-
           Kitsunebi.ManifestGraph.resolve(ns, pointer.manifest, &download(ns, &1, sources, &2)),
         :ok <- restore_missing(ns, pointer, %{}, sources),
         hashes = Map.keys(objects),
         :ok <- Enum.reduce_while(hashes, :ok, &download_each(ns, &1, sources, &2)),
         {:ok, _} <- commit(ns, pointer, token, objects) do
      :ok
    else
      error ->
        Logger.warning("зеркало: версия не взята, повтор в следующий проход: #{inspect(error)}")
        error
    end
  end

  @doc false
  def replicate(pointer, token, sources, reclaim) do
    ns = Kitsunebi.Quota.bind(pointer.issuer, pointer.namespace)

    if is_nil(pointer.manifest) do
      with :ok <- Store.set_public(ns, pointer.issuer, pointer.namespace, true),
           {:ok, _} <- take(ns, pointer, token, []) do
        :ok
      end
    else
      with {:ok, objects, manifests} <-
             Kitsunebi.ManifestGraph.plan(pointer.manifest, &manifest(sources, &1, &2)),
           {:ok, missing} <- missing(ns, objects, reclaim),
           :ok <- restore_missing(ns, pointer, manifests, sources),
           :ok <- fetch_missing(ns, missing, manifests, sources),
           :ok <- Store.set_public(ns, pointer.issuer, pointer.namespace, true),
           {:ok, _} <- commit(ns, pointer, token, objects) do
        :ok
      end
    end
  end

  defp manifest(sources, hash, limit) do
    path = "/v1/public/" <> Base.encode16(hash, case: :lower)

    Enum.reduce_while(sources, {:error, :no_source}, fn source, _ ->
      collect = fn data, {size, parts} ->
        if size + byte_size(data) <= limit,
          do: {:ok, {size + byte_size(data), [data | parts]}},
          else: {:error, :too_large}
      end

      with {:ok, {_, parts}} <- stream(source <> path, {0, []}, collect),
           body = IO.iodata_to_binary(Enum.reverse(parts)),
           ^hash <- Kitsunebi.Native.blake3_hash(body) do
        {:halt, {:ok, body}}
      else
        _ -> {:cont, {:error, :bad_manifest}}
      end
    end)
  end

  # Подтверждение из каталога само по себе не даёт разрешения на удаление.
  # Проверяем каждое тело потоком, не создавая локальную копию.
  def verify_copy(url, objects) do
    Enum.all?(objects, fn {hash, size} ->
      digest = Kitsunebi.Native.blake3_new()

      consume = fn part, left ->
        if byte_size(part) <= left do
          :ok = Kitsunebi.Native.blake3_update(digest, part)
          {:ok, left - byte_size(part)}
        else
          {:error, :too_large}
        end
      end

      path = url <> "/v1/public/" <> Base.encode16(hash, case: :lower)
      stream(path, size, consume) == {:ok, 0} and Kitsunebi.Native.blake3_finalize(digest) == hash
    end)
  end

  def evict(pointer, token, needed, exclude) do
    ns = Index.ns_key(pointer.issuer, pointer.namespace)
    name = pointer.name

    Index.transaction(fn q ->
      case q.(
             """
             SELECT f.hash FROM mirror_files f
             JOIN mirror_graphs g ON f.ns=g.ns AND f.name=g.name
             JOIN releases r ON r.ns=g.ns AND r.name=g.name AND g.seq=r.seq
             JOIN public_namespaces p ON p.ns=r.ns
             LEFT JOIN publisher_replication policy ON policy.issuer=p.issuer
             WHERE r.ns=?1 AND r.name=?2 AND r.token=?3 AND coalesce(policy.mode,'standard')<>'keep'
             """,
             [ns, name, token]
           ) do
        [] ->
          :protected

        rows ->
          if Kitsunebi.Quota.remaining(ns, q) < needed do
            hold(q, ns, name, MapSet.new())

            for [hash] <- rows,
                not Map.has_key?(exclude, hash),
                do: Store.discard_unheld(q, ns, hash)

            q.("INSERT OR REPLACE INTO replica_floors(ns,name,seq,token) VALUES (?1,?2,?3,?4)", [
              ns,
              name,
              pointer.seq,
              token
            ])

            q.("DELETE FROM mirror_graphs WHERE ns=?1 AND name=?2", [ns, name])
            Kitsunebi.Updates.Queue.forget(q, ns, name)
            q.("DELETE FROM releases WHERE ns=?1 AND name=?2", [ns, name])
            :ok
          else
            :protected
          end
      end
    end)
  end

  defp missing(ns, objects, reclaim) do
    case Kitsunebi.ReadPool.read(fn q ->
           missing =
             Enum.reject(objects, fn {hash, size} ->
               q.("SELECT size FROM objects WHERE ns=?1 AND hash=?2 AND on_node=1", [
                 ns,
                 {:blob, hash}
               ]) == [[size]]
             end)

           {missing, Kitsunebi.Quota.remaining(ns, q)}
         end) do
      :reader_unavailable ->
        {:error, :storage}

      {missing, left} ->
        bytes = Enum.sum_by(missing, &elem(&1, 1))

        cond do
          Enum.any?(missing, fn {_, size} -> size > @max_file end) ->
            {:error, :too_large}

          bytes > 0 and not Kitsunebi.Replenish.space?(bytes, :finish) ->
            {:error, :no_space}

          left != :infinity and bytes > left and is_nil(reclaim) ->
            {:error, :quota}

          left != :infinity and bytes > left ->
            reclaim.(bytes, objects)
            missing(ns, objects, nil)

          true ->
            {:ok, missing}
        end
    end
  end

  # Optional optimisation only. The signed target graph and normal commit
  # transaction remain authoritative even when a peer lies about its patch.
  defp restore_missing(ns, pointer, manifests, sources) do
    opts = Application.get_env(:kitsunebi, :updates, [])

    if opts[:mirror] == true and Kitsunebi.Updates.enabled?() do
      :global.trans(
        {__MODULE__.Delta, self()},
        fn ->
          restore_candidates(ns, pointer, manifests, sources, opts)
        end,
        [node()],
        0
      )
    end

    :ok
  rescue
    _ -> :ok
  end

  defp restore_candidates(ns, pointer, manifests, sources, opts) do
    with [source | _] <- sources,
         [[old]] when is_binary(old) and old != pointer.manifest <-
           Index.query("SELECT manifest FROM releases WHERE ns=?1 AND name=?2", [ns, pointer.name]),
         {:ok, plan} <- Kitsunebi.UpdatePlan.compare(ns, old, pointer.manifest, manifests) do
      candidates =
        plan.entries
        |> Stream.filter(fn
          %{source: {a, x}, target: {b, y}} when y > 4096 ->
            x + y < Keyword.get(opts, :work_bytes, 8 * 1024 * 1024 * 1024) and
              not match?({:ok, %{on_node: true}}, Store.stat(ns, b)) and
              match?(
                {:ok, %{size: ^x, on_node: true, refs: refs}} when refs > 0,
                Store.stat(ns, a)
              )

          _ ->
            false
        end)
        |> Enum.take(64)

      if candidates != [] and small_get(source <> "/v1/features/updates", 4) == {:ok, "KNU1"} do
        deadline = System.monotonic_time(:millisecond) + Keyword.get(opts, :timeout_ms, 600_000)

        Enum.reduce_while(candidates, :ok, fn entry, _ ->
          if System.monotonic_time(:millisecond) < deadline do
            try_patch(ns, source, entry, opts)
            {:cont, :ok}
          else
            {:halt, :ok}
          end
        end)
      end
    end
  end

  defp try_patch(ns, source, %{source: {a, x} = previous, target: {b, y} = target}, opts) do
    from = Base.encode16(a, case: :lower)
    to = Base.encode16(b, case: :lower)
    base = source <> "/v1/public/" <> to <> "/updates/" <> from

    with {:ok, raw} <- small_get(base, 4096),
         {:ok,
          %{
            "format" => "kitsunebi-update/1",
            "from" => %{"blake3" => ^from, "size" => ^x},
            "to" => %{"blake3" => ^to, "size" => ^y},
            "artifacts" => %{"knd1" => %{"blake3" => hex, "size" => n}}
          }} <- Jason.decode(raw),
         true <- is_integer(n) and n in 84..8_388_608 and is_binary(hex),
         true <- x + y + n <= Keyword.get(opts, :work_bytes, 8 * 1024 * 1024 * 1024),
         {:ok, <<_::256>> = digest} <- Base.decode16(hex, case: :lower),
         limit = 8 + n + 64 * div(n - 1, 16_384),
         true <- (limit + byte_size(raw)) * 100 <= y * (100 - Keyword.get(opts, :min_saving, 15)),
         {:ok, wire} <- small_get(base <> "/knd1/" <> hex <> "/verified", limit),
         {:ok, patch} <- Kitsunebi.Native.tree_decode(digest, n, 0, n, wire) do
      Kitsunebi.Updates.restore(ns, previous, target, {digest, patch})
    else
      _ -> :skip
    end
  end

  defp small_get(url, limit) do
    task =
      Task.Supervisor.async_nolink(Kitsunebi.Updates.Tasks, fn -> bounded_get(url, limit) end)

    case Task.yield(task, 5000) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      _ -> {:error, :timeout}
    end
  end

  defp bounded_get(url, limit) do
    with {:ok, {_, parts}} <-
           stream(
             url,
             {limit, []},
             fn data, {left, parts} ->
               if byte_size(data) <= left,
                 do: {:ok, {left - byte_size(data), [data | parts]}},
                 else: {:error, :too_large}
             end,
             5000
           ) do
      {:ok, IO.iodata_to_binary(Enum.reverse(parts))}
    end
  end

  defp fetch_missing(ns, missing, manifests, sources) do
    Enum.reduce_while(missing, :ok, fn {hash, size}, _ ->
      result =
        case Map.fetch(manifests, hash) do
          {:ok, body} ->
            Kitsunebi.Resources.take("write_bps", byte_size(body))

            with {:ok, up} <- Store.feed(Store.upload(ns, size), body),
                 {:ok, _} <- Store.finish(up, expect: hash),
                 do: :ok

          :error ->
            download(ns, hash, sources, size)
        end

      if result == :ok, do: {:cont, :ok}, else: {:halt, result}
    end)
  end

  defp commit(ns, pointer, token, objects) do
    Release.put(token, fn q ->
      true = Kitsunebi.ManifestGraph.present?(q, ns, objects)
      hold(q, ns, pointer.name, MapSet.new(Map.keys(objects)))

      q.(
        "INSERT OR REPLACE INTO mirror_graphs (ns, name, seq) VALUES (?1, ?2, ?3)",
        [ns, pointer.name, pointer.seq]
      )

      :ok
    end)
  end

  defp download_each(ns, hash, sources, :ok) do
    case download(ns, hash, sources, @max_file) do
      :ok -> {:cont, :ok}
      error -> {:halt, error}
    end
  end

  # Ссылки релиза — ровно на `wanted`: новое — ссылка, ушедшее из версии — снятие.
  defp hold(q, ns, name, wanted) do
    held =
      MapSet.new(
        q.("SELECT hash FROM mirror_files WHERE ns = ?1 AND name = ?2", [ns, name]),
        &hd/1
      )

    for hash <- MapSet.difference(wanted, held) do
      Store.ref_in(q, ns, hash)

      q.("INSERT OR IGNORE INTO mirror_files (ns, name, hash) VALUES (?1, ?2, ?3)", [
        ns,
        name,
        {:blob, hash}
      ])
    end

    for hash <- MapSet.difference(held, wanted) do
      Store.unref_in(q, ns, hash)

      q.("DELETE FROM mirror_files WHERE ns = ?1 AND name = ?2 AND hash = ?3", [
        ns,
        name,
        {:blob, hash}
      ])
    end

    :ok
  end

  # Файл уже здесь — не качается; иначе — у источников по порядку, целиком, с проверкой адреса.
  defp download(ns, hash, sources, limit) do
    if match?({:ok, %{on_node: true}}, Store.stat(ns, hash)) do
      :ok
    else
      hex = Base.encode16(hash, case: :lower)

      Enum.reduce_while(sources, {:error, :no_source}, fn source, _ ->
        up = Store.upload(ns, limit)

        with {:ok, up} <-
               stream(source <> "/v1/public/" <> hex, up, fn data, up ->
                 Kitsunebi.Resources.take("write_bps", byte_size(data))
                 Store.feed(up, data)
               end),
             {:ok, _} <- Store.finish(up, expect: hash) do
          {:halt, :ok}
        else
          error -> {:cont, error}
        end
      end)
    end
  end

  @doc false
  def get_json(sources, path, timeout \\ @timeout) do
    Enum.reduce_while(sources, {:error, :no_source}, fn source, _ ->
      collect = fn data, acc ->
        if IO.iodata_length(acc) + byte_size(data) > @max_json,
          do: {:error, :too_large},
          else: {:ok, [acc, data]}
      end

      with {:ok, body} <- stream(source <> path, [], collect, timeout),
           {:ok, json} <- Jason.decode(IO.iodata_to_binary(body)) do
        {:halt, {:ok, json}}
      else
        error -> {:cont, error}
      end
    end)
  end

  # `GET` с телом по частям в `fun.(часть, acc)` → `{:ok, acc}` или ошибка; только ответ 200.
  defp stream(url, acc, fun, timeout \\ @timeout) do
    uri = URI.parse(url)
    scheme = if uri.scheme == "https", do: :https, else: :http
    target = (uri.path || "/") <> if(uri.query, do: "?" <> uri.query, else: "")

    with {:ok, conn} <-
           Mint.HTTP.connect(scheme, uri.host, uri.port,
             mode: :passive,
             protocols: [:http1],
             transport_opts: [timeout: timeout]
           ) do
      try do
        case Mint.HTTP.request(conn, "GET", target, [{"user-agent", @user_agent}], nil) do
          {:ok, conn, ref} -> receive_body(conn, ref, {:start, acc}, fun, timeout)
          {:error, _conn, reason} -> {:error, reason}
        end
      after
        Mint.HTTP.close(conn)
      end
    end
  end

  defp receive_body(conn, ref, state, fun, timeout) do
    case Mint.HTTP.recv(conn, 0, timeout) do
      {:ok, conn, responses} ->
        Enum.reduce_while(responses, {:more, state}, fn
          {:status, ^ref, 200}, {:more, {:start, acc}} -> {:cont, {:more, {:body, acc}}}
          {:status, ^ref, status}, _ -> {:halt, {:error, {:status, status}}}
          {:data, ^ref, data}, {:more, {:body, acc}} -> feed(fun, data, acc)
          {:done, ^ref}, {:more, {:body, acc}} -> {:halt, {:ok, acc}}
          _, state -> {:cont, state}
        end)
        |> case do
          {:more, state} -> receive_body(conn, ref, state, fun, timeout)
          result -> result
        end

      {:error, _conn, reason, _} ->
        {:error, reason}
    end
  end

  defp feed(fun, data, acc) do
    Kitsunebi.Resources.take("mirror_bps", byte_size(data))

    case fun.(data, acc) do
      {:ok, acc} -> {:cont, {:more, {:body, acc}}}
      error -> {:halt, error}
    end
  end
end
