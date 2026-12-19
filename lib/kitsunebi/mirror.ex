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

  alias Kitsunebi.{Follow, Index, Release, Store}

  @interval 300_000
  @first_pass 10_000
  @timeout 60_000
  @max_manifest 32 * 1024 * 1024
  @manifest_budget 64 * 1024 * 1024
  @max_includes 256
  @max_files 200_000
  @max_json 4 * 1024 * 1024
  # Предел одного файла зеркала (1 ТиБ): файлы релиза приняты издателем, узел просто их держит.
  @max_file 1_099_511_627_776
  @user_agent "Kitsunebi-mirror/1"

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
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
    Follow.followed()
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
    ns = Index.ns_key(issuer, name)
    :ok = Store.set_public(ns, issuer, name, true)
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
    with {:ok, hashes} <-
           closure(ns, sources, [pointer.manifest], MapSet.new(), MapSet.new(), @manifest_budget),
         :ok <- Enum.reduce_while(hashes, :ok, &download_each(ns, &1, sources, &2)),
         {:ok, _} <-
           Release.put(token, fn q ->
             hold(q, ns, pointer.name, hashes)

             q.(
               "INSERT OR REPLACE INTO mirror_graphs (ns, name, seq) VALUES (?1, ?2, ?3)",
               [ns, pointer.name, pointer.seq]
             )

             :ok
           end) do
      :ok
    else
      error ->
        Logger.warning("зеркало: версия не взята, повтор в следующий проход: #{inspect(error)}")
        error
    end
  end

  defp download_each(ns, hash, sources, :ok) do
    case download(ns, hash, sources, @max_file) do
      :ok -> {:cont, :ok}
      error -> {:halt, error}
    end
  end

  # Сначала проверяем граф манифестов. Повторный путь к общей зависимости
  # не создаёт вторую ссылку. До успеха всего обхода старая версия остаётся.
  defp closure(_, _, [], seen, files, _), do: {:ok, MapSet.union(seen, files)}

  defp closure(ns, sources, [hash | rest], seen, files, budget) do
    cond do
      MapSet.member?(seen, hash) ->
        closure(ns, sources, rest, seen, files, budget)

      MapSet.size(seen) >= @max_includes + 1 or budget <= 0 ->
        {:error, :manifest_limit}

      true ->
        limit = min(@max_manifest, budget)

        with :ok <- download(ns, hash, sources, limit),
             {:ok, %{size: size}} when size > 0 and size <= limit <- Store.stat(ns, hash),
             body = ns |> Store.stream(hash, 0, size - 1) |> Enum.join(),
             {:ok, %{"format" => "kitsunebi-release/1", "files" => entries} = manifest}
             when is_list(entries) <- Jason.decode(body),
             links when is_list(links) and length(links) <= @max_includes <-
               Map.get(manifest, "includes", []),
             children = for(hex <- links, {:ok, h} <- [decode_hash(hex)], do: h),
             true <- length(children) == length(links),
             true <- length(entries) <= @max_files,
             hashes = for(%{"blake3" => hex} <- entries, {:ok, h} <- [decode_hash(hex)], do: h),
             true <- length(hashes) == length(entries),
             all = Enum.into(hashes, files),
             true <- MapSet.size(all) <= @max_files do
          closure(ns, sources, children ++ rest, MapSet.put(seen, hash), all, budget - size)
        else
          {:error, _} = error -> error
          _ -> {:error, :bad_manifest}
        end
    end
  end

  defp decode_hash(hex) when is_binary(hex) and byte_size(hex) == 64,
    do: Base.decode16(hex, case: :lower)

  defp decode_hash(_hex), do: :error

  # Ссылки релиза — ровно на `wanted`: новое — ссылка, ушедшее из версии — снятие.
  defp hold(q, ns, name, wanted) do
    held =
      MapSet.new(
        q.("SELECT hash FROM mirror_files WHERE ns = ?1 AND name = ?2", [ns, name]),
        &hd/1
      )

    for hash <- MapSet.difference(wanted, held) do
      # Пока загружались остальные файлы, сборщик мог успеть удалить первый.
      [[1]] = q.("SELECT 1 FROM objects WHERE ns = ?1 AND hash = ?2", [ns, {:blob, hash}])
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
    if match?({:ok, _}, Store.stat(ns, hash)) do
      :ok
    else
      hex = Base.encode16(hash, case: :lower)

      Enum.reduce_while(sources, {:error, :no_source}, fn source, _ ->
        up = Store.upload(ns, limit)

        with {:ok, up} <- stream(source <> "/v1/public/" <> hex, up, &Store.feed(&2, &1)),
             {:ok, _} <- Store.finish(up, expect: hash) do
          {:halt, :ok}
        else
          error -> {:cont, error}
        end
      end)
    end
  end

  defp get_json(sources, path) do
    Enum.reduce_while(sources, {:error, :no_source}, fn source, _ ->
      collect = fn data, acc ->
        if IO.iodata_length(acc) + byte_size(data) > @max_json,
          do: {:error, :too_large},
          else: {:ok, [acc, data]}
      end

      with {:ok, body} <- stream(source <> path, [], collect),
           {:ok, json} <- Jason.decode(IO.iodata_to_binary(body)) do
        {:halt, {:ok, json}}
      else
        error -> {:cont, error}
      end
    end)
  end

  # `GET` с телом по частям в `fun.(часть, acc)` → `{:ok, acc}` или ошибка; только ответ 200.
  defp stream(url, acc, fun) do
    uri = URI.parse(url)
    scheme = if uri.scheme == "https", do: :https, else: :http
    target = (uri.path || "/") <> if(uri.query, do: "?" <> uri.query, else: "")

    with {:ok, conn} <-
           Mint.HTTP.connect(scheme, uri.host, uri.port,
             mode: :passive,
             protocols: [:http1],
             transport_opts: [timeout: @timeout]
           ) do
      try do
        case Mint.HTTP.request(conn, "GET", target, [{"user-agent", @user_agent}], nil) do
          {:ok, conn, ref} -> receive_body(conn, ref, {:start, acc}, fun)
          {:error, _conn, reason} -> {:error, reason}
        end
      after
        Mint.HTTP.close(conn)
      end
    end
  end

  defp receive_body(conn, ref, state, fun) do
    case Mint.HTTP.recv(conn, 0, @timeout) do
      {:ok, conn, responses} ->
        Enum.reduce_while(responses, {:more, state}, fn
          {:status, ^ref, 200}, {:more, {:start, acc}} -> {:cont, {:more, {:body, acc}}}
          {:status, ^ref, status}, _ -> {:halt, {:error, {:status, status}}}
          {:data, ^ref, data}, {:more, {:body, acc}} -> feed(fun, data, acc)
          {:done, ^ref}, {:more, {:body, acc}} -> {:halt, {:ok, acc}}
          _, state -> {:cont, state}
        end)
        |> case do
          {:more, state} -> receive_body(conn, ref, state, fun)
          result -> result
        end

      {:error, _conn, reason, _} ->
        {:error, reason}
    end
  end

  defp feed(fun, data, acc) do
    case fun.(data, acc) do
      {:ok, acc} -> {:cont, {:more, {:body, acc}}}
      error -> {:halt, error}
    end
  end
end
