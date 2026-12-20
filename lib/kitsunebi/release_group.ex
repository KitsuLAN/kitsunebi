# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ReleaseGroup do
  @moduledoc "Группа серверных копий публичных релизов одного издателя."
  alias Kitsunebi.{Index, ManifestGraph, Mirror, Native, Passport, Quota, ReadPool, Release}

  def groups, do: Application.get_env(:kitsunebi, :release_groups, %{})

  def validate!(groups, self_url) when is_map(groups) do
    for {issuer, rule} <- groups do
      %{"origin" => origin, "mirrors" => mirrors, "copies" => copies} = rule
      nodes = [origin | mirrors]

      unless Regex.match?(~r/\Akitsulan:[a-f0-9]{64}\z/, issuer) and map_size(rule) == 3 and
               is_list(mirrors) and length(mirrors) in 1..15 and is_integer(copies) and
               copies in 1..length(nodes) and
               self_url in nodes and Enum.uniq(nodes) == nodes and Enum.all?(nodes, &address?/1) do
        raise ArgumentError, "invalid KITSUNEBI_RELEASE_GROUPS or KITSUNEBI_PUBLIC_URL"
      end
    end

    :ok
  end

  defp address?(s) when is_binary(s) do
    case URI.new(s) do
      {:ok, %URI{scheme: scheme, host: h, port: port, userinfo: nil, query: nil, fragment: nil}}
      when is_binary(h) and h != "" and port in 1..65535 ->
        not String.ends_with?(s, "/") and
          (scheme == "https" or (scheme == "http" and h in ["127.0.0.1", "::1", "localhost"]))

      _ ->
        false
    end
  end

  defp address?(_), do: false

  defp local, do: Application.get_env(:kitsunebi, :public_url)

  def init do
    validate!(groups(), local())
    :ets.new(__MODULE__, [:named_table, :public, :set, read_concurrency: true])
  end

  defp tokens(issuer) do
    for [token] <-
          Index.query(
            """
            SELECT r.token FROM releases r JOIN public_namespaces p ON r.ns=p.ns
            WHERE p.issuer=?1 ORDER BY p.name,r.name
            """,
            [issuer]
          ),
        do: token
  end

  # Не отдаём закешированные указатели после отзыва или закрытия пространства.
  def inventory(issuer) do
    case :ets.lookup(__MODULE__, issuer) do
      [{_, snapshot}] ->
        if Map.has_key?(groups(), issuer) and
             snapshot.expires > System.monotonic_time(:millisecond) do
          visible = MapSet.new(tokens(issuer))

          %{
            node: local(),
            group: fingerprint(issuer),
            ready: Enum.filter(snapshot.ready, &MapSet.member?(visible, &1)),
            sources:
              for(
                [token] <-
                  Index.query(
                    """
                    SELECT s.token FROM release_sources s JOIN public_namespaces p ON p.ns=s.ns
                    WHERE p.issuer=?1
                    """,
                    [issuer]
                  ),
                do: token
              ),
            declined: snapshot.declined
          }
        end

      [] ->
        nil
    end
  end

  defp complete?(_, %{manifest: nil}), do: true

  defp complete?(ns, p) do
    with {:ok, objects} <- ManifestGraph.resolve(ns, p.manifest) do
      ReadPool.read(fn q ->
        Enum.all?(objects, fn {hash, size} ->
          q.("SELECT size FROM objects WHERE ns=?1 AND hash=?2 AND refs>0 AND on_node=1", [
            ns,
            {:blob, hash}
          ]) == [[size]]
        end)
      end) == true
    else
      _ -> false
    end
  end

  defp snapshot(issuer, declined) do
    ready =
      for token <- tokens(issuer),
          {:ok, %{issuer: ^issuer} = p} <- [Release.verify(token)],
          complete?(Index.ns_key(issuer, p.namespace), p),
          do: token

    ttl =
      case Application.get_env(:kitsunebi, :mirror_interval_ms, 300_000) do
        :infinity -> 600_000
        ms -> max(ms * 3, 30_000)
      end

    :ets.insert(
      __MODULE__,
      {issuer,
       %{ready: ready, declined: declined, expires: System.monotonic_time(:millisecond) + ttl}}
    )

    ready
  end

  defp id(token), do: Base.encode16(Native.blake3_hash(token), case: :lower)

  def fingerprint(issuer) do
    rule = Map.fetch!(groups(), issuer)
    id(Jason.encode!([issuer, rule["origin"], Enum.sort(rule["mirrors"]), rule["copies"]]))
  end

  def report do
    for issuer <- Map.keys(groups()) |> Enum.sort() do
      case :ets.lookup(__MODULE__, {:report, issuer}) do
        [{_, result}] -> result
        [] -> %{issuer: issuer, checked_at: nil}
      end
    end
  end

  def sync(issuer, rule) do
    me = local()

    previous =
      case :ets.lookup(__MODULE__, issuer) do
        [{_, s}] -> s.declined
        [] -> []
      end

    ready = snapshot(issuer, previous)
    nodes = [rule["origin"] | rule["mirrors"]]

    peers =
      (nodes -- [me])
      |> Task.async_stream(&inventory_from(&1, issuer),
        timeout: 7000,
        on_timeout: :kill_task,
        max_concurrency: 4,
        ordered: false
      )
      |> Enum.flat_map(fn
        {:ok, {url, tokens, blocked, sources}} -> [{url, tokens, blocked, sources}]
        _ -> []
      end)

    views = [{me, ready, MapSet.new()} | Enum.map(peers, fn {url, t, b, _} -> {url, t, b} end)]
    releases = latest(issuer, views)
    active = me != rule["origin"] and issuer not in Passport.trusted_issuers()

    attempts =
      for {pointer, token, holders} <- releases,
          active,
          me not in holders,
          selected?(rule, token, holders, views, me, pointer) do
        # При восстановлении сначала используем зеркала.
        sources = Enum.sort_by(holders, &(&1 == rule["origin"]))

        result =
          copy(pointer, token, sources, fn bytes, objects ->
            reclaim(rule, releases, pointer, bytes, objects)
          end)

        {token, result}
      end

    # Подписанные адреса передаём клиентам. Сам узел ходит только к партнёрам из настройки.
    if active do
      for {_, _, _, sources} <- peers,
          token <- sources,
          is_binary(token) and byte_size(token) <= 4096,
          {:ok, %{issuer: ^issuer}} <- [Release.verify_sources(token)] do
        Release.put_sources(token)
      end
    end

    declined = for {token, result} <- attempts, result != :ok, do: id(token)
    current = if attempts != [] or previous != [], do: snapshot(issuer, declined), else: ready
    local_tokens = MapSet.new(current)

    counts =
      for {p, token, holders} <- releases, p.manifest != nil do
        count = length(holders -- [me]) + if(MapSet.member?(local_tokens, token), do: 1, else: 0)

        %{
          namespace: p.namespace,
          name: p.name,
          seq: p.seq,
          copies: count,
          missing: max(0, rule["copies"] - count),
          declined: id(token) in declined
        }
      end

    :ets.insert(
      __MODULE__,
      {{:report, issuer},
       %{
         issuer: issuer,
         checked_at: System.system_time(:second),
         target: rule["copies"],
         nodes: length(nodes),
         reachable: length(views),
         releases: counts
       }}
    )

    :ok
  end

  defp inventory_from(url, issuer) do
    path = "/v1/public/replicas/" <> issuer

    group = fingerprint(issuer)

    case Mirror.get_json([url], path, 3000) do
      {:ok,
       %{"node" => ^url, "group" => ^group, "ready" => tokens, "declined" => declined} = data}
      when is_list(tokens) and is_list(declined) ->
        sources = Map.get(data, "sources", [])
        if is_list(sources), do: {url, tokens, MapSet.new(declined), sources}

      _ ->
        nil
    end
  end

  defp latest(issuer, views) do
    for {url, tokens, _} <- views,
        token <- tokens,
        is_binary(token) and byte_size(token) <= 4096,
        {:ok, %{issuer: ^issuer} = p} <- [Release.verify(token)] do
      {p, token, url}
    end
    |> Enum.group_by(fn {p, _, _} -> {p.namespace, p.name} end)
    |> Enum.sort()
    |> Enum.flat_map(fn {_, entries} ->
      {p, token, _} = Enum.max_by(entries, fn {ptr, _, _} -> ptr.seq end)

      unless Enum.any?(entries, fn {ptr, t, _} -> ptr.seq == p.seq and t != token end) do
        [{p, token, Enum.uniq(for {_, ^token, node} <- entries, do: node)}]
      else
        []
      end
    end)
  end

  defp selected?(_, _, _, _, _, %{manifest: nil}), do: true

  defp selected?(rule, token, holders, views, me, p) do
    missing = rule["copies"] - length(holders)
    fingerprint = id(token)

    candidates =
      for {url, _, blocked} <- views,
          url in rule["mirrors"] and url not in holders,
          not MapSet.member?(blocked, fingerprint),
          do: url

    current = Release.seq(Index.ns_key(p.issuer, p.namespace), p.name)

    (is_integer(current) and current < p.seq) or
      (missing > 0 and me in Enum.take(rank(candidates, p), missing))
  end

  def rank(nodes, p) do
    Enum.sort_by(nodes, fn url ->
      Native.blake3_hash(Jason.encode!([p.issuer, p.namespace, p.name, url]))
    end)
  end

  # Порядок один для всех узлов. Зеркало уступает только копиям,
  # стоящим строго выше него. При разделении сети не бросаем монетку.
  defp reclaim(rule, releases, incoming, bytes, objects) do
    quota = Quota.get(incoming.issuer)
    total = Enum.sum_by(objects, &elem(&1, 1))
    me = local()

    if quota.max_bytes && total <= quota.max_bytes do
      for {p, token, holders} <- releases,
          p.manifest != nil,
          me in holders,
          {p.namespace, p.name} != {incoming.namespace, incoming.name},
          length(holders) > rule["copies"],
          Quota.get(incoming.issuer).remaining_bytes < bytes do
        origin = rule["origin"]
        order = Enum.filter([origin], &(&1 in holders)) ++ rank(holders -- [origin], p)
        required = Enum.take(order, rule["copies"])
        ns = Index.ns_key(p.issuer, p.namespace)

        with false <- me in required,
             {:ok, graph} <- ManifestGraph.resolve(ns, p.manifest),
             true <- Enum.all?(required, &Mirror.verify_copy(&1, graph)),
             true <- Enum.all?(required, &confirmed?(&1, p.issuer, token)) do
          Mirror.evict(
            p,
            token,
            bytes,
            if(p.namespace == incoming.namespace, do: objects, else: %{})
          )
        end
      end
    end
  end

  defp confirmed?(url, issuer, token) do
    case inventory_from(url, issuer) do
      {^url, tokens, _, _} -> token in tokens
      _ -> false
    end
  end

  defp copy(p, token, holders, reclaim) do
    ns = Index.ns_key(p.issuer, p.namespace)

    cond do
      not Kitsunebi.Store.public?(ns) and
          Index.query("SELECT 1 FROM objects WHERE ns=?1 AND refs>0 LIMIT 1", [ns]) != [] ->
        :private

      Index.query(
        """
        SELECT 1 FROM releases WHERE ns=?1 AND name=?2 AND seq>=?3 AND token<>?4
        UNION ALL SELECT 1 FROM replica_floors WHERE ns=?1 AND name=?2 AND seq>=?3 AND token<>?4
        """,
        [
          ns,
          p.name,
          p.seq,
          token
        ]
      ) != [] ->
        :stale

      true ->
        case Mirror.replicate(p, token, holders, reclaim) do
          :ok -> :ok
          _ -> :declined
        end
    end
  end
end
