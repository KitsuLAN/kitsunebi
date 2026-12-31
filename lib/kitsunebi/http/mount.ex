# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.HTTP.Mount do
  @moduledoc false
  use GenServer
  alias Kitsunebi.{Snapshots, Index, Store, Native, Release}
  alias Kitsunebi.HTTP.Pack

  def private(ns, branch, revision, parts) do
    with true <- Snapshots.valid?(branch),
         {rev, ""} when rev in 0..9_223_372_036_854_775_807 <- Integer.parse(revision),
         {:ok, s} <- Snapshots.get(ns, branch, rev),
         {:ok, root} <- Base.decode16(s.manifest, case: :lower) do
      resolve(ns, root, s.revision, parts, &Snapshots.contains?(ns, branch, &1))
    else
      _ -> :not_found
    end
  end

  def public(issuer, namespace, name, parts) do
    ns = Index.ns_key(issuer, namespace)

    with [[token]] <-
           Index.query(
             "SELECT r.token FROM releases r JOIN public_namespaces p ON p.ns=r.ns WHERE r.ns=? AND r.name=? AND p.issuer=? AND p.name=?",
             [ns, name, issuer, namespace]
           ),
         {:ok, %{issuer: ^issuer, namespace: ^namespace, name: ^name, manifest: root, seq: seq}}
         when is_binary(root) <- Release.verify(token) do
      resolve(ns, root, seq, parts, fn h ->
        Index.query(
          "SELECT 1 FROM objects o JOIN public_namespaces p ON p.ns=o.ns WHERE o.ns=? AND o.hash=? AND o.refs>0",
          [ns, {:blob, h}]
        ) != []
      end)
    else
      _ -> :not_found
    end
  end

  defp resolve(ns, root, rev, parts, allowed) do
    with true <- Pack.valid?(parts),
         true <- allowed.(root),
         {:ok, %{on_node: true, size: size}} when size in 1..4_194_304 <- Store.stat(ns, root),
         {mode, %{"blake3" => hex, "size" => len}} <-
           GenServer.call(__MODULE__, {{ns, root, size}, Enum.join(parts, "/")}, 15000),
         {:ok, h} <- Base.decode16(hex, case: :lower),
         true <- allowed.(h),
         {:ok, %{on_node: true, size: ^len} = info} <- Store.stat(ns, h),
         {:ok, data, digest} <- read(mode, ns, h, len, parts) do
      {:ok, h, info, data, digest, rev}
    else
      :unavailable -> :unavailable
      {:ok, %{on_node: false}} -> :unavailable
      _ -> :not_found
    end
  rescue
    RuntimeError -> :unavailable
  catch
    :exit, {:timeout, _} -> :unavailable
  end

  # Cache only immutable indices. Branch, release, access and presence are
  # checked on every request. Serialize cold decodes and return one row only.
  @impl true
  def init(_), do: {:ok, []}

  def start_link(_), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl true
  def handle_call({key, path}, _from, cache) do
    case List.keytake(cache, key, 0) do
      {{_, index} = entry, rest} ->
        {:reply, lookup(index, path), [entry | rest]}

      nil ->
        case load(key) do
          {:ok, index} -> {:reply, lookup(index, path), [{key, index} | Enum.take(cache, 3)]}
          error -> {:reply, error, cache}
        end
    end
  end

  defp load({ns, root, size}) do
    raw = Store.stream(ns, root, 0, size - 1) |> Enum.join()

    with {:ok, _, []} <- Native.manifest_graph(root, raw),
         {:ok, %{"files" => files} = doc} when length(files) <= 16384 <- Jason.decode(raw) do
      case doc do
        %{"name" => "knf-mount", "files" => [%{"path" => "mount.knf"} = file]} ->
          {:ok, {:pack, file}}

        _ ->
          {:ok, Map.new(files, &{&1["path"], &1})}
      end
    else
      _ -> :not_found
    end
  rescue
    RuntimeError -> :unavailable
  end

  defp lookup({:pack, _} = pack, _), do: pack
  defp lookup(files, path), do: {:file, Map.get(files, path)}

  defp read(:pack, ns, h, len, parts), do: Pack.fetch(ns, h, len, parts)

  defp read(:file, ns, h, len, _) when len <= 65536 do
    data = if len == 0, do: "", else: Store.stream(ns, h, 0, len - 1) |> Enum.join()

    if byte_size(data) == len and Native.blake3_hash(data) == h,
      do: {:ok, data, h},
      else: :unavailable
  end

  defp read(_, _, _, _, _), do: :not_found
end
