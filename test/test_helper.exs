ExUnit.start()

defmodule SwarmFixture do
  def aliases(%{"action" => action, "sub" => id} = c)
      when action in ["cas:swarm4", "cas:swarm_state", "cas:revoke_swarm"] do
    alias_for = fn scope ->
      :crypto.hash(:sha256, Jason.encode!([scope, id])) |> Base.url_encode64(padding: false)
    end

    c = Map.put(c, "sub", alias_for.(c["namespace"]))
    if action == "cas:swarm4", do: Map.put_new(c, "source", alias_for.(c["resource"])), else: c
  end

  def aliases(c), do: c
end

defmodule ChunkCacheFixture do
  # Only for synchronous tests which require an empty cache of a specific size.
  def start!(bytes) do
    alias Kitsunebi.ChunkCache

    if ChunkCache.enabled?() do
      :ok = Supervisor.terminate_child(Kitsunebi.Supervisor, ChunkCache)

      ExUnit.Callbacks.on_exit(fn ->
        {:ok, _} = Supervisor.restart_child(Kitsunebi.Supervisor, ChunkCache)
      end)
    end

    ExUnit.Callbacks.start_supervised!({ChunkCache, bytes})
  end
end
