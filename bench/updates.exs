# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test, do: raise("use test environment")
alias Kitsunebi.{Store, Index, Updates}
[dir] = System.argv()
ns = Index.ns_key("fixture", "updates")
:ok = Store.set_public(ns, "fixture", "updates", true)
a = for i <- 1..65536, into: <<>>, do: :crypto.hash(:sha256, <<i::32>>)
<<first, rest::binary>> = a
b = rest <> <<first>>

save = fn data ->
  {:ok, u} = Store.feed(Store.upload(ns, byte_size(data)), data)
  {:ok, %{hash: hash}} = Store.finish(u)
  {:ok, _} = Store.ref(ns, hash)
  hash
end

old = save.(a)
new = save.(b)
File.write!(Path.join(dir, "old"), a)
hex = fn h -> Base.encode16(h, case: :lower) end

for mode <- [:map, :delta] do
  {us, :ok} =
    :timer.tc(fn ->
      :ok = Updates.enqueue(ns, old, new, mode)

      Enum.reduce_while(1..3000, :timeout, fn _, _ ->
        case Updates.status() do
          %{running: false, last: result} ->
            {:halt, result}

          _ ->
            Process.sleep(5)
            {:cont, :timeout}
        end
      end)
    end)

  {:ok, _, doc} = Updates.lookup(:public, old, new)
  IO.inspect({mode, us, Map.new(doc.artifacts, fn {kind, item} -> {kind, item.size} end)})
end

{:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)

{_, 0} =
  System.cmd(
    Path.join(dir, "client"),
    ["http://127.0.0.1:#{port}", hex.(old), hex.(new), to_string(byte_size(b)), dir],
    into: IO.stream()
  )

^b = File.read!(Path.join(dir, "out"))
IO.puts("verified update OK")
