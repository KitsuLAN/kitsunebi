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

defmodule RotateFixture do
  @behaviour Kitsunebi.UpdateAnalyzer
  def spans(a, _b) do
    n = File.stat!(a).size
    [{1, 0, n - 1}, {0, n - 1, 1}]
  end
end

for mode <- [:map, :delta, :analyzed] do
  if mode == :analyzed, do: Application.put_env(:kitsunebi, :update_analyzers, [RotateFixture])

  {us, :ok} =
    :timer.tc(fn ->
      :ok = Updates.enqueue(ns, old, new, if(mode == :analyzed, do: :delta, else: mode))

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

compressed = :binary.copy("kn-boot-", 262_144)
boot = save.(compressed)

blocks =
  for i <- 0..5,
      into: <<>>,
      do: binary_part(a, i * 262_144, 262_144) <> :binary.copy(<<i>>, 786_432)

large = blocks <> :binary.copy("z", 731)
indexed = save.(large)
shift_target = a <> :binary.copy("t", 731)
shifted = save.(shift_target)
<<left::binary-size(1_048_576), right::binary>> = shift_target

File.write!(
  Path.join(dir, "source"),
  :binary.copy("p", 37) <> left <> :binary.copy("x", 123) <> right
)

for {kind, from, to, enqueue} <- [
      {"rolling", shifted, shifted, fn -> Updates.rolling(ns, shifted) end},
      {"bootstrap", indexed, indexed, fn -> Updates.bootstrap(ns, indexed) end},
      {"bootstrap", boot, boot, fn -> Updates.bootstrap(ns, boot) end},
      {"range-16384-524288", old, new, fn -> Updates.range(ns, old, new, 16384, 524_288) end}
    ] do
  {us, :ok} =
    :timer.tc(fn ->
      :ok = enqueue.()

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

  {:ok, _, doc} = Updates.lookup(:public, from, to, kind)
  IO.inspect({kind, us, doc.artifacts[kind].size})
end

{:ok, pid} = Bandit.start_link(plug: Kitsunebi.HTTP.Router, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_, port}} = ThousandIsland.listener_info(pid)

{_, 0} =
  System.cmd(
    Path.join(dir, "client"),
    [
      "http://127.0.0.1:#{port}",
      hex.(old),
      hex.(new),
      to_string(byte_size(b)),
      dir,
      hex.(boot),
      hex.(indexed),
      to_string(byte_size(large)),
      hex.(shifted)
    ],
    into: IO.stream()
  )

^shift_target = File.read!(Path.join(dir, "shifted"))
^shift_target = File.read!(Path.join(dir, "clean"))
^large = File.read!(Path.join(dir, "completed"))
^large = File.read!(Path.join(dir, "planned"))
^large = File.read!(Path.join(dir, "whole"))
^b = File.read!(Path.join(dir, "upgraded"))
^b = File.read!(Path.join(dir, "mapped"))
^compressed = File.read!(Path.join(dir, "installed"))
^b = File.read!(Path.join(dir, "out"))
IO.puts("verified update OK")
