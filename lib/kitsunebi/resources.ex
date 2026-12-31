# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Resources do
  @moduledoc """
  Бюджеты фоновой работы. HTTP только увеличивает счётчики. Кредиты общие
  для всех фоновых задач узла. Спит вызывающий процесс вне транзакций.
  """
  use GenServer
  alias Kitsunebi.Index

  @mib 1_048_576
  @rates ~w(mirror_bps read_bps write_bps peer_down_bps peer_up_bps)
  @profiles %{
    "off" => [0, 0, 0, 0, 0],
    "cdn" => [4, 8, 4, 2, 1],
    "balanced" => [16, 32, 16, 8, 4],
    "archive" => [32, 64, 32, 16, 8]
  }
  @defaults %{"target_ms" => 40, "floor_percent" => 25, "hold_seconds" => 5}
  @off %{"profile" => "off"}

  def start_link(_), do: GenServer.start_link(__MODULE__, [], name: __MODULE__)
  def report, do: GenServer.call(__MODULE__, :report)
  def configure(value), do: GenServer.call(__MODULE__, {:set, value})

  def validate(%{"profile" => name} = opts) when is_map_key(@profiles, name) do
    rates =
      Map.new(Enum.zip(@rates, Map.fetch!(@profiles, name)), fn {key, v} -> {key, v * @mib} end)

    base = Map.merge(rates, @defaults) |> Map.put("profile", name)
    spec = Map.merge(base, opts)

    if map_size(spec) == map_size(base) and
         (name != "off" or opts == @off) and
         spec["target_ms"] in 1..60_000 and spec["floor_percent"] in 1..100 and
         spec["hold_seconds"] in 1..3600 and
         Enum.all?(@rates, fn key -> name == "off" or spec[key] in 65_536..2_000_000_000 end),
       do: {:ok, spec},
       else: :error
  end

  def validate(_), do: :error

  def reload, do: GenServer.call(__MODULE__, :reload)
  defp file, do: Application.get_env(:kitsunebi, :resources_file)

  @impl true
  def init(_) do
    {file, override} =
      case file() do
        nil ->
          case Index.query("SELECT value FROM settings WHERE name='resources'") do
            [] -> {@off, nil}
            [[v]] -> {@off, Jason.decode!(v)}
          end

        path ->
          startup =
            Application.get_env(:kitsunebi, :startup_config) || Kitsunebi.ConfigFile.load!(path)

          {startup.resources || @off, nil}
      end

    Process.send_after(self(), :tick, 1000)
    {:ok, install(file, override)}
  end

  defp install(file, override) do
    {:ok, opts} = validate(override || file)
    counters = :counters.new(2, [:atomics])

    state = %{
      base: file,
      override: override,
      config: opts,
      counters: counters,
      samples: 0,
      slow: 0,
      hold: 0,
      bytes: %{},
      slots: %{}
    }

    publish(state)
  end

  defp publish(s) do
    rates =
      Map.new(@rates, fn key ->
        {key,
         if(s.hold > 0,
           do: div(s.config[key] * s.config["floor_percent"], 100),
           else: s.config[key]
         )}
      end)

    view =
      if s.config["profile"] != "off", do: {s.counters, s.config["target_ms"], rates, s.hold > 0}

    :persistent_term.put(__MODULE__, view)
    Map.put(s, :rates, rates)
  end

  defp enabled, do: :persistent_term.get(__MODULE__, nil)
  def busy?, do: match?({_, _, _, true}, enabled())

  def peer_rates do
    case enabled() do
      nil -> {0, 0}
      {_, _, r, _} -> {r["peer_down_bps"], r["peer_up_bps"]}
    end
  end

  def call(conn, _) do
    case {enabled(), conn.method, conn.path_info} do
      {nil, _, _} ->
        conn

      {policy, "GET", ["v1", "public", hex | tail]}
      when byte_size(hex) == 64 and tail in [[], ["verified"]] ->
        watch(conn, policy)

      {policy, "GET", ["v1", "ns", _, "blob", _ | tail]} when tail in [[], ["verified"]] ->
        watch(conn, policy)

      _ ->
        conn
    end
  end

  defp watch(conn, {c, target, _, _}) do
    at = System.monotonic_time(:microsecond)

    Plug.Conn.register_before_send(conn, fn response ->
      if response.status in [200, 206, 503] do
        slow = response.status == 503 or System.monotonic_time(:microsecond) - at > target * 1000
        :counters.add(c, if(slow, do: 2, else: 1), 1)
      end

      response
    end)
  end

  @impl true
  def handle_info(:tick, s) do
    [fast, slow] =
      for i <- 1..2 do
        n = :counters.get(s.counters, i)
        :counters.sub(s.counters, i, n)
        n
      end

    total = fast + slow

    hold =
      if total >= 8 and slow * 20 >= total, do: s.config["hold_seconds"], else: max(0, s.hold - 1)

    next = %{s | samples: total, slow: slow, hold: hold}
    Process.send_after(self(), :tick, 1000)
    changed = s.hold == 0 != (hold == 0)
    {:noreply, if(changed, do: publish(next), else: next)}
  end

  defp view(s) do
    %{
      source: if(file(), do: "file", else: "settings"),
      config: s.config,
      override: s.override,
      base: s.base,
      effective: s.rates,
      samples: s.samples,
      slow: s.slow,
      hold_seconds: s.hold,
      granted_bytes: s.bytes
    }
  end

  @impl true
  def handle_call(:report, _, s), do: {:reply, view(s), s}

  def handle_call(:reload, _, s) do
    startup = Application.get_env(:kitsunebi, :startup_config, %{env: %{}})

    case file() && Kitsunebi.ConfigFile.read(file()) do
      {:ok, %{env: env}} when env != startup.env ->
        {:reply, {:error, "restart required for changes outside resources"}, s}

      {:ok, parsed} ->
        base = parsed.resources || @off
        next = if base == s.base and is_nil(s.override), do: s, else: install(base, nil)

        if Application.get_env(:kitsunebi, :startup_config) do
          Application.put_env(
            :kitsunebi,
            :startup_config,
            Map.put(startup, :resources, parsed.resources)
          )
        end

        {:reply, {:ok, view(next)}, next}

      nil ->
        {:reply, {:error, "KITSUNEBI_CONFIG is unset"}, s}

      {:error, _} = error ->
        {:reply, error, s}
    end
  end

  def handle_call({:set, value}, _, s) do
    if file(), do: {:reply, :file_managed, s}, else: persist(value, s)
  end

  def handle_call({:take, key, n}, _, s) do
    rate = Map.fetch!(s.rates, key)
    now = System.monotonic_time(:millisecond)
    window = Integer.floor_div(now, 50)

    used =
      case s.slots[key] do
        {^window, count} -> count
        _ -> 0
      end

    grant = if rate == 0, do: n, else: min(n, max(0, div(rate, 20) - used))
    slots = Map.put(s.slots, key, {window, used + grant})
    bytes = Map.update(s.bytes, key, grant, &(&1 + grant))
    {:reply, {grant, 50 - Integer.mod(now, 50)}, %{s | slots: slots, bytes: bytes}}
  end

  defp persist(value, s) do
    if is_nil(value) or match?({:ok, _}, validate(value)) do
      if is_nil(value) do
        Index.query("DELETE FROM settings WHERE name='resources'")
      else
        Index.query(
          "INSERT INTO settings (name,value) VALUES ('resources',?1) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
          [Jason.encode!(value)]
        )
      end

      next = install(@off, value)
      {:reply, {:ok, view(next)}, next}
    else
      {:reply, :error, s}
    end
  end

  def take(key, n) when key in ["read_bps", "write_bps", "mirror_bps"] and n >= 0 do
    if n > 0 and not is_nil(enabled()) do
      {got, delay} = GenServer.call(__MODULE__, {:take, key, n}, :infinity)

      if got < n do
        Process.sleep(delay)
        take(key, n - got)
      end
    end

    :ok
  end
end
