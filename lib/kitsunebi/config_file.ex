# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ConfigFile do
  @moduledoc "Строгий разбор kitsunebi.conf без исполнения кода и подстановок."
  @fields %{
    "profile" => {"profile", :name},
    "mirror" => {"mirror_bps", :rate},
    "disk_read" => {"read_bps", :rate},
    "disk_write" => {"write_bps", :rate},
    "swarm_download" => {"peer_down_bps", :rate},
    "swarm_upload" => {"peer_up_bps", :rate},
    "target" => {"target_ms", %{"ms" => 1, "s" => 1000}},
    "hold" => {"hold_seconds", %{"s" => 1, "m" => 60}},
    "floor" => {"floor_percent", %{"%" => 1}}
  }

  alias Kitsunebi.ConfigFile.Parser
  import Kitsunebi.ConfigFile.Parser, only: [fail: 3]

  @sizes %{
    "B" => 1,
    "KiB" => 1024,
    "MiB" => 1_048_576,
    "GiB" => 1_073_741_824,
    "TiB" => 1_099_511_627_776
  }
  @seconds %{"s" => 1, "m" => 60, "h" => 3600}
  @schema %{
    "resources" => @fields,
    "server" => %{
      "bind" => {"BIND", :ip},
      "listen" => {"PORT", :port},
      "wss" => {"WSS", :switch},
      "public_url" => {"PUBLIC_URL", :url}
    },
    "storage" => %{
      "path" => {"DATA_DIR", :path},
      "reserve" => {"DISK_RESERVE_BYTES", @sizes},
      "cache" => {"CHUNK_CACHE_BYTES", @sizes},
      "layout" => {"SHARD_LAYOUT", ~w(aligned packed)},
      "traffic_path" => {"TRAFFIC_DIR", :path}
    },
    "swarm" => %{
      "enabled" => {"PEER_ENABLED", :switch},
      "peer_url" => {"PEER_URL", :url},
      "token_file" => {"PEER_TOKEN_FILE", :path},
      "recall_path" => {"RECALL_DIR", :path},
      "discovery" => {"MDNS", {:enum, %{"lan" => "1", "off" => "0"}}},
      "host" => {"MDNS_HOST", :host},
      "port" => {"MDNS_PORT", :port},
      "interfaces" => {"MDNS_INTERFACES", :interfaces}
    },
    "replication" => %{
      "mode" => {"REPLICATION_MODE", ~w(mirror off)},
      "interval" => {"MIRROR_INTERVAL", @seconds},
      "follow" => {"FOLLOW", :follow},
      "patches" =>
        {"UPDATE_MIRROR", {:enum, %{"apply" => "apply-only", "generate" => "1", "off" => "off"}}}
    }
  }

  def read(path) do
    blocks = Parser.read(path)
    if map_size(blocks) == 0, do: fail(path, 1, "empty configuration")

    {resources, settings} =
      Enum.reduce(blocks, {nil, %{}}, fn {name, {file, line, fields}}, {resources, settings} ->
        schema = Map.get(@schema, name) || fail(file, line, "unknown block")
        if map_size(fields) == 0, do: fail(file, line, "empty block")

        values =
          Map.new(fields, fn {key, {raw, i}} ->
            {dest, type} = Map.get(schema, key) || fail(file, i, "unknown directive in #{name}")
            {dest, parse_value(raw, type) || fail(file, i, "invalid #{name}.#{key}")}
          end)

        if name == "resources" do
          if Kitsunebi.Resources.validate(values) == :error,
            do: fail(file, line, "invalid resources profile or limits")

          {values, settings}
        else
          {resources, Map.merge(settings, values)}
        end
      end)

    env = Map.new(settings, fn {key, v} -> {"KITSUNEBI_" <> key, to_string(v)} end)
    {:ok, %{resources: resources, env: env, blocks: blocks}}
  catch
    {:config, msg} -> {:error, msg}
  end

  defp address(raw) do
    case :inet.parse_strict_address(String.to_charlist(raw)) do
      {:ok, ip} -> ip
      _ -> nil
    end
  end

  defp override("BIND") do
    Enum.find(["KITSUNEBI_BIND", "BIND"], &System.get_env/1)
  end

  defp override(key) do
    name = "KITSUNEBI_" <> key
    if System.get_env(name), do: name
  end

  def bind!(env) do
    name = override("BIND")
    raw = if name, do: System.fetch_env!(name), else: Map.get(env, "KITSUNEBI_BIND", "0.0.0.0")
    address(raw) || raise ArgumentError, "BIND requires an IPv4 or IPv6 address without a port"
  end

  defp parse_value(raw, :ip), do: if(address(raw), do: raw)
  defp parse_value(raw, :name), do: raw

  defp parse_value(raw, :switch),
    do: %{"on" => "1", "true" => "1", "off" => "0", "false" => "0"}[raw]

  defp parse_value(raw, :path) do
    if Path.type(raw) == :absolute and not Regex.match?(~r/[[:cntrl:]]/, raw), do: raw
  end

  defp parse_value(raw, :url) do
    case URI.new(raw) do
      {:ok, %URI{scheme: scheme, host: h, port: p, userinfo: nil, query: nil, fragment: nil}}
      when scheme in ["https", "http"] and is_binary(h) and h != "" and p in 1..65535 ->
        raw

      _ ->
        nil
    end
  end

  defp parse_value(raw, :host) do
    if Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local\z/i, raw), do: raw
  end

  defp parse_value(raw, :interfaces) do
    list = String.split(raw, ",")

    if length(list) in 1..16 and
         Enum.all?(list, &Regex.match?(~r/\A[a-zA-Z0-9_.:-]{1,128}\z/, &1)),
       do: raw
  end

  defp parse_value(raw, :follow) do
    if Enum.all?(String.split(raw, ","), fn entry ->
         case String.split(entry, "@", parts: 2) do
           [issuer, url] ->
             Regex.match?(~r/\Akitsulan:[0-9a-f]{64}\z/, issuer) and
               is_binary(parse_value(url, :url))

           _ ->
             false
         end
       end),
       do: raw
  end

  defp parse_value(raw, :port) when byte_size(raw) <= 5 do
    case Integer.parse(raw) do
      {n, ""} when n in 1..65535 -> n
      _ -> nil
    end
  end

  defp parse_value(_, :port), do: nil

  defp parse_value(raw, :rate),
    do:
      parse_value(raw, %{
        "B/s" => 1,
        "KiB/s" => 1024,
        "MiB/s" => 1_048_576,
        "GiB/s" => 1_073_741_824
      })

  defp parse_value(raw, list) when is_list(list), do: if(raw in list, do: raw)

  defp parse_value(raw, {:enum, values}), do: values[raw]

  defp parse_value(raw, units) when byte_size(raw) <= 20 do
    case Integer.parse(raw) do
      {n, suffix} when n >= 0 and is_map_key(units, suffix) ->
        factor = Map.fetch!(units, suffix)

        if is_integer(factor) and n * factor <= 9_223_372_036_854_775_807 and
             (units != @seconds or (n * factor) in 1..4_294_967),
           do: n * factor

      _ ->
        nil
    end
  end

  defp parse_value(_, _), do: nil

  def load!(path) do
    case read(path) do
      {:ok, config} -> config
      {:error, msg} -> raise ArgumentError, msg
    end
  end

  def cli_check do
    inspect_file!(System.fetch_env!("KN_CHECK_FILE"), System.get_env("KN_CHECK_MODE") == "-T")
  rescue
    error in ArgumentError ->
      IO.puts(:stderr, error.message)
      System.halt(1)
  end

  def cli_reload do
    case Kitsunebi.Resources.reload() do
      {:ok, _} -> IO.puts("OK: resources")
      {:error, error} -> raise ArgumentError, error
    end
  end

  def cli_status do
    r = Kitsunebi.Resources.report()
    IO.puts("kitsunebi running")

    if Application.get_env(:kitsunebi, :port),
      do: IO.puts("HTTP bind: #{:inet.ntoa(Application.fetch_env!(:kitsunebi, :bind))}")

    IO.puts("HTTP port: #{Application.get_env(:kitsunebi, :port) || "off"}")
    IO.puts("chunk cache: #{Application.get_env(:kitsunebi, :chunk_cache_bytes, 0)} B")
    IO.puts("resources: #{r.config["profile"]} (#{r.source})")
    IO.puts("slow responses: #{r.slow}/#{r.samples}, hold: #{r.hold_seconds}s")

    for {key, rate} <- Enum.sort(r.effective),
        do: IO.puts("#{key}: #{if rate == 0, do: "off", else: "#{rate} B/s"}")
  end

  def check!(path), do: inspect_file!(path, false)

  def inspect_file!(path, dump) do
    config = load!(path)
    validate_dependencies!(config)

    if dump do
      for {name, {_, _, fields}} <- Enum.sort(config.blocks) do
        IO.puts("#{name} {")

        for {key, {raw, _}} <- Enum.sort(fields) do
          {env, _} = @schema[name][key]
          overridden = name != "resources" and override(env)

          display =
            if key in ["token_file", "peer_url", "follow", "public_url"],
              do: "<redacted>",
              else: raw

          suffix = if overridden, do: " // overridden by #{overridden}", else: ""
          IO.puts("    #{key} = #{Jason.encode!(display)};#{suffix}")
        end

        IO.puts("}")
      end
    else
      IO.puts("OK: " <> Enum.join(Enum.sort(Map.keys(config.blocks)), ", "))
    end
  end

  def validate_dependencies!(%{env: env}) do
    bind!(env)
    get = fn name -> System.get_env("KITSUNEBI_" <> name) || env["KITSUNEBI_" <> name] end

    if get.("PEER_ENABLED") == "1" and get.("PEER_URL") in [nil, ""],
      do: raise(ArgumentError, "swarm.enabled requires a peer URL")

    if get.("MDNS") == "1" and
         Enum.any?(~w(MDNS_HOST MDNS_INTERFACES MDNS_WORKER), &(get.(&1) in [nil, ""])),
       do:
         raise(ArgumentError, "LAN discovery requires host, interfaces and KITSUNEBI_MDNS_WORKER")

    if env["KITSUNEBI_UPDATE_MIRROR"] && get.("UPDATE_MIRROR") in ["1", "apply-only"] do
      worker = System.get_env("KITSUNEBI_UPDATE_WORKER") || "/opt/kitsunebi/kn-update-worker"

      unless System.find_executable(Path.expand(worker)),
        do: raise(ArgumentError, "patches require an executable update worker")
    end

    :ok
  end
end
