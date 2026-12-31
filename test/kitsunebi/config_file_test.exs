# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ConfigFileTest do
  use ExUnit.Case, async: false
  alias Kitsunebi.ConfigFile
  import ExUnit.CaptureIO

  @moduletag :tmp_dir

  defp write(dir, text) do
    path = Path.join(dir, "node.conf")
    File.write!(path, text)
    path
  end

  test "legacy and Graft examples resolve the same resource limits" do
    legacy = ConfigFile.load!("examples/kitsunebi.conf")
    graft = ConfigFile.load!("examples/node/kitsunebi.conf")

    assert Kitsunebi.Resources.validate(legacy.resources) ==
             Kitsunebi.Resources.validate(graft.resources)

    assert graft.env["KITSUNEBI_CHUNK_CACHE_BYTES"] == "536870912"
    assert graft.env["KITSUNEBI_MIRROR_INTERVAL"] == "300"
  end

  test "quoted paths and URLs keep punctuation, dump omits addresses and token paths", %{
    tmp_dir: dir
  } do
    file =
      write(dir, ~S"""
      /* ignored
      storage { path = "/ignored"; } */
      storage { path = "/path with # and ; and }"; } // preserved
      swarm { peer_url = "http://localhost:4300"; token_file = "/secret/token"; }
      server { public_url = "https://example.test/hidden"; }
      """)

    assert ConfigFile.load!(file).env["KITSUNEBI_DATA_DIR"] == "/path with # and ; and }"
    dump = capture_io(fn -> ConfigFile.inspect_file!(file, true) end)
    assert dump =~ "<redacted>"
    for value <- ["/secret", "localhost", "hidden"], do: refute(dump =~ value)
  end

  test "relative imports and sorted globs reject duplicates, traversal, links and cycles", %{
    tmp_dir: dir
  } do
    File.mkdir!(Path.join(dir, "conf.d"))
    part = Path.join(dir, "conf.d/one.conf")
    File.write!(part, "server {listen 4444;}")
    file = write(dir, "include conf.d/*.conf;")
    assert ConfigFile.load!(file).env["KITSUNEBI_PORT"] == "4444"
    File.write!(Path.join(dir, "conf.d/two.conf"), "server {listen 3333;}")
    assert {:error, "two.conf: line 1: duplicate block"} = ConfigFile.read(file)
    File.ln_s!(part, Path.join(dir, "link.conf"))

    for entry <- [
          "#import \"node.conf\";",
          "#import node.conf;",
          "include ../one.conf;",
          "include /etc/group;",
          "include link.conf;",
          "include none.conf;",
          "include conf.d/one.conf; include conf.d/one.conf;"
        ] do
      assert {:error, _} = ConfigFile.read(write(dir, entry))
    end
  end

  test "unknown or malformed input is never partly applied", %{tmp_dir: dir} do
    for bad <- [
          "server {listen 65536;}",
          "server {listen = 0;}",
          "server {listen 1;listen 2;}",
          "server { wss = true }",
          "storage {path relative;}",
          "storage {cache 1GB;}",
          "replication {interval 0s;}",
          "resources {profile cdn; floor 0%;}",
          "swarm { peer_url = \"https://name:hidden@example.test/\";}",
          "server {listen 2;} /*",
          "server {listen 2;} stray",
          "server {listen = eval(42);}",
          "storage {path \"/broken;}",
          String.duplicate("x", 65537)
        ] do
      assert {:error, reason} = ConfigFile.read(write(dir, bad))
      refute reason =~ "hidden"
    end
  end

  test "file defaults pass through runtime configuration, environment wins", %{tmp_dir: dir} do
    file =
      write(dir, """
      server { listen = 4222; wss true; }
      storage {path = "/files"; reserve 7GiB; cache 3MiB; layout packed;}
      replication {mode mirror; interval 2m; patches apply;}
      swarm {enabled on; peer_url "http://localhost:4300"; token_file "/keys/token";}
      """)

    env = %{
      "KITSUNEBI_CONFIG" => file,
      "KITSUNEBI_DISK_RESERVE_BYTES" => nil,
      "KITSUNEBI_PORT" => "4567",
      "KITSUNEBI_UPDATE_WORKER" => System.find_executable("true"),
      "KITSUNEBI_DATA_DIR" => dir
    }

    prev = Map.new(env, fn {k, _} -> {k, System.get_env(k)} end)
    on_exit(fn -> System.put_env(prev) end)
    System.put_env(env)
    config = Config.Reader.read!("config/runtime.exs", env: :test)[:kitsunebi]
    assert config[:port] == 4567 and config[:wss]
    assert config[:data_dir] == dir
    assert config[:disk_reserve_bytes] == 7 * 1_073_741_824
    assert config[:chunk_cache_bytes] == 3 * 1_048_576
    assert config[:shard_layout] == :packed
    assert config[:mirror_interval_ms] == 120_000
    assert config[:updates][:mirror] and not config[:updates][:generate]
    assert config[:peer_url] == "http://localhost:4300"
    System.put_env("KITSUNEBI_DISK_RESERVE_BYTES", "2147483648")

    assert Config.Reader.read!("config/runtime.exs", env: :test)[:kitsunebi][:disk_reserve_bytes] ==
             2_147_483_648
  end

  test "bind selects the HTTP socket independently of the port", %{tmp_dir: dir} do
    file = write(dir, ~s(server { bind "127.0.0.1"; listen 4211; }))

    env = %{
      "KITSUNEBI_CONFIG" => file,
      "KITSUNEBI_BIND" => nil,
      "BIND" => nil,
      "KITSUNEBI_PORT" => nil
    }

    prev = Map.new(env, fn {k, _} -> {k, System.get_env(k)} end)
    old = Application.get_all_env(:kitsunebi)

    on_exit(fn ->
      System.put_env(prev)

      for key <- [:bind, :port] do
        if Keyword.has_key?(old, key),
          do: Application.put_env(:kitsunebi, key, old[key]),
          else: Application.delete_env(:kitsunebi, key)
      end
    end)

    System.put_env(env)
    assert ConfigFile.bind!(%{}) == {0, 0, 0, 0}

    for {vars, ip, family} <- [
          {%{}, {127, 0, 0, 1}, :inet},
          {%{"BIND" => "::1"}, {0, 0, 0, 0, 0, 0, 0, 1}, :inet6},
          {%{"KITSUNEBI_BIND" => "127.0.0.1"}, {127, 0, 0, 1}, :inet}
        ] do
      System.put_env(vars)
      cfg = Config.Reader.read!("config/runtime.exs", env: :test)[:kitsunebi]
      assert cfg[:bind] == ip and cfg[:port] == 4211
      Application.put_env(:kitsunebi, :bind, cfg[:bind])
      Application.put_env(:kitsunebi, :port, 0)
      [child] = Kitsunebi.Application.http()
      pid = start_supervised!(child, id: family)
      assert {:ok, {^ip, port}} = ThousandIsland.listener_info(pid)
      assert {:ok, socket} = :gen_tcp.connect(ip, port, [family], 2000)
      :gen_tcp.close(socket)
      stop_supervised!(family)
    end

    System.delete_env("KITSUNEBI_BIND")
    assert capture_io(fn -> ConfigFile.inspect_file!(file, true) end) =~ "overridden by BIND"
    System.put_env("BIND", "localhost")

    assert_raise ArgumentError, ~r/BIND/, fn ->
      Config.Reader.read!("config/runtime.exs", env: :test)
    end

    assert_raise ArgumentError, ~r/BIND/, fn -> ConfigFile.check!(file) end

    for bad <- ["localhost", "127.1", "127.0.0.1:8080", "[::1]", "999.1.1.1"] do
      assert {:error, msg} = ConfigFile.read(write(dir, ~s(server { bind "#{bad}"; })))
      assert msg =~ "invalid server.bind"
    end
  end
end
