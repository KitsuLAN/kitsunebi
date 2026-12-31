# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.Lan do
  @moduledoc "Optional DNS-SD announcement of the local HTTPS front end."
  use GenServer
  require Logger

  def children do
    case {Application.get_env(:kitsunebi, :lan_tls), Application.get_env(:kitsunebi, :mdns)} do
      {nil, opts} when is_list(opts) ->
        if Application.get_env(:kitsunebi, :port), do: [{__MODULE__, opts}], else: []

      {_, nil} ->
        []

      {tls, opts} ->
        [
          listener(tls, Keyword.fetch!(opts, :port)),
          {__MODULE__, Keyword.put(opts, :ip, Keyword.fetch!(tls, :ip))}
        ]
    end
  end

  @doc false
  def listener(tls, port) do
    ip = Keyword.fetch!(tls, :ip)

    if ip in [{0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 0}],
      do: raise(ArgumentError, "explicit LAN IP required")

    dir = Keyword.fetch!(tls, :dir)

    Supervisor.child_spec(
      {Bandit,
       plug: Kitsunebi.Lan.Public,
       scheme: :https,
       ip: ip,
       port: port,
       keyfile: Path.join(dir, "key.pem"),
       certfile: Path.join(dir, "cert.pem")},
      id: Kitsunebi.Lan.Public
    )
  end

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @impl true
  def init(opts) do
    worker = Keyword.fetch!(opts, :worker)
    host = Keyword.fetch!(opts, :host)
    port = Keyword.fetch!(opts, :port)
    interfaces = Keyword.fetch!(opts, :interfaces)

    if Path.type(worker) != :absolute or port not in 1..65535 or
         not Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local\z/i, host) or
         length(interfaces) not in 1..16 or
         not Enum.all?(interfaces, &Regex.match?(~r/\A[a-zA-Z0-9_.:-]{1,128}\z/, &1)) do
      {:stop, :invalid_mdns_configuration}
    else
      Process.flag(:trap_exit, true)
      send(self(), :launch)

      {:ok,
       %{
         worker: worker,
         args:
           case opts[:ip] do
             nil ->
               ["announce", host, Integer.to_string(port) | interfaces]

             ip ->
               [
                 "announce-ip",
                 host,
                 Integer.to_string(port),
                 to_string(:inet.ntoa(ip)) | interfaces
               ]
           end,
         port: nil
       }}
    end
  end

  @impl true
  def handle_info(:launch, %{port: nil} = state) do
    # The helper only needs its arguments. Do not copy deployment secrets.
    env = for key <- Map.keys(System.get_env()), do: {String.to_charlist(key), false}

    port =
      Port.open({:spawn_executable, state.worker}, [
        :binary,
        :exit_status,
        :use_stdio,
        :stderr_to_stdout,
        {:env, env},
        {:args, state.args}
      ])

    {:noreply, %{state | port: port}}
  rescue
    ArgumentError -> retry(state)
    ErlangError -> retry(state)
  end

  def handle_info({port, {:exit_status, _}}, %{port: port} = state), do: retry(state)
  def handle_info({:EXIT, port, _}, %{port: port} = state) when is_port(port), do: retry(state)
  def handle_info(_, state), do: {:noreply, state}

  defp retry(state) do
    Logger.warning("DNS-SD helper unavailable, retrying in 30 seconds")
    Process.send_after(self(), :launch, 30_000)
    {:noreply, %{state | port: nil}}
  end

  @impl true
  def terminate(_, %{port: port}) when is_port(port) do
    if Port.info(port), do: Port.close(port)
    :ok
  end

  def terminate(_, _), do: :ok
end

defmodule Kitsunebi.Lan.Public do
  @moduledoc false
  @behaviour Plug
  @impl true
  def init(opts), do: opts
  @impl true
  def call(conn, _) do
    if allowed?(conn.method, conn.path_info) do
      Kitsunebi.HTTP.Router.call(Plug.Conn.put_private(conn, :kitsunebi_lan, true), [])
    else
      Plug.Conn.send_resp(conn, 404, "")
    end
  end

  defp allowed?("GET", ["v1", "features", feature]), do: feature in ["pairs", "ranges"]

  defp allowed?(method, ["v1", "public", hex, action]) do
    ((method == "GET" and action in ["verified", "outboard"]) or
       (method == "POST" and action in ["pairs", "ranges"])) and
      byte_size(hex) == 64 and match?({:ok, _}, Base.decode16(hex, case: :lower))
  end

  defp allowed?(_, _), do: false
end
