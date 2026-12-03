# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.FakeS3 do
  @moduledoc """
  Поддельный S3 для тестов (Р345): объекты в ETS, адресация путём (`/корзина/ключ`). Понимает `PUT`
  (тело целиком, нужен `content-length`), `GET` с `Range`, `HEAD`, `DELETE`. Считает запросы по
  методам; `fail_next/1` — следующие N запросов ответят 503.
  """
  import Plug.Conn

  @table :fake_s3

  @doc "Запустить на свободном порту; ответ — настройки `config :kitsunebi, :s3`."
  def start do
    if :ets.whereis(@table) == :undefined,
      do: :ets.new(@table, [:named_table, :public, :set])

    :ets.delete_all_objects(@table)
    {:ok, server} = Bandit.start_link(plug: __MODULE__, port: 0, startup_log: false)
    {:ok, {_, port}} = ThousandIsland.listener_info(server)

    {server,
     [
       endpoint: "http://127.0.0.1:#{port}",
       bucket: "kitsunebi",
       region: "garage",
       access_key_id: "test",
       secret_access_key: "test-secret",
       prefix: "node"
     ]}
  end

  @doc "Объекты: ключ → байты."
  def objects,
    do: for({{:object, key}, data} <- :ets.tab2list(@table), into: %{}, do: {key, data})

  @doc "Положить объект мимо узла (как будто его записал кто-то другой)."
  def put(key, data) do
    :ets.insert(@table, {{:object, key}, data})
    :ok
  end

  @doc "Убрать объект мимо узла."
  def delete(key) do
    :ets.delete(@table, {:object, key})
    :ok
  end

  @doc "Сколько запросов метода `method` было."
  def count(method),
    do: :ets.lookup(@table, {:count, method}) |> Enum.map(&elem(&1, 1)) |> Enum.sum()

  @doc "Следующие `n` запросов ответят 503."
  def fail_next(n), do: :ets.insert(@table, {:fail, n})

  def init(opts), do: opts

  def call(%{path_info: [_bucket | parts]} = conn, _opts) do
    key = Enum.join(parts, "/")
    :ets.update_counter(@table, {:count, conn.method}, 1, {{:count, conn.method}, 0})

    case :ets.lookup(@table, :fail) do
      [{:fail, n}] when n > 0 ->
        :ets.insert(@table, {:fail, n - 1})
        send_resp(conn, 503, "SlowDown")

      _ ->
        handle(conn.method, key, conn)
    end
  end

  defp handle("PUT", key, conn) do
    [length] = get_req_header(conn, "content-length")
    {data, conn} = read_all(conn, [])
    if byte_size(data) != String.to_integer(length), do: raise("тело короче content-length")
    :ets.insert(@table, {{:object, key}, data})
    send_resp(conn, 200, "")
  end

  defp handle("GET", key, conn) do
    case :ets.lookup(@table, {:object, key}) do
      [{_, data}] ->
        case get_req_header(conn, "range") do
          ["bytes=" <> range] ->
            [first, last] = range |> String.split("-") |> Enum.map(&String.to_integer/1)

            send_resp(
              conn,
              206,
              binary_part(data, first, min(last, byte_size(data) - 1) - first + 1)
            )

          [] ->
            send_resp(conn, 200, data)
        end

      [] ->
        send_resp(conn, 404, "NoSuchKey")
    end
  end

  defp handle("HEAD", key, conn),
    do: send_resp(conn, if(:ets.member(@table, {:object, key}), do: 200, else: 404), "")

  defp handle("DELETE", key, conn) do
    :ets.delete(@table, {:object, key})
    send_resp(conn, 204, "")
  end

  defp read_all(conn, acc) do
    case read_body(conn, length: 8_000_000) do
      {:ok, data, conn} -> {IO.iodata_to_binary(Enum.reverse([data | acc])), conn}
      {:more, data, conn} -> read_all(conn, [data | acc])
    end
  end
end
