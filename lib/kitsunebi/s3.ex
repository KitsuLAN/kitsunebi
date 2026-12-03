# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.S3 do
  @moduledoc """
  Хранилище S3 (Р345): закрытые шарды — неизменяемые объекты `<префикс>shards/<номер>` в корзине.
  Подходит любое хранилище, совместимое с S3: AWS, Garage, MinIO, Ceph, Yandex Object Storage.

  Настройки — `config :kitsunebi, :s3` (`KITSUNEBI_S3_*`): адрес, корзина, регион, ключ, префикс и
  адресация корзины — путём (`https://адрес/корзина/ключ`, по умолчанию: так умеют все) или именем
  (`https://корзина.адрес/ключ`, как у AWS). Нет настроек — узел работает с диском, как раньше.

  Запросы подписаны AWS SigV4 (Req). Шард уходит из файла потоком с `content-length` — подпись тела
  тогда `UNSIGNED-PAYLOAD`; целостность куска всё равно сверяет BLAKE3 при чтении (`Kitsunebi.Store`).
  Временные сбои (обрыв, 5xx, 429) повторяются.
  """

  @timeout_ms 60_000

  @typedoc "Настройки корзины."
  @type config :: %{
          endpoint: String.t(),
          bucket: String.t(),
          region: String.t(),
          access_key_id: String.t(),
          secret_access_key: String.t(),
          prefix: String.t(),
          path_style: boolean()
        }

  @doc "Узел хранит шарды в S3."
  @spec configured?() :: boolean()
  def configured?, do: config() != nil

  @doc "Настройки корзины или `nil`."
  @spec config() :: config() | nil
  def config do
    case Application.get_env(:kitsunebi, :s3) do
      nil ->
        nil

      opts ->
        %{
          endpoint: opts |> Keyword.fetch!(:endpoint) |> String.trim_trailing("/"),
          bucket: Keyword.fetch!(opts, :bucket),
          region: Keyword.get(opts, :region, "us-east-1"),
          access_key_id: Keyword.fetch!(opts, :access_key_id),
          secret_access_key: Keyword.fetch!(opts, :secret_access_key),
          prefix: opts |> Keyword.get(:prefix, "") |> normalize_prefix(),
          path_style: Keyword.get(opts, :path_style, true)
        }
    end
  end

  defp normalize_prefix(""), do: ""
  defp normalize_prefix(prefix), do: String.trim(prefix, "/") <> "/"

  @doc "Ключ объекта шарда."
  @spec shard_key(pos_integer()) :: String.t()
  def shard_key(shard), do: "shards/" <> String.pad_leading(Integer.to_string(shard), 8, "0")

  @doc "Положить объект из файла `path` (`size` байтов) — потоком, не читая в память."
  @spec put_file(String.t(), Path.t(), non_neg_integer()) :: :ok | {:error, term()}
  def put_file(key, path, size) do
    request(:put, key,
      body: File.stream!(path, 1_048_576),
      headers: [{"content-length", Integer.to_string(size)}]
    )
    |> expect([200])
  end

  @doc "Прочитать `size` байтов объекта с `offset`."
  @spec get_range(String.t(), non_neg_integer(), pos_integer()) ::
          {:ok, binary()} | {:error, term()}
  def get_range(key, offset, size) do
    range = "bytes=#{offset}-#{offset + size - 1}"

    case request(:get, key, headers: [{"range", range}]) do
      {:ok, %{status: status, body: body}}
      when status in [200, 206] and byte_size(body) == size ->
        {:ok, body}

      {:ok, %{status: status, body: body}} when status in [200, 206] ->
        {:error, {:short_read, byte_size(body)}}

      {:ok, %{status: 404}} ->
        {:error, :not_found}

      other ->
        failure(other)
    end
  end

  @doc "Удалить объект; его уже нет — тоже `:ok`."
  @spec delete(String.t()) :: :ok | {:error, term()}
  def delete(key), do: request(:delete, key) |> expect([200, 204, 404])

  @doc "Есть ли объект (для переноса с диска и проверок)."
  @spec exists?(String.t()) :: boolean()
  def exists?(key), do: match?({:ok, %{status: 200}}, request(:head, key))

  defp expect(result, statuses) do
    case result do
      {:ok, %{status: status}} -> if status in statuses, do: :ok, else: failure(result)
      other -> failure(other)
    end
  end

  defp failure({:ok, %{status: status, body: body}}),
    do: {:error, {:status, status, body |> to_string() |> String.slice(0, 300)}}

  defp failure({:error, reason}), do: {:error, reason}

  defp request(method, key, opts \\ []) do
    cfg = config() || raise "S3 не настроен (KITSUNEBI_S3_*)"

    Req.request(
      Keyword.merge(
        [
          method: method,
          url: url(cfg, cfg.prefix <> key),
          aws_sigv4: [
            access_key_id: cfg.access_key_id,
            secret_access_key: cfg.secret_access_key,
            region: cfg.region,
            service: "s3"
          ],
          decode_body: false,
          compressed: false,
          receive_timeout: @timeout_ms,
          connect_options: [timeout: @timeout_ms],
          retry: :transient,
          max_retries: Application.get_env(:kitsunebi, :s3_request_retries, 3)
        ],
        opts
      )
    )
  end

  defp url(%{path_style: true} = cfg, key), do: "#{cfg.endpoint}/#{cfg.bucket}/#{key}"

  defp url(cfg, key) do
    uri = URI.parse(cfg.endpoint)
    URI.to_string(%{uri | host: "#{cfg.bucket}.#{uri.host}", path: "/" <> key})
  end
end
