# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.ConfigFile.Parser do
  @moduledoc false
  @limit 65_536
  @token ~r/\G(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/|#import\b|\#[^\n]*|"(?:[^"\\\r\n]|\\["\\])*"|[{}=;]|(?!\/\*)[^\s{}=;"#]+)/

  def read(path),
    do: load(Path.expand(path), %{files: MapSet.new(), blocks: %{}, bytes: 0}, 0).blocks

  defp load(path, s, depth) do
    if depth > 8 or MapSet.size(s.files) >= 64, do: fail(path, 1, "import limit exceeded")
    if MapSet.member?(s.files, path), do: fail(path, 1, "duplicate or cyclic import")
    unless File.regular?(path), do: fail(path, 1, "expected regular file")

    case File.open(path, [:binary, :read], fn io -> IO.binread(io, @limit + 1) end) do
      {:ok, bytes}
      when is_binary(bytes) and byte_size(bytes) <= @limit and
             s.bytes + byte_size(bytes) <= 4 * @limit ->
        unless String.valid?(bytes) and not String.contains?(bytes, <<0>>),
          do: fail(path, 1, "expected UTF-8 text")

        state = %{s | files: MapSet.put(s.files, path), bytes: s.bytes + byte_size(bytes)}
        blocks(tokens(bytes, path, 0, 1, []), path, state, depth)

      {:ok, bytes} when is_binary(bytes) ->
        fail(path, 1, "configuration size limit exceeded")

      _ ->
        fail(path, 1, "empty or unreadable file")
    end
  end

  defp string(t, path, line) do
    case Jason.decode(t) do
      {:ok, decoded} -> {:string, decoded}
      _ -> fail(path, line, "invalid string")
    end
  end

  defp tokens(input, _, offset, _, acc) when byte_size(input) == offset, do: Enum.reverse(acc)

  defp tokens(input, path, offset, line, acc) do
    case Regex.run(@token, input, offset: offset) do
      [t] ->
        next =
          case t do
            "#import" -> [{t, line} | acc]
            <<c, _::binary>> when c in [32, 9, 10, 13, 11, 12, ?#] -> acc
            "//" <> _ -> acc
            "/*" <> _ -> acc
            "\"" <> _ -> [{string(t, path, line), line} | acc]
            _ -> [{t, line} | acc]
          end

        tokens(input, path, offset + byte_size(t), line + length(:binary.matches(t, "\n")), next)

      _ ->
        fail(path, line, "invalid string or comment")
    end
  end

  defp blocks([], _, s, _), do: s

  defp blocks([{key, i}, {raw, _}, {";", _} | rest], path, s, depth)
       when key in ["include", "#import"] do
    pattern = value(raw)
    if key == "#import" and not is_tuple(raw), do: fail(path, i, "expected quoted import")
    files = imports(pattern, path, i)
    next = Enum.reduce(files, s, fn file, acc -> load(file, acc, depth + 1) end)
    blocks(rest, path, next, depth)
  end

  defp blocks([{name, i}, {"{", _} | rest], path, s, depth) do
    if Map.has_key?(s.blocks, name), do: fail(path, i, "duplicate block")
    {pairs, tail} = fields(rest, path, i, %{})
    blocks(tail, path, %{s | blocks: Map.put(s.blocks, name, {path, i, pairs})}, depth)
  end

  defp blocks([{_, i} | _], path, _, _), do: fail(path, i, "expected block or import")

  defp fields([{"}", _} | tail], _, _, pairs), do: {pairs, tail}

  defp fields([{key, i}, {"=", _} | rest], path, start, pairs),
    do: field(key, i, rest, path, start, pairs)

  defp fields([{key, i} | rest], path, start, pairs), do: field(key, i, rest, path, start, pairs)
  defp fields([], path, i, _), do: fail(path, i, "missing closing }")

  defp field(key, i, [{raw, _}, {";", _} | tail], path, start, pairs)
       when raw not in ["{", "}", "=", ";"] do
    if Map.has_key?(pairs, key), do: fail(path, i, "duplicate directive")
    fields(tail, path, start, Map.put(pairs, key, {value(raw), i}))
  end

  defp field(_, i, _, path, _, _), do: fail(path, i, "expected value and ;")
  defp value({:string, v}), do: v
  defp value(v), do: v

  defp imports(pattern, path, i) do
    parts = String.split(pattern, "/")
    {file, dirs} = List.pop_at(parts, -1)

    dir =
      Enum.reduce(dirs, Path.dirname(path), fn part, parent ->
        unless Regex.match?(~r/\A[\w-][\w.-]*\z/, part),
          do: fail(path, i, "invalid relative import")

        child = Path.join(parent, part)

        unless match?({:ok, %{type: :directory}}, File.lstat(child)),
          do: fail(path, i, "expected directory without symlinks")

        child
      end)

    names =
      case file do
        "*.conf" ->
          case File.ls(dir) do
            {:ok, list} ->
              list |> Enum.filter(&Regex.match?(~r/\A[\w-][\w.-]*\.conf\z/, &1)) |> Enum.sort()

            _ ->
              fail(path, i, "cannot list imports")
          end

        _ ->
          unless Regex.match?(~r/\A[\w-][\w.-]*\z/, file),
            do: fail(path, i, "invalid relative import")

          [file]
      end

    if length(names) not in 1..64, do: fail(path, i, "expected 1..64 matching files")

    for n <- names do
      target = Path.join(dir, n)

      unless match?({:ok, %{type: :regular}}, File.lstat(target)),
        do: fail(path, i, "expected regular import without symlinks")

      target
    end
  end

  def fail(path, i, msg), do: throw({:config, "#{Path.basename(path)}: line #{i}: #{msg}"})
end
