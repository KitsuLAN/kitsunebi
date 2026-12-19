# SPDX-License-Identifier: AGPL-3.0-or-later
unless Mix.env() == :test and
         not Enum.any?(System.get_env(), fn {key, _} -> String.starts_with?(key, "KITSUNEBI_") end),
       do: raise("test only")

dir = System.fetch_env!("READER_FIXTURE")
true = File.regular?(Path.join(dir, "pending"))
Application.put_env(:kitsunebi, :data_dir, dir)
Mix.Task.run("app.start")
alias Kitsunebi.{Index, Shards}
[["ok"]] = Index.query("PRAGMA integrity_check")
[[id, len]] = Index.query("SELECT id,length FROM shards WHERE sealed=0")
^len = File.stat!(Shards.path(id)).size
IO.puts("RECOVERED #{id} #{len}")
