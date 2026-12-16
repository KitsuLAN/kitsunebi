# SPDX-License-Identifier: AGPL-3.0-or-later
defmodule Kitsunebi.BuildInfoTest do
  use ExUnit.Case, async: true

  alias Kitsunebi.BuildInfo.Git

  test "отсутствующий и пустой номера сборки отображаются как неизвестные" do
    assert Git.format_number(nil) == "????"
    assert Git.format_number("") == "????"
  end

  test "номер сборки дополняется до четырёх цифр без обрезания" do
    assert Git.format_number("63") == "0063"
    assert Git.format_number("10000") == "10000"
  end
end
