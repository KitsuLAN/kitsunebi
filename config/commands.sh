# SPDX-License-Identifier: AGPL-3.0-or-later
# The release runner still handles boot, distribution and the cookie.
case "${1:-}" in
  -t|-T)
    if [ "$#" -gt 2 ]; then echo "usage: kitsunebi -t|-T [file]" >&2; exit 2; fi
    export KN_CHECK_FILE="${2:-${KITSUNEBI_CONFIG:-/etc/kitsunebi/kitsunebi.conf}}"
    export KN_CHECK_MODE="$1"
    unset KITSUNEBI_CONFIG
    set -- eval 'Kitsunebi.ConfigFile.cli_check()'
    ;;
  reload|status)
    if [ "$#" -ne 1 ]; then echo "usage: kitsunebi reload|status" >&2; exit 2; fi
    if [ "$1" = reload ]; then
      set -- rpc 'Kitsunebi.ConfigFile.cli_reload()'
    else
      set -- rpc 'Kitsunebi.ConfigFile.cli_status()'
    fi
    ;;
esac
