#!/bin/sh
# Проверяем именно Python как PID 1 без внешней сети и портов на хосте.
set -eu
image=${1:-kitsunebi-peer}
id=$(docker run -d --network none -e KITSUNEBI_PEER_TOKEN_FILE=/peer-auth/test "$image")
trap 'docker rm -fv "$id" >/dev/null' EXIT
docker exec "$id" python3 -c '
import json, time, urllib.request
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:4300/health", timeout=1) as r:
            assert json.load(r)["ok"]
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("peer not ready")
'
docker stop -t 3 "$id" >/dev/null
result=$(docker inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$id")
echo "peer exit, OOM: $result"
test "$result" = '0 false'
