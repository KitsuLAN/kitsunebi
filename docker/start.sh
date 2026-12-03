#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Запуск узла в образе. На диске — просто узел. С S3 (Р345, KITSUNEBI_S3_BUCKET) индекс SQLite копирует
# в ту же корзину Litestream (`<префикс>index`): на пустом диске индекс сначала восстанавливается из
# копии, затем узел работает под `litestream replicate`, которая шлёт изменения индекса раз в секунду, а
# на остановке передаёт сигнал узлу и дописывает последние.
set -eu

if [ -z "${KITSUNEBI_S3_BUCKET:-}" ]; then
  exec /app/bin/kitsunebi start
fi

# Настройки для /etc/litestream.yml — из тех же KITSUNEBI_S3_*, что у узла, и так же разобранные.
prefix=$(printf '%s' "${KITSUNEBI_S3_PREFIX:-}" | sed 's#^/*##; s#/*$##')
KITSUNEBI_INDEX_DB="${KITSUNEBI_DATA_DIR:-/data}/index.sqlite3"
KITSUNEBI_INDEX_REPLICA_PATH="${prefix:+$prefix/}index"
KITSUNEBI_S3_REGION="${KITSUNEBI_S3_REGION:-us-east-1}"
if [ "${KITSUNEBI_S3_PATH_STYLE:-true}" = "false" ]; then
  KITSUNEBI_INDEX_PATH_STYLE=false
else
  KITSUNEBI_INDEX_PATH_STYLE=true
fi
export KITSUNEBI_INDEX_DB KITSUNEBI_INDEX_REPLICA_PATH KITSUNEBI_S3_REGION KITSUNEBI_INDEX_PATH_STYLE

litestream restore -if-db-not-exists -if-replica-exists "$KITSUNEBI_INDEX_DB"
exec litestream replicate -exec "/app/bin/kitsunebi start"
