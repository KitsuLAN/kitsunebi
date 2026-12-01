# Пир узла Kitsunebi (Ш6д): libtorrent из Debian, без сборки C++.
#
#   docker build -t kitsunebi-peer -f peer/Dockerfile .
#   docker run -p 6881:6881 -p 6881:6881/udp -e KITSUNEBI_PEER_TOKEN=… -v kitsunebi-recall:/recall kitsunebi-peer
#
# Рядом с узлом токен — файл в общем томе (`KITSUNEBI_PEER_TOKEN_FILE=/peer-auth/token`, Р306 KitsuLAN):
# каталог создан здесь, чтобы новый том получил владельца `peer`.

FROM docker.io/debian:trixie-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 python3-libtorrent \
  && rm -rf /var/lib/apt/lists/*
RUN useradd --system --home /recall peer && mkdir -p /recall /peer-auth && chown peer /recall /peer-auth
COPY peer/peer.py /app/peer.py
USER peer
ENV KITSUNEBI_PEER_DIR=/recall
# API для узла — только во внутренней сети; наружу — порт пира (Р244).
EXPOSE 4300 6881/tcp 6881/udp
CMD ["python3", "-u", "/app/peer.py"]
