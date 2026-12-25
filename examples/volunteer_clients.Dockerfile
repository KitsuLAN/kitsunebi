# SPDX-License-Identifier: AGPL-3.0-or-later
ARG DEBIAN=bookworm
FROM debian:${DEBIAN}-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    qbittorrent-nox transmission-cli transmission-daemon python3 && apt-get clean
