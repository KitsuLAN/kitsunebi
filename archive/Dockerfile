# SPDX-License-Identifier: AGPL-3.0-or-later
# Build from the repository root using the same node release as the writer.
ARG KITSUNEBI_IMAGE=kitsunebi:latest
FROM docker.io/restic/restic:0.18.1 AS restic
FROM ${KITSUNEBI_IMAGE}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/* && install -d -m 0700 -o 999 -g 999 /state
COPY --from=restic /usr/bin/restic /usr/local/bin/restic
COPY archive/archive_policy.py /app/archive_policy.py
COPY --chmod=755 archive/run.py /app/archive.py
USER kitsunebi
ENV KITSUNEBI_ARCHIVE_STATE=/state
ENTRYPOINT ["python3", "/app/archive.py"]
CMD ["--interval", "86400"]
