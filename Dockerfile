# Образ узла Kitsunebi: Elixir/OTP и NIF на Rust (BLAKE3, FastCDC, ThumbHash).
# Libvips для картинок приходит готовым вместе с Vix. Litestream — копия индекса в S3 (Р345,
# docker/start.sh), когда шарды хранятся там.
#
#   docker build -t kitsunebi .
#   docker run -p 4200:4200 -e KITSUNEBI_TRUSTED_ISSUERS=kitsulan:<hex> -v kitsunebi:/data kitsunebi

ARG ELIXIR_VERSION=1.20.5
ARG OTP_VERSION=29.1.2
ARG DEBIAN_VERSION=trixie-20261123-slim
ARG LITESTREAM_VERSION=0.5.18

# BuildKit skips the Rust stage when the host does not opt in.
ARG KITSUNEBI_KND1=off
FROM docker.io/debian:${DEBIAN_VERSION} AS worker-off
RUN mkdir /out

FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS worker-on
ARG KITSUNEBI_SDK_REVISION=2394de7d9b0f25fd0be09dfa43de52f91299bc5a
ADD https://github.com/KitsuLAN/kitsunebi-core.git#${KITSUNEBI_SDK_REVISION} /sdk/
WORKDIR /sdk/http
RUN cargo build --release --locked -p kitsunebi-delta --bin kn-update-worker \
  && install -D -m 755 target/release/kn-update-worker /out/kn-update-worker

FROM worker-${KITSUNEBI_KND1} AS worker

FROM docker.io/litestream/litestream:${LITESTREAM_VERSION}-scratch AS litestream

FROM docker.io/hexpm/elixir:${ELIXIR_VERSION}-erlang-${OTP_VERSION}-debian-${DEBIAN_VERSION} AS builder

RUN apt-get update \
  && apt-get install -y --no-install-recommends build-essential git curl ca-certificates \
  && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH="/root/.cargo/bin:${PATH}" MIX_ENV=prod

WORKDIR /src
RUN mix local.hex --force && mix local.rebar --force
COPY mix.exs mix.lock ./
RUN mix deps.get --only prod
COPY config config
RUN mix deps.compile
COPY native native
COPY lib lib
# Версия сборки для статистики узла (Р299): коммит и время коммита передаёт deploy/build.sh KitsuLAN.
ARG KITSUNEBI_BUILD_NUMBER
ARG KITSUNEBI_COMMIT=unknown
ARG KITSUNEBI_COMMIT_TIME=unknown
ARG KITSUNEBI_DIRTY=false
ENV KITSUNEBI_COMMIT=${KITSUNEBI_COMMIT} \
    KITSUNEBI_COMMIT_TIME=${KITSUNEBI_COMMIT_TIME} \
    KITSUNEBI_DIRTY=${KITSUNEBI_DIRTY}
RUN mix compile && mix release

FROM docker.io/debian:${DEBIAN_VERSION}

RUN apt-get update \
  && apt-get install -y --no-install-recommends libstdc++6 openssl libncurses6 locales ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen && locale-gen
ENV LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 KITSUNEBI_DATA_DIR=/data

WORKDIR /app
# Номер пользователя — постоянный (999, как выдавал useradd): его знают тома прежних установок и
# securityContext в Kubernetes.
RUN groupadd --system --gid 999 kitsunebi \
  && useradd --system --uid 999 --gid 999 --home /app kitsunebi \
  && mkdir -p /data && chown kitsunebi /data
COPY --from=worker /out/ /opt/kitsunebi/
COPY --from=litestream /usr/local/bin/litestream /usr/local/bin/litestream
COPY docker/litestream.yml /etc/litestream.yml
COPY --chmod=755 docker/start.sh /app/start.sh
COPY --from=builder --chown=kitsunebi /src/_build/prod/rel/kitsunebi ./
USER kitsunebi
VOLUME /data
EXPOSE 4200
CMD ["/app/start.sh"]
