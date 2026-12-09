# syntax=docker/dockerfile:1.7
# Multi-arch (linux/amd64, linux/arm64) Arca-ready OCI image for `alex` + official standalone plugins.
# Built natively on amd64 + arm64 runners (zero QEMU emulation).
# Ships `/bin/sh` + `git` + `ca-certificates` so Arca OCI templates can write 0400 secret files
# under `/run/arca-secrets/*` and unset secret env vars before `exec`.

FROM rust:1.94.0-bookworm AS builder

WORKDIR /src

ARG TARGETARCH
ARG ALEX_GIT_SHA=""
ENV ALEX_GIT_SHA=${ALEX_GIT_SHA}

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY plugins ./plugins

RUN --mount=type=cache,id=cargo-registry-${TARGETARCH},target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-git-${TARGETARCH},target=/usr/local/cargo/git \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/src/target \
    set -eux; \
    BUILD_ARGS="-p alex-harness --bin alex -p alex-serve --bin alex-serve -p alex-mcp --bin alex-mcp -p alex-sandbox --bin alex-sandbox -p alex-bridges --bin alex-bridges -p alex-simworld --bin alex-simworld -p alex-agentd --bin alex-agentd"; \
    if [ -d plugins/workflow ]; then BUILD_ARGS="$BUILD_ARGS -p alex-workflow --bin alex-workflow"; fi; \
    if [ -d plugins/dataguard ]; then BUILD_ARGS="$BUILD_ARGS -p alex-dataguard --bin alex-dataguard"; fi; \
    if [ -d plugins/vault ]; then BUILD_ARGS="$BUILD_ARGS -p alex-vault --bin alex-vault"; fi; \
    if [ -d plugins/tools-js ]; then BUILD_ARGS="$BUILD_ARGS -p alex-tools-js --bin alex-tools-js"; fi; \
    cargo build --release $BUILD_ARGS; \
    mkdir -p /out; \
    for bin in alex alex-serve alex-mcp alex-sandbox alex-bridges alex-simworld alex-workflow alex-dataguard alex-vault alex-tools-js alex-agentd; do \
      if [ -f "target/release/$bin" ]; then \
        cp "target/release/$bin" "/out/$bin"; \
      fi; \
    done

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data/alex-home /data/workspace /data/state/daemon /data/state/evolution /data/state/doctor /data/artifacts /run/arca-secrets

COPY --from=builder /out/* /usr/local/bin/

ENV ALEX_HOME=/data/alex-home \
    ALEX_PLUGINS_DIR=/usr/local/bin \
    ALEX_PLUGINS_LOCKED=1 \
    ALEX_EVOLUTION_DIR=/data/state/evolution \
    ARCA_SANDBOX=1

# Keep WORKDIR `/` so LXC 4 hosts (which do not mkdir_p oci.cwd before chdir) can mount an empty
# persistent volume directly at `/data` without failing startup; `alex-serve` creates `--cwd` on boot.
WORKDIR /
VOLUME ["/data"]
EXPOSE 7700

ENTRYPOINT ["/usr/local/bin/alex-serve"]
CMD ["daemon", "--listen", "0.0.0.0:7700", "--allow-non-loopback", "--cwd", "/data/workspace", "--runtime-dir", "/data/state/daemon", "--data-dir", "/data/state/daemon", "--evolution-dir", "/data/state/evolution", "--token-file", "/run/arca-secrets/alex_daemon_token", "--no-lifeline"]
