# syntax=docker/dockerfile:1.7
# Multi-arch (linux/amd64, linux/arm64) RFC 0007 OCI image for `ghcr.io/automagik-si/alex`.
# Built natively on amd64 + arm64 runners (zero QEMU emulation).
# Ships Debian bookworm-slim, `alex` + `alex-serve` + official plugins, prebuilt `apps/web/dist`,
# Node 22+, Sharp (Pet Studio spritesheet composition), `git`, CA certificates, non-root UID/GID 1000,
# and persistent `/alex` mount (`/alex/repo` Git identity repo + `/alex/runtime/*`).

FROM oven/bun:1.4.3-slim AS web-builder

WORKDIR /web
COPY apps/web/package.json apps/web/bun.lock ./
RUN bun install --frozen-lockfile
COPY apps/web ./
RUN bun run build && node scripts/build-vendor-esm.mjs

FROM node:22-bookworm-slim AS node-runtime

WORKDIR /usr/local/lib/alex-node
COPY docker/sharp/package.json docker/sharp/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && rm -rf /root/.npm /tmp/*

FROM rust:1.100.1-bookworm AS builder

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
    BUILD_ARGS="-p alex-harness --bin alex -p alex-mcp --bin alex-mcp -p alex-sandbox --bin alex-sandbox -p alex-bridges --bin alex-bridges -p alex-simworld --bin alex-simworld -p alex-agentd --bin alex-agentd"; \
    if [ -d plugins/workflow ]; then BUILD_ARGS="$BUILD_ARGS -p alex-workflow --bin alex-workflow"; fi; \
    if [ -d plugins/dataguard ]; then BUILD_ARGS="$BUILD_ARGS -p alex-dataguard --bin alex-dataguard"; fi; \
    if [ -d plugins/vault ]; then BUILD_ARGS="$BUILD_ARGS -p alex-vault --bin alex-vault"; fi; \
    if [ -d plugins/tools-js ]; then BUILD_ARGS="$BUILD_ARGS -p alex-tools-js --bin alex-tools-js"; fi; \
    if [ -d plugins/router ]; then BUILD_ARGS="$BUILD_ARGS -p alex-router --bin alex-router"; fi; \
    if [ -d plugins/organ ]; then BUILD_ARGS="$BUILD_ARGS -p alex-organ --bin alex-organ"; fi; \
    if [ -d plugins/ontology ]; then BUILD_ARGS="$BUILD_ARGS -p alex-ontology --bin alex-ontology"; fi; \
    cargo build --release $BUILD_ARGS; \
    cargo build --release -p alex-serve --features mounts,live-tsx --bin alex-serve; \
    mkdir -p /out; \
    for bin in alex alex-serve alex-mcp alex-sandbox alex-bridges alex-simworld alex-workflow alex-dataguard alex-vault alex-tools-js alex-router alex-organ alex-ontology alex-agentd; do \
      if [ -f "target/release/$bin" ]; then \
        cp "target/release/$bin" "/out/$bin"; \
      fi; \
    done

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends bubblewrap ca-certificates curl git libstdc++6 libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 alex \
    && useradd --uid 1000 --gid 1000 --home-dir /alex --shell /bin/sh --no-create-home alex \
    && mkdir -p \
         /alex/repo/pet /alex/repo/voice /alex/repo/workflows /alex/repo/memory \
         /alex/repo/plugins /alex/repo/pages /alex/repo/tools /alex/repo/tasks /alex/repo/skills \
         /alex/runtime/tools /alex/runtime/auth /alex/runtime/jobs /alex/runtime/traces \
         /alex/runtime/cycles /alex/runtime/retained /alex/runtime/sandboxes /alex/runtime/trash \
         /alex/runtime/voice-raw /alex/runtime/pet-drafts /alex/runtime/daemon/evolution \
         /usr/local/share/alex/web /run/arca-secrets \
    && chmod 0700 /alex/runtime/auth /alex/runtime/jobs /alex/runtime/traces /alex/runtime/cycles /alex/runtime/retained /alex/runtime/sandboxes /alex/runtime/trash /alex/runtime/voice-raw /alex/runtime/pet-drafts /alex/runtime/daemon \
    && chown -R 1000:1000 /alex /run/arca-secrets

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
COPY --from=node-runtime /usr/local/lib/alex-node /usr/local/lib/alex-node
COPY --from=web-builder /web/dist /usr/local/share/alex/web
COPY --from=builder /out/* /usr/local/bin/

RUN chmod -R a+rX /usr/local/share/alex/web /usr/local/lib/alex-node \
    && NODE_PATH=/usr/local/lib/alex-node/node_modules /usr/local/bin/node -e "const s = require('sharp'); if (!s.versions || !s.versions.sharp) process.exit(1); console.log('sharp ok', s.versions.sharp);"

ENV ALEX_DIR=/alex \
    ALEX_HOME=/alex/runtime/daemon \
    ALEX_WEB_DIR=/usr/local/share/alex/web \
    ALEX_PLUGINS_DIR=/usr/local/bin \
    ALEX_PLUGINS_LOCKED=1 \
    ALEX_EVOLUTION_DIR=/alex/runtime/daemon/evolution \
    NODE_PATH=/usr/local/lib/alex-node/node_modules \
    PATH="/alex/runtime/tools:/usr/local/bin:/usr/bin:/bin" \
    ARCA_SANDBOX=1

# Keep WORKDIR `/` so LXC 4 hosts can mount an empty persistent volume directly at `/alex`
# without failing chdir; `alex-serve` initializes `/alex/{repo,runtime}` cleanly on boot.
WORKDIR /
USER 1000:1000
VOLUME ["/alex"]
EXPOSE 7700

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:7700/_alex/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/alex-serve"]
CMD ["daemon", "--listen", "0.0.0.0:7700", "--allow-non-loopback", "--alex-dir", "/alex", "--web-dir", "/usr/local/share/alex/web", "--cwd", "/alex/repo", "--runtime-dir", "/alex/runtime/daemon", "--data-dir", "/alex/runtime/daemon", "--evolution-dir", "/alex/runtime/daemon/evolution", "--token-file", "/run/arca-secrets/alex_daemon_token", "--no-lifeline"]
