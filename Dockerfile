# syntax=docker/dockerfile:1

# Every base image is pinned by the digest of its multi-platform index, so a rebuild of the
# same commit starts from the same bytes, and a moved tag upstream changes nothing here until
# the digest below is changed on purpose (see docs/operations/supply-chain.md, "Base images").
# The tag beside each digest is documentation only: with both present, the digest wins.
#
# The builder is the Debian release the runtime is built from (trixie = Debian 13), so a
# native addon compiled here would link against the same glibc it later runs on. Both come
# from registries without Docker Hub's anonymous pull limit (ECR Public mirrors the official
# node images byte for byte).
ARG BUILDER_IMAGE=public.ecr.aws/docker/library/node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1
ARG RUNTIME_IMAGE=gcr.io/distroless/nodejs22-debian13:nonroot@sha256:985b7a195968208e02e7af9713e0941b395b71a0cc861f218991076a73a28533

# --- build stage: compile TypeScript to dist/ -------------------------------
FROM ${BUILDER_IMAGE} AS builder
WORKDIR /app
# Reproducible builds: the commit time, passed in by scripts/repro-check.sh and the release
# workflows (`git log -1 --format=%ct`). BuildKit also uses it to clamp the image's own
# timestamps; nothing in the build reads the clock otherwise.
ARG SOURCE_DATE_EPOCH
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false

# Install all deps (including dev) for the build.
COPY package.json package-lock.json ./
RUN npm ci

# Build the library + the standalone entrypoint. `npm run build` first bundles the
# dashboard's browser code (scripts/build-client.mjs, which inlines the @osqd/ui stylesheet
# through scripts/build-ui-css.mjs) and emits the element's type
# declarations (tsconfig.element.json), so both have to be in the builder stage.
COPY tsconfig.json tsconfig.element.json tsup.config.ts ./
COPY scripts/build-client.mjs ./scripts/build-client.mjs
COPY scripts/build-ui-css.mjs ./scripts/build-ui-css.mjs
COPY scripts/strip-sources-content.mjs ./scripts/strip-sources-content.mjs
COPY src ./src
RUN npm run build

# --- production dependencies, installed where npm exists --------------------
# The runtime image has no npm (and no shell to run it with), so the production tree is
# installed here and copied across.
#
# --ignore-scripts: nothing in the runtime dependency tree needs a lifecycle script to
# function (ssh2's is an optional native `cpu-features` accelerator; without it ssh2
# uses its pure-JS path), so running arbitrary install code here buys nothing and hands
# every transitive dependency a shell in the image build. The builder stage above still
# runs scripts, because esbuild's postinstall is what fetches its binary.
FROM ${BUILDER_IMAGE} AS deps
WORKDIR /app
ENV npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts \
  # The writable data directory, created here because the runtime stage has no mkdir. It is
  # copied across owned by the runtime user; everything else in /app stays root-owned, so the
  # service cannot rewrite its own code even where the root filesystem is left writable.
  && mkdir -p /out/data

# --- runtime stage: distroless, no shell, no package manager ----------------
# gcr.io/distroless/nodejs22: glibc, CA certificates, tzdata and the node binary at
# /nodejs/bin/node, and nothing else — no shell, no coreutils, no apt, no npm. The `nonroot`
# variant runs as uid/gid 65532.
FROM ${RUNTIME_IMAGE} AS runtime
WORKDIR /app
# `node` on PATH, so `node dist/standalone.js <command>` (the documented way to run any other
# command, and what docker-compose.yml's dashboard service uses) keeps working with the
# distroless image's ENTRYPOINT cleared below.
ENV PATH=/nodejs/bin:/usr/local/bin:/usr/bin:/bin \
    NODE_ENV=production \
    PORT=4004 \
    HOST=0.0.0.0

COPY --from=deps /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY package.json ./package.json

# Ship the default config. Override it with a bind mount (or point
# HACKERPOT_CONFIG elsewhere); environment variables still win over the file.
COPY hackerpot.toml ./hackerpot.toml

# /data is created and owned HERE, not left to Docker. A named volume mounted at a path
# that does not exist in the image is created root-owned, so the container — running
# unprivileged — could not write to it: every hit log write failed with EACCES, the audit
# log the compose file advertises never received a single record, and the startup banner
# still reported `store: file(/data/hits.jsonl, …)` as though it were working. Docker
# seeds a fresh named volume from the image path's ownership, so creating it here is
# what makes the mount writable. It is the only path the service writes to: run the
# image with a read-only root filesystem (`--read-only`, readOnlyRootFilesystem).
COPY --from=deps --chown=65532:65532 /out/data /data

# Numeric, so `runAsNonRoot` can check it without a passwd lookup.
USER 65532:65532

# Default location for the hit log, matching docker-compose.yml's `hitlog:/data` mount.
VOLUME ["/data"]

EXPOSE 4004
# The dashboard, when [dashboard] is enabled or the container runs `dashboard`
# (see docker-compose.yml). The management API is 9500.
EXPOSE 9501

# `hackerpot healthcheck` reads the same config the service does and probes /ready on the
# management API or the metrics listener, whichever is enabled; with neither, it falls back
# to a TCP connect to the honeypot port. Never an HTTP request to the honeypot itself, so
# the healthcheck never registers as a hit or trips the scanner-signature detector. Exec
# form, because there is no shell to run a string with; the image has no curl, and needs
# none: the probe is Node. Its own deadline sits under Docker's, so a slow answer is
# reported as one rather than killed mid-sentence.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "dist/standalone.js", "healthcheck", "--timeout", "3000"]

# The command line: `serve` by default, or any other command (`dashboard`, `check`, …).
# The distroless ENTRYPOINT (/nodejs/bin/node) is cleared, so a command override is a whole
# command line, exactly as it was with the previous image.
ENTRYPOINT []
CMD ["node", "dist/standalone.js"]
