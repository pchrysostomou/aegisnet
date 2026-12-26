# syntax=docker/dockerfile:1.7
#
# The analyst dashboard, built as a Next standalone server. No client-side data fetching: one
# server-side module talks to the API, so no script in the browser can read a token and the browser
# never learns the API's address (ADR-026, T-2.4).
#
# The base image is pinned by tag, not digest (THREAT_MODEL.md R-10); the note at
# `apk upgrade` below says why that is a choice rather than an omission.

# Node 20 reached end of life in April 2026; 22 is the active LTS line.
ARG NODE_IMAGE=node:22-alpine

# ---------------------------------------------------------------- deps
FROM ${NODE_IMAGE} AS deps
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.12.0 --activate
COPY package.json pnpm-lock.yaml ./
# --frozen-lockfile fails the build if the lockfile and manifest disagree. `--ignore-scripts`:
# a postinstall is arbitrary code at image-build time (the backend's `--no-build` closes the
# same hole). The one meaningful postinstall here is the transitive `sharp`, whose native
# binaries are never reached because nothing imports `next/image`.
RUN pnpm install --frozen-lockfile --ignore-scripts

# ---------------------------------------------------------------- build
FROM ${NODE_IMAGE} AS build
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.12.0 --activate
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN pnpm build

# ---------------------------------------------------------------- runtime
FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0

# No `image.version` and no `image.revision`, for the reasons given in the backend image: no
# build argument may reach image metadata. `tests/security/test_dockerfiles.py` enforces it.
LABEL org.opencontainers.image.title="aegisnet-web" \
      org.opencontainers.image.source="https://github.com/pchrysostomou/aegisnet" \
      org.opencontainers.image.licenses="MIT"

# The node image already provides an unprivileged `node` user (uid 1000).
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
COPY --from=build --chown=node:node /app/public ./public

# Alpine publishes package fixes faster than the node tag is rebuilt, and following a tag
# (R-10) only delivers a patch once upstream republishes. This closes that window (ADR-037).
RUN apk upgrade --no-cache

# A Next standalone server runs `node server.js` and uses neither npm nor corepack. npm's
# bundled dependencies are invisible to `pnpm audit`, which reads only this app's lockfile
# (T-5.6), and a package manager is the easiest way to install something after code execution.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

# The cache's tmpfs mount point (see the web service in docker-compose.yml) is created here:
# Docker creating it would be a write to the container layer, which `read_only` forbids (T-5.1).
RUN mkdir -p /app/.next/cache && chown node:node /app/.next/cache

USER node
EXPOSE 3000
CMD ["node", "server.js"]
