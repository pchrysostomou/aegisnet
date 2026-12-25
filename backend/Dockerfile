# syntax=docker/dockerfile:1.7
#
# Multi-stage backend image.
#   deps    — resolves the locked dependency set (no dev group)
#   dev     — deps + dev group, used by docker-compose.test.yml and CI
#   runtime — minimal non-root image used by the api and worker services
#
# Base images are pinned by minor version and stay that way: decision F-5, re-examined in
# Chunk 30 and kept, because at the time nothing in this repository bumped a digest, so pinning
# without an updater would freeze the images and stop security patches arriving. Chunk 32's
# `.github/dependabot.yml` was that updater until it was removed on 2026-12-25, when the project
# was finished, so the reason holds again (issue #14). The compensating control
# is the `images` job in .github/workflows/security.yml and the record is residual risk R-10.
# `make pin-digests` prints the digests for anyone who decides otherwise.

ARG UV_IMAGE=ghcr.io/astral-sh/uv:python3.12-bookworm-slim
ARG PY_IMAGE=python:3.12-slim-bookworm

# `--no-build` on both `uv sync` calls below: without it, installing a source distribution runs
# its build backend, which is arbitrary Python executing at image-build time with the network
# and the build context in reach. It is the supply-chain hole that `--frozen` alone does not
# close, and it is what SonarCloud's `docker:S8541` is about.
#
# Safe to require here, checked rather than assumed: of the 71 packages in `uv.lock`, the only
# one with no wheel is `aegisnet` itself, and both calls already pass `--no-install-project`, so
# the project is never built either. `uv pip install --dry-run --no-build` resolves the whole
# set for `x86_64-manylinux_2_28` and `aarch64-manylinux_2_28` — the CI runner and an Apple
# Silicon `docker compose build`. A dependency that later ships sdist-only will fail the build
# loudly instead of running its setup script quietly, which is the trade.
#
# One honest limit: `--no-build` reuses wheels uv built earlier, so on a developer machine with
# a warm `--mount=type=cache` the tripwire is best-effort. In CI the cache is cold and it is real.

# ---------------------------------------------------------------- deps
FROM ${UV_IMAGE} AS deps
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project --no-build

# ---------------------------------------------------------------- dev
FROM deps AS dev
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
# git, because `tests/unit/test_provenance.py` shells out to it: `corpus_commit` is the one
# module in `src/` that starts a process, and its tests build real repositories in `tmp_path`.
# Without it `make compose-test` reported 8 errors and 1 failure — a documented command that
# had been broken for as long as those tests have existed, and that nothing noticed because CI
# runs pytest directly rather than through this image. Not in the runtime stage: nothing the
# api or worker does needs git, and the smaller that image stays the better.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-build
COPY . .
# Tests run as a non-root user too.
RUN useradd --create-home --uid 10001 aegisnet && chown -R aegisnet:aegisnet /app /opt/venv
USER aegisnet

# ---------------------------------------------------------------- runtime
FROM ${PY_IMAGE} AS runtime
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# What a scan is looking at: the `images` job builds and scans `aegisnet-api:latest`, and these
# say where it came from. Deliberately no `image.version` — the version already lives in three
# files and a fourth copy with nothing keeping it in step goes stale unnoticed — and no
# `image.revision`.
#
# That last one has now cost two findings, and the second says what the first only hinted at.
# Chunk 32 removed `LABEL org.opencontainers.image.revision="${GIT_SHA}"` after four bisection
# rounds (E-96), and read the lesson as being about the label. It was not: it was about baking a
# **build argument** into the image. `ARG GIT_SHA` plus `ENV GIT_SHA=${GIT_SHA}` was left in
# place and does exactly the same thing — a build-time value persisted into image metadata,
# readable by anyone with the image through `docker history`, which is why analysers treat the
# pattern as a vulnerability whatever the variable happens to hold. Ten bisection rounds located
# it back in this file, and this time the whole shape is gone rather than one instance of it.
#
# `/api/v1/meta/version` still reports the revision: `GIT_SHA` reaches the container as a plain
# runtime environment variable from Compose instead, which is also the better arrangement — the
# image no longer claims to be one revision, so the same build can serve any of them.
LABEL org.opencontainers.image.title="aegisnet-api" \
      org.opencontainers.image.source="https://github.com/pchrysostomou/aegisnet" \
      org.opencontainers.image.licenses="MIT"

# procps supplies pgrep for the worker liveness healthcheck; curl is not installed on purpose.
#
# `apt-get upgrade` is here because the base image is pinned by minor tag and never rebuilt on
# our schedule (F-5, R-10), so without it this image ships whatever Debian had patched *at the
# time the base was published* and no later. That is not hypothetical: the Trivy SARIF report
# found `libpcre2-8-0` at `10.42-1` with five advisories all fixed in `10.42-1+deb12u1` — a
# patch sitting in the suite this build already reads from, one `upgrade` away, shipping in
# every container for as long as nobody ran it. hadolint's DL3005 objects to this and its
# reasoning is about build reproducibility, which is a property this project has explicitly
# not bought (the base is a tag, not a digest); the waiver is written down in `.hadolint.yaml`.
# The trade is that a rebuild can pick up a broken Debian package — which the suite, the
# `stack` job and the scan would all see.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin aegisnet

# No package manager in the runtime image. The application runs from `/opt/venv`, which `deps`
# built with uv and copied in whole; nothing here installs anything at run time, so `pip` is
# 100% attack surface and 0% function — six advisories' worth of it on the day this was
# written, all against a tool the container never calls.
#
# The dashboard image has deleted npm, npx and corepack since Chunk 30 for exactly this reason
# and `test_the_dashboard_runtime_ships_no_package_manager` has held it there. The same argument
# always applied to this image and nobody made it, because the gate never fired: pip's
# advisories are MEDIUM and LOW, and the gate is HIGH,CRITICAL. It took the report, not the
# gate, to find them — which is the case for keeping the report wider than the gate.
#
# `ensurepip`'s bundled wheel goes too, or `python -m ensurepip` reinstalls in one command what
# the line above deleted, and the scanner reads the bundled wheel as an installed package.
RUN rm -rf /usr/local/lib/python3.12/site-packages/pip \
           /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.12/ensurepip \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12

COPY --from=deps /opt/venv /opt/venv
WORKDIR /app
COPY --chown=aegisnet:aegisnet src ./src
COPY --chown=aegisnet:aegisnet pyproject.toml alembic.ini ./
# The upload spool (SPOOL_DIR, ADR-016). Created here, owned by the runtime user, so the
# named volume Compose mounts over it inherits that ownership on first use instead of
# root's; the process must never need to be root to write an upload.
# Both mount points exist in the image on purpose. Docker will happily create a missing
# bind-mount destination, but that write lands on the container's own layer — which is
# exactly what `read_only: true` forbids (T-5.1). `/app/samples` is mounted read-only from
# the host and `/app/spool` is a named volume; neither needs a writable rootfs to work,
# and neither may depend on one.
RUN mkdir -p /app/spool /app/samples && chown aegisnet:aegisnet /app/spool /app/samples

USER aegisnet
EXPOSE 8000
CMD ["uvicorn", "aegisnet.main:app", "--host", "0.0.0.0", "--port", "8000"]
