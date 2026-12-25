# syntax=docker/dockerfile:1.7
#
# Multi-stage backend image.
#   deps    — resolves the locked dependency set (no dev group)
#   dev     — deps + dev group, used by docker-compose.test.yml and CI
#   runtime — minimal non-root image used by the api, worker and scheduler services
#
# Base images are pinned by minor tag, not digest: nothing here bumps a digest, so a digest pin
# would stop security patches arriving. See THREAT_MODEL.md R-10 (#14); `make pin-digests`
# prints the digests for anyone who decides otherwise.

ARG UV_IMAGE=ghcr.io/astral-sh/uv:python3.12-bookworm-slim
ARG PY_IMAGE=python:3.12-slim-bookworm

# `--no-build` on both `uv sync` calls: building a source distribution runs arbitrary Python at
# image-build time, which `--frozen` does not prevent (SonarCloud docker:S8541). Every locked
# dependency ships a wheel that installs on Linux and the project itself is never built, so a
# dependency that goes sdist-only fails the build. A warm local uv cache makes this best-effort;
# CI's is cold.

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
# git, because `tests/unit/test_provenance.py` builds real repositories in `tmp_path`; without
# it `make compose-test` fails, and CI would not notice because it runs pytest outside this
# image. Not in the runtime stage: nothing the api or worker does needs git.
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

# These say where the scanned image came from. Deliberately no `image.version` (a fourth copy
# of the version would go stale unnoticed) and no `image.revision`: a build argument baked into
# a LABEL or ENV is readable through `docker history`, and analysers flag it whatever it holds.
# `GIT_SHA` reaches the container from Compose at run time instead.
LABEL org.opencontainers.image.title="aegisnet-api" \
      org.opencontainers.image.source="https://github.com/pchrysostomou/aegisnet" \
      org.opencontainers.image.licenses="MIT"

# procps supplies pgrep for the worker liveness healthcheck; curl is not installed on purpose.
# `apt-get upgrade`, because the tag-pinned base ships only what Debian had patched when it was
# published (R-10). hadolint's DL3005 objects; `.hadolint.yaml` says why it is waived.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin aegisnet

# No package manager in the runtime image: the app runs from `/opt/venv`, built by `deps`, and
# nothing installs at run time, so pip is attack surface with no function. `ensurepip` goes too,
# or `python -m ensurepip` would reinstall it, and the scanner reads its wheel as installed.
RUN rm -rf /usr/local/lib/python3.12/site-packages/pip \
           /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.12/ensurepip \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12

COPY --from=deps /opt/venv /opt/venv
WORKDIR /app
COPY --chown=aegisnet:aegisnet src ./src
COPY --chown=aegisnet:aegisnet pyproject.toml alembic.ini ./
# Both mount points exist in the image on purpose: a destination Docker has to create is a
# write to the container layer, which `read_only: true` forbids (T-5.1). The spool (SPOOL_DIR,
# ADR-016) is owned by the runtime user so its named volume inherits that, not root's.
RUN mkdir -p /app/spool /app/samples && chown aegisnet:aegisnet /app/spool /app/samples

USER aegisnet
EXPOSE 8000
CMD ["uvicorn", "aegisnet.main:app", "--host", "0.0.0.0", "--port", "8000"]
