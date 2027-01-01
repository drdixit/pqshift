FROM node:24-trixie-slim AS node-base

# Claude Code, pinned with checksums. The program is in the platform package, so its install script isn't needed.
FROM node-base AS claude-code
WORKDIR /opt/claude-code
COPY docker/claude-code/package.json docker/claude-code/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
    && mv "node_modules/@anthropic-ai/claude-code-linux-$(node -p process.arch)/claude" /opt/claude \
    && chmod 755 /opt/claude

FROM python:3.12-slim-trixie AS builder
COPY --from=node-base /usr/local/bin/node /usr/local/bin/node
COPY --from=node-base /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm

COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /usr/local/bin/uv

WORKDIR /src
COPY LICENSE pyproject.toml uv.lock ./
COPY pqshift ./pqshift

ENV UV_PROJECT_ENVIRONMENT=/opt/venv
RUN uv sync --frozen --no-dev --no-editable

WORKDIR /opt/pqshift/qscan
COPY pqshift/qscan/package.json pqshift/qscan/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM python:3.12-slim-trixie AS runtime-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git tini \
    && rm -rf /var/lib/apt/lists/* \
    && printf '[safe]\n\tdirectory = *\n' > /etc/gitconfig

COPY --from=node-base /usr/local/bin/node /usr/local/bin/node
COPY --from=node-base /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

COPY --from=claude-code /opt/claude /usr/local/bin/claude

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/pqshift/qscan /opt/pqshift/qscan
COPY sample_bank /app/sample_bank

ARG INSTALL_AGY=1
ARG AGY_VERSION=
ARG AGY_SHA256=
RUN if [ "$INSTALL_AGY" = "1" ]; then \
        PQSHIFT_HOME=/opt/pqshift PQSHIFT_AGY_VERSION="$AGY_VERSION" PQSHIFT_AGY_SHA256="$AGY_SHA256" \
        /opt/venv/bin/python -m pqshift.antigravity --install --link /usr/local/bin/agy; \
    fi

ARG UID=1000
ARG GID=1000
RUN (getent group "$GID" >/dev/null || groupadd -g "$GID" pqshift) \
    && (getent passwd "$UID" >/dev/null || useradd -u "$UID" -g "$GID" -m -d /data/home pqshift) \
    && mkdir -p /data/home /data/pqshift /workspace \
    && chown -R "${UID}:${GID}" /data /workspace \
    && chmod 0700 /data/home

RUN printf '#!/bin/sh\nset -eu\nif ! mkdir -p /data/home /data/pqshift 2>/dev/null || ! chmod 700 /data/home 2>/dev/null || [ ! -w /data/home ] || [ ! -w /data/pqshift ]; then\n  echo "Error: /data/home and /data/pqshift must be writable by UID=$(id -u) GID=$(id -g)." >&2\n  exit 1\nfi\nmkdir -p /workspace 2>/dev/null || true\nif [ -d /app/sample_bank ] && [ -d /workspace ] && [ -z "$(ls -A /workspace 2>/dev/null)" ]; then\n  cp -a /app/sample_bank/. /workspace/ 2>/dev/null || true\nfi\nexec "$@"\n' > /usr/local/bin/pqshift-entry \
    && chmod 755 /usr/local/bin/pqshift-entry

ENV PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" \
    HOME="/data/home" \
    XDG_CONFIG_HOME="/data/home/.config" \
    XDG_DATA_HOME="/data/home/.local/share" \
    XDG_CACHE_HOME="/tmp/cache" \
    TMPDIR="/tmp" \
    NPM_CONFIG_CACHE="/tmp/.npm" \
    PQSHIFT_HOME="/data/pqshift" \
    PQSHIFT_QSCAN_PATH="/opt/pqshift/qscan/node_modules/@quantakrypto/qscan/dist/cli.js" \
    PQSHIFT_SAMPLE_DIR="/app/sample_bank" \
    PQSHIFT_WORKSPACE_ROOT="/workspace" \
    PQSHIFT_HOST="0.0.0.0" \
    PQSHIFT_NO_BROWSER="1" \
    PQSHIFT_DOCKER="1" \
    DISABLE_AUTOUPDATER="1" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1"

FROM runtime-base AS test
ARG UID=1000
ARG GID=1000
COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /usr/local/bin/uv
WORKDIR /app
COPY LICENSE README.md pyproject.toml uv.lock ./
COPY pqshift ./pqshift
COPY tests ./tests
COPY sample_bank ./sample_bank
ENV UV_PROJECT_ENVIRONMENT=/opt/venv-test \
    PQSHIFT_WORKSPACE_ROOT="" \
    PATH="/opt/venv-test/bin:/usr/local/bin:/usr/bin:/bin"
RUN uv sync --frozen --no-editable \
    && chown -R "${UID}:${GID}" /app
USER ${UID}:${GID}
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/pqshift-entry"]
CMD ["/opt/venv-test/bin/pytest", "-o", "cache_dir=/tmp/.pytest_cache", "-q", "tests", "sample_bank"]

FROM runtime-base AS runtime
ARG UID=1000
ARG GID=1000
USER ${UID}:${GID}
WORKDIR /workspace
EXPOSE 8420
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/pqshift-entry"]
CMD ["/opt/venv/bin/pqshift", "web", "--host", "0.0.0.0", "--port", "8420", "--no-browser"]
