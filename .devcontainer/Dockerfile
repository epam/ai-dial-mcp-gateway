# Development container: the Python toolchain, the repo's static-gate tools and the
# Claude Code / OpenSpec CLIs. It carries no credential and no project configuration;
# local values come from the gitignored `.env`.
FROM python:3.12-slim

ARG GH_VERSION=2.106.1
ARG TRIVY_VERSION=0.77.0
ARG UV_VERSION=0.11.0

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git jq make gnupg unzip sudo less libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Node, for Claude Code and OpenSpec, copied from the official image.
COPY --from=node:26-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=node:26-slim /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN npm install -g @anthropic-ai/claude-code @fission-ai/openspec

# Trivy for the filesystem/config scan gate. The container mounts no Docker socket and has
# no Docker CLI: anything that needs a daemon (the Core test stack, the compose-boot gate)
# runs on the host.
COPY --from=aquasec/trivy:0.77.0 /usr/local/bin/trivy /usr/local/bin/trivy

RUN curl -fsSL "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" \
    | tar -xz --strip-components=2 -C /usr/local/bin "gh_${GH_VERSION}_linux_amd64/bin/gh"

RUN pip install --no-cache-dir "uv==${UV_VERSION}"

RUN useradd -m -d /opt/dev-home -s /bin/bash -u 1000 node \
    && echo "node ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/node

ENV UV_PROJECT_ENVIRONMENT=.venv

USER node
WORKDIR /workspaces
