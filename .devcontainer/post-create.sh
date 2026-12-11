#!/usr/bin/env bash
set -euo pipefail

# Git identity and GitHub access are optional: set GIT_USER_NAME / GIT_USER_EMAIL / GH_TOKEN
# in the container environment (for example through the devcontainer's remoteEnv) to use them.
if [ -n "${GIT_USER_NAME:-}" ]; then git config --global user.name "$GIT_USER_NAME"; fi
if [ -n "${GIT_USER_EMAIL:-}" ]; then git config --global user.email "$GIT_USER_EMAIL"; fi
if [ -n "${GH_TOKEN:-}" ]; then gh auth setup-git; fi

# The image has no ssh client, so an SSH `origin` makes `git pull` fail; HTTPS is covered
# by the credential helper above.
if git remote get-url origin 2>/dev/null | grep -q '^git@github.com:'; then
  git remote set-url origin "$(git remote get-url origin | sed 's#^git@github.com:#https://github.com/#')"
fi

uv sync --all-extras

[ -e .env ] || cp .env.example .env
