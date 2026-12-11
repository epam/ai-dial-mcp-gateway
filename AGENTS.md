# AGENTS.md

Guide for coding agents working in this repository. The binding repo rules are in
[`CLAUDE.md`](CLAUDE.md) (spec-first, gate order, publication discipline, no credentials
in the repo); read it first. This file only adds the practical map.

## What this is

An MCP sign-in gateway for DIAL: an OAuth2 authorization server (FastAPI) that
establishes a harness user's DIAL MCP toolset credential, fronted by an nginx router.

| Path | Contents |
|---|---|
| `gateway/` | The FastAPI service |
| `router/` | The nginx front door |
| `tests/` | pytest suite (outbound calls mocked with respx) |
| `scripts/` | Probes, provisioning and the publication leak check |
| `openspec/` | Normative specs (`specs/`) and in-flight changes (`changes/`) |
| `docs/` | Method, threat model, local environment, configuration reference |

## Commands

```
make install      # uv sync --all-extras
make lint         # ruff check + ruff format --check
make test         # pytest -q
make audit        # pip-audit
make leak-check   # publication leak check (must exit 0)
make all          # all of the above

# Needs Docker, so run these on the host, not in the devcontainer:
scripts/core.sh up                              # throwaway Core + Redis + Keycloak
CORE_URL=http://localhost:8181 pytest -m core   # tests against that stack
scripts/core.sh down
```

Also part of the static gates: `uv run mypy`, `uv run bandit -r gateway`, and Trivy.

## Working rules that matter most

- Change a spec before the design it describes, through an OpenSpec change
  (`openspec/changes/<name>/`); never by drift.
- Comments explain behavior and its reason, never who decided or when.
- No credential, token or real hostname in tracked files; use `<>` placeholders and
  `.env.example`. Run `python3 scripts/check_publication_leaks.py` before committing.
- Commit locally on a feature branch; push only after the gates pass; never force-push.

## Devcontainer

`.devcontainer/` provides Python 3.12, uv, Node, Claude Code, OpenSpec, Trivy and `gh`.
Details: `docs/local-environment.md`, "Devcontainer".

- The Python virtualenv is `/opt/dev-home/venv`, outside the workspace, already on
  `PATH`; `.venv/Scripts` and `wsl -e` forms in `CLAUDE.md` describe a Windows host and
  are unchanged. `uv sync --frozen` never rewrites `uv.lock`.
- The container has no Docker daemon, socket or CLI. Anything that needs Docker (the
  compose-boot gate, a Core test stack) runs on the host.
- `host.docker.internal` and `keycloak` resolve to the host, so a stack started there is
  reachable under the same names inside the container.
- `~/.agents` is mounted read-only; `~/.claude` and `~/.claude.json` are read-write. The
  container is not a sandbox against the host, so keep permission prompts on.
- Turn the editor's git credential forwarding off (`dev.containers.copyGitConfig`,
  `dev.containers.gitCredentialHelperConfigLocation`); push with `gh auth login` or a
  repository-scoped `GH_TOKEN`.
- The host file `~/devcontainer.env` must exist (empty is fine); it may set `GIT_USER_NAME`,
  `GIT_USER_EMAIL` and a repository-scoped `GH_TOKEN`.
- `.env` is seeded from `.env.example` on first create only; it is gitignored.
