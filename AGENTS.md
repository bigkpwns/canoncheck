# AGENTS.md

Agent operating guide for `canoncheck` (standalone 0-token live-state vs. knowledge-store drift auditor).

## Repository boundary

- This repo is the **standalone, zero-Hermes-dependency CLI and Python library** (`src/canoncheck/`). Do not import Hermes internals here; Hermes-specific tools, slash commands, and onboarding belong in `canoncheck-plugin`.
- Runtime dependencies stay minimal: Python 3.11+ stdlib and `PyYAML` only. Do not add vendor memory SDKs.

## Commands

```bash
uv sync --extra dev
uv run pytest -q
uv run canoncheck run -c examples/ai-homelab/canoncheck.yaml
uv run canoncheck run -c examples/solo-secops/canoncheck.yaml
```

## Architecture map

- `src/canoncheck/models.py`: Immutable dataclasses (`CanonConfig`, `FactSpec`, `StoreAssertion`, `Finding`, `FactOutcome`, `DoctorCheck`, `RunReport`).
- `src/canoncheck/security.py`: Secret redaction, path deny/traversal guards, proxy-free localhost/LAN HTTP opener.
- `src/canoncheck/config.py`: YAML v1 loader, `${ENV}` expansion, path validation.
- `src/canoncheck/probes.py`: Read-only live probes (`file_value`, `file_exists`, `http_json`, `http_status`, `tcp_port`, `tls_cert`, `command`, `ssh_command`, `static`).
- `src/canoncheck/stores/`: Pluggable read-only adapters (`markdown`, `skills`, `flat_memory`, `openviking`, `http_search` + presets `mem0`/`supermemory`/`hindsight`, `sqlite_query`/`holographic`, `repo_refs`).
- `src/canoncheck/init_repo.py`: Repo-aware starter generator (`canoncheck init --repo`).
- `src/canoncheck/mcp.py`: Stdlib-only read-only stdio MCP server (`canoncheck mcp`).
- `src/canoncheck/engine.py`, `formatters.py`, `cli.py`: Audit runner, `doctor`, deterministic output formatters (`text`, `json`, `github`, `sarif`, `antigravity`), CLI entry point.

## Non-negotiable invariants

1. **Strictly read-only:** Probes and store adapters must never mutate live hosts, docs, SQLite databases, or remote memory stores. `verify-retire` is read-only verification, never deletion.
2. **Deterministic 0-token output:** `canoncheck run` text and JSON outputs must stay sorted and timestamp-free so SHA-256 hash-gating suppresses LLM runs when clean.
3. **Security guards (never weaken):**
   - Route all user-visible values and errors through `redact_secrets` when `redact_secrets` is enabled.
   - Validate all configured paths against `deny_path_substrings` and `ensure_within_root`.
   - Bypass `HTTP_PROXY`/`HTTPS_PROXY` for localhost and LAN URLs via `build_http_opener`; bound HTTP reads.
   - Open SQLite strictly read-only (`mode=ro`, `PRAGMA query_only = ON`) and reject non-`SELECT`/`WITH`, DDL/DML, or multi-statement SQL.
   - Keep `ssh_command` fail-closed: local `OSError`, auth/host-key errors, and unclassified exit-255 errors must return `PROBE_ERROR`, never `SOFT_SKIP`. Only explicit network unreachability qualifies for `SOFT_SKIP` under `reachability: soft`.
   - Never use `shell=True` in subprocess calls.
4. **History preservation:** Exclude `## History`/`## Changelog`/`40_Archive`/`Retired` sections, inline ```` ```canoncheck ```` declaration fences, and configured `exclude_uri_substrings` (e.g., `/memories/events/`) from retired-value sweeps.
5. **OpSec & style:** Never commit `canoncheck.local.yaml`, `.env`, secrets, internal LAN hostnames/IPs, or personal filesystem paths. Avoid em dashes in docs and output.

## After editing core

If `canoncheck-plugin` is checked out alongside this repo and bundles `vendor/canoncheck/`, re-sync it with `python ../canoncheck-plugin/scripts/sync_vendor.py` before cutting a plugin release.
