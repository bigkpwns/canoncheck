# canoncheck

0-token deterministic drift detection between **live system state** and **AI agent knowledge stores** (Obsidian/Markdown runbooks, `SKILL.md` trees, flat memory files like `MEMORY.md`/`AGENTS.md`, and OpenViking semantic stores).

Built for two overlapping audiences:
- **Multi-agent / local-AI operators** fighting context rot across Obsidian, agent skills, memory files, and vector stores.
- **Solo / founding security engineers and small IT/MSP teams** validating living runbooks, control baselines, TLS expiry, and port posture without heavy SaaS GRC overhead.

## Core Design

- **Read-only by default:** Never modifies live systems, documents, or memory stores.
- **0-token gating:** Emits timestamp-free deterministic stdout (`CANON_OK` or empty with `--quiet`, `--monitor` for exit-0 hash gating) so cron runners invoke an LLM only on real drift.
- **History-safe:** Excludes `## History`, `## Changelog`, archive directories, and OpenViking `/memories/events/` URIs, plus supports `match_mode: first | any | all` for reverse-chronological logs.
- **Tombstone sweeps:** Hunts retired/superseded values across every store and emits exact file lines or `retire_uris`, verified afterward with read-only `canoncheck verify-retire <fact-id>`.
- **Fail-closed security:** Redacts credential patterns in all outputs, blocks configured out-of-scope paths (e.g., `OneDrive`) and path traversal, pins IPv4 on LAN/SSH checks, bypasses `HTTP_PROXY` on localhost/LAN probes, and fails closed (`PROBE_ERROR`) on SSH local launch, auth, or host-key errors.

## Probes

| Probe | What it checks |
|---|---|
| `file_value` | JSON (`json_path`, `json_count_where`, `json_all_match`), YAML (`yaml_path`), TOML (`toml_path`), or `regex` |
| `file_exists` | Required files or executables exist on disk |
| `http_json` / `http_status` | Proxy-free localhost/LAN HTTP GET with `json_path` or `contains_id` |
| `tcp_port` | Stdlib TCP socket check (`expect_open: true|false`, `ipv4_only: true`, `reachability: soft`) |
| `tls_cert` | Stdlib TLS handshake verifying chain + `min_days_valid` certificate lifetime |
| `command` | Argv-only local subprocess (`shell=False`) with optional `json_path`/`regex` |
| `ssh_command` | Multi-host fallback SSH (`-4`, `BatchMode=yes`, native Windows OpenSSH preference, fail-closed on auth/host-key/local errors, `reachability: soft` for offline hosts) |
| `static` | Declared policy/constant assertion or freshness check |

## Knowledge Stores

| Store type | What it audits |
|---|---|
| `markdown` / `obsidian` | Frontmatter TTL (`last_verified`), active-section regex/presence (`match_mode: first|any|all`), inline ```` ```canoncheck ```` blocks, retired sweeps excluding `## History`/`40_Archive` |
| `skills` | `SKILL.md` trees for drift, retired tokens, and broken relative links |
| `flat_memory` | Flat memory/rule files (`MEMORY.md`, `USER.md`, `AGENTS.md`, `CLAUDE.md`) |
| `openviking` | First-class OpenViking REST (`/api/v1/search/find` + `level == 2` `/api/v1/content/read`), `ovcli.conf`, `retire_uris`, and `/memories/events/` exclusion |
| `http_search` (`mem0`, `supermemory`, `hindsight` presets) | Zero-SDK declarative REST JSON search adapter with env-var auth and `exclude_id_substrings` |
| `sqlite_query` (`sqlite`, `holographic`) | Strict read-only SQLite (`mode=ro`, `PRAGMA query_only=ON`, parameterized `SELECT`/`WITH` only) |

## CLI Commands

```bash
uv sync --extra dev
uv run canoncheck init
uv run canoncheck doctor -c canoncheck.yaml
uv run canoncheck list -c canoncheck.yaml
uv run canoncheck diff -c canoncheck.yaml
uv run canoncheck run -c canoncheck.yaml [--quiet|--verbose|--json|--monitor]
uv run canoncheck verify-retire <fact-id> -c canoncheck.yaml
```

## Runnable Examples

- [examples/ai-homelab](examples/ai-homelab/canoncheck.yaml): Obsidian runbooks + `SKILL.md` + `MEMORY.md` + local inference & cron invariants.
- [examples/solo-secops](examples/solo-secops/canoncheck.yaml): Control baseline (`json_all_match`), security runbook freshness, legacy VPN tombstone sweep, and TCP/TLS templates.

```bash
uv run canoncheck diff -c examples/ai-homelab/canoncheck.yaml
uv run canoncheck diff -c examples/solo-secops/canoncheck.yaml
```

## Hermes Agent Plugin

For native Hermes tools (`canoncheck_run`, `canoncheck_verify_retire`, `canoncheck_doctor`), 0-token `/canoncheck` slash commands, `hermes canoncheck init --hermes`, and the bundled `canoncheck:canoncheck` skill, see the companion [`canoncheck-plugin`](https://github.com/bigkpwns/canoncheck-plugin) repository.
