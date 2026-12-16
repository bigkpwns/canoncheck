<div align="center">

<img alt="canoncheck: 0-token drift auditor between live system state and knowledge stores" src="assets/banner.jpg" width="100%">

<br>

**0-token deterministic drift detection between live system state and AI agent knowledge stores (Obsidian/Markdown, `SKILL.md`, `MEMORY.md`/`AGENTS.md`, OpenViking, Mem0, Supermemory, Hindsight, and read-only SQLite).**

[![Python](https://img.shields.io/badge/Python-%3E%3D3.11-38BDF8?style=flat-square&labelColor=0D1117)](#cli-commands)
[![Mode](https://img.shields.io/badge/Mode-Read--Only_%C2%B7_0_Tokens_When_Clean-2EE6A6?style=flat-square&labelColor=0D1117)](#core-design)
[![License](https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square&labelColor=0D1117)](LICENSE)

[Who This Is For](#who-this-is-for) · [Probes](#probes) · [Stores](#knowledge-stores) · [CLI](#cli-commands) · [Examples](#runnable-examples) · [Hermes Plugin](#hermes-agent-plugin)

</div>

---

## Who this is for

`canoncheck` pays off when **live infrastructure or configs change faster than your notes and agent memory**, and stale facts quietly break future sessions or audits:

- **Multi-store AI / coding-agent power users:** Anyone maintaining Obsidian/Markdown runbooks alongside `SKILL.md` libraries, `MEMORY.md`/`AGENTS.md`, and semantic/vector memory (OpenViking, Mem0, Supermemory, Hindsight, Holographic) who wants automated contradiction detection and fact-retirement verification.
- **Homelab and local-AI operators:** Mixed Windows/Linux setups running local inference (`llama-swap`, `llama.cpp`, Ollama), scheduled cron fleets, and intermittent/mobile laptops over LAN or VPN.
- **Solo / founding security engineers and small IT/MSP teams:** Teams of 1 to 3 validating living runbook freshness (`last_verified` TTLs), JSON control baselines (`json_all_match`), TLS certificate expiry windows, forbidden-port checks (`expect_open: false`), and decommissioned-asset tombstones without buying a heavy GRC or CMDB platform.
- **Dual-agent setups:** Operators pairing an autonomous ops agent (such as Hermes) with an interactive coding/review agent (such as Antigravity, Claude Code, or Codex) where stale context in one store misleads the other.

### When you probably do not need it

- Stateless, single-session chat workflows with no persistent docs or external memory store.
- Organizations whose infrastructure and documentation are already generated end-to-end from GitOps/Terraform and an enterprise CMDB.
- Purely creative or personal journaling where notes are not anchored to verifiable live state.

### Scope and practical limits

- **Target concrete invariants, not casual prose:** `canoncheck` stays low-maintenance when assertions focus on hard facts (routes, ports, counts, TLS/DNS/headers, critical contracts, `last_verified` TTLs, and temporary `retired:` tombstones during migrations). Writing dozens of brittle regexes against free-form prose creates unnecessary toil.
- **Deterministic factual drift, not nuanced semantic contradictions:** Substring, regex, and schema checks reliably catch the concrete operational mismatches (wrong host, wrong schedule, stale model ID, expired cert, lingering retired URI) that actually break agent runs and audits, at zero token cost. It intentionally does not use an LLM to judge subtle prose contradictions.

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
| `file_hash` | SHA-256 baseline check on critical configs or scripts |
| `markdown_value` | Extracts a canonical value from an active Markdown doc section to verify other stores against it |
| `http_json` / `http_status` | Proxy-free localhost/LAN HTTP GET with `json_path` or `contains_id` |
| `http_headers` | Verifies required HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, etc.) |
| `dns_doh` | Queries DNS-over-HTTPS (Cloudflare/Google JSON API) for `TXT`/`DMARC`/`SPF`/`CAA`/`A` records |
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
uv run canoncheck suggest ./vault                       # 0-token starter fact discovery
uv run canoncheck validate -c canoncheck.yaml           # zero-I/O syntax, regex, and schema check
uv run canoncheck doctor -c canoncheck.yaml
uv run canoncheck list -c canoncheck.yaml [--tag security]
uv run canoncheck diff -c canoncheck.yaml [--workers 4] [--offline] [--tag security]
uv run canoncheck run -c canoncheck.yaml [--format text|json|github|sarif] [--fail-on error|warn|info] [--workers 4] [--offline] [--state state.json] [--receipt receipt.json] [--quiet|--verbose|--monitor]
uv run canoncheck verify-retire <fact-id> -c canoncheck.yaml
```

Supports composable multi-file configs (`includes: ["conf.d/*.yaml"]`), parallel execution (`--workers N`), `--offline` air-gap mode, `severity: info | warn | error` + `tags: [...]`, time-boxed risk acceptance (`accepted_until` or `--acks`), flapping debounce (`--state`), and SHA-256-hashed compliance receipts (`--receipt`). Note: store-wide audits (`audit_ttl`, `check_broken_refs`, inline doc blocks) run on unfiltered audits and are skipped when filtering by `--fact` or `--tag`.

### Antigravity / Coding Agent Install

This repository ships a skill-only `plugin.json` manifest wrapping [skills/canoncheck/SKILL.md](skills/canoncheck/SKILL.md):

```bash
agy plugin install https://github.com/bigkpwns/canoncheck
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

<div align="center">
<br>
<img alt="canoncheck emblem" src="assets/icon.jpg" width="64">
<br>
<sub>MIT License</sub>
</div>
