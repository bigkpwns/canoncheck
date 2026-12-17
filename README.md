<div align="center">

<img alt="canoncheck: 0-token drift auditor between live system state and knowledge stores" src="assets/banner.jpg" width="100%">

<br>

**0-token deterministic drift detection between live system state and AI agent knowledge stores (Obsidian/Markdown, `SKILL.md`, `MEMORY.md`/`AGENTS.md`, OpenViking, Mem0, Supermemory, Hindsight, read-only SQLite, and repository truth for coding-agent repos).**

[![Python](https://img.shields.io/badge/Python-%3E%3D3.11-38BDF8?style=flat-square&labelColor=0D1117)](#cli-commands)
[![Mode](https://img.shields.io/badge/Mode-Read--Only_%C2%B7_0_Tokens_When_Clean-2EE6A6?style=flat-square&labelColor=0D1117)](#core-design)
[![License](https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square&labelColor=0D1117)](LICENSE)

[Who This Is For](#who-this-is-for) · [Probes](#probes) · [Stores](#knowledge-stores) · [CLI](#cli-commands) · [Coding-Agent Repos](#coding-agent-repositories) · [Hooks and PR Gate](#zero-token-hooks-and-pr-gate) · [MCP Server](#read-only-mcp-server) · [Examples](#runnable-examples) · [Hermes Plugin](#hermes-agent-plugin)

</div>

---

## Who this is for

`canoncheck` pays off when **live infrastructure or configs change faster than your notes and agent memory**, and stale facts quietly break future sessions or audits:

- **Coding-agent repositories (Antigravity, Claude Code, Codex, Cursor):** Instruction files (`CLAUDE.md`, `AGENTS.md`, `README.md`, repo-local `SKILL.md`) drift from the repository: renamed paths, removed npm scripts or Makefile targets, stale env vars. The `repo_refs` store audits them deterministically and `init --repo` writes a lean starter config.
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
- **Deterministic factual drift, not nuanced semantic contradictions:** Substring, regex, and schema checks reliably catch the concrete operational mismatches (wrong host, wrong schedule, stale model ID, expired cert, lingering retired URI, removed repo script or path) that actually break agent runs and audits, at zero token cost. It intentionally does not use an LLM to judge subtle prose contradictions.
- **Live-tested vs. mock-tested integrations:** `markdown`/`obsidian`, `skills`, `flat_memory`, `repo_refs`, `openviking`, `canoncheck mcp`, Antigravity, and Hermes workflows are tested against live setups. `mem0`, `supermemory`, `hindsight`, `holographic`/`sqlite_query`, `action.yml`, and Claude Code / Codex hook configs are currently verified against mock/unit tests and schema checks; real-world bug reports are welcome.

## Core Design

- **Read-only by default:** Never modifies live systems, documents, repository files, or memory stores.
- **0-token gating:** Emits timestamp-free deterministic stdout (`CANON_OK` or empty with `--quiet`, `--monitor` for exit-0 hash gating) so cron runners and hooks invoke an LLM only on real drift.
- **History-safe:** Excludes `## History`, `## Changelog`, archive directories, and OpenViking `/memories/events/` URIs, plus supports `match_mode: first | any | all` for reverse-chronological logs.
- **Tombstone sweeps:** Hunts retired/superseded values across every store and emits exact file lines or `retire_uris`, verified afterward with read-only `canoncheck verify-retire <fact-id>`.
- **Fail-closed security:** Redacts credential patterns in all outputs, blocks configured out-of-scope paths (e.g., `OneDrive`) and path traversal, pins IPv4 on LAN/SSH checks, bypasses `HTTP_PROXY` on localhost/LAN probes, and fails closed (`PROBE_ERROR`) on SSH local launch, auth, or host-key errors.
- **Repo-native for coding agents:** `repo_refs` parses local manifests and checks path existence without executing documented commands; `canoncheck mcp` speaks read-only MCP over stdio with stdlib only.

## Probes

| Probe | What it checks |
|---|---|
| `file_value` | JSON (`json_path`, `json_count_where`, `json_all_match`), YAML (`yaml_path`), TOML (`toml_path`), or `regex`; optional `regex` also extracts from a path-derived value |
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
| `repo_refs` | Instruction files (`CLAUDE.md`, `AGENTS.md`, `README.md`, repo-local `SKILL.md`) against live repo paths, declared scripts/tasks, and `.env.example` env vars |
| `openviking` | First-class OpenViking REST (`/api/v1/search/find` + `level == 2` `/api/v1/content/read`), `ovcli.conf`, `retire_uris`, and `/memories/events/` exclusion |
| `http_search` (`mem0`, `supermemory`, `hindsight` presets) | Zero-SDK declarative REST JSON search adapter with env-var auth and `exclude_id_substrings` |
| `sqlite_query` (`sqlite`, `holographic`) | Strict read-only SQLite (`mode=ro`, `PRAGMA query_only=ON`, parameterized `SELECT`/`WITH` only) |

## CLI Commands

```bash
uv sync --extra dev
uv run canoncheck init
uv run canoncheck init --repo                            # repo-aware starter from manifests + agent docs
uv run canoncheck suggest ./vault                       # 0-token starter fact discovery
uv run canoncheck validate -c canoncheck.yaml           # zero-I/O syntax, regex, and schema check
uv run canoncheck doctor -c canoncheck.yaml
uv run canoncheck list -c canoncheck.yaml [--tag security]
uv run canoncheck diff -c canoncheck.yaml [--workers 4] [--offline] [--tag security]
uv run canoncheck run -c canoncheck.yaml [--format text|json|github|sarif|antigravity] [--fail-on error|warn|info] [--workers 4] [--offline] [--state state.json] [--receipt receipt.json] [--quiet|--verbose|--monitor]
uv run canoncheck verify-retire <fact-id> -c canoncheck.yaml
uv run canoncheck mcp                                   # read-only stdio MCP server
```

Supports composable multi-file configs (`includes: ["conf.d/*.yaml"]`), parallel execution (`--workers N`), `--offline` air-gap mode, `severity: info | warn | error` + `tags: [...]`, time-boxed risk acceptance (`accepted_until` or `--acks`), flapping debounce (`--state`), and SHA-256-hashed compliance receipts (`--receipt`). Note: store-wide audits (`audit_ttl`, `check_broken_refs`, inline doc blocks, `repo_refs`) run on unfiltered audits and are skipped when filtering by `--fact` or `--tag`.

## Coding-Agent Repositories

`repo_refs` audits the instruction files coding agents actually read against the repository they live in:

- **Repo paths:** backticked repo-relative paths (`src/...`, `scripts/...`) and relative Markdown links must resolve to files in the repo.
- **Scripts and tasks:** documented script names with a clear namespace (npm/pnpm/yarn/bun run scripts checked against `package.json`; uv/poetry/pdm run commands checked against declared `pyproject.toml` scripts and dependencies; Makefile targets checked against the Makefile) must exist.
- **Env vars:** when `.env.example` is present, documented `$VAR`/`${VAR}`, `VAR=...`, and env-context backticked uppercase names must be declared there. If no `.env.example` exists, env checks are disabled rather than guessed.

```yaml
stores:
  repo_refs:
    type: repo_refs
    root: "."
    docs:
      - CLAUDE.md
      - AGENTS.md
      - README.md
      - "**/SKILL.md"
    env_file: ".env.example"
    ignore_patterns:
      - "docs/legacy/**"
      - "*placeholder*"
```

Low-false-positive defaults skip excluded sections (`History`, `Changelog`, `Archive`, `Retired`), HTML comments, and fenced example blocks tagged `example`, `placeholder`, `synthetic`, `illustrative`, `template`, `sample`, `no-check`, or `ignore`. Synthetic tokens (`example.com`, `<placeholder>`, `path/to/...`, `...`, `{{...}}`) are ignored. Paths starting with `..` or `~` and URLs are never treated as repo files. `repo_refs` never executes documented commands; it only reads files and manifests.

For a new repo, generate a lean starter config:

```bash
canoncheck init --repo
canoncheck validate -c canoncheck.yaml
canoncheck run --offline
```

`init --repo` scans `pyproject.toml`, `package.json`, `docker-compose.yml`, `.env.example`, `Makefile`, and instruction docs for runtime version claims, documented scripts, documented dev ports, and documented env keys, plus the `repo_refs` check. Env facts capture key names only; secret values never enter the generated config.

## Zero-Token Hooks and PR Gate

Offline checks skip network probes, emit nothing when clean, and surface exact findings only on drift. Typical runs finish in well under 500 ms.

### Claude Code SessionStart hook

Add to the Claude Code settings file at project root (path: .claude/settings.json):

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "canoncheck run --offline --quiet --monitor"
          }
        ]
      }
    ]
  }
}
```

`--quiet` prints nothing when clean. `--monitor` keeps exit code 0 so the hook is non-blocking while the deterministic findings text is added to session context on drift.

### Antigravity SessionStart hook

Add to the workspace hooks file at project root (path: .agents/hooks.json):

```json
{
  "canoncheck-drift": {
    "enabled": true,
    "SessionStart": [
      {
        "type": "command",
        "command": "canoncheck run --offline --quiet --monitor --format antigravity",
        "timeout": 5
      }
    ]
  }
}
```

`--format antigravity` emits `{}` when clean (valid protojson with zero injected steps) and a valid `injectSteps` payload only on drift, so the agent receives the exact stale lines as a system message.

### Pre-commit

This repository ships `.pre-commit-hooks.yaml` (`id: canoncheck`, running `canoncheck run --offline --quiet`). Add to the project's .pre-commit-config.yaml:

```yaml
repos:
  - repo: https://github.com/bigkpwns/canoncheck
    rev: v0.2.1
    hooks:
      - id: canoncheck
```

### GitHub Action PR gate

`action.yml` is a lightweight composite action that installs canoncheck from the action checkout and runs it with GitHub annotations or SARIF upload:

```yaml
- uses: bigkpwns/canoncheck@v0.2.1
  with:
    config: canoncheck.yaml
    format: sarif
    sarif-file: canoncheck.sarif
    args: --offline
```

Use `format: github` (default) for inline PR annotations. Use `format: sarif` to write SARIF and upload it with the bundled `github/codeql-action/upload-sarif` step, which runs even when the audit fails so findings still land in code scanning.

## Read-Only MCP Server

`canoncheck mcp` runs a thin stdio MCP server using newline-delimited JSON-RPC 2.0 and only the Python standard library. All tools are read-only and secret-redacted.

| Tool | Arguments | Result |
|---|---|---|
| `canoncheck_run` | `config`, `fact_ids`, `stores`, `tags`, `offline`, `workers` | Deterministic audit JSON (`status`, `count`, `facts_checked`, `findings`, `soft_skips`, `suppressed`) |
| `canoncheck_diff` | same as `canoncheck_run` | Audit JSON plus `diff` text table |
| `canoncheck_doctor` | `config` | Doctor check JSON (`ok`, `checks`, `core_version`) |
| `canoncheck_verify_retire` | `config`, `fact_id`, `stores`, `offline` | Read-only retired-value sweep JSON |

Install the CLI on PATH first (`uv tool install .` or `pipx install .`), then wire the server.

Antigravity plugin: this repo bundles `mcp_config.json` registering server `canoncheck` with command `canoncheck` and args `["mcp"]`. Run `agy plugin validate` after installing; the command-not-on-PATH warning clears once the CLI is installed.

Claude Code (project `.mcp.json`) and Cursor (project config; paths omit backticks here): use the same JSON shape:

```json
{
  "mcpServers": {
    "canoncheck": {
      "command": "canoncheck",
      "args": ["mcp"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.canoncheck]
command = "canoncheck"
args = ["mcp"]
```

Protocol behavior: negotiates `2024-11-05`, `2025-03-26`, or `2025-06-18` (echoes supported client request, defaults to `2025-06-18`); ignores notifications; returns JSON-RPC `-32700`/`-32600`/`-32601`/`-32602` on parse, request, method, and argument errors; tool execution failures return `isError: true` with a redacted error payload. Relative config paths resolve against the server process working directory.

### Antigravity / Coding Agent Install

This repository ships a `plugin.json` manifest bundling [skills/canoncheck/SKILL.md](skills/canoncheck/SKILL.md) and [mcp_config.json](mcp_config.json) (read-only `canoncheck mcp` server). Because `agy plugin install` installs from a local directory, clone the repo and put `canoncheck` on your PATH first:

```bash
git clone https://github.com/bigkpwns/canoncheck.git
uv tool install -e ./canoncheck
agy plugin install ./canoncheck
```

## Runnable Examples

- [examples/ai-homelab](examples/ai-homelab/canoncheck.yaml): Obsidian runbooks + `SKILL.md` + `MEMORY.md` + local inference & cron invariants.
- [examples/solo-secops](examples/solo-secops/canoncheck.yaml): Control baseline (`json_all_match`), security runbook freshness, legacy VPN tombstone sweep, and TCP/TLS templates.

```bash
uv run canoncheck diff -c examples/ai-homelab/canoncheck.yaml
uv run canoncheck diff -c examples/solo-secops/canoncheck.yaml
```

## Hermes Agent Plugin

For native Hermes tools (`canoncheck_run`, `canoncheck_verify_retire`, `canoncheck_doctor`, `canoncheck_pending`), 0-token `/canoncheck` slash commands (including `/canoncheck pending [review]` for pre-approval vetting of staged Hermes background-review memory batches), `hermes canoncheck init --hermes`, and the bundled `canoncheck:canoncheck` skill, see the companion [`canoncheck-plugin`](https://github.com/bigkpwns/canoncheck-plugin) repository.

<div align="center">
<br>
<img alt="canoncheck emblem" src="assets/icon.jpg" width="64">
<br>
<sub>MIT License</sub>
</div>
