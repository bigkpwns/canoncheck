from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from canoncheck import __version__
from canoncheck.cli import main
from canoncheck.config import load_config, validate_config
from canoncheck.engine import run_audit, run_doctor
from canoncheck.formatters import format_json
from canoncheck.mcp import (
    DEFAULT_PROTOCOL_VERSION,
    SERVER_NAME,
    handle_message,
    serve,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _build_repo_refs_fixture(root: Path) -> None:
    _write(root / "src" / "app.py", "print('ok')\n")
    _write(root / "scripts" / "build.sh", "#!/usr/bin/env bash\n")
    _write(root / "skills" / "demo" / "references" / "guide.md", "# Guide\n")
    _write(
        root / "package.json",
        json.dumps(
            {
                "name": "demo-repo",
                "scripts": {
                    "dev": "vite --port 3000",
                    "build": "vite build",
                    "test": "pytest",
                },
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "pyproject.toml",
        """[project]
name = "demo"
requires-python = ">=3.11"
dependencies = ["PyYAML>=6"]

[project.optional-dependencies]
dev = ["pytest>=8"]

[project.scripts]
demo = "demo.cli:main"
""",
    )
    _write(
        root / "Makefile",
        ".PHONY: build test clean\nbuild:\n\techo build\ntest:\n\techo test\nclean:\n\trm -rf dist\n",
    )
    _write(
        root / ".env.example",
        "API_KEY=test-placeholder\nDATABASE_URL=postgres://user@localhost/demo\nPORT=8080\n",
    )
    _write(
        root / "CLAUDE.md",
        """# CLAUDE.md

## Commands

```bash
npm run build
yarn build
uv run demo --help
make test
```

Paths: `src/app.py`, `scripts/build.sh`, `skills/demo/SKILL.md`.
Links: [guide](skills/demo/references/guide.md).
Env: Set `API_KEY` in your environment. Also `${DATABASE_URL}`.

## Examples

```text example
`src/missing-example.py`
npm run ghost
$MISSING_EXAMPLE_VAR
```

Inline synthetic: `path/to/file.py`, `<placeholder>`, `example.com/foo`.
Ignored path: `docs/legacy/old.md`.

## History
- Old path `src/old.py` and `npm run old`.
""",
    )
    _write(
        root / "AGENTS.md",
        """# AGENTS.md

Use `src/app.py` and `make build`. Environment variable `API_KEY` is required.
""",
    )
    _write(
        root / "README.md",
        """# Demo

Run `npm run dev`.

Skill: [demo skill](skills/demo/SKILL.md).
Env: `DATABASE_URL` in environment, and `$PORT`.
""",
    )
    _write(
        root / "skills" / "demo" / "SKILL.md",
        """# Demo skill

See [guide](references/guide.md) and `src/app.py`.
""",
    )


def _repo_refs_config(path: Path, root: Path, *, env_file: str = ".env.example") -> Path:
    _write(
        path,
        f"""version: 1
settings:
  exclude_sections:
    - History
    - Changelog
    - Archive
    - Retired
stores:
  repo_refs:
    type: repo_refs
    root: "{root.as_posix()}"
    docs:
      - CLAUDE.md
      - AGENTS.md
      - README.md
      - "**/SKILL.md"
    env_file: "{env_file}"
    ignore_patterns:
      - "docs/legacy/**"
facts: []
""",
    )
    return path


def test_repo_refs_clean_fixture_and_synthetic_skips(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _build_repo_refs_fixture(repo)
    cfg_path = _repo_refs_config(tmp_path / "canoncheck.yaml", repo)

    config = load_config(cfg_path)
    assert validate_config(config) == []
    report = run_audit(config, offline=True)
    assert report.is_clean, [f.to_dict() for f in report.findings]
    assert report.stores_checked == ("repo_refs",)

    checks = {c.name: c for c in run_doctor(config)}
    assert checks["store:repo_refs"].ok is True

    capsys.readouterr()
    assert main(["run", "-c", str(cfg_path), "--offline", "--quiet"]) == 0
    assert capsys.readouterr().out == ""
    assert main(["run", "-c", str(cfg_path), "--offline"]) == 0
    assert capsys.readouterr().out == "CANON_OK\n"


def test_repo_refs_detects_path_script_env_and_link_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _build_repo_refs_fixture(repo)
    cfg_path = _repo_refs_config(tmp_path / "canoncheck.yaml", repo)

    claude_path = repo / "CLAUDE.md"
    claude_path.write_text(
        claude_path.read_text(encoding="utf-8")
        + """
## Drift

Drift path `src/missing.py`.

```bash
npm run missing-script
pnpm lint-missing
bun install
uv run nonesuch
make missing-target
```

Set `UNDOCUMENTED_VAR` in your environment.
""",
        encoding="utf-8",
    )
    (repo / "skills" / "demo" / "SKILL.md").write_text(
        "# Demo skill\n\nSee [gone](references/gone.md).\n", encoding="utf-8"
    )
    # Remove one declared Makefile target so the existing `make test` reference drifts.
    (repo / "Makefile").write_text(
        ".PHONY: build clean\nbuild:\n\techo build\nclean:\n\trm -rf dist\n",
        encoding="utf-8",
    )

    config = load_config(cfg_path)
    report = run_audit(config, offline=True)
    assert not report.is_clean
    by_code: dict[str, list[Any]] = {}
    for finding in report.findings:
        by_code.setdefault(finding.code, []).append(finding)

    assert {f.observed_value for f in by_code["BROKEN_FILE_REF"]} == {
        "src/missing.py",
        "references/gone.md",
    }
    assert {f.observed_value for f in by_code["UNKNOWN_SCRIPT"]} == {
        "missing-script",
        "lint-missing",
        "nonesuch",
        "missing-target",
        "test",
    }
    assert {f.observed_value for f in by_code["UNKNOWN_ENV_VAR"]} == {
        "UNDOCUMENTED_VAR"
    }
    assert all(f.store == "repo_refs" for f in report.findings)

    # Synthetic/example/history/ignored tokens stay suppressed.
    observed = {f.observed_value for f in report.findings}
    assert not observed.intersection(
        {
            "src/missing-example.py",
            "ghost",
            "MISSING_EXAMPLE_VAR",
            "src/old.py",
            "old",
            "docs/legacy/old.md",
            "path/to/file.py",
            "example.com/foo",
        }
    )

    # Exact line reporting for one finding.
    lines = claude_path.read_text(encoding="utf-8").splitlines()
    missing_line = lines.index("Drift path `src/missing.py`.") + 1
    missing_finding = next(
        f for f in by_code["BROKEN_FILE_REF"] if f.observed_value == "src/missing.py"
    )
    assert missing_finding.line == missing_line
    assert missing_finding.target == "CLAUDE.md"

    # Deterministic ordering and output formats.
    repeat = run_audit(config, offline=True)
    assert [f.to_dict() for f in report.findings] == [
        f.to_dict() for f in repeat.findings
    ]

    capsys.readouterr()
    assert main(["run", "-c", str(cfg_path), "--offline", "--format", "github"]) == 1
    gh_out = capsys.readouterr().out
    assert "::error " in gh_out
    assert "file=CLAUDE.md" in gh_out

    assert main(["run", "-c", str(cfg_path), "--offline", "--format", "sarif"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]

    payload = json.loads(format_json(report, redact=True))
    assert payload["status"] == "drift"
    assert payload["count"] == len(report.findings)
    assert "test-placeholder" not in format_json(report, redact=True)


def test_repo_refs_env_checks_disabled_when_env_file_missing(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _build_repo_refs_fixture(repo)
    cfg_path = _repo_refs_config(
        tmp_path / "canoncheck.yaml", repo, env_file=".env.missing"
    )
    claude_path = repo / "CLAUDE.md"
    claude_path.write_text(
        claude_path.read_text(encoding="utf-8")
        + '\nSet `MISSING_VAR` in your environment and $OTHER_VAR.\n',
        encoding="utf-8",
    )
    report = run_audit(load_config(cfg_path), offline=True)
    assert not any(f.code == "UNKNOWN_ENV_VAR" for f in report.findings)


def test_repo_refs_manifest_parse_errors_surface_as_probe_errors(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _write(repo / "README.md", "# Repo\n\nRun `npm run build`.\n")
    _write(repo / "package.json", "{ not valid json")
    cfg_path = _repo_refs_config(
        tmp_path / "canoncheck.yaml", repo, env_file=".env.example"
    )
    report = run_audit(load_config(cfg_path), offline=True)
    probe_errors = [f for f in report.findings if f.code == "PROBE_ERROR"]
    assert len(probe_errors) == 1
    assert probe_errors[0].target == "package.json"
    assert probe_errors[0].fact_id == "repo_refs:package.json"
    # Parse errors do not additionally masquerade as unknown scripts.
    assert not any(f.code == "UNKNOWN_SCRIPT" for f in report.findings)


def _build_init_fixture(root: Path) -> None:
    _write(root / "src" / "demo.py", "print('demo')\n")
    _write(
        root / "pyproject.toml",
        """[project]
name = "demo"
requires-python = ">=3.11"
dependencies = ["PyYAML>=6"]

[project.optional-dependencies]
dev = ["pytest>=8"]

[project.scripts]
demo = "demo.cli:main"
""",
    )
    _write(
        root / "package.json",
        json.dumps(
            {
                "name": "demo-web",
                "engines": {"node": ">=20"},
                "scripts": {
                    "dev": "vite --port 3000",
                    "build": "vite build",
                    "test": "vitest run",
                },
            },
            indent=2,
        )
        + "\n",
    )
    _write(
        root / "docker-compose.yml",
        """services:
  web:
    image: node:20
    ports:
      - "3000:3000"
  db:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
""",
    )
    _write(
        root / "Makefile",
        ".PHONY: build test\nbuild:\n\techo build\ntest:\n\techo test\n",
    )
    _write(
        root / ".env.example",
        "API_KEY=test-placeholder-not-secret\nDATABASE_URL=postgres://user@localhost/demo\n",
    )
    _write(
        root / "CLAUDE.md",
        """# CLAUDE.md

Python 3.11+ project. Node 20 required.

```bash
npm run build
uv run demo --help
make test
```

Local dev:
- web http://localhost:3000
- db http://localhost:5432

Environment variables: `API_KEY`, `DATABASE_URL`.
""",
    )
    _write(
        root / "README.md",
        "# Demo\n\nSee [CLAUDE.md](CLAUDE.md). Backend on http://localhost:5432.\n",
    )
    _write(root / "AGENTS.md", "# AGENTS.md\n\nSee CLAUDE.md for commands.\n")


def test_init_repo_generates_clean_deterministic_starter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _build_init_fixture(repo)
    monkeypatch.chdir(repo)
    out_cfg = repo / "canoncheck.yaml"

    capsys.readouterr()
    assert main(["init", "--repo", "-o", str(out_cfg)]) == 0
    assert "Wrote starter config" in capsys.readouterr().out
    text = out_cfg.read_text(encoding="utf-8")

    data = yaml.safe_load(text)
    assert data["version"] == 1
    assert data["stores"]["repo_refs"]["type"] == "repo_refs"
    assert data["stores"]["instructions"]["type"] == "flat_memory"
    assert 5 <= len(data["facts"]) <= 8
    fact_ids = [f["id"] for f in data["facts"]]
    assert len(fact_ids) == len(set(fact_ids))
    assert {
        "repo.python_version",
        "repo.node_version",
        "repo.script.pkg_build",
        "repo.script.py_demo",
        "repo.port.compose_web_3000",
        "repo.port.compose_db_5432",
        "repo.env.api_key",
        "repo.env.database_url",
    }.issubset(set(fact_ids))

    # No secret values or timestamps leak into the generated starter.
    assert "test-placeholder-not-secret" not in text
    assert "postgres://user@localhost" not in text
    assert "2026-" not in text

    # Deterministic regeneration.
    assert main(["init", "--repo", "-o", str(out_cfg), "--force"]) == 0
    capsys.readouterr()
    assert out_cfg.read_text(encoding="utf-8") == text

    # Generated config validates and runs clean offline.
    config = load_config(out_cfg)
    assert validate_config(config) == []
    report = run_audit(config, offline=True)
    assert report.is_clean, [f.to_dict() for f in report.findings]

    capsys.readouterr()
    assert main(["validate", "-c", str(out_cfg)]) == 0
    assert "CONFIG_OK" in capsys.readouterr().out
    assert main(["run", "-c", str(out_cfg), "--offline"]) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # Drift in manifests surfaces in both facts and repo_refs checks.
    (repo / "pyproject.toml").write_text(
        (repo / "pyproject.toml").read_text(encoding="utf-8").replace(
            'requires-python = ">=3.11"', 'requires-python = ">=3.12"'
        ),
        encoding="utf-8",
    )
    (repo / "Makefile").write_text(
        ".PHONY: build\nbuild:\n\techo build\n", encoding="utf-8"
    )
    (repo / ".env.example").write_text("API_KEY=test-placeholder-not-secret\n", encoding="utf-8")
    (repo / "docker-compose.yml").write_text(
        (repo / "docker-compose.yml").read_text(encoding="utf-8").replace(
            '"3000:3000"', '"3001:3000"'
        ),
        encoding="utf-8",
    )

    drifted = run_audit(load_config(out_cfg), offline=True)
    assert not drifted.is_clean
    drifted_by_fact: dict[str, list[Any]] = {}
    for finding in drifted.findings:
        drifted_by_fact.setdefault(finding.fact_id, []).append(finding)

    py_finding = drifted_by_fact["repo.python_version"][0]
    assert py_finding.code == "VALUE_DRIFT"
    assert (py_finding.live_value, py_finding.observed_value) == ("3.12", "3.11")

    port_finding = drifted_by_fact["repo.port.compose_web_3000"][0]
    assert port_finding.code == "VALUE_DRIFT"
    assert port_finding.live_value == "3001"
    assert port_finding.observed_value == "3000"

    assert drifted_by_fact["repo.env.database_url"][0].code == "PROBE_ERROR"
    assert any(
        f.code == "UNKNOWN_SCRIPT" and f.observed_value == "test"
        for f in drifted.findings
    )
    assert any(
        f.code == "UNKNOWN_ENV_VAR" and f.observed_value == "DATABASE_URL"
        for f in drifted.findings
    )


def _build_mcp_fixture(tmp_path: Path) -> tuple[Path, Path]:
    mem = tmp_path / "MEMORY.md"
    mem.write_text("hello world\n", encoding="utf-8")
    cfg = tmp_path / "canoncheck.yaml"
    _write(
        cfg,
        f"""version: 1
settings:
  redact_secrets: true
stores:
  mem:
    type: flat_memory
    files:
      - "{mem.as_posix()}"
facts:
  - id: demo.greeting
    description: "Live greeting matches memory"
    probe:
      type: static
      value: "hello world"
    stores:
      - store: mem
        expect_present: true
  - id: demo.retired
    probe: null
    retired:
      - value: "legacy-host.lan"
        reason: "Decommissioned"
        sweep_stores: ["mem"]
""",
    )
    return cfg, mem


def _encode_lines(messages: list[Any]) -> bytes:
    lines = [
        m if isinstance(m, str) else json.dumps(m, separators=(",", ":"))
        for m in messages
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _decode_responses(raw: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]


def test_mcp_stdio_protocol_tools_and_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, mem = _build_mcp_fixture(tmp_path)
    requests: list[Any] = [
        "{not valid json",
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "canoncheck_run", "arguments": {"config": str(cfg)}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "canoncheck_diff",
                "arguments": {"config": str(cfg), "offline": True},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "canoncheck_doctor", "arguments": {"config": str(cfg)}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "canoncheck_verify_retire",
                "arguments": {"config": str(cfg), "fact_id": "demo.retired"},
            },
        },
        {"jsonrpc": "2.0", "id": 7, "method": "ping"},
        {"jsonrpc": "2.0", "id": 8, "method": "unknown/method"},
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "nonesuch", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "canoncheck_run",
                "arguments": {"bogus": True},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "canoncheck_run",
                "arguments": {"config": str(tmp_path / "missing.yaml")},
            },
        },
    ]

    before = {
        p.relative_to(tmp_path).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in tmp_path.rglob("*")
        if p.is_file()
    }
    out = io.BytesIO()
    assert serve(io.BytesIO(_encode_lines(requests)), out) == 0
    responses = _decode_responses(out.getvalue())
    after = {
        p.relative_to(tmp_path).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in tmp_path.rglob("*")
        if p.is_file()
    }
    assert before == after, "MCP tools must not mutate files"

    by_id: dict[Any, dict[str, Any]] = {}
    for resp in responses:
        assert resp["jsonrpc"] == "2.0"
        by_id[resp.get("id")] = resp

    assert by_id[None]["error"]["code"] == -32700
    init = by_id[1]["result"]
    assert init["protocolVersion"] == "2025-03-26"
    assert init["serverInfo"] == {"name": SERVER_NAME, "version": __version__}
    assert "tools" in init["capabilities"]
    assert isinstance(init["instructions"], str) and init["instructions"]

    tools = by_id[2]["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "canoncheck_run",
        "canoncheck_diff",
        "canoncheck_doctor",
        "canoncheck_verify_retire",
    ]
    for tool in tools:
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert isinstance(schema["properties"], dict)
        assert tool["annotations"]["readOnlyHint"] is True
    retire_schema = next(
        t for t in tools if t["name"] == "canoncheck_verify_retire"
    )["inputSchema"]
    assert retire_schema["required"] == ["fact_id"]

    run_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert run_payload["ok"] is True
    assert run_payload["status"] == "clean"
    assert run_payload["count"] == 0
    assert run_payload["facts_checked"] == 2
    assert run_payload["config_path"] == str(cfg)

    diff_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert diff_payload["status"] == "clean"
    assert "FACT" in diff_payload["diff"]
    assert "demo.greeting" in diff_payload["diff"]

    doctor_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert doctor_payload["ok"] is True
    assert doctor_payload["core_version"] == __version__
    assert any(c["name"] == "store:mem" and c["ok"] for c in doctor_payload["checks"])

    retire_payload = json.loads(by_id[6]["result"]["content"][0]["text"])
    assert retire_payload["ok"] is True
    assert retire_payload["fact_id"] == "demo.retired"
    assert retire_payload["status"] == "clean"

    assert by_id[7]["result"] == {}
    assert by_id[8]["error"]["code"] == -32601
    assert by_id[9]["error"]["code"] == -32602
    assert by_id[10]["error"]["code"] == -32602
    assert "bogus" in by_id[10]["error"]["message"]

    assert by_id[11]["result"]["isError"] is True
    err_payload = json.loads(by_id[11]["result"]["content"][0]["text"])
    assert err_payload["ok"] is False
    assert "error" in err_payload

    # Direct protocol edge cases.
    assert handle_message("[1, 2]")["error"]["code"] == -32600
    assert handle_message('{"jsonrpc":"2.0","id":1}')["error"]["code"] == -32600
    assert handle_message(
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}'
    )["error"]["code"] == -32602
    assert handle_message('{"jsonrpc":"2.0","method":"unknown/notification"}') is None
    assert (
        handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "proto",
                    "method": "initialize",
                    "params": {"protocolVersion": "1999-01-01"},
                }
            )
        )["result"]["protocolVersion"]
        == DEFAULT_PROTOCOL_VERSION
    )

    # Drift surfaces through run, diff, and verify-retire with redaction.
    mem.write_text("hello world\nlegacy-host.lan\n", encoding="utf-8")
    drift_requests = {
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {"name": "canoncheck_run", "arguments": {"config": str(cfg)}},
    }
    out2 = io.BytesIO()
    serve(io.BytesIO(_encode_lines([drift_requests])), out2)
    drift_text = _decode_responses(out2.getvalue())[0]["result"]["content"][0]["text"]
    drift_payload = json.loads(drift_text)
    assert drift_payload["status"] == "drift"
    assert drift_payload["count"] == 1
    assert drift_payload["findings"][0]["code"] == "RETIRED_LEFTOVER"
    assert "legacy-host.lan" in drift_text

    verified = handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "canoncheck_verify_retire",
                    "arguments": {"config": str(cfg), "fact_id": "demo.retired"},
                },
            }
        )
    )
    assert verified is not None
    verified_payload = json.loads(verified["result"]["content"][0]["text"])
    assert verified_payload["status"] == "drift"
    assert verified_payload["findings"][0]["code"] == "RETIRED_LEFTOVER"

    # Secret-looking retired values are redacted in tool output.
    mem.write_text("hello world\napi_key=canary-secret-value\n", encoding="utf-8")
    secret_cfg = tmp_path / "secret.yaml"
    _write(
        secret_cfg,
        f"""version: 1
settings:
  redact_secrets: true
stores:
  mem:
    type: flat_memory
    files:
      - "{mem.as_posix()}"
facts:
  - id: secret.retired
    probe: null
    retired:
      - value: "api_key=canary-secret-value"
        sweep_stores: ["mem"]
""",
    )
    secret_resp = handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {
                    "name": "canoncheck_verify_retire",
                    "arguments": {"config": str(secret_cfg), "fact_id": "secret.retired"},
                },
            }
        )
    )
    assert secret_resp is not None
    secret_text = secret_resp["result"]["content"][0]["text"]
    assert "canary-secret-value" not in secret_text
    assert "[REDACTED]" in secret_text


def test_mcp_cli_subprocess_smoke(tmp_path: Path) -> None:
    cfg, _ = _build_mcp_fixture(tmp_path)
    env = os.environ.copy()
    src_dir = str(REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_dir + (os.pathsep + existing if existing else "")
    messages = _encode_lines(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "canoncheck_run",
                    "arguments": {"config": str(cfg), "offline": True},
                },
            },
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-m", "canoncheck.cli", "mcp"],
        input=messages,
        capture_output=True,
        timeout=60,
        env=env,
        cwd=str(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    responses = _decode_responses(proc.stdout)
    assert [r["id"] for r in responses] == [1, 2]
    assert responses[0]["result"]["serverInfo"]["name"] == "canoncheck"
    payload = json.loads(responses[1]["result"]["content"][0]["text"])
    assert payload["ok"] is True
    assert payload["status"] == "clean"


def test_hooks_action_plugin_and_versions() -> None:
    hooks = yaml.safe_load(
        (REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    )
    assert isinstance(hooks, list) and hooks
    hook = hooks[0]
    assert hook["id"] == "canoncheck"
    assert hook["entry"] == "canoncheck run --offline --quiet"
    assert hook["language"] == "python"
    assert hook["pass_filenames"] is False
    assert hook["always_run"] is True

    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    inputs = action["inputs"]
    assert inputs["config"]["default"] == "canoncheck.yaml"
    assert inputs["format"]["default"] == "github"
    steps = action["runs"]["steps"]
    assert all("shell" in step for step in steps if "uses" not in step)
    assert any("github.action_path" in step.get("run", "") for step in steps)
    run_steps = [step for step in steps if "run" in step]
    assert any("--format sarif" in step["run"] for step in run_steps)
    upload = [step for step in steps if "uses" in step]
    assert upload and upload[0]["uses"] == "github/codeql-action/upload-sarif@v3"
    assert "always()" in upload[0]["if"]
    assert "sarif" in upload[0]["if"]

    plugin = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
    mcp_cfg = json.loads((REPO_ROOT / "mcp_config.json").read_text(encoding="utf-8"))
    assert plugin["name"] == "canoncheck"
    assert mcp_cfg["mcpServers"]["canoncheck"] == {
        "command": "canoncheck",
        "args": ["mcp"],
    }
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in pyproject
    assert plugin["version"] == __version__
    assert __version__ == "0.2.0"


def test_antigravity_hook_format_and_monitor_semantics(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg, mem = _build_mcp_fixture(tmp_path)

    capsys.readouterr()
    assert main(["run", "-c", str(cfg), "--offline", "--format", "antigravity"]) == 0
    assert capsys.readouterr().out == "{}\n"
    assert main(["run", "-c", str(cfg), "--offline", "--quiet", "--monitor"]) == 0
    assert capsys.readouterr().out == ""

    mem.write_text("hello world\nlegacy-host.lan\n", encoding="utf-8")
    # SessionStart hook command documented for Antigravity emits {} on clean
    # and returns exit 0 + valid JSON injectSteps only on drift.
    rc = main(
        [
            "run",
            "-c",
            str(cfg),
            "--offline",
            "--quiet",
            "--monitor",
            "--format",
            "antigravity",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    message = payload["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "DRIFT_FOUND count=1" in message
    assert "RETIRED_LEFTOVER" in message

    # Claude Code SessionStart command: text drift, exit 0, silent when clean.
    rc2 = main(["run", "-c", str(cfg), "--offline", "--quiet", "--monitor"])
    assert rc2 == 0
    text = capsys.readouterr().out
    assert "DRIFT_FOUND count=1" in text
