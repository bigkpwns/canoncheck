from __future__ import annotations

import hashlib
import json
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from canoncheck.cli import main
from canoncheck.config import load_config
from canoncheck.engine import run_audit
from canoncheck.formatters import format_json, format_text
from canoncheck.models import PathGuardError
from canoncheck.security import is_local_or_lan_url, redact_secrets


class _MockServer:
    def __init__(self, handler_cls: type[BaseHTTPRequestHandler]) -> None:
        self.httpd = HTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> str:
        self.thread.start()
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, *args: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def _make_viking_handler(captured_headers: list[dict[str, str]]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            captured_headers.append(dict(self.headers.items()))
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            query = str(body.get("query", ""))
            if self.path == "/api/v1/search/find":
                if "legacy-gpu.lan:12434" in query or "delegation" in query:
                    resp = {
                        "result": {
                            "memories": [
                                {
                                    "uri": "viking://user/alice/memories/old-route",
                                    "score": 0.88,
                                    "level": 2,
                                    "abstract": "Delegation local lane points to legacy-gpu.lan:12434",
                                },
                                {
                                    "uri": "viking://user/alice/memories/events/2026/10/old_event.md",
                                    "score": 0.85,
                                    "level": 1,
                                    "abstract": "Historical event referencing legacy-gpu.lan:12434",
                                },
                                {
                                    "uri": "viking://user/alice/memories/new-route",
                                    "score": 0.92,
                                    "level": 1,
                                    "abstract": "Local lane uses 127.0.0.1:12434",
                                },
                            ]
                        }
                    }
                else:
                    resp = {"result": {"memories": []}}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/v1/models":
                raw = json.dumps({"data": [{"id": "local-llm-35b"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path.startswith("/api/v1/content/read"):
                raw = json.dumps(
                    {"result": "Legacy route legacy-gpu.lan:12434 active before cutover"}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    return Handler


def _write_fixture(tmp_path: Path, endpoint: str) -> Path:
    docs = tmp_path / "vault" / "30_Resources" / "Infrastructure"
    docs.mkdir(parents=True)
    archive = tmp_path / "vault" / "40_Archive"
    archive.mkdir(parents=True)
    skills = tmp_path / "skills" / "ops"
    skills.mkdir(parents=True)
    mem = tmp_path / "MEMORY.md"
    live_cfg = tmp_path / "live-config.yaml"
    jobs_json = tmp_path / "jobs.json"
    ov_conf = tmp_path / "ovcli.conf"

    live_cfg.write_text(
        "delegation:\n  local_url: http://127.0.0.1:12434\n  api_key: sk-supersecretvalue123456\n",
        encoding="utf-8",
    )
    jobs_json.write_text(
        json.dumps({"jobs": [{"id": "a", "enabled": True}, {"id": "b", "enabled": False}]}),
        encoding="utf-8",
    )
    ov_conf.write_text(
        json.dumps(
            {
                "url": endpoint,
                "api_key": "ov-secret-token-value",
                "account": "default",
                "user": "alice",
                "actor_peer_id": "hermes",
            }
        ),
        encoding="utf-8",
    )

    (docs / "Machine.md").write_text(
        "---\n"
        "title: Machine\n"
        "last_verified: 2026-10-01\n"
        "---\n"
        "# Machine\n"
        "Active endpoint: http://127.0.0.1:12434\n"
        "Enabled jobs: 5 enabled\n"
        "\n"
        "## History\n"
        "Before Dec 15 this pointed to legacy-gpu.lan:12434.\n",
        encoding="utf-8",
    )
    (archive / "Old.md").write_text("Old legacy-gpu.lan:12434 note.\n", encoding="utf-8")
    (skills / "SKILL.md").write_text(
        "# Ops Skill\n"
        "Still mentions legacy-gpu.lan:12434 in active text.\n"
        "See [missing](does-not-exist.md).\n",
        encoding="utf-8",
    )
    mem.write_text(
        "# Memory\n"
        "- Local endpoint is http://127.0.0.1:12434\n",
        encoding="utf-8",
    )

    cfg = tmp_path / "canoncheck.yaml"
    cfg.write_text(
        f"""version: 1
settings:
  deny_path_substrings: ["OneDrive"]
stores:
  obsidian:
    type: markdown
    root: "{(tmp_path / 'vault').as_posix()}"
  skills:
    type: skills
    root: "{(tmp_path / 'skills').as_posix()}"
    check_broken_refs: true
  memory:
    type: flat_memory
    files:
      - "{mem.as_posix()}"
  openviking:
    type: openviking
    config_path: "{ov_conf.as_posix()}"
    exclude_uri_substrings:
      - "/memories/events/"
facts:
  - id: delegation.local
    probe:
      type: file_value
      path: "{live_cfg.as_posix()}"
      yaml_path: "delegation.local_url"
    stores:
      - store: obsidian
        file: "30_Resources/Infrastructure/Machine.md"
        expect_present: true
        max_age_days: 30
      - store: memory
        expect_present: true
      - store: openviking
        query: "delegation local"
        expect_present: true
    retired:
      - value: "legacy-gpu.lan:12434"
        reason: "Moved to localhost"
        sweep_stores: ["obsidian", "skills", "memory", "openviking"]
  - id: cron.enabled
    probe:
      type: file_value
      path: "{jobs_json.as_posix()}"
      json_count_where:
        enabled: true
    stores:
      - store: obsidian
        file: "30_Resources/Infrastructure/Machine.md"
        pattern: "(?P<value>\\\\d+) enabled"
  - id: llm.model
    probe:
      type: http_json
      url: "{endpoint}/v1/models"
      contains_id: "local-llm-35b"
    stores: []
""",
        encoding="utf-8",
    )
    return cfg


def test_full_drift_history_exclusion_and_openviking(tmp_path: Path) -> None:
    headers_seen: list[dict[str, str]] = []
    with _MockServer(_make_viking_handler(headers_seen)) as endpoint:
        cfg_path = _write_fixture(tmp_path, endpoint)
        cfg = load_config(cfg_path)
        report = run_audit(cfg, today=date(2026, 12, 15))

        codes = {(f.code, f.store, f.target) for f in report.findings}
        assert ("STALE_VERIFICATION", "obsidian", "30_Resources/Infrastructure/Machine.md") in codes
        assert ("VALUE_DRIFT", "obsidian", "30_Resources/Infrastructure/Machine.md") in codes
        assert ("RETIRED_LEFTOVER", "skills", "ops/SKILL.md") in codes
        assert ("BROKEN_REF", "skills", "ops/SKILL.md") in codes
        assert (
            "RETIRED_LEFTOVER",
            "openviking",
            "viking://user/alice/memories/old-route",
        ) in codes

        # History section and 40_Archive must NOT trigger RETIRED_LEFTOVER.
        assert not any(
            f.code == "RETIRED_LEFTOVER" and f.store == "obsidian" for f in report.findings
        )
        assert report.retire_uris == ("viking://user/alice/memories/old-route",)

        # Auth header sent (HTTP header names are case-insensitive), never leaked in output.
        assert any(
            {k.lower(): v for k, v in h.items()}.get("x-api-key") == "ov-secret-token-value"
            for h in headers_seen
        )
        txt1 = format_text(report)
        txt2 = format_text(run_audit(cfg, today=date(2026, 12, 15)))
        assert txt1 == txt2
        assert hashlib.sha256(txt1.encode()).hexdigest() == hashlib.sha256(txt2.encode()).hexdigest()
        assert "ov-secret-token-value" not in txt1
        assert "ov-secret-token-value" not in format_json(report)


def test_guards_redaction_and_proxy_detection(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text(
        'version: 1\nstores:\n  ob:\n    type: markdown\n    root: "C:/Users/test/OneDrive/Obsidian"\nfacts: []\n',
        encoding="utf-8",
    )
    with pytest.raises(PathGuardError):
        load_config(bad_cfg)

    traversal_cfg = tmp_path / "trav.yaml"
    vault = tmp_path / "v"
    vault.mkdir()
    traversal_cfg.write_text(
        f'version: 1\nstores:\n  ob:\n    type: markdown\n    root: "{vault.as_posix()}"\n'
        'facts:\n  - id: x\n    probe: {type: static, value: "ok"}\n'
        '    stores: [{store: ob, file: "../escape.md"}]\n',
        encoding="utf-8",
    )
    with pytest.raises(PathGuardError):
        run_audit(load_config(traversal_cfg))

    redacted = redact_secrets("api_key=abc12345 Authorization: Bearer tok_xyz sk-1234567890abcdef")
    assert "abc12345" not in redacted
    assert "tok_xyz" not in redacted
    assert "sk-1234567890abcdef" not in redacted

    assert is_local_or_lan_url("http://127.0.0.1:12434/v1/models")
    assert is_local_or_lan_url("http://gpu-node.lan:12434")
    assert is_local_or_lan_url("http://10.20.30.40:8644")
    assert not is_local_or_lan_url("https://memory.example.com/api/v1/search/find")


def test_cli_init_clean_monitor_and_verify_retire(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "canoncheck.yaml"
    assert main(["init", "-o", str(cfg_path)]) == 0
    assert cfg_path.is_file()

    docs = tmp_path / "docs"
    docs.mkdir()
    skills = tmp_path / "skills"
    skills.mkdir()
    (docs / "Architecture.md").write_text(
        f"---\nlast_verified: {date.today().isoformat()}\n---\nEndpoint: http://127.0.0.1:8080\n",
        encoding="utf-8",
    )
    (tmp_path / "MEMORY.md").write_text("Endpoint: http://127.0.0.1:8080\n", encoding="utf-8")

    capsys.readouterr()
    assert main(["run", "-c", str(cfg_path)]) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    assert main(["run", "-c", str(cfg_path), "--quiet"]) == 0
    assert capsys.readouterr().out == ""

    assert main(["verify-retire", "service.endpoint", "-c", str(cfg_path)]) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # Introduce retired leftover and test --monitor (exit 0 with drift text) vs default (exit 1).
    (tmp_path / "MEMORY.md").write_text(
        "Endpoint: http://127.0.0.1:8080\nOld: old-host.lan:8080\n", encoding="utf-8"
    )
    assert main(["run", "-c", str(cfg_path), "--monitor"]) == 0
    out_mon = capsys.readouterr().out
    assert "DRIFT_FOUND count=1" in out_mon
    assert main(["verify-retire", "service.endpoint", "-c", str(cfg_path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "drift"
    assert payload["count"] == 1


def test_match_mode_inline_blocks_and_ssh_soft_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess
    from canoncheck import probes as probes_mod

    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "Cron.md").write_text(
        "---\nlast_verified: 2026-12-15\n---\n"
        "> Updated 2026-12-15: fleet stands at 22 enabled.\n"
        "> Updated 2026-12-09: fleet stands at 17 enabled.\n"
        "\n"
        "```canoncheck\n"
        "id: inline.route\n"
        "probe:\n"
        "  type: static\n"
        "  value: '127.0.0.1:12434'\n"
        "expect_present: true\n"
        "retired:\n"
        "  - value: 'legacy.lan:12434'\n"
        "```\n"
        "Active host: 127.0.0.1:12434\n",
        encoding="utf-8",
    )

    cfg_path = tmp_path / "c.yaml"
    cfg_path.write_text(
        f"""version: 1
stores:
  ob:
    type: markdown
    root: "{vault.as_posix()}"
    parse_inline_blocks: true
facts:
  - id: cron.latest
    probe:
      type: static
      value: "22"
    stores:
      - store: ob
        file: "Cron.md"
        pattern: "fleet stands at (?P<value>\\\\d+) enabled"
        match_mode: first
  - id: laptop.soft
    probe:
      type: ssh_command
      hosts: ["laptop-lan.lan", "laptop-vpn.lan"]
      ipv4_only: true
      reachability: soft
      cmd: "hostname"
    stores: []
""",
        encoding="utf-8",
    )

    seen_calls: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 255, stdout="", stderr="Connection timed out")

    monkeypatch.setattr(probes_mod.subprocess, "run", fake_run)
    report = run_audit(load_config(cfg_path), today=date(2026, 12, 15))

    # match_mode: first passes on 22, inline block does not self-trigger on retired value,
    # and offline soft SSH host yields SOFT_SKIP rather than drift.
    assert report.is_clean
    assert len(report.soft_skips) == 1
    assert report.soft_skips[0].fact_id == "laptop.soft"
    assert len(seen_calls) == 2
    assert "-4" in seen_calls[0]
    assert "laptop-lan.lan" in seen_calls[0]
    assert "laptop-vpn.lan" in seen_calls[1]


def test_ssh_local_launch_error_is_probe_error_not_soft_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from canoncheck import probes as probes_mod

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        raise PermissionError("[WinError 5] Access is denied")

    monkeypatch.setattr(probes_mod.subprocess, "run", fake_run)
    cfg_path = tmp_path / "ssh_err.yaml"
    cfg_path.write_text(
        """version: 1
stores: {}
facts:
  - id: laptop.soft
    probe:
      type: ssh_command
      hosts: ["laptop-lan.lan", "laptop-vpn.lan"]
      reachability: soft
      cmd: "hostname"
    stores: []
""",
        encoding="utf-8",
    )
    report = run_audit(load_config(cfg_path))
    assert not report.is_clean
    assert len(report.soft_skips) == 0
    assert report.findings[0].code == "PROBE_ERROR"
    assert "Local SSH launch error" in report.findings[0].message


@pytest.mark.parametrize(
    "stderr_text",
    [
        "Host key verification failed.",
        "Permission denied (publickey).",
        "Some unknown ssh 255 failure",
    ],
)
def test_ssh_255_auth_hostkey_and_unknown_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stderr_text: str
) -> None:
    import subprocess
    from canoncheck import probes as probes_mod

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 255, stdout="", stderr=stderr_text)

    monkeypatch.setattr(probes_mod.subprocess, "run", fake_run)
    cfg_path = tmp_path / "ssh255.yaml"
    cfg_path.write_text(
        """version: 1
stores: {}
facts:
  - id: laptop.soft
    probe:
      type: ssh_command
      hosts: ["laptop-lan.lan", "laptop-vpn.lan"]
      reachability: soft
      cmd: "hostname"
    stores: []
""",
        encoding="utf-8",
    )
    report = run_audit(load_config(cfg_path))
    assert not report.is_clean
    assert len(report.soft_skips) == 0
    assert report.findings[0].code == "PROBE_ERROR"


def test_tcp_port_tls_cert_diff_list_doctor_and_examples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import socket
    from datetime import datetime, timedelta, timezone
    from canoncheck import probes as probes_mod

    # Bind an ephemeral local TCP listener for deterministic tcp_port open/closed testing.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]

    # Find a closed ephemeral port.
    tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_sock.bind(("127.0.0.1", 0))
    closed_port = tmp_sock.getsockname()[1]
    tmp_sock.close()

    # Mock TLS handshake for deterministic tls_cert expiry check.
    expiring_dt = datetime.now(timezone.utc) + timedelta(days=5)
    valid_dt = datetime.now(timezone.utc) + timedelta(days=60)

    class _FakeTlsSock:
        def __init__(self, dt: datetime) -> None:
            self._dt = dt

        def __enter__(self) -> "_FakeTlsSock":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def getpeercert(self) -> dict[str, str]:
            return {"notAfter": self._dt.strftime("%b %d %H:%M:%S %Y GMT")}

    class _FakeRawSock:
        def __enter__(self) -> "_FakeRawSock":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    class _FakeCtx:
        def wrap_socket(self, sock: Any, server_hostname: str = "") -> _FakeTlsSock:
            return _FakeTlsSock(expiring_dt if "expiring" in server_hostname else valid_dt)

    monkeypatch.setattr(probes_mod.ssl, "create_default_context", lambda: _FakeCtx())
    monkeypatch.setattr(probes_mod.socket, "create_connection", lambda *a, **k: _FakeRawSock())

    try:
        cfg_path = tmp_path / "net.yaml"
        cfg_path.write_text(
            f"""version: 1
stores: {{}}
facts:
  - id: tcp.open_ok
    probe: {{type: tcp_port, host: "127.0.0.1", port: {open_port}, expect_open: true}}
    stores: []
  - id: tcp.closed_ok
    probe: {{type: tcp_port, host: "127.0.0.1", port: {closed_port}, expect_open: false}}
    stores: []
  - id: tcp.forbidden_open
    probe: {{type: tcp_port, host: "127.0.0.1", port: {open_port}, expect_open: false}}
    stores: []
  - id: tls.valid
    probe: {{type: tls_cert, host: "good.example", port: 443, min_days_valid: 14, ipv4_only: false}}
    stores: []
  - id: tls.expiring
    probe: {{type: tls_cert, host: "expiring.example", port: 443, min_days_valid: 14, ipv4_only: false}}
    stores: []
""",
            encoding="utf-8",
        )
        assert main(["list", "-c", str(cfg_path)]) == 0
        assert "tcp.open_ok" in capsys.readouterr().out

        assert main(["doctor", "-c", str(cfg_path)]) == 0
        assert "DOCTOR_OK" in capsys.readouterr().out

        assert main(["diff", "-c", str(cfg_path)]) == 1
        diff_out = capsys.readouterr().out
        assert "tcp.open_ok" in diff_out
        assert "tcp.forbidden_open" in diff_out
        assert "tls.expiring" in diff_out
    finally:
        srv.close()

    # Verify both public synthetic example packs pass cleanly.
    repo_root = Path(__file__).resolve().parent.parent
    for ex in ("ai-homelab", "solo-secops"):
        ex_cfg = repo_root / "examples" / ex / "canoncheck.yaml"
        capsys.readouterr()
        assert main(["run", "-c", str(ex_cfg)]) == 0
        assert capsys.readouterr().out == "CANON_OK\n"


def test_http_search_presets_and_sqlite_query_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlite3
    from canoncheck.models import ConfigError

    seen_auth: list[str] = []

    class ProviderHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            seen_auth.append(self.headers.get("Authorization", ""))
            length = int(self.headers.get("Content-Length", "0"))
            _ = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/mem0/search":
                resp = {
                    "results": [
                        {"id": "mem-active-1", "memory": "Active route is 127.0.0.1:12434"},
                        {"id": "mem-stale-2", "memory": "Old route legacy-gpu.lan:12434"},
                        {"id": "event-2026-01", "memory": "Historical event legacy-gpu.lan:12434"},
                    ]
                }
            elif self.path == "/supermemory/search":
                resp = {
                    "results": [
                        {
                            "documentId": "doc-sm-1",
                            "chunks": [{"content": "Active route 127.0.0.1:12434"}],
                        },
                        {
                            "documentId": "doc-sm-old",
                            "chunks": [{"content": "Legacy legacy-gpu.lan:12434"}],
                        },
                    ]
                }
            else:
                self.send_response(404)
                self.end_headers()
                return
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    db_path = tmp_path / "holo.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE memories (id TEXT PRIMARY KEY, content TEXT)")
        conn.executemany(
            "INSERT INTO memories (id, content) VALUES (?, ?)",
            [
                ("row-1", "Local endpoint 127.0.0.1:12434"),
                ("row-old", "Legacy legacy-gpu.lan:12434"),
            ],
        )

    monkeypatch.setenv("MEM0_API_KEY", "mem0-secret-abc")
    monkeypatch.setenv("SUPERMEMORY_API_KEY", "sm-secret-xyz")

    with _MockServer(ProviderHandler) as endpoint:
        cfg_path = tmp_path / "providers.yaml"
        cfg_path.write_text(
            f"""version: 1
stores:
  m0:
    type: mem0
    endpoint: "{endpoint}/mem0/search"
    exclude_id_substrings: ["event-"]
  sm:
    type: supermemory
    endpoint: "{endpoint}/supermemory/search"
  holo:
    type: sqlite_query
    db_path: "{db_path.as_posix()}"
    query: "SELECT id, content FROM memories WHERE content LIKE :pattern"
facts:
  - id: route.local
    probe: {{type: static, value: "127.0.0.1:12434"}}
    stores:
      - {{store: m0, query: "route", expect_present: true}}
      - {{store: sm, query: "route", expect_present: true}}
      - {{store: holo, query: "127.0.0.1", expect_present: true}}
    retired:
      - value: "legacy-gpu.lan:12434"
        sweep_stores: ["m0", "sm", "holo"]
""",
            encoding="utf-8",
        )
        cfg = load_config(cfg_path)
        report = run_audit(cfg)
        assert report.retire_uris == ("doc-sm-old", "mem-stale-2", "row-old")
        assert "Token mem0-secret-abc" in seen_auth
        assert "Bearer sm-secret-xyz" in seen_auth
        txt = format_text(report)
        assert "mem0-secret-abc" not in txt
        assert "sm-secret-xyz" not in txt
        assert main(["doctor", "-c", str(cfg_path)]) == 0
        assert "DOCTOR_OK" in capsys.readouterr().out

    # Mutating SQL must be rejected at config/store build time.
    bad_sql = tmp_path / "bad_sql.yaml"
    bad_sql.write_text(
        f"""version: 1
stores:
  holo:
    type: sqlite_query
    db_path: "{db_path.as_posix()}"
    query: "DELETE FROM memories"
facts: []
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        run_audit(load_config(bad_sql))


def test_accepted_until_debounce_new_probes_suggest_and_ci_formats(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import hashlib
    import yaml as pyyaml

    class SecHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_HEAD(self) -> None:
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def do_GET(self) -> None:
            if self.path.startswith("/dns"):
                raw = json.dumps({"Answer": [{"data": '"v=DMARC1; p=reject;"'}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    canon_doc = tmp_path / "vault" / "Policy.md"
    canon_doc.parent.mkdir(parents=True)
    canon_doc.write_text(
        "---\nlast_verified: 2026-12-15\n---\n"
        "# Policy\n"
        "Backup window: 02:30 UTC\n"
        "Local API: http://127.0.0.1:8080\n"
        "Peer: node-a.lan:9000\n",
        encoding="utf-8",
    )
    mem_file = tmp_path / "MEMORY.md"
    mem_file.write_text("Backup window: 04:00 UTC\n", encoding="utf-8")
    digest = hashlib.sha256(canon_doc.read_bytes()).hexdigest()

    # 1. suggest scanner emits valid YAML with discovered facts
    assert main(["suggest", str(canon_doc.parent)]) == 0
    suggested = pyyaml.safe_load(capsys.readouterr().out)
    suggested_ids = {f["id"] for f in suggested["facts"]}
    assert "doc.policy.freshness" in suggested_ids
    assert "local.port_8080" in suggested_ids
    assert "lan.node_a_lan_9000" in suggested_ids

    # suggest also discovers Tailscale/private endpoints, SSH hosts, and custom HTTPS TLS/DoH
    edge_doc = tmp_path / "edge_docs"
    edge_doc.mkdir()
    (edge_doc / "ops.md").write_text(
        "# Ops\n- Tailscale API: 100.64.10.5:12434\n- SSH: `ssh ops@worker.lan`\n- Blog: https://notes.myhomelab.org\n- Ignore: https://github.com/org/repo\n",
        encoding="utf-8",
    )
    capsys.readouterr()
    assert main(["suggest", str(edge_doc)]) == 0
    edge_cfg = pyyaml.safe_load(capsys.readouterr().out)
    edge_ids = {f["id"] for f in edge_cfg["facts"]}
    assert "net.100_64_10_5_12434" in edge_ids
    assert "ssh.ops_worker_lan" in edge_ids
    assert "edge.tls_notes_myhomelab_org" in edge_ids
    assert "edge.dns_notes_myhomelab_org" in edge_ids
    assert "edge.tls_github_com" not in edge_ids

    # 2. markdown_value, file_hash, http_headers, accepted_until, debounce, github + sarif formats
    with _MockServer(SecHandler) as endpoint:
        cfg_path = tmp_path / "sec.yaml"
        cfg_path.write_text(
            f"""version: 1
stores:
  mem:
    type: flat_memory
    files: ["{mem_file.as_posix()}"]
facts:
  - id: policy.backup_sync
    probe:
      type: markdown_value
      path: "{canon_doc.as_posix()}"
      pattern: "Backup window: (?P<value>.+)"
    stores:
      - store: mem
        pattern: "Backup window: (?P<value>.+)"
    min_consecutive_failures: 2
  - id: policy.accepted_drift
    probe: {{type: static, value: "expected-val"}}
    stores:
      - store: mem
        expect_present: true
    accepted_until: "2026-12-31"
    accepted_reason: "Planned migration"
  - id: policy.hash_ok
    probe:
      type: file_hash
      path: "{canon_doc.as_posix()}"
      expected_sha256: "{digest}"
    stores: []
  - id: web.headers_ok
    probe:
      type: http_headers
      url: "{endpoint}/"
      require_headers: ["strict-transport-security", "x-content-type-options"]
      expect_headers: {{"strict-transport-security": "max-age=31536000"}}
    stores: []
""",
            encoding="utf-8",
        )
        state_file = tmp_path / "state.json"
        # First run: policy.backup_sync debounced (1/2) and policy.accepted_drift suppressed -> clean!
        r1 = run_audit(load_config(cfg_path), today=date(2026, 12, 15), state_path=state_file)
        assert r1.is_clean
        assert {s.code for s in r1.suppressed} == {"ACCEPTED_RISK", "DEBOUNCED"}

        # Second consecutive failure triggers real drift for policy.backup_sync!
        r2 = run_audit(load_config(cfg_path), today=date(2026, 12, 15), state_path=state_file)
        assert not r2.is_clean
        assert [f.fact_id for f in r2.findings] == ["policy.backup_sync"]

        # Expired accepted_until (2027-01-02) surfaces policy.accepted_drift!
        r3 = run_audit(load_config(cfg_path), today=date(2027, 1, 2), state_path=state_file)
        assert {f.fact_id for f in r3.findings} == {"policy.backup_sync", "policy.accepted_drift"}

        # Verify github & sarif CLI formats
        capsys.readouterr()
        assert main(["run", "-c", str(cfg_path), "--format", "github"]) == 1
        assert "::error " in capsys.readouterr().out

        assert main(["run", "-c", str(cfg_path), "--format", "sarif"]) == 1
        sarif_doc = json.loads(capsys.readouterr().out)
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) >= 1

    # 3. dns_doh probe tested via mocked opener
    from canoncheck import probes as probes_mod

    class _FakeResp:
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *a: Any) -> None:
            return None
        def read(self, n: int = -1) -> bytes:
            return json.dumps({"Answer": [{"data": '"v=DMARC1; p=reject;"'}]}).encode("utf-8")

    class _FakeOpener:
        def open(self, req: Any, timeout: float = 5.0) -> _FakeResp:
            return _FakeResp()

    orig_builder = probes_mod.build_http_opener
    probes_mod.build_http_opener = lambda *a, **k: _FakeOpener()  # type: ignore[assignment]
    try:
        res = probes_mod.run_probe(
            {"type": "dns_doh", "name": "_dmarc.example.org", "record_type": "TXT", "expect_contains": "p=reject"},
            load_config(cfg_path).settings,
        )
        assert res.ok and "p=reject" in (res.value or "")
    finally:
        probes_mod.build_http_opener = orig_builder


def test_includes_validate_offline_severity_tags_parallel_and_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from canoncheck.models import ConfigError

    conf_d = tmp_path / "conf.d"
    conf_d.mkdir()
    mem = tmp_path / "MEMORY.md"
    mem.write_text("Active item: ok\n", encoding="utf-8")

    (conf_d / "01-security.yaml").write_text(
        """facts:
  - id: sec.warn_drift
    severity: warn
    tags: [security, docs]
    probe: {type: static, value: "missing-val"}
    stores:
      - store: mem
        expect_present: true
  - id: net.offline_skip
    severity: error
    tags: [network]
    probe: {type: http_status, url: "https://example.invalid/health"}
    stores: []
""",
        encoding="utf-8",
    )
    root_cfg = tmp_path / "canoncheck.yaml"
    root_cfg.write_text(
        f"""version: 1
includes:
  - "conf.d/*.yaml"
stores:
  mem:
    type: flat_memory
    files: ["{mem.as_posix()}"]
facts:
  - id: core.ok
    severity: info
    tags: [core]
    probe: {{type: static, value: "Active item: ok"}}
    stores:
      - store: mem
        expect_present: true
""",
        encoding="utf-8",
    )

    # 1. Zero-I/O validate passes
    capsys.readouterr()
    assert main(["validate", "-c", str(root_cfg)]) == 0
    assert "CONFIG_OK" in capsys.readouterr().out

    # 2. Offline + parallel + severity --fail-on error (warn does not fail) vs --fail-on warn (fails)
    receipt_path = tmp_path / "receipt.json"
    assert (
        main(
            [
                "run",
                "-c",
                str(root_cfg),
                "--offline",
                "--workers",
                "4",
                "--fail-on",
                "error",
                "--receipt",
                str(receipt_path),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "VALUE_DRIFT/WARN" in out

    # Verify receipt integrity
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert len(receipt["receipt_sha256"]) == 64
    assert len(receipt["config_sha256"]) == 64
    assert receipt["facts_checked"] == 3

    # --fail-on warn returns exit 1, and GitHub format emits ::warning
    assert main(["run", "-c", str(root_cfg), "--offline", "--fail-on", "warn", "--format", "github"]) == 1
    assert "::warning " in capsys.readouterr().out

    # --tag core filters to only core.ok (clean)
    assert main(["run", "-c", str(root_cfg), "--tag", "core"]) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # 3. Circular include detection fails closed
    cyc_a = tmp_path / "a.yaml"
    cyc_b = tmp_path / "b.yaml"
    cyc_a.write_text("version: 1\nincludes: ['b.yaml']\nstores: {}\nfacts: []\n", encoding="utf-8")
    cyc_b.write_text("includes: ['a.yaml']\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Circular"):
        load_config(cyc_a)

    # 4. Invalid regex caught by validate
    bad_rx = tmp_path / "bad_rx.yaml"
    bad_rx.write_text(
        f"""version: 1
stores:
  mem: {{type: flat_memory, files: ["{mem.as_posix()}"]}}
facts:
  - id: bad.regex
    probe: {{type: static, value: "x"}}
    stores: [{{store: mem, pattern: "[unclosed"}}]
""",
        encoding="utf-8",
    )
    assert main(["validate", "-c", str(bad_rx)]) == 2
    assert "CONFIG_INVALID" in capsys.readouterr().out


def test_review_regressions_acks_auth_fail_closed_expect_absent_sql_replace_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlite3
    from canoncheck.engine import run_doctor

    # 1. Soft memory stores must fail closed (PROBE_ERROR) on HTTP 401/403
    class AuthFailHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            self.send_response(401)
            self.end_headers()

    ov_conf = tmp_path / "ov.conf"
    with _MockServer(AuthFailHandler) as endpoint:
        ov_conf.write_text(
            json.dumps({"url": endpoint, "api_key": "expired", "user": "alice"}),
            encoding="utf-8",
        )
        auth_cfg = tmp_path / "auth401.yaml"
        auth_cfg.write_text(
            f"""version: 1
stores:
  ov:
    type: openviking
    config_path: "{ov_conf.as_posix()}"
    reachability: soft
  m0:
    type: mem0
    endpoint: "{endpoint}/search"
    reachability: soft
facts:
  - id: auth.check
    probe: {{type: static, value: "x"}}
    stores:
      - {{store: ov, query: "x"}}
      - {{store: m0, query: "x"}}
""",
            encoding="utf-8",
        )
        rep = run_audit(load_config(auth_cfg))
        assert len(rep.soft_skips) == 0
        assert len(rep.findings) == 2
        assert all(f.code == "PROBE_ERROR" for f in rep.findings)

    # 2. expect_present: false across skills, flat_memory, sqlite_query + SELECT replace(...) allowed + --acks CLI
    skills_dir = tmp_path / "skills" / "demo"
    skills_dir.mkdir(parents=True)
    (skills_dir / "SKILL.md").write_text("ForbiddenToken present\n", encoding="utf-8")
    mem_file = tmp_path / "MEMORY.md"
    mem_file.write_text("ForbiddenToken present\n", encoding="utf-8")
    db_path = tmp_path / "mem.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE memories (id TEXT, content TEXT)")
        conn.execute("INSERT INTO memories VALUES ('r1', 'ForbiddenToken present')")

    parity_cfg = tmp_path / "parity.yaml"
    parity_cfg.write_text(
        f"""version: 1
stores:
  sk: {{type: skills, root: "{(tmp_path / 'skills').as_posix()}"}}
  mem: {{type: flat_memory, files: ["{mem_file.as_posix()}"]}}
  db:
    type: sqlite_query
    db_path: "{db_path.as_posix()}"
    query: "SELECT id, replace(content, 'X', 'Y') FROM memories WHERE content LIKE :pattern"
facts:
  - id: forbid.tok
    probe: {{type: static, value: "ForbiddenToken"}}
    stores:
      - {{store: sk, expect_present: false}}
      - {{store: mem, expect_present: false}}
      - {{store: db, query: "ForbiddenToken", expect_present: false}}
""",
        encoding="utf-8",
    )
    rep_forbid = run_audit(load_config(parity_cfg))
    assert {f.store for f in rep_forbid.findings} == {"sk", "mem", "db"}

    # --acks suppresses forbid.tok in CLI run
    acks_file = tmp_path / "acks.json"
    acks_file.write_text(
        json.dumps({"acks": {"forbid.tok": {"accepted_until": "2099-01-01", "reason": "test"}}}),
        encoding="utf-8",
    )
    capsys.readouterr()
    assert main(["run", "-c", str(parity_cfg), "--acks", str(acks_file)]) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # 3. doctor catches per-probe missing ssh_binary and empty markdown root
    bad_doc_cfg = tmp_path / "doc_check.yaml"
    bad_doc_cfg.write_text(
        """version: 1
stores:
  empty_md: {type: markdown, root: ""}
facts:
  - id: ssh.badbin
    probe: {type: ssh_command, host: "example.lan", cmd: "hostname", ssh_binary: "nonexistent_ssh_binary_xyz"}
    stores: []
""",
        encoding="utf-8",
    )
    checks = {c.name: c for c in run_doctor(load_config(bad_doc_cfg))}
    assert checks["store:empty_md"].ok is False
    assert checks["probe:ssh:nonexistent_ssh_binary_xyz"].ok is False


def test_json_all_match_and_file_exists_probes(tmp_path: Path) -> None:
    jobs = tmp_path / "jobs.json"
    jobs.write_text(
        json.dumps(
            {
                "jobs": [
                    {"id": "j1", "enabled": True, "timezone": "America/Chicago"},
                    {"id": "j2", "enabled": True, "timezone": "UTC"},
                ]
            }
        ),
        encoding="utf-8",
    )
    cfg_path = tmp_path / "inv.yaml"
    cfg_path.write_text(
        f"""version: 1
stores: {{}}
facts:
  - id: cron.tz
    probe:
      type: file_value
      path: "{jobs.as_posix()}"
      json_all_match:
        where: {{enabled: true}}
        assert: {{timezone: "America/Chicago"}}
        min_matches: 1
    stores: []
  - id: files.ok
    probe:
      type: file_exists
      paths: ["{jobs.as_posix()}"]
    stores: []
""",
        encoding="utf-8",
    )
    report = run_audit(load_config(cfg_path))
    assert len(report.findings) == 1
    assert report.findings[0].code == "PROBE_ERROR"
    assert report.findings[0].fact_id == "cron.tz"
    assert "j2" in report.findings[0].message


def test_http_headers_405_fallback_honors_soft_reachability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.error
    from canoncheck import probes as probes_mod
    from canoncheck.models import AuditSettings

    class _FakeOpener:
        def open(self, req: Any, timeout: float = 5.0) -> Any:
            if req.get_method() == "HEAD":
                raise urllib.error.HTTPError(req.full_url, 405, "Method Not Allowed", {}, None)
            raise urllib.error.URLError("connection reset")

    monkeypatch.setattr(probes_mod, "build_http_opener", lambda *a, **k: _FakeOpener())
    settings = AuditSettings()

    soft_res = probes_mod.run_probe(
        {"type": "http_headers", "url": "https://example.test", "reachability": "soft"},
        settings,
    )
    assert soft_res.ok is True and soft_res.soft_skipped is True

    req_res = probes_mod.run_probe(
        {"type": "http_headers", "url": "https://example.test", "reachability": "required"},
        settings,
    )
    assert req_res.ok is False and req_res.soft_skipped is False


def test_openviking_search_excludes_uri_substrings_and_skips_content_reads(
    tmp_path: Path,
) -> None:
    content_reads_requested: list[str] = []

    class ExclVikingHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/api/v1/search/find":
                resp = {
                    "result": {
                        "memories": [
                            {
                                "uri": "viking://user/alice/memories/events/2026/12/log.md",
                                "score": 0.99,
                                "level": 2,
                                "abstract": "Historical event mentions accounts/fireworks/models/deepseek-v4p1-flash and old-val",
                            },
                            {
                                "uri": "viking://user/alice/memories/entities/delegation.md",
                                "score": 0.72,
                                "level": 2,
                                "abstract": "Entity mentions live-entity-value",
                            },
                        ]
                    }
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path.startswith("/api/v1/content/read"):
                content_reads_requested.append(self.path)
                raw = json.dumps({"result": "Full content for live-entity-value"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    ov_conf = tmp_path / "ovcli.conf"
    with _MockServer(ExclVikingHandler) as endpoint:
        ov_conf.write_text(
            json.dumps({"url": endpoint, "api_key": "tok", "user": "alice"}),
            encoding="utf-8",
        )
        cfg_path = tmp_path / "ov_excl.yaml"
        cfg_path.write_text(
            f"""version: 1
stores:
  ov:
    type: openviking
    config_path: "{ov_conf.as_posix()}"
    exclude_uri_substrings:
      - "/memories/events/"
facts:
  - id: only.in_excluded_event
    probe: {{type: static, value: "accounts/fireworks/models/deepseek-v4p1-flash"}}
    stores:
      - {{store: ov, query: "delegation fast lane", expect_present: true}}
  - id: in.active_entity
    probe: {{type: static, value: "live-entity-value"}}
    stores:
      - {{store: ov, query: "delegation fast lane", expect_present: true}}
""",
            encoding="utf-8",
        )
        rep = run_audit(load_config(cfg_path))
        # Event-only match must NOT satisfy expect_present; active entity match MUST pass.
        assert [(f.code, f.fact_id) for f in rep.findings] == [
            ("VALUE_DRIFT", "only.in_excluded_event")
        ]
        # Excluded level-2 URI must NOT trigger /api/v1/content/read HTTP fetches.
        assert content_reads_requested
        assert all("events" not in req for req in content_reads_requested)


def test_command_probe_preserves_long_error_output_and_honors_max_error_chars() -> None:
    import sys
    from canoncheck import probes as probes_mod
    from canoncheck.models import AuditSettings

    settings = AuditSettings()
    long_msg = "PENDING_MEMORY count=2 | " + ("batch_detail_" * 60) + " | TAIL_MARKER"
    assert len(long_msg) > 600

    res_default = probes_mod.run_probe(
        {
            "type": "command",
            "argv": [sys.executable, "-c", f"import sys; sys.exit({long_msg!r})"],
        },
        settings,
    )
    assert res_default.ok is False
    assert "TAIL_MARKER" in (res_default.error or "")

    res_capped = probes_mod.run_probe(
        {
            "type": "command",
            "argv": [sys.executable, "-c", f"import sys; sys.exit({long_msg!r})"],
            "max_error_chars": 80,
        },
        settings,
    )
    assert res_capped.ok is False
    assert "TAIL_MARKER" not in (res_capped.error or "")
    assert len((res_capped.error or "").split(": ", 1)[1]) <= 80
