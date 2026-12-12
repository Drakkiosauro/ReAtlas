"""Tests for Block 10: Local Read-Only Dark Mode Web Dashboard (`reatlas ui`)."""

from __future__ import annotations

import asyncio
import http.client
import json
import re
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import pytest
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.cli.ui_server import ALLOWED_ARTIFACTS, ReAtlasUIHTTPServer, create_ui_server
from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.server import create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DOCS_DIR = REPO_ROOT / "docs"

_EXTERNAL_ASSET_RE = re.compile(
    r"""(?:src|href)\s*=\s*['"]\s*https?://|@import\s+url\(\s*['"]?\s*https?://|url\(\s*['"]?\s*https?://""",
    re.IGNORECASE,
)


def _assert_security_headers(headers: http.client.HTTPMessage | dict[str, str]) -> None:
    low = {k.lower(): v for k, v in headers.items()}
    csp = low.get("content-security-policy", "")
    assert "default-src 'none'" in csp, f"Missing strict CSP header: {csp!r}"
    assert low.get("x-content-type-options") == "nosniff"
    assert low.get("x-frame-options") == "DENY"
    assert low.get("referrer-policy") == "no-referrer"


def _assert_zero_external_cdns(html_text: str) -> None:
    hits = _EXTERNAL_ASSET_RE.findall(html_text)
    assert not hits, f"Dashboard HTML must be 100% offline (zero external CDNs); found: {hits}"


@contextmanager
def _running_ui(services: ReAtlasServices, docs_dir: Path | None = None) -> Iterator[ReAtlasUIHTTPServer]:
    server = create_ui_server(services, port=0, docs_dir=docs_dir or DOCS_DIR)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _http_get(url: str) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def _raw_http_request(port: int, method: str, raw_target: str) -> tuple[int, dict[str, str], bytes]:
    """Send an un-normalized raw HTTP path to verify server-side traversal & method defenses."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, raw_target)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, dict(resp.getheaders()), body
    finally:
        conn.close()


def test_ui_core_tabs_api_endpoints_security_headers_and_offline(tmp_path: Path) -> None:
    """Validate GET /, /engines, /catalog, /artifacts, and /api/* return 200, strict CSP, and zero CDNs."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "ui_core_home")
    svc = ReAtlasServices(cfg)

    with _running_ui(svc) as srv:
        # Strictly bound to localhost only
        assert srv.server_address[0] == "127.0.0.1"
        assert srv.bound_port > 0

        # HTML tabs
        for route, marker in [
            ("/", "Cases Overview"),
            ("/engines", "Domain Fallback Chains"),
            ("/catalog", "Closed MCP Tool Surface (19 Tools)"),
            ("/artifacts", "Competition Artifacts"),
        ]:
            status, headers, raw = _http_get(f"{srv.base_url}{route}")
            assert status == 200, f"{route} returned {status}"
            _assert_security_headers(headers)
            assert "text/html" in headers.get("Content-Type", "")
            text = raw.decode("utf-8")
            assert marker in text
            _assert_zero_external_cdns(text)

        # HEAD must also succeed with empty body
        head_status, head_headers, head_body = _raw_http_request(srv.bound_port, "HEAD", "/")
        assert head_status == 200
        assert head_body == b""
        _assert_security_headers(head_headers)

        # Whitelisted static artifacts in docs/
        for artifact_name in ALLOWED_ARTIFACTS:
            if (DOCS_DIR / artifact_name).is_file():
                st, hdrs, raw = _http_get(f"{srv.base_url}/artifacts/{artifact_name}")
                assert st == 200, f"/artifacts/{artifact_name} returned {st}"
                _assert_security_headers(hdrs)
                html_text = raw.decode("utf-8")
                assert "Back to Artifacts" in html_text
                _assert_zero_external_cdns(html_text)

        # JSON Read-Only APIs
        st, hdrs, raw = _http_get(f"{srv.base_url}/api/health")
        assert st == 200
        _assert_security_headers(hdrs)
        assert "application/json" in hdrs.get("Content-Type", "")
        health = json.loads(raw.decode("utf-8"))
        assert health["ok"] is True
        assert health["host"] == "127.0.0.1"
        assert health["read_only"] is True
        assert health["tools_count"] == 19
        assert health["prompts_count"] == 7

        st, hdrs, raw = _http_get(f"{srv.base_url}/api/cases")
        assert st == 200
        _assert_security_headers(hdrs)
        cases_api = json.loads(raw.decode("utf-8"))
        assert cases_api["ok"] is True
        assert cases_api["total"] == 0
        assert "kpis" in cases_api

        st, hdrs, raw = _http_get(f"{srv.base_url}/api/engines")
        assert st == 200
        _assert_security_headers(hdrs)
        eng_api = json.loads(raw.decode("utf-8"))
        assert eng_api["ok"] is True
        assert eng_api["total_count"] >= 20
        assert len(eng_api["fallback_chains"]) >= 9


def test_ui_live_case_report_yara_and_anti_xss(tmp_path: Path) -> None:
    """Validate live /cases/<id>/report, /cases/<id>/yara, download, and strict Anti-XSS escaping."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "ui_case_home")
    svc = ReAtlasServices(cfg)

    sample = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"
    assert sample.is_file()

    xss_name = 'Case <script>alert("xss_name")</script> & <img src=x onerror=alert(1)>'
    xss_detail = 'Payload <script>alert("xss_detail")</script> detected in script body.'

    opened = svc.case_manage(action="open", target_path=str(sample), name=xss_name)
    assert opened.ok is True
    cid = opened.case_id
    assert cid is not None

    ev_triage = svc.triage_binary(case_id=cid).evidence_id
    ev_str = svc.extract_strings_iocs(case_id=cid, use_floss=False).evidence_id
    assert ev_triage and ev_str

    add_f = svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "obfuscation",
            "title": 'Multi-layer PS1 <script>alert("title")</script>',
            "detail": xss_detail,
            "confidence": 0.96,
            "severity": "medium",
            "status": "confirmed",
            "evidence_ids": [ev_triage, ev_str],
            "mitre_attack": ["T1059.001"],
        },
    )
    assert add_f.ok is True

    yara_env = svc.notebook_record(case_id=cid, action="generate_yara")
    assert yara_env.ok is True
    assert (svc.case_store.case_dir(cid) / "generated_rule.yar").is_file()

    with _running_ui(svc) as srv:
        # 1. Overview lists case and escapes XSS payload
        st, hdrs, raw = _http_get(f"{srv.base_url}/")
        assert st == 200
        _assert_security_headers(hdrs)
        overview_html = raw.decode("utf-8")
        assert cid in overview_html
        assert '<script>alert("xss_name")</script>' not in overview_html
        assert "<img src=x onerror=alert(1)>" not in overview_html
        assert "&lt;script&gt;alert(&quot;xss_name&quot;)&lt;/script&gt;" in overview_html
        _assert_zero_external_cdns(overview_html)

        # 2. Live Case Report renders full Dark Mode HTML with back bar and zero XSS leak
        st, hdrs, raw = _http_get(f"{srv.base_url}/cases/{cid}/report")
        assert st == 200
        _assert_security_headers(hdrs)
        report_html = raw.decode("utf-8")
        assert "Back to ReAtlas Dashboard" in report_html
        assert "View YARA Rule" in report_html
        assert cid in report_html
        assert '<script>alert("xss_name")</script>' not in report_html
        assert '<script>alert("xss_detail")</script>' not in report_html
        assert '<script>alert("title")</script>' not in report_html
        assert "<img src=x onerror=alert(1)>" not in report_html
        _assert_zero_external_cdns(report_html)

        # 3. YARA rule viewer page
        st, hdrs, raw = _http_get(f"{srv.base_url}/cases/{cid}/yara")
        assert st == 200
        _assert_security_headers(hdrs)
        yara_html = raw.decode("utf-8")
        assert "Generated YARA Rule" in yara_html
        assert "Download .yar" in yara_html
        assert "condition:" in yara_html
        assert '<script>alert("xss_name")</script>' not in yara_html
        _assert_zero_external_cdns(yara_html)

        # 4. YARA raw download
        st, hdrs, raw = _http_get(f"{srv.base_url}/cases/{cid}/yara/download")
        assert st == 200
        _assert_security_headers(hdrs)
        assert "text/plain" in hdrs.get("Content-Type", "")
        assert "attachment" in hdrs.get("Content-Disposition", "")
        yar_text = raw.decode("utf-8")
        assert "rule " in yar_text and "condition:" in yar_text

        # 5. Non-existent case returns 404 cleanly
        st, hdrs, _ = _http_get(f"{srv.base_url}/cases/case_does_not_exist_999/report")
        assert st == 404
        _assert_security_headers(hdrs)

        # 6. /api/cases reflects live counts
        st, _, raw = _http_get(f"{srv.base_url}/api/cases")
        assert st == 200
        payload = json.loads(raw.decode("utf-8"))
        assert payload["total"] == 1
        assert payload["cases"][0]["case_id"] == cid
        assert payload["cases"][0]["has_yara_rule"] is True
        assert payload["kpis"]["observations"] == 1


def test_ui_path_traversal_and_readonly_method_blocking(tmp_path: Path) -> None:
    """Verify path traversal attacks return 400/404 and mutating HTTP methods return 405."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "ui_sec_home")
    svc = ReAtlasServices(cfg)

    with _running_ui(svc) as srv:
        # Path traversal & whitelist probes (raw un-normalized paths via http.client)
        traversal_paths = [
            "/cases/../../etc/passwd/report",
            "/cases/%2e%2e/report",
            "/cases/%2e%2e%2f%2e%2e%2fpyproject.toml/report",
            r"/cases/..\..\windows\win.ini/report",
            "/artifacts/../../pyproject.toml",
            "/artifacts/%2e%2e/pyproject.toml",
            "/artifacts/ENGINE_OUTPUTS.md",  # Exists in docs/ but NOT in static whitelist
            "/artifacts/benchmark_results.json",  # Exists in docs/ but NOT in static whitelist
        ]
        for raw_path in traversal_paths:
            status, headers, body = _raw_http_request(srv.bound_port, "GET", raw_path)
            assert status in (400, 404), f"Expected 400/404 for {raw_path}, got {status}"
            _assert_security_headers(headers)
            decoded = body.decode("utf-8", errors="replace")
            assert "[project]" not in decoded
            assert "reatlas-mcp" not in decoded
            assert "ENGINE_OUTPUTS" not in decoded

        # Strict Read-Only enforcement: POST / DELETE / PUT / PATCH / OPTIONS -> 405
        for method, target in [
            ("POST", "/"),
            ("POST", "/api/cases"),
            ("DELETE", "/api/cases"),
            ("PUT", "/cases/case_123/report"),
            ("PATCH", "/api/health"),
            ("OPTIONS", "/"),
        ]:
            status, headers, body = _raw_http_request(srv.bound_port, method, target)
            assert status == 405, f"Expected 405 for {method} {target}, got {status}"
            _assert_security_headers(headers)
            low_hdrs = {k.lower(): v for k, v in headers.items()}
            assert low_hdrs.get("allow") == "GET, HEAD"
            err_json = json.loads(body.decode("utf-8"))
            assert err_json["ok"] is False


def test_ui_preserves_closed_mcp_surface_and_cli_help(tmp_path: Path) -> None:
    """Confirm Block 10 adds zero bloat to the closed 14-tool + 7-prompt MCP surface and exposes `reatlas ui`."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "ui_contract_home")
    mcp_srv, _ = create_mcp_server(cfg)

    async def _counts() -> tuple[int, int]:
        tools = await mcp_srv.list_tools()
        prompts = await mcp_srv.list_prompts()
        return len(tools), len(prompts)

    tool_count, prompt_count = asyncio.run(_counts())
    assert tool_count == 19, f"Expected exact 19 closed MCP tools, got {tool_count}"
    assert prompt_count == 7, f"Expected exact 7 native MCP prompts, got {prompt_count}"

    runner = CliRunner()
    res = runner.invoke(cli_app, ["ui", "--help"])
    assert res.exit_code == 0, res.output
    assert "--port" in res.output
    assert "--no-open" in res.output
    assert "--case-id" in res.output
    assert "127.0.0.1" in res.output
