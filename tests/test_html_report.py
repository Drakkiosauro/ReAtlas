"""Tests for Block 6: Offline Dark Mode HTML5 Report, Anti-XSS, Zero-CDN, MCP Budget & CLI."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.server import create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")

_EXTERNAL_ASSET_RE = re.compile(
    r"""(?:src|href)\s*=\s*['"]\s*https?://|@import\s+url\(\s*['"]?\s*https?://|url\(\s*['"]?\s*https?://""",
    re.IGNORECASE,
)


def _assert_zero_external_cdns(html_text: str) -> None:
    hits = _EXTERNAL_ASSET_RE.findall(html_text)
    assert not hits, f"HTML report must be 100% offline with zero external CDN links; found: {hits}"


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_html_report_on_hostname_with_entropy_findings_and_budget_safety(tmp_path: Path) -> None:
    """Validate offline Dark Mode HTML report on real hostname.exe + MCP 8KB/32KB zero-bloat contract."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "html_native_home")
    svc = ReAtlasServices(cfg)

    opened = svc.case_manage(action="open", target_path=str(HOSTNAME_EXE), name="hostname-html-report")
    assert opened.ok is True
    cid = opened.case_id

    ev_triage = svc.triage_binary(case_id=cid).evidence_id
    ev_prot = svc.detect_protections(case_id=cid).evidence_id
    ev_yara = svc.scan_yara(case_id=cid).evidence_id
    ev_str = svc.extract_strings_iocs(case_id=cid, use_floss=False).evidence_id
    assert all((ev_triage, ev_prot, ev_yara, ev_str))

    assert svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "triage",
            "title": "Standard unpacked PE64 console binary",
            "detail": "PE64 x86_64 binary with normal section entropy and 0 YARA hits.",
            "confidence": 0.98,
            "severity": "info",
            "status": "confirmed",
            "evidence_ids": [ev_triage, ev_prot, ev_yara],
            "locations": [".text", ".rdata"],
            "mitre_attack": ["T1082"],
        },
    ).ok is True

    assert svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "inference",
            "category": "capability",
            "title": "Queries local hostname via Winsock API",
            "detail": "Static imports and strings align with Windows hostname utility behavior.",
            "confidence": 0.86,
            "severity": "low",
            "status": "open",
            "evidence_ids": [ev_triage, ev_str],
            "locations": ["entry"],
        },
    ).ok is True

    assert svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "unknown",
            "category": "coverage_gap",
            "title": "Runtime DNS resolution path not executed statically",
            "detail": "Static triage does not execute the target binary.",
            "confidence": 1.0,
            "severity": "info",
            "status": "open",
            "evidence_ids": [],
        },
    ).ok is True

    assert svc.notebook_record(case_id=cid, action="add_note", note="HTML validation note.").ok is True
    assert svc.notebook_record(case_id=cid, action="add_question", note="Verify OS catalog signature?").ok is True

    # 1. notebook_record(action="render_report", report_format="html")
    rep = svc.notebook_record(case_id=cid, action="render_report", report_format="html")
    assert rep.ok is True, rep.error
    raw_env_json = rep.model_dump_json()
    assert len(raw_env_json) <= 8000
    assert len(raw_env_json.encode("utf-8")) <= 32768
    assert "<!DOCTYPE html>" not in raw_env_json  # NEVER dump raw HTML into MCP envelope!

    html_path = Path(rep.summary["report_path"])
    assert html_path.is_file()
    assert html_path.name == "notebook.html"
    assert rep.summary["size_bytes"] > 5000
    assert rep.summary["kpis"]["observations"] == 1
    assert rep.summary["kpis"]["inferences"] == 1
    assert rep.summary["kpis"]["unknowns"] == 1
    assert rep.summary["kpis"]["evidences"] >= 4
    assert rep.summary["kpis"]["mitre_attack"] >= 1

    html_text = html_path.read_text(encoding="utf-8")
    _assert_zero_external_cdns(html_text)
    assert "<!DOCTYPE html>" in html_text
    assert "@media print" in html_text
    assert ".text" in html_text
    assert "7.20" in html_text
    assert "T1082" in html_text
    assert ev_triage in html_text
    assert f'data-ev-target="ev-{ev_triage}"' in html_text
    assert f'id="ev-{ev_triage}"' in html_text
    assert "fnd_001" in html_text and "fnd_002" in html_text and "fnd_003" in html_text

    # 2. case_manage(action="export", export_format="html")
    exp = svc.case_manage(action="export", case_id=cid, export_format="html")
    assert exp.ok is True, exp.error
    exp_json = exp.model_dump_json()
    assert len(exp_json) <= 8000
    assert "<!DOCTYPE html>" not in exp_json
    exp_path = Path(exp.summary["export_path"])
    assert exp_path.is_file()
    assert exp_path.name == f"{cid}_report.html"
    assert exp.summary["size_bytes"] > 5000


def test_html_report_on_multilayer_script_with_iocs_and_anti_xss(tmp_path: Path) -> None:
    """Validate HTML report on multi-layer obfuscated script + strict Anti-XSS escaping."""
    ps1 = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"
    assert ps1.is_file()

    cfg = ReAtlasConfig(home_dir=tmp_path / "html_script_home")
    svc = ReAtlasServices(cfg)

    opened = svc.case_manage(action="open", target_path=str(ps1), name='script <script>alert("name")</script>')
    cid = opened.case_id
    ev_units = svc.list_code_units(case_id=cid).evidence_id
    ev_insp = svc.inspect_code(case_id=cid, unit_id="deepest").evidence_id

    xss_script = '<script>alert("xss")</script>'
    xss_img = '<img src=x onerror=alert(1)>'
    xss_breakout = '"></script><svg onload=alert(2)>'

    assert svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "xss_defense_test",
            "title": f"Decoded payload with {xss_script}",
            "detail": f"Injected adversarial HTML: {xss_img} and {xss_breakout}",
            "confidence": 0.95,
            "severity": "high",
            "status": "confirmed",
            "evidence_ids": [ev_units, ev_insp],
            "locations": [f"layer_2_0 {xss_img}"],
            "mitre_attack": ["T1059.001", "T1027"],
        },
    ).ok is True

    assert svc.notebook_record(
        case_id=cid,
        action="add_note",
        note=f"Note testing escape: {xss_script} {xss_img}",
    ).ok is True

    assert svc.notebook_record(
        case_id=cid,
        action="add_question",
        note=f"Question testing escape: {xss_breakout}",
    ).ok is True

    rep = svc.notebook_record(case_id=cid, action="render_report", report_format="html")
    assert rep.ok is True, rep.error
    assert rep.summary["kpis"]["iocs"] >= 2

    html_text = Path(rep.summary["report_path"]).read_text(encoding="utf-8")
    _assert_zero_external_cdns(html_text)

    # Decoded stage2 & stage3 URLs appear safely in the IOC table
    assert "https://stage2-lab.example.org/telemetry" in html_text
    assert "https://stage3-lab.example.org/beacon" in html_text

    # Strict Anti-XSS: NO unescaped executable tags anywhere in HTML
    assert '<script>alert("xss")</script>' not in html_text
    assert '<script>alert("name")</script>' not in html_text
    assert "<img src=x onerror=alert(1)>" not in html_text
    assert "<svg onload=alert(2)>" not in html_text
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_text
    assert "Content-Security-Policy" in html_text


def test_html_report_cli_custom_output_and_closed_14_mcp_tools(tmp_path: Path, monkeypatch) -> None:
    """Verify CLI `--format html --output` works and MCP server still has exact 19 tools + 7 prompts."""
    home = tmp_path / "cli_html_home"
    monkeypatch.setenv("REATLAS_HOME", str(home))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    runner = CliRunner()

    ps1 = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"
    res_open = runner.invoke(cli_app, ["case", "open", str(ps1), "--json"])
    assert res_open.exit_code == 0, res_open.output
    cid = json.loads(res_open.output)["case_id"]

    res_units = runner.invoke(cli_app, ["units", "--case-id", cid, "--json"])
    assert res_units.exit_code == 0, res_units.output

    custom_html_1 = tmp_path / "out" / "notebook_custom.html"
    res_rep = runner.invoke(
        cli_app,
        ["notebook", "report", cid, "--format", "html", "--output", str(custom_html_1), "--json"],
    )
    assert res_rep.exit_code == 0, res_rep.output
    rep_data = json.loads(res_rep.output)
    assert rep_data["ok"] is True
    assert rep_data["summary"]["format"] == "html"
    assert Path(rep_data["summary"]["report_path"]) == custom_html_1.resolve()
    assert custom_html_1.is_file()

    custom_html_2 = tmp_path / "out" / "export_custom.html"
    res_exp = runner.invoke(
        cli_app,
        ["case", "export", cid, "--format", "html", "--output", str(custom_html_2), "--json"],
    )
    assert res_exp.exit_code == 0, res_exp.output
    exp_data = json.loads(res_exp.output)
    assert exp_data["ok"] is True
    assert exp_data["summary"]["format"] == "html"
    assert Path(exp_data["summary"]["export_path"]) == custom_html_2.resolve()
    assert custom_html_2.is_file()

    # Confirm closed catalog STILL has exact 19 tools + 7 native prompts
    server, _ = create_mcp_server(ReAtlasConfig(home_dir=home))

    async def _check_surface() -> None:
        tools = await server.list_tools()
        prompts = await server.list_prompts()
        assert len(tools) == 19
        assert len(prompts) == 7

    asyncio.run(_check_surface())
