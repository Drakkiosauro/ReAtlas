"""End-to-end tests for Block 7: Evidence-based YARA Rule Generator (Anti-FP) & Binary Diff."""

from __future__ import annotations

import asyncio
import json
import re
import struct
from pathlib import Path

import pytest
import yara
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.server import create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices

HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")
WHOAMI_EXE = Path(r"C:\Windows\System32\whoami.exe")
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
MULTILAYER_PS1 = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"


def _build_synthetic_pe(path: Path, *, extra_strings: list[bytes], section_name: bytes = b".vmp0\x00\x00\x00") -> Path:
    """Build a minimal benign synthetic PE32+ byte blob with a valid MZ/PE header and custom section."""
    e_lfanew = 0x80
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    # PE signature + COFF header (AMD64, 1 section, opt header size 0xF0)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 1, 0x67000000, 0, 0, 0xF0, 0x0022)
    # Optional header PE32+ magic
    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, 0x020B)
    # Section header right after optional header
    sec_off = opt_off + 0xF0
    buf[sec_off : sec_off + 8] = section_name[:8].ljust(8, b"\x00")
    raw_data = b"\x00".join(extra_strings) + b"\x00" + bytes((i * 37 + 19) % 256 for i in range(128))
    struct.pack_into("<IIII", buf, sec_off + 8, len(raw_data), 0x1000, len(raw_data), 0x400)
    struct.pack_into("<I", buf, sec_off + 36, 0xE0000020)  # RWX synthetic section
    buf.extend(raw_data)
    path.write_bytes(bytes(buf))
    return path


def test_yara_gen_on_multilayer_script_compiles_matches_and_zero_fp(
    services: ReAtlasServices, tmp_path: Path
) -> None:
    assert MULTILAYER_PS1.is_file()
    open_env = services.case_manage(action="open", target_path=str(MULTILAYER_PS1))
    assert open_env.ok is True
    cid = open_env.case_id
    assert cid is not None

    # Collect triage, YARA, and strings evidence
    assert services.triage_binary(case_id=cid).ok is True
    assert services.scan_yara(case_id=cid, category="scripts").ok is True
    assert services.extract_strings_iocs(case_id=cid, use_floss=False).ok is True

    custom_out = tmp_path / "script_rule.yar"
    env = services.notebook_record(
        case_id=cid,
        action="generate_yara",
        rule_name="ReAtlas_Test_Multilayer_PS1",
        output_path=str(custom_out),
    )
    assert env.ok is True, env.error

    # Verify MCP budget compliance (<= 8KB soft / 32KB hard)
    raw_json = env.model_dump_json()
    assert len(raw_json) <= 8000
    assert len(raw_json.encode("utf-8")) <= 32768

    summary = env.summary or {}
    val = summary["validation"]
    assert val["compiled"] is True
    assert val["matched_target"] is True
    assert val["benign_fp_count"] == 0
    if HOSTNAME_EXE.is_file() and WHOAMI_EXE.is_file():
        assert val["benign_tested_count"] >= 2

    assert custom_out.is_file()
    case_rule = Path(summary["case_rule_path"])
    assert case_rule.is_file()
    rule_text = custom_out.read_text(encoding="utf-8")
    assert 'author = "ReAtlas"' in rule_text
    assert f'case_id = "{cid}"' in rule_text
    assert "evidence_ids =" in rule_text
    assert "mitre_attack =" in rule_text

    # Independent re-compilation & verification via yara-python (dual rules: *_exact + *_family)
    compiled = yara.compile(filepath=str(custom_out))
    assert len(compiled.match(str(MULTILAYER_PS1))) == 2
    if HOSTNAME_EXE.is_file():
        assert len(compiled.match(str(HOSTNAME_EXE))) == 0
    if WHOAMI_EXE.is_file():
        assert len(compiled.match(str(WHOAMI_EXE))) == 0


def test_yara_gen_on_synthetic_pe_with_auto_tightening_and_real_pe(
    services: ReAtlasServices, tmp_path: Path
) -> None:
    # Build synthetic PE with a shared decoy string + exclusive target markers
    shared_decoy = b"SharedBenignFrameworkTelemetryBanner_2026"
    synth_pe = _build_synthetic_pe(
        tmp_path / "synth_packed_sample.exe",
        extra_strings=[
            shared_decoy,
            b"https://telemetry.synthetic-test.invalid/beacon/v2",
            b"ReAtlasSyntheticImplantMutex_7741",
            b"SOFTWARE\\ReAtlasTest\\PersistenceAnchor",
        ],
    )
    # Build a benign decoy file containing the same shared string to exercise anti-FP tightening
    benign_dir = tmp_path / "benign_corpus"
    benign_dir.mkdir()
    _build_synthetic_pe(
        benign_dir / "benign_decoy.exe",
        extra_strings=[shared_decoy, b"TotallyBenignUtilityString_001"],
        section_name=b".text\x00\x00\x00",
    )

    env = services.generate_yara_rule(
        str(synth_pe),
        rule_name="ReAtlas_Test_SynthPE",
        benign_dir=str(benign_dir),
    )
    assert env.ok is True, env.error
    summary = env.summary or {}
    val = summary["validation"]
    assert val["compiled"] is True
    assert val["matched_target"] is True
    assert val["benign_fp_count"] == 0
    assert val["benign_tested_count"] >= 1

    rule_text = Path(summary["rule_path"]).read_text(encoding="utf-8")
    assert "uint16(0) == 0x5A4D" in rule_text
    assert "filesize <" in rule_text

    # Also test against real Windows PE (hostname.exe): must match hostname.exe and NOT match whoami.exe
    if HOSTNAME_EXE.is_file() and WHOAMI_EXE.is_file():
        real_env = services.generate_yara_rule(str(HOSTNAME_EXE), rule_name="ReAtlas_Test_HostnamePE")
        assert real_env.ok is True, real_env.error
        rval = (real_env.summary or {})["validation"]
        assert rval["compiled"] is True
        assert rval["matched_target"] is True
        assert rval["benign_fp_count"] == 0
        assert "hostname.exe" in [n.lower() for n in rval["skipped_same_target"]]
        assert "whoami.exe" in [n.lower() for n in rval["benign_tested_files"]]


def test_yara_gen_auto_tightens_when_benign_decoy_shares_top_indicators(
    services: ReAtlasServices, tmp_path: Path
) -> None:
    """Prove the iterative anti-FP loop detects a benign FP, drops noisy indicators, and achieves 0% FP."""
    # Create a target script and a benign decoy sharing 3 of 4 IOCs so an initial 75% (3-of-4) rule matches benign
    target = tmp_path / "target_variant.ps1"
    target.write_text(
        "$u1 = 'https://shared-cdn-1.example.invalid/a'\n"
        "$u2 = 'https://shared-cdn-2.example.invalid/b'\n"
        "$u3 = 'https://shared-cdn-3.example.invalid/c'\n"
        "$u4 = 'https://exclusive-c2-only-target.example.invalid/drop'\n",
        encoding="utf-8",
    )
    benign_dir = tmp_path / "decoy_dir"
    benign_dir.mkdir()
    (benign_dir / "benign_shared.ps1").write_text(
        "$u1 = 'https://shared-cdn-1.example.invalid/a'\n"
        "$u2 = 'https://shared-cdn-2.example.invalid/b'\n"
        "$u3 = 'https://shared-cdn-3.example.invalid/c'\n",
        encoding="utf-8",
    )

    env = services.generate_yara_rule(
        str(target),
        rule_name="ReAtlas_Test_AutoTighten",
        benign_dir=str(benign_dir),
        include_default_benign=False,
    )
    assert env.ok is True, env.error
    val = (env.summary or {})["validation"]
    assert val["compiled"] is True
    assert val["matched_target"] is True
    assert val["benign_fp_count"] == 0
    assert val["tightening_rounds"] >= 1
    assert val["dropped_noisy_count"] >= 1


def test_mcp_server_preserves_exact_14_tools_and_7_prompts(tmp_config: ReAtlasConfig) -> None:
    server, _svc = create_mcp_server(tmp_config)

    async def _check() -> None:
        tools = await server.list_tools()
        prompts = await server.list_prompts()
        assert len(tools) == 19
        assert len(prompts) == 7

    asyncio.run(_check())


def test_binary_diff_identical_and_real_pe_variants(services: ReAtlasServices) -> None:
    if not (HOSTNAME_EXE.is_file() and WHOAMI_EXE.is_file()):
        pytest.skip("Windows system binaries hostname.exe / whoami.exe not available.")

    # 1. Identical binary: hostname.exe vs hostname.exe -> 100% similarity, zero deltas
    same_env = services.diff_binaries(
        str(HOSTNAME_EXE),
        str(HOSTNAME_EXE),
        output_format="json",
        skip_capa=True,
    )
    assert same_env.ok is True, same_env.error
    same = (same_env.summary or {})["diff"]
    assert same["metadata"]["identical_sha256"] is True
    assert same["similarity"]["overall_pct"] == 100.0
    assert same["similarity"]["verdict"] == "IDENTICAL"
    assert same["sections_delta"]["added"] == []
    assert same["sections_delta"]["removed"] == []
    assert same["sections_delta"]["modified"] == []
    assert same["imports_delta"]["added_imports"] == []
    assert same["imports_delta"]["removed_imports"] == []
    assert same["code_units_delta"]["added_units"] == []
    assert same["code_units_delta"]["removed_units"] == []
    assert same["code_units_delta"]["size_changed_units"] == []

    # 2. Distinct real binaries: hostname.exe vs whoami.exe -> real deltas across sections/imports/strings/units
    diff_env = services.diff_binaries(
        str(HOSTNAME_EXE),
        str(WHOAMI_EXE),
        output_format="markdown",
        skip_capa=True,
    )
    assert diff_env.ok is True, diff_env.error
    summary = diff_env.summary or {}
    diff = summary["diff"]
    assert diff["metadata"]["identical_sha256"] is False
    assert 0.0 < diff["similarity"]["overall_pct"] < 100.0
    assert (
        len(diff["sections_delta"]["modified"])
        + len(diff["sections_delta"]["added"])
        + len(diff["sections_delta"]["removed"])
    ) > 0
    assert len(diff["imports_delta"]["added_imports"]) > 0
    assert diff["strings_iocs_delta"]["strings_total_a"] > 0
    assert diff["strings_iocs_delta"]["strings_total_b"] > 0
    assert (diff["code_units_delta"]["added_total"] + diff["code_units_delta"]["removed_total"]) > 0
    assert "# ReAtlas Binary Diff" in summary["markdown"]


def test_cli_yara_gen_and_diff_script_variants_offline_anti_xss_html(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "cli_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    runner = CliRunner()

    # Create two synthetic PowerShell variants (variant B includes new IOC, new function, and XSS payload)
    script_a = tmp_path / "variant_a.ps1"
    script_b = tmp_path / "variant_b.ps1"
    script_a.write_text(
        "# Variant A\n"
        "function Invoke-CheckHost {\n"
        "    $url = 'https://alpha-node.example.invalid/ping'\n"
        "    Write-Output $url\n"
        "}\n"
        "$shared = 'https://shared-beacon.example.invalid/health'\n",
        encoding="utf-8",
    )
    script_b.write_text(
        "# Variant B with XSS probe <script>alert(\"diff-xss\")</script>\n"
        "function Invoke-CheckHost {\n"
        "    $url = 'https://beta-node.example.invalid/stage2'\n"
        "    $xss = '<img src=x onerror=alert(1)>'\n"
        "    Write-Output $url\n"
        "}\n"
        "function Invoke-CollectEnv {\n"
        "    $reg = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ReAtlasTest'\n"
        "    Write-Output $reg\n"
        "}\n"
        "$shared = 'https://shared-beacon.example.invalid/health'\n",
        encoding="utf-8",
    )

    # Test CLI `reatlas yara-gen`
    out_yar = tmp_path / "cli_rule.yar"
    res_yara = runner.invoke(
        cli_app,
        [
            "yara-gen",
            str(script_b),
            "--name",
            "ReAtlas_CLI_VariantB",
            "--output",
            str(out_yar),
            "--json",
        ],
    )
    assert res_yara.exit_code == 0, res_yara.output
    ydata = json.loads(res_yara.output)
    assert ydata["ok"] is True
    assert ydata["summary"]["validation"]["compiled"] is True
    assert ydata["summary"]["validation"]["matched_target"] is True
    assert ydata["summary"]["validation"]["benign_fp_count"] == 0
    assert out_yar.is_file()

    # Test CLI `reatlas diff --format html --output <path> --skip-capa --json`
    out_html = tmp_path / "script_diff.html"
    res_diff = runner.invoke(
        cli_app,
        [
            "diff",
            str(script_a),
            str(script_b),
            "--format",
            "html",
            "--output",
            str(out_html),
            "--skip-capa",
            "--json",
        ],
    )
    assert res_diff.exit_code == 0, res_diff.output
    ddata = json.loads(res_diff.output)
    assert ddata["ok"] is True
    assert ddata["summary"]["output_path"] == str(out_html.resolve())
    assert out_html.is_file()

    diff_obj = ddata["summary"]["diff"]
    assert 0.0 < diff_obj["similarity"]["overall_pct"] < 100.0
    only_a_vals = {r["value"] for r in diff_obj["strings_iocs_delta"]["iocs_only_a"]}
    only_b_vals = {r["value"] for r in diff_obj["strings_iocs_delta"]["iocs_only_b"]}
    shared_vals = {r["value"] for r in diff_obj["strings_iocs_delta"]["iocs_shared"]}
    assert "https://alpha-node.example.invalid/ping" in only_a_vals
    assert "https://beta-node.example.invalid/stage2" in only_b_vals
    assert "https://shared-beacon.example.invalid/health" in shared_vals

    html_text = out_html.read_text(encoding="utf-8")
    # Offline self-containment checks (strict CSP, zero external CDN tags)
    assert "Content-Security-Policy" in html_text
    assert "default-src 'none'" in html_text
    assert not re.search(r"<(?:script|link)[^>]+(?:src|href)\s*=\s*['\"]https?://", html_text, re.IGNORECASE)
    # Anti-XSS checks: raw executable tags must NEVER appear unescaped
    assert '<script>alert("diff-xss")</script>' not in html_text
    assert "<img src=x onerror=alert(1)>" not in html_text
    # Exclusive IOCs rendered in HTML
    assert "alpha-node.example.invalid" in html_text
    assert "beta-node.example.invalid" in html_text
