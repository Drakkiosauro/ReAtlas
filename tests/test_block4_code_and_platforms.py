"""End-to-end Block 4 tests: Ghidra 12.2 (-noanalysis reuse), Radare2, Capstone, .NET, APK, Scripts, CLI."""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.core.capabilities import EngineCapability
from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.tools import ReAtlasServices

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")


def _find_benign_dotnet_dll() -> Path | None:
    candidates = [
        Path(r"C:\Program Files\dotnet\sdk\10.0.400\Microsoft.Deployment.DotNet.Releases.dll"),
        Path(r"C:\Program Files\dotnet\sdk\10.0.400\datacollector.dll"),
    ]
    for p in candidates:
        if p.is_file():
            return p
    sdk_root = Path(r"C:\Program Files\dotnet\sdk")
    if sdk_root.is_dir():
        for dll in sorted(sdk_root.rglob("datacollector.dll")):
            if dll.is_file():
                return dll
    return None


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_ghidra_12_headless_cold_then_noanalysis_warm_on_hostname(
    services: ReAtlasServices,
) -> None:
    """Validate Ghidra 12.2 + JDK 25: (1) cold import+decompile persists SHA-256 project, (2) warm -noanalysis reuses it."""
    if not services.native_analyzer.ghidra.is_available:
        pytest.skip("Ghidra headless not available in environment")

    # 1. Cold call: imports + analyzes hostname.exe once and decompiles `entry` in mode="both"
    cold_env = services.inspect_code(
        target_path=str(HOSTNAME_EXE),
        unit_id="entry",
        mode="both",
        engine="ghidra",
        limit=120,
    )
    assert cold_env.ok is True, cold_env.error
    assert cold_env.evidence_id is not None
    assert cold_env.summary is not None
    assert cold_env.summary["engine"] == "ghidra"
    assert cold_env.summary["ghidra_project_reused"] is False
    assert cold_env.summary["pseudocode_line_count"] > 0
    assert cold_env.summary["disasm_line_count"] > 0
    assert cold_env.summary["cross_validation_available"] is True
    assert cold_env.page is not None
    assert cold_env.page.facet == "pseudocode_lines"
    assert len(cold_env.page.items) > 0

    case = services.case_store.get_case(cold_env.case_id)
    assert case is not None
    assert services.native_analyzer.ghidra.has_persisted_project(case.target.sha256) is True
    cold_ms = int(cold_env.summary["provenance"]["duration_ms"])

    # 2. Warm call #1: list functions via Ghidra reusing the persisted project with `-noanalysis`
    g_list = services.native_analyzer.ghidra.list_functions(
        HOSTNAME_EXE,
        sha256=case.target.sha256,
    )
    assert g_list["project_reused"] is True
    funcs = g_list["data"]["functions"]
    assert len(funcs) >= 5

    # Pick a distinct non-entry internal function to inspect via `-noanalysis`
    entry_addr = str(cold_env.summary["address"]).lower()
    second_fn = next(
        (
            f
            for f in funcs
            if not f.get("is_external")
            and not f.get("is_thunk")
            and str(f.get("address", "")).lower() != entry_addr
            and int(f.get("size", 0)) >= 16
        ),
        None,
    )
    assert second_fn is not None

    # 3. Warm call #2: inspect_code on a second function reusing project with `-noanalysis -readOnly`
    warm_env = services.inspect_code(
        case_id=cold_env.case_id,
        unit_id=str(second_fn["address"]),
        mode="both",
        engine="ghidra",
        limit=120,
    )
    assert warm_env.ok is True, warm_env.error
    assert warm_env.summary is not None
    assert warm_env.summary["engine"] == "ghidra"
    assert warm_env.summary["ghidra_project_reused"] is True
    assert warm_env.summary["pseudocode_line_count"] > 0
    assert warm_env.summary["disasm_line_count"] > 0
    warm_ms = int(warm_env.summary["provenance"]["duration_ms"])
    print(f"\n[GHIDRA TIMING] cold_import_decompile={cold_ms}ms | warm_noanalysis_decompile={warm_ms}ms")


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_native_code_radare2_and_capstone_fallbacks_on_hostname(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Validate list_code_units (Radare2), inspect_code (Radare2 & Capstone), and auto fallback."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "native_home")
    svc = ReAtlasServices(cfg)

    # list_code_units via Radare2
    u_env = svc.list_code_units(target_path=str(HOSTNAME_EXE), sort_by="relevance", offset=0, limit=15)
    assert u_env.ok is True, u_env.error
    assert u_env.summary is not None
    assert u_env.summary["engine"] == "radare2"
    assert u_env.summary["total_units"] >= 10
    assert u_env.page is not None
    assert len(u_env.page.items) > 0

    # inspect_code explicitly via Radare2
    r2_env = svc.inspect_code(
        case_id=u_env.case_id,
        unit_id="entry",
        mode="both",
        engine="radare2",
        limit=60,
    )
    assert r2_env.ok is True, r2_env.error
    assert r2_env.summary is not None
    assert r2_env.summary["engine"] == "radare2"
    assert r2_env.summary["disasm_line_count"] > 0

    # inspect_code explicitly via Capstone
    cs_env = svc.inspect_code(
        case_id=u_env.case_id,
        unit_id="entry",
        mode="disasm",
        engine="capstone",
        limit=40,
    )
    assert cs_env.ok is True, cs_env.error
    assert cs_env.completeness.value == "degraded"
    assert cs_env.summary is not None
    assert cs_env.summary["engine"] == "capstone"
    assert cs_env.summary["disasm_line_count"] > 5
    assert cs_env.page is not None
    assert cs_env.page.facet == "disasm_lines"

    # Graceful automatic fallback when BOTH Ghidra and Radare2 are unavailable
    orig_get = svc.capabilities.get_engine

    def _hide_ghidra_and_r2(name: str, *, refresh: bool = False):
        if name in ("ghidra", "radare2"):
            return EngineCapability(name=name, kind="external_tool", available=False, error="simulated missing")
        return orig_get(name, refresh=refresh)

    monkeypatch.setattr(svc.capabilities, "get_engine", _hide_ghidra_and_r2)

    auto_units = svc.list_code_units(target_path=str(HOSTNAME_EXE), sort_by="relevance", limit=10)
    assert auto_units.ok is True
    assert auto_units.completeness.value == "degraded"
    assert auto_units.summary["engine"] == "lief_exports"

    auto_inspect = svc.inspect_code(
        case_id=auto_units.case_id,
        unit_id="entry",
        mode="both",
        engine="auto",
        limit=40,
    )
    assert auto_inspect.ok is True
    assert auto_inspect.completeness.value == "degraded"
    assert auto_inspect.summary["engine"] == "capstone"
    assert auto_inspect.summary["provenance"]["fallback_used"] is True


def test_dotnet_real_assembly_ilspy_and_dnfile_fallback(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Validate .NET analysis + C#/IL decompilation via ilspycmd+dnfile and fallback to dnfile/dncil."""
    dll_path = _find_benign_dotnet_dll()
    if dll_path is None:
        pytest.skip("No benign .NET SDK DLL found on system")

    cfg = ReAtlasConfig(home_dir=tmp_path / "dotnet_home")
    svc = ReAtlasServices(cfg)

    # 1. Primary path: ilspycmd + dnfile
    dn_env = svc.analyze_dotnet(target_path=str(dll_path), extract_resources=True)
    assert dn_env.ok is True, dn_env.error
    assert dn_env.summary is not None
    assert dn_env.summary["engine"] == "ilspycmd+dnfile"
    assert dn_env.summary["types_count"] >= 5
    assert dn_env.summary["methods_count"] >= 10
    assert dn_env.summary["references_count"] >= 1

    # 2. Auto-routed list_code_units for TargetKind.DOTNET
    u_env = svc.list_code_units(case_id=dn_env.case_id, limit=20)
    assert u_env.ok is True, u_env.error
    assert u_env.page is not None
    assert len(u_env.page.items) > 0
    first_type = next(
        (u["unit_id"] for u in u_env.page.items if not u.get("is_external") and u["unit_id"] != "<Module>"),
        u_env.page.items[0]["unit_id"],
    )

    # 3. Auto-routed inspect_code (both C# and IL via ilspycmd)
    insp_env = svc.inspect_code(case_id=dn_env.case_id, unit_id=first_type, mode="both", limit=80)
    assert insp_env.ok is True, insp_env.error
    assert insp_env.summary is not None
    assert insp_env.summary["engine"] == "ilspycmd"
    assert insp_env.summary["pseudocode_line_count"] > 0
    assert insp_env.summary["disasm_line_count"] > 0
    assert insp_env.summary["cross_validation_available"] is True

    # 4. Degraded fallback when ilspycmd is unavailable -> dnfile + dncil
    cfg2 = ReAtlasConfig(home_dir=tmp_path / "dotnet_fallback_home")
    svc2 = ReAtlasServices(cfg2)
    orig_get = svc2.capabilities.get_engine

    def _hide_ilspy(name: str, *, refresh: bool = False):
        if name == "ilspycmd":
            return EngineCapability(name=name, kind="external_tool", available=False, error="simulated missing")
        return orig_get(name, refresh=refresh)

    monkeypatch.setattr(svc2.capabilities, "get_engine", _hide_ilspy)

    fb_dn = svc2.analyze_dotnet(target_path=str(dll_path))
    assert fb_dn.ok is True, fb_dn.error
    assert fb_dn.completeness.value == "degraded"
    assert fb_dn.summary["engine"] == "dnfile+dncil"
    assert fb_dn.summary["provenance"]["fallback_used"] is True
    assert fb_dn.summary["types_count"] >= 5

    fb_insp = svc2.inspect_code(case_id=fb_dn.case_id, unit_id=first_type, mode="both", limit=80)
    assert fb_insp.ok is True, fb_insp.error
    assert fb_insp.completeness.value == "degraded"
    assert fb_insp.summary["engine"] == "dnfile+dncil"
    assert fb_insp.summary["pseudocode_line_count"] > 0
    assert fb_insp.summary["disasm_line_count"] > 0


def test_apk_analyzer_synthetic_apk_and_python_fallback(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Validate analyze_apk, list_code_units, inspect_code, and pure-Python ZIP/DEX fallback."""
    apk_path = FIXTURES_DIR / "synthetic_sample.apk"
    assert apk_path.is_file()

    cfg = ReAtlasConfig(home_dir=tmp_path / "apk_home")
    svc = ReAtlasServices(cfg)

    apk_env = svc.analyze_apk(target_path=str(apk_path), include_resources=True)
    assert apk_env.ok is True, apk_env.error
    assert apk_env.summary is not None
    assert apk_env.summary["package"] == "com.reatlas.labapp"
    assert apk_env.summary["dangerous_permissions_count"] >= 2
    assert "android.permission.READ_SMS" in apk_env.summary["dangerous_permissions"]
    assert apk_env.summary["exported_components_count"] >= 2
    assert apk_env.summary["native_libs_count"] == 1
    assert "arm64-v8a" in apk_env.summary["native_abis"]
    assert apk_env.summary["certificates_count"] >= 1
    assert apk_env.summary["classes_count"] == 3
    assert apk_env.summary["suspicious_apis_count"] >= 2

    # Inspect retained components & suspicious_apis facets
    comp_page = svc.inspect_evidence(evidence_id=apk_env.evidence_id, facet="components")
    assert comp_page.ok is True
    assert any(c["name"] == "com.reatlas.labapp.MainActivity" and c["exported"] is True for c in comp_page.page.items)

    # list_code_units auto-routes to APK classes and boosts exported components
    units_env = svc.list_code_units(case_id=apk_env.case_id, limit=20)
    assert units_env.ok is True, units_env.error
    assert units_env.page is not None
    assert units_env.page.items[0]["unit_id"] in (
        "com.reatlas.labapp.MainActivity",
        "com.reatlas.labapp.BootReceiver",
    )

    # Pure-Python fallback with JADX disabled
    cfg_fb = ReAtlasConfig(home_dir=tmp_path / "apk_fallback_home")
    svc_fb = ReAtlasServices(cfg_fb)
    orig_get = svc_fb.capabilities.get_engine

    def _hide_jadx(name: str, *, refresh: bool = False):
        if name == "jadx":
            return EngineCapability(name=name, kind="external_tool", available=False, error="simulated missing")
        return orig_get(name, refresh=refresh)

    monkeypatch.setattr(svc_fb.capabilities, "get_engine", _hide_jadx)

    fb_apk = svc_fb.analyze_apk(target_path=str(apk_path))
    assert fb_apk.ok is True
    assert fb_apk.completeness.value == "degraded"
    assert fb_apk.summary["engine"] == "zipfile_axml_dex_fallback"
    assert fb_apk.summary["package"] == "com.reatlas.labapp"
    assert fb_apk.summary["classes_count"] == 3

    fb_insp = svc_fb.inspect_code(case_id=fb_apk.case_id, unit_id="com.reatlas.labapp.MainActivity")
    assert fb_insp.ok is True
    assert fb_insp.completeness.value == "degraded"
    assert fb_insp.summary["engine"] == "dex_metadata_fallback"
    assert any("MainActivity" in ln for ln in fb_insp.page.items)


def test_script_analyzer_multilayer_passive_decoding_zero_execution(
    tmp_path: Path,
) -> None:
    """Validate multi-layer passive script decoding (UTF-16LE + gzip + char[] + zlib) with zero execution and bomb protection."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "script_home", max_decompress_bytes=64 * 1024)
    svc = ReAtlasServices(cfg)

    ps1 = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"
    py_script = FIXTURES_DIR / "synthetic_multilayer_py.py"
    assert ps1.is_file() and py_script.is_file()

    # 1. Multi-layer PowerShell: Layer 0 (-EncodedCommand UTF-16LE) -> Layer 1 (Base64+GZip) -> Layer 2 ([char[]])
    ps_units = svc.list_code_units(target_path=str(ps1), limit=20)
    assert ps_units.ok is True, ps_units.error
    assert ps_units.summary is not None
    assert ps_units.summary["engine"] == "static_script_analyzer"
    assert ps_units.summary["max_depth_reached"] >= 3
    assert ps_units.summary["ioc_count"] >= 2

    ioc_page = svc.inspect_evidence(evidence_id=ps_units.evidence_id, facet="iocs")
    ioc_vals = {r["value"] for r in ioc_page.page.items}
    assert "https://stage2-lab.example.org/telemetry" in ioc_vals
    assert "https://stage3-lab.example.org/beacon" in ioc_vals

    # Inspect deepest decoded layer
    ps_insp = svc.inspect_code(case_id=ps_units.case_id, unit_id="deepest", limit=50)
    assert ps_insp.ok is True
    assert any("stage3-lab.example.org" in ln for ln in ps_insp.page.items)

    # Confirm zero execution (sentinel never created)
    assert not (FIXTURES_DIR / "SHOULD_NEVER_EXECUTE_SENTINEL.tmp").exists()
    assert not (Path.cwd() / "SHOULD_NEVER_EXECUTE_SENTINEL.tmp").exists()

    # 2. Multi-layer Python: base64 + zlib + bytes([...])
    py_units = svc.list_code_units(target_path=str(py_script), limit=20)
    assert py_units.ok is True
    assert py_units.summary["max_depth_reached"] >= 2
    py_iocs = svc.inspect_evidence(evidence_id=py_units.evidence_id, facet="iocs")
    py_vals = {r["value"] for r in py_iocs.page.items}
    assert "https://py-stage2.example.net/check" in py_vals
    assert "https://py-stage3.example.net/ok" in py_vals

    # 3. Decompression bomb protection: 512 KB compressed zeros exceeds 64 KB test cap safely
    bomb_b64 = base64.b64encode(gzip.compress(b"A" * (512 * 1024))).decode("ascii")
    bomb_ps1 = tmp_path / "bomb_test.ps1"
    bomb_ps1.write_text(
        f'$b = [Convert]::FromBase64String("{bomb_b64}")\n# GZipStream\n',
        encoding="utf-8",
    )
    bomb_env = svc.list_code_units(target_path=str(bomb_ps1))
    assert bomb_env.ok is True
    assert any("decompression bomb" in lim.lower() for lim in bomb_env.limitations)


def test_cli_block4_commands_json_parity(tmp_path: Path, monkeypatch) -> None:
    """Verify CLI `units`, `inspect`, `apk`, and `dotnet` commands emit canonical ToolEnvelope JSON."""
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "cli_b4_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    runner = CliRunner()

    # 1. `reatlas apk` + `reatlas units` on synthetic APK
    apk_path = FIXTURES_DIR / "synthetic_sample.apk"
    res_apk = runner.invoke(cli_app, ["apk", str(apk_path), "--json"])
    assert res_apk.exit_code == 0, res_apk.output
    data_apk = json.loads(res_apk.output)
    assert data_apk["ok"] is True
    assert data_apk["tool"] == "analyze_apk"
    assert data_apk["summary"]["package"] == "com.reatlas.labapp"

    # 2. `reatlas units` & `reatlas inspect` on multi-layer script
    ps1_path = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"
    res_units = runner.invoke(cli_app, ["units", str(ps1_path), "--json"])
    assert res_units.exit_code == 0, res_units.output
    data_units = json.loads(res_units.output)
    assert data_units["ok"] is True
    assert data_units["tool"] == "list_code_units"
    assert data_units["summary"]["max_depth_reached"] >= 3

    res_insp = runner.invoke(cli_app, ["inspect", str(ps1_path), "deepest", "--json"])
    assert res_insp.exit_code == 0, res_insp.output
    data_insp = json.loads(res_insp.output)
    assert data_insp["ok"] is True
    assert data_insp["tool"] == "inspect_code"
    assert any("stage3-lab.example.org" in ln for ln in data_insp["page"]["items"])

    # 3. `reatlas inspect --engine capstone` on hostname.exe
    if HOSTNAME_EXE.is_file():
        res_cs = runner.invoke(
            cli_app,
            ["inspect", str(HOSTNAME_EXE), "entry", "--mode", "disasm", "--engine", "capstone", "--limit", "20", "--json"],
        )
        assert res_cs.exit_code == 0, res_cs.output
        data_cs = json.loads(res_cs.output)
        assert data_cs["ok"] is True
        assert data_cs["summary"]["engine"] == "capstone"

    # 4. `reatlas dotnet` on real SDK DLL
    dll_path = _find_benign_dotnet_dll()
    if dll_path is not None:
        res_dn = runner.invoke(cli_app, ["dotnet", str(dll_path), "--json"])
        assert res_dn.exit_code == 0, res_dn.output
        data_dn = json.loads(res_dn.output)
        assert data_dn["ok"] is True
        assert data_dn["tool"] == "analyze_dotnet"
        assert data_dn["summary"]["types_count"] >= 5
