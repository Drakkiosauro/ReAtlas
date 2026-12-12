"""Integration & unit tests for Block 3 analyzers, adapters, 28 YARA rules, caching, and fallbacks."""

from __future__ import annotations

import json
import random
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reatlas.adapters.die_adapter import DieAdapter
from reatlas.adapters.radare2_adapter import Radare2Adapter
from reatlas.analyzers.triage import shannon_entropy
from reatlas.cli.app import app as cli_app
from reatlas.core.capabilities import EngineCapability
from reatlas.core.schemas import CompletenessStatus
from reatlas.mcp_server.tools import ReAtlasServices

HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")
WHOAMI_EXE = Path(r"C:\Windows\System32\whoami.exe")
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _build_synthetic_vmprotect_crypto_pe(dest: Path) -> Path:
    """Create an inert synthetic PE-like byte fixture with .vmp0, UPX, AES S-box, ChaCha20, SHA-256, and high entropy."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    # COFF Header: AMD64, 2 sections, OptionalHeaderSize=0xF0
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 2, 0x65000000, 0, 0, 0xF0, 0x0022)
    # Minimal Optional Header PE32+
    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)
    # Section 1: .vmp0 (W+X, raw_off=0x600, raw_size=8192)
    sec_off = opt_off + 0xF0
    buf[sec_off : sec_off + 8] = b".vmp0\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, 8192, 0x1000, 8192, 0x600)
    struct.pack_into("<I", buf, sec_off + 36, 0xE0000020)  # R+W+X
    # Section 2: UPX0 (zero raw size)
    sec2 = sec_off + 40
    buf[sec2 : sec2 + 8] = b"UPX0\x00\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec2 + 8, 4096, 0x4000, 0, 0)
    struct.pack_into("<I", buf, sec2 + 36, 0xE0000080)

    # Payload section: deterministic high-entropy PRNG + benign crypto/packer markers
    rng = random.Random(42)
    high_ent = bytearray(rng.getrandbits(8) for _ in range(8192))
    # Embed AES S-Box (16 bytes), ChaCha20 constant, SHA-256 K[0..3] LE, UPX! magic, VMProtect marker
    aes_sbox = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
    sha256_k = bytes.fromhex("982f8a4291443771cffbc0b5a5dbb5e9")
    markers = b"UPX!" + b"VMProtectSDK" + aes_sbox + b"expand 32-byte k" + sha256_k
    high_ent[0 : len(markers)] = markers

    dest.write_bytes(bytes(buf) + bytes(high_ent))
    return dest


# ----------------------------------------------------------------------
# 1. Real Windows binary tests (`hostname.exe` & `whoami.exe`)
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_triage_protections_yara_and_pagination_on_hostname(services: ReAtlasServices) -> None:
    # 1. Triage via LIEF (primary) + automatic Case creation
    triage_env = services.triage_binary(target_path=str(HOSTNAME_EXE), detail="summary")
    assert triage_env.ok is True, triage_env.error
    assert triage_env.case_id is not None
    assert triage_env.evidence_id is not None
    assert triage_env.completeness == CompletenessStatus.COMPLETE
    assert triage_env.summary is not None
    assert triage_env.summary["target_kind"] == "native_pe"
    assert triage_env.summary["arch"] == "x86_64"
    assert triage_env.summary["sections_count"] >= 4
    assert triage_env.summary["imports_count"] > 10
    assert triage_env.summary["provenance"]["engine"] == "lief"
    assert triage_env.summary["cached"] is False

    # Second triage call hits SHA-256 cache cleanly
    triage_cached = services.triage_binary(case_id=triage_env.case_id)
    assert triage_cached.ok is True
    assert triage_cached.summary is not None
    assert triage_cached.summary["cached"] is True

    # Paginate retained imports facet via inspect_evidence
    page_env = services.inspect_evidence(
        evidence_id=triage_env.evidence_id,
        case_id=triage_env.case_id,
        facet="imports",
        offset=0,
        limit=10,
    )
    assert page_env.ok is True
    assert page_env.page is not None
    assert page_env.page.returned_items == 10
    assert page_env.page.total_items == triage_env.summary["imports_count"]

    # 2. Detect Protections via DIE 4.0.0
    prot_env = services.detect_protections(case_id=triage_env.case_id, deep=True)
    assert prot_env.ok is True, prot_env.error
    assert prot_env.summary is not None
    assert prot_env.summary["is_packed_or_vm"] is False
    assert prot_env.summary["recommended_playbook"] == "native_pe_elf"
    assert prot_env.summary["provenance"]["engine"] == "diec"
    assert any("Visual" in str(c) or "Microsoft" in str(c) for c in prot_env.summary["compilers"])

    # 3. YARA 50+ rules -> 0% FP on hostname.exe and whoami.exe
    yara_host = services.scan_yara(case_id=triage_env.case_id, category="all")
    assert yara_host.ok is True, yara_host.error
    assert yara_host.summary is not None
    assert yara_host.summary["rules_compiled"] >= 50
    assert yara_host.summary["match_count"] == 0

    if WHOAMI_EXE.is_file():
        yara_whoami = services.scan_yara(target_path=str(WHOAMI_EXE), category="all")
        assert yara_whoami.ok is True
        assert yara_whoami.summary is not None
        assert yara_whoami.summary["rules_compiled"] >= 50
        assert yara_whoami.summary["match_count"] == 0


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_capa_and_floss_on_hostname_with_sha256_cache(services: ReAtlasServices) -> None:
    # 1. Mandiant CAPA real run + cache hit
    capa1 = services.analyze_capabilities(target_path=str(HOSTNAME_EXE), timeout_sec=120)
    assert capa1.ok is True, capa1.error
    assert capa1.summary is not None
    assert capa1.summary["provenance"]["engine"] == "flare-capa"
    assert capa1.summary["capabilities_count"] >= 1
    assert capa1.summary["cached"] is False

    capa2 = services.analyze_capabilities(case_id=capa1.case_id, timeout_sec=120)
    assert capa2.ok is True
    assert capa2.summary is not None
    assert capa2.summary["cached"] is True
    assert capa2.summary["capabilities_count"] == capa1.summary["capabilities_count"]

    # 2. Mandiant FLOSS real run + cache hit
    floss1 = services.extract_strings_iocs(case_id=capa1.case_id, use_floss=True, min_length=4, timeout_sec=120)
    assert floss1.ok is True, floss1.error
    assert floss1.summary is not None
    assert floss1.summary["engine"] == "flare-floss"
    assert floss1.summary["static_count"] > 50
    assert len(floss1.summary["top_decoding_functions"]) > 0
    assert floss1.summary["cached"] is False

    floss2 = services.extract_strings_iocs(case_id=capa1.case_id, use_floss=True, min_length=4, timeout_sec=120)
    assert floss2.ok is True
    assert floss2.summary is not None
    assert floss2.summary["cached"] is True


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_radare2_and_die_adapters_directly(services: ReAtlasServices) -> None:
    die = DieAdapter(capabilities=services.capabilities, config=services.config)
    assert die.is_available
    det = die.scan_detections(HOSTNAME_EXE, deep=True)
    assert det["returncode"] == 0
    assert "PE64" in det["filetypes"]
    assert all(isinstance(d["offset"], int) and isinstance(d["size"], int) for d in det["detections"])

    ent = die.scan_entropy(HOSTNAME_EXE)
    assert ent["returncode"] == 0
    assert 0.0 < ent["total"] < 7.0

    r2 = Radare2Adapter(capabilities=services.capabilities, config=services.config)
    assert r2.is_available
    info = r2.get_info(HOSTNAME_EXE)
    assert info["info"].get("bintype") == "pe"
    funcs = r2.list_functions(HOSTNAME_EXE)
    assert len(funcs) >= 5
    assert all(f["address"].startswith("0x") for f in funcs)
    dis = r2.disassemble_function(HOSTNAME_EXE, "entry0")
    assert len(dis["ops"]) > 5
    dec = r2.decompile_function(HOSTNAME_EXE, "entry0")
    assert "entry0" in dec["pseudocode"]


# ----------------------------------------------------------------------
# 2. Benign synthetic fixtures: positive YARA, VM/packer auto-routing, IOCs
# ----------------------------------------------------------------------
def test_synthetic_vmprotect_crypto_triggers_yara_and_playbook_routing(
    services: ReAtlasServices, tmp_path: Path
) -> None:
    fixture = _build_synthetic_vmprotect_crypto_pe(tmp_path / "synthetic_vmp_aes.exe")
    assert shannon_entropy(fixture.read_bytes()) > 7.2

    # YARA positive triggers (packers + crypto)
    yara_env = services.scan_yara(target_path=str(fixture), category="all")
    assert yara_env.ok is True, yara_env.error
    assert yara_env.summary is not None
    matched = set(yara_env.summary["matched_rules"])
    assert "Packer_VMProtect_Indicators" in matched
    assert "Packer_UPX" in matched
    assert "Crypto_AES_SBox" in matched
    assert "Crypto_ChaCha20_Salsa20" in matched
    assert "Crypto_SHA256_Constants" in matched

    # ProtectionAnalyzer updates Case.target.is_packed_or_vm & auto-routes playbook
    prot_env = services.detect_protections(case_id=yara_env.case_id, deep=True)
    assert prot_env.ok is True, prot_env.error
    assert prot_env.summary is not None
    assert prot_env.summary["is_packed_or_vm"] is True
    assert prot_env.summary["protection_profile"] == "profile_c_vm_protector"
    assert prot_env.summary["recommended_playbook"] == "packed_or_vm_protected"

    # Playbook auto-routing now resolves to packed_or_vm_protected
    pb_env = services.get_playbook(target_type="auto", case_id=yara_env.case_id)
    assert pb_env.ok is True
    assert pb_env.summary is not None
    assert pb_env.summary["playbook_id"] == "packed_or_vm_protected"


def test_synthetic_scripts_trigger_yara_and_ioc_classification(services: ReAtlasServices) -> None:
    ps1 = FIXTURES_DIR / "synthetic_obf_ps1.ps1"
    js = FIXTURES_DIR / "synthetic_obf_js.js"
    assert ps1.is_file() and js.is_file()

    # PowerShell fixture
    triage_ps1 = services.triage_binary(target_path=str(ps1))
    assert triage_ps1.ok is True
    assert triage_ps1.summary is not None
    assert triage_ps1.summary["target_kind"] == "script"
    assert triage_ps1.summary["script_profile"]["language"] == "powershell"

    yara_ps1 = services.scan_yara(case_id=triage_ps1.case_id, category="scripts")
    assert yara_ps1.ok is True
    assert yara_ps1.summary is not None
    assert "Script_PowerShell_Encoded_Exec" in yara_ps1.summary["matched_rules"]
    assert "Script_PowerShell_Download_Cradle" in yara_ps1.summary["matched_rules"]

    str_ps1 = services.extract_strings_iocs(case_id=triage_ps1.case_id, use_floss=False)
    assert str_ps1.ok is True
    assert str_ps1.summary is not None
    ioc_types = set(str_ps1.summary["ioc_counts_by_type"].keys())
    assert {"url", "domain", "email", "registry_key", "command"}.issubset(ioc_types)

    # Paginate IOCs via inspect_evidence with filter_query
    filtered = services.inspect_evidence(
        evidence_id=str_ps1.evidence_id or "",
        case_id=triage_ps1.case_id,
        facet="iocs",
        filter_query="example.com",
    )
    assert filtered.ok is True
    assert filtered.page is not None
    assert filtered.page.returned_items >= 1

    # JS fixture
    yara_js = services.scan_yara(target_path=str(js), category="scripts")
    assert yara_js.ok is True
    assert yara_js.summary is not None
    assert "Script_JS_VBS_ActiveX_Dropper" in yara_js.summary["matched_rules"]


# ----------------------------------------------------------------------
# 3. Fallback chain degradation tests (monkeypatched missing engines)
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_fallback_chains_degrade_gracefully_when_primary_engines_missing(
    services: ReAtlasServices, tmp_path: Path, monkeypatch
) -> None:
    orig_get = services.capabilities.get_engine

    def _hide_engines(*hidden: str):
        def _fake(name: str, *, refresh: bool = False):
            if name in hidden:
                return EngineCapability(name=name, kind="external_tool", available=False, error="Simulated missing")
            return orig_get(name, refresh=refresh)

        return _fake

    # A. Triage fallback: LIEF missing -> degrades to pefile
    monkeypatch.setattr(services.capabilities, "get_engine", _hide_engines("lief"))
    t_pefile = services.triage_binary(target_path=str(HOSTNAME_EXE))
    assert t_pefile.ok is True
    assert t_pefile.completeness == CompletenessStatus.DEGRADED
    assert t_pefile.summary is not None
    assert t_pefile.summary["provenance"]["engine"] == "pefile"
    assert t_pefile.summary["provenance"]["fallback_used"] is True

    # B. Triage fallback: LIEF + pefile missing -> degrades to struct_fallback
    monkeypatch.setattr(services.capabilities, "get_engine", _hide_engines("lief", "pefile"))
    t_struct = services.triage_binary(case_id=t_pefile.case_id)
    assert t_struct.ok is True
    assert t_struct.completeness == CompletenessStatus.DEGRADED
    assert t_struct.summary is not None
    assert t_struct.summary["provenance"]["engine"] == "struct_fallback"
    assert t_struct.summary["sections_count"] >= 4

    # C. Protections fallback: diec missing -> degrades to heuristics+yara and STILL catches VMProtect
    fixture = _build_synthetic_vmprotect_crypto_pe(tmp_path / "fallback_vmp.exe")
    monkeypatch.setattr(services.capabilities, "get_engine", _hide_engines("diec"))
    p_fb = services.detect_protections(target_path=str(fixture))
    assert p_fb.ok is True
    assert p_fb.completeness == CompletenessStatus.DEGRADED
    assert p_fb.summary is not None
    assert p_fb.summary["is_packed_or_vm"] is True
    assert p_fb.summary["recommended_playbook"] == "packed_or_vm_protected"

    # D. CAPA fallback: capa_cli missing -> degrades to yara_capabilities+import_heuristics
    monkeypatch.setattr(services.capabilities, "get_engine", _hide_engines("capa_cli"))
    c_fb = services.analyze_capabilities(case_id=t_pefile.case_id)
    assert c_fb.ok is True
    assert c_fb.completeness == CompletenessStatus.DEGRADED
    assert c_fb.summary is not None
    assert c_fb.summary["provenance"]["fallback_used"] is True

    # E. FLOSS fallback: floss_cli missing -> degrades to native_utf8_utf16_extractor
    monkeypatch.setattr(services.capabilities, "get_engine", _hide_engines("floss_cli"))
    s_fb = services.extract_strings_iocs(case_id=t_pefile.case_id, use_floss=True)
    assert s_fb.ok is True
    assert s_fb.completeness == CompletenessStatus.DEGRADED
    assert s_fb.summary is not None
    assert s_fb.summary["engine"] == "native_utf8_utf16_extractor"
    assert s_fb.summary["static_count"] > 50


# ----------------------------------------------------------------------
# 4. CLI parity smoke tests for Tools #4-#8
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_cli_block3_commands_json_parity(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "cli_b3_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    runner = CliRunner()

    res_t = runner.invoke(cli_app, ["triage", str(HOSTNAME_EXE), "--json"])
    assert res_t.exit_code == 0, res_t.output
    dt = json.loads(res_t.output)
    assert dt["ok"] is True
    cid = dt["case_id"]

    res_p = runner.invoke(cli_app, ["protections", "--case-id", cid, "--json"])
    assert res_p.exit_code == 0, res_p.output
    assert json.loads(res_p.output)["ok"] is True

    res_y = runner.invoke(cli_app, ["yara", "--case-id", cid, "--category", "all", "--json"])
    assert res_y.exit_code == 0, res_y.output
    assert json.loads(res_y.output)["summary"]["match_count"] == 0

    res_s = runner.invoke(cli_app, ["strings", "--case-id", cid, "--no-floss", "--json"])
    assert res_s.exit_code == 0, res_s.output
    assert json.loads(res_s.output)["summary"]["static_count"] > 50
