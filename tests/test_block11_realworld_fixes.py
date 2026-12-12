"""Block 11 regression suite covering all 7 live real-world fixes & forensic upgrades."""

from __future__ import annotations

import random
import shutil
import struct
import time
from pathlib import Path

import lief
import pytest

from reatlas.adapters.ghidra_adapter import needs_ascii_batch_staging
from reatlas.analyzers.strings_iocs import is_plausible_domain_ioc
from reatlas.analyzers.triage import parse_windows_manifest_safe
from reatlas.core.config import ReAtlasConfig
from reatlas.core.synthetic_pe import build_synthetic_pe64 as _build_synthetic_pe64
from reatlas.mcp_server.prompts import register_prompts
from reatlas.mcp_server.server import create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices, register_tools
from reatlas.playbooks.registry import PLAYBOOK_SPECS

HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")
WHOAMI_EXE = Path(r"C:\Windows\System32\whoami.exe")
DOTNET_HOST_EXE = Path(r"C:\Program Files\dotnet\dotnet.exe")


# ----------------------------------------------------------------------
# 1. Ghidra 12.2 on Windows Unicode + Spaces (`correçao de bug v2\alvo teste.exe`)
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_1_ghidra_windows_unicode_cedilla_and_spaces_cold_and_warm(tmp_path: Path) -> None:
    """Verify Ghidra 12.2 cold import + warm `-noanalysis` on a path with spaces, `ç`, and Unicode home."""
    assert needs_ascii_batch_staging("C:\\Temp\\correçao de bug v2\\alvo teste.exe") is True
    assert needs_ascii_batch_staging("C:\\Temp\\bad&(1)!\\sample.exe") is True
    assert needs_ascii_batch_staging("C:\\Temp\\clean_ascii\\sample_01.exe") is False

    cfg = ReAtlasConfig(home_dir=tmp_path / "home com ç e espaços")
    svc = ReAtlasServices(cfg)
    if not svc.native_analyzer.ghidra.is_available:
        pytest.skip("Ghidra 12.2 headless not available in environment")

    tricky_dir = tmp_path / "correçao de bug v2"
    tricky_dir.mkdir(parents=True, exist_ok=True)
    tricky_target = tricky_dir / "alvo teste.exe"
    shutil.copyfile(HOSTNAME_EXE, tricky_target)

    # Cold import + decompilation
    cold = svc.inspect_code(
        target_path=str(tricky_target),
        unit_id="entry",
        mode="both",
        engine="ghidra",
        limit=80,
    )
    assert cold.ok is True, cold.error
    assert cold.summary is not None
    assert cold.summary["engine"] == "ghidra"
    assert cold.summary["ghidra_project_reused"] is False
    assert cold.summary["pseudocode_line_count"] > 0
    assert cold.summary["disasm_line_count"] > 0

    case = svc.case_store.get_case(cold.case_id)
    assert case is not None
    assert svc.native_analyzer.ghidra.has_persisted_project(case.target.sha256) is True

    # Warm reuse (`-process <staged_program> -noanalysis -readOnly`)
    g_list = svc.native_analyzer.ghidra.list_functions(tricky_target, sha256=case.target.sha256)
    assert g_list["project_reused"] is True
    funcs = g_list["data"]["functions"]
    assert len(funcs) >= 5

    entry_addr = str(cold.summary["address"]).lower()
    other_fn = next(
        f
        for f in funcs
        if not f.get("is_external")
        and not f.get("is_thunk")
        and str(f.get("address", "")).lower() != entry_addr
        and int(f.get("size", 0)) >= 16
    )

    warm = svc.inspect_code(
        case_id=cold.case_id,
        unit_id=str(other_fn["address"]),
        mode="both",
        engine="ghidra",
        limit=80,
    )
    assert warm.ok is True, warm.error
    assert warm.summary is not None
    assert warm.summary["ghidra_project_reused"] is True
    assert warm.summary["pseudocode_line_count"] > 0
    assert warm.summary["disasm_line_count"] > 0


# ----------------------------------------------------------------------
# 2. Adaptive Fast-Path (>16 MB & is_packed_or_vm=True) + Anti-Noise IOC Filter
# ----------------------------------------------------------------------
def test_2_adaptive_fast_path_17mb_and_vm_protected_plus_anti_noise_iocs(tmp_path: Path) -> None:
    """Ensure >16 MB and packed/VM targets finish in seconds without burning 300s CAPA/FLOSS/R2 timeouts or emitting `si.uk`."""
    # Direct domain anti-FP unit checks
    assert is_plausible_domain_ioc("si.uk") is False
    assert is_plausible_domain_ioc("ab.com") is False
    assert is_plausible_domain_ioc("aB9x.Uk") is False
    assert is_plausible_domain_ioc("foo.uk", full_text="\x91!foo.uk#Q", match_start=2, match_end=8) is False
    assert is_plausible_domain_ioc("telemetry-gateway.example.org") is True
    assert is_plausible_domain_ioc("portal.service.co.uk") is True

    cfg = ReAtlasConfig(home_dir=tmp_path / "fastpath_home")
    svc = ReAtlasServices(cfg)

    # Build a 16.5 MB high-entropy PE with planted random noise (`!si.uk#`) + one real C2 URL
    rng = random.Random(20261210)
    high_ent_block = rng.randbytes(256 * 1024)  # 256 KB pseudo-random block (entropy ~7.999)
    large_blob = bytearray(high_ent_block * 66)  # ~16.5 MB (> 16 MB threshold)
    # Plant noisy false-positive traps inside high-entropy data + a clean real URL in low-entropy table
    large_blob[1024:1040] = b"\xf1!si.uk#Q9$ab.io"
    clean_rdata = (
        b"\x00" * 512
        + b"https://c2-fastpath.telemetry-check.org/v1/beacon\x00"
        + b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater\x00"
        + b"\x00" * 512
    )
    large_pe = tmp_path / "oversized_17mb.exe"
    # Build compact base PE then append high-entropy overlay >16 MB (fast construction, realistic 17 MB installer/VM blob)
    _build_synthetic_pe64(
        large_pe,
        extra_section_name=".rdata2",
        extra_section_data=clean_rdata,
        tls_callback_rva=0x1010,
    )
    with large_pe.open("ab") as fh:
        fh.write(large_blob)
    assert large_pe.stat().st_size > 16 * 1024 * 1024

    t0 = time.monotonic()
    open_env = svc.case_manage(action="open", target_path=str(large_pe))
    assert open_env.ok is True
    cid = open_env.case_id
    assert cid is not None

    capa_env = svc.analyze_capabilities(case_id=cid)
    str_env = svc.extract_strings_iocs(case_id=cid, use_floss=True)
    units_env = svc.list_code_units(case_id=cid)
    elapsed_sec = time.monotonic() - t0

    # All 3 heavy tools combined MUST finish in a few seconds (not 7.5 minutes / 450s!)
    assert elapsed_sec < 25.0, f"Fast-path took too long: {elapsed_sec:.2f}s"

    assert capa_env.ok is True
    assert capa_env.completeness.value == "degraded"
    assert capa_env.summary["fast_path"] is True
    assert capa_env.summary["provenance"]["fallback_used"] is True
    assert any("force=True" in lim for lim in capa_env.limitations)

    assert str_env.ok is True
    assert str_env.completeness.value == "degraded"
    assert str_env.summary["fast_path"] is True
    assert str_env.summary["static_count"] < 5000  # High-entropy random noise filtered out!

    ioc_page = svc.inspect_evidence(evidence_id=str_env.evidence_id, case_id=cid, facet="iocs", limit=200)
    assert ioc_page.ok is True
    ioc_values = {row["value"].lower() for row in ioc_page.page.items}
    assert "https://c2-fastpath.telemetry-check.org/v1/beacon" in ioc_values
    assert "si.uk" not in ioc_values
    assert "ab.io" not in ioc_values

    assert units_env.ok is True
    assert units_env.completeness.value == "degraded"
    assert units_env.summary["fast_path"] is True
    unit_names = {u["name"] for u in units_env.page.items}
    assert "entry" in unit_names
    assert "tls_callback_0" in unit_names

    # Also verify <16 MB file flagged `is_packed_or_vm=True` triggers fast-path immediately
    small_vm_pe = _build_synthetic_pe64(tmp_path / "small_vm.exe", extra_section_data=rng.randbytes(32 * 1024))
    vm_open = svc.case_manage(action="open", target_path=str(small_vm_pe))
    vm_case = svc.case_store.get_case(vm_open.case_id)
    assert vm_case is not None
    vm_case.target.is_packed_or_vm = True
    vm_case.target.detected_protector = "VMProtect 3.x"
    svc.case_store.save_case(vm_case)

    t1 = time.monotonic()
    vm_capa = svc.analyze_capabilities(case_id=vm_case.case_id)
    vm_str = svc.extract_strings_iocs(case_id=vm_case.case_id, use_floss=True)
    vm_units = svc.list_code_units(case_id=vm_case.case_id)
    assert (time.monotonic() - t1) < 5.0
    assert vm_capa.summary["fast_path"] is True
    assert vm_str.summary["fast_path"] is True
    assert vm_units.summary["fast_path"] is True


# ----------------------------------------------------------------------
# 3. Deep PE Forensic Triage + HTML Executive Header Metadata
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_3_deep_pe_forensic_triage_and_html_header(tmp_path: Path) -> None:
    """Validate UTC Timestamp, RT_MANIFEST (UAC + anti-XXE), VS_VERSION_INFO, Authenticode, TLS, PDB, Rich, Imphash, Resources."""
    # Anti-XXE check on manifest XML parser
    xxe_attempt = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/win.ini">]><assembly>&xxe;</assembly>'
    xxe_res = parse_windows_manifest_safe(xxe_attempt)
    assert xxe_res["xxe_blocked"] is True

    cfg = ReAtlasConfig(home_dir=tmp_path / "triage_forensics_home")
    svc = ReAtlasServices(cfg)

    # 3a. Real Windows `hostname.exe`
    host_tri = svc.triage_binary(target_path=str(HOSTNAME_EXE))
    assert host_tri.ok is True
    hs = host_tri.summary
    assert hs is not None
    assert hs.get("imphash") and len(hs["imphash"]) == 32
    assert hs["compile_timestamp"]["raw"] > 0
    assert hs["compile_timestamp"]["utc"] is not None
    assert hs["manifest"]["present"] is True
    assert hs["manifest"]["requested_execution_level"] == "asInvoker"
    assert hs["manifest"]["requires_uac_elevation"] is False
    assert hs["version_info"]["present"] is True
    assert "Microsoft" in hs["version_info"].get("CompanyName", "")
    assert "hostname" in hs["version_info"].get("OriginalFilename", "").lower()
    assert "hostname.pdb" in str(hs.get("pdb_path") or "").lower()
    assert hs["rich_header"]["present"] is True
    assert hs["resources_summary"]["total_count"] >= 2

    # 3b. Real Authenticode-signed binary if present on host (`dotnet.exe`)
    if DOTNET_HOST_EXE.is_file():
        dn_tri = svc.triage_binary(target_path=str(DOTNET_HOST_EXE))
        assert dn_tri.ok is True
        auth = dn_tri.summary["authenticode"]
        assert auth["is_signed"] is True
        assert auth["certificate_table_size"] > 0
        assert "Microsoft" in str(auth.get("subject") or "")

    # 3c. Synthetic PE64 with `requireAdministrator` UAC manifest, forged timestamp=0, and TLS callback
    admin_manifest = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="2.4.0.0" processorArchitecture="amd64" name="Contoso.AdminLoader" type="win32"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>"""
    admin_pe = _build_synthetic_pe64(
        tmp_path / "uac_admin_tls.exe",
        timestamp=0,
        manifest_xml=admin_manifest,
        tls_callback_rva=0x1020,
    )
    adm_tri = svc.triage_binary(target_path=str(admin_pe))
    assert adm_tri.ok is True
    asum = adm_tri.summary
    assert asum["forged_or_anomalous_timestamp"] is True
    assert asum["compile_timestamp"]["anomaly_reason"] == "zero_timestamp"
    assert asum["manifest"]["present"] is True
    assert asum["manifest"]["requested_execution_level"] == "requireAdministrator"
    assert asum["manifest"]["requires_uac_elevation"] is True
    assert "UAC ELEVATION REQUIRED" in str(asum["manifest"]["uac_warning"])
    assert asum["manifest"]["assembly_identity"]["name"] == "Contoso.AdminLoader"
    assert asum["tls_callbacks"] == ["0x140001020"]

    # Render HTML report and verify new forensic fields appear in the Dark Mode Executive Header
    rep = svc.notebook_record(case_id=adm_tri.case_id, action="render_report", report_format="html")
    assert rep.ok is True
    html_text = Path(rep.summary["report_path"]).read_text(encoding="utf-8")
    assert "Compile Timestamp (UTC)" in html_text
    assert "requireAdministrator" in html_text
    assert "Contoso.AdminLoader" in html_text
    assert "1 PRE-ENTRY" in html_text
    assert "0x140001020" in html_text
    assert "IMPHASH" in html_text


# ----------------------------------------------------------------------
# 4. Renamed-Section VMProtect Capstone Entry-Point Detection + 50+ YARA 0% FP
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_4_renamed_vmprotect_capstone_stub_and_50plus_yara_zero_fp(tmp_path: Path) -> None:
    """Detect VMProtect stub at Entry Point via Capstone even with section renamed to `.mysec`, and verify 50+ YARA rules @ 0% FP."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "vmp_yara_home")
    svc = ReAtlasServices(cfg)

    # Construct synthetic PE64 with `.text` (RVA 0x1000) and renamed `.mysec` (RVA 0x3000, high entropy >7.8).
    # Entry point at RVA 0x1000 executes: `push 0x12345678` (68 78 56 34 12) ; `jmp 0x140003000` (E9 F6 1F 00 00)
    # Note: next RIP after `68 ..` (5B) + `E9 ..` (5B) is 0x100A; target 0x3000 => rel32 = 0x3000 - 0x100A = 0x1FF6 (if .mysec is at 0x3000)
    rng = random.Random(424242)
    high_ent_vm_bytecode = rng.randbytes(48 * 1024)

    # First build once to inspect exact section RVA assigned by LIEF for `.mysec`, then patch exact `jmp` rel32
    draft_pe = _build_synthetic_pe64(
        tmp_path / "draft_vmp.exe",
        ep_code=b"\x68\x78\x56\x34\x12\xe9\x00\x00\x00\x00\xc3",
        extra_section_name=".mysec",
        extra_section_data=high_ent_vm_bytecode,
        tls_callback_rva=0x1020,
        minimal_loader_imports=True,
    )
    parsed_draft = lief.parse(str(draft_pe))
    ep_rva = int(parsed_draft.optional_header.addressof_entrypoint)
    mysec = next(s for s in parsed_draft.sections if s.name.rstrip("\x00") == ".mysec")
    rel32 = int(mysec.virtual_address) - (ep_rva + 10)
    exact_stub = b"\x68\x78\x56\x34\x12\xe9" + struct.pack("<i", rel32) + b"\xcc\xcc"

    renamed_vmp_pe = _build_synthetic_pe64(
        tmp_path / "renamed_game_client.exe",
        ep_code=exact_stub,
        extra_section_name=".mysec",
        extra_section_data=high_ent_vm_bytecode,
        tls_callback_rva=0x1020,
        minimal_loader_imports=True,
    )
    # Confirm zero `.vmp` bytes exist anywhere in the binary
    assert b".vmp" not in renamed_vmp_pe.read_bytes().lower()
    assert b"vmprotect" not in renamed_vmp_pe.read_bytes().lower()

    prot = svc.detect_protections(target_path=str(renamed_vmp_pe), deep=True)
    assert prot.ok is True, prot.error
    ps = prot.summary
    assert ps is not None
    assert ps["is_packed_or_vm"] is True
    assert ps["protection_profile"] == "profile_c_vm_protector"
    assert "VMProtect" in str(ps["primary_protector"])
    assert ps["protector_confidence"] >= 0.75
    assert ps["entry_point_stub"]["matched_stub"] == "vmprotect_vm_entry_stub"
    assert ps["recommended_playbook"] == "packed_or_vm_protected"

    # Verify 50+ built-in authorial YARA rules compile cleanly with 0.00% FP on hostname.exe & whoami.exe
    y_host = svc.scan_yara(target_path=str(HOSTNAME_EXE), category="all")
    assert y_host.ok is True
    assert y_host.summary["rules_compiled"] >= 50
    assert y_host.summary["match_count"] == 0, f"Unexpected FP on hostname.exe: {y_host.summary['matched_rules']}"

    if WHOAMI_EXE.is_file():
        y_who = svc.scan_yara(target_path=str(WHOAMI_EXE), category="all")
        assert y_who.ok is True
        assert y_who.summary["rules_compiled"] >= 50
        assert y_who.summary["match_count"] == 0, f"Unexpected FP on whoami.exe: {y_who.summary['matched_rules']}"


# ----------------------------------------------------------------------
# 5. `notebook_record` UX Hardening (Aliases + Non-Empty Detail + Zero Silent Drop)
# ----------------------------------------------------------------------
@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_5_notebook_record_aliases_non_empty_detail_and_unknown_key_rejection(tmp_path: Path) -> None:
    """Ensure LLM aliases normalize cleanly, while empty details and unknown keys return VALIDATION_ERROR."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "notebook_ux_home")
    svc = ReAtlasServices(cfg)

    tri = svc.triage_binary(target_path=str(HOSTNAME_EXE))
    assert tri.ok is True
    cid = tri.case_id
    ev_id = tri.evidence_id
    assert cid and ev_id

    # 5a. Natural LLM aliases (`action="add"`, `kind`, `description` -> `detail`, `confidence="high"`, `evidence` str)
    added = svc.notebook_record(
        case_id=cid,
        action="add",
        finding={
            "kind": "observation",
            "category": "triage",
            "title": "Standard Windows Console Utility",
            "description": "PE32+ binary importing standard CRT and Winsock hostname APIs.",
            "confidence": "high",
            "severity": "info",
            "evidence": ev_id,
            "location": "0x140001c10",
            "mitre": "T1082",
        },
    )
    assert added.ok is True, added.error
    fnd = added.summary["finding"]
    assert fnd["epistemic_kind"] == "observation"
    assert fnd["detail"] == "PE32+ binary importing standard CRT and Winsock hostname APIs."
    assert fnd["confidence"] == 0.9
    assert fnd["evidence_ids"] == [ev_id]
    assert fnd["locations"] == ["0x140001c10"]
    assert fnd["mitre_attack"] == ["T1082"]
    assert "normalized_fields" in added.summary

    # 5b. `action="update"` and `action="list"` and `action="report"` aliases
    upd = svc.notebook_record(
        case_id=cid,
        action="update",
        finding={
            "id": fnd["finding_id"],
            "summary": "Confirmed benign inbox hostname utility with Microsoft VersionInfo.",
            "confidence": "medium",
        },
    )
    assert upd.ok is True, upd.error
    assert upd.summary["finding"]["detail"] == "Confirmed benign inbox hostname utility with Microsoft VersionInfo."
    assert upd.summary["finding"]["confidence"] == 0.6

    listed = svc.notebook_record(case_id=cid, action="list", finding={"type": "observation"})
    assert listed.ok is True
    assert listed.summary["total_findings"] == 1

    rep = svc.notebook_record(case_id=cid, action="report", report_format="html")
    assert rep.ok is True
    html_out = Path(rep.summary["report_path"]).read_text(encoding="utf-8")
    assert "Confirmed benign inbox hostname utility with Microsoft VersionInfo." in html_out

    # 5c. Reject empty `detail` with VALIDATION_ERROR
    empty_detail = svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "unknown",
            "category": "gap",
            "title": "Empty detail must fail",
            "detail": "   ",
        },
    )
    assert empty_detail.ok is False
    assert empty_detail.error is not None
    assert empty_detail.error.code == "VALIDATION_ERROR"
    assert "detail" in empty_detail.error.message.lower()

    # 5d. Reject ANY unknown key in `finding` (zero silent field discard!)
    unknown_key = svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "unknown",
            "category": "gap",
            "title": "Unknown key test",
            "detail": "Valid detail narrative.",
            "unexpected_llm_field": "must never be silently dropped",
        },
    )
    assert unknown_key.ok is False
    assert unknown_key.error is not None
    assert unknown_key.error.code == "VALIDATION_ERROR"
    assert "unexpected_llm_field" in unknown_key.error.message
    assert "epistemic_kind" in unknown_key.error.message


# ----------------------------------------------------------------------
# 6. `case_manage` Auto-Rebind by SHA-256 & Explicit `action="rebind"`
# ----------------------------------------------------------------------
def test_6_case_manage_sha256_auto_rebind_when_file_moves(tmp_path: Path) -> None:
    """Moving an artifact across folders must auto-rebind `case.target.path` without creating duplicate cases."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "rebind_home")
    svc = ReAtlasServices(cfg)

    dir_a = tmp_path / "folder_a"
    dir_b = tmp_path / "folder_b"
    dir_c = tmp_path / "folder_c"
    dir_b.mkdir(parents=True)
    dir_c.mkdir(parents=True)

    orig_file = _build_synthetic_pe64(dir_a / "sample_initial.exe")
    open1 = svc.case_manage(action="open", target_path=str(orig_file))
    assert open1.ok is True
    assert open1.summary["created"] is True
    assert open1.summary["rebound"] is False
    cid = open1.case_id
    assert cid is not None

    tri1 = svc.triage_binary(case_id=cid)
    assert tri1.ok is True
    assert svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "triage",
            "title": "Initial triage anchored",
            "detail": "Recorded before moving file to another directory.",
            "evidence_ids": [tri1.evidence_id],
        },
    ).ok is True

    # Move the file so `orig_file` no longer exists on disk
    moved_file = dir_b / "sample_relocated.exe"
    shutil.move(str(orig_file), str(moved_file))
    assert not orig_file.exists()

    # Re-opening at the new path must reuse `cid` and auto-update `target.path` + `target.filename`
    open2 = svc.case_manage(action="open", target_path=str(moved_file))
    assert open2.ok is True
    assert open2.case_id == cid
    assert open2.summary["created"] is False
    assert open2.summary["rebound"] is True
    assert Path(open2.summary["previous_path"]) == orig_file.resolve()

    reloaded = svc.case_store.get_case(cid)
    assert reloaded is not None
    assert Path(reloaded.target.path) == moved_file.resolve()
    assert reloaded.target.filename == "sample_relocated.exe"
    assert len(reloaded.target.previous_paths) == 1
    assert any(n.get("event") == "path_rebind" for n in reloaded.notes)

    # Subsequent analyzer call by `case_id` alone works seamlessly against the rebound path
    prot = svc.detect_protections(case_id=cid, deep=False)
    assert prot.ok is True

    # Explicit `action="rebind"` to a third location + rejection of mismatched SHA-256
    moved_again = dir_c / "sample_final.exe"
    shutil.move(str(moved_file), str(moved_again))
    reb = svc.case_manage(action="rebind", case_id=cid, target_path=str(moved_again))
    assert reb.ok is True
    assert reb.summary["rebound"] is True
    assert reb.summary["sha256_verified"] is True

    different_file = dir_c / "different_bytes.exe"
    different_file.write_bytes(moved_again.read_bytes() + b"\x90\x90\x90\x90")
    bad_reb = svc.case_manage(action="rebind", case_id=cid, target_path=str(different_file))
    assert bad_reb.ok is False
    assert bad_reb.error is not None
    assert bad_reb.error.code == "VALIDATION_ERROR"
    assert "sha-256 mismatch" in bad_reb.error.message.lower()


# ----------------------------------------------------------------------
# 7. Closed MCP Surface Invariant: Strictly 14 Tools + 7 Native Prompts
# ----------------------------------------------------------------------
def test_7_closed_mcp_catalog_14_tools_and_7_prompts(tmp_path: Path) -> None:
    """Confirm zero tool bloat: strictly 19 MCP tools + 7 native Playbook prompts with documented schemas."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "catalog_home")
    svc = ReAtlasServices(cfg)
    server = create_mcp_server(cfg)

    from mcp.server.mcpserver import MCPServer

    registered_tool_names = register_tools(MCPServer("test-tools"), svc)
    registered_prompt_names = register_prompts(MCPServer("test-prompts"), svc)
    assert len(registered_tool_names) == 19
    assert len(registered_prompt_names) == 7
    assert set(registered_prompt_names) == {spec.prompt_name for spec in PLAYBOOK_SPECS.values()}

    # Inspect live MCPServer tool definitions & notebook_record schema documentation
    tool_mgr = getattr(server, "_tool_manager", None)
    if tool_mgr is not None and hasattr(tool_mgr, "list_tools"):
        live_tools = tool_mgr.list_tools()
        assert len(live_tools) == 19
        nb_tool = next(t for t in live_tools if t.name == "notebook_record")
        desc = nb_tool.description or ""
        for action_name in (
            "add_finding",
            "update_finding",
            "list_findings",
            "add_note",
            "add_question",
            "render_report",
            "generate_yara",
        ):
            assert action_name in desc
        assert '"epistemic_kind"' in desc
        assert '"detail"' in desc
        assert '"evidence_ids"' in desc
