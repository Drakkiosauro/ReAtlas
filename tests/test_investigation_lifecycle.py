"""End-to-end investigation lifecycle + anti-loss server restart survival tests.

Validates full multi-phase investigations on:
1. A real Windows native binary (`C:\\Windows\\System32\\hostname.exe`).
2. A synthetic multi-layer obfuscated PowerShell script (`synthetic_multilayer_ps1.ps1`).

Proves anti-loss guarantees by destroying the initial `ReAtlasServices` instance and instantiating
a completely fresh `ReAtlasServices` from disk (simulating server restart or chat context compaction),
then verifying all retained evidence, epistemic findings, notes, open questions, fabricated-ID
blocking, final Markdown/JSON report rendering, and case export bundles.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.tools import ReAtlasServices

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_native_binary_full_lifecycle_and_restart_survival(tmp_path: Path) -> None:
    """Complete native binary investigation surviving a full ReAtlasServices cold restart."""
    cfg = ReAtlasConfig(home_dir=tmp_path / "lifecycle_native_home")

    # ==================================================================
    # SESSION 1: Full multi-phase analysis & epistemic notebook entries
    # ==================================================================
    svc1 = ReAtlasServices(cfg)

    opened = svc1.case_manage(action="open", target_path=str(HOSTNAME_EXE), name="hostname-audit")
    assert opened.ok is True, opened.error
    case_id = opened.case_id
    assert case_id is not None

    triage = svc1.triage_binary(case_id=case_id, detail="summary")
    assert triage.ok is True, triage.error
    ev_triage = triage.evidence_id
    assert ev_triage is not None

    prot = svc1.detect_protections(case_id=case_id, deep=True)
    assert prot.ok is True, prot.error
    ev_prot = prot.evidence_id
    assert ev_prot is not None
    assert prot.summary["is_packed_or_vm"] is False

    pb = svc1.get_playbook(target_type="auto", case_id=case_id)
    assert pb.ok is True
    assert pb.summary["playbook_id"] == "native_pe_elf"

    yara_res = svc1.scan_yara(case_id=case_id, category="all")
    assert yara_res.ok is True
    ev_yara = yara_res.evidence_id
    assert yara_res.summary["match_count"] == 0

    strings_res = svc1.extract_strings_iocs(case_id=case_id, use_floss=False)
    assert strings_res.ok is True
    ev_strings = strings_res.evidence_id
    assert strings_res.summary["static_count"] > 20

    units_res = svc1.list_code_units(case_id=case_id, sort_by="relevance", offset=0, limit=25)
    assert units_res.ok is True, units_res.error
    ev_units = units_res.evidence_id
    assert units_res.summary["total_units"] >= 10

    insp_res = svc1.inspect_code(
        case_id=case_id,
        unit_id="entry",
        mode="both",
        engine="radare2",
        offset=0,
        limit=80,
    )
    assert insp_res.ok is True, insp_res.error
    ev_code = insp_res.evidence_id
    assert insp_res.summary["disasm_line_count"] > 0

    # Record all 3 epistemic kinds: OBSERVATION, INFERENCE, UNKNOWN
    f_obs = svc1.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "triage",
            "title": "Benign PE64 executable compiled with MSVC",
            "detail": "PE64 binary with normal section entropy, 0 YARA hits, and MSVC linker/compiler markers.",
            "confidence": 0.99,
            "severity": "info",
            "status": "confirmed",
            "evidence_ids": [ev_triage, ev_prot, ev_yara],
            "locations": [".text", ".rdata"],
        },
    )
    assert f_obs.ok is True, f_obs.error

    f_inf = svc1.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "inference",
            "category": "behavior",
            "title": "Standard console entrypoint querying local host identity",
            "detail": "Entry point disassembles cleanly without packer stubs or anti-debug constructs.",
            "confidence": 0.85,
            "severity": "info",
            "status": "open",
            "evidence_ids": [ev_units, ev_code, ev_strings],
            "locations": [str(insp_res.summary.get("address") or "entry")],
        },
    )
    assert f_inf.ok is True, f_inf.error

    f_unk = svc1.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "unknown",
            "category": "coverage_gap",
            "title": "Dynamic runtime environment behavior not observed",
            "detail": "Static analysis only; runtime Winsock return codes depend on host DNS configuration.",
            "confidence": 1.0,
            "severity": "info",
            "status": "open",
            "evidence_ids": [],
        },
    )
    assert f_unk.ok is True, f_unk.error

    n_res = svc1.notebook_record(case_id=case_id, action="add_note", note="Completed static phases 1-4 cleanly.")
    assert n_res.ok is True
    q_res = svc1.notebook_record(case_id=case_id, action="add_question", note="Verify Authenticode catalog signature externally?")
    assert q_res.ok is True

    all_collected_ev_ids = {ev_triage, ev_prot, ev_yara, ev_strings, ev_units, ev_code}

    # Destroy session 1 completely (simulates MCP server restart / chat compaction)
    del svc1

    # ==================================================================
    # SESSION 2: Fresh ReAtlasServices instance from disk ONLY
    # ==================================================================
    svc2 = ReAtlasServices(ReAtlasConfig(home_dir=tmp_path / "lifecycle_native_home"))

    summary_after = svc2.case_manage(action="summary", case_id=case_id)
    assert summary_after.ok is True, summary_after.error
    case_obj = summary_after.summary["case"]
    assert case_obj["case_id"] == case_id
    assert all_collected_ev_ids.issubset(set(case_obj["evidence_ids"]))
    assert summary_after.summary["findings_by_epistemic_kind"] == {
        "observation": 1,
        "inference": 1,
        "unknown": 1,
    }
    assert len(case_obj["notes"]) == 1
    assert "Completed static phases 1-4 cleanly." in case_obj["notes"][0]["text"]
    assert "Verify Authenticode catalog signature externally?" in case_obj["open_questions"]

    # Paginate retained evidence after restart without re-running engines
    ev_page = svc2.inspect_evidence(evidence_id=ev_triage, case_id=case_id, facet="sections", offset=0, limit=10)
    assert ev_page.ok is True
    assert ev_page.page.returned_items >= 3

    # Anti-hallucination guard STILL blocks fabricated evidence_ids after restart
    bad_anchor = svc2.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "anti_hallucination",
            "title": "Fabricated anchor test",
            "detail": "Must be rejected because ev_hallucinated_deadbeef does not exist in Case.",
            "confidence": 0.9,
            "severity": "low",
            "evidence_ids": ["ev_hallucinated_deadbeef"],
        },
    )
    assert bad_anchor.ok is False
    assert bad_anchor.error is not None
    assert bad_anchor.error.code == "VALIDATION_ERROR"

    # Anti-hallucination guard STILL blocks unanchored inference
    empty_anchor = svc2.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "inference",
            "category": "anti_hallucination",
            "title": "Unanchored inference test",
            "detail": "Must be rejected when evidence_ids is empty.",
            "confidence": 0.5,
            "severity": "low",
            "evidence_ids": [],
        },
    )
    assert empty_anchor.ok is False
    assert empty_anchor.error.code == "VALIDATION_ERROR"

    # Render final report (Markdown & JSON) and export bundle after restart
    rep_md = svc2.notebook_record(case_id=case_id, action="render_report", report_format="markdown")
    assert rep_md.ok is True, rep_md.error
    md_text = rep_md.summary["report"]
    assert "fnd_001" in md_text and "fnd_002" in md_text and "fnd_003" in md_text
    assert ev_triage in md_text and ev_code in md_text
    assert Path(rep_md.summary["notebook_md_path"]).is_file()

    exp_md = svc2.case_manage(action="export", case_id=case_id, export_format="markdown")
    assert exp_md.ok is True
    assert Path(exp_md.summary["export_path"]).is_file()

    exp_json = svc2.case_manage(action="export", case_id=case_id, export_format="json")
    assert exp_json.ok is True
    exp_json_path = Path(exp_json.summary["export_path"])
    assert exp_json_path.is_file()
    bundle = json.loads(exp_json_path.read_text(encoding="utf-8"))
    assert bundle["case"]["case_id"] == case_id
    assert len(bundle["findings"]) == 3


def test_obfuscated_script_full_lifecycle_and_restart_survival(tmp_path: Path) -> None:
    """Complete passive obfuscated script investigation surviving a fresh ReAtlasServices restart."""
    ps1_fixture = FIXTURES_DIR / "synthetic_multilayer_ps1.ps1"
    assert ps1_fixture.is_file()

    home_dir = tmp_path / "lifecycle_script_home"
    svc1 = ReAtlasServices(ReAtlasConfig(home_dir=home_dir))

    opened = svc1.case_manage(action="open", target_path=str(ps1_fixture), name="ps1-multilayer-audit")
    assert opened.ok is True
    case_id = opened.case_id

    triage = svc1.triage_binary(case_id=case_id)
    assert triage.ok is True
    ev_triage = triage.evidence_id

    prot = svc1.detect_protections(case_id=case_id)
    assert prot.ok is True
    ev_prot = prot.evidence_id

    pb = svc1.get_playbook(target_type="auto", case_id=case_id)
    assert pb.ok is True
    assert pb.summary["playbook_id"] == "obfuscated_script"

    yara_res = svc1.scan_yara(case_id=case_id, category="scripts")
    assert yara_res.ok is True
    ev_yara = yara_res.evidence_id
    assert ev_yara is not None
    assert yara_res.summary["rules_compiled"] >= 9

    strings_res = svc1.extract_strings_iocs(case_id=case_id, use_floss=False)
    assert strings_res.ok is True
    ev_strings = strings_res.evidence_id

    units_res = svc1.list_code_units(case_id=case_id, limit=25)
    assert units_res.ok is True
    ev_units = units_res.evidence_id
    assert units_res.summary["max_depth_reached"] >= 3

    insp_res = svc1.inspect_code(case_id=case_id, unit_id="deepest", limit=50)
    assert insp_res.ok is True
    ev_code = insp_res.evidence_id
    assert any("stage3-lab.example.org" in ln for ln in insp_res.page.items)

    # Record OBSERVATION, INFERENCE, UNKNOWN
    assert svc1.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "deobfuscation",
            "title": "3-layer PowerShell encoding chain decoded passively",
            "detail": "Decoded UTF-16LE -EncodedCommand -> Base64+GZipStream -> [char[]] beacon URL without execution.",
            "confidence": 0.99,
            "severity": "medium",
            "status": "confirmed",
            "evidence_ids": [ev_yara, ev_units, ev_code],
            "locations": ["layer_0", "layer_1_0", "layer_2_0"],
            "mitre_attack": ["T1027", "T1059.001"],
        },
    ).ok is True

    assert svc1.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "inference",
            "category": "network_ioc",
            "title": "Multi-stage telemetry/beacon URLs hidden across layers",
            "detail": "Stage 2 and Stage 3 RFC 2606 lab URLs extracted passively from decoded layers.",
            "confidence": 0.9,
            "severity": "medium",
            "status": "open",
            "evidence_ids": [ev_units, ev_strings, ev_triage, ev_prot],
        },
    ).ok is True

    assert svc1.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "unknown",
            "category": "dynamic_gap",
            "title": "Remote stage response unavailable statically",
            "detail": "Passive static analysis intentionally never contacts remote URLs or executes PowerShell.",
            "confidence": 1.0,
            "severity": "info",
            "evidence_ids": [],
        },
    ).ok is True

    assert svc1.notebook_record(case_id=case_id, action="add_note", note="Zero execution invariant preserved.").ok is True

    # Simulate cold server restart
    del svc1
    svc2 = ReAtlasServices(ReAtlasConfig(home_dir=home_dir))

    summary_after = svc2.case_manage(action="summary", case_id=case_id)
    assert summary_after.ok is True
    assert summary_after.summary["findings_by_epistemic_kind"] == {
        "observation": 1,
        "inference": 1,
        "unknown": 1,
    }

    # Verify decoded IOC facet persists across restart
    iocs_after = svc2.inspect_evidence(evidence_id=ev_units, case_id=case_id, facet="iocs")
    assert iocs_after.ok is True
    ioc_vals = {r["value"] for r in iocs_after.page.items}
    assert "https://stage2-lab.example.org/telemetry" in ioc_vals
    assert "https://stage3-lab.example.org/beacon" in ioc_vals

    # Verify fabricated evidence_id is rejected after restart
    bad = svc2.notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "test",
            "title": "Invalid anchor",
            "detail": "Should fail.",
            "confidence": 0.8,
            "evidence_ids": ["ev_not_real_999999"],
        },
    )
    assert bad.ok is False
    assert bad.error.code == "VALIDATION_ERROR"

    # Final report + export
    rep = svc2.notebook_record(case_id=case_id, action="render_report", report_format="markdown")
    assert rep.ok is True
    assert "T1059.001" in rep.summary["report"]
    assert ev_code in rep.summary["report"]

    exp = svc2.case_manage(action="export", case_id=case_id, export_format="json")
    assert exp.ok is True
    assert Path(exp.summary["export_path"]).is_file()
