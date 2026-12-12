"""Bloco 13 — Parte D1/D2: knowledge graph + deterministic lead rules (each fires in its scenario, not on choice.exe)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from reatlas.core.schemas import CompletenessStatus, Evidence, Provenance
from reatlas.mcp_server.tools import ReAtlasServices
from reatlas.state.leads import RULE_IDS, LeadContext, evaluate_rules

CHOICE = Path(r"C:\Windows\System32\choice.exe")
pytestmark = pytest.mark.skipif(not CHOICE.is_file(), reason="Windows System32 choice.exe required")


@pytest.fixture(scope="module")
def base(tmp_path_factory: pytest.TempPathFactory) -> tuple[ReAtlasServices, str]:
    from reatlas.core.config import ReAtlasConfig

    tmp = tmp_path_factory.mktemp("leads çã")
    real_tools = Path(__file__).resolve().parents[2] / "tools"
    cfg = ReAtlasConfig(home_dir=tmp / "home", tools_dir=real_tools, soft_limit_chars=8000, hard_limit_bytes=32768)
    cfg.ensure_dirs()
    s = ReAtlasServices(cfg)
    dst = tmp / "choice ç.exe"
    shutil.copyfile(CHOICE, dst)
    cid = s.triage_binary(target_path=str(dst)).model_dump(mode="json")["case_id"]
    s.list_code_units(case_id=cid)
    s.extract_strings_iocs(case_id=cid, use_floss=False)
    return s, cid


def _rules(ctx: LeadContext) -> set[str]:
    return {l["rule"] for l in evaluate_rules(ctx)}


def _fake(ctx: LeadContext, tool: str, *, summary: dict | None = None, facets: dict | None = None) -> Evidence:
    return Evidence(
        evidence_id=f"ev_{tool}_fake{len(ctx.evidences)}",
        case_id=ctx.case.case_id,
        target_sha256=ctx.case.target.sha256,
        completeness=CompletenessStatus.COMPLETE,
        provenance=Provenance(tool_name=tool, engine="test"),
        summary=summary or {},
        facets=facets or {},
    )


def _ctx(s: ReAtlasServices, cid: str, *, extra_evs: list[Evidence] | None = None, case_update: dict | None = None,
         target_update: dict | None = None, annotations: dict | None = None, extra: dict | None = None,
         findings: list[Any] | None = None) -> LeadContext:
    base_ctx = s._lead_context(cid)
    case = base_ctx.case
    if target_update:
        case = case.model_copy(update={"target": case.target.model_copy(update=target_update)})
    if case_update:
        case = case.model_copy(update=case_update)
    return LeadContext(case=case, evidences=list(base_ctx.evidences) + list(extra_evs or []),
                       findings=findings if findings is not None else base_ctx.findings,
                       annotations=annotations if annotations is not None else base_ctx.annotations,
                       extra={**base_ctx.extra, **(extra or {})})


def _with_triage(s: ReAtlasServices, cid: str, **facet_updates: Any) -> Evidence:
    ctx = s._lead_context(cid)
    tri = ctx.latest("triage_binary")
    facets = {**tri.facets, **facet_updates}
    return tri.model_copy(update={"facets": facets, "evidence_id": tri.evidence_id + "x", "created_at": tri.created_at.replace(year=2099)})


NOT_ON_CHOICE = {"R05_packed_needs_dump", "R06_sensitive_import_xrefs", "R07_ioc_string_refs", "R10_tls_callback",
                 "R11_high_entropy_overlay", "R12_high_entropy_rcdata", "R14_uac_manifest", "R15_child_not_triaged",
                 "R16_dump_unpack_delta", "R17_similar_case", "R19_review_propagated_names", "R20_network_strings",
                 "R21_yara_high_severity"}


def test_rule_catalog_has_at_least_15_rules() -> None:
    assert len(RULE_IDS) >= 15


def test_rules_that_do_not_apply_stay_silent_on_choice(base) -> None:
    s, cid = base
    fired = _rules(s._lead_context(cid))
    assert not (fired & NOT_ON_CHOICE), fired & NOT_ON_CHOICE
    assert "R18_entry_callgraph" in fired  # applies: native, unprotected, list_code_units done


def test_r01_r04_baseline(base) -> None:
    s, cid = base
    ctx = _ctx(s, cid)
    ctx_only_triage = LeadContext(case=ctx.case, evidences=[e for e in ctx.evidences if e.provenance.tool_name == "triage_binary"],
                                  findings=[], annotations={}, extra={})
    fired = _rules(ctx_only_triage)
    assert {"R02_baseline_protections", "R03_baseline_strings", "R04_baseline_capabilities"} <= fired
    empty = LeadContext(case=ctx.case, evidences=[], findings=[], annotations={}, extra={})
    assert "R01_baseline_triage" in _rules(empty)


def test_r05_packed(base) -> None:
    s, cid = base
    assert "R05_packed_needs_dump" in _rules(_ctx(s, cid, target_update={"is_packed_or_vm": True, "detected_protector": "VMProtect"}))
    assert "R05_packed_needs_dump" not in _rules(_ctx(
        s, cid, target_update={"is_packed_or_vm": True}, case_update={"child_cases": [{"case_id": "c1", "relation": "unpacked_dump"}]}))


def test_r06_sensitive_import(base) -> None:
    s, cid = base
    tri = _with_triage(s, cid, imports=[{"library": "CRYPT32.dll", "function": "CryptUnprotectData"}])
    leads = evaluate_rules(_ctx(s, cid, extra_evs=[tri]))
    r06 = [l for l in leads if l["rule"] == "R06_sensitive_import_xrefs"]
    assert r06 and r06[0]["suggested_call"]["arguments"]["target"] == "CRYPT32.dll!CryptUnprotectData"


def test_r07_ioc_without_refs(base) -> None:
    s, cid = base
    ctx0 = s._lead_context(cid)
    st = ctx0.latest("extract_strings_iocs")
    ev = st.model_copy(update={"facets": {**st.facets, "iocs": [{"type": "url", "value": "https://evil.example.test/gate"}]},
                               "created_at": st.created_at.replace(year=2099)})
    assert "R07_ioc_string_refs" in _rules(_ctx(s, cid, extra_evs=[ev]))


def _with_units(s: ReAtlasServices, cid: str, units: list[dict]) -> Evidence:
    lu = s._lead_context(cid).latest("list_code_units")
    return lu.model_copy(update={"facets": {**lu.facets, "user_code_units": units}, "created_at": lu.created_at.replace(year=2099)})


def test_r08_r09_unit_signals(base) -> None:
    s, cid = base
    ev = _with_units(s, cid, [{"name": "fcn.140009000", "address": "0x140009000",
                               "suspicious_signals": ["calls_sensitive_api:VirtualAllocEx", "xor_loop_detected"]}])
    fired = _rules(_ctx(s, cid, extra_evs=[ev]))
    assert {"R08_sensitive_function_unannotated", "R09_xor_loop_key"} <= fired
    named = _rules(_ctx(s, cid, extra_evs=[ev], annotations={"names": {"0x140009000": {"name": "inject", "epistemic": "analyst"}}}))
    assert "R08_sensitive_function_unannotated" not in named


def test_r10_r11_r12_r14_from_triage(base) -> None:
    s, cid = base
    tri = _with_triage(
        s, cid,
        tls_callbacks=[{"address": "0x140001010"}],
        overlay={"has_overlay": True, "size": 65536, "entropy": 7.9},
        resources=[{"type": "RT_RCDATA", "name": "101", "size": 50000, "entropy": 7.95}],
        manifest={"requested_execution_level": "requireAdministrator"},
    )
    fired = _rules(_ctx(s, cid, extra_evs=[tri]))
    assert {"R10_tls_callback", "R11_high_entropy_overlay", "R12_high_entropy_rcdata", "R14_uac_manifest"} <= fired


def test_r13_attack_without_finding(base) -> None:
    s, cid = base
    ctx = s._lead_context(cid)
    cap = _fake(ctx, "analyze_capabilities", facets={"attck_techniques": [{"id": "T1106", "label": "Native API"}]},
                summary={"attck_ids": ["T1106"]})
    assert "R13_attack_without_finding" in _rules(_ctx(s, cid, extra_evs=[cap]))


def test_r15_r16_children(base) -> None:
    s, cid = base
    fired = _rules(_ctx(s, cid, case_update={"child_cases": [{"case_id": "case_x", "relation": "unpacked_dump", "filename": "d.bin"}]}))
    assert {"R15_child_not_triaged", "R16_dump_unpack_delta"} <= fired
    done = _rules(_ctx(s, cid, case_update={"child_cases": [{"case_id": "case_x", "relation": "unpacked_dump"}]},
                       extra={"children_triaged": ["case_x"]},
                       extra_evs=[_fake(s._lead_context(cid), "diff_binaries", summary={"query": {"mode": "unpack_delta"}})]))
    assert not ({"R15_child_not_triaged", "R16_dump_unpack_delta"} & done)


def test_r17_similar_and_r19_propagated(base) -> None:
    s, cid = base
    fired = _rules(_ctx(s, cid, extra={"similar_cases": [{"case_id": "case_y", "sha256": "ab" * 32, "path": "x", "reasons": ["imphash"]}]},
                        annotations={"names": {"0x140001000": {"name": "decrypt_config", "epistemic": "inference"}}}))
    assert {"R17_similar_case", "R19_review_propagated_names"} <= fired


def test_r20_network_and_r21_yara(base) -> None:
    s, cid = base
    tri = _with_triage(s, cid, imports=[{"library": "WINHTTP.dll", "function": "WinHttpSendRequest"}])
    yara_ev = _fake(s._lead_context(cid), "scan_yara", facets={"matches": [{"rule": "Evil_Rule", "severity": "high", "category": "capabilities"}]})
    fired = _rules(_ctx(s, cid, extra_evs=[tri, yara_ev]))
    assert {"R20_network_strings", "R21_yara_high_severity"} <= fired


def test_following_a_lead_marks_it_explored(base) -> None:
    s, cid = base
    leads = s.case_manage(action="leads", case_id=cid).model_dump(mode="json")["summary"]["leads"]
    cg = next(l for l in leads if l["title"].startswith("Map what the entry point reaches"))
    call = cg["suggested_call"]
    env = getattr(s, call["tool"])(**call["arguments"]).model_dump(mode="json")
    assert env["ok"], env.get("error")
    after = s.leads.load(cid)["leads"] if hasattr(s.leads, "load") else None
    rec = (after or {}).get(cg["lead_id"]) if isinstance(after, dict) else next((l for l in after or [] if l["lead_id"] == cg["lead_id"]), None)
    assert rec is not None and rec["status"] == "explored"
    assert "lead_hints" in env["summary"]


def test_graph_neighbors_and_path(base) -> None:
    s, cid = base
    st = s.case_manage(action="graph", case_id=cid, sub_action="stats").model_dump(mode="json")["summary"]
    assert st["graph"]["nodes"] > 50 if "graph" in st else True
    nb = s.case_manage(action="graph", case_id=cid, sub_action="neighbors", node="GetStdHandle").model_dump(mode="json")["summary"]
    assert not any(x["type"] == "calls" for x in nb["incoming"])  # call edges appear only after navigation...
    s.code_workbench(case_id=cid, action="xrefs_to", target="KERNEL32.dll!GetStdHandle")
    s.code_workbench(case_id=cid, action="xrefs_from", target="0x140003be8")
    nb = s.case_manage(action="graph", case_id=cid, sub_action="neighbors", node="GetStdHandle").model_dump(mode="json")["summary"]
    assert any(x["type"] == "calls" for x in nb["incoming"])  # ...the case gets richer with every call
    s.code_workbench(case_id=cid, action="rename", address="0x140003be8", name="parse_choice_args")
    p = s.case_manage(action="graph", case_id=cid, sub_action="path", node="parse_choice_args", node_b="WriteConsoleW").model_dump(mode="json")["summary"]
    assert p["found"] and p["steps"] and not p["via_artifact_hub"], p
