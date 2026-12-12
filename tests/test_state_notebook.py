"""Tests for CaseStore, EvidenceStore, InvestigationNotebook, and ArtifactCache."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from reatlas.core.config import ReAtlasConfig
from reatlas.core.schemas import (
    CompletenessStatus,
    EpistemicKind,
    Evidence,
    FindingSeverity,
    FindingStatus,
    Provenance,
)
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore
from reatlas.state.notebook import EvidenceAnchorError, InvestigationNotebook


def test_case_store_atomic_create_reuse_and_list(tmp_config: ReAtlasConfig, sample_binary: Path) -> None:
    store = CaseStore(tmp_config)
    case1, created1 = store.open_or_create_case(sample_binary, name="Sample A")
    assert created1 is True
    assert (store.case_dir(case1.case_id) / "case.json").is_file()
    assert store.index_path.is_file()

    # Re-opening same binary reuses existing Case by SHA-256
    case2, created2 = store.open_or_create_case(sample_binary)
    assert created2 is False
    assert case2.case_id == case1.case_id

    # Force-creating produces a distinct case_id
    case3 = store.create_case(sample_binary, name="Second Opinion", force_new=True)
    assert case3.case_id != case1.case_id

    listed = store.list_cases()
    assert len(listed) == 2


def test_evidence_and_notebook_anti_hallucination_flow(tmp_config: ReAtlasConfig, sample_binary: Path) -> None:
    case_store = CaseStore(tmp_config)
    ev_store = EvidenceStore(case_store)
    notebook = InvestigationNotebook(case_store, ev_store)

    case, _ = case_store.open_or_create_case(sample_binary)

    # 1. Attempting to add an OBSERVATION with a hallucinated evidence_id MUST fail
    with pytest.raises(EvidenceAnchorError):
        notebook.add_finding(
            case.case_id,
            epistemic_kind=EpistemicKind.OBSERVATION,
            category="triage",
            title="Fake anchor",
            detail="Should be rejected",
            confidence=0.9,
            evidence_ids=["ev_hallucinated_999"],
        )

    # 2. Attempting to add an OBSERVATION with NO evidence_ids MUST fail via Pydantic
    with pytest.raises(ValidationError):
        notebook.add_finding(
            case.case_id,
            epistemic_kind=EpistemicKind.OBSERVATION,
            category="triage",
            title="Missing anchor",
            detail="Should be rejected",
            confidence=0.9,
            evidence_ids=[],
        )

    # 3. Persist real Evidence and link Observation + Inference + Unknown
    ev = Evidence(
        evidence_id=ev_store.generate_evidence_id("triage_binary", case.target.sha256),
        case_id=case.case_id,
        target_sha256=case.target.sha256,
        completeness=CompletenessStatus.COMPLETE,
        provenance=Provenance(tool_name="triage_binary", engine="lief", engine_version="1.0.0"),
        summary={"sections": 2},
        facets={"sections": [{"name": ".text"}, {"name": ".rdata"}]},
    )
    ev_store.save_evidence(ev)
    assert ev_store.get_evidence(ev.evidence_id, case_id=case.case_id) is not None

    f_obs = notebook.add_finding(
        case.case_id,
        epistemic_kind="observation",
        category="structure",
        title="PE header validated",
        detail="Observed standard MZ/PE signature.",
        severity=FindingSeverity.INFO,
        confidence=1.0,
        status=FindingStatus.CONFIRMED,
        evidence_ids=[ev.evidence_id],
        locations=["0x0"],
    )
    assert f_obs.finding_id == "fnd_001"

    f_unk = notebook.add_finding(
        case.case_id,
        epistemic_kind="unknown",
        category="coverage",
        title="Dynamic behavior unexamined",
        detail="Static analysis only; runtime imports not observed.",
        confidence=0.8,
        evidence_ids=[],
    )
    assert f_unk.finding_id == "fnd_002"

    # Update finding status & add note/question
    updated = notebook.update_finding(case.case_id, f_obs.finding_id, mitre_attack=["T1027"])
    assert updated.mitre_attack == ["T1027"]
    notebook.add_note(case.case_id, "Phase 1 triage complete.")
    notebook.add_question(case.case_id, "Are there dynamically resolved imports?")

    md_report = notebook.render_report(case.case_id, report_format="markdown")
    assert isinstance(md_report, str)
    assert ev.evidence_id in md_report
    assert "Residual Unknowns" in md_report
    assert "T1027" in md_report
    assert notebook.notebook_md_path(case.case_id).is_file()

    json_report = notebook.render_report(case.case_id, report_format="json")
    assert isinstance(json_report, dict)
    assert len(json_report["observations"]) == 1
    assert len(json_report["residual_unknowns"]) == 1


def test_artifact_cache_roundtrip_and_invalidation(tmp_config: ReAtlasConfig) -> None:
    cache = ArtifactCache(tmp_config)
    sha = "b" * 64
    assert cache.get(sha256=sha, tool_name="triage_binary", engine="lief", engine_version="1.0.0") is None

    cache.set({"ok": True, "sections": 4}, sha256=sha, tool_name="triage_binary", engine="lief", engine_version="1.0.0")
    hit = cache.get(sha256=sha, tool_name="triage_binary", engine="lief", engine_version="1.0.0")
    assert hit == {"ok": True, "sections": 4}

    # Different engine version misses cache
    assert cache.get(sha256=sha, tool_name="triage_binary", engine="lief", engine_version="2.0.0") is None

    removed = cache.invalidate_target(sha)
    assert removed == 1
    assert cache.get(sha256=sha, tool_name="triage_binary", engine="lief", engine_version="1.0.0") is None
