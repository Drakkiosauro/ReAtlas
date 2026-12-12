"""Tests for Pydantic v2 schemas, epistemic invariants, security guards, and SafeSubprocessRunner."""

from __future__ import annotations

import gzip
import os
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from reatlas.core.runner import SafeSubprocessRunner
from reatlas.core.schemas import (
    CompletenessStatus,
    EpistemicKind,
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    Provenance,
    TargetArtifact,
    TargetKind,
    build_facet_index,
)
from reatlas.core.security import (
    FileLimitError,
    PathSecurityError,
    compute_hashes,
    detect_target_kind_quick,
    ensure_within_directory,
    safe_decompress_bytes,
    sanitize_identifier,
    validate_safe_path,
)


def test_finding_rejects_observation_without_evidence_ids() -> None:
    with pytest.raises(ValidationError, match="requires at least one evidence_id"):
        Finding(
            finding_id="fnd_001",
            case_id="case_20261208_12345678",
            epistemic_kind=EpistemicKind.OBSERVATION,
            category="packer",
            title="UPX section detected",
            detail="Found UPX0 section header",
            confidence=0.95,
            evidence_ids=[],
        )


def test_finding_rejects_inference_without_evidence_ids() -> None:
    with pytest.raises(ValidationError, match="requires at least one evidence_id"):
        Finding(
            finding_id="fnd_002",
            case_id="case_20261208_12345678",
            epistemic_kind=EpistemicKind.INFERENCE,
            category="persistence",
            title="Possible persistence",
            detail="Registry Run key string seen",
            confidence=0.6,
            evidence_ids=["   "],
        )


def test_finding_allows_unknown_without_evidence_ids() -> None:
    f = Finding(
        finding_id="fnd_003",
        case_id="case_20261208_12345678",
        epistemic_kind=EpistemicKind.UNKNOWN,
        category="vm_protection",
        title="Virtualized handler logic unresolved statically",
        detail="Requires isolated dynamic observation.",
        severity=FindingSeverity.MEDIUM,
        confidence=0.8,
        status=FindingStatus.OPEN,
        evidence_ids=[],
    )
    assert f.epistemic_kind == EpistemicKind.UNKNOWN
    assert f.evidence_ids == []


def test_persisted_models_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        TargetArtifact(
            path="C:/tmp/a.exe",
            filename="a.exe",
            size_bytes=10,
            md5="0" * 32,
            sha1="0" * 40,
            sha256="0" * 64,
            unexpected_field="boom",  # type: ignore[call-arg]
        )


def test_build_facet_index_counts_all_types() -> None:
    facets = {
        "strings": ["a", "b", "c"],
        "code": "line1\nline2\n",
        "headers": {"arch": "x64", "bits": 64},
    }
    index = {d.name: d for d in build_facet_index(facets)}
    assert index["strings"].item_kind == "list" and index["strings"].total_items == 3
    assert index["code"].item_kind == "text_lines" and index["code"].total_items == 2
    assert index["headers"].item_kind == "object" and index["headers"].total_items == 2


def test_security_guards_path_traversal_and_identifiers(tmp_path: Path) -> None:
    assert sanitize_identifier("case_20261208_abcd1234") == "case_20261208_abcd1234"
    for bad in ("", "../etc/passwd", "a/b", "a\\b", "id\x00bad", "bad space"):
        with pytest.raises(PathSecurityError):
            sanitize_identifier(bad)

    base = tmp_path / "base"
    base.mkdir()
    outside = tmp_path / "escape.txt"
    outside.write_text("x", encoding="utf-8")
    with pytest.raises(PathSecurityError):
        ensure_within_directory(base, outside)

    with pytest.raises(PathSecurityError):
        validate_safe_path(outside, allowed_roots=[base])


def test_security_decompression_bomb_guard() -> None:
    big = b"A" * 50_000
    compressed = gzip.compress(big)
    ok = safe_decompress_bytes(compressed, method="gzip", max_bytes=60_000)
    assert len(ok) == 50_000

    with pytest.raises(FileLimitError):
        safe_decompress_bytes(compressed, method="gzip", max_bytes=1024)


def test_compute_hashes_and_quick_kind(sample_binary: Path, sample_script: Path) -> None:
    hashes = compute_hashes(sample_binary)
    assert len(str(hashes["sha256"])) == 64
    assert hashes["size_bytes"] == sample_binary.stat().st_size
    assert detect_target_kind_quick(sample_binary) == TargetKind.NATIVE_PE
    assert detect_target_kind_quick(sample_script) == TargetKind.SCRIPT


def test_safe_subprocess_runner_separates_streams_and_isolates_java_home(tmp_path: Path) -> None:
    runner = SafeSubprocessRunner(default_timeout_sec=10)
    fake_jdk = tmp_path / "fake_jdk25"
    (fake_jdk / "bin").mkdir(parents=True)

    code = (
        "import os, sys; "
        "sys.stdout.write(os.environ.get('JAVA_HOME', '') + '|' + os.environ.get('PATH', '').split(os.pathsep)[0]); "
        "sys.stderr.write('STDERR_ONLY')"
    )
    res = runner.run([sys.executable, "-c", code], java_home=fake_jdk)
    assert res.returncode == 0
    assert res.timed_out is False
    assert "STDERR_ONLY" not in res.stdout
    assert "STDERR_ONLY" in res.stderr
    java_home_out, first_path_out = res.stdout.split("|", 1)
    assert Path(java_home_out) == fake_jdk
    assert Path(first_path_out) == fake_jdk / "bin"
    # Verify host process env was not mutated
    assert os.environ.get("JAVA_HOME") != str(fake_jdk)


def test_evidence_schema_roundtrip() -> None:
    ev = Evidence(
        evidence_id="ev_triage_0123456789",
        case_id="case_20261208_abcd1234",
        target_sha256="a" * 64,
        completeness=CompletenessStatus.COMPLETE,
        provenance=Provenance(tool_name="triage_binary", engine="lief", engine_version="1.0.0"),
        summary={"arch": "x86_64"},
        facets={"sections": [{"name": ".text", "entropy": 5.5}]},
        facet_index=build_facet_index({"sections": [{"name": ".text", "entropy": 5.5}]}),
    )
    loaded = Evidence.model_validate_json(ev.model_dump_json())
    assert loaded.evidence_id == ev.evidence_id
    assert loaded.facet_index[0].total_items == 1
