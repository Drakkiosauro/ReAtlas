"""Bloco 13 — Parte A regressions (A1–A5) on exotic Unicode paths, with tmp home and with the default home."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from reatlas.analyzers.readability import readability_score
from reatlas.core.config import ReAtlasConfig
from reatlas.core.lief_io import LiefParseError, lief_parse_bytes
from reatlas.core.synthetic_pe import build_synthetic_pe64
from reatlas.mcp_server.tools import ReAtlasServices

CHOICE = Path(r"C:\Windows\System32\choice.exe")
pytestmark = pytest.mark.skipif(not CHOICE.is_file(), reason="Windows System32 choice.exe required")


def _exotic_copy(root: Path) -> Path:
    d = root / "pasta çã (1)"
    d.mkdir(parents=True, exist_ok=True)
    dst = d / "arquivo ç (2).exe"
    shutil.copyfile(CHOICE, dst)
    return dst


@pytest.fixture()
def exotic_services(tmp_path: Path) -> ReAtlasServices:
    real_tools = Path(__file__).resolve().parents[2] / "tools"
    cfg = ReAtlasConfig(home_dir=tmp_path / "home çã espaço", tools_dir=real_tools, soft_limit_chars=8000, hard_limit_bytes=32768)
    cfg.ensure_dirs()
    return ReAtlasServices(cfg)


def _no_open_failure(env: dict) -> None:
    blob = repr(env.get("limitations")) + repr(env.get("error"))
    assert "could not open file" not in blob.lower(), blob


def test_a1_yara_all_tools_on_unicode_path(exotic_services: ReAtlasServices, tmp_path: Path) -> None:
    s = exotic_services
    target = _exotic_copy(tmp_path)
    tri = s.triage_binary(target_path=str(target)).model_dump(mode="json")
    assert tri["ok"]
    cid = tri["case_id"]
    for env in (
        s.scan_yara(case_id=cid).model_dump(mode="json"),
        s.detect_protections(case_id=cid).model_dump(mode="json"),
        s.hunt_directory(directory=str(target.parent)).model_dump(mode="json"),
        s.notebook_record(case_id=cid, action="generate_yara").model_dump(mode="json"),
    ):
        assert env["ok"], env.get("error")
        _no_open_failure(env)
    other = target.parent / "segunda cópia ç.exe"
    other.write_bytes(target.read_bytes() + b"\x00" * 64)
    diff = s.diff_binaries(path_a=str(target), path_b=str(other), skip_capa=True, include_full_diff=False).model_dump(mode="json")
    assert diff["ok"], diff.get("error")
    _no_open_failure(diff)


def test_a1_a2_default_home_unicode_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Rule 8: default configuration (~/.reatlas, no REATLAS_HOME) on a path with ç/ã/spaces/parentheses."""
    monkeypatch.delenv("REATLAS_HOME", raising=False)
    from reatlas.core import config as cfg_mod

    monkeypatch.setattr(cfg_mod, "_DEFAULT_CONFIG", None)  # earlier tests may have cached a tmp home
    s = ReAtlasServices()
    assert s.config.home_dir == Path.home() / ".reatlas"
    target = _exotic_copy(tmp_path)
    tri = s.triage_binary(target_path=str(target)).model_dump(mode="json")
    assert tri["ok"]
    assert tri["summary"]["provenance"]["engine"] == "lief", tri["summary"]["provenance"]
    assert tri["completeness"] == "complete"
    y = s.scan_yara(case_id=tri["case_id"]).model_dump(mode="json")
    assert y["ok"]
    _no_open_failure(y)


def test_a2_lief_failure_reason_is_explicit() -> None:
    with pytest.raises(LiefParseError) as exc:
        lief_parse_bytes(b"\x00" * 300, label="junk.bin")
    assert "junk.bin" in str(exc.value)


def test_a2_triage_reports_lief_exception(exotic_services: ReAtlasServices, tmp_path: Path) -> None:
    bad = tmp_path / "corrompido ç.exe"
    bad.write_bytes(b"MZ" + b"\x00" * 58 + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + b"\xff" * 300)
    env = exotic_services.triage_binary(target_path=str(bad)).model_dump(mode="json")
    prov = (env.get("summary") or {}).get("provenance") or {}
    if prov.get("engine") != "lief":
        assert "LIEF failed (" in str(prov.get("fallback_reason")), prov


def test_a3_report_aggregates_attack_from_evidence(exotic_services: ReAtlasServices, tmp_path: Path) -> None:
    s = exotic_services
    pe = build_synthetic_pe64(
        tmp_path / "attack ç.exe",
        custom_imports={"CRYPT32.dll": ["CryptUnprotectData"], "SHELL32.dll": ["ShellExecuteW"], "KERNEL32.dll": ["GetProcAddress", "LoadLibraryA"]},
    )
    cid = s.triage_binary(target_path=str(pe)).model_dump(mode="json")["case_id"]
    cap = s.analyze_capabilities(case_id=cid).model_dump(mode="json")
    assert cap["ok"]
    from reatlas.state.attack_agg import aggregate_attack

    case = s.case_store.get_case(cid)
    evs = [s.evidence_store.get_evidence(e, case_id=cid) for e in case.evidence_ids]
    rows = aggregate_attack([], [e for e in evs if e is not None])
    rep = s.notebook_record(case_id=cid, action="render_report", report_format="markdown").model_dump(mode="json")
    assert rep["ok"]
    text = Path(rep["summary"]["report_path"]).read_text(encoding="utf-8") if rep["summary"].get("report_path") else str(rep)
    if rows:
        assert "No ATT&CK techniques mapped yet" not in text
        assert rows[0]["id"] in text and "from_evidence" in text
    else:
        assert "_No ATT&CK techniques mapped in retained evidence or findings._" in text


def test_a4_case_id_plus_target_path_keeps_identity(exotic_services: ReAtlasServices, tmp_path: Path) -> None:
    s = exotic_services
    original = _exotic_copy(tmp_path)
    cid = s.triage_binary(target_path=str(original)).model_dump(mode="json")["case_id"]
    staging = tmp_path / "staging"
    staging.mkdir()
    alt = staging / "sample.bin"
    shutil.copyfile(original, alt)
    env = s.triage_binary(case_id=cid, target_path=str(alt)).model_dump(mode="json")
    assert env["ok"] and env["case_id"] == cid
    case = s.case_store.get_case(cid)
    assert case.target.filename == "arquivo ç (2).exe"
    assert Path(case.canonical_target_path) == original
    assert any(Path(a["path"]) == alt for a in case.target.alternate_paths)
    rep = s.notebook_record(case_id=cid, action="render_report", report_format="markdown").model_dump(mode="json")
    text = Path(rep["summary"]["report_path"]).read_text(encoding="utf-8") if rep["summary"].get("report_path") else str(rep)
    assert "arquivo ç (2).exe" in text and "Alternate Paths" in text


@pytest.mark.parametrize("token", ["NdlYWAMA", "rVCRYYri", "9yDWTAET", "qZx8Kp2Lw"])
def test_a5_random_tokens_are_low_confidence(token: str) -> None:
    score, _ = readability_score(token)
    assert score < 0.6, (token, score)


@pytest.mark.parametrize(
    "text", ["CryptUnprotectData", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "configuração inválida", "Invalid parameter", "KERNEL32.dll"]
)
def test_a5_readable_strings_pass(text: str) -> None:
    score, _ = readability_score(text)
    assert score >= 0.6, (text, score)


def test_a5_noise_goes_to_low_confidence_facet(exotic_services: ReAtlasServices, tmp_path: Path) -> None:
    import random

    rnd = random.Random(1)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    noise = b"\x00".join("".join(rnd.choice(alphabet) for _ in range(9)).encode() for _ in range(120))
    pe = build_synthetic_pe64(tmp_path / "ruído ç.exe", extra_section_data=noise + b"\x00Hello configuration loaded\x00")
    env = exotic_services.extract_strings_iocs(target_path=str(pe), use_floss=False).model_dump(mode="json")
    assert env["ok"]
    assert env["summary"]["low_confidence_count"] >= 80
    names = {f["name"] for f in env["facets_available"]}
    assert "low_confidence_strings" in names
