"""Tests for CapabilityRegistry real discovery and graceful degradation."""

from __future__ import annotations

from pathlib import Path

from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig


def test_capability_registry_detects_installed_windows_engines(tmp_config: ReAtlasConfig) -> None:
    registry = CapabilityRegistry(tmp_config)
    report = registry.probe(refresh=True)

    # All core Python libraries and installed heavy engines should be detected
    for expected in (
        "lief",
        "pefile",
        "yara",
        "capstone",
        "r2pipe",
        "flare_capa",
        "flare_floss",
        "dnfile",
        "mcp",
        "diec",
        "radare2",
        "rabin2",
        "jdk25",
        "ghidra",
        "jadx",
        "ilspycmd",
        "capa_cli",
        "floss_cli",
        "capa_rules",
        "capa_sigs",
    ):
        assert expected in report.engines, f"Missing engine key '{expected}'"
        assert report.engines[expected].available is True, (
            f"Expected '{expected}' available, got error={report.engines[expected].error}"
        )

    # None of the 9 domains should be degraded on this fully provisioned machine
    degraded = [c.domain for c in report.fallback_chains if c.degraded]
    assert degraded == [], f"Unexpected degraded domains: {degraded}"


def test_capability_registry_degrades_gracefully_without_tools_dir(tmp_path: Path, monkeypatch) -> None:
    # Hide PATH-resolved external tools and point tools_dir at an empty directory
    monkeypatch.setattr("shutil.which", lambda _name: None)
    empty_tools = tmp_path / "empty_tools"
    empty_tools.mkdir()
    cfg = ReAtlasConfig(home_dir=tmp_path / "home", tools_dir=empty_tools)
    registry = CapabilityRegistry(cfg)
    report = registry.probe(refresh=True)

    # Even with missing diec/ghidra/radare2/capa-rules, registry never crashes and computes fallbacks
    assert report.engines["diec"].available is False
    assert report.engines["ghidra"].available is False
    chains = {c.domain: c for c in report.fallback_chains}
    assert chains["protections"].degraded is True
    assert chains["protections"].active_engine != "unavailable"
    assert chains["native_code"].degraded is True
    assert chains["native_code"].active_engine == "capstone"
    assert chains["capabilities"].degraded is True
    assert chains["obfuscated_script"].degraded is False
