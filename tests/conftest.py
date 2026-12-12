"""Shared pytest fixtures for ReAtlas unit and contract tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.tools import ReAtlasServices


@pytest.fixture()
def tmp_config(tmp_path: Path) -> ReAtlasConfig:
    """Provide an isolated ReAtlasConfig backed by a temporary home directory."""
    real_tools = Path(__file__).resolve().parents[2] / "tools"
    cfg = ReAtlasConfig(
        home_dir=tmp_path / "reatlas_home",
        tools_dir=real_tools,
        soft_limit_chars=8000,
        hard_limit_bytes=32768,
    )
    cfg.ensure_dirs()
    return cfg


@pytest.fixture()
def services(tmp_config: ReAtlasConfig) -> ReAtlasServices:
    return ReAtlasServices(tmp_config)


@pytest.fixture()
def sample_binary(tmp_path: Path) -> Path:
    """Create a tiny benign synthetic PE-header file for non-destructive intake tests."""
    sample = tmp_path / "benign_sample.exe"
    # Minimal MZ stub header (benign synthetic bytes)
    payload = b"MZ" + b"\x90" * 58 + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + b"\x00" * 256
    sample.write_bytes(payload)
    return sample


@pytest.fixture()
def sample_script(tmp_path: Path) -> Path:
    """Create a benign test script file for script target detection tests."""
    script = tmp_path / "benign_check.ps1"
    script.write_text("Write-Output 'Hello ReAtlas'\n", encoding="utf-8")
    return script
