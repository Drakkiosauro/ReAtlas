"""Unit tests for `reatlas install-mcp` config generator, client path resolution, and safe JSON merging."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.cli.install_mcp import (
    SUPPORTED_CLIENTS,
    detect_mcp_launch_spec,
    install_mcp_config,
    merge_mcp_config,
    resolve_client_config_path,
)
from reatlas.core.config import ReAtlasConfig


def test_resolve_client_config_paths_for_all_supported_clients(tmp_path: Path) -> None:
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"

    p_claude, k_claude = resolve_client_config_path("claude", system="Windows", home_dir=home, appdata_dir=appdata)
    assert k_claude == "mcpServers"
    assert p_claude == appdata / "Claude" / "claude_desktop_config.json"

    p_cursor, k_cursor = resolve_client_config_path("cursor", system="Windows", home_dir=home, appdata_dir=appdata)
    assert k_cursor == "mcpServers"
    assert p_cursor == home / ".cursor" / "mcp.json"

    p_vscode, k_vscode = resolve_client_config_path("vscode", system="Windows", home_dir=home, appdata_dir=appdata)
    assert k_vscode == "servers"
    assert p_vscode == appdata / "Code" / "User" / "mcp.json"

    p_agy, k_agy = resolve_client_config_path("antigravity", system="Windows", home_dir=home, appdata_dir=appdata)
    assert k_agy == "mcpServers"
    assert p_agy == home / ".gemini" / "antigravity" / "mcp_config.json"

    p_gen, k_gen = resolve_client_config_path("generic", system="Linux", home_dir=home, appdata_dir=appdata)
    assert k_gen == "mcpServers"
    assert p_gen.name == ".mcp.json"

    with pytest.raises(ValueError, match="Unsupported MCP client"):
        resolve_client_config_path("unknown_client")


def test_detect_mcp_launch_spec_finds_venv_script_and_tools_dir(tmp_path: Path) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    cfg = ReAtlasConfig(home_dir=tmp_path / "home", tools_dir=tools_dir)

    spec = detect_mcp_launch_spec(config=cfg, client="antigravity")
    assert spec["launch_mode"] in ("console_script", "python_module")
    assert "--stdio" in spec["entry"]["args"]
    assert spec["entry"]["env"]["REATLAS_TOOLS_DIR"] == str(tools_dir.resolve())
    assert "type" not in spec["entry"]

    # VS Code entry includes `"type": "stdio"`
    spec_vsc = detect_mcp_launch_spec(config=cfg, client="vscode")
    assert spec_vsc["entry"]["type"] == "stdio"

    # Fallback to `python -m reatlas.mcp_server.server --stdio` when console script is absent
    fake_bin = tmp_path / "fake_venv" / "python.exe"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.write_bytes(b"")
    spec_mod = detect_mcp_launch_spec(config=cfg, python_executable=fake_bin, client="generic")
    assert spec_mod["launch_mode"] == "python_module"
    assert spec_mod["entry"]["command"] == str(fake_bin.resolve())
    assert spec_mod["entry"]["args"] == ["-m", "reatlas.mcp_server.server", "--stdio"]


def test_install_mcp_dry_run_does_not_touch_files(tmp_path: Path) -> None:
    target = tmp_path / "client_mcp.json"
    res = install_mcp_config(client="generic", apply=False, output_override=target)
    assert res["applied"] is False
    assert res["mode"] == "dry_run"
    assert not target.exists()
    assert "reatlas" in res["snippet"]["mcpServers"]


def test_install_mcp_apply_creates_bak_and_preserves_other_servers(tmp_path: Path) -> None:
    target = tmp_path / "mcp_config.json"
    original = {
        "theme": "dark",
        "mcpServers": {
            "existing-github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
            "existing-sqlite": {"command": "uvx", "args": ["mcp-server-sqlite"]},
        },
    }
    target.write_text(json.dumps(original, indent=2), encoding="utf-8")

    res = install_mcp_config(client="antigravity", apply=True, output_override=target)
    assert res["applied"] is True
    assert res["file_existed"] is True
    assert res["backup_path"] == str(tmp_path / "mcp_config.json.bak")
    assert set(res["preserved_servers"]) == {"existing-github", "existing-sqlite"}

    # Verify .bak matches original untouched content
    bak_data = json.loads((tmp_path / "mcp_config.json.bak").read_text(encoding="utf-8"))
    assert bak_data == original

    # Verify merged JSON retains top-level keys, other MCP servers, AND adds reatlas
    merged = json.loads(target.read_text(encoding="utf-8"))
    assert merged["theme"] == "dark"
    assert merged["mcpServers"]["existing-github"] == original["mcpServers"]["existing-github"]
    assert merged["mcpServers"]["existing-sqlite"] == original["mcpServers"]["existing-sqlite"]
    assert "reatlas" in merged["mcpServers"]
    assert "--stdio" in merged["mcpServers"]["reatlas"]["args"]


def test_install_mcp_rejects_corrupted_json_without_overwriting(tmp_path: Path) -> None:
    target = tmp_path / "broken.json"
    target.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        install_mcp_config(client="generic", apply=True, output_override=target)
    assert target.read_text(encoding="utf-8") == "{not valid json"


def test_merge_mcp_config_rejects_non_object_servers_key() -> None:
    with pytest.raises(ValueError, match="expected JSON object"):
        merge_mcp_config({"mcpServers": ["bad"]}, root_key="mcpServers", server_name="reatlas", server_entry={})


def test_cli_install_mcp_dry_run_and_output_merge(tmp_path: Path) -> None:
    runner = CliRunner()

    # 1. Dry-run for every supported client
    for client in SUPPORTED_CLIENTS:
        res = runner.invoke(cli_app, ["install-mcp", "--client", client, "--dry-run", "--json"])
        assert res.exit_code == 0, res.output
        payload = json.loads(res.output)
        assert payload["ok"] is True
        assert payload["summary"]["applied"] is False
        assert payload["summary"]["client"] == client

    # 2. Apply via `--output` into an existing VS Code config preserves other servers
    vsc_file = tmp_path / "mcp.json"
    vsc_file.write_text(json.dumps({"servers": {"other": {"type": "stdio", "command": "echo"}}}), encoding="utf-8")
    res_apply = runner.invoke(cli_app, ["install-mcp", "--client", "vscode", "--output", str(vsc_file), "--json"])
    assert res_apply.exit_code == 0, res_apply.output
    data = json.loads(res_apply.output)
    assert data["ok"] is True
    assert data["summary"]["applied"] is True
    assert (tmp_path / "mcp.json.bak").is_file()

    merged = json.loads(vsc_file.read_text(encoding="utf-8"))
    assert "other" in merged["servers"]
    assert merged["servers"]["reatlas"]["type"] == "stdio"
