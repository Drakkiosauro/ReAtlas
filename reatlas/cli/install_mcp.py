"""Plug-and-play MCP client configuration generator and safe JSON merger (`reatlas install-mcp`).

Supports: `claude`, `cursor`, `vscode`, `antigravity`, `generic`.
- Auto-detects the active `.venv` `reatlas-mcp` console script (falling back to `python -m reatlas.mcp_server.server`)
  and the workspace `tools/` directory (`REATLAS_TOOLS_DIR`).
- Defaults to non-destructive dry-run preview.
- When applying to a target JSON file, creates a `.bak` backup (when the file already exists) and merges
  the `"reatlas"` entry atomically without overwriting other configured MCP servers.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from reatlas.core.config import ReAtlasConfig, get_config

SUPPORTED_CLIENTS = ("claude", "cursor", "vscode", "antigravity", "generic")


def resolve_client_config_path(
    client: str,
    *,
    output_override: str | Path | None = None,
    system: str | None = None,
    home_dir: Path | None = None,
    appdata_dir: Path | None = None,
) -> tuple[Path, str]:
    """Return `(config_path, root_servers_key)` for the selected MCP client."""
    clean = (client or "generic").strip().lower()
    if clean not in SUPPORTED_CLIENTS:
        raise ValueError(
            f"Unsupported MCP client '{client}'. Valid clients: {', '.join(SUPPORTED_CLIENTS)}."
        )

    root_key = "servers" if clean == "vscode" else "mcpServers"
    if output_override is not None:
        return Path(output_override).expanduser().resolve(), root_key

    sys_name = (system or platform.system()).lower()
    home = (home_dir or Path.home()).expanduser()
    appdata = appdata_dir or (
        Path(os.environ["APPDATA"]) if os.environ.get("APPDATA") else home / "AppData" / "Roaming"
    )

    if clean == "claude":
        if sys_name == "windows":
            return appdata / "Claude" / "claude_desktop_config.json", root_key
        if sys_name == "darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json", root_key
        return home / ".config" / "Claude" / "claude_desktop_config.json", root_key

    if clean == "cursor":
        return home / ".cursor" / "mcp.json", root_key

    if clean == "vscode":
        if sys_name == "windows":
            return appdata / "Code" / "User" / "mcp.json", root_key
        if sys_name == "darwin":
            return home / "Library" / "Application Support" / "Code" / "User" / "mcp.json", root_key
        return home / ".config" / "Code" / "User" / "mcp.json", root_key

    if clean == "antigravity":
        return home / ".gemini" / "antigravity" / "mcp_config.json", root_key

    # generic: local .mcp.json in current working directory
    return Path.cwd() / ".mcp.json", root_key


def detect_mcp_launch_spec(
    *,
    config: ReAtlasConfig | None = None,
    python_executable: Path | None = None,
    client: str = "generic",
) -> dict[str, Any]:
    """Detect exact `.venv` executable (`reatlas-mcp` or `python -m ...`) and `tools/` env vars."""
    cfg = config or get_config()
    py_exe = (python_executable or Path(sys.executable)).resolve()
    scripts_dir = py_exe.parent

    exe_candidates = [
        scripts_dir / "reatlas-mcp.exe",
        scripts_dir / "reatlas-mcp",
    ]
    mcp_script = next((p for p in exe_candidates if p.is_file()), None)

    if mcp_script is not None:
        command = str(mcp_script)
        args = ["--stdio"]
        launch_mode = "console_script"
    else:
        command = str(py_exe)
        args = ["-m", "reatlas.mcp_server.server", "--stdio"]
        launch_mode = "python_module"

    env: dict[str, str] = {"PYTHONIOENCODING": "utf-8"}
    if cfg.tools_dir.is_dir():
        env["REATLAS_TOOLS_DIR"] = str(cfg.tools_dir.resolve())
    if os.environ.get("REATLAS_HOME", "").strip():
        env["REATLAS_HOME"] = str(cfg.home_dir.resolve())

    entry: dict[str, Any] = {
        "command": command,
        "args": args,
        "env": env,
    }
    if (client or "").strip().lower() == "vscode":
        entry = {"type": "stdio", **entry}

    return {
        "launch_mode": launch_mode,
        "python_executable": str(py_exe),
        "tools_dir": str(cfg.tools_dir.resolve()) if cfg.tools_dir.is_dir() else None,
        "entry": entry,
    }


def merge_mcp_config(
    existing: dict[str, Any] | None,
    *,
    root_key: str,
    server_name: str,
    server_entry: dict[str, Any],
) -> dict[str, Any]:
    """Safely merge `server_name` into `existing[root_key]` preserving all other keys & MCP servers."""
    base: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
    existing_servers = base.get(root_key)
    if existing_servers is None:
        merged_servers: dict[str, Any] = {}
    elif isinstance(existing_servers, dict):
        merged_servers = dict(existing_servers)
    else:
        raise ValueError(
            f"Existing config key '{root_key}' is {type(existing_servers).__name__}, expected JSON object."
        )
    merged_servers[server_name] = server_entry
    base[root_key] = merged_servers
    return base


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def install_mcp_config(
    *,
    client: str = "generic",
    apply: bool = False,
    output_override: str | Path | None = None,
    server_name: str = "reatlas",
    config: ReAtlasConfig | None = None,
    python_executable: Path | None = None,
) -> dict[str, Any]:
    """Generate (dry-run) or safely merge + backup (apply) the ReAtlas MCP client entry."""
    clean_client = (client or "generic").strip().lower()
    clean_name = (server_name or "reatlas").strip()
    if not clean_name:
        raise ValueError("server_name cannot be empty.")

    target_path, root_key = resolve_client_config_path(clean_client, output_override=output_override)
    spec = detect_mcp_launch_spec(config=config, python_executable=python_executable, client=clean_client)
    snippet = {root_key: {clean_name: spec["entry"]}}

    existing_obj: dict[str, Any] | None = None
    existing_servers: list[str] = []
    file_existed = target_path.is_file()
    if file_existed:
        raw_text = target_path.read_text(encoding="utf-8-sig").strip()
        if raw_text:
            try:
                parsed = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Target MCP config '{target_path}' contains invalid JSON (line {exc.lineno}): {exc.msg}"
                ) from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"Target MCP config '{target_path}' must have a top-level JSON object.")
            existing_obj = parsed
            srv_block = parsed.get(root_key)
            if isinstance(srv_block, dict):
                existing_servers = sorted(str(k) for k in srv_block.keys())

    merged = merge_mcp_config(
        existing_obj,
        root_key=root_key,
        server_name=clean_name,
        server_entry=spec["entry"],
    )

    backup_path: str | None = None
    applied = False
    if apply:
        if file_existed:
            bak = target_path.with_name(f"{target_path.name}.bak")
            shutil.copy2(target_path, bak)
            backup_path = str(bak)
        _atomic_write_json(target_path, merged)
        applied = True

    preserved_servers = [s for s in existing_servers if s != clean_name]
    return {
        "client": clean_client,
        "server_name": clean_name,
        "root_key": root_key,
        "target_path": str(target_path),
        "mode": "applied" if applied else "dry_run",
        "applied": applied,
        "file_existed": file_existed,
        "backup_path": backup_path,
        "preserved_servers": preserved_servers,
        "launch_mode": spec["launch_mode"],
        "tools_dir": spec["tools_dir"],
        "snippet": snippet,
    }
