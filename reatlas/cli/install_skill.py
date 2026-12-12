"""Safe installer for the official ReAtlas Agent Skill (`skills/reatlas/SKILL.md`).

Supports targets: `antigravity`, `claude`, `cursor`, `agents`, `custom`.
- Defaults to non-destructive `--dry-run` preview.
- On `--apply` (or explicit `--output` without `--dry-run`), creates a `.bak` backup if `SKILL.md`
  already exists and writes the bundled `SKILL.md` atomically.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

SUPPORTED_SKILL_TARGETS = ("antigravity", "claude", "cursor", "agents", "custom")


def find_bundled_skill_path() -> Path:
    """Locate the official `skills/reatlas/SKILL.md` from repo root or installed package bundle."""
    pkg_root = Path(__file__).resolve().parents[1]  # .../reatlas/reatlas
    repo_root = pkg_root.parent  # .../reatlas
    candidates = [
        repo_root / "skills" / "reatlas" / "SKILL.md",
        pkg_root / "skills_bundle" / "reatlas" / "SKILL.md",
        pkg_root / "skills" / "reatlas" / "SKILL.md",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError(
        "Official ReAtlas SKILL.md not found in expected locations: "
        + ", ".join(str(c) for c in candidates)
    )


def resolve_skill_install_path(
    target: str,
    *,
    output_override: str | Path | None = None,
    home_dir: Path | None = None,
) -> Path:
    """Return the exact destination `SKILL.md` file path for a supported Agent Skills host."""
    clean = (target or "agents").strip().lower()
    if clean not in SUPPORTED_SKILL_TARGETS:
        raise ValueError(
            f"Unsupported skill target '{target}'. Valid targets: {', '.join(SUPPORTED_SKILL_TARGETS)}."
        )

    if output_override is not None and str(output_override).strip():
        out = Path(output_override).expanduser().resolve()
        if out.name.lower() == "skill.md":
            return out
        if out.name.lower() == "reatlas":
            return out / "SKILL.md"
        return out / "reatlas" / "SKILL.md"

    if clean == "custom":
        raise ValueError("target='custom' requires `--output <directory_or_SKILL.md_path>`.")

    home = (home_dir or Path.home()).expanduser()
    if clean == "antigravity":
        return home / ".gemini" / "config" / "skills" / "reatlas" / "SKILL.md"
    if clean == "claude":
        return home / ".claude" / "skills" / "reatlas" / "SKILL.md"
    if clean == "cursor":
        return home / ".cursor" / "skills" / "reatlas" / "SKILL.md"
    # Universal cross-agent path (`agents`: Codex, Antigravity, OpenCode, etc.)
    return home / ".agents" / "skills" / "reatlas" / "SKILL.md"


def _parse_frontmatter(text: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return meta
    for line in lines[1:30]:
        if line.strip() == "---":
            break
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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


def install_skill_package(
    *,
    target: str = "agents",
    apply: bool = False,
    output_override: str | Path | None = None,
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Preview (`dry_run`) or safely install (`apply`) the official ReAtlas `SKILL.md`."""
    clean_target = (target or "agents").strip().lower()
    src_path = find_bundled_skill_path()
    dest_path = resolve_skill_install_path(
        clean_target,
        output_override=output_override,
        home_dir=home_dir,
    )

    content = src_path.read_text(encoding="utf-8")
    meta = _parse_frontmatter(content)
    existed = dest_path.is_file()
    backup_path: str | None = None
    applied = False

    if apply:
        if existed:
            bak = dest_path.with_name(f"{dest_path.name}.bak")
            shutil.copy2(dest_path, bak)
            backup_path = str(bak)
        _atomic_write_text(dest_path, content)
        applied = True

    return {
        "target": clean_target,
        "skill_name": meta.get("name", "reatlas"),
        "skill_description": meta.get("description", ""),
        "source_path": str(src_path),
        "destination_path": str(dest_path),
        "size_bytes": len(content.encode("utf-8")),
        "mode": "applied" if applied else "dry_run",
        "applied": applied,
        "file_existed": existed,
        "backup_path": backup_path,
    }
