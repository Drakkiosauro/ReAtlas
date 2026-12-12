"""Unicode-safe YARA I/O helpers (Block 13, A1).

`yara-python` on Windows opens files with the ANSI `fopen`, so any path containing characters outside the
active code page (e.g. `ç`, `ã`) fails with `could not open file`. These helpers make sure YARA **never**
receives a filesystem path for scanning:

* `yara_match_path()` reads the bytes (bounded by `max_bytes`) and calls `rules.match(data=...)`. Files larger
  than the cap are staged as a read-only ASCII-named copy in a temporary directory and scanned there.
* `yara_compile_paths()` compiles rule files from non-ASCII locations by reading their sources (or staging the
  rule directory to an ASCII temp folder when the source uses `include` directives).
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_MAX_IN_MEMORY_BYTES = 256 * 1024 * 1024


def _is_ascii(text: str) -> bool:
    try:
        text.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def yara_match_path(
    rules: Any,
    path: str | Path,
    *,
    timeout: int = 60,
    max_bytes: int = DEFAULT_MAX_IN_MEMORY_BYTES,
) -> list[Any]:
    """Scan `path` with compiled `rules` without ever handing the path to libyara."""
    p = Path(path)
    size = p.stat().st_size
    if size <= max_bytes:
        with open(p, "rb") as fh:
            data = fh.read()
        return list(rules.match(data=data, timeout=timeout))

    # Very large file: stage an ASCII-named read-only copy (libyara memory-maps it).
    tmp_dir = Path(tempfile.mkdtemp(prefix="reatlas_yara_"))
    staged = tmp_dir / "sample.bin"
    try:
        shutil.copyfile(p, staged)
        try:
            os.chmod(staged, 0o444)
        except OSError:
            pass
        staged_str = str(staged)
        if not _is_ascii(staged_str):
            # %TEMP% itself is non-ASCII: fall back to bounded in-memory scanning of the head.
            with open(p, "rb") as fh:
                data = fh.read(max_bytes)
            return list(rules.match(data=data, timeout=timeout))
        return list(rules.match(staged_str, timeout=timeout))
    finally:
        try:
            os.chmod(staged, 0o666)
        except OSError:
            pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def yara_compile_paths(filepath: str | Path | None = None, filepaths: dict[str, str] | None = None) -> Any:
    """Compile YARA rules from file(s) even when they live under a non-ASCII directory."""
    import yara

    if filepath is not None:
        fp = str(filepath)
        if _is_ascii(fp):
            return yara.compile(filepath=fp)
        src = Path(fp).read_text(encoding="utf-8", errors="replace")
        if "include" not in src:
            return yara.compile(source=src)
        return _compile_staged({"default": fp})

    mapping = dict(filepaths or {})
    if all(_is_ascii(v) for v in mapping.values()):
        return yara.compile(filepaths=mapping)
    sources: dict[str, str] = {}
    needs_stage = False
    for ns, fp in mapping.items():
        src = Path(fp).read_text(encoding="utf-8", errors="replace")
        if "include" in src:
            needs_stage = True
            break
        sources[ns] = src
    if not needs_stage:
        return yara.compile(sources=sources)
    return _compile_staged(mapping)


def _compile_staged(mapping: dict[str, str]) -> Any:
    """Copy each rule file's parent directory to an ASCII temp folder so relative `include`s keep working."""
    import yara

    tmp_root = Path(tempfile.mkdtemp(prefix="reatlas_yrules_"))
    try:
        staged: dict[str, str] = {}
        copied: dict[str, Path] = {}
        for idx, (ns, fp) in enumerate(mapping.items()):
            src_path = Path(fp)
            parent_key = str(src_path.parent)
            if parent_key not in copied:
                dest_dir = tmp_root / f"d{len(copied)}"
                shutil.copytree(src_path.parent, dest_dir)
                copied[parent_key] = dest_dir
            staged[ns] = str(copied[parent_key] / src_path.name)
            del idx
        return yara.compile(filepaths=staged)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
