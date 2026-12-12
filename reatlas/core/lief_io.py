"""Unicode-safe LIEF parsing helpers (Block 13, A2).

Observed with LIEF 1.0.0 on Windows: `lief.parse("C:/.../correçao .../x.exe")` silently returns `None` because the
path is opened with the ANSI code page. Parsing the in-memory bytes (`lief.parse(bytes)`) works for the same file.
Every caller must therefore parse from bytes and, when LIEF still returns `None`, surface an explicit reason
instead of degrading silently.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


class LiefParseError(RuntimeError):
    """LIEF could not produce a Binary object; message carries the concrete reason."""


def lief_parse_bytes(data: bytes, *, label: str = "<memory>") -> Any:
    """Parse raw bytes with LIEF, raising `LiefParseError` with a concrete reason instead of returning `None`."""
    import lief

    try:
        lief.logging.disable()
    except Exception:
        pass
    if not data:
        raise LiefParseError(f"empty input for '{label}'")
    try:
        binary = lief.parse(data)
    except Exception as exc:  # pragma: no cover - LIEF raises rarely; keep the type for diagnostics
        raise LiefParseError(f"{type(exc).__name__}: {exc}") from exc
    if binary is None:
        magic = data[:4].hex()
        raise LiefParseError(f"lief.parse() returned None for '{label}' (magic={magic}, size={len(data)} bytes)")
    return binary


def lief_parse_path(path: str | Path, *, data: bytes | None = None) -> Any:
    """Read `path` (unless `data` is given) and parse it from memory, never handing the path to LIEF."""
    p = Path(path)
    raw = data if data is not None else p.read_bytes()
    return lief_parse_bytes(raw, label=p.name)


def lief_parse_pe_path(path: str | Path, *, data: bytes | None = None) -> Any:
    """Like `lief_parse_path` but guarantees a `lief.PE.Binary` (raises `LiefParseError` otherwise)."""
    import lief

    binary = lief_parse_path(path, data=data)
    if not isinstance(binary, lief.PE.Binary):
        raise LiefParseError(f"'{Path(path).name}' is not a PE image according to LIEF ({type(binary).__name__})")
    return binary


def lief_parse_quiet(path: str | Path, *, data: bytes | None = None) -> Any:
    """Best-effort variant returning `None` on failure (for optional enrichment paths only)."""
    try:
        return lief_parse_path(path, data=data)
    except Exception:
        return None


def lief_parse_pe_quiet(path: str | Path, *, data: bytes | None = None) -> Any:
    """Best-effort PE variant returning `None` on failure (for optional enrichment paths only)."""
    try:
        return lief_parse_pe_path(path, data=data)
    except Exception:
        return None
