"""Offline Win32/NT API knowledge base lookup (Bloco 13, D4) backed by versioned `reatlas/kb/winapi.yaml`."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

KB_PATH = Path(__file__).resolve().parents[1] / "kb" / "winapi.yaml"
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,80}")


@lru_cache(maxsize=1)
def _load() -> dict[str, dict[str, Any]]:
    import yaml

    try:
        doc = yaml.safe_load(KB_PATH.read_text(encoding="utf-8")) or {}
    except OSError:
        return {}
    return {str(e["name"]).lower(): e for e in doc.get("apis") or [] if e.get("name")}


def normalize_api(token: str) -> str:
    """Strip engine/import decorations: `sym.imp.KERNEL32.dll_CreateFileW`, `__imp_X`, `KERNEL32!X`, `X@12`."""
    t = str(token or "").strip()
    t = t.split("!")[-1]
    if ".dll_" in t.lower():
        t = t[t.lower().rindex(".dll_") + 5 :]
    for pre in ("sym.imp.", "imp.", "__imp__", "__imp_", "sym."):
        if t.startswith(pre):
            t = t[len(pre) :]
    t = t.split("@")[0].lstrip("_")
    return t


# Ubiquitous APIs that appear in capa rules but carry no signal on their own (never annotated)
GENERIC = {
    "getlasterror", "setlasterror", "closehandle", "heapalloc", "heapfree", "getprocessheap", "localalloc", "localfree",
    "globalalloc", "globalfree", "waitforsingleobject", "getcurrentprocess", "getcurrentthread", "getcurrentprocessid",
    "getcurrentthreadid", "multibytetowidechar", "widechartomultibyte", "lstrlen", "lstrcpy", "lstrcat", "lstrcmp",
    "memcpy", "memset", "strlen", "malloc", "free", "exitprocess", "getstdhandle", "getcommandline", "sendmessage",
}


def lookup(token: str, *, include_generic: bool = False) -> dict[str, Any] | None:
    db = _load()
    if not db:
        return None
    n = normalize_api(token).lower()
    hit = None
    if n in db:
        hit = db[n]
    else:
        for cand in (n[:-1] if n.endswith(("a", "w")) else None, n[:-3] if n.endswith(("exa", "exw")) else None,
                     n[:-2] if n.endswith("ex") else None):
            if cand and cand in db:
                hit = db[cand]
                break
    if hit is not None and not include_generic and str(hit["name"]).lower() in GENERIC:
        return None
    return hit


def compact(entry: dict[str, Any], called_as: str | None = None) -> dict[str, Any]:
    return {
        "api": called_as or entry["name"],
        "kb_name": entry["name"],
        "category": entry.get("category"),
        "attack": entry.get("attack") or [],
        "description": entry.get("description"),
        "watch": entry.get("watch"),
        "params": entry.get("params") or [],
        "source": entry.get("description_source"),
    }


def comment_for(entry: dict[str, Any]) -> str:
    tech = ",".join((entry.get("attack") or [])[:2])
    desc = str(entry.get("description") or "").rstrip(".")
    return f"// [KB] {tech + ': ' if tech else ''}{desc}"[:160]


_CALL_HINT = re.compile(r"\b(call|jmp|bl|blx)\b|\(", re.I)


def annotate_lines(items: list[Any], *, max_notes: int = 40) -> tuple[list[Any], list[dict[str, Any]]]:
    """Append a `// [KB] ...` comment to code lines that call a known API; return (items, api_notes)."""
    if not _load():
        return items, []
    notes: dict[str, dict[str, Any]] = {}
    out: list[Any] = []

    def _do(line: str) -> str:
        if "// [KB]" in line or not _CALL_HINT.search(line):
            return line
        for tok in _TOKEN_RE.findall(line.replace(".dll_", ".dll_ ").replace("!", " ")):
            e = lookup(tok)
            if e is None or len(normalize_api(tok)) < 4:
                continue
            if e["name"] not in notes and len(notes) < max_notes:
                notes[e["name"]] = compact(e, normalize_api(tok))
            # inline comments only for curated entries (own-words description + what to watch)
            if e.get("description_source") == "curated":
                return f"{line}  {comment_for(e)}"
            return line
        return line

    for it in items:
        if isinstance(it, str):
            out.append(_do(it))
        elif isinstance(it, dict):
            key = next((k for k in ("text", "line", "code", "disasm", "opcode") if isinstance(it.get(k), str)), None)
            if key:
                new = dict(it)
                new[key] = _do(it[key])
                out.append(new)
            else:
                out.append(it)
        else:
            out.append(it)
    return out, list(notes.values())


def stats() -> dict[str, Any]:
    db = _load()
    return {"apis": len(db), "curated": sum(1 for e in db.values() if e.get("description_source") == "curated")}
