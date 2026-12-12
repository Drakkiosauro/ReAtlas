"""Offline string-readability classifier (Block 13, A5).

Separates human/API-readable strings from the random-looking tokens that VM-protected or encrypted regions produce
(`NdlYWAMA`, `rVCRYYri`, `AXAYAZYZZAX...`). It uses only the versioned table `reatlas/kb/readability.json`
(EN/PT trigrams + API/DLL vocabulary, built by `scripts/build_readability_kb.py`).

Scoring (deterministic):
1. Structural shortcuts → readable: DLL/EXE/SYS names, PE section names, URLs, Windows/UNIX paths, format strings,
   XML/JSON fragments, sentences with >= 2 dictionary words.
2. Otherwise the string is split into CamelCase/alphabetic tokens. A token is "good" if it is a known word / API
   name, or if >= 60 % of its trigrams appear in the EN/PT/API trigram tables (tokens of >= 4 letters).
3. `score = good_alpha_chars / total_alpha_chars`, penalized by the share of non-alphanumeric noise.
   `score >= 0.6` → readable; otherwise the string goes to `low_confidence_strings`.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

_KB_PATH = Path(__file__).resolve().parents[1] / "kb" / "readability.json"
_TOKEN_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_DLL_RE = re.compile(r"(?i)([a-z0-9_\-]{2,40})\.(dll|exe|sys|drv|ocx|cpl|so|dylib)$")
_SECTION_RE = re.compile(r"^.?\.[A-Za-z_]{2,8}(?:\$[A-Za-z0-9_]{1,12})?$")
_VERSION_RE = re.compile(r"^v?\d{1,5}(?:\.\d{1,6}){1,3}$|^[a-z]{2}-[A-Z]{2}$")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[\w.\-]+")
_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\|%[a-z_]+%\\|/(?:usr|etc|tmp|var|home|bin|proc)/)")
_FMT_RE = re.compile(r"%(?:[-+0# ]?\d*(?:\.\d+)?(?:l|ll|h|I64|z)?[sdxXuifpc]|ls|ws)")
_MARKUP_RE = re.compile(r"^\s*</?[A-Za-z][\w:\-]*|^\s*[\[{]\s*\"")
READABLE_THRESHOLD = 0.6


@lru_cache(maxsize=1)
def _kb() -> dict[str, Any]:
    raw = json.loads(_KB_PATH.read_text(encoding="utf-8"))
    tri = set(raw.get("trigrams_en") or []) | set(raw.get("trigrams_pt") or []) | set(raw.get("trigrams_api") or [])
    words = {w.lower() for w in raw.get("words") or []}
    apis = {a.lower() for a in raw.get("api_names") or []}
    dlls = {d.lower() for d in raw.get("dll_names") or []}
    return {"tri": tri, "words": words, "apis": apis, "dlls": dlls}


def _token_is_good(tok: str, kb: dict[str, Any]) -> bool:
    low = tok.lower()
    if len(low) < 3:
        return False
    if low in kb["words"] or low in kb["apis"] or low in kb["dlls"]:
        return True
    if len(low) == 3:
        return False
    tris = [low[i : i + 3] for i in range(len(low) - 2)]
    hits = sum(1 for t in tris if t in kb["tri"])
    return hits / len(tris) >= 0.6


def readability_score(text: str, *, extra_vocab: set[str] | None = None) -> tuple[float, str]:
    """Return `(score in [0,1], reason)` for `text`."""
    s = text.strip()
    if not s:
        return 0.0, "empty"
    kb = _kb()
    low = s.lower()
    if extra_vocab and low in extra_vocab:
        return 1.0, "known_import_or_section"
    bare = low.lstrip("_")
    if low in kb["apis"] or bare in kb["apis"] or bare in kb["words"] or bare.rstrip("aw") in kb["words"]:
        return 1.0, "known_api"
    m = _DLL_RE.search(s)
    if m:
        stem = m.group(1).lower()
        # tolerate 1-2 junk leading bytes glued to an import name (e.g. 'BADVAPI32.dll', 'qntdll.dll')
        if any(stem.endswith(d) for d in kb["dlls"]) or _token_is_good(re.sub(r"[\d_\-]+", "", stem)[-12:] or stem, kb):
            return 1.0, "module_name"
    if _SECTION_RE.match(s) and len(s) <= 24:
        return 0.9, "section_name"
    if _VERSION_RE.match(s):
        return 0.8, "version_or_locale"
    if _URL_RE.search(s) or _PATH_RE.search(s):
        return 0.95, "url_or_path"
    if _MARKUP_RE.match(s):
        return 0.9, "markup"

    tokens = _TOKEN_RE.findall(s)
    alpha_total = sum(len(t) for t in tokens)
    if alpha_total < 3:
        return 0.0, "too_few_letters"
    if alpha_total <= 5:
        # Short strings: random 4-5 letter tokens hit common trigrams by chance ('DASE', 'fARE'); require a real word.
        joined = "".join(tokens).lower()
        if joined in kb["words"] or joined in kb["apis"] or (extra_vocab and joined in extra_vocab):
            return 0.8, "short_known_word"
        return 0.2, "short_unknown"
    good = sum(len(t) for t in tokens if _token_is_good(t, kb) or (extra_vocab and t.lower() in extra_vocab))
    known_words = sum(1 for t in tokens if t.lower() in kb["words"])
    score = good / alpha_total
    if _FMT_RE.search(s) and score >= 0.4:
        score = max(score, 0.7)
    if " " in s and known_words >= 2 and score >= 0.45:
        score = max(score, 0.75)
    noise = sum(1 for c in s if not (c.isalnum() or c in " ._-:\\/%,'\"()[]=<>?!@#&+*;"))
    score -= min(0.3, noise / max(1, len(s)))
    return max(0.0, min(1.0, score)), "token_model"


def is_readable(text: str, *, extra_vocab: set[str] | None = None) -> bool:
    return readability_score(text, extra_vocab=extra_vocab)[0] >= READABLE_THRESHOLD


def split_by_readability(
    rows: list[dict[str, Any]],
    *,
    extra_vocab: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split string rows (`{"string": ...}`) into `(readable, low_confidence)` preserving order."""
    readable: list[dict[str, Any]] = []
    low_conf: list[dict[str, Any]] = []
    for row in rows:
        score, reason = readability_score(str(row.get("string") or ""), extra_vocab=extra_vocab)
        if score >= READABLE_THRESHOLD:
            readable.append(row)
        else:
            low_conf.append({**row, "readability": round(score, 2), "readability_reason": reason})
    return readable, low_conf
