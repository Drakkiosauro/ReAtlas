"""Persistent per-case annotations: renames, comments, bookmarks and tags (Block 13, B2).

Stored in `<case_dir>/annotations.json` with atomic writes. Every mutation keeps a history entry with
`who` (`ai`, `analyst`, `system:<rule>`), `when` and the `evidence_id` that motivated it, so the case
"remembers" everything the investigator learned and every later tool output can show it.

Kinds of annotation:
* `names`     — address -> {name, kind: function|global|variable, epistemic, confidence, source_case_id?}
* `comments`  — address -> list of {text, ...}
* `bookmarks` — address -> {label, ...}
* `tags`      — address -> sorted list of tags (e.g. `crypto`, `network`, `library:imgui`)

`epistemic` is `observation` for names coming straight from engines/signatures (FLIRT, RTTI, Go pclntab),
`inference` for names proposed by the system from other cases or heuristics, and `analyst` for explicit human/AI
decisions made with `code_workbench(action="rename")`.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

from reatlas.core.schemas import utc_now
from reatlas.state.case_store import CaseStore, atomic_write_json

_NAME_RE = re.compile(r"^[A-Za-z_$?@.][A-Za-z0-9_$?@.:<>~,\- ]{0,199}$")
_TAG_RE = re.compile(r"^[a-z0-9_\-]+(?::[a-z0-9_.+\-]+)?$")


def norm_addr(addr: Any) -> str:
    """Normalize an address to lowercase `0x...` (raises ValueError for garbage)."""
    if isinstance(addr, int):
        return hex(addr)
    s = str(addr or "").strip().lower()
    if s.startswith("0x"):
        return hex(int(s, 16))
    if re.fullmatch(r"[0-9a-f]{4,16}", s):
        return hex(int(s, 16))
    for prefix in ("fcn.", "sub_", "fun_"):
        if s.startswith(prefix):
            return hex(int(s[len(prefix):], 16))
    raise ValueError(f"Invalid address '{addr}'. Use a hex VA such as '0x140001000'.")


class AnnotationStore:
    """Thread-safe, atomic, history-preserving annotation registry for one Case directory."""

    def __init__(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self._lock = threading.RLock()

    def path(self, case_id: str) -> Path:
        return self.case_store.case_dir(case_id) / "annotations.json"

    def load(self, case_id: str) -> dict[str, Any]:
        p = self.path(case_id)
        if not p.is_file():
            return {"schema_version": "1.0", "names": {}, "comments": {}, "bookmarks": {}, "tags": {}, "history": []}
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        for k in ("names", "comments", "bookmarks", "tags"):
            data.setdefault(k, {})
        data.setdefault("history", [])
        data.setdefault("schema_version", "1.0")
        return data

    def _save(self, case_id: str, data: dict[str, Any]) -> None:
        data["history"] = data.get("history", [])[-2000:]
        atomic_write_json(self.path(case_id), data)

    @staticmethod
    def _hist(data: dict[str, Any], **entry: Any) -> None:
        entry["when"] = utc_now().isoformat()
        data.setdefault("history", []).append(entry)

    # ------------------------------------------------------------------ mutations
    def rename(
        self,
        case_id: str,
        address: Any,
        name: str,
        *,
        kind: str = "function",
        who: str = "ai",
        evidence_id: str | None = None,
        epistemic: str = "analyst",
        confidence: float | None = None,
        source_case_id: str | None = None,
        overwrite: bool = True,
    ) -> dict[str, Any]:
        addr = norm_addr(address)
        clean = (name or "").strip()
        if not _NAME_RE.match(clean):
            raise ValueError(f"Invalid name '{name}': use identifier-like text (letters, digits, _ : < > ~ . @ ? $).")
        if kind not in ("function", "global", "variable", "label"):
            raise ValueError("kind must be one of: function, global, variable, label.")
        with self._lock:
            data = self.load(case_id)
            prev = data["names"].get(addr)
            if prev and not overwrite:
                return prev
            # never let an automatic inference overwrite an explicit analyst/observation name
            if prev and epistemic == "inference" and prev.get("epistemic") in ("analyst", "observation"):
                return prev
            rec = {
                "name": clean,
                "kind": kind,
                "who": who,
                "epistemic": epistemic,
                "evidence_id": evidence_id,
                "updated_at": utc_now().isoformat(),
            }
            if confidence is not None:
                rec["confidence"] = round(float(confidence), 3)
            if source_case_id:
                rec["source_case_id"] = source_case_id
            data["names"][addr] = rec
            self._hist(data, action="rename", address=addr, name=clean, previous=(prev or {}).get("name"),
                       who=who, evidence_id=evidence_id, epistemic=epistemic)
            self._save(case_id, data)
            return rec

    def bulk_rename(self, case_id: str, items: list[dict[str, Any]], *, who: str, epistemic: str,
                    evidence_id: str | None = None) -> int:
        """Apply many system names in one atomic write (FLIRT/RTTI/Go). Never overrides analyst names."""
        n = 0
        with self._lock:
            data = self.load(case_id)
            for it in items:
                try:
                    addr = norm_addr(it["address"])
                except (KeyError, ValueError):
                    continue
                name = str(it.get("name") or "").strip()[:200]
                if not name:
                    continue
                prev = data["names"].get(addr)
                if prev and prev.get("epistemic") == "analyst":
                    continue
                if prev and prev.get("name") == name:
                    continue
                data["names"][addr] = {
                    "name": name,
                    "kind": it.get("kind", "function"),
                    "who": who,
                    "epistemic": epistemic,
                    "evidence_id": evidence_id,
                    "updated_at": utc_now().isoformat(),
                    **({"confidence": it["confidence"]} if "confidence" in it else {}),
                    **({"source_case_id": it["source_case_id"]} if it.get("source_case_id") else {}),
                }
                for t in it.get("tags") or []:
                    tags = set(data["tags"].get(addr) or [])
                    tags.add(str(t))
                    data["tags"][addr] = sorted(tags)
                n += 1
            if n:
                self._hist(data, action="bulk_rename", count=n, who=who, evidence_id=evidence_id, epistemic=epistemic)
                self._save(case_id, data)
        return n

    def prune_system_names(self, case_id: str, who: str, keep: set[str]) -> int:
        """Remove automatic names from `who` whose address is no longer produced (recognizer improved/changed)."""
        with self._lock:
            data = self.load(case_id)
            drop = [a for a, r in data["names"].items() if r.get("who") == who and a not in keep]
            for a in drop:
                data["names"].pop(a, None)
                tags = [t for t in data["tags"].get(a) or [] if not t.startswith(("library:", "rtti:", "go:"))]
                if tags:
                    data["tags"][a] = tags
                else:
                    data["tags"].pop(a, None)
            if drop:
                self._hist(data, action="prune_system_names", who=who, count=len(drop))
                self._save(case_id, data)
            return len(drop)

    def comment(self, case_id: str, address: Any, text: str, *, who: str = "ai", evidence_id: str | None = None) -> dict[str, Any]:
        addr = norm_addr(address)
        clean = (text or "").strip()
        if not clean or len(clean) > 2000:
            raise ValueError("comment text must be 1..2000 characters.")
        with self._lock:
            data = self.load(case_id)
            rec = {"text": clean, "who": who, "evidence_id": evidence_id, "created_at": utc_now().isoformat()}
            data["comments"].setdefault(addr, []).append(rec)
            self._hist(data, action="comment", address=addr, who=who, evidence_id=evidence_id)
            self._save(case_id, data)
            return rec

    def bookmark(self, case_id: str, address: Any, label: str, *, who: str = "ai", evidence_id: str | None = None) -> dict[str, Any]:
        addr = norm_addr(address)
        with self._lock:
            data = self.load(case_id)
            rec = {"label": (label or "").strip()[:200] or addr, "who": who, "evidence_id": evidence_id,
                   "created_at": utc_now().isoformat()}
            data["bookmarks"][addr] = rec
            self._hist(data, action="bookmark", address=addr, who=who, evidence_id=evidence_id)
            self._save(case_id, data)
            return rec

    def tag(self, case_id: str, address: Any, tags: list[str], *, who: str = "ai", evidence_id: str | None = None) -> list[str]:
        addr = norm_addr(address)
        clean = []
        for t in tags:
            tt = str(t or "").strip().lower()
            if not _TAG_RE.match(tt):
                raise ValueError(f"Invalid tag '{t}'. Use lowercase like 'crypto', 'network' or 'library:imgui'.")
            clean.append(tt)
        with self._lock:
            data = self.load(case_id)
            cur = set(data["tags"].get(addr) or [])
            cur.update(clean)
            data["tags"][addr] = sorted(cur)
            self._hist(data, action="tag", address=addr, tags=clean, who=who, evidence_id=evidence_id)
            self._save(case_id, data)
            return data["tags"][addr]

    # ------------------------------------------------------------------ views
    def label_for(self, data: dict[str, Any], address: Any) -> dict[str, Any] | None:
        try:
            addr = norm_addr(address)
        except ValueError:
            return None
        name = data["names"].get(addr)
        comments = data["comments"].get(addr) or []
        tags = data["tags"].get(addr) or []
        bm = data["bookmarks"].get(addr)
        if not (name or comments or tags or bm):
            return None
        out: dict[str, Any] = {}
        if name:
            out["annotated_name"] = name["name"]
            out["name_epistemic"] = name.get("epistemic")
        if comments:
            out["comments"] = [c["text"] for c in comments[-3:]]
        if tags:
            out["tags"] = tags
        if bm:
            out["bookmark"] = bm.get("label")
        return out

    def decorate_units(self, case_id: str, units: list[dict[str, Any]], *, addr_key: str = "address") -> int:
        """Overlay annotations on unit dicts in place (`fcn.140003be8` -> `decrypt_config @0x140003be8`)."""
        data = self.load(case_id)
        if not any(data[k] for k in ("names", "comments", "tags", "bookmarks")):
            return 0
        hits = 0
        for u in units:
            lab = self.label_for(data, u.get(addr_key) or u.get("unit_id"))
            if not lab:
                continue
            hits += 1
            if "annotated_name" in lab:
                u.setdefault("engine_name", u.get("name"))
                u["name"] = lab["annotated_name"]
                u["display"] = f"{lab['annotated_name']} @{norm_addr(u.get(addr_key) or u.get('unit_id'))}"
            u["annotations"] = lab
        return hits

    def stats(self, case_id: str) -> dict[str, int]:
        data = self.load(case_id)
        by_epi: dict[str, int] = {}
        for rec in data["names"].values():
            by_epi[rec.get("epistemic", "?")] = by_epi.get(rec.get("epistemic", "?"), 0) + 1
        return {
            "names": len(data["names"]),
            "comments": sum(len(v) for v in data["comments"].values()),
            "bookmarks": len(data["bookmarks"]),
            "tagged_addresses": len(data["tags"]),
            **{f"names_{k}": v for k, v in by_epi.items()},
        }
