"""Local cross-case knowledge base (Bloco 13, D3) — `~/.reatlas/kb/`, 100 % offline.

Per case it keeps: SHA-256, size, imphash, Rich-header hash, TLSH (py-tlsh when installed, else the verified
pure-Python port), ssdeep (`ppdeep`, pure Python), normalised function hashes (same opcode-stream hashing used by
`diff_binaries`), IOCs, families (from `reputation_lookup`), analyst annotations keyed by function hash, and generated
YARA rules (copied into `kb/yara/` so `scan_yara(category="kb")` / `hunt_directory(rules="kb")` can reuse them).

Everything derived from the KB is an **inference**: similarity scores and propagated names carry the source case id
and a confidence; nothing here is ever recorded as an observation.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reatlas.core.tlsh_py import tlsh_diff, tlsh_hash

TLSH_PURE_PY_MAX = 8 * 1024 * 1024
SSDEEP_MAX = 8 * 1024 * 1024
MIN_FUNC_SIZE_FOR_PROPAGATION = 48
TLSH_SIMILAR_MAX = 120


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LocalKB:
    def __init__(self, kb_dir: Path, *, case_store: Any, evidence_store: Any, annotations: Any) -> None:
        self.dir = Path(kb_dir)
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.annotations = annotations
        self._lock = threading.RLock()
        self._cache: dict[str, Any] | None = None

    # ------------------------------------------------------------------ storage
    @property
    def index_path(self) -> Path:
        return self.dir / "index.json"

    @property
    def yara_dir(self) -> Path:
        return self.dir / "yara"

    def load(self) -> dict[str, Any]:
        with self._lock:
            if self._cache is None:
                try:
                    self._cache = json.loads(self.index_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    self._cache = {"version": 1, "cases": {}}
            return self._cache

    def _save(self) -> None:
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self.index_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._cache or {"version": 1, "cases": {}}, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.index_path)

    def _record(self, case: Any) -> dict[str, Any]:
        db = self.load()
        rec = db["cases"].setdefault(case.target.sha256, {})
        rec.update(
            {
                "case_id": case.case_id,
                "name": case.name,
                "filename": case.target.filename,
                "path": case.canonical_target_path,
                "sha256": case.target.sha256,
                "size": case.target.size_bytes,
                "is_packed_or_vm": bool(case.target.is_packed_or_vm),
                "updated_at": _now(),
            }
        )
        return rec

    # ------------------------------------------------------------------ fuzzy hashes
    def _fuzzy(self, case: Any, rec: dict[str, Any], limitations: list[str] | None = None) -> None:
        if rec.get("tlsh") is not None and rec.get("ssdeep") is not None:
            return
        path = Path(case.canonical_target_path)
        if not path.is_file():
            path = Path(case.target.path)
        try:
            data = path.read_bytes()
        except OSError:
            return
        try:
            import tlsh as _native  # noqa: F401 (native availability probe)

            native = True
        except ImportError:
            native = False
        if rec.get("tlsh") is None:
            if native or len(data) <= TLSH_PURE_PY_MAX:
                digest, engine = tlsh_hash(data)
                rec["tlsh"], rec["tlsh_engine"] = digest, engine
            else:
                rec["tlsh"], rec["tlsh_engine"] = "", "skipped_pure_python_too_large"
                if limitations is not None:
                    limitations.append("TLSH skipped: native py-tlsh not installed and file > 8 MB for the pure-Python port.")
        if rec.get("ssdeep") is None:
            if len(data) <= SSDEEP_MAX:
                try:
                    import ppdeep

                    rec["ssdeep"] = ppdeep.hash(data)
                except Exception:
                    rec["ssdeep"] = ""
            else:
                rec["ssdeep"] = ""
                if limitations is not None:
                    limitations.append("ssdeep (ppdeep, pure Python) skipped for files > 8 MB.")

    # ------------------------------------------------------------------ ingestion
    def on_evidence(self, ev: Any) -> None:
        case = self.case_store.get_case(ev.case_id)
        if case is None:
            return
        tool = ev.provenance.tool_name
        with self._lock:
            rec = self._record(case)
            s = ev.summary or {}
            if tool == "triage_binary":
                rec["imphash"] = s.get("imphash")
                rich = ((ev.facets.get("pe_forensics") or {}).get("rich_header") or {}) if isinstance(ev.facets, dict) else {}
                entries = rich.get("entries") or []
                # ReAtlas Rich fingerprint: SHA-1 of the decoded (id, build_id, count) entries — not the RichPE MD5.
                rec["rich_hash"] = (
                    hashlib.sha1(json.dumps(entries, sort_keys=True).encode()).hexdigest()[:20] if entries else None
                )
                self._fuzzy(case, rec)
            elif tool == "extract_strings_iocs":
                iocs = {f"{r.get('type')}:{r.get('value')}" for r in (ev.facets.get("iocs") or []) if isinstance(r, dict)}
                rec["iocs"] = sorted(iocs)[:500]
            elif tool == "list_code_units":
                # `units` is filtered when filter_query was used; library_units + user_code_units are not
                units = list(ev.facets.get("library_units") or []) + list(ev.facets.get("user_code_units") or [])
                if not units and int(s.get("filtered_units") or 0) >= int(s.get("total_units") or 0):
                    units = list(ev.facets.get("units") or [])
                if units and (not case.target.is_packed_or_vm or case.target.is_memory_dump):
                    merged = dict(rec.get("func_hashes") or {})
                    merged.update(self._function_hashes(case, units))
                    rec["func_hashes"] = merged
            elif tool == "reputation_lookup":
                fams = s.get("families") or ([s.get("family")] if s.get("family") else [])
                rec["families"] = sorted({str(f) for f in fams if f})[:20]
            elif tool == "notebook_record" and str(s.get("action") or "") == "generate_yara":
                self._collect_rules(case, rec)
            self._save()

    def _function_hashes(self, case: Any, units: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        from reatlas.analyzers.binary_diff import BinaryDiffAnalyzer

        tri = None
        for eid in reversed(case.evidence_ids):
            if eid.startswith("ev_triage_binary_"):
                tri = self.evidence_store.get_evidence(eid, case_id=case.case_id)
                if tri is not None:
                    break
        if tri is None:
            return {}
        hdr = tri.facets.get("headers") or {}
        by_name = BinaryDiffAnalyzer._compute_normalized_function_hashes(
            Path(case.target.path),
            arch=str(case.target.arch or hdr.get("arch") or "x86_64"),
            sections=list(tri.facets.get("sections") or []),
            image_base=BinaryDiffAnalyzer._parse_int(hdr.get("image_base")),
            code_units=units,
            max_funcs=5000,
        )
        out: dict[str, dict[str, Any]] = {}
        for name, row in by_name.items():
            out[str(row["address"]).lower()] = {"hash": row["hash"], "name": name, "size": int(row.get("size") or 0)}
        return out

    def _collect_rules(self, case: Any, rec: dict[str, Any]) -> None:
        cdir = self.case_store.case_dir(case.case_id)
        files = [p for p in [cdir / "generated_rule.yar", *sorted((cdir / "rules").glob("*.yar"))] if p.is_file()]
        self.yara_dir.mkdir(parents=True, exist_ok=True)
        saved = []
        for i, p in enumerate(files):
            dest = self.yara_dir / f"{case.target.sha256[:12]}_{i}_{p.stem}.yar"
            shutil.copyfile(p, dest)
            saved.append(dest.name)
        rec["yara_rules"] = saved

    def collect_rules_for(self, case_id: str) -> list[str]:
        case = self.case_store.get_case(case_id)
        if case is None:
            return []
        with self._lock:
            rec = self._record(case)
            self._collect_rules(case, rec)
            self._save()
            return list(rec.get("yara_rules") or [])

    def refresh_annotations(self, case: Any) -> int:
        """Store analyst names keyed by function hash so other cases can inherit them."""
        with self._lock:
            rec = self._record(case)
            fh = rec.get("func_hashes") or {}
            names = (self.annotations.load(case.case_id).get("names") or {})
            ann: dict[str, dict[str, Any]] = {}
            for addr, r in names.items():
                who = str(r.get("who") or "")
                if r.get("epistemic") == "inference" or who.startswith(("system:", "kb:")):
                    continue
                f = fh.get(str(addr).lower())
                if f and f["size"] >= MIN_FUNC_SIZE_FOR_PROPAGATION:
                    ann[f["hash"]] = {"name": r.get("name"), "address": addr, "epistemic": r.get("epistemic") or "analyst"}
            rec["annotations"] = ann
            self._save()
            return len(ann)

    def index_case(self, case_id: str) -> dict[str, Any] | None:
        case = self.case_store.get_case(case_id)
        if case is None:
            return None
        with self._lock:
            rec = self._record(case)
            lims: list[str] = []
            self._fuzzy(case, rec, lims)
            for eid in case.evidence_ids:
                tool = eid.split("_", 1)[1].rsplit("_", 1)[0] if eid.startswith("ev_") else ""
                if tool in ("triage_binary", "extract_strings_iocs", "list_code_units", "reputation_lookup"):
                    ev = self.evidence_store.get_evidence(eid, case_id=case_id)
                    if ev is not None:
                        self.on_evidence(ev)
            self._collect_rules(case, rec)
            self._save()
        self.refresh_annotations(case)
        return rec

    def rebuild(self) -> dict[str, Any]:
        with self._lock:
            self._cache = {"version": 1, "cases": {}}
        n = 0
        for c in self.case_store.list_cases(limit=200):
            cid = str(c.get("case_id"))
            if self.index_case(cid) is not None:
                n += 1
        return {"indexed_cases": n, **self.stats()}

    # ------------------------------------------------------------------ queries
    def similar(self, sha256: str, *, exclude_case: str | None = None, limit: int = 5) -> list[dict[str, Any]]:
        db = self.load()
        me = db["cases"].get(sha256)
        if not me:
            return []
        my_funcs = {v["hash"] for v in (me.get("func_hashes") or {}).values() if v.get("size", 0) >= MIN_FUNC_SIZE_FOR_PROPAGATION}
        out = []
        for sha, rec in db["cases"].items():
            if sha == sha256 or rec.get("case_id") == exclude_case:
                continue
            reasons, score = [], 0.0
            if me.get("imphash") and me.get("imphash") == rec.get("imphash"):
                reasons.append("imphash")
                score += 40
            if me.get("rich_hash") and me.get("rich_hash") == rec.get("rich_hash"):
                reasons.append("rich_header")
                score += 15
            d = None
            if me.get("tlsh") and rec.get("tlsh"):
                try:
                    d = tlsh_diff(me["tlsh"], rec["tlsh"])
                except Exception:
                    d = None
                if d is not None and d <= TLSH_SIMILAR_MAX:
                    reasons.append(f"tlsh_distance={d}")
                    score += max(0.0, 50 - d * 50 / TLSH_SIMILAR_MAX) + 10
            ss = None
            if me.get("ssdeep") and rec.get("ssdeep"):
                try:
                    import ppdeep

                    ss = int(ppdeep.compare(me["ssdeep"], rec["ssdeep"]))
                except Exception:
                    ss = None
                if ss:
                    reasons.append(f"ssdeep={ss}")
                    score += ss * 0.3
            other_funcs = {v["hash"] for v in (rec.get("func_hashes") or {}).values() if v.get("size", 0) >= MIN_FUNC_SIZE_FOR_PROPAGATION}
            shared = len(my_funcs & other_funcs)
            if shared:
                reasons.append(f"shared_functions={shared}")
                score += min(30.0, shared * 0.5)
            shared_iocs = len(set(me.get("iocs") or []) & set(rec.get("iocs") or []))
            if shared_iocs:
                reasons.append(f"shared_iocs={shared_iocs}")
                score += min(15.0, shared_iocs * 3)
            if not reasons:
                continue
            out.append(
                {
                    "case_id": rec.get("case_id"),
                    "sha256": sha,
                    "filename": rec.get("filename"),
                    "path": rec.get("path"),
                    "score": round(min(score, 100.0), 1),
                    "tlsh_distance": d,
                    "ssdeep_score": ss,
                    "shared_functions": shared,
                    "reasons": reasons,
                    "families": rec.get("families") or [],
                    "epistemic": "inference",
                }
            )
        out.sort(key=lambda r: -r["score"])
        return out[:limit]

    def propagate_annotations(self, case_id: str, *, max_sources: int = 5) -> list[dict[str, Any]]:
        """Suggest (and apply as `inference`) names from similar cases whose function hash matches ours."""
        case = self.case_store.get_case(case_id)
        if case is None:
            return []
        db = self.load()
        me = db["cases"].get(case.target.sha256) or {}
        my_by_hash: dict[str, list[str]] = {}
        for addr, f in (me.get("func_hashes") or {}).items():
            if f.get("size", 0) >= MIN_FUNC_SIZE_FOR_PROPAGATION:
                my_by_hash.setdefault(f["hash"], []).append(addr)
        applied: list[dict[str, Any]] = []
        current = self.annotations.load(case_id).get("names") or {}
        for sha, rec in db["cases"].items():
            if sha == case.target.sha256 or not rec.get("annotations"):
                continue
            for h, ann in rec["annotations"].items():
                addrs = my_by_hash.get(h) or []
                if len(addrs) != 1:  # ambiguous inside this binary -> do not propagate
                    continue
                addr = addrs[0]
                cur = current.get(addr) or current.get(addr.lower())
                if cur and (cur.get("epistemic") != "inference" or cur.get("name") == ann["name"]):
                    continue
                self.annotations.rename(
                    case_id,
                    addr,
                    str(ann["name"]),
                    who=f"kb:{rec.get('case_id')}",
                    epistemic="inference",
                    confidence=0.7,
                    source_case_id=str(rec.get("case_id")),
                )
                applied.append({"address": addr, "name": ann["name"], "source_case": rec.get("case_id"), "hash": h,
                                "epistemic": "inference", "confidence": 0.7})
        return applied

    def rule_files(self) -> list[Path]:
        return sorted(self.yara_dir.glob("*.yar")) if self.yara_dir.is_dir() else []

    def stats(self) -> dict[str, Any]:
        db = self.load()
        cases = db["cases"].values()
        return {
            "kb_dir": str(self.dir),
            "cases": len(db["cases"]),
            "with_tlsh": sum(1 for r in cases if r.get("tlsh")),
            "with_ssdeep": sum(1 for r in cases if r.get("ssdeep")),
            "with_function_hashes": sum(1 for r in cases if r.get("func_hashes")),
            "annotated_hashes": sum(len(r.get("annotations") or {}) for r in cases),
            "yara_rules": len(self.rule_files()),
        }

    def export(self, dest: Path) -> Path:
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(self.load(), ensure_ascii=False, indent=1), encoding="utf-8")
        return dest
