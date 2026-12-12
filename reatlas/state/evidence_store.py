"""Persistent on-disk Evidence store indexed by stable `evidence_id` handles."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from reatlas.core.schemas import Evidence, build_facet_index
from reatlas.core.security import ensure_within_directory, sanitize_identifier
from reatlas.state.case_store import CaseStore, atomic_write_json

_SLUG_RE = re.compile(r"[^a-z0-9]+")


class EvidenceStore:
    """Stores full-fidelity `Evidence` objects (with all facets) under each Case directory."""

    def __init__(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self._lock = threading.RLock()
        # Block 13 (D1/D2): callbacks run after every case evidence save (graph ingestion, lead engine).
        self.listeners: list[Any] = []

    @staticmethod
    def generate_evidence_id(tool_name: str, target_sha256: str, seed: str = "") -> str:
        """Create a readable, collision-resistant `ev_<tool>_<hash>` identifier."""
        slug = _SLUG_RE.sub("_", tool_name.lower()).strip("_")[:24] or "ev"
        material = f"{tool_name}|{target_sha256}|{seed}|{time.time_ns()}".encode("utf-8")
        digest = hashlib.sha256(material).hexdigest()[:10]
        return f"ev_{slug}_{digest}"

    def evidence_path(self, case_id: str, evidence_id: str) -> Path:
        safe_eid = sanitize_identifier(evidence_id, field_name="evidence_id")
        ev_dir = self.case_store.case_dir(case_id) / "evidence"
        return ensure_within_directory(ev_dir, ev_dir / f"{safe_eid}.json")

    def save_evidence(self, evidence: Evidence) -> Evidence:
        """Persist `Evidence` atomically and link its `evidence_id` to its parent `Case`."""
        sanitize_identifier(evidence.evidence_id, field_name="evidence_id")
        if not evidence.facet_index and evidence.facets:
            evidence.facet_index = build_facet_index(evidence.facets)

        with self._lock:
            case = self.case_store.get_case(evidence.case_id)
            if case is None:
                raise KeyError(f"Parent case '{evidence.case_id}' not found when saving '{evidence.evidence_id}'.")

            ev_path = self.evidence_path(evidence.case_id, evidence.evidence_id)
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(ev_path, evidence.model_dump(mode="json"))

            if evidence.evidence_id not in case.evidence_ids:
                case.evidence_ids.append(evidence.evidence_id)
            if evidence.provenance.fallback_used and evidence.provenance.engine not in case.degraded_engines:
                case.degraded_engines.append(evidence.provenance.engine)
            self.case_store.save_case(case)
        for cb in list(self.listeners):
            try:
                cb(evidence)
            except Exception:  # enrichment never breaks persistence
                pass
        return evidence

    def standalone_evidence_dir(self) -> Path:
        return self.case_store.config.home_dir / "standalone_evidence"

    def save_standalone_evidence(self, evidence: Evidence) -> Evidence:
        """Persist `Evidence` outside a specific Case (e.g. `hunt_directory` or hash-only `reputation_lookup`)."""
        safe_eid = sanitize_identifier(evidence.evidence_id, field_name="evidence_id")
        if not evidence.facet_index and evidence.facets:
            evidence.facet_index = build_facet_index(evidence.facets)
        with self._lock:
            sdir = self.standalone_evidence_dir()
            sdir.mkdir(parents=True, exist_ok=True)
            ev_path = ensure_within_directory(sdir, sdir / f"{safe_eid}.json")
            atomic_write_json(ev_path, evidence.model_dump(mode="json"))
            return evidence

    def get_evidence(self, evidence_id: str, *, case_id: str | None = None) -> Evidence | None:
        """Retrieve a retained `Evidence` record by `evidence_id` (optionally scoped to `case_id`)."""
        safe_eid = sanitize_identifier(evidence_id, field_name="evidence_id")
        with self._lock:
            if case_id and case_id.strip() and case_id.strip() != "standalone":
                ev_path = self.evidence_path(case_id.strip(), safe_eid)
                loaded = self._load_file(ev_path)
                if loaded is not None:
                    return loaded

            # Check standalone evidence store (hunt_directory / hash-only reputation_lookup)
            sdir = self.standalone_evidence_dir()
            if sdir.is_dir():
                scand = ensure_within_directory(sdir, sdir / f"{safe_eid}.json")
                if scand.is_file():
                    loaded = self._load_file(scand)
                    if loaded is not None:
                        return loaded

            # Search across known cases when case_id is omitted
            if not self.case_store.cases_root.is_dir():
                return None
            for child in sorted(self.case_store.cases_root.iterdir(), reverse=True):
                if not child.is_dir():
                    continue
                candidate = child / "evidence" / f"{safe_eid}.json"
                if candidate.is_file():
                    loaded = self._load_file(candidate)
                    if loaded is not None:
                        return loaded
            return None

    def list_evidence(
        self,
        *,
        case_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List lightweight metadata for retained Evidence records."""
        safe_limit = max(1, min(int(limit), 500))
        records: list[dict[str, Any]] = []

        with self._lock:
            case_dirs: list[Path] = []
            if case_id and case_id.strip():
                cdir = self.case_store.case_dir(case_id.strip())
                if cdir.is_dir():
                    case_dirs.append(cdir)
            elif self.case_store.cases_root.is_dir():
                case_dirs = [p for p in self.case_store.cases_root.iterdir() if p.is_dir()]

            for cdir in case_dirs:
                ev_dir = cdir / "evidence"
                if not ev_dir.is_dir():
                    continue
                for ev_file in ev_dir.glob("ev_*.json"):
                    ev = self._load_file(ev_file)
                    if ev is None:
                        continue
                    records.append(
                        {
                            "evidence_id": ev.evidence_id,
                            "case_id": ev.case_id,
                            "tool_name": ev.provenance.tool_name,
                            "engine": ev.provenance.engine,
                            "completeness": ev.completeness.value,
                            "created_at": ev.created_at.isoformat(),
                            "facets": [f.model_dump() for f in ev.facet_index],
                            "limitations_count": len(ev.limitations),
                        }
                    )

            if not (case_id and case_id.strip()):
                sdir = self.standalone_evidence_dir()
                if sdir.is_dir():
                    for ev_file in sdir.glob("ev_*.json"):
                        ev = self._load_file(ev_file)
                        if ev is None:
                            continue
                        records.append(
                            {
                                "evidence_id": ev.evidence_id,
                                "case_id": ev.case_id,
                                "tool_name": ev.provenance.tool_name,
                                "engine": ev.provenance.engine,
                                "completeness": ev.completeness.value,
                                "created_at": ev.created_at.isoformat(),
                                "facets": [f.model_dump() for f in ev.facet_index],
                                "limitations_count": len(ev.limitations),
                            }
                        )

        records.sort(key=lambda r: str(r.get("created_at", "")), reverse=True)
        return records[:safe_limit]

    @staticmethod
    def _load_file(path: Path) -> Evidence | None:
        if not path.is_file():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return Evidence.model_validate(raw)
        except Exception:
            return None
