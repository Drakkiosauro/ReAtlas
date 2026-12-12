"""Persistent Case management with atomic on-disk writes and SHA-256 resolution."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.defender import query_defender_detections
from reatlas.core.schemas import Case, TargetArtifact, utc_now
from reatlas.core.security import (
    TargetVanishedError,
    compute_hashes,
    detect_target_kind_quick,
    ensure_within_directory,
    sanitize_identifier,
    validate_safe_path,
)


def atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text via a same-directory temporary file and `os.replace`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, payload: Any) -> None:
    """Atomically write deterministic UTF-8 JSON."""
    serialized = json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n"
    atomic_write_text(path, serialized)


class CaseStore:
    """Thread-safe on-disk repository for ReAtlas Cases."""

    def __init__(self, config: ReAtlasConfig | None = None) -> None:
        self.config = config or get_config()
        self.config.ensure_dirs()
        self._lock = threading.RLock()

    @property
    def cases_root(self) -> Path:
        return self.config.cases_dir

    @property
    def index_path(self) -> Path:
        return self.cases_root / "index.json"

    def case_dir(self, case_id: str) -> Path:
        safe_id = sanitize_identifier(case_id, field_name="case_id")
        return ensure_within_directory(self.cases_root, self.cases_root / safe_id)

    def create_case(
        self,
        target_path: str | Path,
        *,
        name: str | None = None,
        force_new: bool = False,
    ) -> Case:
        """Create a new persistent Case for a validated local target artifact."""
        resolved = validate_safe_path(
            target_path,
            allowed_roots=self.config.allowed_roots or None,
            must_exist=True,
            allow_dir=False,
            max_file_size_bytes=self.config.max_file_size_bytes,
        )
        hashes = compute_hashes(resolved)
        target_kind = detect_target_kind_quick(resolved)
        now = utc_now()
        try:
            file_mtime: float | None = float(resolved.stat().st_mtime)
        except OSError:
            file_mtime = None

        artifact = TargetArtifact(
            path=str(resolved),
            filename=resolved.name,
            size_bytes=int(hashes["size_bytes"]),
            mtime=file_mtime,
            md5=str(hashes["md5"]),
            sha1=str(hashes["sha1"]),
            sha256=str(hashes["sha256"]),
            target_kind=target_kind,
        )

        with self._lock:
            date_tag = now.strftime("%Y%m%d")
            base_id = f"case_{date_tag}_{artifact.sha256[:8]}"
            case_id = base_id
            suffix = 1
            while (self.cases_root / case_id).exists():
                if not force_new:
                    existing = self.get_case(case_id)
                    if existing is not None and existing.target.sha256 == artifact.sha256:
                        if str(resolved) != existing.target.path and Path(existing.target.path).is_file():
                            return self._apply_alternate_path_locked(existing, resolved)
                        existing, _, _ = self._rebind_case_path_locked(existing, resolved, verified_sha256=artifact.sha256)
                        return existing
                suffix += 1
                case_id = f"{base_id}_{suffix}"

            case = Case(
                case_id=case_id,
                name=(name or resolved.stem).strip() or resolved.name,
                created_at=now,
                updated_at=now,
                target=artifact,
            )
            cdir = self.case_dir(case.case_id)
            (cdir / "evidence").mkdir(parents=True, exist_ok=True)
            (cdir / "exports").mkdir(parents=True, exist_ok=True)
            self._write_case_locked(case)
            return case

    def _rebind_case_path_locked(
        self,
        case: Case,
        resolved_new_path: Path,
        *,
        verified_sha256: str | None = None,
    ) -> tuple[Case, bool, str | None]:
        """Update `case.target.path` and `filename` when an identical-SHA256 artifact moves on disk."""
        actual_sha = (verified_sha256 or str(compute_hashes(resolved_new_path)["sha256"])).lower()
        expected_sha = case.target.sha256.lower()
        if actual_sha != expected_sha:
            raise ValueError(
                f"SHA-256 mismatch while rebinding case '{case.case_id}': "
                f"case expects {expected_sha}, but '{resolved_new_path}' has {actual_sha}."
            )

        new_path_str = str(resolved_new_path)
        old_path_str = case.target.path
        if old_path_str == new_path_str and case.target.filename == resolved_new_path.name:
            return case, False, None

        now = utc_now()
        old_filename = case.target.filename
        history_entry = {
            "path": old_path_str,
            "filename": old_filename,
            "rebound_at": now.isoformat(),
        }
        if not case.target.previous_paths or case.target.previous_paths[-1].get("path") != old_path_str:
            case.target.previous_paths.append(history_entry)

        case.notes.append(
            {
                "id": f"note_{len(case.notes) + 1:03d}",
                "created_at": now.isoformat(),
                "phase": case.phase.value,
                "event": "path_rebind",
                "previous_path": old_path_str,
                "new_path": new_path_str,
                "text": f"Target path rebound (SHA-256 verified) from '{old_path_str}' to '{new_path_str}'.",
            }
        )
        case.target.path = new_path_str
        case.target.filename = resolved_new_path.name
        try:
            case.target.mtime = float(resolved_new_path.stat().st_mtime)
        except OSError:
            pass
        case.updated_at = now
        self._write_case_locked(case)
        return case, True, old_path_str

    def rebind_case(
        self,
        case_id: str,
        target_path: str | Path,
    ) -> tuple[Case, bool, str | None]:
        """Explicitly rebind an existing Case to a moved/renamed file after verifying SHA-256 equality."""
        resolved = validate_safe_path(
            target_path,
            allowed_roots=self.config.allowed_roots or None,
            must_exist=True,
            allow_dir=False,
            max_file_size_bytes=self.config.max_file_size_bytes,
        )
        sha256 = str(compute_hashes(resolved)["sha256"])
        with self._lock:
            existing = self.get_case(case_id)
            if existing is None:
                raise KeyError(f"Case '{case_id}' was not found in '{self.cases_root}'.")
            return self._rebind_case_path_locked(existing, resolved, verified_sha256=sha256)

    def open_or_create_case_with_rebind_info(
        self,
        target_path: str | Path,
        *,
        name: str | None = None,
    ) -> tuple[Case, bool, bool, str | None]:
        """Reuse the most recent Case matching SHA-256 (auto-rebinding path if moved), or create a new one."""
        resolved = validate_safe_path(
            target_path,
            allowed_roots=self.config.allowed_roots or None,
            must_exist=True,
            allow_dir=False,
            max_file_size_bytes=self.config.max_file_size_bytes,
        )
        sha256 = str(compute_hashes(resolved)["sha256"])
        with self._lock:
            existing = self.find_by_sha256(sha256)
            if existing is not None:
                if str(resolved) != existing.target.path and Path(existing.target.path).is_file():
                    # Block 13 (A4): canonical artifact still on disk -> per-call alternate path, identity untouched.
                    return self._apply_alternate_path_locked(existing, resolved), False, False, None
                existing, rebound, prev_path = self._rebind_case_path_locked(
                    existing,
                    resolved,
                    verified_sha256=sha256,
                )
                return existing, False, rebound, prev_path
            created = self.create_case(resolved, name=name, force_new=False)
            return created, True, False, None

    def open_or_create_case(
        self,
        target_path: str | Path,
        *,
        name: str | None = None,
    ) -> tuple[Case, bool]:
        """Reuse the most recent Case matching the target's SHA-256 (auto-rebinding path if moved), or create one."""
        case, created, _, _ = self.open_or_create_case_with_rebind_info(target_path, name=name)
        return case, created

    def get_case(self, case_id: str) -> Case | None:
        """Load a Case by `case_id` from disk."""
        cdir = self.case_dir(case_id)
        case_file = cdir / "case.json"
        if not case_file.is_file():
            return None
        with self._lock:
            raw = json.loads(case_file.read_text(encoding="utf-8"))
            return Case.model_validate(raw)

    def find_by_sha256(self, sha256: str) -> Case | None:
        """Find the most recently updated Case matching `sha256`."""
        target_sha = sha256.strip().lower()
        if not target_sha:
            return None
        with self._lock:
            index = self._read_index_locked()
            matches = [
                (meta.get("updated_at", ""), cid)
                for cid, meta in index.items()
                if str(meta.get("sha256", "")).lower() == target_sha
            ]
            if not matches:
                return None
            matches.sort(reverse=True)
            for _, cid in matches:
                loaded = self.get_case(cid)
                if loaded is not None:
                    return loaded
            return None

    def save_case(self, case: Case) -> Case:
        """Persist updated Case state atomically and refresh `index.json`."""
        with self._lock:
            case.updated_at = utc_now()
            self._write_case_locked(case)
            return case

    def find_by_path(self, target_path: str | Path) -> Case | None:
        """Find the most recently updated Case whose target path matches `target_path`."""
        try:
            norm = str(Path(target_path).expanduser().resolve(strict=False)).lower()
        except Exception:
            norm = str(target_path).strip().lower()
        if not norm:
            return None
        with self._lock:
            index = self._read_index_locked()
            ordered = sorted(index.items(), key=lambda kv: str((kv[1] or {}).get("updated_at", "")), reverse=True)
            for cid, _meta in ordered:
                loaded = self.get_case(cid)
                if loaded is None:
                    continue
                if loaded.target.path.strip().lower() == norm:
                    return loaded
        return None

    def verify_case_target_exists(self, case: Case) -> Path:
        """Verify `case.target.path` still exists on disk; raise `TargetVanishedError` (with Defender check) if gone."""
        target = Path(case.target.path)
        if target.is_file():
            return target

        def_info = query_defender_detections(
            target_path=case.target.path,
            filename=case.target.filename,
            timeout_sec=5,
        )
        dets = list(def_info.get("detections") or [])
        top_det = dets[0] if dets else None

        mtime_str = (
            datetime.fromtimestamp(case.target.mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if case.target.mtime is not None
            else "unknown"
        )
        defender_note = ""
        if top_det:
            tname = top_det.get("threat_name") or top_det.get("threat_id") or "UnknownThreat"
            tdet_time = top_det.get("initial_detection_time") or top_det.get("last_status_change_time") or "unknown time"
            defender_note = (
                f" Windows Defender telemetry (read-only) matched ThreatName='{tname}' at {tdet_time}."
            )

        msg = (
            f"Target artifact for case '{case.case_id}' vanished from disk: '{case.target.path}' "
            f"(recorded size={case.target.size_bytes} bytes, mtime={mtime_str}).{defender_note}"
        )
        hint = (
            f"The file likely disappeared due to antivirus / Windows Defender quarantine.{defender_note} "
            "Do not execute the sample; copy a clean backup to a dedicated static-analysis folder and re-link "
            f"this case with `case_manage(action='rebind', case_id='{case.case_id}', target_path='<new_path>')`."
        )
        raise TargetVanishedError(
            msg,
            case_id=case.case_id,
            target_path=case.target.path,
            recovery_hint=hint,
            defender_detection=top_det,
        )

    def attach_child_case(
        self,
        parent_case_id: str,
        child_target_path: str | Path,
        *,
        relation: str = "embedded",
        name: str | None = None,
        inherit_notes: bool = True,
    ) -> tuple[Case, Case]:
        """Link a derived artifact (unpacked dump, embedded payload, dropped static file) as a child Case."""
        valid_relations = {"unpacked_dump", "embedded", "dropped_static"}
        rel = (relation or "embedded").strip().lower().replace("-", "_").replace(" ", "_")
        if rel not in valid_relations:
            raise ValueError(f"Unsupported relation '{relation}'. Valid: {sorted(valid_relations)}.")

        with self._lock:
            parent = self.get_case(parent_case_id)
            if parent is None:
                raise KeyError(f"Parent case '{parent_case_id}' was not found in '{self.cases_root}'.")

            child, _created = self.open_or_create_case(child_target_path, name=name)
            if child.case_id == parent.case_id:
                raise ValueError("Cannot attach a Case as a child of itself (identical SHA-256).")

            now = utc_now()
            child.parent_case_id = parent.case_id
            child.relation_to_parent = rel

            if inherit_notes and parent.notes:
                existing_inherited = {
                    str(n.get("inherited_from_note_id") or "")
                    for n in child.notes
                    if isinstance(n, dict)
                }
                for pnote in parent.notes[-10:]:
                    if not isinstance(pnote, dict):
                        continue
                    nid = str(pnote.get("id") or "")
                    if nid and nid in existing_inherited:
                        continue
                    child.notes.append(
                        {
                            "id": f"note_{len(child.notes) + 1:03d}",
                            "created_at": now.isoformat(),
                            "phase": child.phase.value,
                            "event": "inherited_from_parent",
                            "parent_case_id": parent.case_id,
                            "inherited_from_note_id": nid,
                            "text": f"[Inherited from {parent.case_id}] {pnote.get('text', '')}",
                        }
                    )

            child.notes.append(
                {
                    "id": f"note_{len(child.notes) + 1:03d}",
                    "created_at": now.isoformat(),
                    "phase": child.phase.value,
                    "event": "attached_to_parent",
                    "parent_case_id": parent.case_id,
                    "relation": rel,
                    "text": f"Attached as child of '{parent.case_id}' (relation='{rel}').",
                }
            )

            entry = {
                "case_id": child.case_id,
                "relation": rel,
                "filename": child.target.filename,
                "sha256": child.target.sha256,
                "size_bytes": child.target.size_bytes,
                "target_kind": child.target.target_kind.value,
                "attached_at": now.isoformat(),
            }
            existing_idx = next(
                (i for i, c in enumerate(parent.child_cases) if isinstance(c, dict) and c.get("case_id") == child.case_id),
                None,
            )
            if existing_idx is not None:
                parent.child_cases[existing_idx] = entry
            else:
                parent.child_cases.append(entry)

            parent.notes.append(
                {
                    "id": f"note_{len(parent.notes) + 1:03d}",
                    "created_at": now.isoformat(),
                    "phase": parent.phase.value,
                    "event": "child_attached",
                    "child_case_id": child.case_id,
                    "relation": rel,
                    "text": f"Attached child artifact '{child.target.filename}' ({child.case_id}, relation='{rel}').",
                }
            )

            child.updated_at = now
            parent.updated_at = now
            self._write_case_locked(child)
            self._write_case_locked(parent)
            return parent, child

    def resolve_case(
        self,
        *,
        case_id: str | None = None,
        target_path: str | Path | None = None,
        auto_create: bool = True,
        require_target_exists: bool = False,
    ) -> Case:
        """Resolve an existing Case via `case_id` or open/create (with SHA-256 auto-rebind) via `target_path`."""
        if case_id and case_id.strip():
            found = self.get_case(case_id.strip())
            if found is None:
                raise KeyError(f"Case '{case_id}' was not found in '{self.cases_root}'.")
            if target_path is not None and str(target_path).strip():
                resolved = validate_safe_path(
                    target_path,
                    allowed_roots=self.config.allowed_roots or None,
                    must_exist=True,
                    allow_dir=False,
                    max_file_size_bytes=self.config.max_file_size_bytes,
                )
                with self._lock:
                    if Path(found.target.path).is_file():
                        # Block 13 (A4): canonical artifact still exists -> use the alternate path for THIS call only.
                        found = self._apply_alternate_path_locked(found, resolved)
                    else:
                        # Original vanished (moved/quarantined) -> explicit, SHA-256-verified rebind.
                        found, _, _ = self._rebind_case_path_locked(found, resolved)
            if require_target_exists:
                self.verify_case_target_exists(found)
            return found
        if target_path is not None and str(target_path).strip():
            if not Path(str(target_path)).expanduser().is_file():
                vanished_case = self.find_by_path(target_path)
                if vanished_case is not None:
                    self.verify_case_target_exists(vanished_case)
            if auto_create:
                case, _ = self.open_or_create_case(target_path)
                return case
            resolved = validate_safe_path(
                target_path,
                allowed_roots=self.config.allowed_roots or None,
                must_exist=True,
                allow_dir=False,
                max_file_size_bytes=self.config.max_file_size_bytes,
            )
            sha256 = str(compute_hashes(resolved)["sha256"])
            with self._lock:
                found = self.find_by_sha256(sha256)
                if found is None:
                    raise KeyError(f"No existing Case found for target '{resolved}' (sha256={sha256[:12]}...).")
                if str(resolved) != found.target.path and Path(found.target.path).is_file():
                    return self._apply_alternate_path_locked(found, resolved)
                found, _, _ = self._rebind_case_path_locked(found, resolved, verified_sha256=sha256)
                return found
        raise ValueError("Either 'case_id' or 'target_path' must be provided.")

    def list_cases(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """List stored Cases ordered by most recently updated."""
        safe_limit = max(1, min(int(limit), 200))
        with self._lock:
            index = self._read_index_locked()
            rows = [{"case_id": cid, **meta} for cid, meta in index.items()]
            rows.sort(key=lambda r: str(r.get("updated_at", "")), reverse=True)
            return rows[:safe_limit]

    def export_case_bundle(
        self,
        case_id: str,
        *,
        findings: list[dict[str, Any]] | None = None,
        evidence_summaries: list[dict[str, Any]] | None = None,
        markdown_report: str | None = None,
        html_report: str | None = None,
        stix_bundle: dict[str, Any] | None = None,
        export_format: str = "json",
        output_path: str | Path | None = None,
    ) -> Path:
        """Write an export snapshot (JSON, Markdown, offline HTML, or STIX 2.1) inside `<case_dir>/exports/`."""
        case = self.get_case(case_id)
        if case is None:
            raise KeyError(f"Case '{case_id}' not found.")

        cdir = self.case_dir(case_id)
        exports_dir = cdir / "exports"
        exports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        fmt = export_format.strip().lower()

        if fmt == "stix":
            default_out = exports_dir / f"{case.case_id}_stix21.json"
            payload = stix_bundle or {"type": "bundle", "id": f"bundle--{case.case_id}", "objects": []}
            atomic_write_json(default_out, payload)
            if output_path is not None and str(output_path).strip():
                custom = Path(output_path).expanduser().resolve()
                atomic_write_json(custom, payload)
                return custom
            return default_out

        if fmt == "html":
            default_out = exports_dir / f"{case.case_id}_report.html"
            content = html_report or f"<!DOCTYPE html><html><body><h1>Case {case.case_id}</h1></body></html>\n"
            atomic_write_text(default_out, content)
            if output_path is not None and str(output_path).strip():
                custom = Path(output_path).expanduser().resolve()
                atomic_write_text(custom, content)
                return custom
            return default_out

        if fmt == "markdown":
            default_out = exports_dir / f"{case.case_id}_{stamp}.md"
            content = markdown_report or f"# Case {case.case_id}\n"
            atomic_write_text(default_out, content)
            if output_path is not None and str(output_path).strip():
                custom = Path(output_path).expanduser().resolve()
                atomic_write_text(custom, content)
                return custom
            return default_out

        default_out = exports_dir / f"{case.case_id}_{stamp}.json"
        payload = {
            "schema_version": "1.0",
            "exported_at": utc_now().isoformat(),
            "case": case.model_dump(mode="json"),
            "findings": findings or [],
            "evidence_index": evidence_summaries or [],
        }
        atomic_write_json(default_out, payload)
        if output_path is not None and str(output_path).strip():
            custom = Path(output_path).expanduser().resolve()
            atomic_write_json(custom, payload)
            return custom
        return default_out

    def _apply_alternate_path_locked(self, case: Case, resolved_alt: Path) -> Case:
        """Point `case.target.path` at a same-SHA-256 copy for one call without rewriting the Case identity."""
        alt_str = str(resolved_alt)
        if alt_str == case.target.path:
            return case
        actual_sha = str(compute_hashes(resolved_alt)["sha256"]).lower()
        if actual_sha != case.target.sha256.lower():
            raise ValueError(
                f"SHA-256 mismatch for case '{case.case_id}': case expects {case.target.sha256.lower()}, "
                f"but '{resolved_alt}' has {actual_sha}. Open a new case for a different artifact."
            )
        now_iso = utc_now().isoformat()
        known = next((a for a in case.target.alternate_paths if a.get("path") == alt_str), None)
        if known is None:
            case.target.alternate_paths.append(
                {"path": alt_str, "filename": resolved_alt.name, "first_used_at": now_iso, "last_used_at": now_iso}
            )
            case.target.alternate_paths = case.target.alternate_paths[-20:]
        else:
            known["last_used_at"] = now_iso
        canonical_path = case.target.path
        canonical_name = case.target.filename
        # Persist the alternate-path registry while the canonical path is still in place.
        self._write_case_locked(case)
        case._canonical_path = canonical_path
        case._canonical_filename = canonical_name
        case.target.path = alt_str
        return case

    def _write_case_locked(self, case: Case) -> None:
        cdir = self.case_dir(case.case_id)
        cdir.mkdir(parents=True, exist_ok=True)
        payload = case.model_dump(mode="json")
        if case._canonical_path:
            # Never persist a per-call alternate path as the Case identity (Block 13, A4).
            payload["target"]["path"] = case._canonical_path
            payload["target"]["filename"] = case._canonical_filename or payload["target"]["filename"]
        atomic_write_json(cdir / "case.json", payload)

        index = self._read_index_locked()
        index[case.case_id] = {
            "name": case.name,
            "filename": case.target.filename,
            "sha256": case.target.sha256,
            "target_kind": case.target.target_kind.value,
            "phase": case.phase.value,
            "recommended_playbook": case.recommended_playbook,
            "evidence_count": len(case.evidence_ids),
            "finding_count": len(case.finding_ids),
            "created_at": case.created_at.isoformat(),
            "updated_at": case.updated_at.isoformat(),
        }
        atomic_write_json(self.index_path, index)

    def _read_index_locked(self) -> dict[str, dict[str, Any]]:
        if not self.index_path.is_file():
            return {}
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
