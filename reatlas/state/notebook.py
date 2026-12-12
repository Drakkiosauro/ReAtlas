"""Persistent Investigation Notebook: epistemic Findings, notes, open questions, and report rendering."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Literal

from reatlas.core.schemas import (
    EpistemicKind,
    Evidence,
    Finding,
    FindingSeverity,
    FindingStatus,
    utc_now,
)
from reatlas.state.attack_agg import aggregate_attack
from reatlas.state.case_store import CaseStore, atomic_write_json, atomic_write_text
from reatlas.state.evidence_store import EvidenceStore
from reatlas.state.html_report import render_case_html_report


class EvidenceAnchorError(ValueError):
    """Raised when a Finding references non-existent or missing `evidence_id` anchors."""


class InvestigationNotebook:
    """Manages persistent anti-hallucination Findings, analyst notes, and structured reports."""

    def __init__(self, case_store: CaseStore, evidence_store: EvidenceStore) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self._lock = threading.RLock()

    def findings_path(self, case_id: str) -> Path:
        return self.case_store.case_dir(case_id) / "findings.json"

    def notebook_md_path(self, case_id: str) -> Path:
        return self.case_store.case_dir(case_id) / "notebook.md"

    def notebook_html_path(self, case_id: str) -> Path:
        return self.case_store.case_dir(case_id) / "notebook.html"

    def load_full_evidences(self, case_id: str, *, exclude_reports: bool = True) -> list[Evidence]:
        """Load full retained `Evidence` objects for a Case directly from `EvidenceStore`."""
        summaries = self.evidence_store.list_evidence(case_id=case_id, limit=500)
        loaded: list[Evidence] = []
        for row in summaries:
            eid = str(row.get("evidence_id") or "")
            if not eid:
                continue
            ev = self.evidence_store.get_evidence(eid, case_id=case_id)
            if ev is None:
                continue
            if exclude_reports and ev.provenance.tool_name == "notebook_record":
                continue
            loaded.append(ev)
        loaded.sort(key=lambda e: e.created_at)
        return loaded

    def render_html_string(self, case_id: str) -> tuple[str, dict[str, int]]:
        """Render the complete offline Dark Mode HTML5 report string and KPI counts for a Case."""
        with self._lock:
            case = self.case_store.get_case(case_id)
            if case is None:
                raise KeyError(f"Case '{case_id}' not found.")
            findings = self._load_findings_locked(case_id)
            evidences = self.load_full_evidences(case_id, exclude_reports=True)
        return render_case_html_report(case, findings, evidences)

    def add_finding(
        self,
        case_id: str,
        *,
        epistemic_kind: EpistemicKind | str,
        category: str,
        title: str,
        detail: str,
        confidence: float = 0.7,
        severity: FindingSeverity | str = FindingSeverity.INFO,
        status: FindingStatus | str = FindingStatus.OPEN,
        evidence_ids: list[str] | None = None,
        locations: list[str] | None = None,
        mitre_attack: list[str] | None = None,
        verify_evidence_exists: bool = True,
    ) -> Finding:
        """Validate and persist a new epistemic Finding anchored to real `evidence_id` records."""
        clean_title = (title or "").strip()
        clean_detail = (detail or "").strip()
        if not clean_title:
            raise ValueError("Finding 'title' is required and cannot be empty.")
        if not clean_detail:
            raise ValueError(
                "Finding 'detail' is required and cannot be empty (supply technical narrative in 'detail')."
            )
        kind_enum = EpistemicKind(epistemic_kind)
        sev_enum = FindingSeverity(severity)
        status_enum = FindingStatus(status)
        eids = [e.strip() for e in (evidence_ids or []) if e and e.strip()]

        with self._lock:
            case = self.case_store.get_case(case_id)
            if case is None:
                raise KeyError(f"Case '{case_id}' not found.")

            if verify_evidence_exists and eids:
                missing = [
                    eid for eid in eids if self.evidence_store.get_evidence(eid, case_id=case_id) is None
                ]
                if missing:
                    known = ", ".join(case.evidence_ids[-10:]) or "(none yet)"
                    raise EvidenceAnchorError(
                        f"Referenced evidence_id(s) not found in case '{case_id}': {', '.join(missing)}. "
                        f"Available evidence_ids: {known}."
                    )

            findings = self._load_findings_locked(case_id)
            next_num = self._next_finding_number(findings)
            now = utc_now()

            finding = Finding(
                finding_id=f"fnd_{next_num:03d}",
                case_id=case_id,
                created_at=now,
                updated_at=now,
                epistemic_kind=kind_enum,
                category=category.strip() or "general",
                title=title.strip(),
                detail=detail.strip(),
                severity=sev_enum,
                confidence=float(confidence),
                status=status_enum,
                evidence_ids=eids,
                locations=[loc.strip() for loc in (locations or []) if loc and loc.strip()],
                mitre_attack=[tid.strip().upper() for tid in (mitre_attack or []) if tid and tid.strip()],
            )

            findings.append(finding)
            self._save_findings_locked(case_id, findings)

            if finding.finding_id not in case.finding_ids:
                case.finding_ids.append(finding.finding_id)
            self.case_store.save_case(case)
            return finding

    def update_finding(
        self,
        case_id: str,
        finding_id: str,
        *,
        status: FindingStatus | str | None = None,
        confidence: float | None = None,
        severity: FindingSeverity | str | None = None,
        detail: str | None = None,
        evidence_ids: list[str] | None = None,
        locations: list[str] | None = None,
        mitre_attack: list[str] | None = None,
        superseded_by: str | None = None,
        verify_evidence_exists: bool = True,
    ) -> Finding:
        """Update an existing Finding while re-enforcing all Pydantic epistemic invariants."""
        with self._lock:
            case = self.case_store.get_case(case_id)
            if case is None:
                raise KeyError(f"Case '{case_id}' not found.")

            findings = self._load_findings_locked(case_id)
            target_idx = next((i for i, f in enumerate(findings) if f.finding_id == finding_id), None)
            if target_idx is None:
                raise KeyError(f"Finding '{finding_id}' not found in case '{case_id}'.")

            current = findings[target_idx].model_dump()
            if status is not None:
                current["status"] = FindingStatus(status)
            if confidence is not None:
                current["confidence"] = float(confidence)
            if severity is not None:
                current["severity"] = FindingSeverity(severity)
            if detail is not None:
                if not detail.strip():
                    raise ValueError("Updated Finding 'detail' cannot be empty.")
                current["detail"] = detail.strip()
            if evidence_ids is not None:
                cleaned = [e.strip() for e in evidence_ids if e and e.strip()]
                if verify_evidence_exists and cleaned:
                    missing = [
                        eid for eid in cleaned if self.evidence_store.get_evidence(eid, case_id=case_id) is None
                    ]
                    if missing:
                        raise EvidenceAnchorError(
                            f"Referenced evidence_id(s) not found in case '{case_id}': {', '.join(missing)}."
                        )
                current["evidence_ids"] = cleaned
            if locations is not None:
                current["locations"] = [loc.strip() for loc in locations if loc and loc.strip()]
            if mitre_attack is not None:
                current["mitre_attack"] = [tid.strip().upper() for tid in mitre_attack if tid and tid.strip()]
            if superseded_by is not None:
                current["superseded_by"] = superseded_by.strip() or None
                if status is None:
                    current["status"] = FindingStatus.SUPERSEDED
            current["updated_at"] = utc_now()

            updated = Finding.model_validate(current)
            findings[target_idx] = updated
            self._save_findings_locked(case_id, findings)
            self.case_store.save_case(case)
            return updated

    def list_findings(
        self,
        case_id: str,
        *,
        epistemic_kind: str | None = None,
        category: str | None = None,
        status: str | None = None,
    ) -> list[Finding]:
        """List Findings in a Case with optional filtering."""
        with self._lock:
            findings = self._load_findings_locked(case_id)
            if epistemic_kind:
                kind_val = epistemic_kind.strip().lower()
                findings = [f for f in findings if f.epistemic_kind.value == kind_val]
            if category:
                cat_val = category.strip().lower()
                findings = [f for f in findings if f.category.lower() == cat_val]
            if status:
                st_val = status.strip().lower()
                findings = [f for f in findings if f.status.value == st_val]
            return findings

    def add_note(self, case_id: str, text: str, *, phase: str | None = None) -> dict[str, Any]:
        """Append a timestamped analyst note to the Case."""
        clean = (text or "").strip()
        if not clean:
            raise ValueError("Note text cannot be empty.")
        with self._lock:
            case = self.case_store.get_case(case_id)
            if case is None:
                raise KeyError(f"Case '{case_id}' not found.")
            note = {
                "id": f"note_{len(case.notes) + 1:03d}",
                "created_at": utc_now().isoformat(),
                "phase": (phase or case.phase.value),
                "text": clean,
            }
            case.notes.append(note)
            self.case_store.save_case(case)
            return note

    def add_question(self, case_id: str, question: str) -> list[str]:
        """Record an explicit open question / residual gap in the Case."""
        clean = (question or "").strip()
        if not clean:
            raise ValueError("Question text cannot be empty.")
        with self._lock:
            case = self.case_store.get_case(case_id)
            if case is None:
                raise KeyError(f"Case '{case_id}' not found.")
            if clean not in case.open_questions:
                case.open_questions.append(clean)
                self.case_store.save_case(case)
            return list(case.open_questions)

    def render_report(
        self,
        case_id: str,
        *,
        report_format: Literal["markdown", "json", "html"] = "markdown",
        output_path: str | Path | None = None,
    ) -> str | dict[str, Any]:
        """Render the complete Investigation Notebook in Markdown, structured JSON, or offline Dark Mode HTML."""
        fmt = (report_format or "markdown").strip().lower()
        if fmt == "html":
            html_text, kpis = self.render_html_string(case_id)
            default_path = self.notebook_html_path(case_id)
            atomic_write_text(default_path, html_text)
            final_path = default_path
            if output_path is not None and str(output_path).strip():
                custom = Path(output_path).expanduser().resolve()
                atomic_write_text(custom, html_text)
                final_path = custom
            return {
                "format": "html",
                "report_path": str(final_path),
                "notebook_html_path": str(default_path),
                "size_bytes": len(html_text.encode("utf-8")),
                "kpis": kpis,
            }

        with self._lock:
            case = self.case_store.get_case(case_id)
            if case is None:
                raise KeyError(f"Case '{case_id}' not found.")
            findings = self._load_findings_locked(case_id)
            evidences = self.evidence_store.list_evidence(case_id=case_id, limit=500)
        full_evidences = self.load_full_evidences(case_id, exclude_reports=True)

        observations = [f for f in findings if f.epistemic_kind == EpistemicKind.OBSERVATION]
        inferences = [f for f in findings if f.epistemic_kind == EpistemicKind.INFERENCE]
        unknowns = [f for f in findings if f.epistemic_kind == EpistemicKind.UNKNOWN]
        # Block 13 (A3): aggregate ATT&CK from retained evidence AND findings, with explicit origin.
        attack_rows = aggregate_attack(findings, full_evidences)
        mitre_all = [row["id"] for row in attack_rows]

        if fmt == "json":
            payload = {
                "case": case.model_dump(mode="json"),
                "mitre_attack": mitre_all,
                "mitre_attack_detail": attack_rows,
                "evidence_inventory": evidences,
                "observations": [f.model_dump(mode="json") for f in observations],
                "inferences": [f.model_dump(mode="json") for f in inferences],
                "residual_unknowns": [f.model_dump(mode="json") for f in unknowns],
                "open_questions": list(case.open_questions),
                "notes": list(case.notes),
            }
            if output_path is not None and str(output_path).strip():
                atomic_write_json(Path(output_path).expanduser().resolve(), payload)
            return payload

        lines: list[str] = [
            f"# ReAtlas Investigation Report — {case.name} (`{case.case_id}`)",
            "",
            "## 1. Target Profile",
            f"- **Filename**: `{case.target.filename}`",
            f"- **Path**: `{case.target.path}`",
            *(
                ["- **Alternate Paths (same SHA-256, per-call only)**: "
                 + ", ".join(f"`{a.get('path')}`" for a in case.target.alternate_paths)]
                if case.target.alternate_paths
                else []
            ),
            f"- **Size**: `{case.target.size_bytes}` bytes",
            f"- **SHA-256**: `{case.target.sha256}`",
            f"- **MD5**: `{case.target.md5}`",
            f"- **Target Kind**: `{case.target.target_kind.value}`",
            f"- **Phase**: `{case.phase.value}`",
            f"- **Recommended Playbook**: `{case.recommended_playbook or 'unassigned'}`",
            f"- **Packed / VM Protected**: `{case.target.is_packed_or_vm}` ({case.target.detected_protector or 'none detected'})",
            f"- **Degraded Engines**: `{', '.join(case.degraded_engines) if case.degraded_engines else 'none'}`",
            "",
            "## 2. MITRE ATT&CK Coverage",
            *(
                ["| Technique | Label | Origin | Evidence / Finding IDs |", "|---|---|---|---|"]
                + [
                    f"| `{r['id']}` | {r['label'] or '-'} | {', '.join(r['origins'])} | "
                    + ", ".join(f"`{x}`" for x in (r['evidence_ids'] + r['finding_ids']))
                    + " |"
                    for r in attack_rows
                ]
                if attack_rows
                else ["_No ATT&CK techniques mapped in retained evidence or findings._"]
            ),
            "",
            "## 3. Observations (Direct Evidence-Anchored Facts)",
        ]
        lines.extend(self._format_findings_md(observations, empty_msg="_No observations recorded yet._"))

        lines.extend(["", "## 4. Inferences & Hypotheses"])
        lines.extend(self._format_findings_md(inferences, empty_msg="_No inferences recorded yet._"))

        lines.extend(["", "## 5. Residual Unknowns & Open Questions (Epistemic Gaps)"])
        lines.extend(self._format_findings_md(unknowns, empty_msg="_No residual unknowns logged yet._"))
        if case.open_questions:
            lines.append("")
            lines.append("### Open Questions")
            for q in case.open_questions:
                lines.append(f"- [ ] {q}")

        lines.extend(["", "## 6. Retained Evidence Inventory"])
        if not evidences:
            lines.append("_No evidence artifacts retained yet._")
        else:
            lines.append("| Evidence ID | Tool | Engine | Completeness | Facets |")
            lines.append("|---|---|---|---|---|")
            for ev in evidences:
                facet_str = ", ".join(f"{f['name']}({f['total_items']})" for f in ev.get("facets", []))
                lines.append(
                    f"| `{ev['evidence_id']}` | `{ev['tool_name']}` | `{ev['engine']}` | "
                    f"`{ev['completeness']}` | {facet_str or '-'} |"
                )

        if case.notes:
            lines.extend(["", "## 7. Analyst Notes"])
            for note in case.notes:
                lines.append(f"- **[{note['id']} | {note.get('phase', '')}]** {note['text']}")

        md = "\n".join(lines) + "\n"
        atomic_write_text(self.notebook_md_path(case_id), md)
        if output_path is not None and str(output_path).strip():
            atomic_write_text(Path(output_path).expanduser().resolve(), md)
        return md

    @staticmethod
    def _format_findings_md(items: list[Finding], *, empty_msg: str) -> list[str]:
        if not items:
            return [empty_msg]
        out: list[str] = []
        for f in items:
            anchors = ", ".join(f"`{eid}`" for eid in f.evidence_ids) if f.evidence_ids else "_none_"
            locs = ", ".join(f"`{loc}`" for loc in f.locations) if f.locations else "-"
            attck = ", ".join(f"`{t}`" for t in f.mitre_attack) if f.mitre_attack else "-"
            out.append(
                f"- **[{f.finding_id}] {f.title}** "
                f"(`severity={f.severity.value}`, `confidence={f.confidence:.2f}`, `status={f.status.value}`, `category={f.category}`)\n"
                f"  - {f.detail}\n"
                f"  - **Evidence**: {anchors} | **Locations**: {locs} | **ATT&CK**: {attck}"
            )
        return out

    def _load_findings_locked(self, case_id: str) -> list[Finding]:
        fpath = self.findings_path(case_id)
        if not fpath.is_file():
            return []
        raw = json.loads(fpath.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        return [Finding.model_validate(item) for item in raw]

    def _save_findings_locked(self, case_id: str, findings: list[Finding]) -> None:
        atomic_write_json(
            self.findings_path(case_id),
            [f.model_dump(mode="json") for f in findings],
        )

    @staticmethod
    def _next_finding_number(findings: list[Finding]) -> int:
        highest = 0
        for f in findings:
            parts = f.finding_id.split("_")
            if len(parts) == 2 and parts[1].isdigit():
                highest = max(highest, int(parts[1]))
        return highest + 1
