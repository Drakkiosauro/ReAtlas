"""Single source of truth for ATT&CK aggregation across retained evidence and notebook findings (Block 13, A3).

Before Block 13 the Markdown/JSON report only looked at `Finding.mitre_attack`, so a case whose
`analyze_capabilities` evidence mapped `T1555.003` still printed "No ATT&CK techniques mapped yet".
Every report format now calls `aggregate_attack()` and shows the origin of each technique:

* `from_evidence` — technique emitted by a tool (capa/fast-path `attck_techniques`, `attck_ids`, YARA `mitre_attack`),
  with the `evidence_id` that produced it.
* `from_finding` — technique attached by the analyst/AI to a notebook `Finding`, with its `finding_id`.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

_TID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _clean(tid: Any) -> str | None:
    s = str(tid or "").strip().upper()
    return s if _TID_RE.match(s) else None


def _split_ids(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple, set)):
        vals = list(raw)
    else:
        vals = re.split(r"[,;\s]+", str(raw or ""))
    out: list[str] = []
    for v in vals:
        c = _clean(v.get("id") if isinstance(v, dict) else v)
        if c:
            out.append(c)
    return out


def evidence_attack_items(ev: Any) -> list[tuple[str, str, str]]:
    """Return `(technique_id, tactic, label)` tuples emitted by a single Evidence (dict or model)."""
    summary = ev.get("summary", {}) if isinstance(ev, dict) else (getattr(ev, "summary", None) or {})
    facets = ev.get("facets", {}) if isinstance(ev, dict) else (getattr(ev, "facets", None) or {})
    items: list[tuple[str, str, str]] = []
    for item in facets.get("attck_techniques") or []:
        if isinstance(item, dict):
            c = _clean(item.get("id"))
            if c:
                items.append((c, str(item.get("tactic") or ""), str(item.get("technique") or item.get("subtechnique") or "")))
        else:
            c = _clean(item)
            if c:
                items.append((c, "", ""))
    for key in ("attck_ids", "mitre_attack"):
        for c in _split_ids(summary.get(key)):
            items.append((c, "", ""))
    for m in facets.get("matches") or []:
        if isinstance(m, dict):
            for c in _split_ids(m.get("mitre_attack")):
                items.append((c, "", f"YARA {m.get('rule') or ''}".strip()))
    return items


def aggregate_attack(findings: Iterable[Any], evidences: Iterable[Any]) -> list[dict[str, Any]]:
    """Merge techniques from evidences and findings into a sorted list with explicit origins."""
    merged: dict[str, dict[str, Any]] = {}

    def _slot(tid: str) -> dict[str, Any]:
        return merged.setdefault(
            tid,
            {"id": tid, "label": "", "tactic": "", "origins": [], "evidence_ids": [], "finding_ids": []},
        )

    for ev in evidences:
        eid = str(ev.get("evidence_id") if isinstance(ev, dict) else getattr(ev, "evidence_id", "")) or ""
        prov = ev.get("provenance") if isinstance(ev, dict) else getattr(ev, "provenance", None)
        tool = (prov or {}).get("tool_name") if isinstance(prov, dict) else getattr(prov, "tool_name", "")
        if tool == "notebook_record":
            continue
        for tid, tactic, label in evidence_attack_items(ev):
            slot = _slot(tid)
            if "from_evidence" not in slot["origins"]:
                slot["origins"].append("from_evidence")
            if eid and eid not in slot["evidence_ids"]:
                slot["evidence_ids"].append(eid)
            if label and not slot["label"]:
                slot["label"] = label
            if tactic and not slot["tactic"]:
                slot["tactic"] = tactic

    for f in findings:
        fid = str(getattr(f, "finding_id", "") or (f.get("finding_id") if isinstance(f, dict) else ""))
        tids = getattr(f, "mitre_attack", None)
        if tids is None and isinstance(f, dict):
            tids = f.get("mitre_attack")
        for tid in _split_ids(tids or []):
            slot = _slot(tid)
            if "from_finding" not in slot["origins"]:
                slot["origins"].append("from_finding")
            if fid and fid not in slot["finding_ids"]:
                slot["finding_ids"].append(fid)
            if not slot["label"]:
                slot["label"] = str(getattr(f, "title", "") or "")

    return [merged[k] for k in sorted(merged)]
