"""Self-contained offline Forensic/SOC Dark Mode HTML5 report renderer for ReAtlas.

Design & Security Guarantees:
- 100% offline & self-contained HTML5/CSS3/vanilla-JS (zero external CDNs, stylesheets, scripts, or fonts).
- Industrial Dark Mode aesthetic (`#0B0C0A` surface, 1px hairline borders, tabular monospace numerics,
  emerald `#00E676` primary signal, amber `#FFB800` warning/inference, red `#FF3B30` alert/>7.2 entropy).
- Strict Anti-XSS: every untrusted string (binary metadata, strings, IOCs, findings, notes, filenames)
  is escaped via `html.escape(..., quote=True)`; embedded JSON neutralizes `<`, `>`, `&`, U+2028, U+2029;
  clipboard actions read from escaped `data-*` attributes or safe JSON blocks rather than inline JS literals.
- Clean `@media print` rules for direct Print / Save PDF export.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from typing import Any

from reatlas import __version__
from reatlas.core.schemas import Case, EpistemicKind, Evidence, Finding

_HIGH_ENTROPY_THRESHOLD = 7.2
_MAX_HTML_IOCS = 1000
_PACKER_SECTION_TOKENS = (
    "vmp",
    "themida",
    "winlic",
    "upx",
    "enigma",
    "aspack",
    "petite",
    "mpress",
    "packed",
    "fsg",
    "mew",
    "obsidium",
    "nsp",
)
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_KIND_ORDER = {"observation": 0, "inference": 1, "unknown": 2}
_SAFE_DOM_ID_RE = re.compile(r"[^A-Za-z0-9_\-]")


def _esc(value: Any) -> str:
    """Strictly HTML-escape any value for safe text/attribute interpolation."""
    text = "" if value is None else str(value)
    text = text.replace("\x00", "")
    return html.escape(text, quote=True)


def _dom_id(prefix: str, raw: str) -> str:
    slug = _SAFE_DOM_ID_RE.sub("_", str(raw or ""))
    return f"{prefix}-{slug}"


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside `<script type='application/json'>`."""
    raw = json.dumps(obj, ensure_ascii=False, default=str)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _format_bytes(size: int) -> str:
    val = max(0, int(size))
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024:.2f} KB ({val:,} B)"
    return f"{val / (1024 * 1024):.2f} MB ({val:,} B)"


def _is_anomalous_section_name(name: str) -> bool:
    low = (name or "").strip().lower()
    return any(tok in low for tok in _PACKER_SECTION_TOKENS)


def extract_report_context(
    case: Case,
    findings: list[Finding],
    evidences: list[Evidence],
) -> dict[str, Any]:
    """Consolidate Case, Findings, and full Evidence facets into a clean rendering context."""
    ev_sorted = sorted(evidences, key=lambda e: e.created_at)

    # 1. Sections & Entropy (from latest triage_binary + detect_protections)
    sections: list[dict[str, Any]] = []
    anomalous_section_names: set[str] = set()
    die_detections: list[dict[str, Any]] = []

    for ev in reversed(ev_sorted):
        if ev.provenance.tool_name == "detect_protections":
            if not die_detections:
                raw_die = ev.facets.get("die_detections")
                if isinstance(raw_die, list):
                    die_detections = [d for d in raw_die if isinstance(d, dict)][:30]
            raw_anom = ev.facets.get("section_anomalies")
            if isinstance(raw_anom, list):
                for a in raw_anom:
                    if isinstance(a, dict) and a.get("section"):
                        anomalous_section_names.add(str(a["section"]))
            if not sections:
                emap = ev.facets.get("entropy_map")
                if isinstance(emap, list) and emap:
                    for row in emap:
                        if isinstance(row, dict) and "entropy" in row:
                            sec_name = str(row.get("name") or row.get("section") or "region")
                            ent = float(row.get("entropy") or 0.0)
                            sections.append(
                                {
                                    "name": sec_name,
                                    "entropy": round(ent, 3),
                                    "size": int(row.get("size") or 0),
                                    "perms": str(row.get("permissions") or row.get("status") or ""),
                                    "is_wx": False,
                                    "high_entropy": ent >= _HIGH_ENTROPY_THRESHOLD,
                                    "anomalous_name": _is_anomalous_section_name(sec_name)
                                    or sec_name in anomalous_section_names,
                                }
                            )

    pe_forensics: dict[str, Any] = {}
    for ev in reversed(ev_sorted):
        if ev.provenance.tool_name == "triage_binary":
            if not pe_forensics and isinstance(ev.facets.get("pe_forensics"), dict):
                pe_forensics = dict(ev.facets["pe_forensics"])
            raw_secs = ev.facets.get("sections")
            if isinstance(raw_secs, list) and raw_secs:
                sections = []
                for s in raw_secs:
                    if not isinstance(s, dict):
                        continue
                    sec_name = str(s.get("name") or "(unnamed)")
                    ent = float(s.get("entropy") or 0.0)
                    perms = str(s.get("permissions") or s.get("flags") or "")
                    perm_low = perms.lower()
                    is_wx = bool(
                        s.get("is_wx")
                        or s.get("writable_executable")
                        or ("w" in perm_low and "x" in perm_low)
                    )
                    sections.append(
                        {
                            "name": sec_name,
                            "entropy": round(ent, 3),
                            "size": int(s.get("raw_size") or s.get("size") or s.get("virtual_size") or 0),
                            "perms": perms or "-",
                            "is_wx": is_wx,
                            "high_entropy": ent >= _HIGH_ENTROPY_THRESHOLD,
                            "anomalous_name": _is_anomalous_section_name(sec_name)
                            or sec_name in anomalous_section_names,
                        }
                    )
                break

    # 2. MITRE ATT&CK, MBC, Capabilities, and YARA matches
    attck_by_tactic: dict[str, dict[str, dict[str, Any]]] = {}
    attck_ids: set[str] = set()
    mbc_items: list[dict[str, Any]] = []
    seen_mbc: set[str] = set()
    capabilities_list: list[dict[str, Any]] = []
    seen_cap: set[str] = set()
    yara_matches: list[dict[str, Any]] = []
    seen_yara: set[str] = set()

    def _add_attck(tid: str, *, tactic: str = "Mapped Techniques", technique: str = "", source: str = "") -> None:
        clean_id = (tid or "").strip().upper()
        if not clean_id:
            return
        attck_ids.add(clean_id)
        tac = (tactic or "Mapped Techniques").strip() or "Mapped Techniques"
        bucket = attck_by_tactic.setdefault(tac, {})
        if clean_id not in bucket:
            bucket[clean_id] = {
                "id": clean_id,
                "tactic": tac,
                "technique": technique.strip(),
                "sources": [source] if source else [],
            }
        else:
            if technique and not bucket[clean_id]["technique"]:
                bucket[clean_id]["technique"] = technique.strip()
            if source and source not in bucket[clean_id]["sources"]:
                bucket[clean_id]["sources"].append(source)

    for f in findings:
        for tid in f.mitre_attack:
            _add_attck(tid, tactic="Notebook Findings", source=f.finding_id)

    for ev in ev_sorted:
        if ev.provenance.tool_name == "analyze_capabilities":
            for item in ev.facets.get("attck_techniques") or []:
                if isinstance(item, dict):
                    _add_attck(
                        str(item.get("id") or ""),
                        tactic=str(item.get("tactic") or "ATT&CK"),
                        technique=str(item.get("technique") or item.get("subtechnique") or ""),
                        source=ev.evidence_id,
                    )
                elif isinstance(item, str):
                    _add_attck(item, tactic="ATT&CK", source=ev.evidence_id)

            for mbc in ev.facets.get("mbc_behaviors") or []:
                if isinstance(mbc, dict):
                    mid = str(mbc.get("id") or mbc.get("behavior") or "")
                    if mid and mid not in seen_mbc:
                        seen_mbc.add(mid)
                        mbc_items.append(
                            {
                                "id": str(mbc.get("id") or ""),
                                "objective": str(mbc.get("objective") or ""),
                                "behavior": str(mbc.get("behavior") or ""),
                                "method": str(mbc.get("method") or ""),
                                "evidence_id": ev.evidence_id,
                            }
                        )

            for cap in ev.facets.get("capabilities") or []:
                if isinstance(cap, dict):
                    cname = str(cap.get("name") or cap.get("rule") or "")
                    if cname and cname not in seen_cap:
                        seen_cap.add(cname)
                        capabilities_list.append(
                            {
                                "name": cname,
                                "namespace": str(cap.get("namespace") or "uncategorized"),
                                "match_count": int(cap.get("match_count") or len(cap.get("addresses") or []) or 1),
                                "evidence_id": ev.evidence_id,
                            }
                        )

        elif ev.provenance.tool_name == "scan_yara":
            for ym in ev.facets.get("matches") or []:
                if not isinstance(ym, dict):
                    continue
                rname = str(ym.get("rule") or "")
                if not rname or rname in seen_yara:
                    continue
                seen_yara.add(rname)
                meta = ym.get("meta") if isinstance(ym.get("meta"), dict) else {}
                y_attck = str(meta.get("mitre_attack") or ym.get("mitre_attack") or "")
                for tok in re.split(r"[,\s]+", y_attck):
                    if tok.upper().startswith("T") and len(tok) >= 5:
                        _add_attck(tok, tactic="YARA Mapped", technique=rname, source=ev.evidence_id)
                yara_matches.append(
                    {
                        "rule": rname,
                        "category": str(ym.get("category") or meta.get("category") or "custom"),
                        "severity": str(meta.get("severity") or ym.get("severity") or "medium").lower(),
                        "description": str(meta.get("description") or ""),
                        "mitre_attack": y_attck,
                        "evidence_id": ev.evidence_id,
                    }
                )

    # 3. Consolidated IOCs (from extract_strings_iocs + script list_code_units / inspect_code)
    iocs: list[dict[str, Any]] = []
    seen_iocs: set[tuple[str, str]] = set()
    ioc_categories: set[str] = set()
    for ev in ev_sorted:
        raw_pools: list[Any] = []
        if isinstance(ev.facets.get("iocs"), list):
            raw_pools.append(ev.facets["iocs"])
        if ev.provenance.engine == "static_script_analyzer" and isinstance(ev.facets.get("strings_referenced"), list):
            raw_pools.append(ev.facets["strings_referenced"])
        for pool in raw_pools:
            for row in pool:
                if not isinstance(row, dict):
                    continue
                itype = str(row.get("type") or "").strip().lower()
                ival = str(row.get("value") or "").strip()
                if not itype or not ival:
                    continue
                key = (itype, ival.lower())
                if key in seen_iocs:
                    continue
                seen_iocs.add(key)
                ioc_categories.add(itype)
                iocs.append(
                    {
                        "type": itype,
                        "value": ival,
                        "source": str(row.get("source") or ev.provenance.tool_name),
                        "scope": str(row.get("scope") or ""),
                        "evidence_id": ev.evidence_id,
                    }
                )
                if len(iocs) >= _MAX_HTML_IOCS:
                    break

    # 4. Findings sorted by epistemic kind & severity
    ordered_findings = sorted(
        findings,
        key=lambda f: (
            _KIND_ORDER.get(f.epistemic_kind.value, 9),
            _SEVERITY_ORDER.get(f.severity.value, 9),
            f.finding_id,
        ),
    )
    obs_count = sum(1 for f in findings if f.epistemic_kind == EpistemicKind.OBSERVATION)
    inf_count = sum(1 for f in findings if f.epistemic_kind == EpistemicKind.INFERENCE)
    unk_count = sum(1 for f in findings if f.epistemic_kind == EpistemicKind.UNKNOWN)

    kpis = {
        "observations": obs_count,
        "inferences": inf_count,
        "unknowns": unk_count,
        "evidences": len(ev_sorted),
        "iocs": len(iocs),
        "mitre_attack": len(attck_ids),
        "yara_matches": len(yara_matches),
        "capabilities": len(capabilities_list),
    }

    return {
        "case": case,
        "findings": ordered_findings,
        "evidences": ev_sorted,
        "sections": sections,
        "pe_forensics": pe_forensics,
        "die_detections": die_detections,
        "attck_by_tactic": attck_by_tactic,
        "attck_ids": sorted(attck_ids),
        "mbc_items": mbc_items,
        "capabilities": capabilities_list,
        "yara_matches": yara_matches,
        "iocs": iocs,
        "ioc_categories": sorted(ioc_categories),
        "kpis": kpis,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


def render_case_html_report(
    case: Case,
    findings: list[Finding],
    evidences: list[Evidence],
) -> tuple[str, dict[str, int]]:
    """Render a 100% offline, anti-XSS Dark Mode Forensic HTML5 report and return `(html_text, kpis)`."""
    ctx = extract_report_context(case, findings, evidences)
    kpis: dict[str, int] = ctx["kpis"]
    ev_id_set = {e.evidence_id for e in ctx["evidences"]}

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>ReAtlas Case Report — {_esc(case.name)} ({_esc(case.case_id)})</title>
<style>
{_CSS_STYLESHEET}
</style>
</head>
<body>
<div class="shell">
  {_render_header(case, ctx["generated_at"], ctx["pe_forensics"])}
  {_render_kpi_strip(kpis)}
  {_render_what_to_do_panel(ctx)}
  {_render_lineage_panel(case)}
  {_render_entropy_panel(ctx["sections"], ctx["die_detections"])}
  {_render_mitre_and_capabilities(ctx["attck_by_tactic"], ctx["mbc_items"], ctx["capabilities"], ctx["yara_matches"])}
  {_render_iocs_panel(ctx["iocs"], ctx["ioc_categories"])}
  {_render_findings_panel(ctx["findings"], ev_id_set)}
  {_render_evidence_gallery(ctx["evidences"])}
  {_render_notes_and_questions(case)}
  <footer class="report-footer">
    <span>ReAtlas v{_esc(__version__)} — Defensive Reverse Engineering &amp; Forensic Triage</span>
    <span>Generated {_esc(ctx["generated_at"])} | Offline self-contained artifact</span>
  </footer>
</div>

<script type="application/json" id="reatlas-iocs-json">{_safe_json_for_script([r["value"] for r in ctx["iocs"]])}</script>
<script>
{_VANILLA_JS}
</script>
</body>
</html>
"""
    return html_doc, kpis


# ----------------------------------------------------------------------
# HTML Section Builders (strictly escaped)
# ----------------------------------------------------------------------
def _render_header(case: Case, generated_at: str, pe_forensics: dict[str, Any] | None = None) -> str:
    t = case.target
    pf = pe_forensics or {}
    packed_badge = (
        f'<span class="badge badge-danger">PACKED / VM: {_esc(t.detected_protector or "HEURISTIC ALERT")}</span>'
        if t.is_packed_or_vm
        else '<span class="badge badge-ok">UNPACKED / STANDARD</span>'
    )
    degraded_html = (
        "".join(f'<span class="badge badge-warn">{_esc(d)}</span>' for d in case.degraded_engines)
        if case.degraded_engines
        else '<span class="muted">none</span>'
    )

    def _hash_row(label: str, val: str) -> str:
        return (
            '<div class="hash-row">'
            f'<span class="hash-label">{_esc(label)}</span>'
            f'<code class="hash-val">{_esc(val)}</code>'
            f'<button type="button" class="btn btn-sm copy-btn" data-copy="{_esc(val)}">Copy</button>'
            "</div>"
        )

    imphash_val = str(pf.get("imphash") or "").strip()
    imphash_row = _hash_row("IMPHASH", imphash_val) if imphash_val else ""

    pe_strip_html = ""
    if pf:
        ts = dict(pf.get("compile_timestamp") or {})
        ts_utc = str(ts.get("utc") or "0 (unset)")
        ts_anom = bool(ts.get("forged_or_anomalous_timestamp", False))
        ts_reason = str(ts.get("anomaly_reason") or "")
        if ts_anom:
            ts_badge_cls = "badge-warn" if "reproducible" in ts_reason else "badge-danger"
            ts_html = f'<code>{_esc(ts_utc)}</code> <span class="badge {ts_badge_cls}">{_esc(ts_reason or "ANOMALOUS")}</span>'
        else:
            ts_html = f'<code>{_esc(ts_utc)}</code> <span class="badge badge-ok">VALID</span>'

        manifest = dict(pf.get("manifest") or {})
        if manifest.get("present"):
            lvl = str(manifest.get("requested_execution_level") or "unspecified")
            lvl_cls = (
                "badge-danger"
                if lvl.lower() == "requireadministrator"
                else ("badge-warn" if lvl.lower() == "highestavailable" else "badge-ok")
            )
            ui_tag = ' <span class="badge badge-warn">uiAccess=true</span>' if manifest.get("ui_access") else ""
            ident = dict(manifest.get("assembly_identity") or {})
            ident_name = f' <code>{_esc(ident["name"])}</code>' if ident.get("name") else ""
            uac_html = f'<span class="badge {lvl_cls}">{_esc(lvl)}</span>{ui_tag}{ident_name}'
        else:
            uac_html = '<span class="muted">No RT_MANIFEST</span>'

        auth = dict(pf.get("authenticode") or {})
        if auth.get("is_signed"):
            subj = str(auth.get("subject") or "Embedded PKCS#7 Certificate")
            tbl_sz = int(auth.get("certificate_table_size") or 0)
            auth_html = f'<span class="badge badge-ok">SIGNED ({tbl_sz:,} B)</span> <code>{_esc(subj[:90])}</code>'
        else:
            auth_html = '<span class="badge badge-neutral">UNSIGNED (no embedded Authenticode)</span>'

        tls_list = list(pf.get("tls_callbacks") or [])
        if tls_list:
            tls_preview = ", ".join(str(a) for a in tls_list[:4])
            tls_html = f'<span class="badge badge-danger">{len(tls_list)} PRE-ENTRY</span> <code>{_esc(tls_preview)}</code>'
        else:
            tls_html = '<span class="muted">0 callbacks</span>'

        ver = dict(pf.get("version_info") or {})
        if ver.get("present"):
            ver_parts = []
            for k in ("FileDescription", "CompanyName", "OriginalFilename", "FileVersion", "ProductName"):
                if ver.get(k):
                    ver_parts.append(f"{k}: {ver[k]}")
            ver_html = " | ".join(_esc(p) for p in ver_parts[:4]) or '<span class="muted">present</span>'
        else:
            ver_html = '<span class="muted">No VS_VERSION_INFO</span>'

        pdb_val = str(pf.get("pdb_path") or "")
        rich_cnt = int((pf.get("rich_header") or {}).get("entries_count") or 0)
        res_types = [
            f'{r.get("type")}({r.get("count")})'
            for r in ((pf.get("resources_summary") or {}).get("by_type") or [])[:5]
            if isinstance(r, dict)
        ]
        diag_parts = []
        if pdb_val:
            diag_parts.append(f"PDB: <code>{_esc(pdb_val)}</code>")
        diag_parts.append(f"Rich: <code>{rich_cnt}</code>")
        if res_types:
            diag_parts.append(f"Resources: <code>{_esc(', '.join(res_types))}</code>")
        diag_html = " <span class=\"sep\">|</span> ".join(diag_parts)

        pe_strip_html = f"""
  <div class="meta-grid" aria-label="PE Forensic Metadata">
    <div class="meta-cell">
      <span class="meta-k">Compile Timestamp (UTC)</span>
      <span class="meta-v">{ts_html}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">UAC / Windows Manifest</span>
      <span class="meta-v">{uac_html}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">Authenticode Signature</span>
      <span class="meta-v">{auth_html}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">TLS Callbacks</span>
      <span class="meta-v">{tls_html}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">Version Info (VS_VERSION_INFO)</span>
      <span class="meta-v">{ver_html}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">PDB / Rich / Resources</span>
      <span class="meta-v">{diag_html}</span>
    </div>
  </div>"""

    return f"""
<header class="panel exec-header">
  <div class="header-top">
    <div class="brand-block">
      <div class="brand-tag">REATLAS CASE REPORT</div>
      <h1>{_esc(case.name)}</h1>
      <div class="subline">
        <span>Case ID: <code>{_esc(case.case_id)}</code></span>
        <span class="sep">|</span>
        <span>Updated: <code>{_esc(case.updated_at.strftime("%Y-%m-%d %H:%M UTC"))}</code></span>
        <span class="sep">|</span>
        <span>Phase: <code>{_esc(case.phase.value)}</code></span>
      </div>
    </div>
    <div class="header-actions no-print">
      <button type="button" class="btn btn-primary" id="btn-print">Print / Save PDF</button>
    </div>
  </div>

  <div class="meta-grid">
    <div class="meta-cell">
      <span class="meta-k">Target File</span>
      <span class="meta-v"><code>{_esc(t.filename)}</code></span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">Target Kind / Arch</span>
      <span class="meta-v"><code>{_esc(t.target_kind.value)}</code> / <code>{_esc(t.arch or "unknown")}</code></span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">File Size</span>
      <span class="meta-v">{_esc(_format_bytes(t.size_bytes))}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">Playbook</span>
      <span class="meta-v"><code>{_esc(case.recommended_playbook or "unassigned")}</code></span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">Protection / VM Status</span>
      <span class="meta-v">{packed_badge}</span>
    </div>
    <div class="meta-cell">
      <span class="meta-k">Degraded Engines</span>
      <span class="meta-v">{degraded_html}</span>
    </div>
  </div>{pe_strip_html}

  <div class="hash-box">
    {_hash_row("SHA-256", t.sha256)}
    {_hash_row("SHA-1", t.sha1)}
    {_hash_row("MD5", t.md5)}
    {imphash_row}
  </div>
</header>
"""


def _render_kpi_strip(kpis: dict[str, int]) -> str:
    cards = [
        ("Observations", kpis["observations"], "kpi-ok", "Direct evidence facts"),
        ("Inferences", kpis["inferences"], "kpi-warn", "Anchored hypotheses"),
        ("Residual Unknowns", kpis["unknowns"], "kpi-neutral", "Explicit gaps"),
        ("Retained Evidences", kpis["evidences"], "kpi-accent", "Disk-persisted handles"),
        ("Extracted IOCs", kpis["iocs"], "kpi-danger" if kpis["iocs"] > 0 else "kpi-neutral", "Network / host artifacts"),
        ("MITRE ATT&CK", kpis["mitre_attack"], "kpi-warn" if kpis["mitre_attack"] > 0 else "kpi-neutral", "Mapped technique IDs"),
    ]
    items = []
    for title, count, cls, sub in cards:
        items.append(
            f'<div class="kpi-card {cls}">'
            f'<div class="kpi-label">{_esc(title)}</div>'
            f'<div class="kpi-value">{int(count)}</div>'
            f'<div class="kpi-sub">{_esc(sub)}</div>'
            "</div>"
        )
    return f'<section class="kpi-grid" aria-label="Epistemic KPIs">{"".join(items)}</section>'


def _render_entropy_panel(sections: list[dict[str, Any]], die_detections: list[dict[str, Any]]) -> str:
    if not sections and not die_detections:
        return ""

    rows_html: list[str] = []
    for sec in sections:
        ent = max(0.0, min(8.0, float(sec.get("entropy") or 0.0)))
        pct = (ent / 8.0) * 100.0
        bar_cls = "bar-danger" if ent >= _HIGH_ENTROPY_THRESHOLD else ("bar-warn" if ent >= 6.5 else "bar-ok")
        flags: list[str] = []
        if sec.get("high_entropy"):
            flags.append('<span class="badge badge-danger">ENTROPY &ge; 7.2</span>')
        if sec.get("is_wx"):
            flags.append('<span class="badge badge-danger">W^X</span>')
        if sec.get("anomalous_name"):
            flags.append('<span class="badge badge-warn">ANOMALOUS NAME</span>')
        if not flags:
            flags.append('<span class="muted">normal</span>')

        rows_html.append(
            "<tr>"
            f'<td><code>{_esc(sec["name"])}</code></td>'
            f'<td class="num">{int(sec.get("size") or 0):,}</td>'
            f'<td><code>{_esc(sec.get("perms") or "-")}</code></td>'
            f'<td class="num {("txt-danger" if ent >= _HIGH_ENTROPY_THRESHOLD else "")}">{ent:.3f}</td>'
            '<td class="bar-cell">'
            '<div class="entropy-track" title="Threshold 7.20">'
            '<div class="entropy-threshold" style="left:90%"></div>'
            f'<div class="entropy-bar {bar_cls}" style="width:{pct:.1f}%"></div>'
            "</div>"
            "</td>"
            f'<td>{" ".join(flags)}</td>'
            "</tr>"
        )

    sec_block = (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>Section</th><th class='num'>Size (B)</th><th>Perms</th>"
        "<th class='num'>Shannon (0-8)</th><th>Entropy Profile (alert line: 7.2)</th><th>Flags</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table></div>"
        if rows_html
        else '<p class="muted">No binary sections recorded (non-PE/ELF target or triage not yet run).</p>'
    )

    die_block = ""
    if die_detections:
        chips = []
        for det in die_detections[:20]:
            dtype = str(det.get("type") or det.get("category") or "detect")
            dname = str(det.get("name") or det.get("string") or "")
            dver = str(det.get("version") or "")
            label = f"{dtype}: {dname}" + (f" ({dver})" if dver else "")
            cls = "badge-danger" if dtype.lower() in ("packer", "protector", "cryptor") else "badge-neutral"
            chips.append(f'<span class="badge {cls}">{_esc(label)}</span>')
        die_block = f'<div class="die-strip"><span class="meta-k">DIE Detections</span><div class="chip-row">{"".join(chips)}</div></div>'

    return f"""
<section class="panel" id="sec-entropy">
  <div class="panel-head">
    <h2>Sections &amp; Shannon Entropy Profile</h2>
    <span class="head-note">Alert threshold: 7.20 bits/byte (packing, encryption, or VM bytecode)</span>
  </div>
  {sec_block}
  {die_block}
</section>
"""


def _render_mitre_and_capabilities(
    attck_by_tactic: dict[str, dict[str, dict[str, Any]]],
    mbc_items: list[dict[str, Any]],
    capabilities: list[dict[str, Any]],
    yara_matches: list[dict[str, Any]],
) -> str:
    # ATT&CK grid
    if attck_by_tactic:
        tactic_cols: list[str] = []
        for tactic in sorted(attck_by_tactic.keys()):
            techs = sorted(attck_by_tactic[tactic].values(), key=lambda x: x["id"])
            pills = []
            for item in techs:
                label = item["id"] + (f" — {item['technique']}" if item["technique"] else "")
                origin = " · ".join(
                    sorted({"from_finding" if str(src).startswith("fnd_") else "from_evidence" for src in item.get("sources") or []})
                )
                src_txt = ", ".join(str(src) for src in (item.get("sources") or [])[:4])
                pills.append(
                    f'<div class="attck-pill"><code>{_esc(item["id"])}</code> {_esc(item["technique"])}'
                    + (f' <span class="muted">[{_esc(origin)}: {_esc(src_txt)}]</span>' if origin else "")
                    + "</div>"
                )
            tactic_cols.append(
                '<div class="tactic-col">'
                f'<div class="tactic-head">{_esc(tactic)} ({len(techs)})</div>'
                f'<div class="tactic-body">{"".join(pills)}</div>'
                "</div>"
            )
        attck_html = f'<div class="tactic-grid">{"".join(tactic_cols)}</div>'
    else:
        attck_html = '<p class="muted">No MITRE ATT&amp;CK techniques mapped yet.</p>'

    # MBC badges
    mbc_html = ""
    if mbc_items:
        mbc_chips = [
            f'<span class="badge badge-warn">{_esc(m["id"])} {_esc(m["behavior"] or m["objective"])}</span>'
            for m in mbc_items[:40]
        ]
        mbc_html = f'<div class="sub-block"><h3>MBC Behaviors ({len(mbc_items)})</h3><div class="chip-row">{"".join(mbc_chips)}</div></div>'

    # Capabilities table
    cap_html = ""
    if capabilities:
        cap_rows = []
        for c in capabilities[:40]:
            cap_rows.append(
                "<tr>"
                f'<td>{_esc(c["name"])}</td>'
                f'<td><code>{_esc(c["namespace"])}</code></td>'
                f'<td class="num">{int(c["match_count"])}</td>'
                f'<td><button type="button" class="ev-chip" data-ev-target="{_esc(_dom_id("ev", c["evidence_id"]))}">{_esc(c["evidence_id"])}</button></td>'
                "</tr>"
            )
        cap_html = (
            f'<div class="sub-block"><h3>Detected Capabilities ({len(capabilities)})</h3>'
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Capability</th><th>Namespace</th><th class='num'>Matches</th><th>Evidence</th></tr></thead>"
            f"<tbody>{''.join(cap_rows)}</tbody></table></div></div>"
        )

    # YARA matches
    yara_html = ""
    if yara_matches:
        y_rows = []
        for y in yara_matches:
            sev = y["severity"]
            scls = "badge-danger" if sev in ("critical", "high") else ("badge-warn" if sev == "medium" else "badge-neutral")
            y_rows.append(
                "<tr>"
                f'<td><code>{_esc(y["rule"])}</code></td>'
                f'<td><code>{_esc(y["category"])}</code></td>'
                f'<td><span class="badge {scls}">{_esc(sev.upper())}</span></td>'
                f'<td>{_esc(y["description"])}</td>'
                f'<td><button type="button" class="ev-chip" data-ev-target="{_esc(_dom_id("ev", y["evidence_id"]))}">{_esc(y["evidence_id"])}</button></td>'
                "</tr>"
            )
        yara_html = (
            f'<div class="sub-block"><h3>YARA Rule Matches ({len(yara_matches)})</h3>'
            '<div class="table-wrap"><table class="data-table">'
            "<thead><tr><th>Rule</th><th>Category</th><th>Severity</th><th>Description</th><th>Evidence</th></tr></thead>"
            f"<tbody>{''.join(y_rows)}</tbody></table></div></div>"
        )

    return f"""
<section class="panel" id="sec-mitre">
  <div class="panel-head">
    <h2>Capabilities &amp; MITRE ATT&amp;CK / MBC Matrix</h2>
    <span class="head-note">Aggregated from CAPA, YARA, and Investigation Notebook</span>
  </div>
  {attck_html}
  {mbc_html}
  {cap_html}
  {yara_html}
</section>
"""


def _render_iocs_panel(iocs: list[dict[str, Any]], categories: list[str]) -> str:
    if not iocs:
        return """
<section class="panel" id="sec-iocs">
  <div class="panel-head">
    <h2>Indicators of Compromise (IOCs)</h2>
    <span class="head-note">0 indicators extracted</span>
  </div>
  <p class="muted">No network or host IOCs extracted in retained evidence. Absence here is not proof of absence.</p>
</section>
"""

    cat_options = ['<option value="all">All types (' + str(len(iocs)) + ")</option>"]
    for cat in categories:
        cnt = sum(1 for r in iocs if r["type"] == cat)
        cat_options.append(f'<option value="{_esc(cat)}">{_esc(cat)} ({cnt})</option>')

    rows = []
    for row in iocs:
        scope_tag = f' <span class="badge badge-neutral">{_esc(row["scope"])}</span>' if row.get("scope") else ""
        ev_target = _dom_id("ev", row["evidence_id"])
        rows.append(
            f'<tr class="ioc-row" data-ioc-type="{_esc(row["type"])}" data-ioc-search="{_esc((row["type"] + " " + row["value"] + " " + row["source"]).lower())}">'
            f'<td><span class="badge badge-accent">{_esc(row["type"].upper())}</span>{scope_tag}</td>'
            f'<td class="ioc-val"><code>{_esc(row["value"])}</code></td>'
            f'<td><code>{_esc(row["source"])}</code></td>'
            f'<td><button type="button" class="ev-chip" data-ev-target="{_esc(ev_target)}">{_esc(row["evidence_id"])}</button></td>'
            f'<td class="no-print"><button type="button" class="btn btn-sm copy-btn" data-copy="{_esc(row["value"])}">Copy</button></td>'
            "</tr>"
        )

    return f"""
<section class="panel" id="sec-iocs">
  <div class="panel-head">
    <h2>Indicators of Compromise (IOCs)</h2>
    <span class="head-note" id="ioc-visible-count">{len(iocs)} / {len(iocs)} shown</span>
  </div>
  <div class="toolbar no-print">
    <input type="search" id="ioc-search" class="input" placeholder="Search IOCs (URL, IP, domain, registry, path)..." aria-label="Search IOCs">
    <select id="ioc-type-filter" class="select" aria-label="Filter IOC type">{"".join(cat_options)}</select>
    <button type="button" class="btn btn-primary" id="btn-copy-all-iocs">Copy All IOCs</button>
  </div>
  <div class="table-wrap">
    <table class="data-table">
      <thead><tr><th>Type</th><th>Indicator Value</th><th>Source</th><th>Evidence</th><th class="no-print">Action</th></tr></thead>
      <tbody id="ioc-tbody">{"".join(rows)}</tbody>
    </table>
  </div>
</section>
"""


def _render_findings_panel(findings: list[Finding], ev_id_set: set[str]) -> str:
    if not findings:
        return """
<section class="panel" id="sec-findings">
  <div class="panel-head">
    <h2>Epistemic Findings (Investigation Notebook)</h2>
    <span class="head-note">0 findings recorded</span>
  </div>
  <p class="muted">No observations, inferences, or residual unknowns recorded yet.</p>
</section>
"""

    cards: list[str] = []
    for f in findings:
        kind = f.epistemic_kind.value
        sev = f.severity.value
        kind_cls = "badge-ok" if kind == "observation" else ("badge-warn" if kind == "inference" else "badge-neutral")
        sev_cls = (
            "badge-danger"
            if sev in ("critical", "high")
            else ("badge-warn" if sev == "medium" else "badge-neutral")
        )
        conf_pct = max(0, min(100, int(round(f.confidence * 100))))

        ev_chips = []
        for eid in f.evidence_ids:
            if eid in ev_id_set:
                ev_chips.append(
                    f'<button type="button" class="ev-chip" data-ev-target="{_esc(_dom_id("ev", eid))}">{_esc(eid)}</button>'
                )
            else:
                ev_chips.append(f'<span class="badge badge-neutral">{_esc(eid)}</span>')
        ev_block = "".join(ev_chips) if ev_chips else '<span class="muted">none (epistemic unknown)</span>'

        loc_block = (
            "".join(f'<code class="loc-chip">{_esc(loc)}</code>' for loc in f.locations)
            if f.locations
            else '<span class="muted">-</span>'
        )
        mitre_block = (
            "".join(f'<span class="badge badge-warn">{_esc(t)}</span>' for t in f.mitre_attack)
            if f.mitre_attack
            else ""
        )

        cards.append(
            f'<article class="finding-card kind-{_esc(kind)}" data-kind="{_esc(kind)}" data-severity="{_esc(sev)}">'
            '<div class="finding-head">'
            f'<div class="finding-title-row"><code class="fid">{_esc(f.finding_id)}</code><h3>{_esc(f.title)}</h3></div>'
            '<div class="badge-group">'
            f'<span class="badge {kind_cls}">{_esc(kind.upper())}</span>'
            f'<span class="badge {sev_cls}">{_esc(sev.upper())}</span>'
            f'<span class="badge badge-neutral">{_esc(f.status.value.upper())}</span>'
            f'<span class="badge badge-neutral">{_esc(f.category)}</span>'
            "</div>"
            "</div>"
            f'<p class="finding-detail">{_esc(f.detail)}</p>'
            '<div class="finding-meta">'
            '<div class="conf-wrap">'
            f'<span class="meta-k">Confidence ({conf_pct}%)</span>'
            f'<div class="conf-track"><div class="conf-fill" style="width:{conf_pct}%"></div></div>'
            "</div>"
            f'<div class="meta-inline"><span class="meta-k">Evidence Anchors</span><div class="chip-row">{ev_block}</div></div>'
            f'<div class="meta-inline"><span class="meta-k">Locations</span><div class="chip-row">{loc_block}</div></div>'
            + (f'<div class="meta-inline"><span class="meta-k">MITRE ATT&amp;CK</span><div class="chip-row">{mitre_block}</div></div>' if mitre_block else "")
            + "</div>"
            "</article>"
        )

    return f"""
<section class="panel" id="sec-findings">
  <div class="panel-head">
    <h2>Epistemic Findings (Investigation Notebook)</h2>
    <span class="head-note" id="finding-visible-count">{len(findings)} / {len(findings)} shown</span>
  </div>
  <div class="toolbar no-print">
    <div class="filter-pills" id="kind-filters" role="group" aria-label="Filter by epistemic kind">
      <button type="button" class="btn btn-sm pill active" data-filter-kind="all">All ({len(findings)})</button>
      <button type="button" class="btn btn-sm pill" data-filter-kind="observation">Observations</button>
      <button type="button" class="btn btn-sm pill" data-filter-kind="inference">Inferences</button>
      <button type="button" class="btn btn-sm pill" data-filter-kind="unknown">Unknowns</button>
    </div>
    <select id="severity-filter" class="select" aria-label="Filter by severity">
      <option value="all">All severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
      <option value="info">Info</option>
    </select>
  </div>
  <div class="findings-list" id="findings-list">
    {"".join(cards)}
  </div>
</section>
"""


def _render_evidence_gallery(evidences: list[Evidence]) -> str:
    if not evidences:
        return """
<section class="panel" id="sec-evidence">
  <div class="panel-head">
    <h2>Retained Evidence Timeline</h2>
    <span class="head-note">0 retained artifacts</span>
  </div>
  <p class="muted">No evidence records retained on disk yet.</p>
</section>
"""

    cards: list[str] = []
    for ev in evidences:
        comp = ev.completeness.value
        comp_cls = (
            "badge-ok"
            if comp == "complete"
            else ("badge-warn" if comp in ("degraded", "partial") else "badge-danger")
        )
        ev_dom = _dom_id("ev", ev.evidence_id)
        engine_label = ev.provenance.engine + (f" ({ev.provenance.engine_version})" if ev.provenance.engine_version else "")

        facet_pills = "".join(
            f'<span class="badge badge-neutral">{_esc(f.name)} ({int(f.total_items)})</span>'
            for f in ev.facet_index
        )
        lim_html = ""
        if ev.limitations:
            lim_items = "".join(f"<li>{_esc(lim)}</li>" for lim in ev.limitations)
            lim_html = f'<div class="lim-box"><span class="meta-k">Limitations</span><ul>{lim_items}</ul></div>'

        summary_json = json.dumps(ev.summary or {}, indent=2, ensure_ascii=False, default=str)
        if len(summary_json) > 6000:
            summary_json = summary_json[:6000] + "\n... [summary preview truncated in HTML view]"

        cards.append(
            f'<details class="ev-card" id="{_esc(ev_dom)}">'
            "<summary>"
            f'<code class="ev-id">{_esc(ev.evidence_id)}</code>'
            f'<span class="ev-tool">{_esc(ev.provenance.tool_name)}</span>'
            f'<span class="ev-engine">{_esc(engine_label)}</span>'
            f'<span class="badge {comp_cls}">{_esc(comp.upper())}</span>'
            f'<span class="ev-dur">{int(ev.provenance.duration_ms)} ms</span>'
            f'<span class="ev-time">{_esc(ev.created_at.strftime("%H:%M:%S UTC"))}</span>'
            "</summary>"
            '<div class="ev-body">'
            f'<div class="chip-row">{facet_pills or "<span class=muted>no facets</span>"}</div>'
            f"{lim_html}"
            f'<pre class="json-well">{_esc(summary_json)}</pre>'
            "</div>"
            "</details>"
        )

    return f"""
<section class="panel" id="sec-evidence">
  <div class="panel-head">
    <h2>Retained Evidence Timeline</h2>
    <div class="head-actions no-print">
      <button type="button" class="btn btn-sm" id="btn-expand-ev">Expand All</button>
      <button type="button" class="btn btn-sm" id="btn-collapse-ev">Collapse All</button>
    </div>
  </div>
  <div class="ev-list">{"".join(cards)}</div>
</section>
"""


def _render_notes_and_questions(case: Case) -> str:
    if not case.notes and not case.open_questions:
        return ""

    notes_html = ""
    if case.notes:
        items = "".join(
            f'<li><code class="nid">{_esc(n.get("id"))}</code> '
            f'<span class="badge badge-neutral">{_esc(n.get("phase") or "")}</span> '
            f'<span class="note-text">{_esc(n.get("text"))}</span></li>'
            for n in case.notes
        )
        notes_html = f'<div class="sub-block"><h3>Analyst Notes ({len(case.notes)})</h3><ul class="note-list">{items}</ul></div>'

    q_html = ""
    if case.open_questions:
        items = "".join(f'<li>{_esc(q)}</li>' for q in case.open_questions)
        q_html = f'<div class="sub-block"><h3>Open Questions ({len(case.open_questions)})</h3><ul class="question-list">{items}</ul></div>'

    return f"""
<section class="panel" id="sec-notes">
  <div class="panel-head">
    <h2>Analyst Notes &amp; Open Questions</h2>
  </div>
  {notes_html}
  {q_html}
</section>
"""


def _render_lineage_panel(case: Case) -> str:
    """Render parent -> child Case artifact tree whenever lineage metadata is present."""
    parent_id = case.parent_case_id
    children = [c for c in (case.child_cases or []) if isinstance(c, dict)]
    if not parent_id and not children:
        return ""

    parent_html = ""
    if parent_id:
        rel = case.relation_to_parent or "derived"
        parent_html = (
            '<div class="lineage-node lineage-parent">'
            '<span class="badge badge-neutral">PARENT CASE</span> '
            f'<code>{_esc(parent_id)}</code> '
            f'<span class="muted">(&rarr; this artifact via relation <code>{_esc(rel)}</code>)</span>'
            "</div>"
        )

    cur_html = (
        '<div class="lineage-node lineage-current">'
        '<span class="badge badge-ok">CURRENT CASE</span> '
        f'<code>{_esc(case.case_id)}</code> &mdash; <code>{_esc(case.target.filename)}</code> '
        f'<span class="muted">({_esc(_format_bytes(case.target.size_bytes))})</span>'
        "</div>"
    )

    child_items: list[str] = []
    for ch in children:
        cid = str(ch.get("case_id") or "")
        fname = str(ch.get("filename") or "")
        rel = str(ch.get("relation") or "embedded")
        sha = str(ch.get("sha256") or "")[:16]
        sz = _format_bytes(int(ch.get("size_bytes") or 0))
        child_items.append(
            '<li class="lineage-child">'
            f'<span class="badge badge-warn">{_esc(rel.upper())}</span> '
            f'<code>{_esc(cid)}</code> &mdash; <code>{_esc(fname)}</code> '
            f'<span class="muted">({_esc(sz)}, sha256={_esc(sha)}...)</span>'
            "</li>"
        )
    children_html = (
        f'<ul class="lineage-children">{"".join(child_items)}</ul>'
        if child_items
        else '<p class="muted">Nenhum artefato filho vinculado diretamente a este caso.</p>'
    )

    return f"""
<section class="panel" id="sec-lineage">
  <div class="panel-head">
    <h2>Arvore de Artefatos (Pai &rarr; Filhos)</h2>
    <span class="head-note">{len(children)} filho(s) vinculado(s)</span>
  </div>
  <div class="lineage-tree">
    {parent_html}
    {cur_html}
    {children_html}
  </div>
</section>
"""


def _render_what_to_do_panel(ctx: dict[str, Any]) -> str:
    """Render plain-language Portuguese guidance ('O que fazer agora') strictly grounded in retained evidence."""
    case: Case = ctx["case"]
    pf: dict[str, Any] = ctx.get("pe_forensics") or {}
    attck_ids: set[str] = {str(t).upper() for t in (ctx.get("attck_ids") or [])}
    iocs: list[dict[str, Any]] = list(ctx.get("iocs") or [])
    yara_matches: list[dict[str, Any]] = list(ctx.get("yara_matches") or [])
    mbc_items: list[dict[str, Any]] = list(ctx.get("mbc_items") or [])
    findings: list[Finding] = list(ctx.get("findings") or [])

    ioc_types = {str(r.get("type") or "").lower() for r in iocs}
    manifest = dict(pf.get("manifest") or {})
    uac_level = str(manifest.get("requested_execution_level") or "").lower()
    is_unsigned = bool(pf) and not bool((pf.get("authenticode") or {}).get("is_signed"))
    is_packed = bool(case.target.is_packed_or_vm)

    has_cred_stealer = bool(
        {"T1555", "T1555.003", "T1005"} & attck_ids
        or {"browser_credential_path", "discord_token_path", "crypto_wallet"} & ioc_types
        or any("steal credentials" in str(m.get("behavior") or "").lower() for m in mbc_items)
    )
    has_keylog_or_clip = bool({"T1056.001", "T1115", "T1113"} & attck_ids)
    has_c2_exfil = bool(
        {"T1071.001", "T1095"} & attck_ids
        or {"discord_webhook", "telegram_bot_token", "tunnel_domain", "url", "ipv4"} & ioc_types
    )
    has_persistence = bool({"T1547", "T1547.001", "T1543", "T1543.003", "T1053"} & attck_ids)
    has_uac_admin = uac_level == "requireadministrator" or "T1548.002" in attck_ids
    has_high_findings = any(f.severity.value in ("high", "critical") for f in findings)
    has_suspicious_signals = bool(
        is_packed or has_cred_stealer or has_keylog_or_clip or has_persistence or has_high_findings or yara_matches
    )

    observed_basis: list[str] = []
    if is_packed:
        observed_basis.append(f"Protecao/empacotamento detectado ({case.target.detected_protector or 'heuristica de alta entropia/VM'}).")
    if has_cred_stealer:
        observed_basis.append("Sinais estaticos ligados a acesso a credenciais/navegadores/carteiras (ex.: T1555/DPAPI/caminhos de token).")
    if has_keylog_or_clip:
        observed_basis.append("APIs estaticas ligadas a captura de teclado, area de transferencia ou tela (T1056.001/T1115/T1113).")
    if has_c2_exfil:
        observed_basis.append("Indicadores estaticos de comunicacao de rede ou webhook/C2 encontrados nas evidencias.")
    if has_uac_admin:
        observed_basis.append("O binario solicita elevacao administrativa (UAC requireAdministrator / T1548.002).")
    if has_persistence:
        observed_basis.append("Sinais estaticos de mecanismos de persistencia (Registro/Servicos/Tarefas).")
    if is_unsigned and has_suspicious_signals:
        observed_basis.append("Arquivo sem assinatura digital Authenticode embutida.")

    if not observed_basis:
        observed_basis.append(
            "Nenhum indicador estatico de alto risco foi registrado nas evidencias coletadas ate o momento "
            "(lembrete epistemico: ausencia de alerta estatico nao comprova benignidade absoluta)."
        )

    not_executed_steps: list[str] = [
        "Nao execute, nao clique duas vezes e nao descompacte este arquivo em maquina de uso pessoal ou corporativo.",
    ]
    if has_suspicious_signals:
        not_executed_steps.append(
            "Remova o arquivo suspeito (ou mantenha apenas em quarentena/cofre de analise offline) e esvazie a Lixeira."
        )
        not_executed_steps.append(
            "Se voce baixou outros arquivos da mesma origem, varra a pasta de Downloads usando o antivirus atualizado (ou `reatlas hunt`)."
        )
    else:
        not_executed_steps.append(
            "Confirme a procedencia oficial do download e valide o SHA-256 antes de decidir usar o arquivo."
        )

    executed_steps: list[str] = []
    if has_suspicious_signals:
        executed_steps.append(
            "Desconecte o computador afetado da internet (Wi-Fi/cabo) imediatamente para interromper eventual envio de dados."
        )
        if has_cred_stealer or has_keylog_or_clip:
            executed_steps.append(
                "Usando OUTRO dispositivo limpo (ex.: celular), troque imediatamente senhas salvas em navegadores, e-mails, "
                "contas de jogos/Discord (encerre todas as sessoes ativas) e ative autenticacao em dois fatores (2FA)."
            )
        if "crypto_wallet" in ioc_types or has_cred_stealer:
            executed_steps.append(
                "Se houver carteiras de criptomoedas neste computador, transfira fundos a partir de um dispositivo limpo "
                "para uma nova carteira com nova frase-semente."
            )
        if has_uac_admin or has_persistence:
            executed_steps.append(
                "Execute uma verificacao completa/offline com o Windows Defender (Microsoft Defender Offline) e revise "
                "programas de inicializacao, Tarefas Agendadas e Servicos recem-criados."
            )
        else:
            executed_steps.append(
                "Execute uma verificacao completa com antivirus atualizado e avalie reinstalacao limpa do sistema caso "
                "haja sinais de persistencia ou modificacao nao autorizada."
            )
        if has_c2_exfil:
            executed_steps.append(
                "Caso esteja em rede corporativa, encaminhe este relatorio e os IOCs extraidos para a equipe de seguranca (CSIRT/SOC) "
                "para bloqueio de dominios/IPs/webhooks observados."
            )
    else:
        executed_steps.append(
            "Como nao ha indicadores estaticos de comprometimento registrados neste caso, monitore o sistema normalmente "
            "e rode uma verificacao padrao do antivirus caso note comportamento anomalo."
        )

    basis_li = "".join(f"<li>{_esc(b)}</li>" for b in observed_basis)
    not_exec_li = "".join(f"<li>{_esc(s)}</li>" for s in not_executed_steps)
    exec_li = "".join(f"<li>{_esc(s)}</li>" for s in executed_steps)
    sev_badge = (
        '<span class="badge badge-danger">ATENCAO: SINAIS DE RISCO NAS EVIDENCIAS</span>'
        if has_suspicious_signals
        else '<span class="badge badge-ok">SEM ALERTAS CRITICOS ESTATICOS</span>'
    )

    return f"""
<section class="panel" id="sec-what-to-do">
  <div class="panel-head">
    <h2>O que fazer agora</h2>
    {sev_badge}
  </div>
  <div class="sub-block">
    <h3>Base factual deste caso (somente evidencias coletadas)</h3>
    <ul class="guidance-list">{basis_li}</ul>
  </div>
  <div class="guidance-grid">
    <div class="guidance-card">
      <h3>Se voce NAO executou o arquivo</h3>
      <ol class="guidance-steps">{not_exec_li}</ol>
    </div>
    <div class="guidance-card guidance-card-warn">
      <h3>Se este arquivo JA FOI executado</h3>
      <ol class="guidance-steps">{exec_li}</ol>
    </div>
  </div>
</section>
"""


# ----------------------------------------------------------------------
# Industrial Dark Mode CSS (100% Offline, Flat, 1px Hairlines, Monospace)
# ----------------------------------------------------------------------
_CSS_STYLESHEET = """
:root {
  --bg: #0B0C0A;
  --surface: #111310;
  --surface-alt: #161914;
  --well: #050605;
  --border: #252922;
  --border-strong: #394035;
  --text: #E6EBE4;
  --muted: #8C9689;
  --accent: #00E676;
  --accent-dim: rgba(0, 230, 118, 0.12);
  --warn: #FFB800;
  --warn-dim: rgba(255, 184, 0, 0.13);
  --danger: #FF3B30;
  --danger-dim: rgba(255, 59, 48, 0.14);
  --mono: 'JetBrains Mono', 'Cascadia Code', 'IBM Plex Mono', Consolas, 'Courier New', monospace;
}

* { box-sizing: border-box; }

html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--mono);
  font-size: 13px;
  line-height: 1.55;
  font-variant-numeric: tabular-nums;
}

.shell {
  max-width: 1320px;
  margin: 0 auto;
  padding: 24px 20px 48px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  padding: 18px 20px;
}

.panel-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  padding-bottom: 12px;
  margin-bottom: 14px;
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}

h1 {
  margin: 4px 0 6px;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.01em;
}

h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text);
}

h3 {
  margin: 0;
  font-size: 13px;
  font-weight: 600;
}

code {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--text);
}

.muted { color: var(--muted); }
.txt-danger { color: var(--danger); font-weight: 700; }
.head-note { font-size: 11px; color: var(--muted); }
.sep { color: var(--border-strong); margin: 0 6px; }

/* Header */
.exec-header { border-top: 2px solid var(--accent); }
.header-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-wrap: wrap;
}
.brand-tag {
  display: inline-block;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.12em;
  color: var(--accent);
}
.subline { font-size: 12px; color: var(--muted); }

.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 1px;
  background: var(--border);
  border: 1px solid var(--border);
  margin-top: 16px;
}
.meta-cell {
  background: var(--surface-alt);
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.meta-k {
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
}
.meta-v { font-size: 12px; }

.hash-box {
  margin-top: 14px;
  border: 1px solid var(--border);
  background: var(--well);
}
.hash-row {
  display: grid;
  grid-template-columns: 76px 1fr auto;
  align-items: center;
  gap: 10px;
  padding: 7px 12px;
  border-bottom: 1px solid var(--border);
}
.hash-row:last-child { border-bottom: none; }
.hash-label { font-size: 11px; color: var(--muted); font-weight: 700; }
.hash-val { overflow-x: auto; white-space: nowrap; color: var(--accent); }

/* KPI Strip */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 12px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left-width: 3px;
  padding: 14px 16px;
}
.kpi-ok { border-left-color: var(--accent); }
.kpi-warn { border-left-color: var(--warn); }
.kpi-danger { border-left-color: var(--danger); }
.kpi-accent { border-left-color: var(--accent); }
.kpi-neutral { border-left-color: var(--border-strong); }
.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.kpi-value { font-size: 28px; font-weight: 700; margin: 4px 0 2px; line-height: 1.1; }
.kpi-sub { font-size: 11px; color: var(--muted); }

/* Buttons & Controls */
.btn {
  font-family: var(--mono);
  font-size: 12px;
  background: var(--surface-alt);
  color: var(--text);
  border: 1px solid var(--border-strong);
  padding: 6px 12px;
  cursor: pointer;
}
.btn:hover { border-color: var(--accent); color: var(--accent); }
.btn-primary { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
.btn-primary:hover { background: var(--accent); color: #000000; }
.btn-sm { padding: 3px 8px; font-size: 11px; }
.pill.active { background: var(--accent); color: #000000; border-color: var(--accent); font-weight: 700; }

.toolbar {
  display: flex;
  gap: 10px;
  align-items: center;
  flex-wrap: wrap;
  margin-bottom: 14px;
}
.input, .select {
  font-family: var(--mono);
  font-size: 12px;
  background: var(--well);
  color: var(--text);
  border: 1px solid var(--border-strong);
  padding: 6px 10px;
}
.input { flex: 1; min-width: 220px; }
.input:focus, .select:focus { outline: none; border-color: var(--accent); }
.filter-pills { display: flex; gap: 6px; flex-wrap: wrap; }

/* Badges & Chips */
.badge {
  display: inline-block;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.05em;
  padding: 2px 6px;
  border: 1px solid var(--border-strong);
  background: var(--surface-alt);
  color: var(--text);
}
.badge-ok, .badge-accent { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
.badge-warn { border-color: var(--warn); color: var(--warn); background: var(--warn-dim); }
.badge-danger { border-color: var(--danger); color: var(--danger); background: var(--danger-dim); }
.badge-neutral { border-color: var(--border-strong); color: var(--muted); }

.chip-row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.ev-chip {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--accent);
  background: var(--accent-dim);
  border: 1px solid var(--accent);
  padding: 2px 7px;
  cursor: pointer;
}
.ev-chip:hover { background: var(--accent); color: #000000; }
.loc-chip {
  background: var(--well);
  border: 1px solid var(--border);
  padding: 1px 6px;
  font-size: 11px;
}

/* Tables & Entropy */
.table-wrap { overflow-x: auto; }
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.data-table th, .data-table td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
.data-table th {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  background: var(--surface-alt);
}
.data-table th.num, .data-table td.num { text-align: right; }
.bar-cell { min-width: 180px; }
.entropy-track {
  position: relative;
  height: 14px;
  background: var(--well);
  border: 1px solid var(--border);
}
.entropy-bar { height: 100%; }
.bar-ok { background: var(--accent); }
.bar-warn { background: var(--warn); }
.bar-danger { background: var(--danger); }
.entropy-threshold {
  position: absolute;
  top: -2px;
  bottom: -2px;
  width: 1px;
  border-left: 1px dashed var(--danger);
  z-index: 2;
}
.die-strip { margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px; }

/* MITRE Grid */
.tactic-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 10px;
}
.tactic-col { border: 1px solid var(--border); background: var(--surface-alt); }
.tactic-head {
  padding: 7px 10px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  border-bottom: 1px solid var(--border);
  color: var(--warn);
}
.tactic-body { padding: 8px 10px; display: flex; flex-direction: column; gap: 6px; }
.attck-pill { font-size: 11px; padding: 4px 6px; background: var(--well); border: 1px solid var(--border); }
.sub-block { margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border); }
.sub-block h3 { margin-bottom: 10px; color: var(--muted); text-transform: uppercase; font-size: 11px; letter-spacing: 0.06em; }

/* IOCs */
.ioc-val code { word-break: break-all; color: var(--text); }

/* Findings */
.findings-list { display: flex; flex-direction: column; gap: 12px; }
.finding-card {
  border: 1px solid var(--border);
  border-left-width: 3px;
  background: var(--surface-alt);
  padding: 14px 16px;
}
.finding-card.kind-observation { border-left-color: var(--accent); }
.finding-card.kind-inference { border-left-color: var(--warn); }
.finding-card.kind-unknown { border-left-color: var(--muted); }
.finding-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
}
.finding-title-row { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; }
.fid { color: var(--accent); font-weight: 700; }
.badge-group { display: flex; gap: 6px; flex-wrap: wrap; }
.finding-detail { margin: 10px 0 12px; white-space: pre-wrap; color: var(--text); }
.finding-meta {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
  padding-top: 10px;
  border-top: 1px solid var(--border);
}
.conf-wrap, .meta-inline { display: flex; flex-direction: column; gap: 5px; }
.conf-track { height: 8px; background: var(--well); border: 1px solid var(--border); }
.conf-fill { height: 100%; background: var(--accent); }

/* Evidence Gallery */
.ev-list { display: flex; flex-direction: column; gap: 8px; }
.ev-card {
  border: 1px solid var(--border);
  background: var(--surface-alt);
  transition: border-color 0.2s ease;
}
.ev-card.ev-highlight {
  border-color: var(--accent);
  border-left: 4px solid var(--accent);
}
.ev-card > summary {
  padding: 10px 12px;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  list-style: none;
}
.ev-card > summary::-webkit-details-marker { display: none; }
.ev-card > summary::before { content: '+'; color: var(--accent); font-weight: 700; width: 12px; display: inline-block; }
.ev-card[open] > summary::before { content: '-'; }
.ev-id { color: var(--accent); font-weight: 700; }
.ev-tool { font-weight: 700; }
.ev-engine { color: var(--muted); flex: 1; min-width: 140px; }
.ev-dur, .ev-time { color: var(--muted); font-size: 11px; }
.ev-body {
  padding: 12px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.lim-box { border: 1px solid var(--warn); background: var(--warn-dim); padding: 8px 12px; }
.lim-box ul { margin: 6px 0 0 18px; padding: 0; }
.json-well {
  margin: 0;
  padding: 10px 12px;
  background: var(--well);
  border: 1px solid var(--border);
  overflow-x: auto;
  max-height: 360px;
  font-size: 11px;
  line-height: 1.45;
  color: var(--text);
}

/* Notes & Guidance & Lineage */
.note-list, .question-list { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px; }
.nid { color: var(--accent); }
.guidance-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; margin-top: 12px; }
.guidance-card { background: var(--surface-alt); border: 1px solid var(--border); padding: 14px 16px; }
.guidance-card-warn { border-left: 3px solid var(--warn); }
.guidance-list, .guidance-steps { margin: 8px 0 0; padding-left: 20px; display: flex; flex-direction: column; gap: 6px; }
.lineage-tree { display: flex; flex-direction: column; gap: 8px; }
.lineage-node { padding: 8px 12px; background: var(--surface-alt); border: 1px solid var(--border); }
.lineage-children { list-style: none; margin: 4px 0 0 18px; padding-left: 14px; border-left: 2px solid var(--border-strong); display: flex; flex-direction: column; gap: 6px; }
.lineage-child { padding: 6px 10px; background: var(--well); border: 1px solid var(--border); }
.report-footer {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  font-size: 11px;
  color: var(--muted);
}

@media print {
  :root {
    --bg: #FFFFFF;
    --surface: #FFFFFF;
    --surface-alt: #F7F7F7;
    --well: #F4F4F4;
    --border: #CCCCCC;
    --border-strong: #888888;
    --text: #000000;
    --muted: #444444;
    --accent: #006633;
    --accent-dim: #E8F5EE;
    --warn: #8A5A00;
    --warn-dim: #FFF6E0;
    --danger: #B00020;
    --danger-dim: #FDECEA;
  }
  .no-print { display: none !important; }
  .shell { padding: 0; max-width: none; }
  .panel, .finding-card, .ev-card { break-inside: avoid; }
  .json-well { max-height: none; }
}
"""

_VANILLA_JS = """
(function () {
  function copyText(text, btn) {
    if (!text) return;
    function flash() {
      if (!btn) return;
      var orig = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = orig; }, 1200);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(flash).catch(function () {
        fallbackCopy(text);
        flash();
      });
    } else {
      fallbackCopy(text);
      flash();
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  }

  // Print / Save PDF
  var btnPrint = document.getElementById('btn-print');
  if (btnPrint) {
    btnPrint.addEventListener('click', function () { window.print(); });
  }

  // Copy buttons (hashes & single IOC rows)
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      copyText(btn.getAttribute('data-copy') || '', btn);
    });
  });

  // Copy All IOCs
  var btnAllIocs = document.getElementById('btn-copy-all-iocs');
  if (btnAllIocs) {
    btnAllIocs.addEventListener('click', function () {
      var dataEl = document.getElementById('reatlas-iocs-json');
      if (!dataEl) return;
      try {
        var list = JSON.parse(dataEl.textContent || '[]');
        copyText(list.join('\\n'), btnAllIocs);
      } catch (e) {}
    });
  }

  // IOC instant search + type filter
  var iocSearch = document.getElementById('ioc-search');
  var iocType = document.getElementById('ioc-type-filter');
  var iocRows = Array.prototype.slice.call(document.querySelectorAll('.ioc-row'));
  var iocCountEl = document.getElementById('ioc-visible-count');

  function filterIocs() {
    var q = (iocSearch ? iocSearch.value : '').trim().toLowerCase();
    var t = iocType ? iocType.value : 'all';
    var visible = 0;
    iocRows.forEach(function (row) {
      var rType = row.getAttribute('data-ioc-type') || '';
      var rHay = row.getAttribute('data-ioc-search') || '';
      var ok = (t === 'all' || rType === t) && (!q || rHay.indexOf(q) !== -1);
      row.style.display = ok ? '' : 'none';
      if (ok) visible++;
    });
    if (iocCountEl) {
      iocCountEl.textContent = visible + ' / ' + iocRows.length + ' shown';
    }
  }
  if (iocSearch) iocSearch.addEventListener('input', filterIocs);
  if (iocType) iocType.addEventListener('change', filterIocs);

  // Epistemic finding filters (kind + severity)
  var activeKind = 'all';
  var sevSelect = document.getElementById('severity-filter');
  var findingCards = Array.prototype.slice.call(document.querySelectorAll('.finding-card'));
  var fndCountEl = document.getElementById('finding-visible-count');

  function filterFindings() {
    var sev = sevSelect ? sevSelect.value : 'all';
    var visible = 0;
    findingCards.forEach(function (card) {
      var k = card.getAttribute('data-kind') || '';
      var s = card.getAttribute('data-severity') || '';
      var ok = (activeKind === 'all' || k === activeKind) && (sev === 'all' || s === sev);
      card.style.display = ok ? '' : 'none';
      if (ok) visible++;
    });
    if (fndCountEl) {
      fndCountEl.textContent = visible + ' / ' + findingCards.length + ' shown';
    }
  }

  document.querySelectorAll('[data-filter-kind]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeKind = btn.getAttribute('data-filter-kind') || 'all';
      document.querySelectorAll('[data-filter-kind]').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      filterFindings();
    });
  });
  if (sevSelect) sevSelect.addEventListener('change', filterFindings);

  // Evidence Anchor Bridge: click evidence_id chip -> smooth scroll + expand + highlight
  document.querySelectorAll('.ev-chip[data-ev-target]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      var targetId = chip.getAttribute('data-ev-target');
      if (!targetId) return;
      var card = document.getElementById(targetId);
      if (!card) return;
      card.open = true;
      card.scrollIntoView({ behavior: 'smooth', block: 'center' });
      document.querySelectorAll('.ev-card.ev-highlight').forEach(function (c) { c.classList.remove('ev-highlight'); });
      card.classList.add('ev-highlight');
      setTimeout(function () { card.classList.remove('ev-highlight'); }, 2600);
    });
  });

  // Expand / Collapse all evidence cards
  var btnExp = document.getElementById('btn-expand-ev');
  var btnCol = document.getElementById('btn-collapse-ev');
  if (btnExp) {
    btnExp.addEventListener('click', function () {
      document.querySelectorAll('.ev-card').forEach(function (c) { c.open = true; });
    });
  }
  if (btnCol) {
    btnCol.addEventListener('click', function () {
      document.querySelectorAll('.ev-card').forEach(function (c) { c.open = false; });
    });
  }
})();
"""
