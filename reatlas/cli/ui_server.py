"""Localhost-only, strictly read-only interactive web dashboard for ReAtlas (`reatlas ui`).

Security & Architecture Guarantees:
- Zero external web dependencies (Python stdlib `http.server.ThreadingHTTPServer` only).
- Strictly binds to `127.0.0.1` (localhost-only; never exposed on `0.0.0.0`).
- Strictly Read-Only: only `GET` and `HEAD` are allowed; `POST`/`PUT`/`PATCH`/`DELETE` return `405`.
- Never executes binaries, scripts, or shell commands from HTTP requests.
- Strict path-traversal defense: rejects `..`, backslashes, encoded slashes/dots, and null bytes;
  validates `case_id` via `sanitize_identifier` and restricts `/artifacts/<name>` to a static whitelist.
- Strict CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:`),
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, 100% offline (zero external CDNs),
  and strict Anti-XSS escaping (`html.escape(..., quote=True)`).
"""

from __future__ import annotations

import asyncio
import html
import json
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from reatlas import __version__
from reatlas.core.schemas import EpistemicKind
from reatlas.core.security import PathSecurityError, ensure_within_directory, sanitize_identifier
from reatlas.mcp_server.server import create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices

_CSP_HEADER = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"

# Static whitelist of demo/benchmark HTML artifacts served from `docs/`
ALLOWED_ARTIFACTS: dict[str, dict[str, str]] = {
    "benchmark_report.html": {
        "title": "Quantitative Benchmark Report (SVG Charts)",
        "description": "Measured MCP catalog footprint (-97.0% vs Arkana), 82.57% context reduction, Ghidra -noanalysis speedup, and 0.00% YARA FP.",
        "tag": "BENCHMARK",
    },
    "sample_report.html": {
        "title": "Sample Forensic Case Report (hostname.exe)",
        "description": "Self-contained Dark Mode SOC report with Shannon entropy chart, MITRE ATT&CK matrix, IOC table, and evidence_id anchor bridge.",
        "tag": "CASE REPORT",
    },
    "sample_diff.html": {
        "title": "Sample Structural & Behavioral Binary Diff",
        "description": "Comparison of HOSTNAME.EXE vs whoami.exe with weighted Jaccard similarity, section/import/unit deltas, and offline filtering.",
        "tag": "BINARY DIFF",
    },
}


def _esc(value: Any) -> str:
    text = "" if value is None else str(value)
    return html.escape(text.replace("\x00", ""), quote=True)


def _has_unsafe_path_tokens(raw_path: str) -> bool:
    """Reject raw traversal sequences, encoded dots/slashes, backslashes, or null bytes before routing."""
    low = raw_path.lower()
    if any(tok in low for tok in ("..", "\\", "%2e", "%5c", "%2f", "%00", "\x00")):
        return True
    decoded = urllib.parse.unquote(raw_path)
    if any(tok in decoded for tok in ("..", "\\", "\x00")):
        return True
    return False


def _default_docs_dir() -> Path:
    return (Path(__file__).resolve().parents[2] / "docs").resolve()


class ReAtlasUIHTTPServer(ThreadingHTTPServer):
    """Localhost-bound threaded HTTP server holding shared read-only ReAtlas services."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        port: int,
        services: ReAtlasServices,
        *,
        docs_dir: Path | None = None,
    ) -> None:
        self.services = services
        self.docs_dir = (docs_dir or _default_docs_dir()).resolve()
        self._catalog_cache: dict[str, Any] | None = None
        # Strictly bind to 127.0.0.1 only
        super().__init__(("127.0.0.1", int(port)), _ReAtlasUIHandler)

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.bound_port}"

    def get_mcp_catalog_snapshot(self) -> dict[str, Any]:
        """Lazily collect the exact 19 closed MCP tools and 7 native prompts once per server instance."""
        if self._catalog_cache is not None:
            return self._catalog_cache

        mcp_srv, _ = create_mcp_server(self.services.config)

        async def _collect() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            raw_tools = await mcp_srv.list_tools()
            raw_prompts = await mcp_srv.list_prompts()
            tools_out: list[dict[str, Any]] = []
            for idx, t in enumerate(raw_tools, start=1):
                schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
                props = schema.get("properties") if isinstance(schema, dict) else {}
                req = set(schema.get("required") or []) if isinstance(schema, dict) else set()
                params: list[dict[str, Any]] = []
                if isinstance(props, dict):
                    for pname, pinfo in props.items():
                        ptype = pinfo.get("type") if isinstance(pinfo, dict) else "any"
                        if not ptype and isinstance(pinfo, dict) and "anyOf" in pinfo:
                            ptype = " | ".join(
                                str(x.get("type", "any")) for x in pinfo["anyOf"] if isinstance(x, dict)
                            )
                        params.append(
                            {
                                "name": str(pname),
                                "type": str(ptype or "any"),
                                "required": pname in req,
                            }
                        )
                tools_out.append(
                    {
                        "index": idx,
                        "name": str(t.name),
                        "description": str(t.description or ""),
                        "params": params,
                    }
                )

            prompts_out = [
                {"name": str(p.name), "description": str(p.description or "")}
                for p in raw_prompts
            ]
            return tools_out, prompts_out

        tools_list, prompts_list = asyncio.run(_collect())
        playbooks_full: list[dict[str, Any]] = []
        for pb in self.services.playbooks.list_playbooks():
            try:
                loaded = self.services.playbooks.get_playbook(pb["playbook_id"])
            except Exception:
                loaded = {"content_markdown": "", "available_phases": []}
            playbooks_full.append(
                {
                    **pb,
                    "available_phases": loaded.get("available_phases", []),
                    "content_markdown": loaded.get("content_markdown", ""),
                }
            )

        self._catalog_cache = {
            "tools": tools_list,
            "prompts": prompts_list,
            "playbooks": playbooks_full,
        }
        return self._catalog_cache


def create_ui_server(
    services: ReAtlasServices | None = None,
    *,
    port: int = 8765,
    docs_dir: Path | None = None,
) -> ReAtlasUIHTTPServer:
    """Create a localhost-only (`127.0.0.1`) read-only ReAtlas dashboard server."""
    svc = services or ReAtlasServices()
    return ReAtlasUIHTTPServer(port=port, services=svc, docs_dir=docs_dir)


# ----------------------------------------------------------------------
# Request Handler (GET/HEAD only, Strict Security Headers & Routing)
# ----------------------------------------------------------------------
class _ReAtlasUIHandler(BaseHTTPRequestHandler):
    server: ReAtlasUIHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep terminal quiet and clean while Rich panel is displayed
        return

    # Strictly block all mutating HTTP methods
    def do_POST(self) -> None:
        self._send_method_not_allowed()

    def do_PUT(self) -> None:
        self._send_method_not_allowed()

    def do_PATCH(self) -> None:
        self._send_method_not_allowed()

    def do_DELETE(self) -> None:
        self._send_method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._send_method_not_allowed()

    def do_HEAD(self) -> None:
        self._dispatch(head_only=True)

    def do_GET(self) -> None:
        self._dispatch(head_only=False)

    def _send_method_not_allowed(self) -> None:
        payload = json.dumps(
            {"ok": False, "error": "Method Not Allowed: ReAtlas UI is strictly read-only (GET/HEAD only)."}
        ).encode("utf-8")
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self._write_security_headers("application/json; charset=utf-8", len(payload))
        self.send_header("Allow", "GET, HEAD")
        self.end_headers()
        self.wfile.write(payload)

    def _write_security_headers(self, content_type: str, content_length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        body: bytes,
        *,
        status: int = HTTPStatus.OK,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self._write_security_headers(content_type, len(body))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_html(self, html_doc: str, *, status: int = HTTPStatus.OK, head_only: bool = False) -> None:
        self._send_bytes(
            html_doc.encode("utf-8"),
            status=status,
            content_type="text/html; charset=utf-8",
            head_only=head_only,
        )

    def _send_json(self, data: Any, *, status: int = HTTPStatus.OK, head_only: bool = False) -> None:
        raw = json.dumps(data, indent=2, ensure_ascii=False, default=str).encode("utf-8")
        self._send_bytes(
            raw,
            status=status,
            content_type="application/json; charset=utf-8",
            head_only=head_only,
        )

    def _send_error_page(self, status: int, title: str, detail: str, *, head_only: bool = False) -> None:
        body = _render_layout(
            title=f"{status} {title}",
            active_tab="",
            content=(
                '<section class="panel">'
                f'<div class="panel-head"><h2>{int(status)} — {_esc(title)}</h2>'
                '<a class="btn btn-sm" href="/">&larr; Back to Cases</a></div>'
                f'<p class="muted">{_esc(detail)}</p>'
                "</section>"
            ),
        )
        self._send_html(body, status=status, head_only=head_only)

    def _dispatch(self, *, head_only: bool) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        raw_path = parsed.path or "/"

        if _has_unsafe_path_tokens(raw_path):
            self._send_error_page(
                HTTPStatus.BAD_REQUEST,
                "Bad Request",
                "Path traversal or illegal characters rejected.",
                head_only=head_only,
            )
            return

        path = raw_path.rstrip("/") or "/"
        svc = self.server.services

        # 1. Read-Only JSON API endpoints
        if path == "/api/health":
            cat = self.server.get_mcp_catalog_snapshot()
            self._send_json(
                {
                    "ok": True,
                    "service": "reatlas-ui",
                    "version": __version__,
                    "host": "127.0.0.1",
                    "port": self.server.bound_port,
                    "read_only": True,
                    "tools_count": len(cat["tools"]),
                    "prompts_count": len(cat["prompts"]),
                },
                head_only=head_only,
            )
            return

        if path == "/api/cases":
            cases_data = _collect_cases_overview(svc)
            self._send_json(
                {
                    "ok": True,
                    "total": len(cases_data["cases"]),
                    "kpis": cases_data["kpis"],
                    "cases": cases_data["cases"],
                },
                head_only=head_only,
            )
            return

        if path == "/api/engines":
            report = svc.capabilities.probe(refresh=False).model_dump(mode="json")
            self._send_json({"ok": True, **report}, head_only=head_only)
            return

        # 2. Main UI Tabs
        if path == "/":
            self._send_html(_render_cases_page(svc), head_only=head_only)
            return

        if path == "/engines":
            self._send_html(_render_engines_page(svc), head_only=head_only)
            return

        if path == "/catalog":
            cat = self.server.get_mcp_catalog_snapshot()
            self._send_html(_render_catalog_page(cat), head_only=head_only)
            return

        if path == "/artifacts":
            self._send_html(_render_artifacts_page(self.server.docs_dir), head_only=head_only)
            return

        # 3. Whitelisted Demo / Benchmark Artifacts: /artifacts/<filename>
        if path.startswith("/artifacts/"):
            slug = path[len("/artifacts/") :]
            if "/" in slug or slug not in ALLOWED_ARTIFACTS:
                self._send_error_page(
                    HTTPStatus.NOT_FOUND,
                    "Artifact Not Found",
                    "Requested artifact is not in the ReAtlas read-only whitelist.",
                    head_only=head_only,
                )
                return
            try:
                file_path = ensure_within_directory(self.server.docs_dir, self.server.docs_dir / slug)
            except PathSecurityError:
                self._send_error_page(
                    HTTPStatus.BAD_REQUEST,
                    "Bad Request",
                    "Invalid artifact path.",
                    head_only=head_only,
                )
                return
            if not file_path.is_file():
                self._send_error_page(
                    HTTPStatus.NOT_FOUND,
                    "Artifact Not Generated",
                    f"Artifact '{slug}' does not exist in docs/ yet.",
                    head_only=head_only,
                )
                return
            raw_html = file_path.read_text(encoding="utf-8", errors="replace")
            injected = _inject_back_bar(raw_html, back_href="/artifacts", back_label="Back to Artifacts")
            self._send_html(injected, head_only=head_only)
            return

        # 4. Case Views: /cases/<case_id>/report | /cases/<case_id>/yara | /cases/<case_id>/yara/download
        if path.startswith("/cases/"):
            parts = path.strip("/").split("/")
            if len(parts) not in (3, 4):
                self._send_error_page(
                    HTTPStatus.NOT_FOUND,
                    "Not Found",
                    "Unknown case route.",
                    head_only=head_only,
                )
                return
            raw_case_id = parts[1]
            sub = "/".join(parts[2:])
            try:
                safe_cid = sanitize_identifier(raw_case_id, field_name="case_id")
            except PathSecurityError:
                self._send_error_page(
                    HTTPStatus.BAD_REQUEST,
                    "Invalid Case ID",
                    "Case ID failed strict identifier validation.",
                    head_only=head_only,
                )
                return

            case = svc.case_store.get_case(safe_cid)
            if case is None:
                self._send_error_page(
                    HTTPStatus.NOT_FOUND,
                    "Case Not Found",
                    f"Case '{safe_cid}' does not exist in this ReAtlas home directory.",
                    head_only=head_only,
                )
                return

            if sub == "report":
                html_doc, _kpis = svc.notebook.render_html_string(safe_cid)
                yar_path = svc.case_store.case_dir(safe_cid) / "generated_rule.yar"
                extra = (
                    f'<a class="btn btn-sm" href="/cases/{_esc(safe_cid)}/yara">View YARA Rule</a>'
                    if yar_path.is_file()
                    else ""
                )
                wrapped = _inject_back_bar(
                    html_doc,
                    back_href="/",
                    back_label="Back to ReAtlas Dashboard",
                    extra_html=extra,
                )
                self._send_html(wrapped, head_only=head_only)
                return

            if sub == "yara":
                yar_path = ensure_within_directory(
                    svc.case_store.case_dir(safe_cid),
                    svc.case_store.case_dir(safe_cid) / "generated_rule.yar",
                )
                rule_text = yar_path.read_text(encoding="utf-8", errors="replace") if yar_path.is_file() else None
                self._send_html(_render_case_yara_page(case, rule_text), head_only=head_only)
                return

            if sub == "yara/download":
                yar_path = ensure_within_directory(
                    svc.case_store.case_dir(safe_cid),
                    svc.case_store.case_dir(safe_cid) / "generated_rule.yar",
                )
                if not yar_path.is_file():
                    self._send_error_page(
                        HTTPStatus.NOT_FOUND,
                        "YARA Rule Not Generated",
                        f"No generated_rule.yar found for case '{safe_cid}'.",
                        head_only=head_only,
                    )
                    return
                raw_bytes = yar_path.read_bytes()
                self._send_bytes(
                    raw_bytes,
                    status=HTTPStatus.OK,
                    content_type="text/plain; charset=utf-8",
                    extra_headers={"Content-Disposition": f'attachment; filename="{safe_cid}_rule.yar"'},
                    head_only=head_only,
                )
                return

        self._send_error_page(
            HTTPStatus.NOT_FOUND,
            "Not Found",
            f"Route '{path}' does not exist.",
            head_only=head_only,
        )


# ----------------------------------------------------------------------
# Data Aggregation & Page Builders (Strictly Escaped & Offline)
# ----------------------------------------------------------------------
def _collect_cases_overview(svc: ReAtlasServices) -> dict[str, Any]:
    rows = svc.case_store.list_cases(limit=500)
    enriched: list[dict[str, Any]] = []
    total_evidences = 0
    obs_total = 0
    inf_total = 0
    unk_total = 0

    for row in rows:
        cid = str(row.get("case_id") or "")
        case = svc.case_store.get_case(cid) if cid else None
        if case is None:
            continue
        findings = svc.notebook.list_findings(cid)
        c_obs = sum(1 for f in findings if f.epistemic_kind == EpistemicKind.OBSERVATION)
        c_inf = sum(1 for f in findings if f.epistemic_kind == EpistemicKind.INFERENCE)
        c_unk = sum(1 for f in findings if f.epistemic_kind == EpistemicKind.UNKNOWN)
        obs_total += c_obs
        inf_total += c_inf
        unk_total += c_unk
        ev_cnt = len(case.evidence_ids)
        total_evidences += ev_cnt
        has_yara = (svc.case_store.case_dir(cid) / "generated_rule.yar").is_file()

        enriched.append(
            {
                "case_id": case.case_id,
                "name": case.name,
                "filename": case.target.filename,
                "sha256": case.target.sha256,
                "sha256_short": case.target.sha256[:16],
                "target_kind": case.target.target_kind.value,
                "arch": case.target.arch or "-",
                "size_bytes": case.target.size_bytes,
                "is_packed_or_vm": case.target.is_packed_or_vm,
                "detected_protector": case.target.detected_protector,
                "recommended_playbook": case.recommended_playbook or "unassigned",
                "phase": case.phase.value,
                "evidence_count": ev_cnt,
                "finding_count": len(findings),
                "observations": c_obs,
                "inferences": c_inf,
                "unknowns": c_unk,
                "has_yara_rule": has_yara,
                "updated_at": case.updated_at.strftime("%Y-%m-%d %H:%M UTC"),
            }
        )

    cap_rep = svc.capabilities.probe(refresh=False)
    kpis = {
        "total_cases": len(enriched),
        "total_evidences": total_evidences,
        "observations": obs_total,
        "inferences": inf_total,
        "unknowns": unk_total,
        "ready_engines": cap_rep.ready_count,
        "total_engines": cap_rep.total_count,
    }
    return {"cases": enriched, "kpis": kpis}


def _inject_back_bar(
    html_doc: str,
    *,
    back_href: str,
    back_label: str,
    extra_html: str = "",
) -> str:
    """Inject a subtle read-only dashboard navigation bar at the top of standalone HTML artifacts."""
    bar = (
        '<div class="no-print" style="display:flex;justify-content:space-between;align-items:center;'
        "gap:10px;padding:10px 14px;background:#111310;border:1px solid #252922;border-left:3px solid #00E676;"
        'margin-bottom:4px;font-family:monospace;font-size:12px;">'
        f'<a href="{_esc(back_href)}" style="color:#00E676;text-decoration:none;font-weight:700;">'
        f"&larr; {_esc(back_label)}</a>"
        '<div style="display:flex;gap:8px;align-items:center;">'
        f"{extra_html}"
        '<span style="color:#8C9689;">ReAtlas Local UI (127.0.0.1 Read-Only)</span>'
        "</div></div>"
    )
    marker = '<div class="shell">'
    if marker in html_doc:
        return html_doc.replace(marker, marker + "\n" + bar, 1)
    body_marker = "<body>"
    if body_marker in html_doc:
        return html_doc.replace(body_marker, body_marker + "\n" + bar, 1)
    return bar + "\n" + html_doc


def _render_layout(*, title: str, active_tab: str, content: str, extra_js: str = "") -> str:
    tabs = [
        ("/", "cases", "Cases"),
        ("/engines", "engines", "Engines (Doctor)"),
        ("/catalog", "catalog", "MCP Catalog (19 + 7)"),
        ("/artifacts", "artifacts", "Artifacts & Benchmark"),
    ]
    nav_links = "".join(
        f'<a class="nav-tab{" active" if key == active_tab else ""}" href="{href}">{_esc(label)}</a>'
        for href, key, label in tabs
    )
    js_block = f"<script>\n{extra_js}\n</script>" if extra_js else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
<title>ReAtlas UI — {_esc(title)}</title>
<style>
{_UI_CSS}
</style>
</head>
<body>
<div class="shell">
  <nav class="topbar">
    <div class="brand">
      <span class="brand-dot"></span>
      <span class="brand-name">REATLAS</span>
      <span class="brand-ver">v{_esc(__version__)}</span>
      <span class="badge badge-ok">LOCALHOST READ-ONLY</span>
    </div>
    <div class="nav-tabs">{nav_links}</div>
  </nav>
  {content}
  <footer class="report-footer">
    <span>ReAtlas v{_esc(__version__)} — Unified Defensive Reverse Engineering &amp; Malware Triage</span>
    <span>Bound strictly to 127.0.0.1 | Read-Only | 100% Offline (zero CDNs)</span>
  </footer>
</div>
{js_block}
</body>
</html>
"""


def _render_cases_page(svc: ReAtlasServices) -> str:
    data = _collect_cases_overview(svc)
    k = data["kpis"]
    cases = data["cases"]
    kinds = sorted({c["target_kind"] for c in cases})

    kind_opts = ['<option value="all">All Target Kinds</option>'] + [
        f'<option value="{_esc(kind)}">{_esc(kind)}</option>' for kind in kinds
    ]

    rows_html: list[str] = []
    for c in cases:
        packed_badge = (
            f'<span class="badge badge-danger">{_esc(c["detected_protector"] or "PACKED / VM")}</span>'
            if c["is_packed_or_vm"]
            else '<span class="badge badge-ok">UNPACKED</span>'
        )
        yara_btn = (
            f'<a class="btn btn-sm btn-primary" href="/cases/{_esc(c["case_id"])}/yara">YARA Rule</a>'
            if c["has_yara_rule"]
            else f'<a class="btn btn-sm" href="/cases/{_esc(c["case_id"])}/yara">YARA (none)</a>'
        )
        search_hay = f"{c['name']} {c['case_id']} {c['filename']} {c['sha256']} {c['target_kind']} {c['detected_protector'] or ''} {c['recommended_playbook']}".lower()
        rows_html.append(
            f'<tr class="case-row" data-kind="{_esc(c["target_kind"])}" '
            f'data-packed="{"yes" if c["is_packed_or_vm"] else "no"}" '
            f'data-search="{_esc(search_hay)}">'
            f'<td><strong>{_esc(c["name"])}</strong><div class="muted"><code>{_esc(c["case_id"])}</code></div></td>'
            f'<td><code>{_esc(c["filename"])}</code><div class="muted"><code>{_esc(c["sha256_short"])}&hellip;</code></div></td>'
            f'<td><span class="badge badge-neutral">{_esc(c["target_kind"])}</span></td>'
            f"<td>{packed_badge}</td>"
            f'<td><code>{_esc(c["recommended_playbook"])}</code></td>'
            f'<td class="num">{int(c["evidence_count"])}</td>'
            f'<td class="num">{int(c["observations"])} / {int(c["inferences"])} / {int(c["unknowns"])}</td>'
            '<td class="actions-cell">'
            f'<a class="btn btn-sm btn-primary" href="/cases/{_esc(c["case_id"])}/report">Report</a> '
            f"{yara_btn}"
            "</td>"
            "</tr>"
        )

    table_block = (
        '<div class="toolbar">'
        '<input type="search" id="case-search" class="input" placeholder="Search cases by name, case_id, filename, SHA-256, protector...">'
        f'<select id="kind-filter" class="select">{"".join(kind_opts)}</select>'
        '<select id="packed-filter" class="select">'
        '<option value="all">All protection states</option>'
        '<option value="yes">Packed / VM only</option>'
        '<option value="no">Unpacked only</option>'
        "</select>"
        "</div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr>"
        "<th>Case</th><th>Artifact / SHA-256</th><th>Kind</th><th>Protection</th>"
        "<th>Playbook</th><th class='num'>Evid.</th><th class='num'>O / I / U</th><th>Inspect</th>"
        "</tr></thead>"
        f'<tbody id="cases-tbody">{"".join(rows_html)}</tbody>'
        "</table></div>"
        if rows_html
        else (
            '<div class="empty-state">'
            "<p>No persisted Cases found in this ReAtlas home directory yet.</p>"
            '<p class="muted">Run <code>reatlas triage &lt;file&gt;</code> or open a case via MCP to populate the dashboard.</p>'
            "</div>"
        )
    )

    content = f"""
<section class="kpi-grid">
  <div class="kpi-card kpi-ok"><div class="kpi-label">Persisted Cases</div><div class="kpi-value">{int(k["total_cases"])}</div><div class="kpi-sub">Disk-backed CaseStore</div></div>
  <div class="kpi-card kpi-accent"><div class="kpi-label">Retained Evidences</div><div class="kpi-value">{int(k["total_evidences"])}</div><div class="kpi-sub">EvidenceStore handles</div></div>
  <div class="kpi-card kpi-warn"><div class="kpi-label">Epistemic Findings</div><div class="kpi-value">{int(k["observations"])} / {int(k["inferences"])} / {int(k["unknowns"])}</div><div class="kpi-sub">OBS / INF / UNK</div></div>
  <div class="kpi-card kpi-ok"><div class="kpi-label">Active Engines</div><div class="kpi-value">{int(k["ready_engines"])}/{int(k["total_engines"])}</div><div class="kpi-sub"><a class="inline-link" href="/engines">View Doctor Matrix &rarr;</a></div></div>
</section>

<section class="panel">
  <div class="panel-head">
    <h2>Cases Overview</h2>
    <span class="head-note" id="case-visible-count">{len(cases)} / {len(cases)} shown</span>
  </div>
  {table_block}
</section>
"""
    return _render_layout(title="Cases Overview", active_tab="cases", content=content, extra_js=_CASES_JS)


def _render_case_yara_page(case: Any, rule_text: str | None) -> str:
    cid = case.case_id
    if rule_text is None:
        body = (
            '<div class="empty-state">'
            f"<p>No generated YARA rule exists yet for case <code>{_esc(cid)}</code>.</p>"
            f'<p class="muted">Generate one via CLI: <code>reatlas yara-gen {_esc(cid)}</code> '
            f'or MCP: <code>notebook_record(case_id="{_esc(cid)}", action="generate_yara")</code>.</p>'
            "</div>"
        )
        actions = f'<a class="btn btn-sm" href="/cases/{_esc(cid)}/report">Open Case Report</a>'
    else:
        body = f'<pre class="code-well">{_esc(rule_text)}</pre>'
        actions = (
            f'<button type="button" class="btn btn-sm btn-primary copy-btn" data-copy="{_esc(rule_text)}">Copy Rule</button> '
            f'<a class="btn btn-sm btn-primary" href="/cases/{_esc(cid)}/yara/download">Download .yar</a> '
            f'<a class="btn btn-sm" href="/cases/{_esc(cid)}/report">Open Case Report</a>'
        )

    content = f"""
<section class="panel">
  <div class="panel-head">
    <div>
      <h2>Generated YARA Rule — {_esc(case.name)}</h2>
      <div class="muted">Case <code>{_esc(cid)}</code> | Target: <code>{_esc(case.target.filename)}</code> | SHA-256: <code>{_esc(case.target.sha256)}</code></div>
    </div>
    <div class="actions-cell">{actions}</div>
  </div>
  {body}
</section>
"""
    return _render_layout(title=f"YARA — {case.name}", active_tab="cases", content=content, extra_js=_COPY_JS)


def _render_engines_page(svc: ReAtlasServices) -> str:
    rep = svc.capabilities.probe(refresh=False)
    primary_cnt = sum(1 for c in rep.fallback_chains if not c.degraded)
    degraded_cnt = sum(1 for c in rep.fallback_chains if c.degraded)

    eng_rows: list[str] = []
    for name, info in rep.engines.items():
        badge = '<span class="badge badge-ok">OK</span>' if info.available else '<span class="badge badge-danger">MISSING</span>'
        loc = info.path or info.error or "-"
        eng_rows.append(
            "<tr>"
            f"<td><strong><code>{_esc(name)}</code></strong></td>"
            f'<td><span class="badge badge-neutral">{_esc(info.kind)}</span></td>'
            f"<td>{badge}</td>"
            f"<td><code>{_esc(info.version or '-')}</code></td>"
            f"<td><code>{_esc(info.source or '-')}</code></td>"
            f'<td class="path-cell"><code>{_esc(loc)}</code></td>'
            "</tr>"
        )

    chain_rows: list[str] = []
    for ch in rep.fallback_chains:
        mode = (
            '<span class="badge badge-warn">DEGRADED</span>'
            if ch.degraded
            else '<span class="badge badge-ok">PRIMARY</span>'
        )
        chain_rows.append(
            "<tr>"
            f"<td><strong><code>{_esc(ch.domain)}</code></strong></td>"
            f"<td><code>{_esc(ch.active_engine)}</code></td>"
            f"<td>{mode}</td>"
            f"<td><code>{_esc(' -> '.join(ch.chain))}</code></td>"
            "</tr>"
        )

    content = f"""
<section class="kpi-grid">
  <div class="kpi-card kpi-ok"><div class="kpi-label">Engines Ready</div><div class="kpi-value">{int(rep.ready_count)}/{int(rep.total_count)}</div><div class="kpi-sub">Python libs + external tools</div></div>
  <div class="kpi-card kpi-ok"><div class="kpi-label">Primary Domains</div><div class="kpi-value">{primary_cnt}/{len(rep.fallback_chains)}</div><div class="kpi-sub">Optimal engine active</div></div>
  <div class="kpi-card {"kpi-warn" if degraded_cnt else "kpi-neutral"}"><div class="kpi-label">Degraded Domains</div><div class="kpi-value">{degraded_cnt}</div><div class="kpi-sub">Graceful fallback mode</div></div>
  <div class="kpi-card kpi-neutral"><div class="kpi-label">Runtime Host</div><div class="kpi-value" style="font-size:16px">{_esc(rep.python_version)}</div><div class="kpi-sub">{_esc(rep.platform)}</div></div>
</section>

<section class="panel">
  <div class="panel-head"><h2>Domain Fallback Chains ({len(rep.fallback_chains)})</h2><span class="head-note">Deterministic graceful degradation matrix</span></div>
  <div class="table-wrap"><table class="data-table">
    <thead><tr><th>Domain</th><th>Active Engine</th><th>Mode</th><th>Fallback Ladder</th></tr></thead>
    <tbody>{"".join(chain_rows)}</tbody>
  </table></div>
</section>

<section class="panel">
  <div class="panel-head"><h2>Engines &amp; Libraries Inventory ({rep.total_count})</h2><span class="head-note">Tools dir: <code>{_esc(rep.tools_dir)}</code></span></div>
  <div class="table-wrap"><table class="data-table">
    <thead><tr><th>Component</th><th>Kind</th><th>Status</th><th>Version</th><th>Source</th><th>Resolved Path / Diagnostic</th></tr></thead>
    <tbody>{"".join(eng_rows)}</tbody>
  </table></div>
</section>
"""
    return _render_layout(title="Engines & Doctor", active_tab="engines", content=content)


def _render_catalog_page(catalog: dict[str, Any]) -> str:
    tools = catalog["tools"]
    playbooks = catalog["playbooks"]

    tool_rows: list[str] = []
    for t in tools:
        p_badges = "".join(
            f'<span class="badge {"badge-ok" if p["required"] else "badge-neutral"}">{_esc(p["name"])}: {_esc(p["type"])}</span>'
            for p in t["params"]
        )
        tool_rows.append(
            "<tr>"
            f'<td class="num muted">{int(t["index"])}</td>'
            f'<td><strong><code>{_esc(t["name"])}</code></strong></td>'
            f'<td>{_esc(t["description"])}</td>'
            f'<td><div class="chip-row">{p_badges or "<span class=muted>none</span>"}</div></td>'
            "</tr>"
        )

    pb_cards: list[str] = []
    for pb in playbooks:
        kinds = "".join(f'<span class="badge badge-neutral">{_esc(k)}</span>' for k in pb.get("target_kinds") or [])
        pb_cards.append(
            '<details class="pb-card">'
            "<summary>"
            f'<code class="pb-id">{_esc(pb["playbook_id"])}</code>'
            f'<span class="badge badge-ok">/{_esc(pb["prompt_name"])}</span>'
            f'<span class="pb-title">{_esc(pb["title"])}</span>'
            f'<span class="muted">{len(pb.get("available_phases") or [])} phases</span>'
            "</summary>"
            '<div class="pb-body">'
            f'<p class="muted">{_esc(pb["description"])}</p>'
            f'<div class="chip-row" style="margin-bottom:10px">{kinds}</div>'
            f'<pre class="code-well">{_esc(pb.get("content_markdown") or "")}</pre>'
            "</div>"
            "</details>"
        )

    content = f"""
<section class="panel">
  <div class="panel-head">
    <h2>Closed MCP Tool Surface ({len(tools)} Tools)</h2>
    <span class="head-note">Zero catalog bloat — 97.0% fewer prompt tokens than 300+ tool servers</span>
  </div>
  <div class="table-wrap"><table class="data-table">
    <thead><tr><th class="num">#</th><th>Tool Name</th><th>Description</th><th>Parameters</th></tr></thead>
    <tbody>{"".join(tool_rows)}</tbody>
  </table></div>
</section>

<section class="panel">
  <div class="panel-head">
    <h2>Native MCP Prompts &amp; Phased Playbooks ({len(playbooks)})</h2>
    <span class="head-note">Accessible via `get_playbook` and native `/playbook_*` slash prompts</span>
  </div>
  <div class="pb-list">{"".join(pb_cards)}</div>
</section>
"""
    return _render_layout(title="MCP Catalog", active_tab="catalog", content=content)


def _render_artifacts_page(docs_dir: Path) -> str:
    cards: list[str] = []
    for filename, meta in ALLOWED_ARTIFACTS.items():
        fpath = docs_dir / filename
        exists = fpath.is_file()
        size_kb = f"{fpath.stat().st_size / 1024:.1f} KB" if exists else "not generated"
        action = (
            f'<a class="btn btn-primary" href="/artifacts/{_esc(filename)}">Open Report &rarr;</a>'
            if exists
            else '<span class="badge badge-warn">NOT PRESENT</span>'
        )
        cards.append(
            '<article class="artifact-card">'
            '<div class="artifact-head">'
            f'<span class="badge badge-ok">{_esc(meta["tag"])}</span>'
            f'<span class="muted"><code>docs/{_esc(filename)}</code> ({_esc(size_kb)})</span>'
            "</div>"
            f'<h3>{_esc(meta["title"])}</h3>'
            f'<p class="muted">{_esc(meta["description"])}</p>'
            f'<div class="artifact-foot">{action}</div>'
            "</article>"
        )

    content = f"""
<section class="panel">
  <div class="panel-head">
    <h2>Competition Artifacts &amp; Benchmark Reports</h2>
    <span class="head-note">Strictly whitelisted static offline HTML files from <code>docs/</code></span>
  </div>
  <div class="artifact-grid">{"".join(cards)}</div>
</section>
"""
    return _render_layout(title="Artifacts & Benchmark", active_tab="artifacts", content=content)


# ----------------------------------------------------------------------
# Industrial Dark Mode CSS & Vanilla JS (100% Offline)
# ----------------------------------------------------------------------
_UI_CSS = """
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
  margin: 0; padding: 0; background: var(--bg); color: var(--text);
  font-family: var(--mono); font-size: 13px; line-height: 1.55; font-variant-numeric: tabular-nums;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.shell { max-width: 1320px; margin: 0 auto; padding: 20px 20px 48px; display: flex; flex-direction: column; gap: 18px; }
.topbar {
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
  background: var(--surface); border: 1px solid var(--border); border-top: 2px solid var(--accent);
  padding: 12px 18px;
}
.brand { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.brand-dot { width: 8px; height: 8px; background: var(--accent); display: inline-block; }
.brand-name { font-size: 15px; font-weight: 700; letter-spacing: 0.14em; }
.brand-ver { font-size: 11px; color: var(--muted); }
.nav-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.nav-tab {
  padding: 6px 12px; border: 1px solid var(--border); background: var(--surface-alt);
  color: var(--muted); font-size: 12px; font-weight: 600; text-decoration: none;
}
.nav-tab:hover { border-color: var(--accent); color: var(--text); text-decoration: none; }
.nav-tab.active { border-color: var(--accent); color: #000000; background: var(--accent); }

.panel { background: var(--surface); border: 1px solid var(--border); padding: 18px 20px; }
.panel-head {
  display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 10px;
  padding-bottom: 12px; margin-bottom: 14px; border-bottom: 1px solid var(--border);
}
h2 { margin: 0; font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; }
h3 { margin: 8px 0 6px; font-size: 15px; }
code { font-family: var(--mono); font-size: 12px; color: var(--text); }
.muted, .head-note { color: var(--muted); font-size: 11px; }
.inline-link { color: var(--accent); font-size: 11px; }

.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
.kpi-card { background: var(--surface); border: 1px solid var(--border); border-left-width: 3px; padding: 14px 16px; }
.kpi-ok, .kpi-accent { border-left-color: var(--accent); }
.kpi-warn { border-left-color: var(--warn); }
.kpi-neutral { border-left-color: var(--border-strong); }
.kpi-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
.kpi-value { font-size: 26px; font-weight: 700; margin: 4px 0 2px; line-height: 1.1; }
.kpi-sub { font-size: 11px; color: var(--muted); }

.toolbar { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 14px; }
.input, .select {
  font-family: var(--mono); font-size: 12px; background: var(--well); color: var(--text);
  border: 1px solid var(--border-strong); padding: 6px 10px;
}
.input { flex: 1; min-width: 240px; }
.input:focus, .select:focus { outline: none; border-color: var(--accent); }

.btn {
  display: inline-block; font-family: var(--mono); font-size: 12px;
  background: var(--surface-alt); color: var(--text); border: 1px solid var(--border-strong);
  padding: 5px 11px; cursor: pointer; text-decoration: none;
}
.btn:hover { border-color: var(--accent); color: var(--accent); text-decoration: none; }
.btn-primary { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
.btn-primary:hover { background: var(--accent); color: #000000; }
.btn-sm { padding: 3px 8px; font-size: 11px; }

.badge {
  display: inline-block; font-size: 10px; font-weight: 700; letter-spacing: 0.05em;
  padding: 2px 6px; border: 1px solid var(--border-strong); background: var(--surface-alt); color: var(--text);
}
.badge-ok { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
.badge-warn { border-color: var(--warn); color: var(--warn); background: var(--warn-dim); }
.badge-danger { border-color: var(--danger); color: var(--danger); background: var(--danger-dim); }
.badge-neutral { border-color: var(--border-strong); color: var(--muted); }

.table-wrap { overflow-x: auto; }
.data-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.data-table th, .data-table td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
.data-table th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: var(--surface-alt); }
.data-table th.num, .data-table td.num { text-align: right; white-space: nowrap; }
.actions-cell { white-space: nowrap; }
.path-cell code { word-break: break-all; }
.chip-row { display: flex; flex-wrap: wrap; gap: 5px; }

.pb-list { display: flex; flex-direction: column; gap: 8px; }
.pb-card { border: 1px solid var(--border); background: var(--surface-alt); }
.pb-card > summary { padding: 10px 14px; cursor: pointer; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; list-style: none; }
.pb-card > summary::-webkit-details-marker { display: none; }
.pb-card > summary::before { content: '+'; color: var(--accent); font-weight: 700; width: 12px; display: inline-block; }
.pb-card[open] > summary::before { content: '-'; }
.pb-id { color: var(--accent); font-weight: 700; }
.pb-title { flex: 1; font-weight: 600; }
.pb-body { padding: 12px 14px; border-top: 1px solid var(--border); }

.code-well {
  margin: 0; padding: 12px 14px; background: var(--well); border: 1px solid var(--border);
  overflow-x: auto; max-height: 540px; font-size: 12px; line-height: 1.5; color: var(--text); white-space: pre;
}
.artifact-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; }
.artifact-card { background: var(--surface-alt); border: 1px solid var(--border); padding: 16px; display: flex; flex-direction: column; gap: 8px; }
.artifact-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
.artifact-foot { margin-top: auto; padding-top: 8px; }
.empty-state { padding: 24px 12px; text-align: center; border: 1px dashed var(--border-strong); background: var(--well); }
.report-footer {
  display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
  padding-top: 12px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted);
}
"""

_CASES_JS = """
(function () {
  var search = document.getElementById('case-search');
  var kindSel = document.getElementById('kind-filter');
  var packedSel = document.getElementById('packed-filter');
  var rows = Array.prototype.slice.call(document.querySelectorAll('.case-row'));
  var countEl = document.getElementById('case-visible-count');

  function applyFilters() {
    var q = (search ? search.value : '').trim().toLowerCase();
    var k = kindSel ? kindSel.value : 'all';
    var p = packedSel ? packedSel.value : 'all';
    var visible = 0;
    rows.forEach(function (row) {
      var rk = row.getAttribute('data-kind') || '';
      var rp = row.getAttribute('data-packed') || '';
      var rh = row.getAttribute('data-search') || '';
      var ok = (k === 'all' || rk === k) && (p === 'all' || rp === p) && (!q || rh.indexOf(q) !== -1);
      row.style.display = ok ? '' : 'none';
      if (ok) visible++;
    });
    if (countEl) countEl.textContent = visible + ' / ' + rows.length + ' shown';
  }
  if (search) search.addEventListener('input', applyFilters);
  if (kindSel) kindSel.addEventListener('change', applyFilters);
  if (packedSel) packedSel.addEventListener('change', applyFilters);
})();
"""

_COPY_JS = """
(function () {
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var txt = btn.getAttribute('data-copy') || '';
      if (!txt) return;
      function flash() {
        var orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(function () { btn.textContent = orig; }, 1200);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(flash).catch(function () { flash(); });
      } else {
        var ta = document.createElement('textarea');
        ta.value = txt; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); } catch (e) {}
        document.body.removeChild(ta);
        flash();
      }
    });
  });
})();
"""
