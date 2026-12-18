"""Unified tool service handlers and closed 18-tool MCP registration (`ARCHITECTURE.md` §4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reatlas.analyzers.apk_analyzer import ApkAnalyzer
from reatlas.analyzers.archive_analyzer import ArchiveAnalyzer
from reatlas.analyzers.binary_diff import (
    BinaryDiffAnalyzer,
    build_diff_facets,
    render_diff_html,
    render_diff_markdown,
)
from reatlas.analyzers.capa_analyzer import CapaAnalyzer
from reatlas.analyzers.directory_hunter import DirectoryHunter
from reatlas.analyzers.dotnet_analyzer import DotNetAnalyzer
from reatlas.analyzers.extractor import EmbeddedExtractor
from reatlas.analyzers.native_code import NativeCodeAnalyzer
from reatlas.analyzers.protections import ProtectionAnalyzer
from reatlas.analyzers.reputation import ReputationLookupAnalyzer
from reatlas.analyzers.script_analyzer import ScriptAnalyzer
from reatlas.analyzers.strings_iocs import StringsIocAnalyzer
from reatlas.analyzers.triage import TriageAnalyzer
from reatlas.analyzers.yara_generator import YaraRuleGenerator
from reatlas.analyzers.yara_scanner import YaraAnalyzer
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.pagination import paginate_facet
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    NextCallHint,
    Provenance,
    TargetKind,
    ToolEnvelope,
    build_facet_index,
)
from reatlas.analyzers.workbench import CodeWorkbench
from reatlas.state.annotations import AnnotationStore
from reatlas.state.knowledge_graph import KnowledgeGraph
from reatlas.state.leads import LeadContext, LeadStore, evaluate_rules
from reatlas.mcp_server.middleware import make_error_envelope, run_with_error_envelope
from reatlas.mcp_server.tool_schemas import (
    parse_diff_request,
    parse_extract_request,
    parse_hunt_request,
    parse_reputation_request,
)
from reatlas.playbooks.registry import PlaybookRegistry
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore, atomic_write_json, atomic_write_text
from reatlas.state.evidence_store import EvidenceStore
from reatlas.state.jobs import BackgroundJobManager
from reatlas.state.notebook import InvestigationNotebook
from reatlas.state.stix_export import build_stix_bundle

_NOTEBOOK_ACTION_ALIASES: dict[str, str] = {
    "add": "add_finding",
    "create": "add_finding",
    "new": "add_finding",
    "create_finding": "add_finding",
    "update": "update_finding",
    "edit": "update_finding",
    "modify": "update_finding",
    "list": "list_findings",
    "show": "list_findings",
    "note": "add_note",
    "question": "add_question",
    "report": "render_report",
    "render": "render_report",
    "yara": "generate_yara",
    "gen_yara": "generate_yara",
    "yara_gen": "generate_yara",
}

_FINDING_VALID_ADD_KEYS = frozenset(
    {
        "epistemic_kind",
        "category",
        "title",
        "detail",
        "severity",
        "confidence",
        "status",
        "evidence_ids",
        "locations",
        "mitre_attack",
    }
)
_FINDING_VALID_UPDATE_KEYS = frozenset(
    {
        "finding_id",
        "status",
        "confidence",
        "severity",
        "detail",
        "evidence_ids",
        "locations",
        "mitre_attack",
        "superseded_by",
    }
)
_FINDING_VALID_LIST_KEYS = frozenset({"epistemic_kind", "category", "status"})

_FINDING_DETAIL_ALIASES = ("description", "text", "body", "summary")
_FINDING_KIND_ALIASES = ("kind", "type")
_FINDING_EVIDENCE_ALIASES = ("evidence", "evidence_id")
_FINDING_LOCATION_ALIASES = ("location",)
_FINDING_MITRE_ALIASES = ("mitre", "attack", "attck")
_TEXT_CONFIDENCE_MAP: dict[str, float] = {
    "very_high": 0.95,
    "certain": 0.95,
    "high": 0.9,
    "medium": 0.6,
    "moderate": 0.6,
    "low": 0.3,
}


def _coerce_str_list(raw: Any, field_name: str, normalized_fields: dict[str, str]) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        val = raw.strip()
        normalized_fields[field_name] = f"wrapped single string into list ['{val}']"
        return [val] if val else []
    if isinstance(raw, (list, tuple)):
        return [str(x).strip() for x in raw if x is not None and str(x).strip()]
    raise ValueError(f"Field '{field_name}' must be a list of strings (or a single string).")


def _normalize_confidence_value(raw: Any, normalized_fields: dict[str, str]) -> float:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    if isinstance(raw, str):
        clean = raw.strip().lower().replace("-", "_").replace(" ", "_")
        if clean in _TEXT_CONFIDENCE_MAP:
            mapped = _TEXT_CONFIDENCE_MAP[clean]
            normalized_fields["confidence"] = f"'{raw}' -> {mapped}"
            return mapped
        try:
            parsed = float(clean)
            normalized_fields["confidence"] = f"'{raw}' -> {parsed}"
            return parsed
        except ValueError as exc:
            raise ValueError(
                f"Invalid confidence value '{raw}'. Supply a float in [0.0, 1.0] or 'high'|'medium'|'low'."
            ) from exc
    raise ValueError(f"Invalid confidence type '{type(raw).__name__}'. Expected float in [0.0, 1.0].")


def normalize_notebook_request(
    action: str,
    finding: dict[str, Any] | None,
) -> tuple[str, dict[str, Any] | None, dict[str, str]]:
    """Normalize natural LLM action/field aliases and strictly reject unknown keys (zero silent field loss)."""
    normalized_fields: dict[str, str] = {}
    raw_act = (action or "").strip().lower()
    canonical_act = _NOTEBOOK_ACTION_ALIASES.get(raw_act, raw_act)
    if canonical_act != raw_act and raw_act:
        normalized_fields["action"] = f"'{raw_act}' -> '{canonical_act}'"

    if finding is None or canonical_act not in ("add_finding", "update_finding", "list_findings"):
        return canonical_act, finding, normalized_fields

    if not isinstance(finding, dict):
        raise ValueError("'finding' must be a JSON object / dictionary.")

    allowed_canonical = (
        _FINDING_VALID_ADD_KEYS
        if canonical_act == "add_finding"
        else (_FINDING_VALID_UPDATE_KEYS if canonical_act == "update_finding" else _FINDING_VALID_LIST_KEYS)
    )
    allowed_aliases: set[str] = set(_FINDING_KIND_ALIASES)
    if canonical_act in ("add_finding", "update_finding"):
        allowed_aliases.update(_FINDING_DETAIL_ALIASES)
        allowed_aliases.update(_FINDING_EVIDENCE_ALIASES)
        allowed_aliases.update(_FINDING_LOCATION_ALIASES)
        allowed_aliases.update(_FINDING_MITRE_ALIASES)
    if canonical_act == "update_finding":
        allowed_aliases.add("id")

    unknown_keys = sorted(k for k in finding.keys() if k not in allowed_canonical and k not in allowed_aliases)
    if unknown_keys:
        valid_sorted = ", ".join(sorted(allowed_canonical))
        raise ValueError(
            f"Unknown field(s) in 'finding' for action='{canonical_act}': {unknown_keys}. "
            f"ReAtlas never silently discards fields. Valid canonical fields: [{valid_sorted}]. "
            "Accepted aliases: description/text/body/summary -> detail, kind/type -> epistemic_kind, "
            "evidence/evidence_id -> evidence_ids, location -> locations, mitre/attack -> mitre_attack."
        )

    out = dict(finding)

    # 1. Alias `id` -> `finding_id` on update_finding
    if canonical_act == "update_finding" and "id" in out:
        alias_id = out.pop("id")
        if not out.get("finding_id") and alias_id is not None:
            out["finding_id"] = alias_id
            normalized_fields["finding_id"] = "aliased from 'id'"

    # 2. Alias `kind` / `type` -> `epistemic_kind`
    for kalias in _FINDING_KIND_ALIASES:
        if kalias in out:
            kval = out.pop(kalias)
            if not out.get("epistemic_kind") and kval is not None:
                out["epistemic_kind"] = kval
                normalized_fields["epistemic_kind"] = f"aliased from '{kalias}'"

    if canonical_act == "list_findings":
        return canonical_act, out, normalized_fields

    # 3. Alias `description` / `text` / `body` / `summary` -> `detail` (zero silent loss!)
    for dalias in _FINDING_DETAIL_ALIASES:
        if dalias in out:
            dval = out.pop(dalias)
            dval_str = "" if dval is None else str(dval)
            existing_detail = str(out.get("detail") or "").strip()
            if not existing_detail:
                out["detail"] = dval_str
                normalized_fields["detail"] = f"aliased from '{dalias}'"
            elif dval_str.strip() and dval_str.strip() != existing_detail:
                raise ValueError(
                    f"Conflicting values supplied for both 'detail' and alias '{dalias}'. "
                    "Consolidate the narrative into 'detail' so no information is lost."
                )

    # 4. Alias `evidence` / `evidence_id` -> `evidence_ids`
    for ealias in _FINDING_EVIDENCE_ALIASES:
        if ealias in out:
            eval_raw = out.pop(ealias)
            if out.get("evidence_ids") is None and eval_raw is not None:
                out["evidence_ids"] = _coerce_str_list(eval_raw, "evidence_ids", normalized_fields)
                normalized_fields["evidence_ids"] = f"aliased from '{ealias}'"
    if "evidence_ids" in out and out["evidence_ids"] is not None:
        out["evidence_ids"] = _coerce_str_list(out["evidence_ids"], "evidence_ids", normalized_fields)

    # 5. Alias `location` -> `locations`
    for lalias in _FINDING_LOCATION_ALIASES:
        if lalias in out:
            lval = out.pop(lalias)
            if out.get("locations") is None and lval is not None:
                out["locations"] = _coerce_str_list(lval, "locations", normalized_fields)
                normalized_fields["locations"] = f"aliased from '{lalias}'"
    if "locations" in out and out["locations"] is not None:
        out["locations"] = _coerce_str_list(out["locations"], "locations", normalized_fields)

    # 6. Alias `mitre` / `attack` / `attck` -> `mitre_attack`
    for malias in _FINDING_MITRE_ALIASES:
        if malias in out:
            mval = out.pop(malias)
            if out.get("mitre_attack") is None and mval is not None:
                out["mitre_attack"] = _coerce_str_list(mval, "mitre_attack", normalized_fields)
                normalized_fields["mitre_attack"] = f"aliased from '{malias}'"
    if "mitre_attack" in out and out["mitre_attack"] is not None:
        out["mitre_attack"] = _coerce_str_list(out["mitre_attack"], "mitre_attack", normalized_fields)

    # 7. Normalize textual `confidence` ('high'->0.9, 'medium'->0.6, 'low'->0.3)
    if "confidence" in out and out["confidence"] is not None:
        out["confidence"] = _normalize_confidence_value(out["confidence"], normalized_fields)

    return canonical_act, out, normalized_fields


class ReAtlasServices:
    """Shared service container powering both the MCP Server and the Typer CLI (1:1 parity)."""

    def __init__(self, config: ReAtlasConfig | None = None) -> None:
        self.config = config or get_config()
        self.config.ensure_dirs()
        self.capabilities = CapabilityRegistry(self.config)
        self.case_store = CaseStore(self.config)
        self.evidence_store = EvidenceStore(self.case_store)
        self.notebook = InvestigationNotebook(self.case_store, self.evidence_store)
        self.jobs = BackgroundJobManager(self.case_store)
        self.playbooks = PlaybookRegistry(self.config.playbooks_dir)
        self.cache = ArtifactCache(self.config)

        # Domain analyzers (Block 3)
        self.triage_analyzer = TriageAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.yara_analyzer = YaraAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.protection_analyzer = ProtectionAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            playbooks=self.playbooks,
            triage_analyzer=self.triage_analyzer,
            yara_analyzer=self.yara_analyzer,
            config=self.config,
        )
        self.capa_analyzer = CapaAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            triage_analyzer=self.triage_analyzer,
            yara_analyzer=self.yara_analyzer,
            job_manager=self.jobs,
            config=self.config,
        )
        self.strings_analyzer = StringsIocAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            config=self.config,
        )

        # Code & platform analyzers (Block 4)
        self.native_analyzer = NativeCodeAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.apk_analyzer = ApkAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.dotnet_analyzer = DotNetAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.script_analyzer = ScriptAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            config=self.config,
        )
        self.archive_analyzer = ArchiveAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            script_analyzer=self.script_analyzer,
            config=self.config,
        )

        # Authoring, Comparison, Hunting, Extraction, and Reputation engines (Blocks 7 & 12)
        self.yara_generator = YaraRuleGenerator(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            notebook=self.notebook,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.binary_diff = BinaryDiffAnalyzer(
            case_store=self.case_store,
            triage_analyzer=self.triage_analyzer,
            protection_analyzer=self.protection_analyzer,
            yara_analyzer=self.yara_analyzer,
            capa_analyzer=self.capa_analyzer,
            strings_analyzer=self.strings_analyzer,
            native_analyzer=self.native_analyzer,
            apk_analyzer=self.apk_analyzer,
            dotnet_analyzer=self.dotnet_analyzer,
            script_analyzer=self.script_analyzer,
            archive_analyzer=self.archive_analyzer,
        )
        self.directory_hunter = DirectoryHunter(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            yara_analyzer=self.yara_analyzer,
            capabilities=self.capabilities,
            config=self.config,
        )
        self.embedded_extractor = EmbeddedExtractor(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            config=self.config,
        )
        self.reputation_analyzer = ReputationLookupAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            config=self.config,
        )

        # Block 13: workbench + persistent annotations + graph + leads
        self.annotations = AnnotationStore(self.case_store)
        self.graph = KnowledgeGraph(self.case_store)
        self.leads = LeadStore(self.case_store)
        from reatlas.state.kb_index import LocalKB

        self.kb = LocalKB(
            self.config.home_dir / "kb",
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            annotations=self.annotations,
        )
        self._ev_cache: dict[tuple[str, str], Evidence] = {}
        self.evidence_store.listeners.append(self._on_evidence_saved)
        from reatlas.analyzers.library_id import LibraryRecognizer

        self.native_analyzer.library_recognizer = LibraryRecognizer(
            cache=self.cache,
            annotations=self.annotations,
            sigs_dir=self._capa_sigs_dir(),
        )
        self.workbench = CodeWorkbench(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            capabilities=self.capabilities,
            annotations=self.annotations,
            config=self.config,
        )

    # ------------------------------------------------------------------
    # Block 13 (D1/D2): knowledge graph + lead engine
    # ------------------------------------------------------------------
    def _load_ev_cached(self, case_id: str, evidence_id: str) -> Evidence | None:
        key = (case_id, evidence_id)
        ev = self._ev_cache.get(key)
        if ev is None:
            ev = self.evidence_store.get_evidence(evidence_id, case_id=case_id)
            if ev is not None:
                if len(self._ev_cache) > 400:
                    self._ev_cache.clear()
                self._ev_cache[key] = ev
        return ev

    def _lead_context(self, case_id: str) -> LeadContext:
        case = self.case_store.get_case(case_id)
        if case is None:
            raise KeyError(f"Case '{case_id}' not found.")
        evs: list[Evidence] = []
        for eid in case.evidence_ids[-300:]:
            ev = self._load_ev_cached(case_id, eid)
            if ev is not None and ev.provenance.tool_name != "notebook_record":
                evs.append(ev)
        children_triaged = []
        for ch in case.child_cases or []:
            child = self.case_store.get_case(str(ch.get("case_id")))
            if child is not None and any(e.startswith("ev_triage_binary_") for e in child.evidence_ids):
                children_triaged.append(child.case_id)
        extra: dict[str, Any] = {"children_triaged": children_triaged}
        kb = getattr(self, "kb", None)
        if kb is not None:
            try:
                extra["similar_cases"] = kb.similar(case.target.sha256, exclude_case=case.case_id, limit=3)
            except Exception:
                extra["similar_cases"] = []
        return LeadContext(case=case, evidences=evs, findings=self.notebook.list_findings(case_id),
                           annotations=self.annotations.load(case_id), extra=extra)

    def refresh_leads(self, case_id: str, *, trigger: Evidence | None = None) -> list[str]:
        ctx = self._lead_context(case_id)
        fresh = evaluate_rules(ctx)
        return self.leads.update(case_id, fresh, created_by=trigger.evidence_id if trigger else None, explored_by=trigger)

    def _on_evidence_saved(self, ev: Evidence) -> None:
        self.graph.ingest_evidence(ev)
        kb = getattr(self, "kb", None)
        if kb is not None:
            try:
                kb.on_evidence(ev)
            except Exception:
                pass
        self.refresh_leads(ev.case_id, trigger=ev)

    def _backfill_graph(self, case: Case) -> int:
        """Ingest evidences saved before Block 13 (or before the listener existed) into graph.json."""
        done = set(self.graph.load(case.case_id).get("ingested") or [])
        n = 0
        for eid in case.evidence_ids:
            if eid in done:
                continue
            ev = self._load_ev_cached(case.case_id, eid)
            if ev is not None:
                self.graph.ingest_evidence(ev)
                n += 1
        return n

    @staticmethod
    def _compact_case_dump(case: Case) -> dict[str, Any]:
        d = case.model_dump(mode="json")
        if case._canonical_path:
            d["target"]["path"] = case._canonical_path
        # keep the id lists (contract since Bloco 1) but bound them; counts give the full size
        ev_ids = d.get("evidence_ids") or []
        fd_ids = d.get("finding_ids") or []
        d["evidence_count"] = len(ev_ids)
        d["finding_count"] = len(fd_ids)
        d["evidence_ids"] = ev_ids[-150:]
        d["finding_ids"] = fd_ids[-150:]
        if len(ev_ids) > 150:
            d["evidence_ids_truncated"] = True
        notes = d.get("notes") or []
        d["notes"] = notes[-5:]
        d["notes_total"] = len(notes)
        return d

    def case_coverage(self, case_id: str) -> dict[str, Any]:
        """Objective exploration frontier: % of author functions inspected/annotated, sensitive xrefs explored."""
        ctx = self._lead_context(case_id)
        lu = ctx.latest("list_code_units")
        user_units = []
        if lu is not None:
            user_units = list(lu.facets.get("user_code_units") or [u for u in lu.facets.get("units") or [] if not u.get("library")])
        user_addrs = {str(u.get("address")).lower() for u in user_units if str(u.get("address", "")).startswith("0x")}
        inspected = set()
        for ev in ctx.by_tool.get("inspect_code") or []:
            for k in ("address", "unit_id"):
                v = str((ev.summary or {}).get(k) or "").lower()
                if v.startswith("0x"):
                    try:
                        inspected.add(hex(int(v, 16)))
                    except ValueError:
                        pass
        names = ctx.annotations.get("names") or {}
        annotated = {a for a, r in names.items() if r.get("epistemic") in ("analyst", "inference")}
        tri = ctx.latest("triage_binary")
        from reatlas.state.leads import SENSITIVE_APIS, _norm_api

        sens = sorted({_norm_api(str(i.get("function"))) for i in ((tri.facets.get("imports") if tri else None) or [])
                       if _norm_api(str(i.get("function"))) in SENSITIVE_APIS})
        sens_done = [a for a in sens if ctx.has("code_workbench", action="xrefs_to", query_contains=a)]
        open_leads = self.leads.ranked(case_id)
        total = max(1, len(user_addrs))
        return {
            "author_functions": len(user_addrs),
            "author_functions_inspected": len(user_addrs & inspected),
            "author_functions_inspected_pct": round(100.0 * len(user_addrs & inspected) / total, 1) if user_addrs else None,
            "author_functions_annotated": len(user_addrs & annotated),
            "author_functions_annotated_pct": round(100.0 * len(user_addrs & annotated) / total, 1) if user_addrs else None,
            "sensitive_imports": len(sens),
            "sensitive_imports_xrefs_explored": len(sens_done),
            "sensitive_imports_pending": [a for a in sens if a not in sens_done][:15],
            "open_leads": len(open_leads),
            "top_leads": [LeadStore.compact(l) for l in open_leads[:3]],
            "annotations": self.annotations.stats(case_id),
            "graph": self.graph.stats(case_id),
        }

    def _capa_sigs_dir(self) -> Path | None:
        cap = self.capabilities.get_engine("capa_sigs") if hasattr(self.capabilities, "get_engine") else None
        if cap is not None and getattr(cap, "path", None):
            return Path(str(cap.path))
        guess = getattr(self.config, "capa_sigs_dir", None)
        return Path(guess) if guess else None

    def _postprocess(self, envelope: ToolEnvelope) -> ToolEnvelope:
        """Hook applied to every successful tool envelope: attach new/open leads (Block 13, D2)."""
        cid = envelope.case_id
        if not cid or envelope.summary is None:
            return envelope
        if envelope.evidence_id is None or envelope.tool in ("notebook_record", "case_manage"):
            # state changes without new evidence (findings, annotations, children) may resolve or create leads
            self.refresh_leads(cid)
        if envelope.tool == "notebook_record" and str(envelope.summary.get("action") or "") == "generate_yara":
            try:
                envelope.summary["kb_yara_rules"] = self.kb.collect_rules_for(cid)
            except Exception:
                pass
        if envelope.tool == "triage_binary":
            try:
                sims = self.kb.similar(str(envelope.summary.get("sha256") or ""), exclude_case=cid, limit=5)
                envelope.summary["similar_cases"] = [
                    {k: r.get(k) for k in ("case_id", "filename", "score", "reasons", "families", "epistemic")} for r in sims
                ]
                if sims:
                    self.refresh_leads(cid)
            except Exception:
                pass
        ranked = self.leads.ranked(cid)
        new_count = sum(1 for l in ranked if envelope.evidence_id and l.get("created_by") == envelope.evidence_id)
        envelope.summary["lead_hints"] = {
            "new_leads_count": new_count,
            "open_leads_count": len(ranked),
            "top": [LeadStore.compact(l) for l in ranked[:3]],
        }
        return envelope

    @staticmethod
    def _evidence_envelope(
        tool_name: str,
        ev: Evidence,
        *,
        default_facet: str | None = None,
        extra_summary: dict[str, Any] | None = None,
    ) -> ToolEnvelope:
        summary = dict(ev.summary)
        summary["provenance"] = ev.provenance.model_dump(mode="json")
        if extra_summary:
            summary.update(extra_summary)

        next_call: NextCallHint | None = None
        if default_facet:
            matching = next((f for f in ev.facet_index if f.name == default_facet), None)
            if matching and matching.total_items > 0:
                next_call = NextCallHint(
                    tool="inspect_evidence",
                    arguments={
                        "evidence_id": ev.evidence_id,
                        "case_id": ev.case_id,
                        "facet": default_facet,
                        "offset": 0,
                        "limit": 50,
                    },
                )

        return ToolEnvelope(
            ok=True,
            tool=tool_name,
            case_id=ev.case_id,
            evidence_id=ev.evidence_id,
            completeness=ev.completeness,
            summary=summary,
            facets_available=ev.facet_index,
            limitations=list(ev.limitations),
            next_call=next_call,
        )

    # ------------------------------------------------------------------
    # Tool 1: capabilities_status
    # ------------------------------------------------------------------
    def capabilities_status(self, *, refresh: bool = False, run_smoke_tests: bool | None = None) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            report = self.capabilities.probe(refresh=refresh, run_smoke_tests=run_smoke_tests)
            degraded_domains = [c.domain for c in report.fallback_chains if c.degraded]
            limitations = [
                f"Domain '{c.domain}' running in degraded mode ({c.active_engine}): {c.notes}"
                for c in report.fallback_chains
                if c.degraded and c.notes
            ]
            raw_report = report.model_dump(mode="json", exclude_none=True)
            # Strip empty details dicts to keep full 21-engine report comfortably under 8 KB soft budget
            for eng_obj in (raw_report.get("engines") or {}).values():
                if isinstance(eng_obj, dict) and not eng_obj.get("details"):
                    eng_obj.pop("details", None)
            return ToolEnvelope(
                ok=True,
                tool="capabilities_status",
                completeness=(
                    CompletenessStatus.DEGRADED if degraded_domains else CompletenessStatus.COMPLETE
                ),
                summary=raw_report,
                limitations=limitations,
            )

        return run_with_error_envelope(
            "capabilities_status",
            _op,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 2: case_manage
    # ------------------------------------------------------------------
    def case_manage(
        self,
        *,
        action: str,
        target_path: str | None = None,
        case_id: str | None = None,
        name: str | None = None,
        export_format: str = "json",
        output_path: str | None = None,
        relation: str = "embedded",
        job_id: str | None = None,
        sub_action: str | None = None,
        node: str | None = None,
        node_b: str | None = None,
        lead_id: str | None = None,
        lead_status: str | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            raw_act = (action or "").strip().lower()
            act_aliases = {
                "attach": "attach_child",
                "link_child": "attach_child",
                "child": "attach_child",
                "cancel": "cancel_job",
                "stop_job": "cancel_job",
            }
            act = act_aliases.get(raw_act, raw_act)
            normalized_fields: dict[str, str] = {}
            if act != raw_act and raw_act:
                normalized_fields["action"] = f"'{raw_act}' -> '{act}'"

            if act == "list":
                rows = self.case_store.list_cases(limit=50)
                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    completeness=CompletenessStatus.COMPLETE,
                    summary={"action": "list", "total_cases": len(rows), "cases": rows},
                )

            if act in ("open", "create"):
                rebound = False
                previous_path: str | None = None
                if not target_path and act == "open" and case_id:
                    case = self.case_store.resolve_case(case_id=case_id, auto_create=False)
                    created = False
                else:
                    if not target_path:
                        raise ValueError(f"action='{act}' requires 'target_path'.")
                    if act == "create":
                        case = self.case_store.create_case(target_path, name=name, force_new=True)
                        created = True
                    elif case_id:
                        # Block 13 (A4): case_id + target_path never steals the identity; rebind only if the
                        # canonical artifact vanished (or via explicit action='rebind').
                        before = self.case_store.get_case(case_id)
                        case = self.case_store.resolve_case(case_id=case_id, target_path=target_path, auto_create=False)
                        rebound = before is not None and before.target.path != case.canonical_target_path
                        previous_path = before.target.path if (rebound and before is not None) else None
                        created = False
                    else:
                        case, created, rebound, previous_path = self.case_store.open_or_create_case_with_rebind_info(
                            target_path,
                            name=name,
                        )

                playbook_id, routing_reason = self.playbooks.route_for_case(case)
                if case.recommended_playbook != playbook_id:
                    case.recommended_playbook = playbook_id
                    case = self.case_store.save_case(case)

                case_dump = case.model_dump(mode="json")
                if case._canonical_path:
                    case_dump["target"]["path"] = case._canonical_path
                open_summary: dict[str, Any] = {
                    "action": act,
                    "created": created,
                    "rebound": rebound,
                    "routing_reason": routing_reason,
                    "case": case_dump,
                }
                if case._canonical_path:
                    open_summary["alternate_path_this_call"] = case.target.path
                if previous_path is not None:
                    open_summary["previous_path"] = previous_path

                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=open_summary,
                    next_call=NextCallHint(
                        tool="get_playbook",
                        arguments={"target_type": "auto", "case_id": case.case_id},
                    ),
                )

            if act == "rebind":
                if not case_id or not case_id.strip():
                    raise ValueError("action='rebind' requires 'case_id'.")
                if not target_path or not str(target_path).strip():
                    raise ValueError("action='rebind' requires 'target_path' pointing to the moved artifact.")
                case, rebound, previous_path = self.case_store.rebind_case(case_id.strip(), target_path)
                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary={
                        "action": "rebind",
                        "rebound": rebound,
                        "sha256_verified": True,
                        "previous_path": previous_path,
                        "new_path": case.target.path,
                        "case": case.model_dump(mode="json"),
                    },
                )

            if act == "attach_child":
                if not case_id or not case_id.strip():
                    raise ValueError("action='attach_child' requires 'case_id' (parent Case ID).")
                if not target_path or not str(target_path).strip():
                    raise ValueError("action='attach_child' requires 'target_path' pointing to the derived child artifact.")
                parent, child = self.case_store.attach_child_case(
                    case_id.strip(),
                    target_path,
                    relation=relation,
                    name=name,
                )
                att_summary: dict[str, Any] = {
                    "action": "attach_child",
                    "parent_case_id": parent.case_id,
                    "child_case_id": child.case_id,
                    "relation": child.relation_to_parent,
                    "child_filename": child.target.filename,
                    "child_sha256": child.target.sha256,
                    "parent_children_count": len(parent.child_cases),
                    "child_case": child.model_dump(mode="json"),
                }
                if normalized_fields:
                    att_summary["normalized_fields"] = normalized_fields
                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    case_id=parent.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=att_summary,
                    next_call=NextCallHint(
                        tool="triage_binary",
                        arguments={"case_id": child.case_id},
                    ),
                )

            if act == "cancel_job":
                if not case_id or not case_id.strip():
                    raise ValueError("action='cancel_job' requires 'case_id'.")
                eff_job = (job_id or name or "").strip()
                if not eff_job:
                    raise ValueError("action='cancel_job' requires 'job_id'.")
                cancelled = self.jobs.cancel_job(case_id.strip(), eff_job)
                cancel_summary: dict[str, Any] = {"action": "cancel_job", "job": cancelled}
                if normalized_fields:
                    cancel_summary["normalized_fields"] = normalized_fields
                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    case_id=case_id.strip(),
                    completeness=CompletenessStatus.COMPLETE,
                    summary=cancel_summary,
                )

            if act == "summary":
                case = self.case_store.resolve_case(case_id=case_id, target_path=target_path, auto_create=False)
                findings = self.notebook.list_findings(case.case_id)
                evidences = self.evidence_store.list_evidence(case_id=case.case_id, limit=50)
                bg_jobs = self.jobs.list_jobs(case.case_id, limit=10)
                by_kind: dict[str, int] = {"observation": 0, "inference": 0, "unknown": 0}
                for f in findings:
                    by_kind[f.epistemic_kind.value] = by_kind.get(f.epistemic_kind.value, 0) + 1
                next_hint: NextCallHint | None = None
                completed_job = next((j for j in bg_jobs if j.get("status") == "completed" and j.get("evidence_id")), None)
                if completed_job is not None:
                    next_hint = NextCallHint(
                        tool="inspect_evidence",
                        arguments={"evidence_id": str(completed_job["evidence_id"]), "case_id": case.case_id},
                    )
                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary={
                        "action": "summary",
                        "coverage": self.case_coverage(case.case_id),
                        "case": self._compact_case_dump(case),
                        "findings_by_epistemic_kind": by_kind,
                        "recent_evidence": [
                            {k: e.get(k) for k in ("evidence_id", "tool_name", "engine", "completeness", "created_at")}
                            for e in evidences[:15]
                        ],
                        "background_jobs": bg_jobs,
                        "parent_case_id": case.parent_case_id,
                        "relation_to_parent": case.relation_to_parent,
                        "child_cases": case.child_cases,
                    },
                    next_call=next_hint,
                )

            if act == "export":
                case = self.case_store.resolve_case(case_id=case_id, target_path=target_path, auto_create=False)
                fmt = (export_format or "json").strip().lower()
                if fmt == "stix2":
                    fmt = "stix"
                if fmt not in ("json", "markdown", "html", "stix"):
                    raise ValueError("export_format must be 'json', 'markdown', 'html', or 'stix'.")
                findings_objs = self.notebook.list_findings(case.case_id)
                findings_dicts = [f.model_dump(mode="json") for f in findings_objs]
                ev_list = self.evidence_store.list_evidence(case_id=case.case_id, limit=500)
                md = self.notebook.render_report(case.case_id, report_format="markdown") if fmt == "markdown" else None
                html_text: str | None = None
                html_kpis: dict[str, int] | None = None
                stix_bundle: dict[str, Any] | None = None
                if fmt == "html":
                    html_text, html_kpis = self.notebook.render_html_string(case.case_id)
                elif fmt == "stix":
                    full_evidences: list[Evidence] = []
                    for meta in ev_list:
                        eid = str(meta.get("evidence_id") or "")
                        if eid:
                            loaded = self.evidence_store.get_evidence(eid, case_id=case.case_id)
                            if loaded is not None:
                                full_evidences.append(loaded)
                    stix_bundle = build_stix_bundle(case, findings_objs, full_evidences)
                out_path = self.case_store.export_case_bundle(
                    case.case_id,
                    findings=findings_dicts,
                    evidence_summaries=ev_list,
                    markdown_report=md if isinstance(md, str) else None,
                    html_report=html_text,
                    stix_bundle=stix_bundle,
                    export_format=fmt,
                    output_path=output_path,
                )
                export_summary: dict[str, Any] = {
                    "action": "export",
                    "format": fmt,
                    "export_path": str(out_path),
                    "size_bytes": out_path.stat().st_size if out_path.is_file() else 0,
                    "findings_count": len(findings_dicts),
                    "evidence_count": len(ev_list),
                }
                if html_kpis is not None:
                    export_summary["kpis"] = html_kpis
                if stix_bundle is not None:
                    export_summary["stix_spec_version"] = "2.1"
                    export_summary["stix_objects_count"] = len(stix_bundle.get("objects") or [])
                return ToolEnvelope(
                    ok=True,
                    tool="case_manage",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=export_summary,
                )

            if act == "leads":
                case = self.case_store.resolve_case(case_id=case_id, target_path=target_path, auto_create=False)
                sub = (sub_action or "list").strip().lower()
                if sub in ("dismiss", "reopen", "explored", "set_status"):
                    if not lead_id:
                        raise ValueError(f"leads sub_action='{sub}' requires 'lead_id'.")
                    st = {"dismiss": "dismissed", "reopen": "open", "explored": "explored"}.get(sub, lead_status or "open")
                    changed = self.leads.set_status(case.case_id, lead_id, st)
                    return ToolEnvelope(ok=True, tool="case_manage", case_id=case.case_id, completeness=CompletenessStatus.COMPLETE,
                                        summary={"action": "leads", "sub_action": sub, "lead": changed})
                if sub != "list":
                    raise ValueError("leads sub_action must be list|dismiss|reopen|explored.")
                self.refresh_leads(case.case_id)
                status_f = (lead_status or "open").strip().lower()
                rows = self.leads.ranked(case.case_id, status=status_f)
                lim = max(1, min(int(limit), 50))
                page_rows = rows[offset : offset + lim]
                return ToolEnvelope(
                    ok=True, tool="case_manage", case_id=case.case_id, completeness=CompletenessStatus.COMPLETE,
                    summary={
                        "action": "leads", "status_filter": status_f, "total": len(rows), "offset": offset,
                        "has_more": len(rows) > offset + lim,
                        "by_status": {k: len(self.leads.ranked(case.case_id, status=k)) for k in ("open", "explored", "dismissed")},
                        "leads": page_rows,
                        "how_to_follow": "Run `suggested_call` exactly; the matching evidence marks the lead as explored automatically.",
                    },
                    next_call=NextCallHint(tool=page_rows[0]["suggested_call"]["tool"], arguments=page_rows[0]["suggested_call"]["arguments"]) if page_rows else None,
                )

            if act == "graph":
                case = self.case_store.resolve_case(case_id=case_id, target_path=target_path, auto_create=False)
                self._backfill_graph(case)
                self.graph.sync_case(case.case_id, findings=self.notebook.list_findings(case.case_id),
                                     annotations=self.annotations.load(case.case_id), child_cases=list(case.child_cases or []))
                sub = (sub_action or "stats").strip().lower()
                if sub == "stats":
                    data: dict[str, Any] = self.graph.stats(case.case_id)
                elif sub == "neighbors":
                    if not node:
                        raise ValueError("graph sub_action='neighbors' requires 'node' (e.g. 'import:crypt32!CryptUnprotectData', 'function:0x140001000' or a label).")
                    data = self.graph.neighbors(case.case_id, node, limit=max(1, min(int(limit), 200)))
                elif sub == "path":
                    if not node or not node_b:
                        raise ValueError("graph sub_action='path' requires 'node' and 'node_b'.")
                    data = self.graph.find_path(case.case_id, node, node_b)
                else:
                    raise ValueError("graph sub_action must be stats|neighbors|path.")
                return ToolEnvelope(ok=True, tool="case_manage", case_id=case.case_id, completeness=CompletenessStatus.COMPLETE,
                                    summary={"action": "graph", "sub_action": sub, **data})

            if act == "similar":
                case = self.case_store.resolve_case(case_id=case_id, target_path=target_path, auto_create=False)
                kb = getattr(self, "kb", None)
                if kb is None:
                    raise ValueError("Local knowledge base is not available.")
                kb.index_case(case.case_id)
                sims = kb.similar(case.target.sha256, exclude_case=case.case_id, limit=max(1, min(int(limit), 20)))
                return ToolEnvelope(ok=True, tool="case_manage", case_id=case.case_id, completeness=CompletenessStatus.COMPLETE,
                                    summary={"action": "similar", "similar_cases": sims, "kb_stats": kb.stats(),
                                             "epistemic_note": "Similarity is an inference (hash/function overlap), never proof of shared authorship."})

            raise ValueError(
                f"Unsupported case_manage action '{action}'. "
                "Valid actions: open, create, rebind, attach_child, list, summary, export, cancel_job, leads, graph, similar."
            )

        return run_with_error_envelope(
            "case_manage",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 3: get_playbook
    # ------------------------------------------------------------------
    def get_playbook(
        self,
        *,
        target_type: str = "auto",
        case_id: str | None = None,
        phase: str | None = None,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(case_id=case_id, auto_create=False) if case_id else None
            data = self.playbooks.get_playbook(target_type=target_type, case=case, phase=phase)
            return ToolEnvelope(
                ok=True,
                tool="get_playbook",
                case_id=case.case_id if case else None,
                completeness=CompletenessStatus.COMPLETE,
                summary=data,
            )

        return run_with_error_envelope(
            "get_playbook",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 4: triage_binary
    # ------------------------------------------------------------------
    def triage_binary(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        detail: str = "summary",
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.triage_analyzer.analyze(case)
            extra: dict[str, Any] = {}
            if (detail or "summary").strip().lower() == "full":
                extra["sections"] = list(ev.facets.get("sections") or [])[:30]
                extra["sample_imports"] = list(ev.facets.get("imports") or [])[:40]
            return self._evidence_envelope(
                "triage_binary",
                ev,
                default_facet="sections",
                extra_summary=extra,
            )

        return run_with_error_envelope(
            "triage_binary",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 5: detect_protections
    # ------------------------------------------------------------------
    def detect_protections(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        deep: bool = True,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.protection_analyzer.analyze(case, deep=deep)
            return self._evidence_envelope(
                "detect_protections",
                ev,
                default_facet="die_detections",
            )

        return run_with_error_envelope(
            "detect_protections",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 6: scan_yara
    # ------------------------------------------------------------------
    def scan_yara(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        category: str = "all",
        custom_rule_path: str | None = None,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.yara_analyzer.scan(
                case,
                category=category,
                custom_rule_path=custom_rule_path,
                persist_evidence=True,
            )
            return self._evidence_envelope(
                "scan_yara",
                ev,
                default_facet="matches",
            )

        return run_with_error_envelope(
            "scan_yara",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 7: analyze_capabilities
    # ------------------------------------------------------------------
    def analyze_capabilities(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        rules_path: str | None = None,
        timeout_sec: int = 120,
        force: bool = False,
        background: bool | None = None,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            eff_timeout = max(10, min(int(timeout_sec), 600))
            run_bg = (
                bool(background)
                if background is not None
                else self.capa_analyzer.should_run_background(case, rules_path=rules_path, force=bool(force))
            )
            if run_bg and bool(force):
                job = self.capa_analyzer.start_background_analysis(
                    case,
                    rules_path=rules_path,
                    timeout_sec=eff_timeout,
                )
                return ToolEnvelope(
                    ok=True,
                    tool="analyze_capabilities",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.PARTIAL,
                    summary={
                        "status": "running",
                        "background": True,
                        "job_id": job["job_id"],
                        "progress_pct": job.get("progress_pct", 10),
                        "stage": job.get("stage", "starting_engine"),
                        "timeout_sec": eff_timeout,
                        "message": (
                            "Full Mandiant capa analysis launched in background to avoid blocking MCP/CLI on a large "
                            "or protected target. Poll progress via `case_manage(action='summary')` or cancel via "
                            "`case_manage(action='cancel_job')`."
                        ),
                    },
                    limitations=[
                        "Background capa analysis is still running; check `case_manage(action='summary')` for the final `evidence_id`."
                    ],
                    next_call=NextCallHint(
                        tool="case_manage",
                        arguments={"action": "summary", "case_id": case.case_id},
                    ),
                )

            ev = self.capa_analyzer.analyze(
                case,
                rules_path=rules_path,
                timeout_sec=eff_timeout,
                force=bool(force),
            )
            return self._evidence_envelope(
                "analyze_capabilities",
                ev,
                default_facet="capabilities",
            )

        return run_with_error_envelope(
            "analyze_capabilities",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 8: extract_strings_iocs
    # ------------------------------------------------------------------
    def extract_strings_iocs(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        use_floss: bool = True,
        min_length: int = 4,
        timeout_sec: int = 120,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.strings_analyzer.analyze(
                case,
                use_floss=use_floss,
                min_length=min_length,
                timeout_sec=max(10, min(int(timeout_sec), 600)),
            )
            default_facet = "iocs" if ev.summary.get("ioc_total", 0) > 0 else "interesting_strings"
            return self._evidence_envelope(
                "extract_strings_iocs",
                ev,
                default_facet=default_facet,
            )

        return run_with_error_envelope(
            "extract_strings_iocs",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 9: list_code_units (auto-routed by TargetKind)
    # ------------------------------------------------------------------
    def list_code_units(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        filter_query: str | None = None,
        sort_by: str = "relevance",
        offset: int = 0,
        limit: int = 50,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            kind = case.target.target_kind

            if kind == TargetKind.ANDROID_APK:
                ev = self.apk_analyzer.list_units(case, filter_query=filter_query, sort_by=sort_by)
            elif kind == TargetKind.DOTNET:
                ev = self.dotnet_analyzer.list_units(case, filter_query=filter_query, sort_by=sort_by)
            elif kind == TargetKind.SCRIPT:
                ev = self.script_analyzer.list_units(case, filter_query=filter_query, sort_by=sort_by)
            elif kind == TargetKind.ARCHIVE:
                ev = self.archive_analyzer.list_units(case, filter_query=filter_query, sort_by=sort_by)
            else:
                ev = self.native_analyzer.list_units(case, filter_query=filter_query, sort_by=sort_by)

            page = paginate_facet(
                ev,
                facet="units",
                offset=offset,
                limit=limit,
                max_limit=self.config.max_page_limit,
            )
            summary = dict(ev.summary)
            summary["provenance"] = ev.provenance.model_dump(mode="json")
            # Block 13 (D3): inherit names from similar local cases by normalised function hash (inference only)
            try:
                propagated = self.kb.propagate_annotations(ev.case_id)
                if propagated:
                    summary["kb_propagated_annotations"] = {
                        "count": len(propagated),
                        "epistemic": "inference",
                        "sample": propagated[:5],
                    }
            except Exception as exc:
                summary["kb_propagated_annotations"] = {"error": f"{type(exc).__name__}: {str(exc)[:120]}"}
            if page.items:
                hits = self.annotations.decorate_units(ev.case_id, page.items)
                if hits:
                    summary["annotated_units_in_page"] = hits
            return ToolEnvelope(
                ok=True,
                tool="list_code_units",
                case_id=ev.case_id,
                evidence_id=ev.evidence_id,
                completeness=ev.completeness,
                summary=summary,
                page=page,
                facets_available=ev.facet_index,
                limitations=list(ev.limitations),
                next_call=page.next_call,
            )

        return run_with_error_envelope(
            "list_code_units",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 10: inspect_code (auto-routed by TargetKind & engine)
    # ------------------------------------------------------------------
    def inspect_code(
        self,
        *,
        unit_id: str,
        target_path: str | None = None,
        case_id: str | None = None,
        mode: str = "both",
        engine: str = "auto",
        offset: int = 0,
        limit: int = 120,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            kind = case.target.target_kind
            eng = (engine or "auto").strip().lower()
            clean_mode = (mode or "both").strip().lower()

            if eng == "jadx" or (eng == "auto" and kind == TargetKind.ANDROID_APK):
                ev = self.apk_analyzer.inspect_unit(case, unit_id=unit_id, mode=clean_mode)
            elif eng in ("ilspy", "ilspycmd") or (eng == "auto" and kind == TargetKind.DOTNET):
                ev = self.dotnet_analyzer.inspect_unit(case, unit_id=unit_id, mode=clean_mode, engine=eng)
            elif eng == "auto" and kind == TargetKind.SCRIPT:
                ev = self.script_analyzer.inspect_unit(case, unit_id=unit_id, mode=clean_mode)
            elif eng == "auto" and kind == TargetKind.ARCHIVE:
                ev = self.archive_analyzer.inspect_unit(case, unit_id=unit_id, mode=clean_mode)
            else:
                ev = self.native_analyzer.inspect_unit(case, unit_id=unit_id, mode=clean_mode, engine=eng)

            # Pick the most useful primary facet to return inline as page
            pseudo_count = len(ev.facets.get("pseudocode_lines") or [])
            disasm_count = len(ev.facets.get("disasm_lines") or [])
            xrefs_in_count = len(ev.facets.get("xrefs_in") or [])
            if clean_mode == "disasm":
                primary_facet = "disasm_lines" if disasm_count > 0 else "pseudocode_lines"
            elif clean_mode == "xrefs":
                primary_facet = "xrefs_in" if xrefs_in_count > 0 else "xrefs_out"
            else:
                primary_facet = "pseudocode_lines" if pseudo_count > 0 else "disasm_lines"

            page = paginate_facet(
                ev,
                facet=primary_facet,
                offset=offset,
                limit=limit,
                max_limit=self.config.max_page_limit,
            )
            summary = dict(ev.summary)
            summary["provenance"] = ev.provenance.model_dump(mode="json")
            summary["selected_facet"] = primary_facet
            # B2: overlay persistent annotations (names/comments/tags) on the inspected unit and its lines
            ann_data = self.annotations.load(ev.case_id)
            lab = self.annotations.label_for(ann_data, summary.get("address") or unit_id) if (
                summary.get("address") or str(unit_id).startswith(("0x", "fcn.", "FUN_", "sub_"))
            ) else None
            if lab:
                summary["annotations"] = lab
                if lab.get("annotated_name"):
                    summary["display_name"] = f"{lab['annotated_name']} @{summary.get('address') or unit_id}"
            if page.items:
                page.items = self._decorate_text_lines(ev.case_id, page.items)
                # D4: annotate calls to known Win32/NT APIs from the embedded KB (reatlas/kb/winapi.yaml)
                try:
                    from reatlas.analyzers.winapi_kb import annotate_lines

                    page.items, api_notes = annotate_lines(page.items)
                    if api_notes:
                        summary["api_notes"] = api_notes[:12]
                except Exception:
                    pass
            return ToolEnvelope(
                ok=True,
                tool="inspect_code",
                case_id=ev.case_id,
                evidence_id=ev.evidence_id,
                completeness=ev.completeness,
                summary=summary,
                page=page,
                facets_available=ev.facet_index,
                limitations=list(ev.limitations),
                next_call=page.next_call,
            )

        return run_with_error_envelope(
            "inspect_code",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 11: analyze_apk
    # ------------------------------------------------------------------
    def analyze_apk(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        include_resources: bool = False,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.apk_analyzer.analyze(case, include_resources=include_resources)
            default_facet = "components" if ev.summary.get("components_count", 0) > 0 else "classes"
            return self._evidence_envelope(
                "analyze_apk",
                ev,
                default_facet=default_facet,
            )

        return run_with_error_envelope(
            "analyze_apk",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 12: analyze_dotnet
    # ------------------------------------------------------------------
    def analyze_dotnet(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        extract_resources: bool = False,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id,
                target_path=target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.dotnet_analyzer.analyze(case, extract_resources=extract_resources)
            return self._evidence_envelope(
                "analyze_dotnet",
                ev,
                default_facet="types",
            )

        return run_with_error_envelope(
            "analyze_dotnet",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 13: inspect_evidence
    # ------------------------------------------------------------------
    def inspect_evidence(
        self,
        *,
        evidence_id: str,
        case_id: str | None = None,
        facet: str | None = None,
        offset: int = 0,
        limit: int = 50,
        filter_query: str | None = None,
        regex: bool = False,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            clean_id = (evidence_id or "").strip()
            if not clean_id:
                raise ValueError("evidence_id is required (pass 'list' to enumerate retained evidence).")

            if clean_id.lower() == "list":
                records = self.evidence_store.list_evidence(case_id=case_id, limit=min(max(1, limit), 200))
                return ToolEnvelope(
                    ok=True,
                    tool="inspect_evidence",
                    case_id=case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary={
                        "total_retained": len(records),
                        "records": records,
                    },
                )

            evidence = self.evidence_store.get_evidence(clean_id, case_id=case_id)
            if evidence is None:
                recent = [r["evidence_id"] for r in self.evidence_store.list_evidence(case_id=case_id, limit=5)]
                hint = (
                    f"Available evidence_ids: {', '.join(recent)}"
                    if recent
                    else "No evidence records stored yet for this case."
                )
                return make_error_envelope(
                    "inspect_evidence",
                    code="NOT_FOUND",
                    message=f"Evidence '{clean_id}' was not found.",
                    recovery_hint=hint,
                    case_id=case_id,
                )

            page = paginate_facet(
                evidence,
                facet=facet,
                offset=offset,
                limit=limit,
                max_limit=self.config.max_page_limit,
                filter_query=filter_query,
                regex=regex,
                max_regex_length=self.config.max_regex_length,
            )
            return ToolEnvelope(
                ok=True,
                tool="inspect_evidence",
                case_id=evidence.case_id,
                evidence_id=evidence.evidence_id,
                completeness=evidence.completeness,
                summary={
                    "tool_name": evidence.provenance.tool_name,
                    "engine": evidence.provenance.engine,
                    "selected_facet": page.facet,
                    "returned_items": page.returned_items,
                    "filtered_items": page.filtered_items,
                    "total_items": page.total_items,
                },
                page=page,
                facets_available=evidence.facet_index,
                limitations=list(evidence.limitations),
                next_call=page.next_call,
            )

        return run_with_error_envelope(
            "inspect_evidence",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 14: notebook_record
    # ------------------------------------------------------------------
    def notebook_record(
        self,
        *,
        case_id: str,
        action: str,
        finding: dict[str, Any] | None = None,
        note: str | None = None,
        report_format: str = "markdown",
        output_path: str | None = None,
        rule_name: str | None = None,
        benign_corpus: list[str] | None = None,
        include_default_benign: bool = True,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            act, norm_finding, normalized_fields = normalize_notebook_request(action, finding)
            case = self.case_store.resolve_case(case_id=case_id, auto_create=False)

            def _attach_norm(summary_dict: dict[str, Any]) -> dict[str, Any]:
                if normalized_fields:
                    summary_dict["normalized_fields"] = normalized_fields
                return summary_dict

            if act == "add_finding":
                if not norm_finding or not isinstance(norm_finding, dict):
                    raise ValueError(
                        "action='add_finding' requires a 'finding' dictionary with non-empty 'title' and 'detail'."
                    )
                title_val = str(norm_finding.get("title") or "").strip()
                detail_val = str(norm_finding.get("detail") or "").strip()
                if not title_val:
                    raise ValueError("Finding 'title' is required and cannot be empty for action='add_finding'.")
                if not detail_val:
                    raise ValueError(
                        "Finding 'detail' (or alias 'description'/'text'/'body'/'summary') is required and cannot be empty."
                    )
                created = self.notebook.add_finding(
                    case.case_id,
                    epistemic_kind=norm_finding.get("epistemic_kind", ""),
                    category=str(norm_finding.get("category", "general")),
                    title=title_val,
                    detail=detail_val,
                    confidence=float(norm_finding.get("confidence", 0.7)),
                    severity=norm_finding.get("severity", "info"),
                    status=norm_finding.get("status", "open"),
                    evidence_ids=list(norm_finding.get("evidence_ids") or []),
                    locations=list(norm_finding.get("locations") or []),
                    mitre_attack=list(norm_finding.get("mitre_attack") or []),
                    verify_evidence_exists=True,
                )
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm({"action": "add_finding", "finding": created.model_dump(mode="json")}),
                )

            if act == "update_finding":
                if not norm_finding or not isinstance(norm_finding, dict) or not norm_finding.get("finding_id"):
                    raise ValueError("action='update_finding' requires finding={'finding_id': 'fnd_XXX', ...}.")
                if "detail" in norm_finding and norm_finding["detail"] is not None and not str(norm_finding["detail"]).strip():
                    raise ValueError("Updated Finding 'detail' cannot be empty.")
                fid = str(norm_finding["finding_id"])
                updated = self.notebook.update_finding(
                    case.case_id,
                    fid,
                    status=norm_finding.get("status"),
                    confidence=norm_finding.get("confidence"),
                    severity=norm_finding.get("severity"),
                    detail=norm_finding.get("detail"),
                    evidence_ids=norm_finding.get("evidence_ids"),
                    locations=norm_finding.get("locations"),
                    mitre_attack=norm_finding.get("mitre_attack"),
                    superseded_by=norm_finding.get("superseded_by"),
                    verify_evidence_exists=True,
                )
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm({"action": "update_finding", "finding": updated.model_dump(mode="json")}),
                )

            if act == "list_findings":
                filters = norm_finding or {}
                items = self.notebook.list_findings(
                    case.case_id,
                    epistemic_kind=filters.get("epistemic_kind"),
                    category=filters.get("category"),
                    status=filters.get("status"),
                )
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm(
                        {
                            "action": "list_findings",
                            "total_findings": len(items),
                            "findings": [f.model_dump(mode="json") for f in items],
                        }
                    ),
                )

            if act == "add_note":
                text = (
                    note
                    or (
                        (
                            finding.get("text")
                            or finding.get("note")
                            or finding.get("detail")
                            or finding.get("description")
                        )
                        if isinstance(finding, dict)
                        else None
                    )
                    or ""
                )
                phase = finding.get("phase") if isinstance(finding, dict) else None
                created_note = self.notebook.add_note(case.case_id, text, phase=phase)
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm({"action": "add_note", "note": created_note}),
                )

            if act == "add_question":
                question = (
                    note
                    or ((finding.get("question") or finding.get("text")) if isinstance(finding, dict) else None)
                    or ""
                )
                questions = self.notebook.add_question(case.case_id, question)
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm({"action": "add_question", "open_questions": questions}),
                )

            if act == "render_report":
                fmt = (report_format or "markdown").strip().lower()
                if fmt not in ("markdown", "json", "html"):
                    raise ValueError("report_format must be 'markdown', 'json', or 'html'.")

                if fmt == "html":
                    # Anti-overflow rule: persist full offline HTML atomically on disk and return ONLY path + KPIs
                    html_meta = self.notebook.render_report(
                        case.case_id,
                        report_format="html",
                        output_path=output_path,
                    )
                    assert isinstance(html_meta, dict)
                    return ToolEnvelope(
                        ok=True,
                        tool="notebook_record",
                        case_id=case.case_id,
                        completeness=CompletenessStatus.COMPLETE,
                        summary=_attach_norm(
                            {
                                "action": "render_report",
                                "format": "html",
                                "report_path": html_meta["report_path"],
                                "notebook_html_path": html_meta["notebook_html_path"],
                                "size_bytes": html_meta["size_bytes"],
                                "kpis": html_meta["kpis"],
                            }
                        ),
                    )

                rendered = self.notebook.render_report(
                    case.case_id,
                    report_format=fmt,  # type: ignore[arg-type]
                    output_path=output_path,
                )

                # Also retain rendered report as Evidence so huge reports remain safely pageable
                ev_id = self.evidence_store.generate_evidence_id("notebook_report", case.target.sha256, seed=fmt)
                facets = {"report_lines": rendered} if isinstance(rendered, str) else {"report": rendered}
                ev = Evidence(
                    evidence_id=ev_id,
                    case_id=case.case_id,
                    target_sha256=case.target.sha256,
                    completeness=CompletenessStatus.COMPLETE,
                    provenance=Provenance(tool_name="notebook_record", engine="investigation_notebook"),
                    summary={"format": fmt, "notebook_md_path": str(self.notebook.notebook_md_path(case.case_id))},
                    facets=facets,
                    facet_index=build_facet_index(facets),
                )
                self.evidence_store.save_evidence(ev)
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    evidence_id=ev.evidence_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm(
                        {
                            "action": "render_report",
                            "format": fmt,
                            "notebook_md_path": str(self.notebook.notebook_md_path(case.case_id)),
                            "report": rendered,
                        }
                    ),
                    facets_available=ev.facet_index,
                )

            if act == "generate_yara":
                self.case_store.verify_case_target_exists(case)
                # Ensure baseline triage + fast static strings exist so rule synthesis has evidence anchors
                existing_tools = {
                    str(r.get("tool_name") or "")
                    for r in self.evidence_store.list_evidence(case_id=case.case_id, limit=200)
                }
                if "triage_binary" not in existing_tools:
                    self.triage_analyzer.analyze(case)
                    case = self.case_store.get_case(case.case_id) or case
                if "extract_strings_iocs" not in existing_tools:
                    self.strings_analyzer.analyze(case, use_floss=False, min_length=4, timeout_sec=60)

                opts = finding if isinstance(finding, dict) else {}
                eff_rule_name = rule_name or opts.get("rule_name") or (note.strip() if note and note.strip() else None)
                eff_benign: list[str] | None = benign_corpus
                if eff_benign is None and opts.get("benign_corpus"):
                    raw_bc = opts["benign_corpus"]
                    eff_benign = [str(raw_bc)] if isinstance(raw_bc, str) else [str(x) for x in raw_bc]
                eff_include_default = bool(opts.get("include_default_benign", include_default_benign))
                eff_output = output_path or opts.get("output_path")

                gen_result = dict(
                    self.yara_generator.generate(
                        case,
                        rule_name=eff_rule_name,
                        output_path=eff_output,
                        benign_corpus=eff_benign,
                        include_default_benign=eff_include_default,
                    )
                )
                return ToolEnvelope(
                    ok=True,
                    tool="notebook_record",
                    case_id=case.case_id,
                    completeness=CompletenessStatus.COMPLETE,
                    summary=_attach_norm(gen_result),
                )

            raise ValueError(
                f"Unsupported notebook_record action '{action}'. "
                "Valid actions: add_finding (alias: add/create), update_finding (alias: update), "
                "list_findings (alias: list), add_note, add_question, render_report (alias: report), "
                "generate_yara (alias: yara)."
            )

        return run_with_error_envelope(
            "notebook_record",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # CLI-only Helpers (Zero-Bloat: NOT registered as extra MCP tools)
    # ------------------------------------------------------------------
    def generate_yara_rule(
        self,
        case_id_or_path: str,
        *,
        rule_name: str | None = None,
        output_path: str | None = None,
        benign_dir: str | None = None,
        include_default_benign: bool = True,
    ) -> ToolEnvelope:
        """Resolve a Case ID or target file path and synthesize + validate a defensive YARA rule."""
        raw = (case_id_or_path or "").strip()
        if not raw:
            return make_error_envelope(
                "yara_gen",
                code="VALIDATION_ERROR",
                message="A case_id or target file path is required.",
            )

        case = None
        if "/" not in raw and "\\" not in raw and ":" not in raw:
            try:
                case = self.case_store.get_case(raw)
            except Exception:
                case = None
        if case is None:
            try:
                case, _ = self.case_store.open_or_create_case(raw)
            except Exception as exc:
                return make_error_envelope(
                    "yara_gen",
                    code="NOT_FOUND",
                    message=f"Could not resolve '{raw}' as an existing case_id or readable file: {exc}",
                )

        benign_corpus = [benign_dir] if benign_dir else None
        return self.notebook_record(
            case_id=case.case_id,
            action="generate_yara",
            rule_name=rule_name,
            output_path=output_path,
            benign_corpus=benign_corpus,
            include_default_benign=include_default_benign,
        )

    # ------------------------------------------------------------------
    # Tool 15: hunt_directory (Block 12 — defensive folder sweep)
    # ------------------------------------------------------------------
    def hunt_directory(
        self,
        *,
        root_path: str | None = None,
        recursive: bool = True,
        max_files: int = 2000,
        max_file_mb: float = 200.0,
        include_globs: list[str] | str | None = None,
        exclude_globs: list[str] | str | None = None,
        rules: str = "builtin",
        case_id: str | None = None,
        include_recycle_bin: bool = False,
        offset: int = 0,
        limit: int = 50,
        options: dict[str, Any] | None = None,
        **extra_kwargs: Any,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            raw: dict[str, Any] = {
                "root_path": root_path,
                "recursive": recursive,
                "max_files": max_files,
                "max_file_mb": max_file_mb,
                "include_globs": include_globs,
                "exclude_globs": exclude_globs,
                "rules": rules,
                "case_id": case_id,
                "include_recycle_bin": include_recycle_bin,
                "offset": offset,
                "limit": limit,
            }
            if options:
                if not isinstance(options, dict):
                    raise ValueError("'options' must be a JSON object / dictionary.")
                raw.update(options)
            raw.update(extra_kwargs)

            req, normalized_fields = parse_hunt_request(raw)
            ev = self.directory_hunter.hunt(
                root_path=req.root_path,
                recursive=req.recursive,
                max_files=req.max_files,
                max_file_mb=req.max_file_mb,
                include_globs=req.include_globs,
                exclude_globs=req.exclude_globs,
                rules=req.rules,
                case_id=req.case_id,
                include_recycle_bin=req.include_recycle_bin,
            )
            page = paginate_facet(
                ev,
                facet="ranked",
                offset=req.offset,
                limit=req.limit,
                max_limit=self.config.max_page_limit,
            )
            summary = dict(ev.summary)
            summary["provenance"] = ev.provenance.model_dump(mode="json")
            if normalized_fields:
                summary["normalized_fields"] = normalized_fields

            ranked_items = list(ev.facets.get("ranked") or [])
            top_next: NextCallHint | None = page.next_call
            if top_next is None and ranked_items:
                top_next = NextCallHint(
                    tool="triage_binary",
                    arguments={"target_path": str(ranked_items[0]["path"])},
                )

            return ToolEnvelope(
                ok=True,
                tool="hunt_directory",
                case_id=ev.case_id if ev.case_id != "standalone" else None,
                evidence_id=ev.evidence_id,
                completeness=ev.completeness,
                summary=summary,
                page=page,
                facets_available=ev.facet_index,
                limitations=list(ev.limitations),
                next_call=top_next,
            )

        return run_with_error_envelope(
            "hunt_directory",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 16: extract_embedded (Block 12 — static bounded payload extraction)
    # ------------------------------------------------------------------
    def extract_embedded(
        self,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
        extractors: list[str] | str | None = None,
        max_items: int = 64,
        max_total_mb: float = 128.0,
        attach_children: bool = True,
        offset: int = 0,
        limit: int = 50,
        options: dict[str, Any] | None = None,
        **extra_kwargs: Any,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            raw: dict[str, Any] = {
                "target_path": target_path,
                "case_id": case_id,
                "extractors": extractors,
                "max_items": max_items,
                "max_total_mb": max_total_mb,
                "attach_children": attach_children,
                "offset": offset,
                "limit": limit,
            }
            if options:
                if not isinstance(options, dict):
                    raise ValueError("'options' must be a JSON object / dictionary.")
                raw.update(options)
            raw.update(extra_kwargs)

            req, normalized_fields = parse_extract_request(raw)
            case = self.case_store.resolve_case(
                case_id=req.case_id,
                target_path=req.target_path,
                auto_create=True,
                require_target_exists=True,
            )
            ev = self.embedded_extractor.extract(
                case,
                extractors=req.extractors,
                max_items=req.max_items,
                max_total_mb=req.max_total_mb,
                attach_children=req.attach_children,
                source_path=req.source_path,
            )
            page = paginate_facet(
                ev,
                facet="extracted_items",
                offset=req.offset,
                limit=req.limit,
                max_limit=self.config.max_page_limit,
            )
            summary = dict(ev.summary)
            summary["provenance"] = ev.provenance.model_dump(mode="json")
            if normalized_fields:
                summary["normalized_fields"] = normalized_fields

            extracted_list = list(ev.facets.get("extracted_items") or [])
            next_hint: NextCallHint | None = page.next_call
            if next_hint is None and extracted_list:
                first_child = extracted_list[0].get("child_case_id")
                if first_child:
                    next_hint = NextCallHint(
                        tool="triage_binary",
                        arguments={"case_id": str(first_child)},
                    )
                else:
                    next_hint = NextCallHint(
                        tool="triage_binary",
                        arguments={"target_path": str(extracted_list[0]["saved_path"])},
                    )

            return ToolEnvelope(
                ok=True,
                tool="extract_embedded",
                case_id=ev.case_id,
                evidence_id=ev.evidence_id,
                completeness=ev.completeness,
                summary=summary,
                page=page,
                facets_available=ev.facet_index,
                limitations=list(ev.limitations),
                next_call=next_hint,
            )

        return run_with_error_envelope(
            "extract_embedded",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 17: reputation_lookup (Block 12 — local-first, opt-in hash-only)
    # ------------------------------------------------------------------
    def reputation_lookup(
        self,
        *,
        case_id: str | None = None,
        target_path: str | None = None,
        sha256: str | None = None,
        online: bool = True,
        refresh: bool = False,
        options: dict[str, Any] | None = None,
        **extra_kwargs: Any,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            raw: dict[str, Any] = {
                "case_id": case_id,
                "target_path": target_path,
                "sha256": sha256,
                "online": online,
                "refresh": refresh,
            }
            if options:
                if not isinstance(options, dict):
                    raise ValueError("'options' must be a JSON object / dictionary.")
                raw.update(options)
            raw.update(extra_kwargs)

            req, normalized_fields = parse_reputation_request(raw)
            case = None
            if req.case_id:
                case = self.case_store.resolve_case(case_id=req.case_id, auto_create=False)
            elif req.target_path:
                case = self.case_store.resolve_case(target_path=req.target_path, auto_create=True, require_target_exists=True)

            ev = self.reputation_analyzer.lookup(
                case=case,
                target_path=req.target_path,
                sha256=req.sha256,
                online=req.online,
                refresh=req.refresh,
            )
            extra_sum = {"normalized_fields": normalized_fields} if normalized_fields else None
            env = self._evidence_envelope(
                "reputation_lookup",
                ev,
                default_facet="sources",
                extra_summary=extra_sum,
            )
            if ev.case_id == "standalone":
                env.case_id = None
            elif env.next_call is None and ev.summary.get("suggested_observation"):
                env.next_call = NextCallHint(
                    tool="notebook_record",
                    arguments={
                        "case_id": ev.case_id,
                        "action": "add_finding",
                        "finding": ev.summary["suggested_observation"],
                    },
                )
            return env

        return run_with_error_envelope(
            "reputation_lookup",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Tool 18: diff_binaries (Block 12 — promoted from CLI to MCP with Evidence facets)
    # ------------------------------------------------------------------
    def diff_binaries(
        self,
        path_a: str | None = None,
        path_b: str | None = None,
        *,
        output_format: str = "table",
        output_path: str | None = None,
        skip_capa: bool = False,
        use_floss: bool = False,
        include_full_diff: bool = True,
        options: dict[str, Any] | None = None,
        **extra_kwargs: Any,
    ) -> ToolEnvelope:
        """Run structural & behavioral diff between two artifacts, persist Evidence facets, and optionally export."""
        def _op() -> ToolEnvelope:
            raw: dict[str, Any] = {
                "target_a": path_a,
                "target_b": path_b,
                "output_format": output_format,
                "output_path": output_path,
                "skip_capa": skip_capa,
                "use_floss": use_floss,
            }
            if options:
                if not isinstance(options, dict):
                    raise ValueError("'options' must be a JSON object / dictionary.")
                raw.update(options)
            raw.update(extra_kwargs)

            req, normalized_fields = parse_diff_request(raw)
            fmt = (req.output_format or "table").strip().lower()
            if fmt not in ("table", "markdown", "json", "html"):
                raise ValueError(f"Unsupported diff format '{req.output_format}'. Valid: table, markdown, json, html.")

            def _resolve_ref(ref: str) -> str:
                r = ref.strip()
                cid = r[5:].strip() if r.lower().startswith("case:") else (r if r.startswith("case_") and not Path(r).exists() else None)
                if cid:
                    c = self.case_store.get_case(cid)
                    if c is None:
                        raise ValueError(f"Case '{cid}' referenced in diff_binaries was not found.")
                    return str(c.canonical_target_path)
                return r

            diff_data = self.binary_diff.diff(
                _resolve_ref(req.target_a),
                _resolve_ref(req.target_b),
                skip_capa=req.skip_capa,
                use_floss=req.use_floss,
                mode=req.mode,
            )
            saved_path: str | None = None
            saved_size: int | None = None
            markdown_text: str | None = None

            if fmt == "html":
                html_doc = render_diff_html(diff_data)
                if req.output_path and req.output_path.strip():
                    dest = Path(req.output_path).expanduser().resolve()
                else:
                    sha_a = diff_data["metadata"]["target_a"]["sha256"][:8]
                    sha_b = diff_data["metadata"]["target_b"]["sha256"][:8]
                    dest = self.config.home_dir / "diffs" / f"diff_{sha_a}_vs_{sha_b}.html"
                atomic_write_text(dest, html_doc)
                saved_path = str(dest)
                saved_size = len(html_doc.encode("utf-8"))
            elif fmt == "markdown":
                markdown_text = render_diff_markdown(diff_data)
                if req.output_path and req.output_path.strip():
                    dest = Path(req.output_path).expanduser().resolve()
                    atomic_write_text(dest, markdown_text)
                    saved_path = str(dest)
                    saved_size = len(markdown_text.encode("utf-8"))
            elif fmt == "json" and req.output_path and req.output_path.strip():
                dest = Path(req.output_path).expanduser().resolve()
                atomic_write_json(dest, diff_data)
                saved_path = str(dest)
                saved_size = dest.stat().st_size if dest.is_file() else 0

            # Persist Evidence with added / removed / changed facets under Case A
            case_a_id = str(diff_data["metadata"]["target_a"]["case_id"])
            sha_a = str(diff_data["metadata"]["target_a"]["sha256"])
            sha_b = str(diff_data["metadata"]["target_b"]["sha256"])
            facets = build_diff_facets(diff_data)
            ev_id = self.evidence_store.generate_evidence_id("diff_binaries", sha_a, seed=sha_b[:10])
            compact_summary: dict[str, Any] = {
                "format": fmt,
                "output_path": saved_path,
                "output_size_bytes": saved_size,
                "similarity_score": diff_data["similarity"]["overall_pct"],
                "verdict": diff_data["similarity"]["verdict"],
                "similarity_breakdown_pct": diff_data["similarity"]["breakdown_pct"],
                "identical_sha256": diff_data["metadata"]["identical_sha256"],
                "imphash_match": diff_data["metadata"].get("imphash_match", False),
                "target_a": {
                    "filename": diff_data["metadata"]["target_a"]["filename"],
                    "case_id": case_a_id,
                    "sha256": sha_a,
                    "imphash": diff_data["metadata"]["target_a"].get("imphash"),
                    "protector": diff_data["metadata"]["target_a"].get("detected_protector"),
                },
                "target_b": {
                    "filename": diff_data["metadata"]["target_b"]["filename"],
                    "case_id": diff_data["metadata"]["target_b"]["case_id"],
                    "sha256": sha_b,
                    "imphash": diff_data["metadata"]["target_b"].get("imphash"),
                    "protector": diff_data["metadata"]["target_b"].get("detected_protector"),
                },
                "kpis": diff_data["kpis"],
                "added_count": len(facets["added"]),
                "removed_count": len(facets["removed"]),
                "changed_count": len(facets["changed"]),
                "function_hash_similarity_pct": (diff_data.get("function_hashes_delta") or {}).get("similarity_pct"),
                "mode": req.mode,
                # query echo for lead matching (R16 follows `unpack_delta`)
                "query": {"mode": req.mode, "target_b": req.target_b, "sha256_a": sha_a, "sha256_b": sha_b},
            }
            if diff_data.get("unpack_delta"):
                ud = diff_data["unpack_delta"]
                compact_summary["unpack_delta"] = {
                    "counts": ud["counts"],
                    "revealed_sections": ud["revealed_sections"][:10],
                    "revealed_imports_sample": [
                        f"{i.get('library') or i.get('dll') or ''}!{i.get('name') or i.get('function') or ''}"
                        for i in ud["revealed_imports"][:15]
                    ],
                    "revealed_iocs_sample": [f"{i.get('type')}:{i.get('value')}" for i in ud["revealed_iocs"][:10]],
                    "revealed_strings_sample": [r["string"] for r in ud["revealed_strings"][:10]],
                    "sentence": (
                        f"Dump revelou {ud['counts']['sections']} seções com conteúdo, {ud['counts']['functions']} funções novas "
                        f"({ud['counts']['functions_a']} → {ud['counts']['functions_b']}), {ud['counts']['imports']} imports, "
                        f"{ud['counts']['strings']} strings legíveis e {ud['counts']['iocs']} IOCs ausentes no original."
                    ),
                }
            if normalized_fields:
                compact_summary["normalized_fields"] = normalized_fields

            ev = Evidence(
                evidence_id=ev_id,
                case_id=case_a_id,
                target_sha256=sha_a,
                completeness=CompletenessStatus.COMPLETE,
                provenance=Provenance(
                    tool_name="diff_binaries",
                    engine="reatlas_binary_diff",
                    fallback_used=False,
                    duration_ms=int(diff_data.get("duration_ms") or 0),
                ),
                summary=compact_summary,
                facets=facets,
                facet_index=build_facet_index(facets),
            )
            self.evidence_store.save_evidence(ev)

            out_summary = dict(compact_summary)
            if include_full_diff:
                out_summary["diff"] = diff_data
                if markdown_text is not None:
                    out_summary["markdown"] = markdown_text

            next_facet = "added" if facets["added"] else ("changed" if facets["changed"] else "removed")
            next_hint = (
                NextCallHint(
                    tool="inspect_evidence",
                    arguments={"evidence_id": ev.evidence_id, "case_id": case_a_id, "facet": next_facet, "offset": 0, "limit": 50},
                )
                if (facets["added"] or facets["removed"] or facets["changed"])
                else None
            )
            return ToolEnvelope(
                ok=True,
                tool="diff_binaries",
                case_id=case_a_id,
                evidence_id=ev.evidence_id,
                completeness=CompletenessStatus.COMPLETE,
                summary=out_summary,
                facets_available=ev.facet_index,
                next_call=next_hint,
            )

        if include_full_diff:
            # CLI / legacy direct call: allow full diff dict without 8 KB MCP summary compaction
            try:
                return _op()
            except ValueError as exc:
                return make_error_envelope("diff_binaries", code="VALIDATION_ERROR", message=str(exc))
            except Exception as exc:
                return make_error_envelope("diff_binaries", code="DIFF_ERROR", message=f"{type(exc).__name__}: {exc}")

        return run_with_error_envelope(
            "diff_binaries",
            _op,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )


    # ------------------------------------------------------------------
    # Tool 19: code_workbench (Block 13, B1/B2)
    # ------------------------------------------------------------------
    def code_workbench(
        self,
        *,
        action: str,
        case_id: str | None = None,
        target_path: str | None = None,
        target: str | None = None,
        source: str | None = None,
        pattern: str | None = None,
        address: str | None = None,
        offset: str | int | None = None,
        size: int | None = None,
        depth: int | None = None,
        direction: str | None = None,
        name: str | None = None,
        text: str | None = None,
        tags: list[str] | str | None = None,
        kind: str | None = None,
        format: str | None = None,
        filter: str | None = None,
        in_loop: bool = False,
        evidence_id: str | None = None,
        force: bool = False,
        args: list[Any] | Any | None = None,
        convention: str | None = None,
        max_instructions: int | None = None,
        timeout_ms: int | None = None,
        page_offset: int = 0,
        limit: int = 50,
    ) -> ToolEnvelope:
        def _op() -> ToolEnvelope:
            case = self.case_store.resolve_case(
                case_id=case_id, target_path=target_path, auto_create=True, require_target_exists=True
            )
            if case.target.target_kind not in (TargetKind.NATIVE_PE, TargetKind.NATIVE_ELF, TargetKind.NATIVE_MACHO, TargetKind.DOTNET):
                raise ValueError(
                    f"code_workbench supports native PE/ELF/Mach-O targets; this case is '{case.target.target_kind.value}'. "
                    "Use inspect_code/analyze_apk/analyze_dotnet for managed targets."
                )
            params = {
                "target": target, "source": source, "pattern": pattern, "address": address, "offset": offset,
                "size": size, "depth": depth, "direction": direction, "name": name, "text": text, "tags": tags,
                "kind": kind, "format": format, "filter": filter, "in_loop": in_loop, "evidence_id": evidence_id,
                "force": force, "args": args, "convention": convention, "max_instructions": max_instructions,
                "timeout_ms": timeout_ms,
            }
            res = self.workbench.run(case, action=action, params={k: v for k, v in params.items() if v not in (None, "")})
            if action in ("rename", "comment", "tag", "bookmark"):
                try:
                    self.kb.refresh_annotations(case)
                except Exception:
                    pass
            if isinstance(res, dict):
                items = res.pop("items", None)
                lims = list(res.pop("limitations", []) or [])
                summary = dict(res)
                if items is not None:
                    summary["items"] = items[page_offset : page_offset + max(1, min(limit, 200))]
                    summary["has_more"] = len(items) > page_offset + limit
                return ToolEnvelope(ok=True, tool="code_workbench", case_id=case.case_id,
                                    completeness=CompletenessStatus.COMPLETE, summary=summary, limitations=lims)
            ev = res
            primary = next((f for f in ("results", "paths", "edges", "hexdump", "resolution", "api_calls") if f in ev.facets), None)
            page = None
            if primary and ev.facets.get(primary):
                page = paginate_facet(ev, facet=primary, offset=page_offset, limit=limit, max_limit=self.config.max_page_limit)
            summary = dict(ev.summary)
            summary["provenance"] = ev.provenance.model_dump(mode="json")
            # D4: API knowledge for the queried import / referenced imports
            try:
                from reatlas.analyzers import winapi_kb

                notes: dict[str, Any] = {}
                tgt = str((summary.get("query") or {}).get("target") or "")
                e = winapi_kb.lookup(tgt) if tgt else None
                if e is not None:
                    summary["api_info"] = winapi_kb.compact(e, winapi_kb.normalize_api(tgt))
                for row in (ev.facets.get(primary) or [])[:400] if primary else []:
                    if not isinstance(row, dict):
                        continue
                    vals = [row.get(k) for k in ("name", "dst_name", "target_name", "ref_name", "to")]
                    for k in ("callee", "caller", "target", "ref"):
                        if isinstance(row.get(k), dict):
                            vals.append(row[k].get("name"))
                    for v in vals:
                        if isinstance(v, str) and ("!" in v or "imp." in v or ".dll_" in v):
                            ent = winapi_kb.lookup(v)
                            if ent is not None and ent["name"] not in notes:
                                notes[ent["name"]] = winapi_kb.compact(ent, winapi_kb.normalize_api(v))
                if notes:
                    summary["api_notes"] = list(notes.values())[:12]
            except Exception:
                pass
            return ToolEnvelope(
                ok=True, tool="code_workbench", case_id=ev.case_id, evidence_id=ev.evidence_id,
                completeness=ev.completeness, summary=summary, page=page, facets_available=ev.facet_index,
                limitations=list(ev.limitations), next_call=page.next_call if page else None,
            )

        return run_with_error_envelope(
            "code_workbench",
            _op,
            case_id=case_id,
            soft_limit_chars=self.config.soft_limit_chars,
            hard_limit_bytes=self.config.hard_limit_bytes,
            postprocess=self._postprocess,
        )

    # ------------------------------------------------------------------
    # Annotation overlay helpers (B2)
    # ------------------------------------------------------------------
    def _decorate_text_lines(self, case_id: str, items: list[Any]) -> list[Any]:
        data = self.annotations.load(case_id)
        if not data["names"]:
            return items
        import re as _re

        def _sub(m: Any) -> str:
            try:
                addr = hex(int(m.group(2), 16))
            except ValueError:
                return m.group(0)
            rec = data["names"].get(addr)
            return f"{rec['name']}@{addr}" if rec else m.group(0)

        rx = _re.compile(r"\b(fcn\.|FUN_|sub_|fcn_)([0-9a-fA-F]{6,16})\b")
        out = []
        for it in items:
            if isinstance(it, str):
                out.append(rx.sub(_sub, it))
            elif isinstance(it, dict):
                out.append({k: (rx.sub(_sub, v) if isinstance(v, str) else v) for k, v in it.items()})
            else:
                out.append(it)
        return out


def register_tools(server: Any, services: ReAtlasServices) -> list[str]:
    """Register the closed catalog of 19 MCP tools on the MCPServer/FastMCP instance (`ARCHITECTURE.md` §4)."""

    @server.tool(
        name="capabilities_status",
        description=(
            "Probe available Python RE libraries, external engines (diec, ghidra+jdk25, radare2, "
            "jadx, ilspycmd, capa+rules+sigs, floss), and active fallback chains."
        ),
    )
    def capabilities_status(refresh: bool = False) -> dict[str, Any]:
        return services.capabilities_status(refresh=refresh).model_dump(mode="json")

    @server.tool(
        name="case_manage",
        description=(
            "Manage a persistent ReAtlas Case on disk. Actions: 'open' (reuses existing Case by SHA-256 and "
            "auto-rebinds target_path if the file moved), 'create', 'rebind' (re-link case_id to a moved "
            "target_path verifying SHA-256), 'attach_child' (link a derived unpacked_dump|embedded|dropped_static "
            "artifact to parent case_id inheriting notes), 'list', 'summary' (includes background_jobs and child_cases), "
            "'cancel_job' (terminate running background job_id + process tree), 'export' "
            "(export_format='json'|'markdown'|'html'|'stix'), 'leads' (ranked deterministic next steps with a ready "
            "suggested_call; sub_action list|dismiss|reopen + lead_id; following a suggested_call marks it explored), "
            "'graph' (case knowledge graph; sub_action stats|neighbors(node)|path(node,node_b)), or 'similar' "
            "(local cross-case KB: TLSH/ssdeep/imphash/function-hash matches). 'open' with case_id+target_path uses the "
            "path for that call only (identity is kept; rebind happens only with action='rebind' or if the original vanished). "
            "'summary' includes a coverage frontier (% author functions inspected/annotated, sensitive xrefs explored, open leads)."
        ),
    )
    def case_manage(
        action: str,
        target_path: str | None = None,
        case_id: str | None = None,
        name: str | None = None,
        export_format: str = "json",
        relation: str = "embedded",
        job_id: str | None = None,
        sub_action: str | None = None,
        node: str | None = None,
        node_b: str | None = None,
        lead_id: str | None = None,
        lead_status: str | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> dict[str, Any]:
        return services.case_manage(
            action=action,
            target_path=target_path,
            case_id=case_id,
            name=name,
            export_format=export_format,
            relation=relation,
            job_id=job_id,
            sub_action=sub_action,
            node=node,
            node_b=node_b,
            lead_id=lead_id,
            lead_status=lead_status,
            offset=offset,
            limit=limit,
        ).model_dump(mode="json")

    @server.tool(
        name="get_playbook",
        description=(
            "Retrieve a phased defensive analysis Playbook ('auto', 'native_pe_elf', "
            "'packed_or_vm_protected', 'dotnet_assembly', 'android_apk', 'obfuscated_script', "
            "'archive_or_extension', 'malware_triage_rapid'), optionally routed by case_id or filtered to a phase."
        ),
    )
    def get_playbook(
        target_type: str = "auto",
        case_id: str | None = None,
        phase: str | None = None,
    ) -> dict[str, Any]:
        return services.get_playbook(
            target_type=target_type,
            case_id=case_id,
            phase=phase,
        ).model_dump(mode="json")

    @server.tool(
        name="triage_binary",
        description=(
            "Run deep structural & forensic triage (LIEF -> pefile -> struct): hashes + imphash, format, arch, "
            "UTC compile timestamp + anomaly check, Windows RT_MANIFEST (UAC elevation), VS_VERSION_INFO, "
            "Authenticode signature, TLS callbacks, PDB/Rich header, resources, sections + entropy, imports/exports, mitigations."
        ),
    )
    def triage_binary(
        target_path: str | None = None,
        case_id: str | None = None,
        detail: str = "summary",
    ) -> dict[str, Any]:
        return services.triage_binary(
            target_path=target_path,
            case_id=case_id,
            detail=detail,
        ).model_dump(mode="json")

    @server.tool(
        name="detect_protections",
        description=(
            "Identify compilers, packers, obfuscators, and commercial VM protectors (VMProtect, Themida/WinLicense, "
            "Enigma, Obsidium, UPX, ConfuserEx, PyInstaller) combining DIE (`diec -d -u`), Capstone 64-byte Entry-Point "
            "VM stub disassembly (catches renamed sections!), TLS callbacks, entropy/W^X, and YARA packers."
        ),
    )
    def detect_protections(
        target_path: str | None = None,
        case_id: str | None = None,
        deep: bool = True,
    ) -> dict[str, Any]:
        return services.detect_protections(
            target_path=target_path,
            case_id=case_id,
            deep=deep,
        ).model_dump(mode="json")

    @server.tool(
        name="scan_yara",
        description=(
            "Scan the target with ReAtlas's 55 zero-FP authorial YARA rules by category "
            "('all', 'packers', 'crypto', 'anti_analysis', 'capabilities', 'scripts') or a custom rule file."
        ),
    )
    def scan_yara(
        target_path: str | None = None,
        case_id: str | None = None,
        category: str = "all",
        custom_rule_path: str | None = None,
    ) -> dict[str, Any]:
        return services.scan_yara(
            target_path=target_path,
            case_id=case_id,
            category=category,
            custom_rule_path=custom_rule_path,
        ).model_dump(mode="json")

    @server.tool(
        name="analyze_capabilities",
        description=(
            "Map binary capabilities to MITRE ATT&CK and MBC using Mandiant capa (SHA-256 cached). "
            "Automatically uses <1s fast-path (YARA + import clusters + PE manifest/TLS) when target is >16 MB "
            "or is_packed_or_vm=True unless force=True."
        ),
    )
    def analyze_capabilities(
        target_path: str | None = None,
        case_id: str | None = None,
        rules_path: str | None = None,
        timeout_sec: int = 120,
        force: bool = False,
    ) -> dict[str, Any]:
        return services.analyze_capabilities(
            target_path=target_path,
            case_id=case_id,
            rules_path=rules_path,
            timeout_sec=timeout_sec,
            force=force,
        ).model_dump(mode="json")

    @server.tool(
        name="extract_strings_iocs",
        description=(
            "Extract static, stack, tight, and decoded strings (Mandiant FLOSS -> native UTF-8/UTF-16LE fallback) "
            "and classify structured IOCs (URLs, IPs, domains, emails, registry keys, file paths, commands)."
        ),
    )
    def extract_strings_iocs(
        target_path: str | None = None,
        case_id: str | None = None,
        use_floss: bool = True,
        min_length: int = 4,
        timeout_sec: int = 120,
    ) -> dict[str, Any]:
        return services.extract_strings_iocs(
            target_path=target_path,
            case_id=case_id,
            use_floss=use_floss,
            min_length=min_length,
            timeout_sec=timeout_sec,
        ).model_dump(mode="json")

    @server.tool(
        name="list_code_units",
        description=(
            "List and rank code units automatically by target kind: native functions (Radare2 -> Ghidra -> LIEF), "
            "Android DEX classes (JADX/DEX), .NET types (ILSpy/dnfile), passive decoded script layers, or "
            "extension/archive entries (.vsix/.zip/.whl/.crx ranked by security risk)."
        ),
    )
    def list_code_units(
        target_path: str | None = None,
        case_id: str | None = None,
        filter_query: str | None = None,
        sort_by: str = "relevance",
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        return services.list_code_units(
            target_path=target_path,
            case_id=case_id,
            filter_query=filter_query,
            sort_by=sort_by,
            offset=offset,
            limit=limit,
        ).model_dump(mode="json")

    @server.tool(
        name="inspect_code",
        description=(
            "Decompile/disassemble a single code unit on demand with pagination: native functions "
            "(Ghidra Headless with persisted SHA-256 `-noanalysis` project -> Radare2 -> Capstone), "
            "Android Java classes (JADX), .NET C#/IL types/methods (ILSpy -> dnfile/dncil), "
            "passive multi-layer script decoding, or in-memory archive/extension member inspection (zero execution)."
        ),
    )
    def inspect_code(
        unit_id: str,
        target_path: str | None = None,
        case_id: str | None = None,
        mode: str = "both",
        engine: str = "auto",
        offset: int = 0,
        limit: int = 120,
    ) -> dict[str, Any]:
        return services.inspect_code(
            unit_id=unit_id,
            target_path=target_path,
            case_id=case_id,
            mode=mode,
            engine=engine,
            offset=offset,
            limit=limit,
        ).model_dump(mode="json")

    @server.tool(
        name="analyze_apk",
        description=(
            "Analyze an Android APK/DEX package (JADX -> pure-Python zipfile/AXML/DEX fallback): "
            "manifest, dangerous permissions, exported components, native .so libraries, certificates, classes, and suspicious APIs."
        ),
    )
    def analyze_apk(
        target_path: str | None = None,
        case_id: str | None = None,
        include_resources: bool = False,
    ) -> dict[str, Any]:
        return services.analyze_apk(
            target_path=target_path,
            case_id=case_id,
            include_resources=include_resources,
        ).model_dump(mode="json")

    @server.tool(
        name="analyze_dotnet",
        description=(
            "Analyze a .NET/CLR assembly (ilspycmd + dnfile -> dnfile/dncil fallback): "
            "CLR metadata, assembly/PInvoke references, types, methods, embedded resources, and obfuscator signals."
        ),
    )
    def analyze_dotnet(
        target_path: str | None = None,
        case_id: str | None = None,
        extract_resources: bool = False,
    ) -> dict[str, Any]:
        return services.analyze_dotnet(
            target_path=target_path,
            case_id=case_id,
            extract_resources=extract_resources,
        ).model_dump(mode="json")

    @server.tool(
        name="inspect_evidence",
        description=(
            "Paginate and filter (substring or ReDoS-safe regex) any retained Evidence facet by "
            "evidence_id without re-running engines. Pass evidence_id='list' to list retained records."
        ),
    )
    def inspect_evidence(
        evidence_id: str,
        case_id: str | None = None,
        facet: str | None = None,
        offset: int = 0,
        limit: int = 50,
        filter_query: str | None = None,
        regex: bool = False,
    ) -> dict[str, Any]:
        return services.inspect_evidence(
            evidence_id=evidence_id,
            case_id=case_id,
            facet=facet,
            offset=offset,
            limit=limit,
            filter_query=filter_query,
            regex=regex,
        ).model_dump(mode="json")

    @server.tool(
        name="notebook_record",
        description=(
            "Manage the persistent Investigation Notebook for `case_id`. "
            "Exact `action` values: 'add_finding' (aliases: 'add'|'create'), 'update_finding' ('update'), "
            "'list_findings' ('list'), 'add_note', 'add_question', 'render_report' ('report'; "
            "report_format='markdown'|'json'|'html'), or 'generate_yara' ('yara'). "
            "Exact `finding` schema for add_finding: "
            '{"epistemic_kind": "observation|inference|unknown", "category": "packer|capability|ioc|anti_analysis|general", '
            '"title": "Non-empty title", "detail": "Non-empty technical narrative (aliases: description/text/body/summary)", '
            '"severity": "info|low|medium|high|critical", "confidence": 0.85, '
            '"evidence_ids": ["ev_..."], "locations": ["0x..."], "mitre_attack": ["T1027.002"]}. '
            "Note: observation/inference require >=1 valid evidence_id; unknown keys in `finding` return VALIDATION_ERROR."
        ),
    )
    def notebook_record(
        case_id: str,
        action: str,
        finding: dict[str, Any] | None = None,
        note: str | None = None,
        report_format: str = "markdown",
    ) -> dict[str, Any]:
        """Record findings, notes, open questions, offline HTML/MD/JSON reports, or anti-FP YARA rules.

        Args:
            case_id: Target Case ID (e.g. 'case_20261210_a1b2c3d4').
            action: One of 'add_finding', 'update_finding', 'list_findings', 'add_note',
                'add_question', 'render_report', or 'generate_yara'.
            finding: Dict matching `{"epistemic_kind": "observation|inference|unknown", "category": "...",
                "title": "...", "detail": "...", "severity": "info|low|medium|high|critical",
                "confidence": 0.85, "evidence_ids": ["ev_..."], "locations": [...], "mitre_attack": [...]}`.
            note: Text string when `action` is 'add_note' or 'add_question' (or rule_name for 'generate_yara').
            report_format: 'markdown', 'json', or 'html' (used with `action='render_report'`).
        """
        return services.notebook_record(
            case_id=case_id,
            action=action,
            finding=finding,
            note=note,
            report_format=report_format,
        ).model_dump(mode="json")

    @server.tool(
        name="hunt_directory",
        description=(
            "Defensively sweep a folder (static, zero execution) to rank suspicious files 0-100, match YARA rules "
            "(55 builtin + optional case:<case_id> or custom .yar), detect fast protections/Authenticode/entropy, "
            "and group hits by imphash & YARA family. Skips symlinks, junctions, and $Recycle.Bin by default; "
            "tolerates vanished files (AV quarantine) in `errors` facet. "
            "Fields: `root_path` (aliases via options: path/dir/directory/folder), `recursive` (default true), "
            "`max_files` (default 2000), `max_file_mb` (default 200), `include_globs`, `exclude_globs`, "
            "`rules` ('builtin'|'case:<case_id>'|'<path.yar>'), `case_id`, `include_recycle_bin`, `offset`, `limit`. "
            "Unknown keys in `options` return VALIDATION_ERROR. Facets: ranked, matches, errors, skipped, by_imphash, by_family."
        ),
    )
    def hunt_directory(
        root_path: str | None = None,
        recursive: bool = True,
        max_files: int = 2000,
        max_file_mb: float = 200.0,
        include_globs: list[str] | None = None,
        exclude_globs: list[str] | None = None,
        rules: str = "builtin",
        case_id: str | None = None,
        include_recycle_bin: bool = False,
        offset: int = 0,
        limit: int = 50,
        path: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if path is not None:
            extra["path"] = path
        return services.hunt_directory(
            root_path=root_path,
            recursive=recursive,
            max_files=max_files,
            max_file_mb=max_file_mb,
            include_globs=include_globs,
            exclude_globs=exclude_globs,
            rules=rules,
            case_id=case_id,
            include_recycle_bin=include_recycle_bin,
            offset=offset,
            limit=limit,
            options=options,
            **extra,
        ).model_dump(mode="json")

    @server.tool(
        name="extract_embedded",
        description=(
            "Statically extract embedded payloads or static unpacks without executing anything (Zip-Slip & anti-bomb guarded). "
            "Extractors: UPX (`upx -d` on copy if installed), PyInstaller (CArchive + PYZ, optional `pycdc`), "
            "Electron `app.asar` (pure Python), AutoIt (`AU3!EA06`), .NET ManifestResource & Costura.Fody, "
            "NSIS/Inno (`7z` if installed), and PE overlay / `RT_RCDATA` carving (PE/ZIP/7z/CAB). "
            "Saves read-only ASCII-safe artifacts under `<case_dir>/extracted/` and attaches each as a child Case. "
            "Fields: `target_path` (alias: `path`), `case_id`, `extractors` (list or 'auto'), `max_items` (<=128), "
            "`max_total_mb` (<=256), `attach_children` (default true), `offset`, `limit`, `options` (strict Pydantic)."
        ),
    )
    def extract_embedded(
        target_path: str | None = None,
        case_id: str | None = None,
        extractors: list[str] | None = None,
        max_items: int = 64,
        max_total_mb: float = 128.0,
        attach_children: bool = True,
        offset: int = 0,
        limit: int = 50,
        path: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if path is not None:
            extra["path"] = path
        return services.extract_embedded(
            target_path=target_path,
            case_id=case_id,
            extractors=extractors,
            max_items=max_items,
            max_total_mb=max_total_mb,
            attach_children=attach_children,
            offset=offset,
            limit=limit,
            options=options,
            **extra,
        ).model_dump(mode="json")

    @server.tool(
        name="reputation_lookup",
        description=(
            "Local-first hash reputation lookup (NEVER uploads files, paths, usernames, or hostnames). "
            "Always runs local sources on Windows: read-only Defender history (`Get-MpThreatDetection`/`Get-MpThreat`) "
            "and Authenticode/OS catalog verification. Opt-in online hash-only queries run ONLY when env keys "
            "`REATLAS_MB_API_KEY` (MalwareBazaar) or `REATLAS_VT_API_KEY` (VirusTotal) are set (declared in `limitations` otherwise). "
            "Cached per SHA-256 with TTL. Returns detections, family/tags, first_submission, and a ready `suggested_observation` "
            "anchored to `evidence_id`. Fields: `case_id`, `target_path` (alias: `path`), `sha256` (alias: `file_hash`), "
            "`online` (default true; still requires env API keys), `refresh` (default false), `options` (strict Pydantic)."
        ),
    )
    def reputation_lookup(
        case_id: str | None = None,
        target_path: str | None = None,
        sha256: str | None = None,
        online: bool = True,
        refresh: bool = False,
        path: str | None = None,
        file_hash: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if path is not None:
            extra["path"] = path
        if file_hash is not None:
            extra["file_hash"] = file_hash
        return services.reputation_lookup(
            case_id=case_id,
            target_path=target_path,
            sha256=sha256,
            online=online,
            refresh=refresh,
            options=options,
            **extra,
        ).model_dump(mode="json")

    @server.tool(
        name="diff_binaries",
        description=(
            "Compare two binary/APK/.NET/script variants structurally and behaviorally to assess family similarity "
            "(imphash, sections/entropy, imports, resources, strings/IOCs, protections, YARA rules, and normalized "
            "function byte hashes for unpacked native binaries). Persists Evidence with facets `added`, `removed`, "
            "`changed`, `function_hash_matches`, `sections_delta`, `imports_delta`, `strings_iocs_delta`, `code_units_delta`. "
            "Fields: `target_a` (aliases: `path_a`/`file_a`), `target_b` (aliases: `path_b`/`file_b`), "
            "`skip_capa` (default false), `use_floss` (default false), `output_format` ('json'|'markdown'|'html'|'table'), "
            "`output_path`, `options` (strict Pydantic — unknown keys return VALIDATION_ERROR)."
        ),
    )
    def diff_binaries(
        target_a: str | None = None,
        target_b: str | None = None,
        skip_capa: bool = False,
        use_floss: bool = False,
        output_format: str = "json",
        output_path: str | None = None,
        file_a: str | None = None,
        file_b: str | None = None,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if file_a is not None:
            extra["file_a"] = file_a
        if file_b is not None:
            extra["file_b"] = file_b
        return services.diff_binaries(
            path_a=target_a,
            path_b=target_b,
            output_format=output_format,
            output_path=output_path,
            skip_capa=skip_capa,
            use_floss=use_floss,
            include_full_diff=False,
            options=options,
            **extra,
        ).model_dump(mode="json")

    @server.tool(
        name="code_workbench",
        description=(
            "Interactive offline RE workbench over a native case (never executes the target). Every call is persisted "
            "as evidence and annotations are shown in later outputs. action (examples as JSON arguments):\n"
            "- xrefs_to: who references an address/function/import/string. {\"action\":\"xrefs_to\",\"case_id\":\"<id>\",\"target\":\"CRYPT32!CryptUnprotectData\"}\n"
            "- xrefs_from: what a function references (calls, imports, strings, data). {\"action\":\"xrefs_from\",\"case_id\":\"<id>\",\"target\":\"0x140003be8\"}\n"
            "- callgraph: subgraph from a function, depth<=4, direction callers|callees|both. {\"action\":\"callgraph\",\"case_id\":\"<id>\",\"target\":\"entry0\",\"depth\":2,\"direction\":\"callees\"}\n"
            "- call_path: shortest call paths (BFS) source->target; source defaults to entry point. {\"action\":\"call_path\",\"case_id\":\"<id>\",\"target\":\"KERNEL32!GetStdHandle\"}\n"
            "- find_bytes: hex pattern with ?? wildcards -> VA+section+function. {\"action\":\"find_bytes\",\"case_id\":\"<id>\",\"pattern\":\"9C 48 C7 04 24 ?? ?? ?? ?? E8\"}\n"
            "- find_instructions: mnemonic pattern (reg/imm/mem/* wildcards), optional in_loop. {\"action\":\"find_instructions\",\"case_id\":\"<id>\",\"pattern\":\"xor reg, reg\",\"in_loop\":true}\n"
            "- read_bytes: VA or file offset -> hexdump + short disasm (<=4096 bytes). {\"action\":\"read_bytes\",\"case_id\":\"<id>\",\"address\":\"0x140001000\",\"size\":128}\n"
            "- resolve: VA <-> file offset <-> section <-> function <-> symbol/annotation. {\"action\":\"resolve\",\"case_id\":\"<id>\",\"target\":\"0x140003c58\"}\n"
            "- string_refs: readable strings and the functions using them (filter optional). {\"action\":\"string_refs\",\"case_id\":\"<id>\",\"filter\":\"http\"}\n"
            "- rename: {\"action\":\"rename\",\"case_id\":\"<id>\",\"address\":\"0x140003be8\",\"name\":\"decrypt_config\",\"evidence_id\":\"ev_...\"}\n"
            "- comment: {\"action\":\"comment\",\"case_id\":\"<id>\",\"address\":\"0x140003c58\",\"text\":\"reads console handle\"}\n"
            "- bookmark: {\"action\":\"bookmark\",\"case_id\":\"<id>\",\"address\":\"0x140003be8\",\"text\":\"main logic\"}\n"
            "- tag: {\"action\":\"tag\",\"case_id\":\"<id>\",\"address\":\"0x140003be8\",\"tags\":[\"crypto\",\"library:imgui\"]}\n"
            "- list_annotations: {\"action\":\"list_annotations\",\"case_id\":\"<id>\"}\n"
            "- export_annotations: format r2|ghidra_script|x64dbg|json. {\"action\":\"export_annotations\",\"case_id\":\"<id>\",\"format\":\"r2\"}\n"
            "- emulate (OPT-IN, off by default; only the operator can enable it with REATLAS_ENABLE_EMULATION=1): runs ONE "
            "function inside the Unicorn CPU emulator (isolated, API stubs, no real syscalls) and returns return value, "
            "API calls, written memory and decoded strings. args: int | '0x..' | 'str:text' | 'wstr:text' | 'hex:..' | "
            "'buf:N'. Results are `inference`. {\"action\":\"emulate\",\"case_id\":\"<id>\",\"address\":\"0x140001000\","
            "\"args\":[\"buf:64\",\"hex:1f2e3d\",3],\"max_instructions\":50000}. If it returns FEATURE_DISABLED, do not retry.\n"
            "On packed/VM targets relational actions are refused (use a memory dump child case; force=true overrides)."
        ),
    )
    def code_workbench(
        action: str,
        case_id: str | None = None,
        target_path: str | None = None,
        target: str | None = None,
        source: str | None = None,
        pattern: str | None = None,
        address: str | None = None,
        offset: str | None = None,
        size: int | None = None,
        depth: int | None = None,
        direction: str | None = None,
        name: str | None = None,
        text: str | None = None,
        tags: list[str] | None = None,
        kind: str | None = None,
        format: str | None = None,
        filter: str | None = None,
        in_loop: bool = False,
        evidence_id: str | None = None,
        force: bool = False,
        args: list[Any] | None = None,
        convention: str | None = None,
        max_instructions: int | None = None,
        timeout_ms: int | None = None,
        page_offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        return services.code_workbench(
            action=action, case_id=case_id, target_path=target_path, target=target, source=source, pattern=pattern,
            address=address, offset=offset, size=size, depth=depth, direction=direction, name=name, text=text,
            tags=tags, kind=kind, format=format, filter=filter, in_loop=in_loop, evidence_id=evidence_id,
            force=force, args=args, convention=convention, max_instructions=max_instructions, timeout_ms=timeout_ms,
            page_offset=page_offset, limit=limit,
        ).model_dump(mode="json")

    return [
        "capabilities_status",
        "case_manage",
        "get_playbook",
        "triage_binary",
        "detect_protections",
        "scan_yara",
        "analyze_capabilities",
        "extract_strings_iocs",
        "list_code_units",
        "inspect_code",
        "analyze_apk",
        "analyze_dotnet",
        "inspect_evidence",
        "notebook_record",
        "hunt_directory",
        "extract_embedded",
        "reputation_lookup",
        "diff_binaries",
        "code_workbench",
    ]
