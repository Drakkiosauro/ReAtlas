"""Deterministic lead engine: "the more you dig, the more you find" (Block 13, D2).

After every saved Evidence the engine re-evaluates a fixed set of rules (no LLM) over the case state and stores
leads in `<case_dir>/leads.json`. A lead has a ready-to-run `suggested_call`; when a later Evidence matches the
lead's `match` spec (same tool / action / target) the lead is marked `explored` automatically.

Each rule is a pure function `(ctx) -> list[lead dicts]`; see `RULES` and `ARCHITECTURE.md` §4.3.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Any, Callable

from reatlas.core.schemas import Evidence, utc_now
from reatlas.state.case_store import CaseStore, atomic_write_json

SENSITIVE_APIS: dict[str, tuple[int, str]] = {
    # api (lowercase, no A/W suffix) -> (priority, why)
    "cryptunprotectdata": (92, "DPAPI decryption: typical of browser credential theft (T1555.003)."),
    "virtualallocex": (90, "Remote memory allocation: process injection primitive (T1055)."),
    "writeprocessmemory": (90, "Writes into another process: process injection (T1055)."),
    "createremotethread": (90, "Starts a thread in another process: injection (T1055)."),
    "ntunmapviewofsection": (88, "Process hollowing primitive (T1055.012)."),
    "setwindowshookex": (85, "Global hooks: keylogging / injection (T1056.001)."),
    "getasynckeystate": (80, "Keyboard state polling: keylogging (T1056.001)."),
    "winhttpsendrequest": (80, "HTTP request: possible C2/exfiltration (T1071.001)."),
    "httpsendrequest": (80, "WinINet HTTP request: possible C2/exfiltration (T1071.001)."),
    "internetopenurl": (78, "Downloads/opens a URL (T1105/T1071.001)."),
    "urldownloadtofile": (85, "Downloads a file to disk (T1105)."),
    "shellexecute": (70, "Launches files/URLs/commands (T1106/T1204)."),
    "createprocess": (70, "Creates processes (T1106)."),
    "regsetvalueex": (65, "Registry write: persistence/config (T1112/T1547.001)."),
    "createservice": (75, "Service creation: persistence/privilege (T1543.003)."),
    "deviceioctlcontrol": (60, "Driver IOCTL: possible BYOVD (T1068)."),
    "deviceiocontrol": (60, "Driver IOCTL: possible BYOVD (T1068)."),
    "isdebuggerpresent": (40, "Anti-debug check (T1622)."),
    "checkremotedebuggerpresent": (55, "Anti-debug check (T1622)."),
    "bcryptdecrypt": (70, "Decrypts data with CNG: config/payload decryption."),
    "cryptdecrypt": (70, "Decrypts data with CryptoAPI: config/payload decryption."),
    "getclipboarddata": (65, "Clipboard access (T1115)."),
    "bitblt": (50, "Screen capture primitive (T1113)."),
}
_IOC_TYPES_FOR_REFS = ("url", "domain", "ipv4", "discord_webhook", "telegram_bot_token", "browser_credential_path",
                       "discord_token_path", "pastebin_raw", "github_raw", "tunnel_domain", "crypto_wallet", "email")


def _norm_api(name: str) -> str:
    n = str(name or "").lower()
    n = n.split("!")[-1]
    for pre in ("sym.imp.", "imp."):
        n = n.replace(pre, "")
    n = n.split(".")[-1] if ".dll_" not in n else n.split(".dll_")[-1]
    if n.endswith(("a", "w")) and n[:-1] in SENSITIVE_APIS:
        n = n[:-1]
    if n.endswith("exa") or n.endswith("exw"):
        if n[:-1] in SENSITIVE_APIS:
            n = n[:-1]
    return n


def _lead(rule: str, key: str, title: str, why: str, call: dict[str, Any], *, priority: int, cost: str,
          evidence_ids: list[str], match: dict[str, Any]) -> dict[str, Any]:
    lid = "lead_" + hashlib.sha1(f"{rule}|{key}".encode("utf-8")).hexdigest()[:10]
    return {"lead_id": lid, "rule": rule, "title": title, "why": why, "suggested_call": call,
            "estimated_cost": cost, "priority": int(max(0, min(100, priority))), "evidence_ids": evidence_ids[:5],
            "match": match, "status": "open"}


class LeadContext:
    """Lazy view over a case for rule evaluation."""

    def __init__(self, *, case: Any, evidences: list[Evidence], findings: list[Any], annotations: dict[str, Any],
                 extra: dict[str, Any] | None = None) -> None:
        self.case = case
        self.evidences = evidences
        self.findings = findings
        self.annotations = annotations
        self.extra = extra or {}
        self.by_tool: dict[str, list[Evidence]] = {}
        for ev in evidences:
            self.by_tool.setdefault(ev.provenance.tool_name, []).append(ev)

    def latest(self, tool: str) -> Evidence | None:
        evs = self.by_tool.get(tool) or []
        return max(evs, key=lambda e: e.created_at) if evs else None

    def has(self, tool: str, *, action: str | None = None, query_contains: str | None = None) -> bool:
        for ev in self.by_tool.get(tool) or []:
            if action and str((ev.summary or {}).get("action") or "") != action:
                continue
            if query_contains:
                q = json.dumps((ev.summary or {}).get("query") or ev.summary.get("mode") or {}, ensure_ascii=False).lower()
                if query_contains.lower() not in q:
                    continue
            return True
        return False

    @property
    def protected(self) -> bool:
        return bool(self.case.target.is_packed_or_vm) and not bool(self.case.target.is_memory_dump)

    @property
    def is_native(self) -> bool:
        return self.case.target.target_kind.value in ("native_pe", "native_elf", "native_macho")


# ---------------------------------------------------------------------- rules
def r_baseline(ctx: LeadContext) -> list[dict[str, Any]]:
    out = []
    cid = ctx.case.case_id
    steps = [
        ("triage_binary", "R01_baseline_triage", "Run structural triage", "No triage yet: headers, imports, sections and hashes feed every other rule.", {}, 95, "fast"),
        ("detect_protections", "R02_baseline_protections", "Characterize packers/VM protectors", "Protection status decides between the native and the packed playbook.", {}, 88, "fast"),
        ("extract_strings_iocs", "R03_baseline_strings", "Extract strings and IOCs", "Readable strings/IOCs are the cheapest source of leads.", {"use_floss": not ctx.protected}, 80, "medium"),
        ("analyze_capabilities", "R04_baseline_capabilities", "Map capabilities to ATT&CK", "Capability rules turn imports/strings into ATT&CK techniques.", {}, 75, "medium"),
    ]
    for tool, rule, title, why, args, prio, cost in steps:
        if not ctx.has(tool):
            if tool != "triage_binary" and not ctx.has("triage_binary"):
                continue
            out.append(_lead(rule, tool, title, why, {"tool": tool, "arguments": {"case_id": cid, **args}},
                             priority=prio, cost=cost, evidence_ids=[], match={"tool": tool}))
    return out


def r_packed_needs_dump(ctx: LeadContext) -> list[dict[str, Any]]:
    if not ctx.protected:
        return []
    if any(str(c.get("relation")) == "unpacked_dump" for c in ctx.case.child_cases or []):
        return []
    prot = ctx.latest("detect_protections")
    return [_lead(
        "R05_packed_needs_dump", ctx.case.case_id,
        "Generate a memory dump in an isolated VM",
        f"Target is protected ({ctx.case.target.detected_protector or 'heuristic'}); static code navigation only sees the "
        "protector. Dump the unpacked process in a disposable VM (pe-sieve / x64dbg+Scylla / procdump), then ingest "
        "it with extract_embedded(extractors=['minidump'|'pe_sieve'|'pe_dump']). ReAtlas never runs the sample.",
        {"tool": "get_playbook", "arguments": {"target_type": "packed_or_vm_protected", "case_id": ctx.case.case_id,
                                               }},
        priority=90, cost="slow", evidence_ids=[prot.evidence_id] if prot else [],
        match={"tool": "extract_embedded", "query_contains": "dump"},
    )]


def r_sensitive_import_xrefs(ctx: LeadContext) -> list[dict[str, Any]]:
    tri = ctx.latest("triage_binary")
    if tri is None or ctx.protected or not ctx.is_native:
        return []
    out = []
    seen: set[str] = set()
    for imp in tri.facets.get("imports") or []:
        api = _norm_api(str(imp.get("function") or ""))
        if api not in SENSITIVE_APIS or api in seen:
            continue
        seen.add(api)
        prio, why = SENSITIVE_APIS[api]
        target = f"{imp.get('library')}!{imp.get('function')}"
        if ctx.has("code_workbench", action="xrefs_to", query_contains=str(imp.get("function"))):
            continue
        out.append(_lead("R06_sensitive_import_xrefs", api, f"See who calls {imp.get('function')}", why,
                         {"tool": "code_workbench", "arguments": {"action": "xrefs_to", "case_id": ctx.case.case_id, "target": target}},
                         priority=prio, cost="fast", evidence_ids=[tri.evidence_id],
                         match={"tool": "code_workbench", "action": "xrefs_to", "query_contains": str(imp.get("function"))}))
    return out


def r_ioc_string_refs(ctx: LeadContext) -> list[dict[str, Any]]:
    st = ctx.latest("extract_strings_iocs")
    if st is None or ctx.protected or not ctx.is_native:
        return []
    out = []
    for ioc in (st.facets.get("iocs") or [])[:30]:
        if str(ioc.get("type")) not in _IOC_TYPES_FOR_REFS:
            continue
        val = str(ioc.get("value") or "")[:120]
        if not val or ctx.has("code_workbench", action="string_refs", query_contains=val[:40]):
            continue
        out.append(_lead("R07_ioc_string_refs", f"{ioc.get('type')}:{val}", f"Which function uses {ioc.get('type')} '{val[:40]}'?",
                         "An IOC/credential path without a code reference is still unexplained.",
                         {"tool": "code_workbench", "arguments": {"action": "string_refs", "case_id": ctx.case.case_id, "filter": val[:60]}},
                         priority=78 if ioc.get("type") in ("url", "discord_webhook", "telegram_bot_token") else 65,
                         cost="fast", evidence_ids=[st.evidence_id],
                         match={"tool": "code_workbench", "action": "string_refs", "query_contains": val[:40]}))
    return out


def _user_units(ctx: LeadContext) -> tuple[Evidence | None, list[dict[str, Any]]]:
    lu = ctx.latest("list_code_units")
    if lu is None:
        return None, []
    units = lu.facets.get("user_code_units")
    if units is None:
        units = [u for u in lu.facets.get("units") or [] if not u.get("library")]
    return lu, list(units)


def r_sensitive_function_unannotated(ctx: LeadContext) -> list[dict[str, Any]]:
    lu, units = _user_units(ctx)
    if lu is None:
        return []
    names = ctx.annotations.get("names") or {}
    out = []
    for u in units:
        sig = [s for s in u.get("suspicious_signals") or [] if str(s).startswith("calls_sensitive_api")]
        addr = str(u.get("address") or "")
        if not sig or not addr.startswith("0x"):
            continue
        rec = names.get(addr.lower())
        if rec and rec.get("epistemic") in ("analyst", "inference"):
            continue
        if ctx.has("inspect_code", query_contains=addr):
            continue
        out.append(_lead("R08_sensitive_function_unannotated", addr, f"Decompile and name {u.get('name')}",
                         f"Author function calling sensitive APIs ({', '.join(s.split(':', 1)[1] for s in sig[:4])}) is not named yet.",
                         {"tool": "inspect_code", "arguments": {"case_id": ctx.case.case_id, "unit_id": addr, "mode": "both"}},
                         priority=82, cost="medium", evidence_ids=[lu.evidence_id],
                         match={"tool": "inspect_code", "query_contains": addr}))
    return out[:25]


def r_xor_loop_key(ctx: LeadContext) -> list[dict[str, Any]]:
    lu, units = _user_units(ctx)
    if lu is None:
        return []
    out = []
    for u in units:
        if "xor_loop_detected" not in (u.get("suspicious_signals") or []):
            continue
        addr = str(u.get("address"))
        if ctx.has("code_workbench", action="read_bytes", query_contains=addr):
            continue
        out.append(_lead("R09_xor_loop_key", addr, f"Inspect XOR loop data in {u.get('name')}",
                         "A non-zeroing XOR inside a loop often decodes strings/config; read the bytes it touches.",
                         {"tool": "code_workbench", "arguments": {"action": "read_bytes", "case_id": ctx.case.case_id, "address": addr, "size": 256}},
                         priority=76, cost="fast", evidence_ids=[lu.evidence_id],
                         match={"tool": "code_workbench", "action": "read_bytes", "query_contains": addr}))
    return out[:15]


def r_tls_callbacks(ctx: LeadContext) -> list[dict[str, Any]]:
    tri = ctx.latest("triage_binary")
    if tri is None:
        return []
    out = []
    for cb in tri.facets.get("tls_callbacks") or []:
        addr = str(cb.get("address") if isinstance(cb, dict) else cb)
        if not addr.startswith("0x") or ctx.has("inspect_code", query_contains=addr):
            continue
        out.append(_lead("R10_tls_callback", addr, f"Inspect TLS callback {addr}",
                         "TLS callbacks run before the entry point (anti-debug/unpacking stubs often live here).",
                         {"tool": "inspect_code", "arguments": {"case_id": ctx.case.case_id, "unit_id": addr, "mode": "disasm"}},
                         priority=72, cost="fast", evidence_ids=[tri.evidence_id],
                         match={"tool": "inspect_code", "query_contains": addr}))
    return out


def r_high_entropy_payload(ctx: LeadContext) -> list[dict[str, Any]]:
    tri = ctx.latest("triage_binary")
    if tri is None or ctx.has("extract_embedded"):
        return []
    out = []
    ov = tri.facets.get("overlay") or {}
    if ov.get("has_overlay") and int(ov.get("size") or 0) >= 4096 and float(ov.get("entropy") or 0) >= 7.0:
        out.append(_lead("R11_high_entropy_overlay", "overlay", "Carve the high-entropy overlay",
                         f"Overlay of {ov.get('size')} bytes with entropy {ov.get('entropy')} may hold an embedded payload/config.",
                         {"tool": "extract_embedded", "arguments": {"case_id": ctx.case.case_id}},
                         priority=74, cost="medium", evidence_ids=[tri.evidence_id], match={"tool": "extract_embedded"}))
    for r in tri.facets.get("resources") or []:
        if str(r.get("type")) == "RT_RCDATA" and int(r.get("size") or 0) >= 4096 and float(r.get("entropy") or 0) >= 7.2:
            out.append(_lead("R12_high_entropy_rcdata", f"rcdata:{r.get('name')}", f"Extract RT_RCDATA '{r.get('name')}'",
                             f"Large encrypted/compressed resource ({r.get('size')} bytes, entropy {r.get('entropy')}).",
                             {"tool": "extract_embedded", "arguments": {"case_id": ctx.case.case_id}},
                             priority=73, cost="medium", evidence_ids=[tri.evidence_id], match={"tool": "extract_embedded"}))
            break
    return out


def r_attack_without_finding(ctx: LeadContext) -> list[dict[str, Any]]:
    from reatlas.state.attack_agg import aggregate_attack

    rows = aggregate_attack(ctx.findings, ctx.evidences)
    out = []
    for r in rows:
        if "from_finding" in r["origins"] or not r["evidence_ids"]:
            continue
        out.append(_lead("R13_attack_without_finding", r["id"], f"Record {r['id']} in the notebook",
                         f"Technique {r['id']} ({r['label'] or 'mapped by a tool'}) appears in evidence but no finding cites it.",
                         {"tool": "notebook_record", "arguments": {"case_id": ctx.case.case_id, "action": "add_finding", "finding": {
                             "epistemic_kind": "inference", "category": "capability", "title": f"{r['id']}: {r['label'][:80]}",
                             "detail": "Describe what the evidence shows (and what it does not).", "confidence": 0.6,
                             "evidence_ids": r["evidence_ids"][:3], "mitre_attack": [r["id"]]}}},
                         priority=55, cost="fast", evidence_ids=r["evidence_ids"],
                         match={"tool": "notebook_record", "query_contains": r["id"]}))
    return out[:15]


def r_uac_manifest(ctx: LeadContext) -> list[dict[str, Any]]:
    tri = ctx.latest("triage_binary")
    if tri is None:
        return []
    man = tri.facets.get("manifest") or {}
    if str(man.get("requested_execution_level")) != "requireAdministrator":
        return []
    if any("requireadministrator" in (f.title + f.detail).lower() or "T1548.002" in f.mitre_attack for f in ctx.findings):
        return []
    return [_lead("R14_uac_manifest", "requireAdministrator", "Record the requireAdministrator manifest",
                  "The embedded manifest forces elevation (UAC prompt); this is an observation worth recording.",
                  {"tool": "notebook_record", "arguments": {"case_id": ctx.case.case_id, "action": "add_finding", "finding": {
                      "epistemic_kind": "observation", "category": "privilege", "title": "Manifest requests requireAdministrator",
                      "detail": "RT_MANIFEST requestedExecutionLevel=requireAdministrator.", "confidence": 0.95,
                      "evidence_ids": [tri.evidence_id], "mitre_attack": ["T1548.002"]}}},
                  priority=50, cost="fast", evidence_ids=[tri.evidence_id],
                  match={"tool": "notebook_record", "query_contains": "requireadministrator"})]


def r_children(ctx: LeadContext) -> list[dict[str, Any]]:
    out = []
    triaged = set(ctx.extra.get("children_triaged") or [])
    for ch in ctx.case.child_cases or []:
        cid = str(ch.get("case_id"))
        if cid in triaged:
            continue
        out.append(_lead("R15_child_not_triaged", cid, f"Triage child artifact {ch.get('filename')}",
                         f"Derived artifact ({ch.get('relation')}) has not been triaged yet.",
                         {"tool": "triage_binary", "arguments": {"case_id": cid}},
                         priority=84, cost="fast", evidence_ids=[], match={"tool": "triage_binary", "case_id": cid}))
        if str(ch.get("relation")) == "unpacked_dump" and not ctx.has("diff_binaries", query_contains="unpack_delta"):
            out.append(_lead("R16_dump_unpack_delta", cid, "Compare original vs dump (unpack_delta)",
                             "The dump reveals what the protector hid: new functions, imports, strings and IOCs.",
                             {"tool": "diff_binaries", "arguments": {"target_a": ctx.case.canonical_target_path,
                                                                    "target_b": f"case:{cid}", "options": {"mode": "unpack_delta"}}},
                             priority=86, cost="medium", evidence_ids=[],
                             match={"tool": "diff_binaries", "query_contains": "unpack_delta"}))
    return out


def r_similar_cases(ctx: LeadContext) -> list[dict[str, Any]]:
    out = []
    for sim in (ctx.extra.get("similar_cases") or [])[:3]:
        other = str(sim.get("case_id"))
        if ctx.has("diff_binaries", query_contains=str(sim.get("sha256", ""))[:16]):
            continue
        out.append(_lead("R17_similar_case", other, f"Diff against similar case {other}",
                         f"Local KB match ({', '.join(sim.get('reasons') or [])}); a diff shows what changed between variants.",
                         {"tool": "diff_binaries", "arguments": {"target_a": ctx.case.canonical_target_path, "target_b": sim.get("path")}},
                         priority=70, cost="medium", evidence_ids=[],
                         match={"tool": "diff_binaries", "query_contains": str(sim.get("sha256", ""))[:16]}))
    return out


def r_entry_callgraph(ctx: LeadContext) -> list[dict[str, Any]]:
    lu = ctx.latest("list_code_units")
    if lu is None or ctx.protected or not ctx.is_native or ctx.has("code_workbench", action="callgraph"):
        return []
    eps = lu.facets.get("entry_points") or []
    if not eps:
        return []
    root = str(eps[0].get("address"))
    return [_lead("R18_entry_callgraph", root, "Map what the entry point reaches",
                  "A depth-2 call graph from the entry point shows the program's main dispatch quickly.",
                  {"tool": "code_workbench", "arguments": {"action": "callgraph", "case_id": ctx.case.case_id, "target": root,
                                                           "depth": 2, "direction": "callees"}},
                  priority=60, cost="fast", evidence_ids=[lu.evidence_id],
                  match={"tool": "code_workbench", "action": "callgraph"})]


def r_review_propagated(ctx: LeadContext) -> list[dict[str, Any]]:
    inf = [a for a, r in (ctx.annotations.get("names") or {}).items() if r.get("epistemic") == "inference"]
    if not inf:
        return []
    return [_lead("R19_review_propagated_names", str(len(inf)), f"Review {len(inf)} name(s) inherited from other cases",
                  "Names propagated by function-hash matches are inferences; confirm by inspecting each function.",
                  {"tool": "code_workbench", "arguments": {"action": "list_annotations", "case_id": ctx.case.case_id, "filter": "inference"}},
                  priority=58, cost="fast", evidence_ids=[], match={"tool": "code_workbench", "action": "list_annotations"})]


def r_network_strings(ctx: LeadContext) -> list[dict[str, Any]]:
    if ctx.protected or not ctx.is_native or ctx.has("code_workbench", action="string_refs", query_contains="http"):
        return []
    tri = ctx.latest("triage_binary")
    lu = ctx.latest("list_code_units")
    net_imports = any(_norm_api(str(i.get("function"))) in ("winhttpsendrequest", "httpsendrequest", "internetopenurl", "urldownloadtofile")
                      or str(i.get("library", "")).lower() in ("winhttp.dll", "wininet.dll")
                      for i in ((tri.facets.get("imports") if tri else None) or []))
    libs = [lib.get("id") for lib in (((lu.facets.get("library_recognition") or {}).get("libraries")) if lu else []) or []]
    if not (net_imports or any(x in ("libcurl", "openssl", "boringssl", "mbedtls", "cpr") for x in libs)):
        return []
    return [_lead("R20_network_strings", "http", "Find code that builds HTTP requests",
                  "Network APIs/libraries are present; strings containing 'http' usually reveal endpoints and the request builder.",
                  {"tool": "code_workbench", "arguments": {"action": "string_refs", "case_id": ctx.case.case_id, "filter": "http"}},
                  priority=68, cost="fast", evidence_ids=[e.evidence_id for e in (tri, lu) if e],
                  match={"tool": "code_workbench", "action": "string_refs", "query_contains": "http"})]


def r_yara_high(ctx: LeadContext) -> list[dict[str, Any]]:
    out = []
    for ev in ctx.by_tool.get("scan_yara") or []:
        for m in ev.facets.get("matches") or []:
            if str(m.get("severity")).lower() not in ("high", "critical"):
                continue
            if any(m.get("rule") in (f.title + f.detail) for f in ctx.findings):
                continue
            out.append(_lead("R21_yara_high_severity", str(m.get("rule")), f"Review YARA hit {m.get('rule')}",
                             f"High-severity YARA match ({m.get('description') or m.get('category')}) not yet in the notebook.",
                             {"tool": "inspect_evidence", "arguments": {"evidence_id": ev.evidence_id, "case_id": ctx.case.case_id,
                                                                        "facet": "matches", "filter_query": str(m.get("rule"))}},
                             priority=66, cost="fast", evidence_ids=[ev.evidence_id],
                             match={"tool": "notebook_record", "query_contains": str(m.get("rule")).lower()}))
    return out[:10]


RULES: list[Callable[[LeadContext], list[dict[str, Any]]]] = [
    r_baseline, r_packed_needs_dump, r_sensitive_import_xrefs, r_ioc_string_refs, r_sensitive_function_unannotated,
    r_xor_loop_key, r_tls_callbacks, r_high_entropy_payload, r_attack_without_finding, r_uac_manifest, r_children,
    r_similar_cases, r_entry_callgraph, r_review_propagated, r_network_strings, r_yara_high,
]
RULE_IDS = (
    "R01_baseline_triage", "R02_baseline_protections", "R03_baseline_strings", "R04_baseline_capabilities",
    "R05_packed_needs_dump", "R06_sensitive_import_xrefs", "R07_ioc_string_refs", "R08_sensitive_function_unannotated",
    "R09_xor_loop_key", "R10_tls_callback", "R11_high_entropy_overlay", "R12_high_entropy_rcdata",
    "R13_attack_without_finding", "R14_uac_manifest", "R15_child_not_triaged", "R16_dump_unpack_delta",
    "R17_similar_case", "R18_entry_callgraph", "R19_review_propagated_names", "R20_network_strings", "R21_yara_high_severity",
)


def evaluate_rules(ctx: LeadContext) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rule in RULES:
        try:
            out.extend(rule(ctx))
        except Exception:  # a broken rule must never break analysis
            continue
    return out


def evidence_matches(lead: dict[str, Any], ev: Evidence, case_id: str) -> bool:
    m = lead.get("match") or {}
    if m.get("tool") != ev.provenance.tool_name:
        return False
    if m.get("case_id") and m["case_id"] != ev.case_id:
        return False
    if m.get("action") and str((ev.summary or {}).get("action") or "") != m["action"]:
        return False
    if m.get("query_contains"):
        blob = json.dumps({"q": (ev.summary or {}).get("query"), "s": {k: v for k, v in (ev.summary or {}).items()
                                                                     if k in ("unit_id", "address", "name", "mode", "action", "title")}},
                          ensure_ascii=False, default=str).lower()
        if str(m["query_contains"]).lower() not in blob:
            return False
    return True


class LeadStore:
    def __init__(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self._lock = threading.RLock()

    def path(self, case_id: str) -> Path:
        return self.case_store.case_dir(case_id) / "leads.json"

    def load(self, case_id: str) -> dict[str, Any]:
        p = self.path(case_id)
        if p.is_file():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                d.setdefault("leads", {})
                return d
            except Exception:
                pass
        return {"schema_version": "1.0", "leads": {}}

    def update(self, case_id: str, fresh: list[dict[str, Any]], *, created_by: str | None,
               explored_by: Evidence | None) -> list[str]:
        """Merge freshly evaluated leads; mark explored ones; return IDs of brand-new leads."""
        with self._lock:
            d = self.load(case_id)
            leads = d["leads"]
            now = utc_now().isoformat()
            if explored_by is not None:
                for lead in leads.values():
                    if lead["status"] == "open" and evidence_matches(lead, explored_by, case_id):
                        lead["status"] = "explored"
                        lead["explored_by"] = explored_by.evidence_id
                        lead["explored_at"] = now
            fresh_ids = set()
            new_ids: list[str] = []
            for lead in fresh:
                fresh_ids.add(lead["lead_id"])
                cur = leads.get(lead["lead_id"])
                if cur is None:
                    lead["created_at"] = now
                    lead["created_by"] = created_by
                    leads[lead["lead_id"]] = lead
                    new_ids.append(lead["lead_id"])
                elif cur["status"] == "open":
                    for k in ("title", "why", "suggested_call", "priority", "evidence_ids", "match"):
                        cur[k] = lead[k]
            # Open leads no longer produced by any rule were satisfied indirectly (e.g. the step was done).
            for lid, lead in leads.items():
                if lead["status"] == "open" and lid not in fresh_ids:
                    lead["status"] = "explored"
                    lead["explored_at"] = now
                    lead.setdefault("explored_by", explored_by.evidence_id if explored_by else "condition_resolved")
            atomic_write_json(self.path(case_id), d)
            return new_ids

    def set_status(self, case_id: str, lead_id: str, status: str) -> dict[str, Any]:
        if status not in ("open", "explored", "dismissed"):
            raise ValueError("lead status must be open|explored|dismissed.")
        with self._lock:
            d = self.load(case_id)
            if lead_id not in d["leads"]:
                raise KeyError(f"Lead '{lead_id}' not found in case '{case_id}'.")
            d["leads"][lead_id]["status"] = status
            d["leads"][lead_id]["status_changed_at"] = utc_now().isoformat()
            atomic_write_json(self.path(case_id), d)
            return d["leads"][lead_id]

    def ranked(self, case_id: str, *, status: str = "open") -> list[dict[str, Any]]:
        d = self.load(case_id)
        rows = [l for l in d["leads"].values() if status == "all" or l["status"] == status]
        rows.sort(key=lambda l: (-int(l.get("priority") or 0), l.get("created_at", ""), l["lead_id"]))
        return rows

    @staticmethod
    def compact(lead: dict[str, Any]) -> dict[str, Any]:
        return {k: lead.get(k) for k in ("lead_id", "title", "priority", "estimated_cost", "suggested_call")}


_ = re  # keep import for future pattern rules
