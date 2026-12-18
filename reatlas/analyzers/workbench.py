"""`code_workbench` — interactive navigation + persistent annotation over native code (Block 13, B1/B2).

Relational actions (xrefs_to, xrefs_from, callgraph, call_path, string_refs, resolve-by-name) run over a cached
`ProgramModel` (radare2 -> capstone+lief). Byte-level actions (find_bytes, find_instructions, read_bytes,
resolve-by-address) only need LIEF + Capstone and also work on packed targets. Annotation actions persist to
`<case_dir>/annotations.json` and are overlaid on every later `inspect_code`, `list_code_units` and workbench result.

Nothing here executes the target, with ONE opt-in exception: `emulate` (Block 13, E1) runs a single function inside the
Unicorn CPU emulator. It is disabled unless the operator sets REATLAS_ENABLE_EMULATION=1 (see analyzers/emulator.py).
"""

from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path
from typing import Any

from reatlas.adapters.radare2_adapter import Radare2Adapter
from reatlas.analyzers.program_model import (
    MODEL_PROFILE,
    ProgramModel,
    build_model_capstone,
    build_model_radare2,
    parse_address,
)
from reatlas.analyzers.readability import is_readable
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.lief_io import lief_parse_quiet
from reatlas.core.schemas import Case, CompletenessStatus, Evidence, Provenance, build_facet_index
from reatlas.core.security import FeatureDisabledError
from reatlas.state.annotations import AnnotationStore, norm_addr
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore, atomic_write_text
from reatlas.state.evidence_store import EvidenceStore

NAV_ACTIONS = ("xrefs_to", "xrefs_from", "callgraph", "call_path", "string_refs")
BYTE_ACTIONS = ("find_bytes", "find_instructions", "read_bytes", "resolve")
ANNOTATION_ACTIONS = ("rename", "comment", "bookmark", "tag", "list_annotations", "export_annotations")
EMULATION_ACTIONS = ("emulate",)  # opt-in only (REATLAS_ENABLE_EMULATION=1); runs target code inside Unicorn
ALL_ACTIONS = NAV_ACTIONS + BYTE_ACTIONS + ANNOTATION_ACTIONS + EMULATION_ACTIONS
_MAX_READ = 4096
_HEXPAT_TOKEN_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}|\?\?|\?)$")
_REG_RE = (
    r"(?:[re]?[abcd]x|[abcd][lh]|[re]?[sd]il?|[re]?[sb]pl?|r(?:[89]|1[0-5])[dwb]?|[xy]mm\d+|e?ip|rip)"
)


def _hexpat_to_regex(pattern: str) -> re.Pattern[bytes]:
    toks = pattern.replace(",", " ").split()
    if not toks or len(toks) > 256:
        raise ValueError("find_bytes pattern must have 1..256 byte tokens, e.g. '9C 48 C7 04 24 ?? ?? ?? ?? E8'.")
    parts: list[bytes] = []
    for t in toks:
        if not _HEXPAT_TOKEN_RE.match(t):
            raise ValueError(f"Invalid byte token '{t}'. Use two hex digits or '??' as wildcard.")
        parts.append(b"." if t.startswith("?") else re.escape(bytes.fromhex(t)))
    if all(p == b"." for p in parts):
        raise ValueError("find_bytes pattern cannot be wildcards only.")
    return re.compile(b"".join(parts), re.S)


def _insn_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    p = (pattern or "").strip().lower()
    if not p or len(p) > 120:
        raise ValueError("find_instructions pattern must be 1..120 chars, e.g. 'rdtsc', 'cpuid', 'int 0x2d', 'xor reg, reg'.")
    out = []
    for tok in re.split(r"(\s+|,)", p):
        if tok in ("reg",):
            out.append(_REG_RE)
        elif tok in ("imm",):
            out.append(r"(?:0x[0-9a-f]+|\d+)")
        elif tok in ("mem",):
            out.append(r"(?:[a-z]+ ptr )?\[[^\]]+\]")
        elif tok == "*":
            out.append(r"[^,]+?")
        elif tok.isspace():
            out.append(r"\s*")
        elif tok == ",":
            out.append(r"\s*,\s*")
        elif tok:
            out.append(re.escape(tok))
    return re.compile(r"^" + "".join(out) + r"$")


class CodeWorkbench:
    """Navigation, byte search and annotation over a Case's native target."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        annotations: AnnotationStore,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.annotations = annotations
        self.config = config or get_config()
        self.radare2 = Radare2Adapter(capabilities=capabilities, config=self.config)
        self._mem_models: dict[str, ProgramModel] = {}

    # ------------------------------------------------------------------ model
    def get_model(self, case: Case, *, allow_build: bool = True) -> tuple[ProgramModel | None, list[str], bool]:
        """Return `(model, limitations, cached)`; builds with r2 -> capstone when missing."""
        sha = case.target.sha256
        if sha in self._mem_models:
            return self._mem_models[sha], [], True
        lims: list[str] = []
        for engine in ("radare2", "capstone+lief"):
            cached = self.cache.get(sha256=sha, tool_name="program_model", engine=engine, engine_version=None,
                                    profile=MODEL_PROFILE)
            if cached:
                m = ProgramModel(cached)
                self._mem_models[sha] = m
                return m, list(m.limitations), True
        if not allow_build:
            return None, ["Program model not built yet."], False
        target = Path(case.target.path)
        big = case.target.size_bytes > 16 * 1024 * 1024
        r2cap = self.capabilities.get_engine("radare2")
        data: dict[str, Any] | None = None
        if r2cap and r2cap.available and r2cap.functional is not False:
            try:
                data = build_model_radare2(self.radare2, target, light=big, timeout_sec=240 if big else 180)
                if not data["functions"]:
                    lims.append("radare2 found 0 functions; trying capstone+lief model.")
                    data = None
                elif big:
                    lims.append("Target > 16 MB: radare2 model built with light analysis (`aa`), fewer xrefs than `aaa`.")
            except Exception as exc:
                lims.append(f"radare2 model build failed ({type(exc).__name__}: {str(exc)[:160]}); using capstone+lief.")
                data = None
        else:
            lims.append("radare2 unavailable or functional=false; using capstone+lief linear-sweep model.")
        if data is None:
            data = build_model_capstone(target)
        data["limitations"] = list(data.get("limitations") or []) + lims
        self.cache.set(data, sha256=sha, tool_name="program_model", engine=data["engine"], engine_version=None,
                       profile=MODEL_PROFILE)
        m = ProgramModel(data)
        self._mem_models[sha] = m
        return m, list(m.limitations), False

    @staticmethod
    def _layout(target: Path) -> dict[str, Any]:
        """Light LIEF layout (sections/imagebase/arch) for byte-level actions without the full model."""
        import lief

        binary = lief_parse_quiet(target)
        if binary is None or not isinstance(binary, lief.PE.Binary):
            return {"imagebase": 0, "sections": [], "is64": True, "entry": None}
        ib = int(binary.optional_header.imagebase)
        secs = []
        for s in binary.sections:
            chars = int(s.characteristics)
            secs.append({
                "name": str(s.name).rstrip("\x00"), "vaddr": ib + int(s.virtual_address), "vsize": int(s.virtual_size),
                "paddr": int(s.offset), "size": int(s.size), "exec": bool(chars & 0x20000000),
                "perm": ("r" if chars & 0x40000000 else "-") + ("w" if chars & 0x80000000 else "-") + ("x" if chars & 0x20000000 else "-"),
            })
        return {
            "imagebase": ib,
            "sections": secs,
            "is64": binary.header.machine == lief.PE.Header.MACHINE_TYPES.AMD64,
            "entry": ib + int(binary.optional_header.addressof_entrypoint),
        }

    @staticmethod
    def _off_to_va(layout: dict[str, Any], off: int) -> tuple[int | None, str | None]:
        for s in layout["sections"]:
            if s["paddr"] <= off < s["paddr"] + s["size"]:
                return s["vaddr"] + off - s["paddr"], s["name"]
        return None, None

    @staticmethod
    def _va_to_off(layout: dict[str, Any], va: int) -> tuple[int | None, str | None]:
        for s in layout["sections"]:
            if s["vaddr"] <= va < s["vaddr"] + max(s["vsize"], s["size"]):
                d = va - s["vaddr"]
                return (s["paddr"] + d if d < s["size"] else None), s["name"]
        return None, None

    # ------------------------------------------------------------------ main entry
    def run(self, case: Case, *, action: str, params: dict[str, Any]) -> Evidence | dict[str, Any]:
        act = (action or "").strip().lower()
        if act not in ALL_ACTIONS:
            raise ValueError(f"Unsupported code_workbench action '{action}'. Valid: {', '.join(ALL_ACTIONS)}.")
        if act in ANNOTATION_ACTIONS:
            return self._annotation_action(case, act, params)
        if act in EMULATION_ACTIONS:
            return self._emulate(case, params)
        t0 = time.monotonic()
        limitations: list[str] = []
        completeness = CompletenessStatus.COMPLETE
        engine = "lief+capstone"
        protected = bool(case.target.is_packed_or_vm) and not bool(case.target.is_memory_dump)

        model: ProgramModel | None = None
        needs_model = act in NAV_ACTIONS or (act == "resolve" and parse_address(params.get("target")) is None
                                             and params.get("offset") is None)
        if needs_model and protected and not params.get("force"):
            summary = {
                "action": act,
                "query": self._query(act, params),
                "status": "refused_on_protected_target",
                "message": (
                    f"Target is packed/VM-protected ({case.target.detected_protector or 'heuristic'}). Relational "
                    "navigation over protector stubs would be misleading. Produce a memory dump in an isolated VM "
                    "(playbook packed_or_vm_protected, section 'Como gerar o dump na VM'), then ingest it with "
                    "`extract_embedded(extractors=['minidump'|'pe_sieve'|'pe_dump'])` and run code_workbench on the "
                    "child case. Byte-level actions (find_bytes, find_instructions, read_bytes, resolve by address) "
                    "still work here. Pass force=true to build the model anyway."
                ),
                "results_count": 0,
            }
            return self._evidence(case, act, params, summary, {"results": []}, engine="none",
                                  completeness=CompletenessStatus.PARTIAL, limitations=[summary["message"]], t0=t0)
        if needs_model:
            model, lims, cached = self.get_model(case)
            limitations.extend(lims)
            engine = f"program_model:{model.engine}"
            if model.engine != "radare2":
                completeness = CompletenessStatus.DEGRADED

        handler = getattr(self, f"_act_{act}")
        summary, facets, extra_lims = handler(case, model, params)
        limitations.extend(extra_lims)
        summary = {"action": act, "query": self._query(act, params), **summary}
        if model is not None:
            summary["model_engine"] = model.engine
        return self._evidence(case, act, params, summary, facets, engine=engine, completeness=completeness,
                              limitations=limitations, t0=t0)

    @staticmethod
    def _query(act: str, params: dict[str, Any]) -> dict[str, Any]:
        keep = ("target", "source", "pattern", "address", "offset", "size", "depth", "direction", "filter",
                "args", "convention", "max_instructions", "timeout_ms")
        return {k: params[k] for k in keep if params.get(k) not in (None, "")}

    def _evidence(self, case: Case, act: str, params: dict[str, Any], summary: dict[str, Any], facets: dict[str, Any],
                  *, engine: str, completeness: CompletenessStatus, limitations: list[str], t0: float) -> Evidence:
        ev_id = self.evidence_store.generate_evidence_id(
            "code_workbench", case.target.sha256, seed=f"{act}:{json.dumps(self._query(act, params), sort_keys=True)}"
        )
        ev = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(tool_name="code_workbench", engine=engine, duration_ms=int((time.monotonic() - t0) * 1000)),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=list(dict.fromkeys(limitations)),
        )
        return self.evidence_store.save_evidence(ev)

    # ------------------------------------------------------------------ decorators
    def _fn_label(self, case: Case, model: ProgramModel, addr: int | None, ann: dict[str, Any]) -> dict[str, Any] | None:
        if addr is None:
            return None
        out = {"address": hex(addr), "name": model.name_of(addr) or hex(addr)}
        lab = self.annotations.label_for(ann, addr)
        if lab:
            if lab.get("annotated_name"):
                out["engine_name"] = out["name"]
                out["name"] = lab["annotated_name"]
                out["display"] = f"{lab['annotated_name']} @{hex(addr)}"
            if lab.get("tags"):
                out["tags"] = lab["tags"]
            if lab.get("comments"):
                out["comments"] = lab["comments"]
        return out

    def _resolve_one(self, model: ProgramModel, target: Any, *, what: str = "target") -> dict[str, Any]:
        cands = model.resolve_target(str(target or ""))
        if not cands:
            raise ValueError(
                f"Could not resolve {what} '{target}'. Use a VA (0x...), a function name, 'DLL!Import' or string text."
            )
        return cands[0]

    # ------------------------------------------------------------------ navigation actions
    def _act_xrefs_to(self, case: Case, model: ProgramModel, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        ann = self.annotations.load(case.case_id)
        cands = model.resolve_target(str(p.get("target") or ""))
        if not cands:
            raise ValueError(f"Could not resolve target '{p.get('target')}'.")
        results = []
        for c in cands[:25]:
            addr = c.get("addr")
            if addr is None:
                continue
            for x in model.xrefs_to_idx.get(int(addr), []):
                results.append({
                    "to": hex(int(addr)), "to_name": c.get("name"), "to_kind": c["kind"],
                    "from": hex(x["from"]), "type": x["type"],
                    "function": self._fn_label(case, model, x.get("from_fcn"), ann),
                })
        fns = sorted({r["function"]["address"] for r in results if r.get("function")})
        lims = [] if results else ["No references found in the static model (absence in the model ≠ absence in the binary: indirect calls/obfuscation may hide them)."]
        return ({"resolved": cands[:5], "results_count": len(results), "referencing_functions": fns[:40],
                 "top_results": results[:15]}, {"results": results}, lims)

    def _act_xrefs_from(self, case: Case, model: ProgramModel, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        ann = self.annotations.load(case.case_id)
        c = self._resolve_one(model, p.get("target"))
        start = c["addr"] if c["addr"] in model.fn_by_addr else model.function_start_for(int(c["addr"]))
        if start is None:
            raise ValueError(f"'{p.get('target')}' is not inside a known function.")
        results = []
        calls, strings, imports, data = [], [], [], []
        for x in model.xrefs_from_fn.get(start, []):
            to = int(x["to"])
            kind = x["type"]
            row = {"from": hex(x["from"]), "to": hex(to), "type": kind}
            if to in model.imp_by_addr:
                row["import"] = model.name_of(to)
                imports.append(row["import"])
            elif to in model.str_by_addr:
                row["string"] = model.str_by_addr[to]["string"][:200]
                strings.append(row["string"])
            elif kind in ("CALL", "ICOD"):
                lab = self._fn_label(case, model, model.function_start_for(to) or to, ann)
                row["callee"] = lab
                calls.append(lab["name"] if lab else hex(to))
            elif kind in ("DATA", "STRN"):
                data.append(hex(to))
            else:
                continue  # intra-function jumps
            results.append(row)
        return ({
            "function": self._fn_label(case, model, start, ann),
            "results_count": len(results),
            "calls": sorted(set(calls))[:40],
            "imports_used": sorted(set(imports))[:40],
            "strings_used": list(dict.fromkeys(strings))[:25],
            "data_refs_count": len(data),
        }, {"results": results}, [])

    def _act_callgraph(self, case: Case, model: ProgramModel, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        ann = self.annotations.load(case.case_id)
        c = self._resolve_one(model, p.get("target") or (hex(model.entry) if model.entry else ""))
        root = c["addr"] if (c["addr"] in model.fn_by_addr or c["addr"] in model.imp_by_addr) else model.function_start_for(int(c["addr"]))
        if root is None:
            raise ValueError("callgraph root must be a function or import.")
        depth = max(1, min(int(p.get("depth") or 2), 4))
        direction = str(p.get("direction") or "callees").lower()
        if direction not in ("callers", "callees", "both"):
            raise ValueError("direction must be callers|callees|both.")
        nodes, edges = model.neighborhood(int(root), depth=depth, direction=direction)
        node_rows = [self._fn_label(case, model, n, ann) for n in nodes]
        names = {r["address"]: r["name"] for r in node_rows if r}
        edge_rows = [{"from": hex(a), "to": hex(b), "from_name": names.get(hex(a)), "to_name": names.get(hex(b))} for a, b in edges]
        return ({"root": self._fn_label(case, model, int(root), ann), "depth": depth, "direction": direction,
                 "nodes_count": len(node_rows), "edges_count": len(edge_rows),
                 "top_edges": [f"{e['from_name']} -> {e['to_name']}" for e in edge_rows[:30]]},
                {"nodes": node_rows, "edges": edge_rows}, [])

    def _act_call_path(self, case: Case, model: ProgramModel, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        ann = self.annotations.load(case.case_id)
        src_q = p.get("source") or (hex(model.entry) if model.entry else None)
        if not src_q:
            raise ValueError("call_path needs 'source' (defaults to the entry point when known).")
        s = self._resolve_one(model, src_q, what="source")
        d = self._resolve_one(model, p.get("target"), what="target")
        src = s["addr"] if s["addr"] in model.fn_by_addr else model.function_start_for(int(s["addr"]))
        dst = d["addr"] if (d["addr"] in model.fn_by_addr or d["addr"] in model.imp_by_addr) else model.function_start_for(int(d["addr"]))
        if src is None or dst is None:
            raise ValueError("source and target must resolve to functions/imports.")
        paths = model.shortest_paths(int(src), int(dst), max_nodes=int(p.get("max_nodes") or 20000))
        rendered = [[(self._fn_label(case, model, a, ann) or {}).get("name", hex(a)) for a in path] for path in paths]
        lims = [] if paths else [
            "No static call path found (indirect calls, callbacks, vtables or TLS/thread entry points may connect them)."
        ]
        return ({"source": self._fn_label(case, model, int(src), ann), "target": d, "paths_found": len(paths),
                 "shortest_length": len(paths[0]) - 1 if paths else None, "paths": [" -> ".join(r) for r in rendered]},
                {"paths": [[hex(a) for a in path] for path in paths]}, lims)

    def _act_string_refs(self, case: Case, model: ProgramModel, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        ann = self.annotations.load(case.case_id)
        flt = str(p.get("filter") or p.get("target") or "").strip().lower()
        rows = []
        for s in model.strings:
            text = str(s.get("string") or "")
            if flt:
                if flt not in text.lower():
                    continue
            elif not is_readable(text) or len(text) < 5:
                continue
            refs = model.xrefs_to_idx.get(int(s["vaddr"]), [])
            fns = sorted({x.get("from_fcn") for x in refs if x.get("from_fcn") is not None})
            rows.append({
                "string": text[:200], "vaddr": hex(int(s["vaddr"])), "section": s.get("section"),
                "ref_count": len(refs), "functions": [self._fn_label(case, model, f, ann) for f in fns[:10]],
            })
        rows.sort(key=lambda r: (-r["ref_count"], r["vaddr"]))
        unref = sum(1 for r in rows if r["ref_count"] == 0)
        return ({"results_count": len(rows), "unreferenced_strings": unref,
                 "top_results": [{"string": r["string"][:80], "functions": [f["name"] for f in r["functions"] if f][:4]}
                                 for r in rows[:15]]},
                {"results": rows},
                (["Strings without references may be reached through computed addresses (absence ≠ unused)."] if unref else []))

    # ------------------------------------------------------------------ byte-level actions
    def _act_find_bytes(self, case: Case, model: ProgramModel | None, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        rx = _hexpat_to_regex(str(p.get("pattern") or ""))
        target = Path(case.target.path)
        raw = target.read_bytes()
        layout = self._layout(target)
        ann = self.annotations.load(case.case_id)
        cached_model, _, _ = self.get_model(case, allow_build=False)
        results = []
        for m in rx.finditer(raw):
            off = m.start()
            va, sec = self._off_to_va(layout, off)
            row: dict[str, Any] = {"offset": hex(off), "va": hex(va) if va is not None else None, "section": sec,
                                   "bytes": m.group(0)[:32].hex(" ")}
            if cached_model is not None and va is not None:
                fs = cached_model.function_start_for(va)
                if fs is not None:
                    row["function"] = self._fn_label(case, cached_model, fs, ann)
            results.append(row)
            if len(results) >= 1000:
                break
        lims = [] if len(results) < 1000 else ["Result cap of 1000 matches reached."]
        return ({"results_count": len(results), "top_results": results[:20]}, {"results": results}, lims)

    def _act_find_instructions(self, case: Case, model: ProgramModel | None, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        import capstone

        rx = _insn_pattern_to_regex(str(p.get("pattern") or ""))
        in_loop = bool(p.get("in_loop"))
        max_scan = int(p.get("max_scan_bytes") or 8 * 1024 * 1024)
        target = Path(case.target.path)
        raw = target.read_bytes()
        layout = self._layout(target)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if layout["is64"] else capstone.CS_MODE_32)
        md.skipdata = True
        ann = self.annotations.load(case.case_id)
        cached_model, _, _ = self.get_model(case, allow_build=False)
        results: list[dict[str, Any]] = []
        scanned = 0
        lims: list[str] = []
        for s in layout["sections"]:
            if not s["exec"] or s["size"] == 0:
                continue
            budget = max(0, max_scan - scanned)
            if budget == 0:
                lims.append(f"Scan budget of {max_scan} bytes reached; raise max_scan_bytes to scan further.")
                break
            code = raw[s["paddr"] : s["paddr"] + min(s["size"], budget)]
            scanned += len(code)
            pending: list[dict[str, Any]] = []
            for addr, size, mnem, ops in md.disasm_lite(code, s["vaddr"]):
                text = f"{mnem} {ops}".strip()
                if pending:
                    for pr in list(pending):
                        pr["_left"] -= 1
                        if (mnem.startswith("j") and mnem != "jmp" or mnem.startswith("loop")) and ops.startswith("0x"):
                            try:
                                if int(ops, 16) <= int(pr["va"], 16):
                                    pr["in_loop"] = True
                                    results.append(pr)
                                    pending.remove(pr)
                                    continue
                            except ValueError:
                                pass
                        if pr["_left"] <= 0:
                            pending.remove(pr)
                if rx.match(text):
                    row = {"va": hex(addr), "section": s["name"], "insn": text}
                    if in_loop:
                        row["_left"] = 48
                        pending.append(row)
                    else:
                        results.append(row)
                if len(results) >= 500:
                    break
            if len(results) >= 500:
                lims.append("Result cap of 500 matches reached.")
                break
        for r in results:
            r.pop("_left", None)
            if cached_model is not None:
                fs = cached_model.function_start_for(int(r["va"], 16))
                if fs is not None:
                    r["function"] = self._fn_label(case, cached_model, fs, ann)
        if bool(case.target.is_packed_or_vm):
            lims.append("Packed/VM target: matches inside protector sections reflect VM handlers, not original logic.")
        return ({"results_count": len(results), "scanned_bytes": scanned, "in_loop_filter": in_loop,
                 "top_results": results[:20]}, {"results": results}, lims)

    def _act_read_bytes(self, case: Case, model: ProgramModel | None, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        import capstone

        target = Path(case.target.path)
        layout = self._layout(target)
        size = max(1, min(int(p.get("size") or 256), _MAX_READ))
        if p.get("offset") not in (None, ""):
            off = int(str(p["offset"]), 0)
            va, sec = self._off_to_va(layout, off)
        else:
            va = parse_address(p.get("address") or p.get("target"))
            if va is None:
                raise ValueError("read_bytes needs 'address' (VA, 0x...) or 'offset'.")
            off, sec = self._va_to_off(layout, va)
            if off is None:
                raise ValueError(f"VA {hex(va)} has no file backing (virtual-only/BSS or outside image).")
        with open(target, "rb") as fh:
            fh.seek(off)
            data = fh.read(size)
        rows = []
        for i in range(0, len(data), 16):
            chunk = data[i : i + 16]
            rows.append({
                "va": hex(va + i) if va is not None else None,
                "offset": hex(off + i),
                "hex": chunk.hex(" "),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
            })
        disasm = []
        if p.get("disasm", True) and va is not None:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if layout["is64"] else capstone.CS_MODE_32)
            for addr, sz, mnem, ops in md.disasm_lite(data, va):
                disasm.append(f"{addr:#x}: {mnem} {ops}".strip())
                if len(disasm) >= 80:
                    break
        return ({"va": hex(va) if va is not None else None, "offset": hex(off), "section": sec, "size": len(data),
                 "hexdump_preview": [f"{r['offset']}  {r['hex']}  {r['ascii']}" for r in rows[:16]],
                 "disasm_preview": disasm[:24]},
                {"hexdump": rows, "disasm": disasm}, [])

    def _act_resolve(self, case: Case, model: ProgramModel | None, p: dict[str, Any]) -> tuple[dict, dict, list[str]]:
        target = Path(case.target.path)
        layout = self._layout(target)
        ann = self.annotations.load(case.case_id)
        cached_model = model or self.get_model(case, allow_build=False)[0]
        out: dict[str, Any] = {}
        if p.get("offset") not in (None, ""):
            off = int(str(p["offset"]), 0)
            va, sec = self._off_to_va(layout, off)
            out.update({"offset": hex(off), "va": hex(va) if va is not None else None, "section": sec})
        else:
            va = parse_address(p.get("target") or p.get("address"))
            if va is None:
                if cached_model is None:
                    raise ValueError("Resolving a name needs the program model; run any navigation action first.")
                c = self._resolve_one(cached_model, p.get("target"))
                va = int(c["addr"])
                out["matched"] = c
            off, sec = self._va_to_off(layout, va)
            out.update({"va": hex(va), "offset": hex(off) if off is not None else None, "section": sec,
                        "rva": hex(va - layout["imagebase"]) if layout["imagebase"] else None})
        if va is not None:
            sec_obj = next((s for s in layout["sections"] if s["name"] == out.get("section")), None)
            if sec_obj:
                out["section_perm"] = sec_obj["perm"]
            if cached_model is not None:
                fs = cached_model.function_start_for(va)
                if fs is not None:
                    out["function"] = self._fn_label(case, cached_model, fs, ann)
                    out["function_offset"] = hex(va - fs)
                sym = cached_model.name_of(va)
                if sym:
                    out["symbol"] = sym
            lab = self.annotations.label_for(ann, va)
            if lab:
                out["annotations"] = lab
        return out, {"resolution": [out]}, []

    # ------------------------------------------------------------------ emulation (opt-in, E1)
    def _emulate(self, case: Case, p: dict[str, Any]) -> Evidence:
        from reatlas.analyzers import emulator

        if not emulator.emulation_enabled(self.config):
            raise FeatureDisabledError(emulator.disabled_message())
        if emulator.unicorn_version() is None:
            raise RuntimeError(
                "REATLAS_ENABLE_EMULATION is set but the optional engine 'unicorn' is not installed. "
                "Install it with `pip install \"reatlas[emu]\"` (or `uv pip install unicorn`) and restart."
            )
        t0 = time.monotonic()
        target = Path(case.target.path)
        raw = p.get("address") or p.get("target")
        addr = parse_address(raw)
        ann = self.annotations.load(case.case_id)
        model, _, _ = self.get_model(case, allow_build=False)
        if addr is None and raw:
            if model is None and not case.target.is_packed_or_vm:
                model, _, _ = self.get_model(case)
            if model is not None:
                c = model.resolve_target(str(raw))
                if c and c[0].get("addr") is not None:
                    addr = int(c[0]["addr"])
        if addr is None:
            raise ValueError("emulate needs 'address' (function VA 0x...) or a resolvable function name in 'target'.")
        args = p.get("args") or []
        if not isinstance(args, list):
            args = [args]
        report = emulator.FunctionEmulator(target).run(
            addr, args=args, convention=p.get("convention"), max_instructions=p.get("max_instructions"),
            timeout_ms=p.get("timeout_ms"),
        )
        lims = list(report.pop("limitations", []))
        api_calls = report.pop("api_calls", [])
        written = report.pop("written_ranges", [])
        strings = report.pop("decoded_strings", [])
        trace = report.pop("trace_tail", [])
        summary: dict[str, Any] = {
            "action": "emulate",
            "query": self._query("emulate", {**p, "address": hex(addr)}),
            **report,
            "epistemic_kind": "inference",
            "api_calls_preview": [f"{c['api']}({', '.join(c['args'][:4])}) -> {c['returned']}" for c in api_calls[:15]],
            "written_ranges_count": len(written),
            "written_ranges_preview": [
                {k: w[k] for k in ("va", "size", "region", "ascii_preview") if k in w} | (
                    {"strings": w["strings"][:3]} if w.get("strings") else {})
                for w in written[:10]
            ],
            "decoded_strings_preview": [s["string"][:120] for s in strings[:15]],
            "trace_tail_preview": trace[-12:],
            "results_count": len(written),
        }
        if model is not None:
            fs = model.function_start_for(addr)
            if fs is not None:
                summary["function"] = self._fn_label(case, model, fs, ann)
        if case.target.is_packed_or_vm and not case.target.is_memory_dump:
            lims.append("Packed/VM target: emulating protector code; prefer a memory-dump child case for payload logic.")
        facets = {"results": written, "api_calls": api_calls, "strings": strings, "trace": trace}
        completeness = CompletenessStatus.COMPLETE if report.get("returned") else CompletenessStatus.PARTIAL
        return self._evidence(case, "emulate", {**p, "address": hex(addr)}, summary, facets,
                              engine=str(report.get("engine") or "unicorn"), completeness=completeness,
                              limitations=lims, t0=t0)

    # ------------------------------------------------------------------ annotations
    def _annotation_action(self, case: Case, act: str, p: dict[str, Any]) -> dict[str, Any]:
        who = str(p.get("who") or "ai")
        ev = p.get("evidence_id")
        if act in ("rename", "comment", "bookmark", "tag"):
            addr_raw = p.get("address") or p.get("target")
            addr = parse_address(addr_raw)
            if addr is None and addr_raw:
                model, _, _ = self.get_model(case, allow_build=not case.target.is_packed_or_vm)
                if model is not None:
                    c = model.resolve_target(str(addr_raw))
                    if c and c[0].get("addr") is not None:
                        addr = int(c[0]["addr"])
            if addr is None:
                raise ValueError(f"'{act}' needs 'address' (VA 0x... or a resolvable function name).")
            if act == "rename":
                rec = self.annotations.rename(case.case_id, addr, str(p.get("name") or ""), kind=str(p.get("kind") or "function"),
                                              who=who, evidence_id=ev)
            elif act == "comment":
                rec = self.annotations.comment(case.case_id, addr, str(p.get("text") or p.get("comment") or ""), who=who, evidence_id=ev)
            elif act == "bookmark":
                rec = self.annotations.bookmark(case.case_id, addr, str(p.get("label") or p.get("text") or ""), who=who, evidence_id=ev)
            else:
                tags = p.get("tags") or ([p["tag"]] if p.get("tag") else [])
                if isinstance(tags, str):
                    tags = [t.strip() for t in tags.split(",") if t.strip()]
                rec = {"tags": self.annotations.tag(case.case_id, addr, list(tags), who=who, evidence_id=ev)}
            return {"action": act, "address": norm_addr(addr), "record": rec, "stats": self.annotations.stats(case.case_id)}
        if act == "list_annotations":
            data = self.annotations.load(case.case_id)
            rows = []
            addrs = sorted(set(data["names"]) | set(data["comments"]) | set(data["tags"]) | set(data["bookmarks"]),
                           key=lambda a: int(a, 16))
            for a in addrs:
                lab = self.annotations.label_for(data, a) or {}
                rec = data["names"].get(a) or {}
                rows.append({"address": a, **lab, **({"who": rec.get("who"), "evidence_id": rec.get("evidence_id")} if rec else {})})
            flt = str(p.get("filter") or "").lower()
            if flt:
                rows = [r for r in rows if flt in json.dumps(r).lower()]
            return {"action": act, "total": len(rows), "stats": self.annotations.stats(case.case_id), "items": rows}
        return self._export(case, p)

    def _export(self, case: Case, p: dict[str, Any]) -> dict[str, Any]:
        fmt = str(p.get("format") or "json").lower()
        data = self.annotations.load(case.case_id)
        exp_dir = self.case_store.case_dir(case.case_id) / "exports"
        exp_dir.mkdir(parents=True, exist_ok=True)
        module = case.target.filename
        layout = self._layout(Path(case.target.path)) if fmt == "x64dbg" else {"imagebase": 0}
        names = data["names"]
        comments = data["comments"]
        lims: list[str] = []
        safe_ident = re.compile(r"[^A-Za-z0-9_.]")
        if fmt == "r2":
            lines = ["# ReAtlas annotations for radare2 — load with: r2 -i <this_file> <binary>  (or `. <file>` inside r2)"]
            for a, rec in sorted(names.items(), key=lambda kv: int(kv[0], 16)):
                nm = safe_ident.sub("_", rec["name"])[:120]
                if rec.get("kind") == "function":
                    lines.append(f"af @ {a}")  # ensure the function exists even after a light `aa`
                    lines.append(f"afn {nm} @ {a}")
                else:
                    lines.append(f"f {nm} @ {a}")
            for a, items in sorted(comments.items(), key=lambda kv: int(kv[0], 16)):
                for c in items:
                    b64 = base64.b64encode(c["text"].encode("utf-8")).decode("ascii")
                    lines.append(f"CCu base64:{b64} @ {a}")
            out = exp_dir / f"{case.case_id}_annotations.r2"
            atomic_write_text(out, "\n".join(lines) + "\n")
        elif fmt in ("ghidra", "ghidra_script"):
            esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")  # noqa: E731
            body = []
            for a, rec in sorted(names.items(), key=lambda kv: int(kv[0], 16)):
                nm = safe_ident.sub("_", rec["name"])[:120]
                body.append(f'        rename(0x{int(a, 16):x}L, "{esc(nm)}", {"true" if rec.get("kind") == "function" else "false"});')
            for a, items in sorted(comments.items(), key=lambda kv: int(kv[0], 16)):
                txt = " | ".join(c["text"] for c in items)
                body.append(f'        comment(0x{int(a, 16):x}L, "{esc(txt)}");')
            java = (
                "// ReAtlas annotations import script (GhidraScript, Java). Generated for case " + case.case_id + "\n"
                "// Usage: copy into a Ghidra script dir and run on the program, or analyzeHeadless ... -postScript ReAtlasImportAnnotations.java\n"
                "import ghidra.app.script.GhidraScript;\n"
                "import ghidra.program.model.address.Address;\n"
                "import ghidra.program.model.listing.Function;\n"
                "import ghidra.program.model.symbol.SourceType;\n\n"
                "public class ReAtlasImportAnnotations extends GhidraScript {\n"
                "    private void rename(long va, String name, boolean isFunction) throws Exception {\n"
                "        Address a = toAddr(va);\n"
                "        Function f = isFunction ? getFunctionAt(a) : null;\n"
                "        if (f != null) { f.setName(name, SourceType.USER_DEFINED); }\n"
                "        else { createLabel(a, name, true); }\n"
                "    }\n"
                "    private void comment(long va, String text) throws Exception {\n"
                "        setEOLComment(toAddr(va), text);\n"
                "    }\n"
                "    @Override\n"
                "    public void run() throws Exception {\n" + "\n".join(body) + "\n"
                '        println("ReAtlas: applied ' + str(len(names)) + ' names and ' + str(sum(len(v) for v in comments.values())) + ' comments");\n'
                "    }\n}\n"
            )
            out = exp_dir / "ReAtlasImportAnnotations.java"
            atomic_write_text(out, java)
        elif fmt == "x64dbg":
            ib = int(layout.get("imagebase") or 0)
            mod = module.lower()
            doc = {
                "labels": [{"module": mod, "address": hex(int(a, 16) - ib), "manual": True,
                            "text": safe_ident.sub("_", rec["name"])[:120]} for a, rec in names.items()],
                "comments": [{"module": mod, "address": hex(int(a, 16) - ib), "manual": True,
                              "text": " | ".join(c["text"] for c in items)[:500]} for a, items in comments.items()],
                "bookmarks": [{"module": mod, "address": hex(int(a, 16) - ib), "manual": True}
                              for a in data["bookmarks"]],
            }
            out = exp_dir / f"{Path(module).stem}.reatlas.dd64.json"
            atomic_write_text(out, json.dumps(doc, indent=1) + "\n")
            lims.append(
                "x64dbg database layout (labels/comments/bookmarks with module, RVA hex 'address', manual, text) was NOT "
                "verified on this machine (x64dbg not installed, no local docs, web lookup unavailable). Merge it into "
                "the program's .dd64 manually and check in x64dbg before relying on it."
            )
        elif fmt == "json":
            out = exp_dir / f"{case.case_id}_annotations.json"
            atomic_write_text(out, json.dumps({"case_id": case.case_id, "sha256": case.target.sha256, **data},
                                              indent=1, ensure_ascii=False) + "\n")
        else:
            raise ValueError("format must be one of: r2, ghidra_script, x64dbg, json.")
        return {"action": "export_annotations", "format": fmt, "path": str(out), "size_bytes": out.stat().st_size,
                "names": len(names), "comments": sum(len(v) for v in comments.values()), "limitations": lims,
                "format_verified": fmt != "x64dbg"}
