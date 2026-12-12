"""Reproducible quantitative benchmark suite for ReAtlas (`reatlas`).

SCIENTIFIC PRINCIPLE: ZERO fabricated or hand-estimated numbers.
Every metric reported in `docs/benchmark_results.json`, `docs/BENCHMARK.md`, and
`docs/benchmark_report.html` is measured live on this host by:
- Experiment A: Inspecting live `create_mcp_server().list_tools()` for ReAtlas vs. static Python AST
  schema reconstruction of cloned repositories in `../refs/Arkana` and `../refs/Reversecore_MCP`.
- Experiment B: Measuring exact compact `ToolEnvelope` bytes/chars sent to the LLM vs. full persisted
  `Evidence` JSON bytes on disk across `hostname.exe`, `whoami.exe`, and `synthetic_multilayer_ps1.ps1`.
- Experiment C: Measuring Cold vs. Warm (`Ghidra -noanalysis`) vs. SHA-256 `ArtifactCache` latency in
  a clean isolated temporary `REATLAS_HOME`.
- Experiment D: Measuring 28 authorial YARA rules false-positive rate on Windows system binaries,
  anti-hallucination forged `evidence_id` blocking, and `yara-gen` dual validation.

Usage:
    python scripts/benchmark_reatlas.py              # Full benchmark (includes CAPA, FLOSS, Ghidra 12.2)
    python scripts/benchmark_reatlas.py --fast       # Fast mode for pytest/CI (skips CAPA/FLOSS/Ghidra)
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import html
import json
import platform
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked directly as `python scripts/benchmark_reatlas.py`
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from reatlas import __version__
from reatlas.core.config import ReAtlasConfig
from reatlas.mcp_server.server import create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices

HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")
WHOAMI_EXE = Path(r"C:\Windows\System32\whoami.exe")
SYNTH_PS1 = REPO_ROOT / "tests" / "fixtures" / "synthetic_multilayer_ps1.ps1"
REFS_ROOT = REPO_ROOT.parent / "refs"


def approx_tokens(chars: int) -> int:
    """Standard ~4 characters/token approximation for JSON/English payloads."""
    return max(0, int(round(chars / 4.0)))


# ----------------------------------------------------------------------
# Experiment A: MCP Tool Catalog Overhead (Live ReAtlas vs. AST refs/)
# ----------------------------------------------------------------------
def _ast_type_to_json_type(ann: ast.AST | None) -> str:
    if ann is None:
        return "string"
    txt = ast.unparse(ann).lower()
    if "bool" in txt:
        return "boolean"
    if "int" in txt:
        return "integer"
    if "float" in txt:
        return "number"
    if "list" in txt or "sequence" in txt or "tuple" in txt:
        return "array"
    if "dict" in txt or "mapping" in txt:
        return "object"
    return "string"


def _function_ast_to_mcp_schema(name: str, node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    """Reconstruct the canonical MCP `Tool` JSON object from a Python function AST."""
    doc = (ast.get_docstring(node) or "").strip()
    args = node.args
    all_args = list(args.posonlyargs) + list(args.args)
    num_defaults = len(args.defaults)
    first_default_idx = len(all_args) - num_defaults

    props: dict[str, Any] = {}
    required: list[str] = []

    for idx, arg in enumerate(all_args):
        if arg.arg in ("self", "cls", "ctx", "context"):
            continue
        props[arg.arg] = {"type": _ast_type_to_json_type(arg.annotation)}
        if idx < first_default_idx:
            required.append(arg.arg)

    for kw_arg, kw_def in zip(args.kwonlyargs, args.kw_defaults):
        if kw_arg.arg in ("self", "cls", "ctx", "context"):
            continue
        props[kw_arg.arg] = {"type": _ast_type_to_json_type(kw_arg.annotation)}
        if kw_def is None:
            required.append(kw_arg.arg)

    return {
        "name": name,
        "description": doc,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required,
        },
    }


def _scan_arkana_catalog(arkana_root: Path) -> dict[str, Any]:
    mcp_dir = arkana_root / "arkana" / "mcp"
    if not mcp_dir.is_dir():
        return {"available": False, "path": str(arkana_root), "reason": "arkana/mcp directory not found"}

    schemas: list[dict[str, Any]] = []
    seen: set[str] = set()
    files_scanned = 0

    for py_file in sorted(mcp_dir.rglob("*.py")):
        files_scanned += 1
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            is_tool = any(
                "tool_decorator" in ast.unparse(dec)
                for dec in node.decorator_list
            )
            if is_tool and node.name not in seen:
                seen.add(node.name)
                schemas.append(_function_ast_to_mcp_schema(node.name, node))

    raw_json = json.dumps(schemas, ensure_ascii=False, separators=(",", ":"))
    return {
        "available": True,
        "repo": "JameZUK/Arkana",
        "method": "Static Python AST scan of @tool_decorator in refs/Arkana/arkana/mcp/",
        "files_scanned": files_scanned,
        "tools_count": len(schemas),
        "schema_bytes": len(raw_json.encode("utf-8")),
        "schema_chars": len(raw_json),
        "approx_tokens": approx_tokens(len(raw_json)),
        "avg_bytes_per_tool": round(len(raw_json.encode("utf-8")) / max(1, len(schemas)), 1),
    }


def _scan_reversecore_catalog(rev_root: Path) -> dict[str, Any]:
    tools_dir = rev_root / "reversecore_mcp" / "tools"
    if not tools_dir.is_dir():
        return {"available": False, "path": str(rev_root), "reason": "reversecore_mcp/tools directory not found"}

    # Pass 1: index all function AST nodes inside reversecore_mcp/tools/
    func_index: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    decorated_tools: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    registered_calls: list[tuple[str, str]] = []  # (registered_name, fn_name)
    files_scanned = 0

    for py_file in sorted(tools_dir.rglob("*.py")):
        files_scanned += 1
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_index.setdefault(node.name, node)
                for dec in node.decorator_list:
                    dec_str = ast.unparse(dec)
                    if ".tool" in dec_str and not dec_str.startswith(("handle_tool", "cache_tool")):
                        decorated_tools[node.name] = node
            elif isinstance(node, ast.Call):
                # Pattern 1: mcp_server.tool(fn_name)
                if isinstance(node.func, ast.Attribute) and node.func.attr == "tool":
                    if node.args and isinstance(node.args[0], ast.Name):
                        fn = node.args[0].id
                        registered_calls.append((fn, fn))
                # Pattern 2: mcp_server.tool(name="alias")(fn_name)
                elif (
                    isinstance(node.func, ast.Call)
                    and isinstance(node.func.func, ast.Attribute)
                    and node.func.func.attr == "tool"
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                ):
                    fn = node.args[0].id
                    alias = fn
                    for kw in node.func.keywords:
                        if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            alias = kw.value.value
                    registered_calls.append((alias, fn))

    schemas: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name, node in decorated_tools.items():
        if name not in seen:
            seen.add(name)
            schemas.append(_function_ast_to_mcp_schema(name, node))
    for reg_name, fn_name in registered_calls:
        if reg_name in seen:
            continue
        seen.add(reg_name)
        fnode = func_index.get(fn_name)
        if fnode is not None:
            schemas.append(_function_ast_to_mcp_schema(reg_name, fnode))
        else:
            schemas.append(
                {
                    "name": reg_name,
                    "description": "",
                    "inputSchema": {"type": "object", "properties": {}, "required": []},
                }
            )

    raw_json = json.dumps(schemas, ensure_ascii=False, separators=(",", ":"))
    return {
        "available": True,
        "repo": "sjkim1127/Reversecore_MCP",
        "method": "Static Python AST scan of @mcp.tool & mcp_server.tool(...) registrations in refs/Reversecore_MCP/reversecore_mcp/tools/",
        "files_scanned": files_scanned,
        "tools_count": len(schemas),
        "schema_bytes": len(raw_json.encode("utf-8")),
        "schema_chars": len(raw_json),
        "approx_tokens": approx_tokens(len(raw_json)),
        "avg_bytes_per_tool": round(len(raw_json.encode("utf-8")) / max(1, len(schemas)), 1),
    }


def run_experiment_a(tmp_home: Path) -> dict[str, Any]:
    """Measure live ReAtlas MCP tool catalog vs. local cloned reference repositories."""
    cfg = ReAtlasConfig(home_dir=tmp_home / "exp_a")
    server, _svc = create_mcp_server(cfg)

    async def _fetch() -> tuple[list[dict[str, Any]], int]:
        tools = await server.list_tools()
        prompts = await server.list_prompts()
        serialized: list[dict[str, Any]] = []
        for t in tools:
            schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
            serialized.append(
                {
                    "name": str(t.name),
                    "description": str(t.description or ""),
                    "inputSchema": schema,
                }
            )
        return serialized, len(prompts)

    reatlas_schemas, prompt_count = asyncio.run(_fetch())
    reatlas_json = json.dumps(reatlas_schemas, ensure_ascii=False, separators=(",", ":"))
    reatlas_bytes = len(reatlas_json.encode("utf-8"))
    reatlas_chars = len(reatlas_json)
    reatlas_tokens = approx_tokens(reatlas_chars)

    reatlas_entry = {
        "available": True,
        "repo": "ReAtlas (live)",
        "method": "Live `create_mcp_server().list_tools()` compact JSON serialization",
        "tools_count": len(reatlas_schemas),
        "prompts_count": prompt_count,
        "schema_bytes": reatlas_bytes,
        "schema_chars": reatlas_chars,
        "approx_tokens": reatlas_tokens,
        "avg_bytes_per_tool": round(reatlas_bytes / max(1, len(reatlas_schemas)), 1),
    }

    arkana = _scan_arkana_catalog(REFS_ROOT / "Arkana")
    reversecore = _scan_reversecore_catalog(REFS_ROOT / "Reversecore_MCP")

    comparisons: dict[str, Any] = {}
    for key, ref in (("arkana", arkana), ("reversecore_mcp", reversecore)):
        if ref.get("available") and ref.get("schema_bytes", 0) > 0:
            comparisons[key] = {
                "tools_ratio": round(ref["tools_count"] / max(1, len(reatlas_schemas)), 2),
                "token_reduction_pct": round((1.0 - reatlas_tokens / max(1, ref["approx_tokens"])) * 100.0, 2),
                "bytes_saved": ref["schema_bytes"] - reatlas_bytes,
                "tokens_saved": ref["approx_tokens"] - reatlas_tokens,
            }

    return {
        "token_formula": "approx_tokens = round(chars / 4)",
        "reatlas": reatlas_entry,
        "arkana": arkana,
        "reversecore_mcp": reversecore,
        "comparisons": comparisons,
    }


# ----------------------------------------------------------------------
# Experiment B: Context Economy (Summary-First Envelope vs. Raw Disk Evidence)
# ----------------------------------------------------------------------
def _measure_tool_economy(svc: ReAtlasServices, tool_label: str, env: Any) -> dict[str, Any]:
    env_json = env.model_dump_json()
    env_chars = len(env_json)
    env_bytes = len(env_json.encode("utf-8"))

    raw_bytes = env_bytes
    raw_chars = env_chars
    facets_bytes = 0
    if env.evidence_id and env.case_id:
        ev_obj = svc.evidence_store.get_evidence(env.evidence_id, case_id=env.case_id)
        if ev_obj is not None:
            raw_json = ev_obj.model_dump_json()
            raw_chars = len(raw_json)
            raw_bytes = len(raw_json.encode("utf-8"))
            facets_json = json.dumps(ev_obj.facets, ensure_ascii=False, separators=(",", ":"), default=str)
            facets_bytes = len(facets_json.encode("utf-8"))

    effective_raw = max(raw_bytes, env_bytes)
    reduction_pct = round((1.0 - (env_bytes / max(1, effective_raw))) * 100.0, 2)
    return {
        "tool": tool_label,
        "ok": bool(env.ok),
        "evidence_id": env.evidence_id,
        "engine": (env.summary or {}).get("provenance", {}).get("engine") if isinstance(env.summary, dict) else None,
        "raw_evidence_bytes": raw_bytes,
        "raw_facets_bytes": facets_bytes,
        "raw_tokens": approx_tokens(raw_chars),
        "envelope_bytes": env_bytes,
        "envelope_chars": env_chars,
        "envelope_tokens": approx_tokens(env_chars),
        "within_8kb_soft_cap": env_chars <= 8000,
        "within_32kb_hard_cap": env_bytes <= 32768,
        "bytes_saved": max(0, raw_bytes - env_bytes),
        "reduction_pct": reduction_pct,
    }


def run_experiment_b(tmp_home: Path, *, fast: bool) -> dict[str, Any]:
    """Measure summary-first ToolEnvelope vs. full disk-retained Evidence across 3 real targets."""
    cfg = ReAtlasConfig(home_dir=tmp_home / "exp_b")
    svc = ReAtlasServices(cfg)

    targets: list[tuple[str, Path, bool]] = []
    if HOSTNAME_EXE.is_file():
        targets.append(("hostname.exe", HOSTNAME_EXE, True))
    if WHOAMI_EXE.is_file():
        targets.append(("whoami.exe", WHOAMI_EXE, True))
    if SYNTH_PS1.is_file():
        targets.append(("synthetic_multilayer_ps1.ps1", SYNTH_PS1, False))

    per_target: list[dict[str, Any]] = []
    grand_raw_bytes = 0
    grand_env_bytes = 0
    grand_raw_tokens = 0
    grand_env_tokens = 0
    all_within_budget = True

    for label, path, is_native in targets:
        opened = svc.case_manage(action="open", target_path=str(path))
        cid = opened.case_id
        assert cid is not None

        rows: list[dict[str, Any]] = []
        rows.append(_measure_tool_economy(svc, "triage_binary", svc.triage_binary(case_id=cid)))
        rows.append(_measure_tool_economy(svc, "detect_protections", svc.detect_protections(case_id=cid, deep=True)))

        if not fast and is_native:
            rows.append(_measure_tool_economy(svc, "analyze_capabilities", svc.analyze_capabilities(case_id=cid, timeout_sec=120)))

        use_floss = (not fast) and is_native
        rows.append(
            _measure_tool_economy(
                svc,
                "extract_strings_iocs",
                svc.extract_strings_iocs(case_id=cid, use_floss=use_floss, timeout_sec=120),
            )
        )

        units_env = svc.list_code_units(case_id=cid, sort_by="relevance", offset=0, limit=25)
        rows.append(_measure_tool_economy(svc, "list_code_units", units_env))

        if is_native:
            # Pick entry or first real function for inspect_code
            unit_target = "entry"
            if units_env.page and units_env.page.items:
                first_u = units_env.page.items[0]
                if isinstance(first_u, dict) and first_u.get("unit_id"):
                    unit_target = str(first_u["unit_id"])
            insp_env = svc.inspect_code(case_id=cid, unit_id=unit_target, mode="both", engine="radare2", offset=0, limit=60)
        else:
            insp_env = svc.inspect_code(case_id=cid, unit_id="deepest", mode="both", offset=0, limit=60)
        rows.append(_measure_tool_economy(svc, "inspect_code", insp_env))

        t_raw = sum(r["raw_evidence_bytes"] for r in rows)
        t_env = sum(r["envelope_bytes"] for r in rows)
        t_raw_tok = sum(r["raw_tokens"] for r in rows)
        t_env_tok = sum(r["envelope_tokens"] for r in rows)
        if any(not (r["within_8kb_soft_cap"] and r["within_32kb_hard_cap"]) for r in rows):
            all_within_budget = False

        grand_raw_bytes += t_raw
        grand_env_bytes += t_env
        grand_raw_tokens += t_raw_tok
        grand_env_tokens += t_env_tok

        per_target.append(
            {
                "target": label,
                "size_bytes": path.stat().st_size,
                "tools": rows,
                "total_raw_bytes": t_raw,
                "total_envelope_bytes": t_env,
                "total_raw_tokens": t_raw_tok,
                "total_envelope_tokens": t_env_tok,
                "reduction_pct": round((1.0 - t_env / max(1, t_raw)) * 100.0, 2),
            }
        )

    return {
        "fast_mode": fast,
        "targets": per_target,
        "overall": {
            "total_raw_bytes": grand_raw_bytes,
            "total_envelope_bytes": grand_env_bytes,
            "bytes_saved": max(0, grand_raw_bytes - grand_env_bytes),
            "total_raw_tokens": grand_raw_tokens,
            "total_envelope_tokens": grand_env_tokens,
            "tokens_saved": max(0, grand_raw_tokens - grand_env_tokens),
            "reduction_pct": round((1.0 - grand_env_bytes / max(1, grand_raw_bytes)) * 100.0, 2),
            "all_envelopes_within_budget": all_within_budget,
        },
    }


# ----------------------------------------------------------------------
# Experiment C: Latency Speedup (Cold vs. Warm -noanalysis vs. Cache SHA-256)
# ----------------------------------------------------------------------
def _timed_ms(fn) -> tuple[float, Any]:
    t0 = time.perf_counter()
    res = fn()
    dt = (time.perf_counter() - t0) * 1000.0
    return round(dt, 2), res


def run_experiment_c(tmp_home: Path, *, fast: bool) -> dict[str, Any]:
    """Measure Cold vs. Cache Hit (SHA-256) and Ghidra 12.2 Cold vs. Warm (-noanalysis) vs. Cache."""
    if not HOSTNAME_EXE.is_file():
        return {"skipped": True, "reason": "Windows hostname.exe not present"}

    cfg = ReAtlasConfig(home_dir=tmp_home / "exp_c")
    svc = ReAtlasServices(cfg)
    cid = svc.case_manage(action="open", target_path=str(HOSTNAME_EXE)).case_id
    assert cid is not None

    stages: list[dict[str, Any]] = []

    def _bench_pair(name: str, fn) -> Any:
        cold_ms, res1 = _timed_ms(fn)
        warm_ms, res2 = _timed_ms(fn)
        cached_flag = bool((res2.summary or {}).get("cached")) if res2.ok else False
        speedup = round(cold_ms / max(0.1, warm_ms), 2)
        stages.append(
            {
                "stage": name,
                "engine": (res1.summary or {}).get("provenance", {}).get("engine"),
                "cold_ms": cold_ms,
                "cache_hit_ms": warm_ms,
                "cache_hit_confirmed": cached_flag,
                "speedup_x": speedup,
            }
        )
        return res1

    _bench_pair("triage_binary (LIEF)", lambda: svc.triage_binary(case_id=cid))
    _bench_pair("detect_protections (DIE 4.0)", lambda: svc.detect_protections(case_id=cid, deep=True))
    units_res = _bench_pair("list_code_units (Radare2)", lambda: svc.list_code_units(case_id=cid, sort_by="relevance", limit=30))

    if not fast:
        _bench_pair("analyze_capabilities (Mandiant CAPA)", lambda: svc.analyze_capabilities(case_id=cid, timeout_sec=120))
        _bench_pair("extract_strings_iocs (Mandiant FLOSS)", lambda: svc.extract_strings_iocs(case_id=cid, use_floss=True, timeout_sec=120))

    ghidra_metrics: dict[str, Any] = {"skipped": fast, "reason": "--fast enabled" if fast else None}
    if not fast:
        # Pick 2 distinct real function targets: entry + a second non-external function
        second_unit = "entry"
        if units_res.ok and units_res.page and units_res.page.items:
            for item in units_res.page.items:
                uid = str(item.get("unit_id") or "")
                uname = str(item.get("name") or "")
                if uid and uid.lower() != "entry" and "imp." not in uname.lower():
                    second_unit = uid
                    break

        cold_ms, g_cold = _timed_ms(
            lambda: svc.inspect_code(case_id=cid, unit_id="entry", mode="both", engine="ghidra", limit=60)
        )
        warm_ms, g_warm = _timed_ms(
            lambda: svc.inspect_code(case_id=cid, unit_id=second_unit, mode="both", engine="ghidra", limit=60)
        )
        cache_ms, g_cache = _timed_ms(
            lambda: svc.inspect_code(case_id=cid, unit_id="entry", mode="both", engine="ghidra", limit=60)
        )
        ghidra_metrics = {
            "skipped": False,
            "cold_unit": "entry",
            "warm_unit": second_unit,
            "cold_engine": (g_cold.summary or {}).get("provenance", {}).get("engine"),
            "warm_engine": (g_warm.summary or {}).get("provenance", {}).get("engine"),
            "cold_ms": cold_ms,
            "warm_noanalysis_ms": warm_ms,
            "cache_hit_ms": cache_ms,
            "warm_speedup_x": round(cold_ms / max(0.1, warm_ms), 2),
            "cache_speedup_x": round(cold_ms / max(0.1, cache_ms), 2),
            "cold_ok": bool(g_cold.ok),
            "warm_ok": bool(g_warm.ok),
            "cache_hit_confirmed": bool((g_cache.summary or {}).get("cached")),
        }

    return {
        "fast_mode": fast,
        "target": "hostname.exe",
        "stages": stages,
        "ghidra_persistence": ghidra_metrics,
    }


# ----------------------------------------------------------------------
# Experiment D: Epistemic & Security Resilience
# ----------------------------------------------------------------------
def run_experiment_d(tmp_home: Path) -> dict[str, Any]:
    """Verify 28 YARA rules 0% FP, forged evidence_id blocking, and yara-gen dual validation."""
    cfg = ReAtlasConfig(home_dir=tmp_home / "exp_d")
    svc = ReAtlasServices(cfg)

    # 1. 28 Authorial YARA rules FP check on Windows system binaries
    yara_results: list[dict[str, Any]] = []
    rules_compiled = 0
    for label, path in (("hostname.exe", HOSTNAME_EXE), ("whoami.exe", WHOAMI_EXE)):
        if not path.is_file():
            continue
        env = svc.scan_yara(target_path=str(path), category="all")
        s = env.summary or {}
        rules_compiled = max(rules_compiled, int(s.get("rules_compiled") or 0))
        yara_results.append(
            {
                "target": label,
                "matches": int(s.get("match_count") or 0),
                "scan_time_ms": int(s.get("scan_time_ms") or 0),
            }
        )
    total_fp = sum(r["matches"] for r in yara_results)
    total_checks = max(1, rules_compiled * len(yara_results))
    fp_rate_pct = round((total_fp / total_checks) * 100.0, 4)

    # 2. Epistemic anti-hallucination guard (missing evidence_id + forged evidence_id)
    target_for_nb = SYNTH_PS1 if SYNTH_PS1.is_file() else HOSTNAME_EXE
    cid = svc.case_manage(action="open", target_path=str(target_for_nb)).case_id
    assert cid is not None
    missing_env = svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "benchmark_check",
            "title": "Unanchored claim",
            "detail": "Must be rejected by Pydantic epistemic invariant.",
            "evidence_ids": [],
        },
    )
    forged_env = svc.notebook_record(
        case_id=cid,
        action="add_finding",
        finding={
            "epistemic_kind": "observation",
            "category": "benchmark_check",
            "title": "Forged anchor claim",
            "detail": "Must be rejected by InvestigationNotebook EvidenceAnchorError.",
            "evidence_ids": ["ev_forged_deadbeef99"],
        },
    )

    # 3. yara-gen dual validation on synthetic_multilayer_ps1.ps1
    yg_summary: dict[str, Any] = {}
    if SYNTH_PS1.is_file():
        yg_env = svc.generate_yara_rule(str(SYNTH_PS1), rule_name="ReAtlas_Bench_AutoRule")
        yg_summary = {
            "ok": bool(yg_env.ok),
            "rule_name": (yg_env.summary or {}).get("rule_name"),
            "duration_ms": (yg_env.summary or {}).get("duration_ms"),
            "validation": (yg_env.summary or {}).get("validation"),
        }

    return {
        "yara_28_rules_benign_check": {
            "rules_compiled": rules_compiled,
            "targets": yara_results,
            "total_false_positives": total_fp,
            "fp_rate_pct": fp_rate_pct,
        },
        "anti_hallucination_guards": {
            "missing_evidence_id_blocked": (not missing_env.ok) and (missing_env.error is not None),
            "missing_error_code": missing_env.error.code if missing_env.error else None,
            "forged_evidence_id_blocked": (not forged_env.ok) and (forged_env.error is not None),
            "forged_error_code": forged_env.error.code if forged_env.error else None,
        },
        "yara_gen_dual_validation": yg_summary,
    }


# ----------------------------------------------------------------------
# Markdown Report Generator (`docs/BENCHMARK.md`)
# ----------------------------------------------------------------------
def render_benchmark_markdown(results: dict[str, Any]) -> str:
    env = results["environment"]
    exp_a = results["experiment_a_catalog_overhead"]
    exp_b = results["experiment_b_context_economy"]
    exp_c = results["experiment_c_latency_speedup"]
    exp_d = results["experiment_d_epistemic_security"]

    ra = exp_a["reatlas"]
    ark = exp_a["arkana"]
    rev = exp_a["reversecore_mcp"]

    lines: list[str] = [
        "# ReAtlas (`reatlas`) — Quantitative Benchmark Report",
        "",
        f"> **Generated**: `{results['generated_at']}` | **Mode**: `{'FAST' if results['fast_mode'] else 'FULL (Real CAPA, FLOSS, DIE, Radare2 & Ghidra 12.2)'}`",
        f"> **Host**: `{env['platform']}` | **Python**: `{env['python_version']}` | **ReAtlas**: `v{env['reatlas_version']}`",
        f"> **Reproduce**: `python scripts/benchmark_reatlas.py` (raw auditable data: `docs/benchmark_results.json`)",
        "",
        "**Methodology**: Zero hand-estimated metrics. ReAtlas tool schemas are measured directly from live `create_mcp_server().list_tools()`, reference repositories (`Arkana`, `Reversecore_MCP`) are measured via static Python AST schema reconstruction on the exact cloned trees in `../refs/`, and token estimates use `approx_tokens = round(chars / 4)` alongside exact UTF-8 byte counts.",
        "",
        "---",
        "",
        "## Experiment A — MCP Catalog Overhead (Before the 1st Prompt)",
        "",
        "| MCP Server | Tools Registered | Schema Size (Bytes) | Approx. Tokens (`chars/4`) | Avg Bytes / Tool | Methodology |",
        "|---|---:|---:|---:|---:|---|",
        f"| **ReAtlas** | **{ra['tools_count']}** (+{ra['prompts_count']} prompts) | **{ra['schema_bytes']:,}** | **{ra['approx_tokens']:,}** | {ra['avg_bytes_per_tool']:.1f} | Live `list_tools()` |",
    ]
    if ark.get("available"):
        cmp_a = exp_a["comparisons"].get("arkana", {})
        lines.append(
            f"| `JameZUK/Arkana` | {ark['tools_count']} ({cmp_a.get('tools_ratio', 0)}×) | {ark['schema_bytes']:,} | {ark['approx_tokens']:,} (**-{cmp_a.get('token_reduction_pct', 0):.1f}%** by ReAtlas) | {ark['avg_bytes_per_tool']:.1f} | AST `@tool_decorator` |"
        )
    if rev.get("available"):
        cmp_r = exp_a["comparisons"].get("reversecore_mcp", {})
        lines.append(
            f"| `sjkim1127/Reversecore_MCP` | {rev['tools_count']} ({cmp_r.get('tools_ratio', 0)}×) | {rev['schema_bytes']:,} | {rev['approx_tokens']:,} (**-{cmp_r.get('token_reduction_pct', 0):.1f}%** by ReAtlas) | {rev['avg_bytes_per_tool']:.1f} | AST `.tool(...)` |"
        )

    ov = exp_b["overall"]
    lines.extend(
        [
            "",
            "---",
            "",
            "## Experiment B — Context Economy (Summary-First + Pagination vs. Full Disk Evidence)",
            "",
            f"- **Grand Total Raw Evidence (Disk)**: `{ov['total_raw_bytes']:,}` bytes (`{ov['total_raw_tokens']:,}` approx. tokens)",
            f"- **Grand Total ReAtlas `ToolEnvelope` (LLM Context)**: `{ov['total_envelope_bytes']:,}` bytes (`{ov['total_envelope_tokens']:,}` approx. tokens)",
            f"- **Overall Context Reduction**: **`{ov['reduction_pct']:.2f}%`** (`{ov['bytes_saved']:,}` bytes / `{ov['tokens_saved']:,}` approx. tokens saved)",
            f"- **All Envelopes Within `8 KB` Soft / `32 KB` Hard Budget**: `{ov['all_envelopes_within_budget']}`",
            "",
            "| Target | Tool | Engine | Raw Disk Evidence (B) | ReAtlas Envelope (B) | Bytes Saved | Context Reduction | Budget OK |",
            "|---|---|---|---:|---:|---:|---:|:---:|",
        ]
    )
    for tgt in exp_b["targets"]:
        for r in tgt["tools"]:
            ok_mark = "YES" if (r["within_8kb_soft_cap"] and r["within_32kb_hard_cap"]) else "NO"
            lines.append(
                f"| `{tgt['target']}` | `{r['tool']}` | `{r['engine'] or '-'}` | "
                f"{r['raw_evidence_bytes']:,} | {r['envelope_bytes']:,} | "
                f"{r['bytes_saved']:,} | **{r['reduction_pct']:.1f}%** | {ok_mark} |"
            )
        lines.append(
            f"| **`{tgt['target']}` Subtotal** | *all tools* | — | "
            f"**{tgt['total_raw_bytes']:,}** | **{tgt['total_envelope_bytes']:,}** | "
            f"**{tgt['total_raw_bytes'] - tgt['total_envelope_bytes']:,}** | **{tgt['reduction_pct']:.2f}%** | — |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## Experiment C — Latency Speedup (Cold vs. Warm `-noanalysis` vs. SHA-256 Cache)",
            "",
            "| Analysis Stage (`hostname.exe`) | Engine | Cold (ms) | SHA-256 Cache Hit (ms) | Speedup | Cache Confirmed |",
            "|---|---|---:|---:|---:|:---:|",
        ]
    )
    for st in exp_c.get("stages") or []:
        lines.append(
            f"| `{st['stage']}` | `{st['engine'] or '-'}` | {st['cold_ms']:,.2f} | "
            f"{st['cache_hit_ms']:,.2f} | **{st['speedup_x']:.1f}×** | {st['cache_hit_confirmed']} |"
        )

    gh = exp_c.get("ghidra_persistence") or {}
    if not gh.get("skipped") and gh.get("cold_ms"):
        lines.extend(
            [
                "",
                "### Ghidra 12.2 Headless Project Persistence (`hostname.exe`)",
                "",
                "| Phase | Target Unit | Latency (ms) | Speedup vs. Cold |",
                "|---|---|---:|---:|",
                f"| Cold (`-import -overwrite` + full analysis) | `{gh['cold_unit']}` | {gh['cold_ms']:,.2f} | 1.0× |",
                f"| Warm (`-process -noanalysis -readOnly` on 2nd function) | `{gh['warm_unit']}` | {gh['warm_noanalysis_ms']:,.2f} | **{gh['warm_speedup_x']:.2f}×** |",
                f"| Cache Hit (`ArtifactCache` SHA-256 on 1st function) | `{gh['cold_unit']}` | {gh['cache_hit_ms']:,.2f} | **{gh['cache_speedup_x']:,.1f}×** |",
            ]
        )

    y28 = exp_d["yara_28_rules_benign_check"]
    ah = exp_d["anti_hallucination_guards"]
    yg = exp_d["yara_gen_dual_validation"]
    yg_val = yg.get("validation") or {}

    lines.extend(
        [
            "",
            "---",
            "",
            "## Experiment D — Epistemic Discipline & Defensive Accuracy",
            "",
            f"- **28 Authorial YARA Rules on Benign Windows Binaries**: `{y28['rules_compiled']}` rules compiled, `{y28['total_false_positives']}` false positives across `{', '.join(t['target'] for t in y28['targets'])}` (**FP Rate = `{y28['fp_rate_pct']:.2f}%`**).",
            f"- **Anti-Hallucination Anchor Guards**: missing `evidence_id` blocked=`{ah['missing_evidence_id_blocked']}` (`{ah['missing_error_code']}`), forged `evidence_id` blocked=`{ah['forged_evidence_id_blocked']}` (`{ah['forged_error_code']}`).",
            f"- **Auto YARA Rule Generator (`yara-gen`)**: compiled=`{yg_val.get('compiled')}`, target match=`{yg_val.get('matched_target')}`, benign corpus tested=`{yg_val.get('benign_tested_count')}`, benign FPs=`{yg_val.get('benign_fp_count')}` (`{yg.get('duration_ms')} ms`).",
            "",
        ]
    )
    return "\n".join(lines)


# ----------------------------------------------------------------------
# 100% Offline Dark Mode HTML5 Visual Benchmark (`docs/benchmark_report.html`)
# ----------------------------------------------------------------------
def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _svg_horizontal_bar_chart(items: list[tuple[str, float, str, str]], *, max_val: float | None = None, unit: str = "") -> str:
    """Render a crisp, 100% offline inline SVG horizontal bar chart."""
    if not items:
        return '<p class="muted">No data.</p>'
    peak = max_val if max_val is not None else max((v for _, v, _, _ in items), default=1.0)
    peak = max(peak, 1.0)
    row_h = 34
    label_w = 240
    bar_max_w = 480
    val_w = 150
    svg_w = label_w + bar_max_w + val_w + 20
    svg_h = len(items) * row_h + 16

    rows_svg: list[str] = []
    for idx, (label, val, color, note) in enumerate(items):
        y = 8 + idx * row_h
        w = max(2.0, (val / peak) * bar_max_w)
        val_txt = f"{val:,.1f}{unit}" + (f" ({note})" if note else "")
        rows_svg.append(
            f'<text x="{label_w - 10}" y="{y + 18}" text-anchor="end" fill="#E6EBE4" font-size="11" font-family="monospace">{_esc(label[:34])}</text>'
            f'<rect x="{label_w}" y="{y + 5}" width="{bar_max_w}" height="18" fill="#050605" stroke="#252922" stroke-width="1"/>'
            f'<rect x="{label_w}" y="{y + 5}" width="{w:.1f}" height="18" fill="{color}"/>'
            f'<text x="{label_w + bar_max_w + 10}" y="{y + 18}" text-anchor="start" fill="#E6EBE4" font-size="11" font-family="monospace">{_esc(val_txt)}</text>'
        )

    return (
        f'<svg viewBox="0 0 {svg_w} {svg_h}" width="100%" height="{svg_h}" '
        'role="img" aria-label="Benchmark chart" style="display:block;max-width:100%">'
        + "".join(rows_svg)
        + "</svg>"
    )


def render_benchmark_html(results: dict[str, Any]) -> str:
    env = results["environment"]
    exp_a = results["experiment_a_catalog_overhead"]
    exp_b = results["experiment_b_context_economy"]
    exp_c = results["experiment_c_latency_speedup"]
    exp_d = results["experiment_d_epistemic_security"]

    ra = exp_a["reatlas"]
    ark = exp_a["arkana"]
    rev = exp_a["reversecore_mcp"]
    ov = exp_b["overall"]
    gh = exp_c.get("ghidra_persistence") or {}
    y28 = exp_d["yara_28_rules_benign_check"]
    ah = exp_d["anti_hallucination_guards"]
    yg = exp_d["yara_gen_dual_validation"]
    yg_val = yg.get("validation") or {}

    # Chart 1: MCP Catalog Tokens
    cat_bars: list[tuple[str, float, str, str]] = [
        (f"ReAtlas ({ra['tools_count']} tools)", float(ra["approx_tokens"]), "#00E676", "live"),
    ]
    if rev.get("available"):
        cat_bars.append((f"Reversecore_MCP ({rev['tools_count']} tools)", float(rev["approx_tokens"]), "#FFB800", "AST"))
    if ark.get("available"):
        cat_bars.append((f"Arkana ({ark['tools_count']} tools)", float(ark["approx_tokens"]), "#FF3B30", "AST"))
    chart_catalog = _svg_horizontal_bar_chart(cat_bars, unit=" tok")

    # Chart 2: Context Reduction % by Target
    ctx_bars: list[tuple[str, float, str, str]] = []
    for tgt in exp_b["targets"]:
        ctx_bars.append(
            (
                tgt["target"],
                float(tgt["reduction_pct"]),
                "#00E676" if tgt["reduction_pct"] >= 50 else "#FFB800",
                f"{tgt['total_envelope_bytes']:,} / {tgt['total_raw_bytes']:,} B",
            )
        )
    ctx_bars.append(("OVERALL COMBINED", float(ov["reduction_pct"]), "#00E676", f"{ov['tokens_saved']:,} tok saved"))
    chart_context = _svg_horizontal_bar_chart(ctx_bars, max_val=100.0, unit="%")

    # Chart 3: Latency (Cold vs Cache & Ghidra Cold/Warm/Cache)
    lat_bars: list[tuple[str, float, str, str]] = []
    for st in exp_c.get("stages") or []:
        lat_bars.append((f"{st['stage']} [COLD]", float(st["cold_ms"]), "#FFB800", "1.0x"))
        lat_bars.append((f"{st['stage']} [CACHE]", float(st["cache_hit_ms"]), "#00E676", f"{st['speedup_x']:.1f}x"))
    if not gh.get("skipped") and gh.get("cold_ms"):
        lat_bars.append(("Ghidra 12.2 [COLD -import]", float(gh["cold_ms"]), "#FF3B30", "1.0x"))
        lat_bars.append(("Ghidra 12.2 [WARM -noanalysis]", float(gh["warm_noanalysis_ms"]), "#FFB800", f"{gh['warm_speedup_x']:.2f}x"))
        lat_bars.append(("Ghidra 12.2 [SHA-256 CACHE]", float(gh["cache_hit_ms"]), "#00E676", f"{gh['cache_speedup_x']:.0f}x"))
    chart_latency = _svg_horizontal_bar_chart(lat_bars, unit=" ms")

    # Experiment B detail table
    b_rows: list[str] = []
    for tgt in exp_b["targets"]:
        for r in tgt["tools"]:
            b_rows.append(
                "<tr>"
                f"<td><code>{_esc(tgt['target'])}</code></td>"
                f"<td><code>{_esc(r['tool'])}</code></td>"
                f"<td><code>{_esc(r['engine'] or '-')}</code></td>"
                f"<td class='num'>{int(r['raw_evidence_bytes']):,}</td>"
                f"<td class='num'>{int(r['envelope_bytes']):,}</td>"
                f"<td class='num txt-ok'>{float(r['reduction_pct']):.1f}%</td>"
                f"<td><span class='badge badge-ok'>{'PASS' if r['within_8kb_soft_cap'] and r['within_32kb_hard_cap'] else 'OVER'}</span></td>"
                "</tr>"
            )

    ark_red = exp_a["comparisons"].get("arkana", {}).get("token_reduction_pct", 0.0)
    gh_speedup_str = f"{gh['warm_speedup_x']:.2f}x" if (not gh.get("skipped") and gh.get("warm_speedup_x")) else "fast-mode"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>ReAtlas Quantitative Benchmark Report</title>
<style>
:root {{
  --bg: #0B0C0A; --surface: #111310; --surface-alt: #161914; --well: #050605;
  --border: #252922; --border-strong: #394035; --text: #E6EBE4; --muted: #8C9689;
  --accent: #00E676; --accent-dim: rgba(0, 230, 118, 0.12);
  --warn: #FFB800; --warn-dim: rgba(255, 184, 0, 0.13);
  --danger: #FF3B30; --danger-dim: rgba(255, 59, 48, 0.14);
  --mono: 'JetBrains Mono', 'Cascadia Code', 'IBM Plex Mono', Consolas, monospace;
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--mono); font-size: 13px; line-height: 1.55; font-variant-numeric: tabular-nums; }}
.shell {{ max-width: 1280px; margin: 0 auto; padding: 24px 20px 48px; display: flex; flex-direction: column; gap: 18px; }}
.panel {{ background: var(--surface); border: 1px solid var(--border); padding: 18px 20px; }}
.exec-header {{ border-top: 2px solid var(--accent); }}
.brand-tag {{ font-size: 11px; font-weight: 700; letter-spacing: 0.12em; color: var(--accent); }}
h1 {{ margin: 6px 0; font-size: 22px; }}
h2 {{ margin: 0; font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; }}
.panel-head {{ display: flex; justify-content: space-between; align-items: baseline; padding-bottom: 10px; margin-bottom: 14px; border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 8px; }}
.muted, .head-note {{ color: var(--muted); font-size: 11px; }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 12px; }}
.kpi-card {{ background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--accent); padding: 14px 16px; }}
.kpi-warn {{ border-left-color: var(--warn); }}
.kpi-label {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
.kpi-value {{ font-size: 28px; font-weight: 700; margin: 4px 0 2px; }}
.kpi-sub {{ font-size: 11px; color: var(--muted); }}
.table-wrap {{ overflow-x: auto; }}
.data-table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
.data-table th, .data-table td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
.data-table th {{ font-size: 11px; text-transform: uppercase; color: var(--muted); background: var(--surface-alt); }}
.data-table th.num, .data-table td.num {{ text-align: right; }}
.txt-ok {{ color: var(--accent); font-weight: 700; }}
.badge {{ display: inline-block; font-size: 10px; font-weight: 700; padding: 2px 6px; border: 1px solid var(--border-strong); }}
.badge-ok {{ border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }}
.sec-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
.sec-box {{ background: var(--surface-alt); border: 1px solid var(--border); padding: 12px 14px; }}
.report-footer {{ display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); }}
</style>
</head>
<body>
<div class="shell">
  <header class="panel exec-header">
    <div class="brand-tag">REATLAS QUANTITATIVE BENCHMARK</div>
    <h1>Measured Context Economy, Catalog Footprint &amp; Engine Latency</h1>
    <div class="muted">
      Generated {_esc(results['generated_at'])} | Mode: {_esc('FAST' if results['fast_mode'] else 'FULL')} |
      Host: {_esc(env['platform'])} | Python {_esc(env['python_version'])} | ReAtlas v{_esc(env['reatlas_version'])}
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi-card"><div class="kpi-label">Closed MCP Tools</div><div class="kpi-value">{int(ra['tools_count'])}</div><div class="kpi-sub">-{ark_red:.1f}% catalog tokens vs Arkana</div></div>
    <div class="kpi-card"><div class="kpi-label">Context Reduction</div><div class="kpi-value">{float(ov['reduction_pct']):.1f}%</div><div class="kpi-sub">{int(ov['tokens_saved']):,} approx. tokens saved</div></div>
    <div class="kpi-card kpi-warn"><div class="kpi-label">Ghidra Warm Speedup</div><div class="kpi-value">{_esc(gh_speedup_str)}</div><div class="kpi-sub">-process -noanalysis project reuse</div></div>
    <div class="kpi-card"><div class="kpi-label">28 YARA Rules FP Rate</div><div class="kpi-value">{float(y28['fp_rate_pct']):.2f}%</div><div class="kpi-sub">{int(y28['total_false_positives'])} FPs on Windows system binaries</div></div>
    <div class="kpi-card"><div class="kpi-label">Epistemic Guards</div><div class="kpi-value">{'100%' if (ah['missing_evidence_id_blocked'] and ah['forged_evidence_id_blocked']) else 'PARTIAL'}</div><div class="kpi-sub">Missing &amp; forged evidence_id blocked</div></div>
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Experiment A — Initial MCP Catalog Token Footprint</h2><span class="head-note">Formula: approx_tokens = round(chars / 4)</span></div>
    {chart_catalog}
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Experiment B — Context Reduction (Summary-First Envelope vs. Disk Evidence)</h2><span class="head-note">Budget cap: 8,000 chars soft / 32,768 bytes hard</span></div>
    {chart_context}
    <div class="table-wrap" style="margin-top:16px">
      <table class="data-table">
        <thead><tr><th>Target</th><th>Tool</th><th>Engine</th><th class="num">Raw Disk (B)</th><th class="num">Envelope (B)</th><th class="num">Saved %</th><th>Budget</th></tr></thead>
        <tbody>{''.join(b_rows)}</tbody>
      </table>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Experiment C — Cold vs. Warm (-noanalysis) vs. SHA-256 Cache Latency</h2><span class="head-note">Target: hostname.exe (clean temporary REATLAS_HOME)</span></div>
    {chart_latency}
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Experiment D — Epistemic &amp; Security Resilience</h2><span class="head-note">Verified live against real binaries and fixtures</span></div>
    <div class="sec-grid">
      <div class="sec-box">
        <div class="kpi-label">28 Curated YARA Rules</div>
        <p>Compiled: <strong>{int(y28['rules_compiled'])}</strong> | Benign FPs: <strong>{int(y28['total_false_positives'])}</strong> ({float(y28['fp_rate_pct']):.2f}%)</p>
      </div>
      <div class="sec-box">
        <div class="kpi-label">Anti-Hallucination Notebook</div>
        <p>Empty anchor blocked: <strong>{_esc(ah['missing_evidence_id_blocked'])}</strong> ({_esc(ah['missing_error_code'])})<br>Forged ID blocked: <strong>{_esc(ah['forged_evidence_id_blocked'])}</strong> ({_esc(ah['forged_error_code'])})</p>
      </div>
      <div class="sec-box">
        <div class="kpi-label">Auto YARA Rule Generator</div>
        <p>Compiled: <strong>{_esc(yg_val.get('compiled'))}</strong> | Target Match: <strong>{_esc(yg_val.get('matched_target'))}</strong><br>Benign Corpus ({_esc(yg_val.get('benign_tested_count'))} files): <strong>{_esc(yg_val.get('benign_fp_count'))} FP</strong></p>
      </div>
    </div>
  </section>

  <footer class="report-footer">
    <span>ReAtlas v{_esc(env['reatlas_version'])} — Reproducible Benchmark (`python scripts/benchmark_reatlas.py`)</span>
    <span>100% offline self-contained HTML5 + inline SVG (zero external CDNs)</span>
  </footer>
</div>
</body>
</html>
"""


def run_benchmark(*, fast: bool = False, output_dir: Path | None = None) -> dict[str, Any]:
    out_dir = (output_dir or (REPO_ROOT / "docs")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    tmp_home = Path(tempfile.mkdtemp(prefix="reatlas_bench_"))
    try:
        exp_a = run_experiment_a(tmp_home)
        exp_b = run_experiment_b(tmp_home, fast=fast)
        exp_c = run_experiment_c(tmp_home, fast=fast)
        exp_d = run_experiment_d(tmp_home)
    finally:
        shutil.rmtree(tmp_home, ignore_errors=True)

    total_sec = round(time.perf_counter() - t0, 2)
    results = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "fast_mode": fast,
        "total_duration_sec": total_sec,
        "environment": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "reatlas_version": __version__,
        },
        "experiment_a_catalog_overhead": exp_a,
        "experiment_b_context_economy": exp_b,
        "experiment_c_latency_speedup": exp_c,
        "experiment_d_epistemic_security": exp_d,
    }

    (out_dir / "benchmark_results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "BENCHMARK.md").write_text(render_benchmark_markdown(results), encoding="utf-8")
    (out_dir / "benchmark_report.html").write_text(render_benchmark_html(results), encoding="utf-8")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ReAtlas reproducible quantitative benchmark suite.")
    parser.add_argument("--fast", action="store_true", help="Skip heavy CAPA/FLOSS/Ghidra stages for quick CI tests.")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "docs", help="Output directory for JSON/MD/HTML.")
    args = parser.parse_args()

    res = run_benchmark(fast=args.fast, output_dir=args.output_dir)
    ov = res["experiment_b_context_economy"]["overall"]
    ra = res["experiment_a_catalog_overhead"]["reatlas"]
    print(
        f"[ReAtlas Benchmark DONE in {res['total_duration_sec']}s] "
        f"Tools={ra['tools_count']} ({ra['approx_tokens']} tok) | "
        f"Context Saved={ov['reduction_pct']:.2f}% ({ov['bytes_saved']:,} B) | "
        f"Outputs written to {args.output_dir}"
    )


if __name__ == "__main__":
    main()
