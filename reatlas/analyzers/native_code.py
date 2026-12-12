"""On-demand native code analysis (list_units + inspect_unit).

Fallback chains per `ARCHITECTURE.md` §4-§5:
- `list_code_units`: Radare2 -> Ghidra Headless -> LIEF/pefile exports & entry point.
- `inspect_code`: Ghidra Headless (persisted SHA-256 project + `-noanalysis`) -> Radare2 -> Capstone linear disasm.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from reatlas.adapters.ghidra_adapter import GhidraAdapter
from reatlas.adapters.radare2_adapter import Radare2Adapter
from reatlas.core.lief_io import lief_parse_quiet
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    build_facet_index,
)
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

_NATIVE_FAST_PATH_MAX_BYTES = 16 * 1024 * 1024

# Concrete high-risk API clusters used to flag internal caller functions (A4).
# Benign CRT/loader boilerplate (`IsDebuggerPresent` in GS cookie, `LoadLibrary`, `VirtualAlloc`) is NOT
# flagged standalone to keep benign system utilities (`choice.exe`, `hostname.exe`) at near-zero noise.
_SENSITIVE_CALLEE_SIGNALS: tuple[tuple[str, str], ...] = (
    ("virtualallocex", "calls_sensitive_api:VirtualAllocEx"),
    ("writeprocessmemory", "calls_sensitive_api:WriteProcessMemory"),
    ("createremotethread", "calls_sensitive_api:CreateRemoteThread"),
    ("ntunmapviewofsection", "calls_sensitive_api:NtUnmapViewOfSection"),
    ("queueuserapc", "calls_sensitive_api:QueueUserAPC"),
    ("setthreadcontext", "calls_sensitive_api:SetThreadContext"),
    ("virtualprotect", "calls_sensitive_api:VirtualProtect"),
    ("cryptunprotectdata", "calls_sensitive_api:CryptUnprotectData"),
    ("credread", "calls_sensitive_api:CredRead"),
    ("minidumpwritedump", "calls_sensitive_api:MiniDumpWriteDump"),
    ("lsaretrieveprivatedata", "calls_sensitive_api:LsaRetrievePrivateData"),
    ("cryptencrypt", "calls_sensitive_api:CryptEncrypt"),
    ("cryptdecrypt", "calls_sensitive_api:CryptDecrypt"),
    ("bcryptdecrypt", "calls_sensitive_api:BCryptDecrypt"),
    ("shellexecute", "calls_sensitive_api:ShellExecute"),
    ("createprocess", "calls_sensitive_api:CreateProcess"),
    ("winhttpsendrequest", "calls_sensitive_api:WinHttpSendRequest"),
    ("httpsendrequest", "calls_sensitive_api:HttpSendRequest"),
    ("internetopenurl", "calls_sensitive_api:InternetOpenUrl"),
    ("urldownloadtofile", "calls_sensitive_api:URLDownloadToFile"),
    ("setwindowshookex", "calls_sensitive_api:SetWindowsHookEx"),
    ("getasynckeystate", "calls_sensitive_api:GetAsyncKeyState"),
    ("getclipboarddata", "calls_sensitive_api:GetClipboardData"),
    ("bitblt", "calls_sensitive_api:BitBlt"),
    ("amsiscanbuffer", "calls_sensitive_api:AmsiScanBuffer"),
    ("etweventwrite", "calls_sensitive_api:EtwEventWrite"),
    ("checkremotedebuggerpresent", "calls_sensitive_api:CheckRemoteDebuggerPresent"),
    ("regsetvalue", "calls_sensitive_api:RegSetValue"),
    ("createservice", "calls_sensitive_api:CreateService"),
    ("deviceiocontrol", "calls_sensitive_api:DeviceIoControl"),
)


def _detect_disasm_signals(disasm_lines: list[dict[str, Any]]) -> list[str]:
    """Detect concrete behavioral signals (non-zeroing XOR loop, high-entropy immediate constants) in disassembly."""
    signals: list[str] = []
    if not disasm_lines:
        return signals

    xor_sites: list[int] = []
    has_backward_branch = False
    const_bytes = bytearray()

    for idx, row in enumerate(disasm_lines):
        mnem = str(row.get("mnemonic") or "").lower()
        dis = str(row.get("disasm") or "").lower()
        addr = _addr_int(row.get("address"))
        if mnem == "xor":
            parts = dis.replace("xor", "", 1).strip().split(",")
            if len(parts) == 2 and parts[0].strip() != parts[1].strip():
                xor_sites.append(idx)
        elif mnem.startswith("j") and mnem != "jmp" or mnem in ("loop", "loope", "loopne"):
            # Check for backward jump indicating a loop body
            tokens = dis.split()
            if len(tokens) >= 2:
                tgt = _addr_int(tokens[-1])
                if 0 < tgt < addr:
                    has_backward_branch = True
        bhex = str(row.get("bytes") or "")
        if len(bhex) >= 8:
            try:
                const_bytes.extend(bytes.fromhex(bhex))
            except ValueError:
                pass

    if xor_sites and has_backward_branch:
        signals.append("xor_loop_detected")

    if len(const_bytes) >= 64:
        from reatlas.analyzers.triage import shannon_entropy

        if shannon_entropy(bytes(const_bytes)) >= 7.0:
            signals.append("high_entropy_constants")

    return signals


def _addr_int(addr: Any) -> int:
    if isinstance(addr, int):
        return addr
    s = str(addr or "").strip().lower()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return 0
    try:
        return int(s, 16) if all(c in "0123456789abcdef" for c in s) and s else int(s, 10)
    except ValueError:
        return 0


class NativeCodeAnalyzer:
    """Ranked function discovery and on-demand decompilation/disassembly for PE/ELF/Mach-O."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        ghidra_adapter: GhidraAdapter | None = None,
        radare2_adapter: Radare2Adapter | None = None,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.config = config or get_config()
        self.ghidra = ghidra_adapter or GhidraAdapter(capabilities=capabilities, config=self.config)
        self.radare2 = radare2_adapter or Radare2Adapter(capabilities=capabilities, config=self.config)
        # Block 13 (B3): set by ReAtlasServices; recognizes CRT/STL/Go runtime/third-party code.
        self.library_recognizer: Any = None

    def _engine_functional_check(self, name: str) -> tuple[bool, str | None]:
        """Return `(usable, reason_if_not_usable)`; skips engines marked `functional=False` without timeout."""
        cap = self.capabilities.get_engine(name)
        if cap is None or not cap.available:
            return False, f"{name} unavailable."
        if cap.functional is False:
            return False, f"{name} marked functional=false ({cap.functional_error or 'smoke test failed'}); skipped without timeout."
        return True, None

    # ------------------------------------------------------------------
    # list_code_units (Radare2 -> Ghidra -> LIEF exports)
    # ------------------------------------------------------------------
    def list_units(
        self,
        case: Case,
        *,
        filter_query: str | None = None,
        sort_by: str = "relevance",
        timeout_sec: int = 120,
        force: bool = False,
    ) -> Evidence:
        """Enumerate and rank native code units (Radare2 -> Ghidra -> LIEF exports + entry + TLS callbacks)."""
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        units: list[dict[str, Any]] = []
        engine_name = "lief_exports"
        engine_version: str | None = None
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE
        limitations: list[str] = []
        cached_hit = False
        project_reused: bool | None = None

        is_oversized = case.target.size_bytes > _NATIVE_FAST_PATH_MAX_BYTES
        is_protected = bool(case.target.is_packed_or_vm)
        use_fast_path = not force and (is_protected or is_oversized)

        if is_protected:
            limitations.append(
                f"Target is flagged as packed/VM-protected ({case.target.detected_protector or 'high entropy'}); "
                "listed functions likely reflect packer/VM stubs rather than original unpacked logic."
            )

        if use_fast_path:
            reasons: list[str] = []
            if is_protected:
                reasons.append(f"packed/VM protection ({case.target.detected_protector or 'heuristic'})")
            if is_oversized:
                size_mb = case.target.size_bytes / (1024 * 1024)
                reasons.append(f"file size {size_mb:.2f} MB > 16 MB threshold")
            fast_msg = (
                f"Adaptive fast-path activated ({'; '.join(reasons)}): skipped heavy Radare2 `aaa` (130s) and "
                "cold Ghidra Headless import (180s); extracted entry point, TLS callbacks, and exports via LIEF/pefile."
            )
            fallback_used = True
            fallback_reason = fast_msg
            completeness = CompletenessStatus.DEGRADED
            limitations.append(fast_msg)
            units, engine_name, engine_version = self._list_units_lief_fallback(target_path)

        # 1. Try Radare2 (fast native function enumeration) when not short-circuited by fast-path
        r2_usable, r2_skip_reason = self._engine_functional_check("radare2")
        if not units and not use_fast_path and r2_usable:
            cached = self.cache.get(
                sha256=case.target.sha256,
                tool_name="list_code_units",
                engine="radare2",
                engine_version=self.radare2.version,
                profile="v2_signals",
            )
            if cached is not None:
                cached_hit = True
                engine_name = "radare2"
                engine_version = self.radare2.version
                units = list(cached.get("units") or [])
            else:
                try:
                    raw_fns = self.radare2.list_functions(target_path, timeout_sec=timeout_sec)
                    if raw_fns:
                        units = self._normalize_r2_functions(raw_fns)
                        engine_name = "radare2"
                        engine_version = self.radare2.version
                        self.cache.set(
                            {"units": units},
                            sha256=case.target.sha256,
                            tool_name="list_code_units",
                            engine="radare2",
                            engine_version=self.radare2.version,
                            profile="v2_signals",
                        )
                    else:
                        limitations.append("Radare2 returned 0 functions; trying next engine in fallback chain.")
                except Exception as exc:
                    limitations.append(f"Radare2 list_functions failed ({exc}); falling back.")

        # 2. Fallback to Ghidra Headless if Radare2 unavailable or yielded nothing (never cold-import on fast_path)
        ghidra_usable, ghidra_skip_reason = self._engine_functional_check("ghidra")
        if not units and not use_fast_path and not ghidra_usable and ghidra_skip_reason and "functional=false" in ghidra_skip_reason:
            limitations.append(ghidra_skip_reason)
        if not units and not use_fast_path and ghidra_usable:
            cached = self.cache.get(
                sha256=case.target.sha256,
                tool_name="list_code_units",
                engine="ghidra",
                engine_version=self.ghidra.version,
            )
            if cached is not None:
                cached_hit = True
                engine_name = "ghidra"
                engine_version = self.ghidra.version
                units = list(cached.get("units") or [])
                fallback_used = True
                fallback_reason = "Radare2 unavailable/empty; used cached Ghidra function table."
            else:
                try:
                    g_res = self.ghidra.list_functions(
                        target_path,
                        sha256=case.target.sha256,
                        timeout_sec=max(timeout_sec, 180),
                    )
                    for g_lim in g_res.get("limitations") or []:
                        if g_lim not in limitations:
                            limitations.append(str(g_lim))
                    project_reused = bool(g_res.get("project_reused"))
                    raw_fns = list((g_res.get("data") or {}).get("functions") or [])
                    if raw_fns:
                        units = self._normalize_ghidra_functions(raw_fns)
                        engine_name = "ghidra"
                        engine_version = self.ghidra.version
                        fallback_used = not self.radare2.is_available
                        if fallback_used:
                            fallback_reason = "Radare2 unavailable; listed functions with Ghidra Headless."
                        self.cache.set(
                            {"units": units},
                            sha256=case.target.sha256,
                            tool_name="list_code_units",
                            engine="ghidra",
                            engine_version=self.ghidra.version,
                        )
                except Exception as exc:
                    limitations.append(f"Ghidra list_functions failed ({exc}); falling back to LIEF exports.")

        # 3. Fallback to LIEF / pefile entry point & exports
        if not units:
            fallback_used = True
            fallback_reason = "Radare2 and Ghidra unavailable/empty; listed entry point and exports via LIEF/pefile."
            completeness = CompletenessStatus.DEGRADED
            limitations.append(fallback_reason)
            units, engine_name, engine_version = self._list_units_lief_fallback(target_path)

        # Block 13 (B3): library-code recognition (FLIRT, MSVC RTTI, Go pclntab, Rust paths, string fingerprints)
        lib_units: list[dict[str, Any]] = []
        user_units: list[dict[str, Any]] = list(units)
        lib_result: dict[str, Any] | None = None
        if self.library_recognizer is not None and units:
            try:
                from reatlas.analyzers.library_id import LibraryRecognizer

                lib_result = self.library_recognizer.recognize(case, units)
                lib_units, user_units = LibraryRecognizer.classify_units(units, lib_result)
                limitations.extend(lib_result.get("limitations") or [])
            except Exception as exc:
                limitations.append(f"Library recognition failed ({type(exc).__name__}: {str(exc)[:160]}).")

        # Block 13 (C3): per-function protection map on dumps / unpacked children / forced protected targets
        prot_map: dict[str, Any] | None = None
        want_map = bool(case.target.is_memory_dump) or str(case.relation_to_parent or "") == "unpacked_dump" or (
            is_protected and not use_fast_path
        )
        if want_map and units and case.target.target_kind.value == "native_pe":
            try:
                from reatlas.analyzers.protection_map import build_protection_map

                prot_map = build_protection_map(target_path, units)
            except Exception as exc:
                limitations.append(f"Protection map failed ({type(exc).__name__}: {str(exc)[:160]}).")

        # Filter and sort
        if filter_query:
            q = filter_query.strip().lower()
            filtered = [
                u
                for u in units
                if q in str(u.get("name", "")).lower()
                or q in str(u.get("address", "")).lower()
                or q in str(u.get("signature", "")).lower()
                or any(q in str(s).lower() for s in (u.get("suspicious_signals") or []))
            ]
        else:
            filtered = list(units)

        sorted_units = self._sort_units(filtered, sort_by=sort_by)
        entry_points = [u for u in units if u.get("is_entry")]
        # A4 invariant: `suspicious_units` ONLY includes units with concrete non-empty `suspicious_signals`
        suspicious_units = [u for u in sorted_units if len(u.get("suspicious_signals") or []) > 0][:100]

        facets = {
            "units": sorted_units,
            "suspicious_units": suspicious_units,
            "entry_points": entry_points,
            "library_units": self._sort_units(lib_units, sort_by="address") if lib_units else [],
            "user_code_units": self._sort_units(user_units, sort_by=sort_by),
        }
        if lib_result is not None:
            facets["library_recognition"] = {k: v for k, v in lib_result.items() if k != "names"}
        if prot_map is not None:
            facets["virtualized_units"] = [u for u in sorted_units if u.get("protection_state") == "virtualized"]
            facets["mutated_units"] = [u for u in sorted_units if u.get("protection_state") == "mutated"]
        summary: dict[str, Any] = {
            "engine": engine_name,
            "target_kind": case.target.target_kind.value,
            "total_units": len(units),
            "filtered_units": len(sorted_units),
            "entry_points_count": len(entry_points),
            "suspicious_units_count": len(suspicious_units),
            "sort_by": sort_by,
            "entry_points": [
                {"unit_id": e["unit_id"], "name": e["name"], "address": e["address"], "size": e["size"]}
                for e in entry_points[:10]
            ],
            "fast_path": use_fast_path,
            "cached": cached_hit,
        }
        if lib_result is not None:
            total = max(1, len(units))
            summary["library_units_count"] = len(lib_units)
            summary["user_code_units_count"] = len(user_units)
            summary["library_pct"] = round(100.0 * len(lib_units) / total, 1)
            summary["library_recognition"] = (
                f"{len(lib_units)} de {len(units)} funções reconhecidas como biblioteca; "
                f"{len(user_units)} funções de código do autor"
            )
            summary["library_engines"] = lib_result.get("engines")
            summary["libraries_detected"] = [
                {k: v for k, v in lib.items() if k in ("id", "name", "version", "method")}
                for lib in lib_result.get("libraries") or []
            ]
            if lib_result.get("rtti_class_count"):
                summary["rtti_class_count"] = lib_result["rtti_class_count"]
            if lib_result.get("go"):
                summary["go"] = {k: lib_result["go"].get(k) for k in ("go_version", "function_count", "user_function_count", "main_module")}
            if lib_result.get("rust"):
                summary["rust"] = {"crates_count": len(lib_result["rust"].get("crates") or []),
                                   "rustc_commit": lib_result["rust"].get("rustc_commit")}
        if prot_map is not None:
            summary["protection_map"] = {
                **prot_map,
                "sentence": (
                    f"{prot_map['readable']} funções legíveis, {prot_map['virtualized']} virtualizadas, "
                    f"{prot_map['mutated']} mutadas, {prot_map['unknown']} sem bytes (facetas virtualized_units/mutated_units)"
                ),
            }
        if project_reused is not None:
            summary["ghidra_project_reused"] = project_reused

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "list_code_units",
            case.target.sha256,
            seed=f"{engine_name}:{sort_by}:{filter_query or ''}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(
                tool_name="list_code_units",
                engine=engine_name,
                engine_version=engine_version,
                fallback_used=fallback_used,
                fallback_reason=fallback_reason,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # inspect_code (Ghidra Headless -> Radare2 -> Capstone)
    # ------------------------------------------------------------------
    def inspect_unit(
        self,
        case: Case,
        *,
        unit_id: str,
        mode: str = "both",
        engine: str = "auto",
        timeout_sec: int = 180,
        bypass_cache: bool = False,
    ) -> Evidence:
        """Inspect a single native function/address on demand (Ghidra -> Radare2 -> Capstone)."""
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        clean_unit = (unit_id or "").strip()
        if not clean_unit:
            raise ValueError("unit_id is required (e.g. 'entry', '0x140001000', or a function name).")

        clean_mode = (mode or "both").strip().lower()
        if clean_mode not in ("decompile", "disasm", "both", "xrefs"):
            raise ValueError(f"Unsupported mode '{mode}'. Valid modes: decompile, disasm, both, xrefs.")

        clean_engine = (engine or "auto").strip().lower()
        if clean_engine not in ("auto", "ghidra", "radare2", "capstone"):
            raise ValueError(
                f"Unsupported native engine '{engine}'. Valid engines: auto, ghidra, radare2, capstone."
            )

        if clean_engine == "auto":
            engine_order = ["ghidra", "radare2", "capstone"]
        else:
            engine_order = [clean_engine]

        limitations: list[str] = []
        if case.target.is_packed_or_vm:
            limitations.append(
                f"Target is packed/VM-protected ({case.target.detected_protector or 'high entropy'}); "
                "code inspected statically may be an obfuscated stub/VM dispatcher."
            )

        chosen_engine: str | None = None
        chosen_version: str | None = None
        payload: dict[str, Any] | None = None
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE
        cached_hit = False
        project_reused: bool | None = None
        errors: list[str] = []

        for idx, eng in enumerate(engine_order):
            if eng == "ghidra":
                g_usable, g_reason = self._engine_functional_check("ghidra")
                if not g_usable:
                    errors.append(g_reason or "Ghidra headless unavailable.")
                    continue
                profile = f"unit={clean_unit}|mode={clean_mode}"
                if not bypass_cache:
                    cached = self.cache.get(
                        sha256=case.target.sha256,
                        tool_name="inspect_code",
                        engine="ghidra",
                        engine_version=self.ghidra.version,
                        profile=profile,
                    )
                    if cached is not None:
                        cached_hit = True
                        chosen_engine = "ghidra"
                        chosen_version = self.ghidra.version
                        payload = cached
                        project_reused = True
                        break
                try:
                    g_res = self.ghidra.decompile_target(
                        target_path,
                        sha256=case.target.sha256,
                        unit_id=clean_unit,
                        mode=clean_mode,
                        timeout_sec=timeout_sec,
                    )
                    for g_lim in g_res.get("limitations") or []:
                        if g_lim not in limitations:
                            limitations.append(str(g_lim))
                    data = g_res.get("data") or {}
                    if not data.get("found", False):
                        err_msg = str(data.get("error") or f"Function '{clean_unit}' not found in Ghidra.")
                        errors.append(err_msg)
                        if clean_engine == "ghidra":
                            raise ValueError(err_msg)
                        continue
                    chosen_engine = "ghidra"
                    chosen_version = self.ghidra.version
                    project_reused = bool(g_res.get("project_reused"))
                    payload = {
                        "unit_id": data.get("unit_id") or clean_unit,
                        "address": data.get("address") or clean_unit,
                        "name": data.get("name") or clean_unit,
                        "size": int(data.get("size", 0)),
                        "signature": str(data.get("signature") or ""),
                        "pseudocode_lines": list(data.get("pseudocode_lines") or []),
                        "disasm_lines": list(data.get("disasm_lines") or []),
                        "xrefs_in": list(data.get("xrefs_in") or []),
                        "xrefs_out": list(data.get("xrefs_out") or []),
                        "callees": list(data.get("callees") or []),
                        "strings_referenced": list(data.get("strings_referenced") or []),
                        "decompile_error": str(data.get("decompile_error") or ""),
                        "ghidra_project_reused": project_reused,
                        "ghidra_subprocess_ms": int(g_res.get("subprocess_ms", 0)),
                    }
                    if payload["decompile_error"]:
                        limitations.append(f"Ghidra decompiler note: {payload['decompile_error']}")
                        completeness = CompletenessStatus.PARTIAL
                    self.cache.set(
                        payload,
                        sha256=case.target.sha256,
                        tool_name="inspect_code",
                        engine="ghidra",
                        engine_version=self.ghidra.version,
                        profile=profile,
                    )
                    break
                except ValueError:
                    raise
                except Exception as exc:
                    errors.append(f"Ghidra failed: {exc}")
                    continue

            if eng == "radare2":
                r2_usable, r2_reason = self._engine_functional_check("radare2")
                if not r2_usable:
                    errors.append(r2_reason or "Radare2 unavailable.")
                    continue
                profile = f"unit={clean_unit}|mode={clean_mode}|v2_afij"
                if not bypass_cache:
                    cached = self.cache.get(
                        sha256=case.target.sha256,
                        tool_name="inspect_code",
                        engine="radare2",
                        engine_version=self.radare2.version,
                        profile=profile,
                    )
                    if cached is not None:
                        cached_hit = True
                        chosen_engine = "radare2"
                        chosen_version = self.radare2.version
                        payload = cached
                        if idx > 0 and clean_engine == "auto":
                            fallback_used = True
                            fallback_reason = "; ".join(errors) or "Ghidra unavailable; fell back to Radare2."
                            completeness = CompletenessStatus.DEGRADED
                            limitations.append(fallback_reason)
                        break
                try:
                    payload = self._inspect_with_radare2(
                        target_path,
                        clean_unit,
                        mode=clean_mode,
                        timeout_sec=min(timeout_sec, 120),
                    )
                    chosen_engine = "radare2"
                    chosen_version = self.radare2.version
                    if idx > 0 and clean_engine == "auto":
                        fallback_used = True
                        fallback_reason = "; ".join(errors) or "Ghidra unavailable; fell back to Radare2."
                        completeness = CompletenessStatus.DEGRADED
                        limitations.append(fallback_reason)
                    if clean_mode in ("decompile", "both"):
                        limitations.append(
                            "Radare2 `pdc` emits lightweight pseudo-C; cross-check logic against `disasm_lines`."
                        )
                    self.cache.set(
                        payload,
                        sha256=case.target.sha256,
                        tool_name="inspect_code",
                        engine="radare2",
                        engine_version=self.radare2.version,
                        profile=profile,
                    )
                    break
                except Exception as exc:
                    errors.append(f"Radare2 failed: {exc}")
                    continue

            if eng == "capstone":
                cap = self.capabilities.get_engine("capstone")
                if not cap or not cap.available:
                    errors.append("Capstone library unavailable.")
                    continue
                try:
                    payload = self._inspect_with_capstone(target_path, clean_unit)
                    chosen_engine = "capstone"
                    chosen_version = cap.version
                    if idx > 0 and clean_engine == "auto":
                        fallback_used = True
                        fallback_reason = "; ".join(errors) or "Ghidra and Radare2 unavailable; fell back to Capstone."
                    completeness = CompletenessStatus.DEGRADED
                    limitations.append(
                        "Linear Capstone disassembly only: no C decompilation or cross-reference recovery available."
                    )
                    if fallback_reason:
                        limitations.append(fallback_reason)
                    break
                except Exception as exc:
                    errors.append(f"Capstone failed: {exc}")
                    continue

        if payload is None or chosen_engine is None:
            raise RuntimeError(
                f"Unable to inspect native unit '{clean_unit}' with engine='{clean_engine}': "
                + ("; ".join(errors) or "no available native code engine.")
            )

        facets = {
            "pseudocode_lines": list(payload.get("pseudocode_lines") or []),
            "disasm_lines": list(payload.get("disasm_lines") or []),
            "xrefs_in": list(payload.get("xrefs_in") or []),
            "xrefs_out": list(payload.get("xrefs_out") or []),
            "callees": list(payload.get("callees") or []),
            "strings_referenced": list(payload.get("strings_referenced") or []),
        }
        summary: dict[str, Any] = {
            "engine": chosen_engine,
            "mode": clean_mode,
            "unit_id": payload.get("unit_id") or clean_unit,
            "address": payload.get("address") or clean_unit,
            "name": payload.get("name") or clean_unit,
            "size": int(payload.get("size", 0)),
            "signature": str(payload.get("signature") or ""),
            "pseudocode_line_count": len(facets["pseudocode_lines"]),
            "disasm_line_count": len(facets["disasm_lines"]),
            "xrefs_in_count": len(facets["xrefs_in"]),
            "xrefs_out_count": len(facets["xrefs_out"]),
            "callees_count": len(facets["callees"]),
            "strings_referenced_count": len(facets["strings_referenced"]),
            "cross_validation_available": bool(facets["pseudocode_lines"] and facets["disasm_lines"]),
            "callees_preview": facets["callees"][:15],
            "strings_referenced_preview": facets["strings_referenced"][:10],
            "cached": cached_hit,
        }
        if project_reused is not None:
            summary["ghidra_project_reused"] = project_reused
        if "ghidra_subprocess_ms" in payload:
            summary["ghidra_subprocess_ms"] = payload["ghidra_subprocess_ms"]
        if clean_mode == "both" and facets["disasm_lines"]:
            summary["disasm_preview"] = facets["disasm_lines"][:20]

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "inspect_code",
            case.target.sha256,
            seed=f"{chosen_engine}:{clean_unit}:{clean_mode}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(
                tool_name="inspect_code",
                engine=chosen_engine,
                engine_version=chosen_version,
                fallback_used=fallback_used,
                fallback_reason=fallback_reason,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Engine-specific helpers
    # ------------------------------------------------------------------
    def _inspect_with_radare2(
        self,
        target_path: Path,
        unit_id: str,
        *,
        mode: str,
        timeout_sec: int,
    ) -> dict[str, Any]:
        r2_target = "entry0" if unit_id.lower() in ("entry", "entry0") else unit_id
        bundle = self.radare2.inspect_function_bundle(
            target_path,
            r2_target,
            mode=mode,
            timeout_sec=timeout_sec,
        )

        disasm_lines: list[dict[str, Any]] = []
        for op in bundle.get("ops") or []:
            disasm_text = str(op.get("disasm") or "")
            mnemonic = disasm_text.split()[0] if disasm_text.split() else str(op.get("type") or "")
            disasm_lines.append(
                {
                    "address": op.get("address"),
                    "bytes": op.get("bytes", ""),
                    "mnemonic": mnemonic,
                    "disasm": disasm_text,
                }
            )

        raw_pseudo = str(bundle.get("pseudocode") or "")
        pseudocode_lines = raw_pseudo.splitlines() if raw_pseudo else []
        xrefs_in = list(bundle.get("xrefs_in") or [])
        xrefs_out = list(bundle.get("xrefs_out") or [])
        callees = list(bundle.get("callees") or [])
        fn_name = str(bundle.get("name") or r2_target)
        fn_addr = str(bundle.get("address") or r2_target)
        fn_size = int(bundle.get("size", 0))
        fn_sig = str(bundle.get("signature") or f"{fn_name}()")

        if not disasm_lines and not pseudocode_lines and not xrefs_in and not xrefs_out and fn_size == 0:
            raise ValueError(f"Radare2 could not resolve function/address '{unit_id}'.")

        return {
            "unit_id": fn_addr,
            "address": fn_addr,
            "name": fn_name,
            "size": fn_size,
            "signature": fn_sig,
            "pseudocode_lines": pseudocode_lines,
            "disasm_lines": disasm_lines,
            "xrefs_in": xrefs_in,
            "xrefs_out": xrefs_out,
            "callees": callees,
            "strings_referenced": [],
            "suspicious_signals": _detect_disasm_signals(disasm_lines),
        }

    def _inspect_with_capstone(self, target_path: Path, unit_id: str) -> dict[str, Any]:
        """Linear disassembly fallback using Capstone + LIEF/pefile section VA mapping."""
        import capstone

        raw = target_path.read_bytes()
        arch = capstone.CS_ARCH_X86
        cs_mode = capstone.CS_MODE_64
        base_va = 0
        file_offset = 0
        resolved_name = unit_id

        # Try mapping VA -> file offset with LIEF first
        mapped = False
        try:
            import lief

            lief.logging.disable()
            binary = lief_parse_quiet(target_path)
            if binary is not None:
                if isinstance(binary, lief.PE.Binary):
                    machine_str = str(binary.header.machine).upper()
                    if "I386" in machine_str:
                        cs_mode = capstone.CS_MODE_32
                    elif "ARM64" in machine_str or "AARCH64" in machine_str:
                        arch = capstone.CS_ARCH_ARM64
                        cs_mode = capstone.CS_MODE_ARM
                    imagebase = int(binary.optional_header.imagebase)
                    ep_va = imagebase + int(binary.optional_header.addressof_entrypoint)
                    target_va = ep_va if unit_id.lower() in ("entry", "entry0") else _addr_int(unit_id)
                    if target_va == 0:
                        # Check exports by name
                        if binary.has_exports:
                            for exp in binary.get_export().entries:
                                if exp.name and exp.name.lower() == unit_id.lower():
                                    target_va = imagebase + int(exp.address)
                                    resolved_name = exp.name
                                    break
                    if target_va == 0:
                        target_va = ep_va
                        resolved_name = "entry"
                    base_va = target_va
                    rva = target_va - imagebase if target_va >= imagebase else target_va
                    for sec in binary.sections:
                        sec_va = int(sec.virtual_address)
                        sec_sz = max(int(sec.virtual_size), int(sec.size))
                        if sec_va <= rva < sec_va + sec_sz:
                            file_offset = int(sec.offset) + (rva - sec_va)
                            mapped = True
                            break
                elif isinstance(binary, lief.ELF.Binary):
                    if binary.header.identity_class == lief.ELF.Header.CLASS.ELF32:
                        cs_mode = capstone.CS_MODE_32
                    ep_va = int(binary.entrypoint)
                    target_va = ep_va if unit_id.lower() in ("entry", "entry0") else _addr_int(unit_id)
                    if target_va == 0:
                        target_va = ep_va
                        resolved_name = "entry"
                    base_va = target_va
                    for sec in binary.sections:
                        sec_va = int(sec.virtual_address)
                        sec_sz = int(sec.size)
                        if sec_va <= target_va < sec_va + sec_sz:
                            file_offset = int(sec.file_offset) + (target_va - sec_va)
                            mapped = True
                            break
        except Exception:
            pass

        if not mapped:
            parsed = _addr_int(unit_id)
            if 0 <= parsed < len(raw):
                file_offset = parsed
                base_va = parsed
            else:
                file_offset = 0
                base_va = 0

        chunk = raw[file_offset : file_offset + 2048]
        md = capstone.Cs(arch, cs_mode)
        disasm_lines: list[dict[str, Any]] = []
        callees: list[dict[str, Any]] = []
        consecutive_int3 = 0
        for insn in md.disasm(chunk, base_va):
            mnem = insn.mnemonic
            op_str = insn.op_str
            full_disasm = f"{mnem} {op_str}".strip()
            disasm_lines.append(
                {
                    "address": hex(insn.address),
                    "bytes": insn.bytes.hex(),
                    "mnemonic": mnem,
                    "disasm": full_disasm,
                }
            )
            if mnem == "call":
                callees.append({"name": full_disasm, "address": hex(insn.address), "is_external": False})
            if mnem == "int3":
                consecutive_int3 += 1
                if consecutive_int3 >= 3 and len(disasm_lines) >= 8:
                    break
            else:
                consecutive_int3 = 0
            if len(disasm_lines) >= 200:
                break

        return {
            "unit_id": hex(base_va),
            "address": hex(base_va),
            "name": resolved_name,
            "size": sum(len(bytes.fromhex(row["bytes"])) for row in disasm_lines if row["bytes"]),
            "signature": f"{resolved_name}()",
            "pseudocode_lines": [],
            "disasm_lines": disasm_lines,
            "xrefs_in": [],
            "xrefs_out": [],
            "callees": callees[:50],
            "strings_referenced": [],
        }

    @staticmethod
    def _normalize_r2_functions(raw_fns: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for fn in raw_fns:
            name = str(fn.get("name") or "")
            low = name.lower()
            addr = str(fn.get("address") or "0x0")
            size = int(fn.get("size", 0))
            indegree = int(fn.get("indegree", 0))
            outdegree = int(fn.get("outdegree", 0))
            callees = [str(c) for c in (fn.get("callees") or []) if c]
            is_external = low.startswith(("sym.imp.", "reloc.", "imp."))
            is_entry = low in ("entry0", "entry", "main", "sym.main", "wmain", "winmain", "dllmain", "_start")

            # Concrete per-function suspicious signals (only on internal functions calling sensitive APIs)
            signals: list[str] = []
            if not is_external:
                seen_sig: set[str] = set()
                for callee in callees:
                    c_low = callee.lower()
                    for kw, sig_label in _SENSITIVE_CALLEE_SIGNALS:
                        if kw in c_low and sig_label not in seen_sig:
                            seen_sig.add(sig_label)
                            signals.append(sig_label)

            if is_external:
                score = 0.1
            else:
                score = 0.5
                if is_entry:
                    score += 4.5
                score += min(size / 64.0, 5.0)
                score += min(indegree * 0.35, 3.5)
                score += min(outdegree * 0.45, 4.0)
                score += min(len(signals) * 2.5, 8.0)
                if low.startswith("sub.") or low.startswith("fcn."):
                    score += 0.3

            out.append(
                {
                    "unit_id": addr,
                    "address": addr,
                    "name": name,
                    "size": size,
                    "kind": "import_stub" if is_external else "function",
                    "is_entry": is_entry,
                    "is_external": is_external,
                    "xrefs_in": indegree,
                    "callees_count": outdegree,
                    "suspicious_signals": signals[:10],
                    "signature": str(fn.get("signature") or f"{name}()"),
                    "relevance_score": round(score, 2),
                }
            )
        return out

    @staticmethod
    def _normalize_ghidra_functions(raw_fns: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for fn in raw_fns:
            addr = str(fn.get("address") or fn.get("unit_id") or "0x0")
            name = str(fn.get("name") or addr)
            is_ext = bool(fn.get("is_external", False))
            raw_sus = list(fn.get("suspicious_callees") or [])
            signals: list[str] = []
            if not is_ext:
                seen_sig: set[str] = set()
                for callee in raw_sus:
                    c_low = str(callee).lower()
                    matched = False
                    for kw, sig_label in _SENSITIVE_CALLEE_SIGNALS:
                        if kw in c_low:
                            if sig_label not in seen_sig:
                                seen_sig.add(sig_label)
                                signals.append(sig_label)
                            matched = True
                    if not matched and c_low and c_low not in ("isdebuggerpresent", "loadlibrarya", "loadlibraryw", "getprocaddress", "virtualalloc"):
                        label = f"calls_sensitive_api:{callee}"
                        if label not in seen_sig:
                            seen_sig.add(label)
                            signals.append(label)
            out.append(
                {
                    "unit_id": addr,
                    "address": addr,
                    "name": name,
                    "size": int(fn.get("size", 0)),
                    "kind": "external" if is_ext else "function",
                    "is_entry": bool(fn.get("is_entry", False)),
                    "is_external": is_ext,
                    "xrefs_in": int(fn.get("xrefs_in", 0)),
                    "callees_count": int(fn.get("callees_count", 0)),
                    "suspicious_signals": signals[:10],
                    "signature": str(fn.get("signature") or f"{name}()"),
                    "relevance_score": round(float(fn.get("relevance_score", 0.0)), 2),
                }
            )
        return out

    def _list_units_lief_fallback(self, target_path: Path) -> tuple[list[dict[str, Any]], str, str | None]:
        units: list[dict[str, Any]] = []
        lief_cap = self.capabilities.get_engine("lief")
        if lief_cap and lief_cap.available:
            try:
                import lief

                lief.logging.disable()
                binary = lief_parse_quiet(target_path)
                if binary is not None:
                    if isinstance(binary, lief.PE.Binary):
                        imagebase = int(binary.optional_header.imagebase)
                        ep = imagebase + int(binary.optional_header.addressof_entrypoint)
                        units.append(
                            {
                                "unit_id": hex(ep),
                                "address": hex(ep),
                                "name": "entry",
                                "size": 0,
                                "kind": "entry",
                                "is_entry": True,
                                "is_external": False,
                                "xrefs_in": 0,
                                "callees_count": 0,
                                "suspicious_signals": [],
                                "signature": "entry()",
                                "relevance_score": 5.0,
                            }
                        )
                        # Include TLS callbacks (execute BEFORE entry point — key anti-debug / VMProtect signal)
                        if getattr(binary, "has_tls", False) and getattr(binary, "tls", None) is not None:
                            for idx, cb_va in enumerate(list(getattr(binary.tls, "callbacks", []) or [])[:64]):
                                cb_int = int(cb_va)
                                if cb_int <= 0:
                                    continue
                                units.append(
                                    {
                                        "unit_id": hex(cb_int),
                                        "address": hex(cb_int),
                                        "name": f"tls_callback_{idx}",
                                        "size": 0,
                                        "kind": "tls_callback",
                                        "is_entry": True,
                                        "is_external": False,
                                        "xrefs_in": 0,
                                        "callees_count": 0,
                                        "suspicious_signals": ["pre_entry_tls_callback"],
                                        "signature": f"tls_callback_{idx}(PVOID DllHandle, DWORD Reason, PVOID Reserved)",
                                        "relevance_score": 8.5,
                                    }
                                )
                        if binary.has_exports:
                            for exp in binary.get_export().entries[:500]:
                                va = imagebase + int(exp.address)
                                units.append(
                                    {
                                        "unit_id": hex(va),
                                        "address": hex(va),
                                        "name": exp.name or f"ordinal_{exp.ordinal}",
                                        "size": 0,
                                        "kind": "export",
                                        "is_entry": False,
                                        "is_external": False,
                                        "xrefs_in": 0,
                                        "callees_count": 0,
                                        "suspicious_signals": [],
                                        "signature": f"{exp.name or f'ordinal_{exp.ordinal}'}()",
                                        "relevance_score": 3.0,
                                    }
                                )
                    elif isinstance(binary, lief.ELF.Binary):
                        ep = int(binary.entrypoint)
                        units.append(
                            {
                                "unit_id": hex(ep),
                                "address": hex(ep),
                                "name": "_start",
                                "size": 0,
                                "kind": "entry",
                                "is_entry": True,
                                "is_external": False,
                                "xrefs_in": 0,
                                "callees_count": 0,
                                "suspicious_signals": [],
                                "signature": "_start()",
                                "relevance_score": 5.0,
                            }
                        )
                        for sym in binary.exported_functions[:500]:
                            va = int(sym.address)
                            units.append(
                                {
                                    "unit_id": hex(va),
                                    "address": hex(va),
                                    "name": sym.name,
                                    "size": int(sym.size),
                                    "kind": "export",
                                    "is_entry": False,
                                    "is_external": False,
                                    "xrefs_in": 0,
                                    "callees_count": 0,
                                    "suspicious_signals": [],
                                    "signature": f"{sym.name}()",
                                    "relevance_score": 3.0,
                                }
                            )
                    return units, "lief_exports", lief_cap.version
            except Exception:
                pass

        return units, "struct_fallback", "pure-python"

    @staticmethod
    def _sort_units(units: list[dict[str, Any]], *, sort_by: str) -> list[dict[str, Any]]:
        key = (sort_by or "relevance").strip().lower()
        if key == "size":
            return sorted(units, key=lambda u: (-int(u.get("size", 0)), str(u.get("name", ""))))
        if key == "address":
            return sorted(units, key=lambda u: _addr_int(u.get("address")))
        if key == "name":
            return sorted(units, key=lambda u: str(u.get("name", "")).lower())
        return sorted(
            units,
            key=lambda u: (
                -float(u.get("relevance_score", 0.0)),
                -int(u.get("size", 0)),
                str(u.get("name", "")).lower(),
            ),
        )
