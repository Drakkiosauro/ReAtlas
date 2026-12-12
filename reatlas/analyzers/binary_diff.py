"""Structural and behavioral diff engine for PE/ELF, APK, .NET, and obfuscated scripts.

Computes deterministic deltas across:
- Metadata, file size, hashes, overall entropy, and packer/VM protections
- Binary sections & Shannon entropy profiles (added, removed, modified)
- Imports & Exports (highlighting high-risk offensive/suspicious API changes)
- YARA matches & Mandiant CAPA capabilities / MITRE ATT&CK / MBC deltas
- Strings & IOCs (exclusive to A, exclusive to B, shared — including passive script layers)
- Code units (native functions, APK classes, .NET types, or script layers/functions)
- Weighted Jaccard consolidated similarity score (0.0% .. 100.0%)

Also provides Markdown and 100% offline, anti-XSS Industrial Dark Mode HTML5 diff renderers.
"""

from __future__ import annotations

import hashlib
import html
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reatlas import __version__
from reatlas.analyzers.apk_analyzer import ApkAnalyzer
from reatlas.analyzers.archive_analyzer import ArchiveAnalyzer
from reatlas.analyzers.capa_analyzer import CapaAnalyzer
from reatlas.analyzers.dotnet_analyzer import DotNetAnalyzer
from reatlas.analyzers.native_code import NativeCodeAnalyzer
from reatlas.analyzers.protections import ProtectionAnalyzer
from reatlas.analyzers.script_analyzer import ScriptAnalyzer
from reatlas.analyzers.strings_iocs import StringsIocAnalyzer
from reatlas.analyzers.triage import TriageAnalyzer
from reatlas.analyzers.yara_scanner import YaraAnalyzer
from reatlas.core.schemas import TargetKind
from reatlas.state.case_store import CaseStore

# High-risk Windows/POSIX APIs highlighted in import deltas
_HIGH_RISK_APIS: dict[str, str] = {
    # Process injection & memory manipulation
    "virtualalloc": "memory_exec",
    "virtualallocex": "process_injection",
    "virtualprotect": "memory_exec",
    "virtualprotectex": "process_injection",
    "writeprocessmemory": "process_injection",
    "readprocessmemory": "process_access",
    "createremotethread": "process_injection",
    "createremotethreadex": "process_injection",
    "ntunmapviewofsection": "process_hollowing",
    "zwunmapviewofsection": "process_hollowing",
    "queueuserapc": "process_injection",
    "ntqueueapcthread": "process_injection",
    "setthreadcontext": "process_injection",
    "resumethread": "process_injection",
    "openprocess": "process_access",
    "ntallocatevirtualmemory": "memory_exec",
    "ntwritevirtualmemory": "process_injection",
    "rtlmovememory": "memory_exec",
    "mprotect": "memory_exec",
    "ptrace": "anti_debug_or_inject",
    # Execution / Process creation
    "createprocessa": "execution",
    "createprocessw": "execution",
    "createprocessinternalw": "execution",
    "shellexecutea": "execution",
    "shellexecutew": "execution",
    "shellexecuteexa": "execution",
    "shellexecuteexw": "execution",
    "winexec": "execution",
    "system": "execution",
    "popen": "execution",
    "execve": "execution",
    # Dynamic loading / Evasion
    "loadlibrarya": "dynamic_loading",
    "loadlibraryw": "dynamic_loading",
    "loadlibraryexa": "dynamic_loading",
    "loadlibraryexw": "dynamic_loading",
    "getprocaddress": "dynamic_loading",
    "ldrloaddll": "dynamic_loading",
    "amsiscanbuffer": "evasion",
    "etweventwrite": "evasion",
    # Persistence
    "regsetvalueexa": "persistence",
    "regsetvalueexw": "persistence",
    "regcreatekeyexa": "persistence",
    "regcreatekeyexw": "persistence",
    "createservicea": "persistence",
    "createservicew": "persistence",
    "startservicea": "persistence",
    "startservicew": "persistence",
    "openscmanagera": "persistence",
    "openscmanagerw": "persistence",
    # Networking / C2
    "internetopena": "networking",
    "internetopenw": "networking",
    "internetopenurla": "networking",
    "internetopenurlw": "networking",
    "internetconnecta": "networking",
    "internetconnectw": "networking",
    "httpsendrequesta": "networking",
    "httpsendrequestw": "networking",
    "winhttpopen": "networking",
    "winhttpconnect": "networking",
    "winhttpsendrequest": "networking",
    "urldownloadtofilea": "networking",
    "urldownloadtofilew": "networking",
    "wsastartup": "networking",
    "wsasocketa": "networking",
    "wsasocketw": "networking",
    "connect": "networking",
    "send": "networking",
    "recv": "networking",
    # Cryptography & Credential Access
    "cryptencrypt": "crypto",
    "cryptdecrypt": "crypto",
    "bcryptencrypt": "crypto",
    "bcryptdecrypt": "crypto",
    "cryptunprotectdata": "credentials",
    "credreada": "credentials",
    "credreadw": "credentials",
    "minidumpwritedump": "credentials",
    "lsaretrieveprivatedata": "credentials",
    # Anti-analysis
    "isdebuggerpresent": "anti_analysis",
    "checkremotedebuggerpresent": "anti_analysis",
    "ntqueryinformationprocess": "anti_analysis",
    "ntsetinformationthread": "anti_analysis",
    "outputdebugstringa": "anti_analysis",
    "outputdebugstringw": "anti_analysis",
    "setwindowshookexa": "keylogging_or_hook",
    "setwindowshookexw": "keylogging_or_hook",
    "getasynckeystate": "keylogging_or_hook",
}

_SIMILARITY_WEIGHTS: dict[str, float] = {
    "imports": 0.30,
    "strings": 0.25,
    "code_units": 0.20,
    "sections": 0.15,
    "capabilities_yara": 0.10,
}


def _jaccard(set_a: set[str], set_b: set[str]) -> float | None:
    if not set_a and not set_b:
        return None
    union = len(set_a | set_b)
    if union == 0:
        return None
    return len(set_a & set_b) / union


def _classify_high_risk_api(function_name: str) -> str | None:
    clean = (function_name or "").strip().lower()
    if clean in _HIGH_RISK_APIS:
        return _HIGH_RISK_APIS[clean]
    # Handle decorated or DLL-prefixed names like "KERNEL32.dll!VirtualAllocEx"
    if "!" in clean:
        clean = clean.split("!", 1)[1]
    return _HIGH_RISK_APIS.get(clean)


def _similarity_verdict(score_pct: float, *, identical_sha256: bool) -> str:
    if identical_sha256:
        return "IDENTICAL"
    if score_pct >= 85.0:
        return "HIGH_SIMILARITY_VARIANT"
    if score_pct >= 55.0:
        return "MODERATE_SIMILARITY"
    if score_pct >= 25.0:
        return "LOW_SIMILARITY"
    return "DIVERGENT"


class BinaryDiffAnalyzer:
    """Computes structural and behavioral diffs between two artifacts using ReAtlas analyzers."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        triage_analyzer: TriageAnalyzer,
        protection_analyzer: ProtectionAnalyzer,
        yara_analyzer: YaraAnalyzer,
        capa_analyzer: CapaAnalyzer,
        strings_analyzer: StringsIocAnalyzer,
        native_analyzer: NativeCodeAnalyzer,
        apk_analyzer: ApkAnalyzer,
        dotnet_analyzer: DotNetAnalyzer,
        script_analyzer: ScriptAnalyzer,
        archive_analyzer: ArchiveAnalyzer | None = None,
    ) -> None:
        self.case_store = case_store
        self.triage_analyzer = triage_analyzer
        self.protection_analyzer = protection_analyzer
        self.yara_analyzer = yara_analyzer
        self.capa_analyzer = capa_analyzer
        self.strings_analyzer = strings_analyzer
        self.native_analyzer = native_analyzer
        self.apk_analyzer = apk_analyzer
        self.dotnet_analyzer = dotnet_analyzer
        self.script_analyzer = script_analyzer
        self.archive_analyzer = archive_analyzer

    def diff(
        self,
        path_a: str | Path,
        path_b: str | Path,
        *,
        skip_capa: bool = False,
        use_floss: bool = False,
        mode: str = "full",
    ) -> dict[str, Any]:
        """Analyze both artifacts (leveraging SHA-256 cache) and compute full structural & behavioral deltas.

        mode="unpack_delta" (Bloco 13, C2): A = original packed/protected file, B = analyst-produced dump; adds an
        `unpack_delta` block listing what the dump *revealed* (sections that gained content, functions, imports,
        readable strings and IOCs present only in B).
        """
        t0 = time.monotonic()

        snap_a = self._collect_snapshot(Path(path_a), skip_capa=skip_capa, use_floss=use_floss)
        # Fast reuse if comparing exact same SHA-256
        case_b, _ = self.case_store.open_or_create_case(path_b)
        if case_b.target.sha256 == snap_a["sha256"]:
            snap_b = dict(snap_a)
            snap_b["path"] = case_b.target.path
            snap_b["filename"] = case_b.target.filename
            snap_b["case_id"] = case_b.case_id
        else:
            snap_b = self._collect_snapshot(Path(path_b), skip_capa=skip_capa, use_floss=use_floss)

        identical = snap_a["sha256"] == snap_b["sha256"]
        size_a = int(snap_a["size_bytes"])
        size_b = int(snap_b["size_bytes"])
        size_delta = size_b - size_a
        size_delta_pct = round((size_delta / size_a) * 100.0, 2) if size_a > 0 else 0.0

        metadata = {
            "identical_sha256": identical,
            "target_a": {
                "filename": snap_a["filename"],
                "path": snap_a["path"],
                "case_id": snap_a["case_id"],
                "sha256": snap_a["sha256"],
                "md5": snap_a["md5"],
                "imphash": snap_a.get("imphash"),
                "size_bytes": size_a,
                "target_kind": snap_a["target_kind"],
                "arch": snap_a["arch"],
                "overall_entropy": snap_a["overall_entropy"],
                "is_packed_or_vm": snap_a["is_packed_or_vm"],
                "detected_protector": snap_a["detected_protector"],
            },
            "target_b": {
                "filename": snap_b["filename"],
                "path": snap_b["path"],
                "case_id": snap_b["case_id"],
                "sha256": snap_b["sha256"],
                "md5": snap_b["md5"],
                "imphash": snap_b.get("imphash"),
                "size_bytes": size_b,
                "target_kind": snap_b["target_kind"],
                "arch": snap_b["arch"],
                "overall_entropy": snap_b["overall_entropy"],
                "is_packed_or_vm": snap_b["is_packed_or_vm"],
                "detected_protector": snap_b["detected_protector"],
            },
            "imphash_match": bool(snap_a.get("imphash") and snap_a.get("imphash") == snap_b.get("imphash")),
            "size_delta_bytes": size_delta,
            "size_delta_pct": size_delta_pct,
            "entropy_delta": round(float(snap_b["overall_entropy"]) - float(snap_a["overall_entropy"]), 4),
            "target_kind_changed": snap_a["target_kind"] != snap_b["target_kind"],
            "protector_changed": snap_a["detected_protector"] != snap_b["detected_protector"],
        }

        sections_delta, sec_sim = self._diff_sections(snap_a["sections"], snap_b["sections"])
        imports_delta, imp_sim = self._diff_imports(snap_a["imports"], snap_b["imports"])
        exports_delta = self._diff_exports(snap_a["exports"], snap_b["exports"])
        resources_delta = self._diff_resources(snap_a.get("resources_by_type") or [], snap_b.get("resources_by_type") or [])
        yara_delta = self._diff_string_sets(snap_a["yara_rules"], snap_b["yara_rules"], item_key="rules")
        capa_delta = self._diff_capa(snap_a, snap_b, skipped=skip_capa)
        strings_iocs_delta, str_sim = self._diff_strings_and_iocs(snap_a, snap_b)
        code_units_delta, unit_sim = self._diff_code_units(snap_a["code_units"], snap_b["code_units"])
        function_hashes_delta = self._diff_function_hashes(
            snap_a.get("func_hashes") or {},
            snap_b.get("func_hashes") or {},
            skipped=bool(snap_a["is_packed_or_vm"] or snap_b["is_packed_or_vm"]),
        )

        # Capability + YARA combined set similarity
        cap_set_a = snap_a["yara_rules"] | snap_a["capa_names"] | snap_a["mitre_ids"]
        cap_set_b = snap_b["yara_rules"] | snap_b["capa_names"] | snap_b["mitre_ids"]
        cap_sim = _jaccard(cap_set_a, cap_set_b)

        similarity = self._compute_weighted_similarity(
            identical=identical,
            dim_scores={
                "imports": imp_sim,
                "strings": str_sim,
                "code_units": unit_sim,
                "sections": sec_sim,
                "capabilities_yara": cap_sim,
            },
        )

        kpis = {
            "similarity_pct": similarity["overall_pct"],
            "sections_added": len(sections_delta["added"]),
            "sections_removed": len(sections_delta["removed"]),
            "sections_modified": len(sections_delta["modified"]),
            "imports_added": len(imports_delta["added_imports"]),
            "imports_removed": len(imports_delta["removed_imports"]),
            "high_risk_apis_added": len(imports_delta["high_risk_added"]),
            "yara_added": len(yara_delta["added"]),
            "capa_added": len(capa_delta["added_capabilities"]),
            "mitre_added": len(capa_delta["added_mitre"]),
            "iocs_only_a": len(strings_iocs_delta["iocs_only_a"]),
            "iocs_only_b": len(strings_iocs_delta["iocs_only_b"]),
            "iocs_shared": len(strings_iocs_delta["iocs_shared"]),
            "units_added": len(code_units_delta["added_units"]),
            "units_removed": len(code_units_delta["removed_units"]),
            "units_size_changed": len(code_units_delta["size_changed_units"]),
            "func_hashes_matched": int(function_hashes_delta.get("shared_hash_count", 0)),
        }

        unpack_delta = (
            compute_unpack_delta(snap_a, snap_b, sections_delta, imports_delta, strings_iocs_delta, code_units_delta)
            if mode == "unpack_delta"
            else None
        )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            **({"unpack_delta": unpack_delta} if unpack_delta is not None else {}),
            "mode": mode,
            "schema_version": "1.1",
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "duration_ms": elapsed_ms,
            "metadata": metadata,
            "similarity": similarity,
            "kpis": kpis,
            "sections_delta": sections_delta,
            "imports_delta": imports_delta,
            "exports_delta": exports_delta,
            "resources_delta": resources_delta,
            "yara_delta": yara_delta,
            "capa_delta": capa_delta,
            "strings_iocs_delta": strings_iocs_delta,
            "code_units_delta": code_units_delta,
            "function_hashes_delta": function_hashes_delta,
        }

    # ------------------------------------------------------------------
    # Snapshot collector
    # ------------------------------------------------------------------
    def _collect_snapshot(self, path: Path, *, skip_capa: bool, use_floss: bool) -> dict[str, Any]:
        case, _ = self.case_store.open_or_create_case(path)
        triage_ev = self.triage_analyzer.analyze(case)
        # Re-read updated case target after triage
        refreshed = self.case_store.get_case(case.case_id) or case
        prot_ev = self.protection_analyzer.analyze(refreshed, deep=True)
        refreshed = self.case_store.get_case(case.case_id) or refreshed

        yara_rules: set[str] = set()
        mitre_ids: set[str] = set()
        try:
            yara_ev = self.yara_analyzer.scan(refreshed, category="all", persist_evidence=True)
            yara_rules = {str(r) for r in (yara_ev.summary.get("matched_rules") or []) if r}
            for tid in yara_ev.summary.get("mitre_attack") or []:
                if tid:
                    mitre_ids.add(str(tid).upper())
        except Exception:
            pass

        capa_names: set[str] = set()
        mbc_ids: set[str] = set()
        if not skip_capa:
            try:
                capa_ev = self.capa_analyzer.analyze(refreshed, timeout_sec=90)
                for cap in capa_ev.facets.get("capabilities") or []:
                    if isinstance(cap, dict) and cap.get("name"):
                        capa_names.add(str(cap["name"]))
                for item in capa_ev.facets.get("attck_techniques") or []:
                    tid = item.get("id") if isinstance(item, dict) else item
                    if tid and str(tid).strip():
                        mitre_ids.add(str(tid).strip().upper())
                for mbc in capa_ev.facets.get("mbc_behaviors") or []:
                    if isinstance(mbc, dict):
                        label = str(mbc.get("id") or mbc.get("behavior") or "").strip()
                        if label:
                            mbc_ids.add(label)
            except Exception:
                pass

        str_ev = self.strings_analyzer.analyze(refreshed, use_floss=use_floss, min_length=4, timeout_sec=90)
        iocs: dict[tuple[str, str], dict[str, Any]] = {}
        for row in str_ev.facets.get("iocs") or []:
            if isinstance(row, dict) and row.get("type") and row.get("value"):
                k = (str(row["type"]).lower(), str(row["value"]).lower())
                iocs[k] = {
                    "type": str(row["type"]).lower(),
                    "value": str(row["value"]),
                    "source": str(row.get("source") or "strings"),
                }

        strings_set: set[str] = set()
        for row in (str_ev.facets.get("static_strings") or [])[:5000]:
            s = row.get("string") if isinstance(row, dict) else str(row)
            if s and len(s.strip()) >= 6:
                strings_set.add(s.strip()[:160])

        interesting_set: set[str] = set()
        for row in (str_ev.facets.get("interesting_strings") or [])[:500]:
            s = row.get("string") if isinstance(row, dict) else str(row)
            if s and len(s.strip()) >= 4:
                interesting_set.add(s.strip()[:200])

        # Code units + extra passive script IOCs/strings
        code_units: list[dict[str, Any]] = []
        kind = refreshed.target.target_kind
        try:
            if kind == TargetKind.SCRIPT:
                sdata = self.script_analyzer.analyze_script_data(refreshed)
                code_units = list(sdata.get("units") or [])
                for row in sdata.get("iocs") or []:
                    if isinstance(row, dict) and row.get("type") and row.get("value"):
                        k = (str(row["type"]).lower(), str(row["value"]).lower())
                        iocs[k] = {
                            "type": str(row["type"]).lower(),
                            "value": str(row["value"]),
                            "source": str(row.get("source") or "script_layer"),
                        }
                for lyr in sdata.get("layers_meta") or []:
                    lid = str(lyr.get("layer_id") or "")
                    blk = (sdata.get("blocks") or {}).get(lid) or {}
                    for ln in (blk.get("lines") or [])[:200]:
                        clean_ln = str(ln).strip()
                        if len(clean_ln) >= 6:
                            strings_set.add(clean_ln[:160])
            elif kind == TargetKind.ANDROID_APK:
                u_ev = self.apk_analyzer.list_units(refreshed)
                code_units = list(u_ev.facets.get("units") or [])
            elif kind == TargetKind.DOTNET:
                u_ev = self.dotnet_analyzer.list_units(refreshed)
                code_units = list(u_ev.facets.get("units") or [])
            elif kind == TargetKind.ARCHIVE and self.archive_analyzer is not None:
                adata = self.archive_analyzer.analyze_archive_data(refreshed)
                code_units = list(adata.get("units") or [])
                for row in adata.get("iocs") or []:
                    if isinstance(row, dict) and row.get("type") and row.get("value"):
                        k = (str(row["type"]).lower(), str(row["value"]).lower())
                        iocs[k] = {
                            "type": str(row["type"]).lower(),
                            "value": str(row["value"]),
                            "source": str(row.get("source") or "archive"),
                        }
            else:
                u_ev = self.native_analyzer.list_units(refreshed)
                code_units = list(u_ev.facets.get("units") or [])
        except Exception:
            code_units = []

        pe_forensics = triage_ev.facets.get("pe_forensics") if isinstance(triage_ev.facets.get("pe_forensics"), dict) else {}
        imphash = pe_forensics.get("imphash") or triage_ev.summary.get("imphash")
        resources_by_type = list(((pe_forensics.get("resources_summary") or {}).get("by_type")) or [])
        is_packed = bool(prot_ev.summary.get("is_packed_or_vm"))
        func_hashes: dict[str, dict[str, Any]] = {}
        if not is_packed and kind in (TargetKind.NATIVE_PE, TargetKind.NATIVE_ELF) and code_units:
            raw_ib = (triage_ev.facets.get("headers") or {}).get("image_base")
            func_hashes = self._compute_normalized_function_hashes(
                Path(refreshed.target.path),
                arch=str(refreshed.target.arch or (triage_ev.facets.get("headers") or {}).get("arch") or "x86_64"),
                sections=list(triage_ev.facets.get("sections") or []),
                image_base=self._parse_int(raw_ib),
                code_units=code_units,
            )

        return {
            "case_id": refreshed.case_id,
            "path": refreshed.target.path,
            "filename": refreshed.target.filename,
            "sha256": refreshed.target.sha256,
            "md5": refreshed.target.md5,
            "imphash": imphash,
            "resources_by_type": resources_by_type,
            "func_hashes": func_hashes,
            "size_bytes": refreshed.target.size_bytes,
            "target_kind": refreshed.target.target_kind.value,
            "arch": refreshed.target.arch or (triage_ev.facets.get("headers") or {}).get("arch"),
            "overall_entropy": float(triage_ev.summary.get("overall_entropy") or 0.0),
            "is_packed_or_vm": is_packed,
            "detected_protector": prot_ev.summary.get("detected_protector"),
            "sections": list(triage_ev.facets.get("sections") or []),
            "imports": list(triage_ev.facets.get("imports") or []),
            "exports": list(triage_ev.facets.get("exports") or []),
            "yara_rules": yara_rules,
            "capa_names": capa_names,
            "mitre_ids": mitre_ids,
            "mbc_ids": mbc_ids,
            "iocs": iocs,
            "strings_set": strings_set,
            "interesting_set": interesting_set,
            "code_units": code_units,
        }

    @staticmethod
    def _parse_int(val: Any) -> int:
        if val is None or isinstance(val, bool):
            return 0
        if isinstance(val, int):
            return val
        s = str(val).strip()
        if not s:
            return 0
        try:
            return int(s, 0)
        except ValueError:
            return 0

    @staticmethod
    def _compute_normalized_function_hashes(
        target_path: Path,
        *,
        arch: str,
        sections: list[dict[str, Any]],
        image_base: int,
        code_units: list[dict[str, Any]],
        max_funcs: int = 250,
    ) -> dict[str, dict[str, Any]]:
        """Compute normalized opcode-stream SHA-256 hashes for unpacked native functions (masks call/jmp/imm offsets)."""
        if not target_path.is_file() or not sections:
            return {}
        try:
            file_size = target_path.stat().st_size
            if file_size > 64 * 1024 * 1024:
                return {}
            raw_bytes = target_path.read_bytes()
        except OSError:
            return {}

        sec_ranges: list[tuple[int, int, int, int]] = []
        for s in sections:
            if not isinstance(s, dict):
                continue
            vaddr = BinaryDiffAnalyzer._parse_int(s.get("virtual_address"))
            vsize = max(BinaryDiffAnalyzer._parse_int(s.get("virtual_size")), BinaryDiffAnalyzer._parse_int(s.get("raw_size")))
            raw_off = BinaryDiffAnalyzer._parse_int(s.get("raw_offset") or s.get("offset"))
            raw_sz = BinaryDiffAnalyzer._parse_int(s.get("raw_size"))
            if raw_sz > 0 and vsize > 0:
                sec_ranges.append((vaddr, vaddr + vsize, raw_off, raw_sz))
        if not sec_ranges:
            return {}

        cs_md = None
        try:
            import capstone  # type: ignore[import-untyped]

            a_low = arch.lower()
            if "arm64" in a_low or "aarch64" in a_low:
                cs_md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            elif "arm" in a_low:
                cs_md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            elif "64" in a_low:
                cs_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            else:
                cs_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        except Exception:
            cs_md = None

        def _va_to_off(va: int) -> int | None:
            candidates = [va]
            if image_base > 0 and va >= image_base:
                candidates.append(va - image_base)
            for cand in candidates:
                for va_start, va_end, raw_off, raw_sz in sec_ranges:
                    if va_start <= cand < va_end:
                        delta = cand - va_start
                        if delta < raw_sz:
                            return raw_off + delta
            return None

        hashes: dict[str, dict[str, Any]] = {}
        for u in code_units[:max_funcs]:
            if not isinstance(u, dict):
                continue
            name = str(u.get("name") or u.get("unit_id") or "").strip()
            addr_raw = str(u.get("address") or "").strip()
            if not name or not addr_raw:
                continue
            try:
                va = int(addr_raw, 16) if addr_raw.lower().startswith("0x") else int(addr_raw)
            except ValueError:
                continue
            off = _va_to_off(va)
            if off is None or off >= len(raw_bytes):
                continue
            sz = int(u.get("size") or 64)
            chunk = raw_bytes[off : off + max(16, min(sz, 512))]
            if len(chunk) < 8:
                continue

            if cs_md is not None:
                tokens: list[str] = []
                for ins in cs_md.disasm(chunk, va):
                    mnem = ins.mnemonic
                    b0 = ins.bytes[0] if ins.bytes else 0
                    # Mask relative branch/call displacements & immediate addresses by hashing mnemonic+opcode0+size
                    tokens.append(f"{mnem}:{b0:02x}:{len(ins.bytes)}")
                material = "|".join(tokens).encode("ascii", errors="ignore") if tokens else chunk
            else:
                material = chunk

            digest = hashlib.sha256(material).hexdigest()[:16]
            hashes[name] = {"hash": digest, "address": addr_raw, "size": sz}
        return hashes

    @staticmethod
    def _diff_resources(res_a: list[dict[str, Any]], res_b: list[dict[str, Any]]) -> dict[str, Any]:
        ma = {str(r.get("type") or ""): int(r.get("count") or 0) for r in res_a if isinstance(r, dict) and r.get("type")}
        mb = {str(r.get("type") or ""): int(r.get("count") or 0) for r in res_b if isinstance(r, dict) and r.get("type")}
        added = [{"type": k, "count_b": mb[k]} for k in sorted(set(mb) - set(ma))]
        removed = [{"type": k, "count_a": ma[k]} for k in sorted(set(ma) - set(mb))]
        changed = [
            {"type": k, "count_a": ma[k], "count_b": mb[k], "delta": mb[k] - ma[k]}
            for k in sorted(set(ma) & set(mb))
            if ma[k] != mb[k]
        ]
        return {"added": added, "removed": removed, "changed": changed, "total_types_a": len(ma), "total_types_b": len(mb)}

    @staticmethod
    def _diff_function_hashes(
        fh_a: dict[str, dict[str, Any]],
        fh_b: dict[str, dict[str, Any]],
        *,
        skipped: bool = False,
    ) -> dict[str, Any]:
        if skipped or (not fh_a and not fh_b):
            return {
                "skipped": skipped,
                "total_a": len(fh_a),
                "total_b": len(fh_b),
                "shared_hash_count": 0,
                "renamed_matches": [],
                "modified_same_name": [],
                "similarity_pct": None,
            }
        hashes_a = {v["hash"] for v in fh_a.values() if v.get("hash")}
        hashes_b = {v["hash"] for v in fh_b.values() if v.get("hash")}
        shared_hashes = hashes_a & hashes_b

        by_hash_a: dict[str, list[str]] = {}
        for name, meta in fh_a.items():
            by_hash_a.setdefault(meta["hash"], []).append(name)

        renamed_matches: list[dict[str, Any]] = []
        for name_b, meta_b in fh_b.items():
            hb = meta_b["hash"]
            if hb in by_hash_a and name_b not in fh_a:
                renamed_matches.append(
                    {"name_a": by_hash_a[hb][0], "name_b": name_b, "normalized_hash": hb, "size_b": meta_b["size"]}
                )

        modified_same_name: list[dict[str, Any]] = []
        for name in sorted(set(fh_a) & set(fh_b)):
            if fh_a[name]["hash"] != fh_b[name]["hash"]:
                modified_same_name.append(
                    {
                        "name": name,
                        "hash_a": fh_a[name]["hash"],
                        "hash_b": fh_b[name]["hash"],
                        "size_a": fh_a[name]["size"],
                        "size_b": fh_b[name]["size"],
                    }
                )

        sim = _jaccard(hashes_a, hashes_b)
        return {
            "skipped": False,
            "total_a": len(fh_a),
            "total_b": len(fh_b),
            "shared_hash_count": len(shared_hashes),
            "renamed_matches": renamed_matches[:100],
            "modified_same_name": modified_same_name[:100],
            "similarity_pct": round(sim * 100.0, 2) if sim is not None else None,
        }

    # ------------------------------------------------------------------
    # Delta Calculators
    # ------------------------------------------------------------------
    @staticmethod
    def _diff_sections(
        secs_a: list[dict[str, Any]],
        secs_b: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], float | None]:
        map_a = {str(s.get("name") or f"idx_{i}"): s for i, s in enumerate(secs_a) if isinstance(s, dict)}
        map_b = {str(s.get("name") or f"idx_{i}"): s for i, s in enumerate(secs_b) if isinstance(s, dict)}

        names_a = set(map_a.keys())
        names_b = set(map_b.keys())

        added = [
            {
                "name": name,
                "entropy_b": round(float(map_b[name].get("entropy") or 0.0), 4),
                "raw_size_b": int(map_b[name].get("raw_size") or 0),
                "perms_b": str(map_b[name].get("permissions") or "-"),
                "is_wx": bool(map_b[name].get("is_wx")),
            }
            for name in sorted(names_b - names_a)
        ]
        removed = [
            {
                "name": name,
                "entropy_a": round(float(map_a[name].get("entropy") or 0.0), 4),
                "raw_size_a": int(map_a[name].get("raw_size") or 0),
                "perms_a": str(map_a[name].get("permissions") or "-"),
                "is_wx": bool(map_a[name].get("is_wx")),
            }
            for name in sorted(names_a - names_b)
        ]

        modified: list[dict[str, Any]] = []
        unchanged = 0
        entropy_proximities: list[float] = []
        for name in sorted(names_a & names_b):
            sa = map_a[name]
            sb = map_b[name]
            ent_a = round(float(sa.get("entropy") or 0.0), 4)
            ent_b = round(float(sb.get("entropy") or 0.0), 4)
            ent_d = round(ent_b - ent_a, 4)
            sz_a = int(sa.get("raw_size") or 0)
            sz_b = int(sb.get("raw_size") or 0)
            sz_d = sz_b - sz_a
            pa = str(sa.get("permissions") or "-")
            pb = str(sb.get("permissions") or "-")
            entropy_proximities.append(max(0.0, 1.0 - abs(ent_d) / 8.0))
            if abs(ent_d) >= 0.01 or sz_d != 0 or pa != pb:
                modified.append(
                    {
                        "name": name,
                        "entropy_a": ent_a,
                        "entropy_b": ent_b,
                        "entropy_delta": ent_d,
                        "raw_size_a": sz_a,
                        "raw_size_b": sz_b,
                        "size_delta": sz_d,
                        "perms_a": pa,
                        "perms_b": pb,
                        "perms_changed": pa != pb,
                        "high_entropy_alert": ent_b >= 7.2 or ent_a >= 7.2,
                        "is_wx_b": bool(sb.get("is_wx")),
                    }
                )
            else:
                unchanged += 1

        # Section similarity combines name Jaccard with entropy proximity on shared sections
        name_j = _jaccard(names_a, names_b)
        if name_j is None:
            sec_sim = None
        else:
            avg_prox = sum(entropy_proximities) / len(entropy_proximities) if entropy_proximities else 1.0
            sec_sim = round(name_j * (0.7 + 0.3 * avg_prox), 6)

        return (
            {
                "added": added,
                "removed": removed,
                "modified": modified,
                "unchanged_count": unchanged,
                "total_a": len(map_a),
                "total_b": len(map_b),
            },
            sec_sim,
        )

    @staticmethod
    def _diff_imports(
        imps_a: list[dict[str, Any]],
        imps_b: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], float | None]:
        def _normalize(rows: list[dict[str, Any]]) -> tuple[set[str], set[str], dict[str, dict[str, str]]]:
            libs: set[str] = set()
            keys: set[str] = set()
            lookup: dict[str, dict[str, str]] = {}
            for r in rows:
                if not isinstance(r, dict):
                    continue
                lib = str(r.get("library") or "").strip().lower()
                fn = str(r.get("function") or "").strip()
                if not fn:
                    continue
                if lib:
                    libs.add(lib)
                k = f"{lib}!{fn}" if lib else fn
                keys.add(k)
                lookup[k] = {"library": lib or "-", "function": fn}
            return libs, keys, lookup

        libs_a, keys_a, look_a = _normalize(imps_a)
        libs_b, keys_b, look_b = _normalize(imps_b)

        added_list: list[dict[str, Any]] = []
        high_risk_added: list[dict[str, Any]] = []
        for k in sorted(keys_b - keys_a):
            row = dict(look_b[k])
            risk_cat = _classify_high_risk_api(row["function"])
            row["high_risk"] = bool(risk_cat)
            row["risk_category"] = risk_cat
            added_list.append(row)
            if risk_cat:
                high_risk_added.append(row)

        removed_list: list[dict[str, Any]] = []
        high_risk_removed: list[dict[str, Any]] = []
        for k in sorted(keys_a - keys_b):
            row = dict(look_a[k])
            risk_cat = _classify_high_risk_api(row["function"])
            row["high_risk"] = bool(risk_cat)
            row["risk_category"] = risk_cat
            removed_list.append(row)
            if risk_cat:
                high_risk_removed.append(row)

        return (
            {
                "added_libraries": sorted(libs_b - libs_a),
                "removed_libraries": sorted(libs_a - libs_b),
                "added_imports": added_list,
                "removed_imports": removed_list,
                "high_risk_added": high_risk_added,
                "high_risk_removed": high_risk_removed,
                "shared_count": len(keys_a & keys_b),
                "total_a": len(keys_a),
                "total_b": len(keys_b),
            },
            _jaccard(keys_a, keys_b),
        )

    @staticmethod
    def _diff_exports(exps_a: list[dict[str, Any]], exps_b: list[dict[str, Any]]) -> dict[str, Any]:
        names_a = {str(e.get("name") or f"ord_{e.get('ordinal')}") for e in exps_a if isinstance(e, dict)}
        names_b = {str(e.get("name") or f"ord_{e.get('ordinal')}") for e in exps_b if isinstance(e, dict)}
        return {
            "added_exports": sorted(names_b - names_a),
            "removed_exports": sorted(names_a - names_b),
            "shared_count": len(names_a & names_b),
            "total_a": len(names_a),
            "total_b": len(names_b),
        }

    @staticmethod
    def _diff_string_sets(set_a: set[str], set_b: set[str], *, item_key: str) -> dict[str, Any]:
        return {
            "added": sorted(set_b - set_a),
            "removed": sorted(set_a - set_b),
            "shared": sorted(set_a & set_b),
            f"total_{item_key}_a": len(set_a),
            f"total_{item_key}_b": len(set_b),
        }

    @staticmethod
    def _diff_capa(snap_a: dict[str, Any], snap_b: dict[str, Any], *, skipped: bool) -> dict[str, Any]:
        ca, cb = snap_a["capa_names"], snap_b["capa_names"]
        ma, mb = snap_a["mitre_ids"], snap_b["mitre_ids"]
        ba, bb = snap_a["mbc_ids"], snap_b["mbc_ids"]
        return {
            "skipped": skipped,
            "added_capabilities": sorted(cb - ca),
            "removed_capabilities": sorted(ca - cb),
            "shared_capabilities": sorted(ca & cb),
            "added_mitre": sorted(mb - ma),
            "removed_mitre": sorted(ma - mb),
            "shared_mitre": sorted(ma & mb),
            "added_mbc": sorted(bb - ba),
            "removed_mbc": sorted(ba - bb),
        }

    @staticmethod
    def _diff_strings_and_iocs(
        snap_a: dict[str, Any],
        snap_b: dict[str, Any],
    ) -> tuple[dict[str, Any], float | None]:
        iocs_a: dict[tuple[str, str], dict[str, Any]] = snap_a["iocs"]
        iocs_b: dict[tuple[str, str], dict[str, Any]] = snap_b["iocs"]
        ka, kb = set(iocs_a.keys()), set(iocs_b.keys())

        only_a = [iocs_a[k] for k in sorted(ka - kb)]
        only_b = [iocs_b[k] for k in sorted(kb - ka)]
        shared = [iocs_b[k] for k in sorted(ka & kb)]

        sa: set[str] = snap_a["strings_set"]
        sb: set[str] = snap_b["strings_set"]
        ia: set[str] = snap_a["interesting_set"]
        ib: set[str] = snap_b["interesting_set"]

        return (
            {
                "iocs_only_a": only_a,
                "iocs_only_b": only_b,
                "iocs_shared": shared,
                "interesting_only_a": sorted(ia - ib)[:80],
                "interesting_only_b": sorted(ib - ia)[:80],
                "strings_total_a": len(sa),
                "strings_total_b": len(sb),
                "strings_shared_count": len(sa & sb),
            },
            _jaccard(sa, sb),
        )

    @staticmethod
    def _diff_code_units(
        units_a: list[dict[str, Any]],
        units_b: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], float | None]:
        def _index(units: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
            idx: dict[str, dict[str, Any]] = {}
            for u in units:
                if not isinstance(u, dict):
                    continue
                name = str(u.get("name") or u.get("unit_id") or "").strip()
                if not name:
                    continue
                if name not in idx:
                    idx[name] = {
                        "name": name,
                        "unit_id": str(u.get("unit_id") or name),
                        "address": str(u.get("address") or ""),
                        "size": int(u.get("size") or 0),
                        "kind": str(u.get("kind") or "function"),
                        "relevance_score": float(u.get("relevance_score") or 0.0),
                    }
            return idx

        idx_a = _index(units_a)
        idx_b = _index(units_b)
        na, nb = set(idx_a.keys()), set(idx_b.keys())

        added = [idx_b[n] for n in sorted(nb - na)]
        removed = [idx_a[n] for n in sorted(na - nb)]

        size_changed: list[dict[str, Any]] = []
        for n in sorted(na & nb):
            ua, ub = idx_a[n], idx_b[n]
            if ua["size"] != ub["size"]:
                size_changed.append(
                    {
                        "name": n,
                        "size_a": ua["size"],
                        "size_b": ub["size"],
                        "size_delta": ub["size"] - ua["size"],
                        "address_a": ua["address"],
                        "address_b": ub["address"],
                    }
                )
        size_changed.sort(key=lambda r: abs(int(r["size_delta"])), reverse=True)

        return (
            {
                "added_units": added[:200],
                "removed_units": removed[:200],
                "size_changed_units": size_changed[:200],
                "added_total": len(added),
                "removed_total": len(removed),
                "size_changed_total": len(size_changed),
                "shared_count": len(na & nb),
                "total_a": len(na),
                "total_b": len(nb),
            },
            _jaccard(na, nb),
        )

    @staticmethod
    def _compute_weighted_similarity(
        *,
        identical: bool,
        dim_scores: dict[str, float | None],
    ) -> dict[str, Any]:
        if identical:
            breakdown = {k: (100.0 if v is not None else None) for k, v in dim_scores.items()}
            return {
                "overall_pct": 100.0,
                "verdict": "IDENTICAL",
                "breakdown_pct": breakdown,
                "active_dimensions": [k for k, v in dim_scores.items() if v is not None],
            }

        weighted_sum = 0.0
        weight_total = 0.0
        breakdown: dict[str, float | None] = {}
        active: list[str] = []

        for dim, weight in _SIMILARITY_WEIGHTS.items():
            val = dim_scores.get(dim)
            if val is None:
                breakdown[dim] = None
                continue
            pct = round(max(0.0, min(1.0, float(val))) * 100.0, 2)
            breakdown[dim] = pct
            weighted_sum += val * weight
            weight_total += weight
            active.append(dim)

        overall_pct = round((weighted_sum / weight_total) * 100.0, 2) if weight_total > 0 else 0.0
        return {
            "overall_pct": overall_pct,
            "verdict": _similarity_verdict(overall_pct, identical_sha256=False),
            "breakdown_pct": breakdown,
            "active_dimensions": active,
        }


def compute_unpack_delta(
    snap_a: dict[str, Any],
    snap_b: dict[str, Any],
    sections_delta: dict[str, Any],
    imports_delta: dict[str, Any],
    strings_iocs_delta: dict[str, Any],
    code_units_delta: dict[str, Any],
) -> dict[str, Any]:
    """What the dump (B) revealed relative to the protected original (A). All rows are observations of B."""
    secs_a = {str(x.get("name")): x for x in snap_a.get("sections") or [] if isinstance(x, dict)}
    revealed_sections = []
    for sb in snap_b.get("sections") or []:
        if not isinstance(sb, dict):
            continue
        name = str(sb.get("name"))
        sa = secs_a.get(name)
        rb = int(sb.get("raw_size") or 0)
        eb = float(sb.get("entropy") or 0.0)
        if sa is None:
            if rb > 0:
                revealed_sections.append({"name": name, "change": "new_section", "raw_size_b": rb, "entropy_b": round(eb, 3)})
            continue
        ra = int(sa.get("raw_size") or 0)
        ea = float(sa.get("entropy") or 0.0)
        if ra == 0 and rb > 0:
            revealed_sections.append({"name": name, "change": "raw_size_0_to_content", "raw_size_a": 0, "raw_size_b": rb, "entropy_b": round(eb, 3)})
        elif ea >= 7.0 and eb <= ea - 1.0 and rb > 0:
            revealed_sections.append({"name": name, "change": "entropy_dropped", "entropy_a": round(ea, 3), "entropy_b": round(eb, 3), "raw_size_b": rb})
    strings_a: set[str] = snap_a.get("strings_set") or set()
    revealed_strings = [{"string": x} for x in sorted((snap_b.get("strings_set") or set()) - strings_a)][:2000]
    revealed_functions = list(code_units_delta.get("added_units") or [])
    return {
        "revealed_sections": revealed_sections,
        "revealed_functions": revealed_functions,
        "revealed_imports": list(imports_delta.get("added_imports") or []),
        "revealed_strings": revealed_strings,
        "revealed_iocs": list(strings_iocs_delta.get("iocs_only_b") or []),
        "counts": {
            "sections": len(revealed_sections),
            "functions": int(code_units_delta.get("added_total") or len(revealed_functions)),
            "functions_a": int(code_units_delta.get("total_a") or 0),
            "functions_b": int(code_units_delta.get("total_b") or 0),
            "imports": len(imports_delta.get("added_imports") or []),
            "strings": len(revealed_strings),
            "iocs": len(strings_iocs_delta.get("iocs_only_b") or []),
        },
        "a_is_packed_or_vm": bool(snap_a.get("is_packed_or_vm")),
        "b_is_packed_or_vm": bool(snap_b.get("is_packed_or_vm")),
    }


def build_diff_facets(diff: dict[str, Any]) -> dict[str, Any]:
    """Flatten a BinaryDiffAnalyzer result into compact, inspectable `added`/`removed`/`changed` Evidence facets."""
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []

    sec = diff.get("sections_delta") or {}
    for s in sec.get("added") or []:
        added.append({"category": "section", **s})
    for s in sec.get("removed") or []:
        removed.append({"category": "section", **s})
    for s in sec.get("modified") or []:
        changed.append({"category": "section", **s})

    imp = diff.get("imports_delta") or {}
    for i in imp.get("added_imports") or []:
        added.append({"category": "import", **i})
    for i in imp.get("removed_imports") or []:
        removed.append({"category": "import", **i})

    res = diff.get("resources_delta") or {}
    for r in res.get("added") or []:
        added.append({"category": "resource", **r})
    for r in res.get("removed") or []:
        removed.append({"category": "resource", **r})
    for r in res.get("changed") or []:
        changed.append({"category": "resource", **r})

    yara_d = diff.get("yara_delta") or {}
    for rname in yara_d.get("added") or []:
        added.append({"category": "yara_rule", "rule": rname})
    for rname in yara_d.get("removed") or []:
        removed.append({"category": "yara_rule", "rule": rname})

    capa_d = diff.get("capa_delta") or {}
    for cname in capa_d.get("added_capabilities") or []:
        added.append({"category": "capability", "name": cname})
    for cname in capa_d.get("removed_capabilities") or []:
        removed.append({"category": "capability", "name": cname})

    si = diff.get("strings_iocs_delta") or {}
    for row in si.get("iocs_only_b") or []:
        added.append({"category": "ioc", **row})
    for row in si.get("iocs_only_a") or []:
        removed.append({"category": "ioc", **row})

    cu = diff.get("code_units_delta") or {}
    for u in cu.get("added_units") or []:
        added.append({"category": "code_unit", **u})
    for u in cu.get("removed_units") or []:
        removed.append({"category": "code_unit", **u})
    for u in cu.get("size_changed_units") or []:
        changed.append({"category": "code_unit_size", **u})

    fh = diff.get("function_hashes_delta") or {}
    for m in fh.get("modified_same_name") or []:
        changed.append({"category": "function_bytes", **m})

    ud = diff.get("unpack_delta") or {}
    extra = {
        k: list(ud.get(k) or [])
        for k in ("revealed_functions", "revealed_strings", "revealed_iocs", "revealed_imports", "revealed_sections")
    } if ud else {}
    return {
        **extra,
        "added": added,
        "removed": removed,
        "changed": changed,
        "function_hash_matches": list(fh.get("renamed_matches") or []),
        "sections_delta": sec,
        "imports_delta": imp,
        "strings_iocs_delta": si,
        "code_units_delta": cu,
    }


# ----------------------------------------------------------------------
# Markdown Diff Renderer
# ----------------------------------------------------------------------
def render_diff_markdown(diff: dict[str, Any]) -> str:
    """Render a BinaryDiffAnalyzer result as clean GitHub-Flavored Markdown."""
    m = diff["metadata"]
    ta, tb = m["target_a"], m["target_b"]
    sim = diff["similarity"]
    sec = diff["sections_delta"]
    imp = diff["imports_delta"]
    exp = diff["exports_delta"]
    yara_d = diff["yara_delta"]
    capa_d = diff["capa_delta"]
    ioc_d = diff["strings_iocs_delta"]
    unit_d = diff["code_units_delta"]

    lines: list[str] = [
        f"# ReAtlas Binary Diff — `{ta['filename']}` vs `{tb['filename']}`",
        "",
        f"- **Similarity Score**: **{sim['overall_pct']:.2f}%** (`{sim['verdict']}`)",
        f"- **Identical SHA-256**: `{m['identical_sha256']}`",
        f"- **Size Delta**: `{m['size_delta_bytes']:+d}` bytes (`{m['size_delta_pct']:+.2f}%`)",
        f"- **Entropy Delta**: `{m['entropy_delta']:+.4f}` (`{ta['overall_entropy']:.4f}` → `{tb['overall_entropy']:.4f}`)",
        "",
        "## 1. Targets Overview",
        "| Attribute | Target A | Target B |",
        "|---|---|---|",
        f"| **Filename** | `{ta['filename']}` | `{tb['filename']}` |",
        f"| **SHA-256** | `{ta['sha256']}` | `{tb['sha256']}` |",
        f"| **Kind / Arch** | `{ta['target_kind']}` / `{ta['arch'] or '-'}` | `{tb['target_kind']}` / `{tb['arch'] or '-'}` |",
        f"| **Size (B)** | `{ta['size_bytes']:,}` | `{tb['size_bytes']:,}` |",
        f"| **Entropy** | `{ta['overall_entropy']:.4f}` | `{tb['overall_entropy']:.4f}` |",
        f"| **Protector / VM** | `{ta['detected_protector'] or 'none'}` | `{tb['detected_protector'] or 'none'}` |",
        "",
        "## 2. Similarity Breakdown",
    ]
    for dim, val in (sim.get("breakdown_pct") or {}).items():
        lines.append(f"- **{dim}**: `{f'{val:.2f}%' if val is not None else 'n/a'}`")

    lines.extend(["", "## 3. Sections & Entropy Delta"])
    if not sec["added"] and not sec["removed"] and not sec["modified"]:
        lines.append("_No section differences detected._")
    else:
        for s in sec["added"]:
            lines.append(f"- **[ADDED]** `{s['name']}` (size={s['raw_size_b']}, entropy={s['entropy_b']:.3f}, perms={s['perms_b']})")
        for s in sec["removed"]:
            lines.append(f"- **[REMOVED]** `{s['name']}` (size={s['raw_size_a']}, entropy={s['entropy_a']:.3f}, perms={s['perms_a']})")
        for s in sec["modified"]:
            lines.append(
                f"- **[MODIFIED]** `{s['name']}`: entropy `{s['entropy_a']:.3f}` → `{s['entropy_b']:.3f}` "
                f"(`{s['entropy_delta']:+.3f}`), size `{s['size_delta']:+d}` B"
            )

    lines.extend(["", "## 4. Imports & Exports Delta"])
    lines.append(
        f"- Imports: `+{len(imp['added_imports'])}` added (`{len(imp['high_risk_added'])}` high-risk), "
        f"`-{len(imp['removed_imports'])}` removed, `{imp['shared_count']}` shared"
    )
    if imp["high_risk_added"]:
        lines.append("- **High-Risk APIs Added in B**: " + ", ".join(
            f"`{r['library']}!{r['function']}` ({r['risk_category']})" for r in imp["high_risk_added"][:25]
        ))
    lines.append(
        f"- Exports: `+{len(exp['added_exports'])}` added, `-{len(exp['removed_exports'])}` removed, `{exp['shared_count']}` shared"
    )

    lines.extend(["", "## 5. YARA & CAPA / MITRE ATT&CK Delta"])
    lines.append(f"- YARA Added: {', '.join(f'`{r}`' for r in yara_d['added']) or '_none_'}")
    lines.append(f"- YARA Removed: {', '.join(f'`{r}`' for r in yara_d['removed']) or '_none_'}")
    if capa_d["skipped"]:
        lines.append("- CAPA: _skipped (`--skip-capa`)_")
    else:
        lines.append(f"- CAPA Added: {', '.join(f'`{c}`' for c in capa_d['added_capabilities'][:20]) or '_none_'}")
        lines.append(f"- CAPA Removed: {', '.join(f'`{c}`' for c in capa_d['removed_capabilities'][:20]) or '_none_'}")
        lines.append(f"- MITRE Added: {', '.join(f'`{t}`' for t in capa_d['added_mitre']) or '_none_'}")
        lines.append(f"- MITRE Removed: {', '.join(f'`{t}`' for t in capa_d['removed_mitre']) or '_none_'}")

    lines.extend(["", "## 6. IOCs Delta"])
    lines.append(
        f"- Exclusive to A: `{len(ioc_d['iocs_only_a'])}` | Exclusive to B: `{len(ioc_d['iocs_only_b'])}` | Shared: `{len(ioc_d['iocs_shared'])}`"
    )
    for r in ioc_d["iocs_only_b"][:25]:
        lines.append(f"  - **[ONLY B | {r['type'].upper()}]** `{r['value']}` ({r['source']})")
    for r in ioc_d["iocs_only_a"][:25]:
        lines.append(f"  - **[ONLY A | {r['type'].upper()}]** `{r['value']}` ({r['source']})")

    lines.extend(["", "## 7. Code Units Delta"])
    lines.append(
        f"- Units: `+{unit_d['added_total']}` added, `-{unit_d['removed_total']}` removed, "
        f"`~{unit_d['size_changed_total']}` size-changed, `{unit_d['shared_count']}` shared"
    )
    for u in unit_d["added_units"][:15]:
        lines.append(f"  - **[ADDED]** `{u['name']}` ({u['size']} B)")
    for u in unit_d["size_changed_units"][:15]:
        lines.append(f"  - **[CHANGED]** `{u['name']}` ({u['size_a']} → {u['size_b']} B, `{u['size_delta']:+d}`)")

    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------
# 100% Offline, Anti-XSS Industrial Dark Mode HTML5 Diff Renderer
# ----------------------------------------------------------------------
def _esc(value: Any) -> str:
    text = "" if value is None else str(value)
    return html.escape(text.replace("\x00", ""), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, default=str)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_diff_html(diff: dict[str, Any]) -> str:
    """Render a 100% offline, anti-XSS Industrial Dark Mode HTML5 binary comparison report."""
    m = diff["metadata"]
    ta, tb = m["target_a"], m["target_b"]
    sim = diff["similarity"]
    kpis = diff["kpis"]
    sec = diff["sections_delta"]
    imp = diff["imports_delta"]
    exp = diff["exports_delta"]
    yara_d = diff["yara_delta"]
    capa_d = diff["capa_delta"]
    ioc_d = diff["strings_iocs_delta"]
    unit_d = diff["code_units_delta"]

    sim_pct = float(sim["overall_pct"])
    sim_cls = "ok" if sim_pct >= 75.0 else ("warn" if sim_pct >= 40.0 else "danger")

    # Similarity breakdown bars
    bd_rows: list[str] = []
    for dim, val in (sim.get("breakdown_pct") or {}).items():
        if val is None:
            bd_rows.append(
                f'<div class="bd-row"><span class="bd-name">{_esc(dim)}</span>'
                '<div class="track"><div class="fill fill-muted" style="width:0%"></div></div>'
                '<span class="bd-val muted">n/a</span></div>'
            )
        else:
            fcls = "fill-ok" if val >= 75.0 else ("fill-warn" if val >= 40.0 else "fill-danger")
            bd_rows.append(
                f'<div class="bd-row"><span class="bd-name">{_esc(dim)}</span>'
                f'<div class="track"><div class="fill {fcls}" style="width:{val:.1f}%"></div></div>'
                f'<span class="bd-val">{val:.1f}%</span></div>'
            )

    # Sections table
    sec_rows: list[str] = []
    for s in sec["added"]:
        sec_rows.append(
            "<tr>"
            '<td><span class="badge badge-ok">ADDED</span></td>'
            f'<td><code>{_esc(s["name"])}</code></td>'
            '<td class="num muted">-</td>'
            f'<td class="num">{float(s["entropy_b"]):.3f}</td>'
            '<td class="num txt-ok">NEW</td>'
            f'<td class="num">+{int(s["raw_size_b"]):,}</td>'
            f'<td><code>{_esc(s["perms_b"])}</code>{" <span class=\"badge badge-danger\">W^X</span>" if s.get("is_wx") else ""}</td>'
            "</tr>"
        )
    for s in sec["removed"]:
        sec_rows.append(
            "<tr>"
            '<td><span class="badge badge-danger">REMOVED</span></td>'
            f'<td><code>{_esc(s["name"])}</code></td>'
            f'<td class="num">{float(s["entropy_a"]):.3f}</td>'
            '<td class="num muted">-</td>'
            '<td class="num txt-danger">DEL</td>'
            f'<td class="num">-{int(s["raw_size_a"]):,}</td>'
            f'<td><code>{_esc(s["perms_a"])}</code></td>'
            "</tr>"
        )
    for s in sec["modified"]:
        ed = float(s["entropy_delta"])
        ecls = "txt-danger" if s.get("high_entropy_alert") or abs(ed) >= 0.5 else ("txt-warn" if abs(ed) >= 0.1 else "")
        sec_rows.append(
            "<tr>"
            '<td><span class="badge badge-warn">MODIFIED</span></td>'
            f'<td><code>{_esc(s["name"])}</code></td>'
            f'<td class="num">{float(s["entropy_a"]):.3f}</td>'
            f'<td class="num">{float(s["entropy_b"]):.3f}</td>'
            f'<td class="num {ecls}">{ed:+.3f}</td>'
            f'<td class="num">{int(s["size_delta"]):+,}</td>'
            f'<td><code>{_esc(s["perms_a"])}</code> &rarr; <code>{_esc(s["perms_b"])}</code>'
            f'{" <span class=\"badge badge-danger\">W^X</span>" if s.get("is_wx_b") else ""}</td>'
            "</tr>"
        )
    sections_html = (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Status</th><th>Section</th><th class='num'>Entropy A</th><th class='num'>Entropy B</th>"
        "<th class='num'>Delta Ent</th><th class='num'>Delta Size (B)</th><th>Permissions</th></tr></thead>"
        f"<tbody>{''.join(sec_rows)}</tbody></table></div>"
        if sec_rows
        else '<p class="muted">No section differences detected (or non-PE/ELF targets).</p>'
    )

    # Imports table (filterable by status / high-risk)
    imp_rows: list[str] = []
    for r in imp["added_imports"][:250]:
        hr = bool(r.get("high_risk"))
        risk_badge = f'<span class="badge badge-danger">{_esc(r.get("risk_category"))}</span>' if hr else '<span class="muted">-</span>'
        imp_rows.append(
            f'<tr class="imp-row" data-imp-status="added" data-imp-risk="{"high" if hr else "normal"}" '
            f'data-imp-search="{_esc((r["library"] + " " + r["function"] + " " + str(r.get("risk_category") or "")).lower())}">'
            '<td><span class="badge badge-ok">ADDED</span></td>'
            f'<td><code>{_esc(r["library"])}</code></td>'
            f'<td><code>{_esc(r["function"])}</code></td>'
            f"<td>{risk_badge}</td>"
            "</tr>"
        )
    for r in imp["removed_imports"][:250]:
        hr = bool(r.get("high_risk"))
        risk_badge = f'<span class="badge badge-warn">{_esc(r.get("risk_category"))}</span>' if hr else '<span class="muted">-</span>'
        imp_rows.append(
            f'<tr class="imp-row" data-imp-status="removed" data-imp-risk="{"high" if hr else "normal"}" '
            f'data-imp-search="{_esc((r["library"] + " " + r["function"] + " " + str(r.get("risk_category") or "")).lower())}">'
            '<td><span class="badge badge-danger">REMOVED</span></td>'
            f'<td><code>{_esc(r["library"])}</code></td>'
            f'<td><code>{_esc(r["function"])}</code></td>'
            f"<td>{risk_badge}</td>"
            "</tr>"
        )
    imports_html = (
        '<div class="toolbar no-print">'
        '<input type="search" id="imp-search" class="input" placeholder="Search added/removed imports (DLL, API, risk)...">'
        '<select id="imp-filter" class="select">'
        '<option value="all">All import changes</option>'
        '<option value="high">High-risk APIs only</option>'
        '<option value="added">Added in B</option>'
        '<option value="removed">Removed from A</option>'
        "</select></div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Delta</th><th>Library</th><th>Function</th><th>Risk Signal</th></tr></thead>"
        f"<tbody>{''.join(imp_rows)}</tbody></table></div>"
        if imp_rows
        else '<p class="muted">No import differences detected.</p>'
    )

    # YARA / CAPA / MITRE chips
    def _chip_list(items: list[str], cls: str, empty: str = "none") -> str:
        if not items:
            return f'<span class="muted">{_esc(empty)}</span>'
        return "".join(f'<span class="badge {cls}">{_esc(x)}</span>' for x in items[:50])

    # IOCs delta table
    ioc_rows: list[str] = []
    all_ioc_values: list[str] = []
    for scope_key, badge_cls, label, pool in (
        ("only_b", "badge-ok", "ONLY B", ioc_d["iocs_only_b"]),
        ("only_a", "badge-danger", "ONLY A", ioc_d["iocs_only_a"]),
        ("shared", "badge-neutral", "SHARED", ioc_d["iocs_shared"]),
    ):
        for r in pool[:300]:
            all_ioc_values.append(str(r["value"]))
            ioc_rows.append(
                f'<tr class="ioc-row" data-ioc-scope="{scope_key}" '
                f'data-ioc-search="{_esc((r["type"] + " " + r["value"] + " " + r["source"]).lower())}">'
                f'<td><span class="badge {badge_cls}">{label}</span></td>'
                f'<td><span class="badge badge-accent">{_esc(r["type"].upper())}</span></td>'
                f'<td class="ioc-val"><code>{_esc(r["value"])}</code></td>'
                f'<td><code>{_esc(r["source"])}</code></td>'
                f'<td class="no-print"><button type="button" class="btn btn-sm copy-btn" data-copy="{_esc(r["value"])}">Copy</button></td>'
                "</tr>"
            )
    iocs_html = (
        '<div class="toolbar no-print">'
        '<input type="search" id="ioc-search" class="input" placeholder="Search IOCs (URL, IP, domain, registry, command)...">'
        '<select id="ioc-scope-filter" class="select">'
        '<option value="all">All IOCs</option>'
        '<option value="only_b">Exclusive to B</option>'
        '<option value="only_a">Exclusive to A</option>'
        '<option value="shared">Shared</option>'
        "</select>"
        '<button type="button" class="btn btn-primary" id="btn-copy-all-iocs">Copy All IOCs</button>'
        "</div>"
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Scope</th><th>Type</th><th>Value</th><th>Source</th><th class='no-print'>Action</th></tr></thead>"
        f"<tbody>{''.join(ioc_rows)}</tbody></table></div>"
        if ioc_rows
        else '<p class="muted">No IOCs extracted from either artifact.</p>'
    )

    # Code units delta table
    unit_rows: list[str] = []
    for u in unit_d["added_units"][:120]:
        unit_rows.append(
            "<tr>"
            '<td><span class="badge badge-ok">ADDED</span></td>'
            f'<td><code>{_esc(u["name"])}</code></td>'
            f'<td><code>{_esc(u.get("address") or "-")}</code></td>'
            '<td class="num muted">-</td>'
            f'<td class="num">{int(u.get("size") or 0):,}</td>'
            f'<td class="num txt-ok">+{int(u.get("size") or 0):,}</td>'
            "</tr>"
        )
    for u in unit_d["removed_units"][:120]:
        unit_rows.append(
            "<tr>"
            '<td><span class="badge badge-danger">REMOVED</span></td>'
            f'<td><code>{_esc(u["name"])}</code></td>'
            f'<td><code>{_esc(u.get("address") or "-")}</code></td>'
            f'<td class="num">{int(u.get("size") or 0):,}</td>'
            '<td class="num muted">-</td>'
            f'<td class="num txt-danger">-{int(u.get("size") or 0):,}</td>'
            "</tr>"
        )
    for u in unit_d["size_changed_units"][:120]:
        sd = int(u["size_delta"])
        unit_rows.append(
            "<tr>"
            '<td><span class="badge badge-warn">SIZE DELTA</span></td>'
            f'<td><code>{_esc(u["name"])}</code></td>'
            f'<td><code>{_esc(u.get("address_b") or u.get("address_a") or "-")}</code></td>'
            f'<td class="num">{int(u["size_a"]):,}</td>'
            f'<td class="num">{int(u["size_b"]):,}</td>'
            f'<td class="num">{sd:+,}</td>'
            "</tr>"
        )
    units_html = (
        '<div class="table-wrap"><table class="data-table">'
        "<thead><tr><th>Delta</th><th>Code Unit</th><th>Address / ID</th>"
        "<th class='num'>Size A</th><th class='num'>Size B</th><th class='num'>Delta (B)</th></tr></thead>"
        f"<tbody>{''.join(unit_rows)}</tbody></table></div>"
        if unit_rows
        else '<p class="muted">No added, removed, or resized code units detected.</p>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>ReAtlas Binary Diff — {_esc(ta["filename"])} vs {_esc(tb["filename"])}</title>
<style>
{_DIFF_CSS}
</style>
</head>
<body>
<div class="shell">
  <header class="panel exec-header">
    <div class="header-top">
      <div>
        <div class="brand-tag">REATLAS STRUCTURAL &amp; BEHAVIORAL DIFF</div>
        <h1><code>{_esc(ta["filename"])}</code> <span class="muted">vs</span> <code>{_esc(tb["filename"])}</code></h1>
        <div class="subline">
          <span>Generated: <code>{_esc(diff["generated_at"])}</code></span>
          <span class="sep">|</span>
          <span>Duration: <code>{int(diff["duration_ms"])} ms</code></span>
          <span class="sep">|</span>
          <span>Verdict: <span class="badge badge-{sim_cls}">{_esc(sim["verdict"])}</span></span>
        </div>
      </div>
      <div class="no-print">
        <button type="button" class="btn btn-primary" id="btn-print">Print / Save PDF</button>
      </div>
    </div>

    <div class="compare-grid">
      <div class="target-card">
        <div class="target-tag">TARGET A (BASELINE)</div>
        <div class="kv"><span>Filename</span><code>{_esc(ta["filename"])}</code></div>
        <div class="kv"><span>Kind / Arch</span><code>{_esc(ta["target_kind"])}</code> / <code>{_esc(ta["arch"] or "-")}</code></div>
        <div class="kv"><span>Size / Entropy</span><code>{int(ta["size_bytes"]):,} B</code> / <code>{float(ta["overall_entropy"]):.4f}</code></div>
        <div class="kv"><span>Protector</span><code>{_esc(ta["detected_protector"] or "none")}</code></div>
        <div class="hash-row">
          <span class="hash-label">SHA-256</span>
          <code class="hash-val">{_esc(ta["sha256"])}</code>
          <button type="button" class="btn btn-sm copy-btn no-print" data-copy="{_esc(ta["sha256"])}">Copy</button>
        </div>
      </div>
      <div class="target-card">
        <div class="target-tag">TARGET B (VARIANT)</div>
        <div class="kv"><span>Filename</span><code>{_esc(tb["filename"])}</code></div>
        <div class="kv"><span>Kind / Arch</span><code>{_esc(tb["target_kind"])}</code> / <code>{_esc(tb["arch"] or "-")}</code></div>
        <div class="kv"><span>Size / Entropy</span><code>{int(tb["size_bytes"]):,} B ({int(m["size_delta_bytes"]):+,} B / {float(m["size_delta_pct"]):+.2f}%)</code> / <code>{float(tb["overall_entropy"]):.4f} ({float(m["entropy_delta"]):+.4f})</code></div>
        <div class="kv"><span>Protector</span><code>{_esc(tb["detected_protector"] or "none")}</code></div>
        <div class="hash-row">
          <span class="hash-label">SHA-256</span>
          <code class="hash-val">{_esc(tb["sha256"])}</code>
          <button type="button" class="btn btn-sm copy-btn no-print" data-copy="{_esc(tb["sha256"])}">Copy</button>
        </div>
      </div>
    </div>
  </header>

  <section class="panel sim-panel">
    <div class="sim-score-box sim-{sim_cls}">
      <div class="meta-k">Weighted Jaccard Similarity</div>
      <div class="sim-big">{sim_pct:.2f}%</div>
      <div class="badge badge-{sim_cls}">{_esc(sim["verdict"])}</div>
    </div>
    <div class="sim-breakdown">
      <div class="meta-k">Dimension Breakdown</div>
      {"".join(bd_rows)}
    </div>
  </section>

  <section class="kpi-grid">
    <div class="kpi-card kpi-ok"><div class="kpi-label">Imports Added</div><div class="kpi-value">+{int(kpis["imports_added"])}</div><div class="kpi-sub">-{int(kpis["imports_removed"])} removed</div></div>
    <div class="kpi-card {"kpi-danger" if kpis["high_risk_apis_added"] else "kpi-neutral"}"><div class="kpi-label">High-Risk APIs Added</div><div class="kpi-value">{int(kpis["high_risk_apis_added"])}</div><div class="kpi-sub">Injection / C2 / Crypto / Evasion</div></div>
    <div class="kpi-card kpi-warn"><div class="kpi-label">Section Changes</div><div class="kpi-value">{int(kpis["sections_added"] + kpis["sections_removed"] + kpis["sections_modified"])}</div><div class="kpi-sub">+{int(kpis["sections_added"])} / -{int(kpis["sections_removed"])} / ~{int(kpis["sections_modified"])}</div></div>
    <div class="kpi-card kpi-warn"><div class="kpi-label">New CAPA / MITRE</div><div class="kpi-value">{int(kpis["capa_added"])} / {int(kpis["mitre_added"])}</div><div class="kpi-sub">+{int(kpis["yara_added"])} YARA rules</div></div>
    <div class="kpi-card {"kpi-danger" if kpis["iocs_only_b"] else "kpi-neutral"}"><div class="kpi-label">Exclusive IOCs (B)</div><div class="kpi-value">{int(kpis["iocs_only_b"])}</div><div class="kpi-sub">{int(kpis["iocs_only_a"])} only A | {int(kpis["iocs_shared"])} shared</div></div>
    <div class="kpi-card kpi-accent"><div class="kpi-label">Code Unit Changes</div><div class="kpi-value">{int(kpis["units_added"] + kpis["units_removed"] + kpis["units_size_changed"])}</div><div class="kpi-sub">+{int(kpis["units_added"])} / -{int(kpis["units_removed"])} / ~{int(kpis["units_size_changed"])}</div></div>
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Sections &amp; Entropy Delta</h2><span class="head-note">Unchanged sections: {int(sec["unchanged_count"])}</span></div>
    {sections_html}
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Imports &amp; Exports Delta</h2><span class="head-note">Shared imports: {int(imp["shared_count"])} | Exports: +{len(exp["added_exports"])} / -{len(exp["removed_exports"])}</span></div>
    {imports_html}
  </section>

  <section class="panel">
    <div class="panel-head"><h2>YARA, CAPA &amp; MITRE ATT&amp;CK Delta</h2><span class="head-note">{"CAPA skipped (--skip-capa)" if capa_d["skipped"] else "Behavioral capabilities delta"}</span></div>
    <div class="delta-chips-grid">
      <div class="delta-box"><div class="meta-k">YARA Added in B</div><div class="chip-row">{_chip_list(yara_d["added"], "badge-danger")}</div></div>
      <div class="delta-box"><div class="meta-k">YARA Removed from A</div><div class="chip-row">{_chip_list(yara_d["removed"], "badge-neutral")}</div></div>
      <div class="delta-box"><div class="meta-k">CAPA Capabilities Added</div><div class="chip-row">{_chip_list(capa_d["added_capabilities"], "badge-warn")}</div></div>
      <div class="delta-box"><div class="meta-k">MITRE ATT&amp;CK Added</div><div class="chip-row">{_chip_list(capa_d["added_mitre"], "badge-danger")}</div></div>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Indicators of Compromise (IOCs) Delta</h2><span class="head-note">Only B: {len(ioc_d["iocs_only_b"])} | Only A: {len(ioc_d["iocs_only_a"])} | Shared: {len(ioc_d["iocs_shared"])}</span></div>
    {iocs_html}
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Code Units Delta</h2><span class="head-note">Shared units: {int(unit_d["shared_count"])} (A={int(unit_d["total_a"])}, B={int(unit_d["total_b"])})</span></div>
    {units_html}
  </section>

  <footer class="report-footer">
    <span>ReAtlas v{_esc(__version__)} — Structural &amp; Behavioral Binary Diff</span>
    <span>Generated {_esc(diff["generated_at"])} | 100% offline self-contained artifact</span>
  </footer>
</div>
<script type="application/json" id="reatlas-diff-iocs-json">{_safe_json_for_script(all_ioc_values)}</script>
<script>
{_DIFF_JS}
</script>
</body>
</html>
"""


_DIFF_CSS = """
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
.shell { max-width: 1320px; margin: 0 auto; padding: 24px 20px 48px; display: flex; flex-direction: column; gap: 18px; }
.panel { background: var(--surface); border: 1px solid var(--border); padding: 18px 20px; }
.exec-header { border-top: 2px solid var(--accent); }
.panel-head {
  display: flex; justify-content: space-between; align-items: baseline; gap: 12px;
  padding-bottom: 12px; margin-bottom: 14px; border-bottom: 1px solid var(--border); flex-wrap: wrap;
}
.header-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; }
.brand-tag { font-size: 11px; font-weight: 700; letter-spacing: 0.12em; color: var(--accent); }
h1 { margin: 4px 0 6px; font-size: 20px; font-weight: 700; }
h2 { margin: 0; font-size: 14px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
code { font-family: var(--mono); font-size: 12px; color: var(--text); }
.muted { color: var(--muted); }
.head-note { font-size: 11px; color: var(--muted); }
.sep { color: var(--border-strong); margin: 0 6px; }
.subline { font-size: 12px; color: var(--muted); }
.txt-ok { color: var(--accent); font-weight: 700; }
.txt-warn { color: var(--warn); font-weight: 700; }
.txt-danger { color: var(--danger); font-weight: 700; }
.meta-k { font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }

.compare-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 12px; margin-top: 16px; }
.target-card { background: var(--surface-alt); border: 1px solid var(--border); padding: 12px 14px; display: flex; flex-direction: column; gap: 6px; }
.target-tag { font-size: 10px; font-weight: 700; letter-spacing: 0.1em; color: var(--accent); }
.kv { display: flex; justify-content: space-between; gap: 12px; font-size: 12px; border-bottom: 1px solid var(--border); padding-bottom: 4px; }
.kv span:first-child { color: var(--muted); }
.hash-row { display: grid; grid-template-columns: 64px 1fr auto; gap: 8px; align-items: center; padding-top: 4px; }
.hash-label { font-size: 11px; color: var(--muted); }
.hash-val { overflow-x: auto; white-space: nowrap; color: var(--accent); }

.sim-panel { display: grid; grid-template-columns: 240px 1fr; gap: 20px; align-items: center; }
@media (max-width: 720px) { .sim-panel { grid-template-columns: 1fr; } }
.sim-score-box { background: var(--well); border: 1px solid var(--border); border-left-width: 3px; padding: 16px; text-align: center; }
.sim-ok { border-left-color: var(--accent); }
.sim-warn { border-left-color: var(--warn); }
.sim-danger { border-left-color: var(--danger); }
.sim-big { font-size: 36px; font-weight: 700; margin: 6px 0 8px; }
.sim-breakdown { display: flex; flex-direction: column; gap: 8px; }
.bd-row { display: grid; grid-template-columns: 150px 1fr 64px; gap: 10px; align-items: center; font-size: 12px; }
.bd-name { color: var(--muted); text-transform: uppercase; font-size: 11px; }
.bd-val { text-align: right; font-weight: 700; }
.track { height: 12px; background: var(--well); border: 1px solid var(--border); }
.fill { height: 100%; }
.fill-ok { background: var(--accent); }
.fill-warn { background: var(--warn); }
.fill-danger { background: var(--danger); }
.fill-muted { background: var(--border-strong); }

.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; }
.kpi-card { background: var(--surface); border: 1px solid var(--border); border-left-width: 3px; padding: 14px 16px; }
.kpi-ok { border-left-color: var(--accent); }
.kpi-warn { border-left-color: var(--warn); }
.kpi-danger { border-left-color: var(--danger); }
.kpi-accent { border-left-color: var(--accent); }
.kpi-neutral { border-left-color: var(--border-strong); }
.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.kpi-value { font-size: 26px; font-weight: 700; margin: 4px 0 2px; line-height: 1.1; }
.kpi-sub { font-size: 11px; color: var(--muted); }

.btn { font-family: var(--mono); font-size: 12px; background: var(--surface-alt); color: var(--text); border: 1px solid var(--border-strong); padding: 6px 12px; cursor: pointer; }
.btn:hover { border-color: var(--accent); color: var(--accent); }
.btn-primary { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
.btn-primary:hover { background: var(--accent); color: #000000; }
.btn-sm { padding: 3px 8px; font-size: 11px; }
.toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 12px; }
.input, .select { font-family: var(--mono); font-size: 12px; background: var(--well); color: var(--text); border: 1px solid var(--border-strong); padding: 6px 10px; }
.input { flex: 1; min-width: 220px; }
.input:focus, .select:focus { outline: none; border-color: var(--accent); }

.badge { display: inline-block; font-size: 10px; font-weight: 700; letter-spacing: 0.05em; padding: 2px 6px; border: 1px solid var(--border-strong); background: var(--surface-alt); color: var(--text); }
.badge-ok, .badge-accent { border-color: var(--accent); color: var(--accent); background: var(--accent-dim); }
.badge-warn { border-color: var(--warn); color: var(--warn); background: var(--warn-dim); }
.badge-danger { border-color: var(--danger); color: var(--danger); background: var(--danger-dim); }
.badge-neutral { border-color: var(--border-strong); color: var(--muted); }

.delta-chips-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }
.delta-box { background: var(--surface-alt); border: 1px solid var(--border); padding: 10px 12px; display: flex; flex-direction: column; gap: 8px; }
.chip-row { display: flex; flex-wrap: wrap; gap: 6px; }

.table-wrap { overflow-x: auto; }
.data-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.data-table th, .data-table td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
.data-table th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: var(--surface-alt); }
.data-table th.num, .data-table td.num { text-align: right; }
.ioc-val code { word-break: break-all; }
.report-footer { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); }

@media print {
  :root { --bg:#FFF; --surface:#FFF; --surface-alt:#F7F7F7; --well:#F2F2F2; --border:#CCC; --border-strong:#888; --text:#000; --muted:#444; --accent:#006633; --accent-dim:#E8F5EE; --warn:#8A5A00; --warn-dim:#FFF6E0; --danger:#B00020; --danger-dim:#FDECEA; }
  .no-print { display: none !important; }
  .shell { padding: 0; max-width: none; }
}
"""

_DIFF_JS = """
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
      navigator.clipboard.writeText(text).then(flash).catch(function () { fallbackCopy(text); flash(); });
    } else { fallbackCopy(text); flash(); }
  }
  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  }
  var bp = document.getElementById('btn-print');
  if (bp) bp.addEventListener('click', function () { window.print(); });
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () { copyText(btn.getAttribute('data-copy') || '', btn); });
  });
  var ball = document.getElementById('btn-copy-all-iocs');
  if (ball) {
    ball.addEventListener('click', function () {
      var el = document.getElementById('reatlas-diff-iocs-json');
      if (!el) return;
      try { copyText(JSON.parse(el.textContent || '[]').join('\\n'), ball); } catch (e) {}
    });
  }
  var impSearch = document.getElementById('imp-search');
  var impFilter = document.getElementById('imp-filter');
  var impRows = Array.prototype.slice.call(document.querySelectorAll('.imp-row'));
  function filterImp() {
    var q = (impSearch ? impSearch.value : '').trim().toLowerCase();
    var f = impFilter ? impFilter.value : 'all';
    impRows.forEach(function (row) {
      var st = row.getAttribute('data-imp-status') || '';
      var rk = row.getAttribute('data-imp-risk') || '';
      var hay = row.getAttribute('data-imp-search') || '';
      var ok = (f === 'all' || (f === 'high' && rk === 'high') || f === st) && (!q || hay.indexOf(q) !== -1);
      row.style.display = ok ? '' : 'none';
    });
  }
  if (impSearch) impSearch.addEventListener('input', filterImp);
  if (impFilter) impFilter.addEventListener('change', filterImp);

  var iocSearch = document.getElementById('ioc-search');
  var iocScope = document.getElementById('ioc-scope-filter');
  var iocRows = Array.prototype.slice.call(document.querySelectorAll('.ioc-row'));
  function filterIoc() {
    var q = (iocSearch ? iocSearch.value : '').trim().toLowerCase();
    var sc = iocScope ? iocScope.value : 'all';
    iocRows.forEach(function (row) {
      var rs = row.getAttribute('data-ioc-scope') || '';
      var hay = row.getAttribute('data-ioc-search') || '';
      var ok = (sc === 'all' || rs === sc) && (!q || hay.indexOf(q) !== -1);
      row.style.display = ok ? '' : 'none';
    });
  }
  if (iocSearch) iocSearch.addEventListener('input', filterIoc);
  if (iocScope) iocScope.addEventListener('change', filterIoc);
})();
"""
