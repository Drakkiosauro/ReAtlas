""".NET / CLR assembly analyzer (`ilspycmd + dnfile -> fallback dnfile/dncil pure Python`).

Extracts facets matching `ARCHITECTURE.md` §4:
- `clr_metadata`, `references`, `types`, `methods`, `resources`, `obfuscator_signals`
- Also powers `list_code_units` and `inspect_code` (C# + IL) for `TargetKind.DOTNET`.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from reatlas.adapters.ilspy_adapter import IlsPyAdapter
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

_KNOWN_OBFUSCATOR_MARKERS = (
    ("confuser", "ConfuserEx / Confuser"),
    ("confusedbyattribute", "ConfuserEx"),
    ("dotfuscator", "PreEmptive Dotfuscator"),
    ("smartassembly", "Redgate SmartAssembly"),
    ("poweredbyattribute", "Redgate SmartAssembly"),
    ("netreactor", "Eziriz .NET Reactor"),
    ("eziriz", "Eziriz .NET Reactor"),
    ("babelobfuscator", "Babel Obfuscator"),
    ("eazfuscator", "Eazfuscator.NET"),
    ("cryptoobfuscator", "Crypto Obfuscator"),
    ("agile.net", "Agile.NET"),
    ("deepsea", "DeepSea Obfuscator"),
    ("obfuscar", "Obfuscar"),
    ("suppressildasmattribute", "SuppressIldasmAttribute"),
    ("costura.", "Costura.Fody embedded assembly bundler"),
)

_SUSPICIOUS_DOTNET_NAMES = (
    "assembly.load",
    "loadfrom",
    "virtualalloc",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "marshal.copy",
    "getprocaddress",
    "loadlibrary",
    "rijndael",
    "aesmanaged",
    "frombase64string",
    "webclient",
    "httpclient",
    "process.start",
    "registrykey",
    "cryptostream",
)

_TOKEN_RE = re.compile(r"^0x06[0-9a-fA-F]{6}$")


def _is_non_ascii_or_control(name: str) -> bool:
    if not name:
        return False
    return any(ord(ch) < 32 or ord(ch) > 126 for ch in name)


def _is_compiler_generated_name(name: str) -> bool:
    return name.startswith(("<", "__")) or "+<>" in name or "DisplayClass" in name or "d__" in name


def _disassemble_cil_dncil(pe: Any, rva: int, *, max_insns: int = 250) -> list[dict[str, Any]]:
    """Pure-Python CIL method body disassembly via `dncil` when `ilspycmd` is unavailable."""
    if not rva:
        return []
    try:
        from dncil.cil.body import CilMethodBody
        from dncil.cil.body.reader import CilMethodBodyReaderBase
    except Exception:
        return []

    file_off = pe.get_offset_from_rva(rva)
    if file_off is None or file_off <= 0:
        return []

    raw_data = pe.__data__

    class _PeReader(CilMethodBodyReaderBase):
        def __init__(self, buf: bytes, start: int) -> None:
            self._buf = buf
            self._pos = start

        def read(self, n: int) -> bytes:
            chunk = self._buf[self._pos : self._pos + n]
            self._pos += len(chunk)
            return chunk

        def tell(self) -> int:
            return self._pos

        def seek(self, offset: int) -> int:
            self._pos = offset
            return self._pos

    try:
        body = CilMethodBody(_PeReader(raw_data, file_off))
        out: list[dict[str, Any]] = []
        for insn in body.instructions[:max_insns]:
            op_bytes = insn.get_bytes().hex() if hasattr(insn, "get_bytes") else ""
            out.append(
                {
                    "address": f"IL_{insn.offset:04x}",
                    "bytes": op_bytes,
                    "mnemonic": str(insn.opcode),
                    "disasm": str(insn),
                }
            )
        return out
    except Exception:
        return []


class DotNetAnalyzer:
    """.NET / CLR metadata, obfuscator detection, and on-demand C#/IL inspector."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        ilspy_adapter: IlsPyAdapter | None = None,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.config = config or get_config()
        self.ilspy = ilspy_adapter or IlsPyAdapter(capabilities=capabilities, config=self.config)

    # ------------------------------------------------------------------
    # Tool #12: analyze_dotnet
    # ------------------------------------------------------------------
    def analyze(
        self,
        case: Case,
        *,
        extract_resources: bool = False,
        timeout_sec: int = 90,
    ) -> Evidence:
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        data = self._collect_dotnet_data(
            case,
            target_path,
            extract_resources=extract_resources,
            timeout_sec=timeout_sec,
        )

        clr_metadata = data["clr_metadata"]
        references = data["references"]
        types = data["types"]
        methods = data["methods"]
        resources = data["resources"]
        obfuscator_signals = data["obfuscator_signals"]

        pinvokes = [m for m in methods if m.get("is_pinvoke")]
        user_types = [t for t in types if not t.get("is_compiler_generated") and t.get("full_name") != "<Module>"]

        facets = {
            "clr_metadata": clr_metadata,
            "references": references,
            "types": types,
            "methods": methods,
            "resources": resources,
            "obfuscator_signals": obfuscator_signals,
        }
        summary = {
            "engine": data["engine"],
            "assembly_name": clr_metadata.get("assembly_name") or target_path.stem,
            "assembly_version": clr_metadata.get("assembly_version") or "",
            "clr_runtime_version": clr_metadata.get("clr_runtime_version") or "",
            "entry_point_token": clr_metadata.get("entry_point_token") or "0x0",
            "entry_point_method": clr_metadata.get("entry_point_method") or "",
            "references_count": len(references),
            "types_count": len(types),
            "user_types_count": len(user_types),
            "methods_count": len(methods),
            "pinvoke_count": len(pinvokes),
            "resources_count": len(resources),
            "obfuscation_suspected": len(obfuscator_signals) > 0,
            "obfuscator_signals": obfuscator_signals[:12],
            "sample_types": [t["full_name"] for t in user_types[:15]],
            "sample_references": [r["name"] for r in references[:15]],
            "cached": bool(data.get("cached", False)),
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "analyze_dotnet",
            case.target.sha256,
            seed=f"{data['engine']}:res={extract_resources}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus(data["completeness"]),
            provenance=Provenance(
                tool_name="analyze_dotnet",
                engine=data["engine"],
                engine_version=data.get("engine_version"),
                fallback_used=bool(data.get("fallback_used", False)),
                fallback_reason=data.get("fallback_reason"),
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=list(data.get("limitations") or []),
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Tool #9: list_code_units (.NET route)
    # ------------------------------------------------------------------
    def list_units(
        self,
        case: Case,
        *,
        filter_query: str | None = None,
        sort_by: str = "relevance",
    ) -> Evidence:
        target_path = Path(case.target.path)
        t0 = time.monotonic()
        data = self._collect_dotnet_data(case, target_path, extract_resources=False, timeout_sec=60)

        ep_method = str((data["clr_metadata"] or {}).get("entry_point_method") or "")
        ep_type = ep_method.rsplit(".", 1)[0] if "." in ep_method else ""

        pinvoke_types = {m.get("type_name") for m in data["methods"] if m.get("is_pinvoke")}
        methods_by_type: dict[str, list[dict[str, Any]]] = {}
        for m in data["methods"]:
            tname = str(m.get("type_name") or "")
            methods_by_type.setdefault(tname, []).append(m)

        units: list[dict[str, Any]] = []
        for t in data["types"]:
            full_name = str(t.get("full_name") or "")
            if not full_name:
                continue
            is_comp_gen = bool(t.get("is_compiler_generated", False)) or full_name == "<Module>"
            t_methods = methods_by_type.get(full_name, [])
            m_count = max(int(t.get("method_count", 0)), len(t_methods))
            is_entry = bool(
                (ep_type and full_name == ep_type)
                or any(str(m.get("name", "")).lower() == "main" for m in t_methods)
            )
            signals: list[str] = []
            if is_entry:
                signals.append("entry_point_type")
            if full_name in pinvoke_types:
                signals.append("contains_pinvoke")
            if _is_non_ascii_or_control(full_name):
                signals.append("non_ascii_obfuscated_name")
            for m in t_methods[:30]:
                mlow = str(m.get("name") or "").lower()
                for kw in _SUSPICIOUS_DOTNET_NAMES:
                    if kw in mlow and kw not in signals:
                        signals.append(kw)

            if is_comp_gen:
                score = 0.2
            else:
                score = 1.0 + min(m_count * 0.25, 4.0)
                if is_entry:
                    score += 5.0
                if full_name in pinvoke_types:
                    score += 2.5
                score += min(len(signals) * 1.2, 4.0)

            units.append(
                {
                    "unit_id": full_name,
                    "address": str(t.get("token") or ""),
                    "name": full_name,
                    "size": m_count,
                    "kind": str(t.get("kind") or "Type"),
                    "namespace": str(t.get("namespace") or ""),
                    "method_count": m_count,
                    "is_entry": is_entry,
                    "is_external": is_comp_gen,
                    "suspicious_signals": signals[:10],
                    "relevance_score": round(score, 2),
                }
            )

        if filter_query:
            q = filter_query.strip().lower()
            units = [
                u
                for u in units
                if q in str(u["name"]).lower()
                or q in str(u.get("kind", "")).lower()
                or any(q in s.lower() for s in (u.get("suspicious_signals") or []))
            ]

        key = (sort_by or "relevance").strip().lower()
        if key == "size":
            units.sort(key=lambda u: (-int(u.get("method_count", 0)), str(u["name"]).lower()))
        elif key == "name":
            units.sort(key=lambda u: str(u["name"]).lower())
        elif key == "address":
            units.sort(key=lambda u: str(u.get("address") or ""))
        else:
            units.sort(key=lambda u: (-float(u["relevance_score"]), -int(u.get("method_count", 0)), str(u["name"]).lower()))

        entry_points = [u for u in units if u.get("is_entry")]
        suspicious_units = [u for u in units if u.get("suspicious_signals")][:100]

        facets = {
            "units": units,
            "suspicious_units": suspicious_units,
            "entry_points": entry_points,
        }
        summary = {
            "engine": data["engine"],
            "target_kind": case.target.target_kind.value,
            "assembly_name": (data["clr_metadata"] or {}).get("assembly_name") or target_path.stem,
            "total_units": len(data["types"]),
            "filtered_units": len(units),
            "entry_points_count": len(entry_points),
            "entry_points": [e["unit_id"] for e in entry_points[:10]],
            "cached": bool(data.get("cached", False)),
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "list_code_units",
            case.target.sha256,
            seed=f"dotnet:{sort_by}:{filter_query or ''}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus(data["completeness"]),
            provenance=Provenance(
                tool_name="list_code_units",
                engine=data["engine"],
                engine_version=data.get("engine_version"),
                fallback_used=bool(data.get("fallback_used", False)),
                fallback_reason=data.get("fallback_reason"),
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=list(data.get("limitations") or []),
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Tool #10: inspect_code (.NET C# / IL route)
    # ------------------------------------------------------------------
    def inspect_unit(
        self,
        case: Case,
        *,
        unit_id: str,
        mode: str = "both",
        engine: str = "auto",
        timeout_sec: int = 90,
    ) -> Evidence:
        target_path = Path(case.target.path)
        t0 = time.monotonic()
        clean_unit = (unit_id or "").strip()
        if not clean_unit:
            raise ValueError("unit_id is required (e.g. 'Namespace.ClassName' or method token '0x06000001').")
        clean_mode = (mode or "both").strip().lower()
        if clean_mode not in ("decompile", "disasm", "both", "xrefs"):
            clean_mode = "both"

        pseudocode_lines: list[str] = []
        disasm_lines: list[dict[str, Any]] = []
        limitations: list[str] = []
        engine_name = "ilspycmd"
        engine_version: str | None = self.ilspy.version if self.ilspy.is_available else None
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE
        cached_hit = False

        is_member_token = bool(_TOKEN_RE.match(clean_unit) or clean_unit.startswith(("M:", "T:", "F:", "P:")))
        want_ilspy = self.ilspy.is_available and engine in ("auto", "ilspy", "ilspycmd")

        if want_ilspy:
            profile = f"unit={clean_unit}|mode={clean_mode}"
            cached = self.cache.get(
                sha256=case.target.sha256,
                tool_name="inspect_code",
                engine="ilspycmd",
                engine_version=self.ilspy.version,
                profile=profile,
            )
            if cached is not None:
                cached_hit = True
                pseudocode_lines = list(cached.get("pseudocode_lines") or [])
                disasm_lines = list(cached.get("disasm_lines") or [])
            else:
                try:
                    if clean_mode in ("decompile", "both", "xrefs"):
                        res_cs = (
                            self.ilspy.decompile_member(target_path, clean_unit, il_mode=False, timeout_sec=timeout_sec)
                            if is_member_token
                            else self.ilspy.decompile_type(target_path, clean_unit, il_mode=False, timeout_sec=timeout_sec)
                        )
                        if res_cs["source_code"].strip():
                            pseudocode_lines = res_cs["source_code"].splitlines()
                        if res_cs.get("stderr"):
                            limitations.append(f"ilspycmd stderr: {res_cs['stderr'][:200]}")

                    if clean_mode in ("disasm", "both"):
                        res_il = (
                            self.ilspy.decompile_member(target_path, clean_unit, il_mode=True, timeout_sec=timeout_sec)
                            if is_member_token
                            else self.ilspy.decompile_type(target_path, clean_unit, il_mode=True, timeout_sec=timeout_sec)
                        )
                        if res_il["source_code"].strip():
                            disasm_lines = [
                                {"address": f"L{i + 1}", "disasm": ln}
                                for i, ln in enumerate(res_il["source_code"].splitlines())
                            ]

                    if pseudocode_lines or disasm_lines:
                        self.cache.set(
                            {"pseudocode_lines": pseudocode_lines, "disasm_lines": disasm_lines},
                            sha256=case.target.sha256,
                            tool_name="inspect_code",
                            engine="ilspycmd",
                            engine_version=self.ilspy.version,
                            profile=profile,
                        )
                except Exception as exc:
                    fallback_used = True
                    fallback_reason = f"ilspycmd inspection failed ({exc}); falling back to dnfile/dncil."
                    limitations.append(fallback_reason)

        if not pseudocode_lines and not disasm_lines:
            # Pure-Python fallback via dnfile + dncil
            dn_cap = self.capabilities.get_engine("dnfile")
            if not dn_cap or not dn_cap.available:
                raise RuntimeError(
                    f"Unable to inspect .NET unit '{clean_unit}': neither ilspycmd nor dnfile is available."
                )
            fallback_used = True
            fallback_reason = fallback_reason or "ilspycmd unavailable or returned empty; used dnfile/dncil CIL fallback."
            completeness = CompletenessStatus.DEGRADED
            engine_name = "dnfile+dncil"
            engine_version = dn_cap.version
            if fallback_reason not in limitations:
                limitations.append(fallback_reason)
            pseudocode_lines, disasm_lines = self._inspect_with_dnfile_fallback(target_path, clean_unit)
            if not pseudocode_lines and not disasm_lines:
                raise ValueError(f".NET type or method '{clean_unit}' not found in assembly metadata.")

        facets = {
            "pseudocode_lines": pseudocode_lines,
            "disasm_lines": disasm_lines,
            "xrefs_in": [],
            "xrefs_out": [],
            "callees": [],
            "strings_referenced": [],
        }
        summary: dict[str, Any] = {
            "engine": engine_name,
            "mode": clean_mode,
            "unit_id": clean_unit,
            "name": clean_unit,
            "pseudocode_line_count": len(pseudocode_lines),
            "disasm_line_count": len(disasm_lines),
            "cross_validation_available": bool(pseudocode_lines and disasm_lines),
            "cached": cached_hit,
        }
        if clean_mode == "both" and disasm_lines:
            summary["disasm_preview"] = disasm_lines[:20]

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "inspect_code",
            case.target.sha256,
            seed=f"dotnet:{engine_name}:{clean_unit}:{clean_mode}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(
                tool_name="inspect_code",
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
    # Internal collectors & fallbacks
    # ------------------------------------------------------------------
    def _collect_dotnet_data(
        self,
        case: Case,
        target_path: Path,
        *,
        extract_resources: bool,
        timeout_sec: int,
    ) -> dict[str, Any]:
        dn_cap = self.capabilities.get_engine("dnfile")
        has_dnfile = bool(dn_cap and dn_cap.available)
        has_ilspy = self.ilspy.is_available

        if has_ilspy and has_dnfile:
            engine_tag = "ilspycmd+dnfile"
            engine_ver = f"ilspycmd {self.ilspy.version} + dnfile {dn_cap.version}"
        elif has_ilspy:
            engine_tag = "ilspycmd"
            engine_ver = self.ilspy.version
        elif has_dnfile:
            engine_tag = "dnfile+dncil"
            engine_ver = dn_cap.version
        else:
            raise RuntimeError("No .NET analysis engine available (neither ilspycmd nor dnfile).")

        profile = f"res={extract_resources}"
        cached = self.cache.get(
            sha256=case.target.sha256,
            tool_name="analyze_dotnet",
            engine=engine_tag,
            engine_version=engine_ver,
            profile=profile,
        )
        if cached is not None:
            return {**cached, "cached": True}

        limitations: list[str] = []
        fallback_used = not has_ilspy
        fallback_reason = (
            "ilspycmd unavailable; extracted CLR metadata, types, methods, and resources via dnfile/dncil."
            if not has_ilspy
            else None
        )
        completeness = CompletenessStatus.DEGRADED.value if fallback_used else CompletenessStatus.COMPLETE.value
        if fallback_reason:
            limitations.append(fallback_reason)

        clr_metadata: dict[str, Any] = {}
        references: list[dict[str, Any]] = []
        types: list[dict[str, Any]] = []
        methods: list[dict[str, Any]] = []
        resources: list[dict[str, Any]] = []

        # 1. dnfile deep CLR metadata extraction (fast, in-process, zero subprocess overhead)
        if has_dnfile:
            dn_parsed = self._parse_with_dnfile(target_path)
            clr_metadata = dn_parsed["clr_metadata"]
            references = dn_parsed["references"]
            types = dn_parsed["types"]
            methods = dn_parsed["methods"]
            resources = dn_parsed["resources"]
            limitations.extend(dn_parsed["limitations"])

        # 2. Enrich with ilspycmd (entity kinds Class/Interface/Struct/Delegate/Enum + expanded .resources entries)
        if has_ilspy:
            try:
                il_types_res = self.ilspy.list_types(target_path, timeout_sec=timeout_sec)
                kind_by_name = {t["full_name"]: t["kind"] for t in il_types_res["types"]}
                if types:
                    for row in types:
                        if row["full_name"] in kind_by_name:
                            row["kind"] = kind_by_name[row["full_name"]]
                else:
                    for t in il_types_res["types"]:
                        types.append(
                            {
                                "full_name": t["full_name"],
                                "namespace": t["namespace"],
                                "name": t["name"],
                                "kind": t["kind"],
                                "token": "",
                                "method_count": 0,
                                "is_compiler_generated": _is_compiler_generated_name(t["full_name"]),
                            }
                        )
            except Exception as exc:
                limitations.append(f"ilspycmd list_types warning: {exc}")

            try:
                il_res = self.ilspy.list_resources(target_path, timeout_sec=timeout_sec)
                existing_names = {r["name"] for r in resources}
                for rname in il_res["resources"]:
                    if rname not in existing_names:
                        existing_names.add(rname)
                        resources.append({"name": rname, "source": "ilspycmd", "offset": None})
            except Exception as exc:
                limitations.append(f"ilspycmd list_resources warning: {exc}")

            if not references:
                try:
                    asm_refs = self.ilspy.dump_table(target_path, "AssemblyRef", timeout_sec=timeout_sec)
                    for row in asm_refs.get("rows") or []:
                        references.append(
                            {
                                "kind": "AssemblyRef",
                                "name": str(row.get("Name") or ""),
                                "version": str(row.get("Version") or ""),
                            }
                        )
                except Exception:
                    pass

        obfuscator_signals = self._detect_obfuscator_signals(
            types=types,
            methods=methods,
            references=references,
            resources=resources,
            clr_metadata=clr_metadata,
        )

        result = {
            "engine": engine_tag,
            "engine_version": engine_ver,
            "completeness": completeness,
            "fallback_used": fallback_used,
            "fallback_reason": fallback_reason,
            "limitations": limitations,
            "clr_metadata": clr_metadata,
            "references": references,
            "types": types,
            "methods": methods,
            "resources": resources,
            "obfuscator_signals": obfuscator_signals,
            "cached": False,
        }
        self.cache.set(
            result,
            sha256=case.target.sha256,
            tool_name="analyze_dotnet",
            engine=engine_tag,
            engine_version=engine_ver,
            profile=profile,
        )
        return result

    @staticmethod
    def _parse_with_dnfile(target_path: Path) -> dict[str, Any]:
        import dnfile

        limitations: list[str] = []
        pe = dnfile.dnPE(str(target_path))
        try:
            if not getattr(pe, "net", None) or not getattr(pe.net, "metadata", None):
                raise ValueError(f"'{target_path.name}' does not contain valid .NET CLR metadata.")

            md = pe.net.metadata
            raw_ver = getattr(md.struct, "Version", b"")
            clr_ver = (
                raw_ver.decode("ascii", errors="ignore").rstrip("\x00")
                if isinstance(raw_ver, (bytes, bytearray))
                else str(raw_ver)
            )
            ep_token = int(getattr(pe.net.struct, "EntryPointTokenOrRva", 0) or 0)
            com_flags = int(getattr(pe.net.struct, "Flags", 0) or 0)

            tables = pe.net.mdtables
            asm_name = target_path.stem
            asm_ver = ""
            if getattr(tables, "Assembly", None) and tables.Assembly.rows:
                a0 = tables.Assembly.rows[0]
                asm_name = str(a0.Name or asm_name)
                asm_ver = f"{a0.MajorVersion}.{a0.MinorVersion}.{a0.BuildNumber}.{a0.RevisionNumber}"

            # References: AssemblyRef + ModuleRef + P/Invoke ImplMap
            references: list[dict[str, Any]] = []
            if getattr(tables, "AssemblyRef", None):
                for row in tables.AssemblyRef.rows[:500]:
                    references.append(
                        {
                            "kind": "AssemblyRef",
                            "name": str(row.Name or ""),
                            "version": f"{row.MajorVersion}.{row.MinorVersion}.{row.BuildNumber}.{row.RevisionNumber}",
                        }
                    )
            if getattr(tables, "ModuleRef", None):
                for row in tables.ModuleRef.rows[:500]:
                    references.append({"kind": "ModuleRef", "name": str(row.Name or ""), "version": ""})

            pinvoke_map: dict[int, dict[str, str]] = {}
            if getattr(tables, "ImplMap", None):
                for row in tables.ImplMap.rows[:500]:
                    try:
                        member_ref = row.MemberForwarded
                        mod_ref = row.ImportScope
                        mod_name = str(mod_ref.row.Name) if mod_ref and getattr(mod_ref, "row", None) else ""
                        imp_name = str(row.ImportName or "")
                        if member_ref is not None:
                            pinvoke_map[int(member_ref.row_index)] = {"dll": mod_name, "import_name": imp_name}
                    except Exception:
                        continue

            types: list[dict[str, Any]] = []
            methods: list[dict[str, Any]] = []
            ep_method_name = ""

            if getattr(tables, "TypeDef", None):
                for idx, trow in enumerate(tables.TypeDef.rows[:5000], start=1):
                    ns = str(trow.TypeNamespace or "")
                    tname = str(trow.TypeName or "")
                    full_name = f"{ns}.{tname}" if ns else tname
                    token_hex = f"0x{0x02000000 | idx:08x}"
                    mlist = list(trow.MethodList or [])
                    types.append(
                        {
                            "full_name": full_name,
                            "namespace": ns,
                            "name": tname,
                            "kind": "Type",
                            "token": token_hex,
                            "method_count": len(mlist),
                            "is_compiler_generated": _is_compiler_generated_name(full_name),
                        }
                    )
                    for mwrap in mlist:
                        if len(methods) >= 15000:
                            break
                        mr = mwrap.row
                        rid = int(mwrap.row_index)
                        mtoken = 0x06000000 | rid
                        mname = str(mr.Name or "")
                        mfull = f"{full_name}.{mname}"
                        is_ep = ep_token != 0 and mtoken == ep_token
                        if is_ep:
                            ep_method_name = mfull
                        is_pinvoke = bool(getattr(mr.Flags, "mdPinvokeImpl", False)) or (rid in pinvoke_map)
                        pinvoke_info = pinvoke_map.get(rid)
                        methods.append(
                            {
                                "full_name": mfull,
                                "type_name": full_name,
                                "name": mname,
                                "token": f"0x{mtoken:08x}",
                                "rva": hex(int(mr.Rva or 0)),
                                "is_public": bool(getattr(mr.Flags, "mdPublic", False)),
                                "is_static": bool(getattr(mr.Flags, "mdStatic", False)),
                                "is_pinvoke": is_pinvoke,
                                "pinvoke_dll": pinvoke_info["dll"] if pinvoke_info else "",
                                "is_entry_point": is_ep,
                            }
                        )

            resources: list[dict[str, Any]] = []
            if getattr(tables, "ManifestResource", None):
                for row in tables.ManifestResource.rows[:500]:
                    resources.append(
                        {
                            "name": str(row.Name or ""),
                            "offset": int(row.Offset or 0),
                            "source": "dnfile",
                        }
                    )

            stream_names = [
                (s.struct.Name.decode("ascii", errors="ignore").rstrip("\x00") if isinstance(s.struct.Name, bytes) else str(s.struct.Name))
                for s in (getattr(pe.net.metadata, "streams_list", None) or [])
            ]

            clr_metadata = {
                "assembly_name": asm_name,
                "assembly_version": asm_ver,
                "clr_runtime_version": clr_ver,
                "entry_point_token": hex(ep_token),
                "entry_point_method": ep_method_name,
                "com_flags": hex(com_flags),
                "il_only": bool(com_flags & 0x1),
                "strong_name_signed": bool(com_flags & 0x8),
                "streams": stream_names,
                "table_count": len(tables.tables),
                "pinvoke_count": len(pinvoke_map),
            }
            return {
                "clr_metadata": clr_metadata,
                "references": references,
                "types": types,
                "methods": methods,
                "resources": resources,
                "limitations": limitations,
            }
        finally:
            pe.close()

    def _inspect_with_dnfile_fallback(
        self,
        target_path: Path,
        unit_id: str,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Fallback type/method inspector using `dnfile` + `dncil` when `ilspycmd` is unavailable."""
        import dnfile

        pe = dnfile.dnPE(str(target_path))
        try:
            if not getattr(pe, "net", None) or not getattr(pe.net, "mdtables", None):
                return [], []
            tables = pe.net.mdtables
            target_low = unit_id.lower()
            is_token = bool(_TOKEN_RE.match(unit_id))
            target_rid = int(unit_id, 16) & 0x00FFFFFF if is_token else None

            pseudo_lines: list[str] = []
            disasm_lines: list[dict[str, Any]] = []

            if getattr(tables, "TypeDef", None):
                for trow in tables.TypeDef.rows:
                    ns = str(trow.TypeNamespace or "")
                    tname = str(trow.TypeName or "")
                    full_name = f"{ns}.{tname}" if ns else tname
                    mlist = list(trow.MethodList or [])

                    matched_type = (not is_token) and (
                        full_name.lower() == target_low or tname.lower() == target_low
                    )
                    matched_methods = []
                    if matched_type:
                        matched_methods = mlist
                    else:
                        for mwrap in mlist:
                            mr = mwrap.row
                            mfull = f"{full_name}.{mr.Name}"
                            if (target_rid is not None and mwrap.row_index == target_rid) or mfull.lower() == target_low:
                                matched_methods.append(mwrap)

                    if not matched_methods and not matched_type:
                        continue

                    pseudo_lines.append(f"// dnfile/dncil fallback inspection (ilspycmd unavailable)")
                    pseudo_lines.append(f"type {full_name} {{")
                    for mwrap in matched_methods[:40]:
                        mr = mwrap.row
                        mtoken = f"0x{0x06000000 | int(mwrap.row_index):08x}"
                        vis = "public" if getattr(mr.Flags, "mdPublic", False) else "private"
                        stat = " static" if getattr(mr.Flags, "mdStatic", False) else ""
                        pseudo_lines.append(f"    {vis}{stat} method {mr.Name}() // token={mtoken} rva={hex(int(mr.Rva or 0))}")
                        if int(mr.Rva or 0) > 0 and len(disasm_lines) < 500:
                            cil = _disassemble_cil_dncil(pe, int(mr.Rva), max_insns=100)
                            if cil:
                                disasm_lines.append({"address": mtoken, "disasm": f"// .method {full_name}.{mr.Name}"})
                                disasm_lines.extend(cil)
                    pseudo_lines.append("}")
                    break

            return pseudo_lines, disasm_lines
        finally:
            pe.close()

    @staticmethod
    def _detect_obfuscator_signals(
        *,
        types: list[dict[str, Any]],
        methods: list[dict[str, Any]],
        references: list[dict[str, Any]],
        resources: list[dict[str, Any]],
        clr_metadata: dict[str, Any],
    ) -> list[dict[str, Any]]:
        signals: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add(indicator: str, detail: str, severity: str = "medium") -> None:
            if indicator not in seen:
                seen.add(indicator)
                signals.append({"indicator": indicator, "detail": detail, "severity": severity})

        all_names = (
            [str(t.get("full_name") or "") for t in types]
            + [str(m.get("name") or "") for m in methods[:2000]]
            + [str(r.get("name") or "") for r in resources]
            + [str(r.get("name") or "") for r in references]
        )
        joined_low = "\n".join(all_names).lower()

        for marker, label in _KNOWN_OBFUSCATOR_MARKERS:
            if marker in joined_low:
                _add(f"marker:{label}", f"Detected metadata/resource marker '{marker}' ({label}).", "high")

        # Heuristic 1: non-ASCII / invisible control characters in TypeDef or MethodDef names
        non_ascii_types = [t["full_name"] for t in types if _is_non_ascii_or_control(str(t.get("name") or ""))]
        non_ascii_methods = [m["full_name"] for m in methods if _is_non_ascii_or_control(str(m.get("name") or ""))]
        if non_ascii_types or non_ascii_methods:
            _add(
                "non_ascii_identifiers",
                f"Found {len(non_ascii_types)} non-ASCII types and {len(non_ascii_methods)} non-ASCII methods (strong obfuscation signal).",
                "high",
            )

        # Heuristic 2: high ratio of 1-2 character meaningless type names (excluding compiler-generated)
        user_types = [t for t in types if not t.get("is_compiler_generated") and t.get("full_name") != "<Module>"]
        short_types = [t["full_name"] for t in user_types if 1 <= len(str(t.get("name") or "")) <= 2]
        if len(user_types) >= 8 and (len(short_types) / len(user_types)) >= 0.45:
            _add(
                "short_obfuscated_type_names",
                f"{len(short_types)}/{len(user_types)} user types have 1-2 character names.",
                "medium",
            )

        # Heuristic 3: unusual `<Module>` static constructor or large method count on `<Module>`
        mod_type = next((t for t in types if t.get("full_name") == "<Module>"), None)
        if mod_type and int(mod_type.get("method_count", 0)) >= 3:
            _add(
                "module_cctor_payload_surface",
                f"`<Module>` defines {mod_type['method_count']} methods (common loader/decryptor hook in ConfuserEx/.NET protectors).",
                "medium",
            )

        # Heuristic 4: non-standard CLR streams (e.g. `#-` uncompressed stream common in ConfuserEx)
        streams = list(clr_metadata.get("streams") or [])
        if "#-" in streams:
            _add("uncompressed_clr_stream", "Uncompressed `#-` metadata stream present (often emitted by .NET obfuscators/protectors).", "medium")

        return signals
