"""Packer, compiler, and commercial VM protector detection (DIE + Capstone Entry-Point Stub + Structural + YARA)."""

from __future__ import annotations

import struct
import time
from pathlib import Path
from typing import Any

from reatlas.adapters.die_adapter import DieAdapter
from reatlas.analyzers.triage import TriageAnalyzer, shannon_entropy
from reatlas.analyzers.yara_scanner import YaraAnalyzer
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import (
    Case,
    CasePhase,
    CompletenessStatus,
    Evidence,
    Provenance,
    TargetKind,
    build_facet_index,
)
from reatlas.playbooks.registry import PlaybookRegistry
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

_SUSPICIOUS_SECTION_MAP: dict[str, tuple[str, str]] = {
    ".vmp0": ("VMProtect", "profile_c_vm_protector"),
    ".vmp1": ("VMProtect", "profile_c_vm_protector"),
    ".vmp2": ("VMProtect", "profile_c_vm_protector"),
    ".themida": ("Themida/WinLicense", "profile_c_vm_protector"),
    ".winlice": ("WinLicense", "profile_c_vm_protector"),
    ".oreans": ("Oreans/Themida", "profile_c_vm_protector"),
    ".enigma1": ("Enigma Protector", "profile_c_vm_protector"),
    ".enigma2": ("Enigma Protector", "profile_c_vm_protector"),
    ".obsidiu": ("Obsidium", "profile_c_vm_protector"),
    ".sedata": ("Safengine Shielden", "profile_c_vm_protector"),
    "upx0": ("UPX", "profile_a_compressor"),
    "upx1": ("UPX", "profile_a_compressor"),
    "upx2": ("UPX", "profile_a_compressor"),
    ".aspack": ("ASPack", "profile_a_compressor"),
    ".adata": ("ASPack", "profile_a_compressor"),
    "pec2": ("PECompact", "profile_a_compressor"),
    ".pec1": ("PECompact", "profile_a_compressor"),
    ".mpress1": ("MPRESS", "profile_a_compressor"),
    ".mpress2": ("MPRESS", "profile_a_compressor"),
    ".petite": ("Petite", "profile_a_compressor"),
}

_STANDARD_CODE_SECTION_NAMES = frozenset({".text", "code", ".code", "init", "page"})
_LOADER_ONLY_APIS = frozenset(
    {
        "loadlibrarya",
        "loadlibraryw",
        "loadlibraryexa",
        "loadlibraryexw",
        "getmodulehandlea",
        "getmodulehandlew",
        "getprocaddress",
        "virtualprotect",
        "virtualalloc",
    }
)


def _parse_hex_int(val: Any) -> int:
    if isinstance(val, int):
        return val
    s = str(val or "").strip().lower()
    if not s:
        return 0
    try:
        return int(s, 16) if s.startswith("0x") else int(s, 0)
    except ValueError:
        return 0


def inspect_pe_entry_point_stub(
    raw_bytes: bytes | None,
    *,
    headers: dict[str, Any],
    sections: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    tls_callbacks: list[str] | None = None,
    target_path: Path | None = None,
) -> dict[str, Any]:
    """Disassemble the first 64 bytes of a PE Entry Point with Capstone to detect VMProtect/Themida/UPX stubs
    even when all PE section names have been renamed. Reads only the 64-byte EP slice when `target_path` is passed."""
    result: dict[str, Any] = {
        "inspected": False,
        "entry_point_va": headers.get("entry_point"),
        "entry_section": None,
        "entry_section_entropy": 0.0,
        "instructions": [],
        "matched_stub": None,
        "protector_family": None,
        "profile": None,
        "confidence": 0.0,
        "reasons": [],
    }
    head_bytes = b""
    file_size = 0
    if raw_bytes is not None:
        head_bytes = raw_bytes[:0x400]
        file_size = len(raw_bytes)
    elif target_path is not None and target_path.is_file():
        try:
            file_size = target_path.stat().st_size
            with target_path.open("rb") as fh:
                head_bytes = fh.read(0x400)
        except OSError:
            return result
    if not head_bytes.startswith(b"MZ") or file_size < 0x80:
        return result

    image_base = _parse_hex_int(headers.get("image_base"))
    entry_rva = _parse_hex_int(headers.get("entry_point_rva"))
    bits = int(headers.get("bits") or 64)
    arch = str(headers.get("arch") or "x86_64").lower()

    if entry_rva <= 0:
        # Fallback: parse PE header directly if headers lacked RVA
        try:
            e_lfanew = struct.unpack_from("<I", head_bytes, 0x3C)[0]
            if e_lfanew + 0x38 <= len(head_bytes) and head_bytes[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                magic = struct.unpack_from("<H", head_bytes, e_lfanew + 24)[0]
                bits = 64 if magic == 0x20B else 32
                entry_rva = struct.unpack_from("<I", head_bytes, e_lfanew + 40)[0]
                image_base = (
                    struct.unpack_from("<Q", head_bytes, e_lfanew + 48)[0]
                    if bits == 64
                    else struct.unpack_from("<I", head_bytes, e_lfanew + 52)[0]
                )
        except Exception:
            return result

    if entry_rva <= 0 or "arm" in arch:
        return result

    entry_va = image_base + entry_rva
    ep_file_off: int | None = None
    ep_sec: dict[str, Any] | None = None
    ep_sec_idx = -1

    for idx, sec in enumerate(sections):
        sec_va = _parse_hex_int(sec.get("virtual_address"))
        sec_rva = sec_va - image_base if sec_va >= image_base else sec_va
        vsize = int(sec.get("virtual_size") or 0)
        rsize = int(sec.get("raw_size") or 0)
        roff = _parse_hex_int(sec.get("raw_offset"))
        span = max(vsize, rsize)
        if span > 0 and sec_rva <= entry_rva < sec_rva + span:
            delta = entry_rva - sec_rva
            if delta < rsize and roff + delta < file_size:
                ep_file_off = roff + delta
                ep_sec = sec
                ep_sec_idx = idx
            break

    if ep_file_off is None or ep_file_off < 0 or ep_file_off >= file_size:
        return result

    if raw_bytes is not None:
        ep_chunk = raw_bytes[ep_file_off : ep_file_off + 64]
    elif target_path is not None:
        try:
            with target_path.open("rb") as fh:
                fh.seek(ep_file_off)
                ep_chunk = fh.read(64)
        except OSError:
            return result
    else:
        return result
    if len(ep_chunk) < 5:
        return result

    try:
        import capstone
    except Exception:
        return result

    cs_mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
    insns: list[dict[str, Any]] = []
    for insn in md.disasm(ep_chunk, entry_va):
        insns.append(
            {
                "address": hex(insn.address),
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic.lower(),
                "op_str": insn.op_str.strip(),
            }
        )
        if len(insns) >= 16:
            break

    ep_sec_name = str((ep_sec or {}).get("name") or "")
    ep_sec_ent = float((ep_sec or {}).get("entropy") or 0.0)
    result["inspected"] = True
    result["entry_point_va"] = hex(entry_va)
    result["entry_section"] = ep_sec_name
    result["entry_section_entropy"] = ep_sec_ent
    result["instructions"] = insns
    if not insns:
        return result

    def _find_section_for_va(va: int) -> tuple[dict[str, Any] | None, int]:
        if va <= 0:
            return None, -1
        rva = va - image_base if va >= image_base else va
        for s_i, s in enumerate(sections):
            s_va = _parse_hex_int(s.get("virtual_address"))
            s_rva = s_va - image_base if s_va >= image_base else s_va
            span = max(int(s.get("virtual_size") or 0), int(s.get("raw_size") or 0))
            if span > 0 and s_rva <= rva < s_rva + span:
                return s, s_i
        return None, -1

    # Structural corroborators across sections, imports, and TLS
    high_ent_secs = [s for s in sections if float(s.get("entropy") or 0.0) >= 7.4]
    wx_secs = [s for s in sections if s.get("is_wx")]
    zero_raw_secs = [
        s for s in sections if int(s.get("raw_size") or 0) == 0 and int(s.get("virtual_size") or 0) > 0
    ]
    last_sec = sections[-1] if sections else None
    total_raw = sum(max(0, int(s.get("raw_size") or 0)) for s in sections) or 1
    last_sec_giant = bool(
        last_sec
        and float(last_sec.get("entropy") or 0.0) >= 7.3
        and (int(last_sec.get("raw_size") or 0) / total_raw) >= 0.45
    )
    tls_count = len(tls_callbacks or [])
    imp_count = len(imports)
    imp_fn_set = {str(i.get("function") or "").lower() for i in imports if isinstance(i, dict)}
    loader_hits = imp_fn_set.intersection(_LOADER_ONLY_APIS)
    minimal_or_loader_imports = imp_count <= 16 or (imp_count <= 35 and len(loader_hits) >= 2)
    ep_in_nonstandard_sec = ep_sec_name.strip().lower() not in _STANDARD_CODE_SECTION_NAMES or (
        len(sections) >= 2 and ep_sec_idx == len(sections) - 1
    )

    mnems = [i["mnemonic"] for i in insns]
    first_mnem = mnems[0]
    first_op = insns[0]["op_str"].lower()

    # Check Pattern 1: VMProtect v2/v3 entry stub (`push <imm32>; [junk...]; call/jmp <vm_dispatcher>`)
    # or `pushfq/pushfd` + `push` + `call/jmp`
    first_is_push_imm = first_mnem == "push" and (
        first_op.startswith(("0x", "-0x")) or first_op.lstrip("-").isdigit()
    )
    early_flag_save = any(m in ("pushfq", "pushfd") for m in mnems[:4])
    early_branch: dict[str, Any] | None = None
    for cand in insns[1:6] if first_is_push_imm else insns[:6]:
        if cand["mnemonic"] in ("call", "jmp"):
            early_branch = cand
            break

    branch_target_va = _parse_hex_int(early_branch["op_str"]) if early_branch else 0
    target_sec, target_sec_idx = _find_section_for_va(branch_target_va)
    target_sec_nonstandard = bool(
        target_sec is not None
        and (
            str(target_sec.get("name") or "").strip().lower() not in _STANDARD_CODE_SECTION_NAMES
            or float(target_sec.get("entropy") or 0.0) >= 7.2
            or (len(sections) >= 2 and target_sec_idx == len(sections) - 1)
        )
    )

    if (first_is_push_imm and early_branch is not None) or (early_flag_save and early_branch is not None):
        reasons: list[str] = []
        if first_is_push_imm and early_branch is not None:
            reasons.append(
                f"entry-point VM stub (`push {insns[0]['op_str']}; {early_branch['mnemonic']} {early_branch['op_str']}`)"
            )
        else:
            reasons.append(f"entry-point flag-save VM stub (`pushfq/pushfd` -> `{early_branch['mnemonic']}`)")

        corroborators = 0
        conf = 0.62
        if ep_in_nonstandard_sec or ep_sec_ent >= 7.2:
            corroborators += 1
            conf += 0.12
            reasons.append(f"entry in section '{ep_sec_name}' (entropy={ep_sec_ent:.2f})")
        if target_sec_nonstandard and target_sec is not None:
            corroborators += 1
            conf += 0.10
            reasons.append(
                f"branches to section '{target_sec.get('name')}' (entropy={float(target_sec.get('entropy') or 0.0):.2f})"
            )
        if high_ent_secs:
            corroborators += 1
            conf += 0.09
            best_h = max(high_ent_secs, key=lambda s: float(s.get("entropy") or 0.0))
            reasons.append(f"high-entropy section '{best_h.get('name')}' ({float(best_h.get('entropy') or 0.0):.2f})")
        if minimal_or_loader_imports:
            corroborators += 1
            conf += 0.06
            reasons.append(f"minimal/loader imports ({imp_count} imports)")
        if tls_count > 0:
            corroborators += 1
            conf += 0.05
            reasons.append(f"{tls_count} TLS callback(s)")
        if wx_secs or last_sec_giant:
            corroborators += 1
            conf += 0.04
            if wx_secs:
                reasons.append("W^X section permissions")

        # Require >= 1 structural corroborator so normal 32-bit CRT stubs never false-positive
        if corroborators >= 1:
            conf = round(min(conf, 0.97), 2)
            short_reasons = ", ".join(reasons[:3])
            result.update(
                {
                    "matched_stub": "vmprotect_vm_entry_stub",
                    "protector_family": f"VMProtect (heuristic: {short_reasons})",
                    "profile": "profile_c_vm_protector",
                    "confidence": conf,
                    "reasons": reasons,
                }
            )
            return result

    # Check Pattern 2: `pushad`/`pushal` entry stubs (UPX / ASPack / Themida / Enigma)
    has_pushad = any(m in ("pushal", "pushad") for m in mnems[:3])
    if has_pushad:
        has_mov_or_lea_esi = any(
            i["mnemonic"] in ("mov", "lea") and ("esi" in i["op_str"].lower() or "rsi" in i["op_str"].lower())
            for i in insns[1:5]
        )
        has_pic_call_pop = any(
            insns[k]["mnemonic"] == "call" and k + 1 < len(insns) and insns[k + 1]["mnemonic"] == "pop"
            for k in range(len(insns) - 1)
        )
        if has_mov_or_lea_esi and (zero_raw_secs or wx_secs):
            reasons = ["entry-point `pushad; mov/lea esi` decompressor stub"]
            if zero_raw_secs:
                reasons.append("zero-raw-size section")
            if wx_secs:
                reasons.append("W^X section")
            result.update(
                {
                    "matched_stub": "upx_pushad_stub",
                    "protector_family": f"UPX (heuristic: {', '.join(reasons)})",
                    "profile": "profile_a_compressor",
                    "confidence": 0.90,
                    "reasons": reasons,
                }
            )
            return result

        if (has_pic_call_pop or ep_in_nonstandard_sec) and (high_ent_secs or minimal_or_loader_imports or tls_count > 0):
            is_heavy_vm = bool(high_ent_secs and (tls_count > 0 or imp_count <= 10 or last_sec_giant))
            fam = "Themida/WinLicense" if is_heavy_vm else "ASPack/Enigma Packer"
            prof = "profile_c_vm_protector" if is_heavy_vm else "profile_a_compressor"
            reasons = ["entry-point `pushad` + PIC/protector stub"]
            if high_ent_secs:
                reasons.append("high-entropy section")
            if minimal_or_loader_imports:
                reasons.append(f"minimal imports ({imp_count})")
            if tls_count > 0:
                reasons.append(f"{tls_count} TLS callback(s)")
            result.update(
                {
                    "matched_stub": "pushad_protector_stub",
                    "protector_family": f"{fam} (heuristic: {', '.join(reasons[:3])})",
                    "profile": prof,
                    "confidence": 0.85 if is_heavy_vm else 0.78,
                    "reasons": reasons,
                }
            )
            return result

    return result


class ProtectionAnalyzer:
    """Identifies compilers, packers, obfuscators, and commercial VM protectors."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        playbooks: PlaybookRegistry,
        triage_analyzer: TriageAnalyzer,
        yara_analyzer: YaraAnalyzer,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.playbooks = playbooks
        self.triage_analyzer = triage_analyzer
        self.yara_analyzer = yara_analyzer
        self.config = config or get_config()
        self.die_adapter = DieAdapter(capabilities=capabilities, config=self.config)

    def analyze(self, case: Case, *, deep: bool = True) -> Evidence:
        """Run DIE (`-d -u`) + Capstone entry-point inspection + structural heuristics + YARA packers."""
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        die_available = self.die_adapter.is_available
        die_version = self.die_adapter.version
        engine_name = "diec" if die_available else "heuristics+capstone+yara"
        engine_version = die_version if die_available else "pure-python"
        fallback_used = not die_available
        fallback_reason = (
            None
            if die_available
            else "Detect It Easy (diec) unavailable; using Capstone entry-point stub, entropy, section anomalies, and YARA packers."
        )
        completeness = CompletenessStatus.COMPLETE if die_available else CompletenessStatus.DEGRADED
        limitations: list[str] = []

        # 1. Run DIE (`-d -u` deep + heuristic when deep=True, with SHA-256 cache)
        die_detections: dict[str, Any] = {}
        die_entropy: dict[str, Any] = {}
        die_cached = False
        if die_available:
            profile = f"deep={deep}:heur={deep}"
            cached_die = self.cache.get(
                sha256=case.target.sha256,
                tool_name="detect_protections_die",
                engine="diec",
                engine_version=die_version,
                profile=profile,
            )
            if cached_die is not None:
                die_cached = True
                die_detections = cached_die.get("detections", {})
                die_entropy = cached_die.get("entropy", {})
            else:
                try:
                    die_detections = self.die_adapter.scan_detections(target_path, deep=deep, heuristic=deep)
                    die_entropy = self.die_adapter.scan_entropy(target_path)
                    self.cache.set(
                        {"detections": die_detections, "entropy": die_entropy},
                        sha256=case.target.sha256,
                        tool_name="detect_protections_die",
                        engine="diec",
                        engine_version=die_version,
                        profile=profile,
                    )
                except Exception as exc:
                    limitations.append(f"diec execution failed ({exc}); degraded to Capstone + structural + YARA heuristics.")
                    fallback_used = True
                    fallback_reason = str(exc)
                    completeness = CompletenessStatus.DEGRADED
                    engine_name = "heuristics+capstone+yara"
        else:
            limitations.append(fallback_reason or "diec unavailable.")

        # 2. Structural heuristics + Capstone Entry-Point Inspection (reuses cached triage/PE forensics!)
        shared_pe = self.cache.get(
            sha256=case.target.sha256,
            tool_name="pe_forensics_shared",
            engine="shared",
            engine_version="1",
            profile="v1",
        )
        if isinstance(shared_pe, dict) and shared_pe.get("sections"):
            headers = dict(shared_pe.get("headers") or {})
            sections = list(shared_pe.get("sections") or [])
            imports = list(shared_pe.get("imports") or [])
            overlay = dict(shared_pe.get("overlay") or {})
            tls_callbacks = list(
                (shared_pe.get("pe_forensics") or {}).get("tls_callbacks")
                or headers.get("tls_callbacks")
                or []
            )
            cached_ent = float(shared_pe.get("overall_entropy") or headers.get("overall_entropy") or 0.0)
        else:
            triage_ev = self._get_or_run_triage(case)
            headers = dict(triage_ev.facets.get("headers") or {})
            sections = list(triage_ev.facets.get("sections") or [])
            imports = list(triage_ev.facets.get("imports") or [])
            overlay = dict(triage_ev.facets.get("overlay") or {})
            tls_callbacks = list(triage_ev.facets.get("tls_callbacks") or headers.get("tls_callbacks") or [])
            cached_ent = float(headers.get("overall_entropy") or triage_ev.summary.get("overall_entropy") or 0.0)

        overall_entropy = (
            float(die_entropy.get("total"))
            if die_entropy.get("total")
            else (cached_ent if cached_ent > 0.0 else shannon_entropy(target_path.read_bytes()))
        )

        section_anomalies: list[dict[str, Any]] = []
        vm_signals: list[str] = []
        heuristic_protectors: list[str] = []
        profile_guess = "unpacked"
        protector_confidence = 0.0

        for sec in sections:
            sname = str(sec.get("name") or "")
            sname_l = sname.lower()
            ent = float(sec.get("entropy", 0.0))
            if sec.get("is_wx"):
                section_anomalies.append({"section": sname, "anomaly": "writable_and_executable", "severity": "high"})
            if int(sec.get("raw_size", 0)) == 0 and int(sec.get("virtual_size", 0)) > 0:
                section_anomalies.append({"section": sname, "anomaly": "zero_raw_size", "severity": "high"})
            if ent >= 7.2:
                section_anomalies.append({"section": sname, "anomaly": f"high_entropy ({ent})", "severity": "medium"})
            if sname_l in _SUSPICIOUS_SECTION_MAP:
                prot_name, prof = _SUSPICIOUS_SECTION_MAP[sname_l]
                section_anomalies.append({"section": sname, "anomaly": f"known_protector_section ({prot_name})", "severity": "high"})
                if prot_name not in heuristic_protectors:
                    heuristic_protectors.append(prot_name)
                protector_confidence = max(protector_confidence, 0.92)
                vm_signals.append(f"Section '{sname}' matches {prot_name}")
                if prof == "profile_c_vm_protector":
                    profile_guess = prof
                elif profile_guess == "unpacked":
                    profile_guess = prof

        is_native_pe = case.target.target_kind == TargetKind.NATIVE_PE
        import_obf_score = 0.0
        if is_native_pe:
            imp_count = len(imports)
            if imp_count == 0:
                import_obf_score = 0.9
                vm_signals.append("Zero standard PE imports observed (possible import wrapping/API hashing)")
            elif imp_count < 10:
                import_obf_score = 0.65
                vm_signals.append(f"Minimal PE import table ({imp_count} functions)")
            elif imp_count < 20 and overall_entropy >= 7.0:
                import_obf_score = 0.45

            if tls_callbacks:
                vm_signals.append(f"PE registers {len(tls_callbacks)} pre-entry TLS callback(s): {', '.join(tls_callbacks[:4])}")

        # 2b. Capstone Entry-Point VM/Packer Stub Inspection (reads only 64B EP slice; catches renamed sections!)
        ep_stub = inspect_pe_entry_point_stub(
            None,
            headers=headers,
            sections=sections,
            imports=imports,
            tls_callbacks=tls_callbacks,
            target_path=target_path,
        )
        if ep_stub.get("matched_stub"):
            ep_fam = str(ep_stub["protector_family"])
            ep_prof = str(ep_stub["profile"] or "profile_c_vm_protector")
            ep_conf = float(ep_stub.get("confidence") or 0.8)
            protector_confidence = max(protector_confidence, ep_conf)
            if ep_fam not in heuristic_protectors:
                heuristic_protectors.append(ep_fam)
            vm_signals.append(f"Capstone Entry-Point Stub ({ep_conf:.0%} confidence): {ep_fam}")
            if ep_prof == "profile_c_vm_protector":
                profile_guess = ep_prof
            elif profile_guess == "unpacked":
                profile_guess = ep_prof

        if overall_entropy >= 7.2:
            vm_signals.append(f"High whole-file Shannon entropy ({overall_entropy:.2f}/8.0)")
        if overlay.get("has_overlay") and overlay.get("magic_hint") == "PyInstaller CArchive":
            if "PyInstaller" not in heuristic_protectors:
                heuristic_protectors.append("PyInstaller")
            protector_confidence = max(protector_confidence, 0.95)
            if profile_guess == "unpacked":
                profile_guess = "profile_b_runtime_bundler"

        # 3. Corroborate with built-in YARA packer signatures
        yara_packer_matches: list[dict[str, Any]] = []
        yara_cap = self.capabilities.get_engine("yara")
        if yara_cap and yara_cap.available:
            try:
                yev = self.yara_analyzer.scan(case, category="packers", persist_evidence=False)
                yara_packer_matches = list(yev.facets.get("matches") or [])
                for ym in yara_packer_matches:
                    rname = str(ym.get("rule") or "")
                    vm_signals.append(f"YARA packer match: {rname}")
                    protector_confidence = max(protector_confidence, 0.90)
                    if "VMProtect" in rname:
                        heuristic_protectors.append("VMProtect")
                        profile_guess = "profile_c_vm_protector"
                    elif "Themida" in rname:
                        heuristic_protectors.append("Themida/WinLicense")
                        profile_guess = "profile_c_vm_protector"
                    elif "Enigma" in rname:
                        heuristic_protectors.append("Enigma Protector")
                        profile_guess = "profile_c_vm_protector"
                    elif "Obsidium" in rname:
                        heuristic_protectors.append("Obsidium")
                        profile_guess = "profile_c_vm_protector"
                    elif "Safengine" in rname:
                        heuristic_protectors.append("Safengine/CodeVirtualizer")
                        profile_guess = "profile_c_vm_protector"
                    elif "UPX" in rname:
                        heuristic_protectors.append("UPX")
                        if profile_guess == "unpacked":
                            profile_guess = "profile_a_compressor"
                    elif any(k in rname for k in ("MPRESS", "ASPack", "PECompact")):
                        heuristic_protectors.append(rname.replace("Packer_", ""))
                        if profile_guess == "unpacked":
                            profile_guess = "profile_a_compressor"
                    elif any(k in rname for k in ("PyInstaller", "Nuitka", "AutoIt", "NSIS")):
                        heuristic_protectors.append(rname.replace("Packer_", ""))
                        if profile_guess == "unpacked":
                            profile_guess = "profile_b_runtime_bundler"
                    elif "DotNet" in rname:
                        heuristic_protectors.append(rname.replace("Obfuscator_DotNet_", ""))
                        if profile_guess == "unpacked":
                            profile_guess = "dotnet_obfuscated"
            except Exception as exc:
                limitations.append(f"YARA packers check failed: {exc}")

        # 4. Synthesize protection verdict (DIE + Capstone Stub + TLS + YARA + Sections/Entropy/Imports)
        die_packers = list(die_detections.get("packers") or [])
        die_protectors = list(die_detections.get("protectors") or [])
        die_vm = list(die_detections.get("vm_protectors") or [])
        die_bundlers = list(die_detections.get("runtime_bundlers") or [])
        die_dotnet_obf = list(die_detections.get("dotnet_obfuscators") or [])

        if die_vm:
            profile_guess = "profile_c_vm_protector"
            protector_confidence = max(protector_confidence, 0.96)
        elif die_dotnet_obf and profile_guess == "unpacked":
            profile_guess = "dotnet_obfuscated"
            protector_confidence = max(protector_confidence, 0.92)
        elif die_bundlers and profile_guess == "unpacked":
            profile_guess = "profile_b_runtime_bundler"
            protector_confidence = max(protector_confidence, 0.92)
        elif (die_packers or die_protectors) and profile_guess == "unpacked":
            profile_guess = "profile_a_compressor"
            protector_confidence = max(protector_confidence, 0.90)

        all_protector_names: list[str] = []

        def _append_unique(label: str) -> None:
            clean_lbl = label.strip()
            if clean_lbl and clean_lbl not in all_protector_names:
                all_protector_names.append(clean_lbl)

        # Priority 1: Explicit DIE VM protector signatures
        for entry in die_vm:
            _append_unique(f"{entry.get('name', '')} {entry.get('version', '')}")

        # Priority 2: Profile C VM Protectors from Capstone Entry-Point Stub / YARA / Sections
        # (prevents generic DIE `-u` `(Heur)Packer: UPX` guesses on minimal-import PEs from shadowing VMProtect!)
        if profile_guess == "profile_c_vm_protector":
            for h in heuristic_protectors:
                _append_unique(h)

        # Priority 3: Non-heuristic DIE protectors & packers
        for src in (die_protectors, die_packers):
            for entry in src:
                is_heur = "(heur)" in str(entry.get("string") or "").lower()
                if not is_heur:
                    _append_unique(f"{entry.get('name', '')} {entry.get('version', '')}")

        # Priority 4: Remaining Capstone / YARA / section heuristics, then DIE `(Heur)` guesses
        for h in heuristic_protectors:
            _append_unique(h)
        for src in (die_protectors, die_packers):
            for entry in src:
                _append_unique(f"{entry.get('name', '')} {entry.get('version', '')}")

        is_packed_or_vm = bool(
            all_protector_names
            or overall_entropy >= 7.2
            or (
                is_native_pe
                and import_obf_score >= 0.65
                and any(a["anomaly"] == "writable_and_executable" for a in section_anomalies)
            )
        )
        if is_packed_or_vm and protector_confidence == 0.0:
            protector_confidence = 0.65

        primary_protector = all_protector_names[0] if all_protector_names else (
            "High-entropy/anomalous packing suspected" if is_packed_or_vm else None
        )

        if is_packed_or_vm and profile_guess == "unpacked":
            profile_guess = "profile_a_compressor"

        recommendations = self._build_recommendations(case.target.target_kind, profile_guess, primary_protector)

        # 5. Update Case target & auto-route Playbook
        case.target.is_packed_or_vm = is_packed_or_vm
        case.target.detected_protector = primary_protector
        case.recommended_playbook = None
        new_playbook, routing_reason = self.playbooks.route_for_case(case)
        case.recommended_playbook = new_playbook
        if case.phase in (CasePhase.INTAKE, CasePhase.TRIAGE):
            case.phase = CasePhase.DETECTION
        self.case_store.save_case(case)

        entropy_map = (
            list(die_entropy.get("records") or [])
            if die_entropy.get("records")
            else [
                {
                    "name": s["name"],
                    "offset": int(s["raw_offset"], 16)
                    if isinstance(s.get("raw_offset"), str) and s["raw_offset"].startswith("0x")
                    else 0,
                    "size": int(s.get("raw_size", 0)),
                    "entropy": s.get("entropy", 0.0),
                    "status": "packed" if float(s.get("entropy", 0.0)) >= 7.2 else "not packed",
                }
                for s in sections
            ]
        )

        vm_heuristics = {
            "is_packed_or_vm": is_packed_or_vm,
            "protection_profile": profile_guess,
            "primary_protector": primary_protector,
            "protector_confidence": round(protector_confidence, 2),
            "all_detected_protectors": all_protector_names,
            "import_obfuscation_score": round(import_obf_score, 3),
            "overall_entropy": overall_entropy,
            "tls_callbacks": tls_callbacks,
            "entry_point_stub": ep_stub,
            "signals": vm_signals,
            "yara_packer_matches": [m["rule"] for m in yara_packer_matches],
        }

        facets = {
            "die_detections": list(die_detections.get("detections") or []),
            "entropy_map": entropy_map,
            "section_anomalies": section_anomalies,
            "vm_heuristics": vm_heuristics,
            "recommendations": recommendations,
        }
        summary = {
            "is_packed_or_vm": is_packed_or_vm,
            "protection_profile": profile_guess,
            "primary_protector": primary_protector,
            "protector_confidence": round(protector_confidence, 2),
            "all_detected_protectors": all_protector_names,
            "compilers": [c.get("string") for c in (die_detections.get("compilers") or [])[:5]],
            "overall_entropy": overall_entropy,
            "import_obfuscation_score": round(import_obf_score, 3),
            "tls_callbacks_count": len(tls_callbacks),
            "entry_point_stub": {
                "inspected": ep_stub["inspected"],
                "entry_point_va": ep_stub["entry_point_va"],
                "entry_section": ep_stub["entry_section"],
                "matched_stub": ep_stub["matched_stub"],
                "protector_family": ep_stub["protector_family"],
                "confidence": ep_stub["confidence"],
                "preview_instructions": [
                    f"{i['address']}: {i['mnemonic']} {i['op_str']}".strip()
                    for i in (ep_stub.get("instructions") or [])[:6]
                ],
            },
            "section_anomalies_count": len(section_anomalies),
            "yara_packer_matches": [m["rule"] for m in yara_packer_matches],
            "recommended_playbook": new_playbook,
            "routing_reason": routing_reason,
            "recommendations": recommendations,
            "cached": die_cached,
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "detect_protections",
            case.target.sha256,
            seed=f"{engine_name}:{deep}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(
                tool_name="detect_protections",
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

    def _get_or_run_triage(self, case: Case) -> Evidence:
        for eid in reversed(case.evidence_ids):
            ev = self.evidence_store.get_evidence(eid, case_id=case.case_id)
            if ev is not None and ev.provenance.tool_name == "triage_binary":
                return ev
        return self.triage_analyzer.analyze(case)

    @staticmethod
    def _build_recommendations(
        target_kind: TargetKind,
        profile: str,
        protector: str | None,
    ) -> list[str]:
        if profile == "profile_c_vm_protector":
            return [
                f"Detected commercial VM/code-virtualization protector ({protector or 'unknown'}). Follow `packed_or_vm_protected` playbook.",
                "Do NOT waste context decompiling VM interpreter loops in virtualized sections.",
                "Collect remaining static metadata (overlay, resources, certificates, YARA anti-analysis) and record hidden payload logic as `unknown`.",
                "For full behavioral IOCs, plan controlled observation inside an isolated snapshot VM/sandbox.",
            ]
        if profile == "profile_b_runtime_bundler":
            return [
                f"Detected runtime bundler ({protector or 'bundle'}). Inspect overlay/archive members rather than only the native bootloader.",
                "Run `scan_yara` and `extract_strings_iocs(use_floss=False)` first.",
            ]
        if profile == "profile_a_compressor":
            return [
                f"Detected packer/compressor ({protector or 'packer'}). Follow `packed_or_vm_protected` playbook.",
                "Static imports and CAPA coverage may be partial until unpacked in a controlled isolated environment.",
            ]
        if profile == "dotnet_obfuscated" or target_kind == TargetKind.DOTNET:
            return [
                "Follow `dotnet_assembly` playbook: run `analyze_dotnet`, `analyze_capabilities`, and inspect entry/P-Invoke types via `ilspycmd` (falling back to IL if C# fails).",
            ]
        if target_kind == TargetKind.ANDROID_APK:
            return ["Follow `android_apk` playbook: start with `analyze_apk` and inspect entry points from AndroidManifest.xml."]
        if target_kind == TargetKind.SCRIPT:
            return ["Follow `obfuscated_script` playbook: static passive decoding only; never execute the script."]
        return ["No packer or VM protector detected. Proceed with `native_pe_elf` playbook (`scan_yara`, `analyze_capabilities`, `extract_strings_iocs`)."]
