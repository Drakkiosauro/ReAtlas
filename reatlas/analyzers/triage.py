"""Unified binary/script triage analyzer (LIEF -> pefile -> pure-Python struct fallback) with deep PE forensics."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import math
import re
import struct
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from reatlas.core.lief_io import lief_parse_bytes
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
from reatlas.core.security import compute_hashes, detect_target_kind_quick
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

_OVERLAY_MAGICS: list[tuple[bytes, str]] = [
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller CArchive"),
    (b"PK\x03\x04", "ZIP / JAR / APK / OOXML"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive"),
    (b"Rar!\x1a\x07", "RAR Archive"),
    (b"\xef\xbe\xad\xdeNullsoftInst", "NSIS Installer"),
    (b"MZ", "Embedded PE"),
    (b"\x7fELF", "Embedded ELF"),
    (b"\x1f\x8b\x08", "Gzip Stream"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"<?xml", "XML Document"),
    (b"<assembly", "Windows Manifest XML"),
]

_PE_RESOURCE_TYPE_NAMES: dict[int, str] = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    7: "RT_FONTDIR",
    8: "RT_FONT",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    17: "RT_DLGINCLUDE",
    19: "RT_PLUGPLAY",
    20: "RT_VXD",
    21: "RT_ANICURSOR",
    22: "RT_ANIICON",
    23: "RT_HTML",
    24: "RT_MANIFEST",
}

_VERSION_INFO_KEYS = (
    "CompanyName",
    "ProductName",
    "FileDescription",
    "OriginalFilename",
    "InternalName",
    "FileVersion",
    "ProductVersion",
    "LegalCopyright",
)

_SCRIPT_OBF_MARKERS = (
    "-encodedcommand",
    "frombase64string",
    "invoke-expression",
    "iex",
    "wscript.shell",
    "activexobject",
    "eval(",
    "exec(",
    "gzipstream",
    "marshal.loads",
    "zlib.decompress",
)

_PRE_1995_EPOCH = 788918400  # 1995-01-01T00:00:00Z
_DELPHI_1992_EPOCH = 0x2A425E19
_RAW_MANIFEST_RE = re.compile(rb"<assembly\b[\s\S]{20,65536}?</assembly>", re.IGNORECASE)
_EXEC_LEVEL_RE = re.compile(
    r"requestedExecutionLevel[^>]*\blevel\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_UI_ACCESS_RE = re.compile(
    r"requestedExecutionLevel[^>]*\buiAccess\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)

# B3: Runtime language & bundler identification signatures
_GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
_GO_VER_RE = re.compile(rb"go1\.\d{1,2}(?:\.\d{1,2})?")
_GO_MOD_RE = re.compile(rb"(?:mod|dep)\t([a-zA-Z0-9._\-/]{4,120})\t(v[0-9A-Za-z.+\-]{1,40})")
_RUST_CRATE_RE = re.compile(rb"(?:cargo[\\/]registry[\\/]src[\\/][^\\/\"'\s]{4,80}[\\/])([a-zA-Z0-9_\-]{2,48}-\d+\.\d+\.\d+)")
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_AUTOIT_SIG = b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9"
_DOTNET_BUNDLE_SIG = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")


def detect_runtime_profile(
    raw_bytes: bytes,
    *,
    sections: list[dict[str, Any]],
    imports: list[dict[str, Any]],
    overlay: dict[str, Any],
    is_dotnet: bool = False,
) -> dict[str, Any]:
    """Identify compiled language & runtime bundler/installer (Go, Rust, Nuitka, PyInstaller, Electron, AutoIt, .NET single-file, NSIS/Inno)."""
    detections: list[dict[str, Any]] = []
    sec_names = {str(s.get("name") or "").lower() for s in sections}
    # Scan up to 24 MB for runtime markers (keeps triage fast)
    scan_blob = raw_bytes if len(raw_bytes) <= 24 * 1024 * 1024 else (raw_bytes[: 16 * 1024 * 1024] + raw_bytes[-8 * 1024 * 1024 :])

    # 1. Go
    has_go_sec = any(n in sec_names for n in (".gopclntab", ".go.buildinfo", ".gosymtab"))
    has_go_magic = _GO_BUILDINFO_MAGIC in scan_blob or b"runtime.main" in scan_blob and b"runtime.gopanic" in scan_blob
    if has_go_sec or has_go_magic:
        go_ver_m = _GO_VER_RE.search(scan_blob)
        go_ver = go_ver_m.group(0).decode("ascii", errors="ignore") if go_ver_m else None
        mods: list[str] = []
        seen_m: set[str] = set()
        for mm in _GO_MOD_RE.finditer(scan_blob):
            mod_str = f"{mm.group(1).decode('ascii', errors='ignore')}@{mm.group(2).decode('ascii', errors='ignore')}"
            if mod_str not in seen_m:
                seen_m.add(mod_str)
                mods.append(mod_str)
                if len(mods) >= 25:
                    break
        detections.append(
            {
                "id": "go",
                "name": "Go",
                "category": "language",
                "version": go_ver,
                "confidence": 0.96 if (has_go_sec or _GO_BUILDINFO_MAGIC in scan_blob) else 0.85,
                "details": {"modules": mods, "modules_count": len(mods)},
            }
        )

    # 2. Rust
    rust_hits = sum(
        1
        for mk in (
            b"rustc/",
            b"core::panicking",
            b"panicked at",
            b"called `Result::unwrap()`",
            b"cargo/registry/src",
            b"cargo\\registry\\src",
            b".cargo\\registry",
            b".cargo/registry",
            b"rust_eh_personality",
        )
        if mk in scan_blob
    )
    if rust_hits >= 2:
        crates: list[str] = []
        seen_c: set[str] = set()
        for cm in _RUST_CRATE_RE.finditer(scan_blob):
            c_name = cm.group(1).decode("ascii", errors="ignore")
            if c_name not in seen_c:
                seen_c.add(c_name)
                crates.append(c_name)
                if len(crates) >= 25:
                    break
        detections.append(
            {
                "id": "rust",
                "name": "Rust",
                "category": "language",
                "version": None,
                "confidence": 0.94 if crates else 0.86,
                "details": {"crates": crates, "crates_count": len(crates)},
            }
        )

    # 3. PyInstaller
    if _PYINSTALLER_COOKIE in raw_bytes[-65536:] or _PYINSTALLER_COOKIE in scan_blob or b"pyi-windows-manifest" in scan_blob:
        detections.append(
            {
                "id": "pyinstaller",
                "name": "PyInstaller",
                "category": "bundler",
                "version": None,
                "confidence": 0.97 if _PYINSTALLER_COOKIE in raw_bytes else 0.85,
                "details": {"has_carchive_cookie": _PYINSTALLER_COOKIE in raw_bytes, "has_pyz": b"PYZ\x00" in scan_blob},
            }
        )

    # 4. Nuitka
    if any(mk in scan_blob for mk in (b"__nuitka_version__", b"NUITKA_ONEFILE_PARENT", b"_nuitka_")):
        detections.append(
            {
                "id": "nuitka",
                "name": "Nuitka",
                "category": "bundler",
                "version": None,
                "confidence": 0.93,
                "details": {"onefile": b"NUITKA_ONEFILE_PARENT" in scan_blob},
            }
        )

    # 5. Electron
    if b"ELECTRON_RUN_AS_NODE" in scan_blob or b"electron/js2c/asar_bundle" in scan_blob or (b"app.asar" in scan_blob and b"electron" in scan_blob.lower()):
        detections.append(
            {
                "id": "electron",
                "name": "Electron",
                "category": "bundler",
                "version": None,
                "confidence": 0.92,
                "details": {"mentions_app_asar": b"app.asar" in scan_blob},
            }
        )

    # 6. AutoIt
    if _AUTOIT_SIG in scan_blob or b"AU3!EA06" in scan_blob or b"AU3!EA05" in scan_blob:
        detections.append(
            {
                "id": "autoit",
                "name": "AutoIt",
                "category": "bundler",
                "version": "EA06" if b"AU3!EA06" in scan_blob else ("EA05" if b"AU3!EA05" in scan_blob else None),
                "confidence": 0.96,
                "details": {"has_ea06": b"AU3!EA06" in scan_blob},
            }
        )

    # 7. .NET Single-File Bundle
    if _DOTNET_BUNDLE_SIG in scan_blob or b"DOTNET_BUNDLE_EXTRACT_BASE_DIR" in scan_blob:
        detections.append(
            {
                "id": "dotnet_single_file",
                "name": ".NET Single-File Bundle",
                "category": "bundler",
                "version": None,
                "confidence": 0.96 if _DOTNET_BUNDLE_SIG in scan_blob else 0.85,
                "details": {"has_bundle_header_sig": _DOTNET_BUNDLE_SIG in scan_blob},
            }
        )

    # 8. NSIS / Inno Setup
    if b"\xef\xbe\xad\xdeNullsoftInst" in scan_blob or b"Nullsoft.NSIS" in scan_blob:
        detections.append(
            {
                "id": "nsis",
                "name": "NSIS Installer",
                "category": "installer",
                "version": None,
                "confidence": 0.95,
                "details": {},
            }
        )
    if b"Inno Setup Setup Data" in scan_blob or b"JR.Inno.Setup" in scan_blob:
        detections.append(
            {
                "id": "inno_setup",
                "name": "Inno Setup",
                "category": "installer",
                "version": None,
                "confidence": 0.95,
                "details": {},
            }
        )

    if is_dotnet and not any(d["id"] == "dotnet_single_file" for d in detections):
        detections.append(
            {
                "id": "dotnet",
                "name": ".NET / CLR",
                "category": "language",
                "version": None,
                "confidence": 0.95,
                "details": {},
            }
        )

    # Choose primary runtime/bundler (prefer bundlers/installers if present, else language)
    primary = None
    for cat_pref in ("bundler", "installer", "language"):
        hit = next((d for d in detections if d["category"] == cat_pref), None)
        if hit:
            primary = hit["id"]
            break

    return {
        "primary": primary,
        "is_runtime_bundler": any(d["category"] in ("bundler", "installer") for d in detections),
        "detections": detections,
    }


def detect_and_realign_pe_memory_dump(
    raw_bytes: bytes,
    *,
    dest_dir: Path,
    stem: str,
) -> dict[str, Any]:
    """Detect a PE memory dump (sections with raw_offset == virtual_address) and emit a disk-aligned copy."""
    empty = {"is_memory_dump": False, "realigned_copy_path": None, "realigned_sha256": None, "sections_matched": 0}
    if not raw_bytes.startswith(b"MZ") or len(raw_bytes) < 0x100:
        return empty
    try:
        e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
        if e_lfanew + 24 > len(raw_bytes) or raw_bytes[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return empty
        _machine, num_sec, _ts, _psym, _nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", raw_bytes, e_lfanew + 4)
        opt_off = e_lfanew + 24
        if opt_off + opt_sz > len(raw_bytes) or num_sec == 0 or num_sec > 96:
            return empty
        magic = struct.unpack_from("<H", raw_bytes, opt_off)[0]
        if magic not in (0x10B, 0x20B):
            return empty
        sec_align = struct.unpack_from("<I", raw_bytes, opt_off + 32)[0] or 0x1000
        file_align = struct.unpack_from("<I", raw_bytes, opt_off + 36)[0] or 0x200
        hdr_size = struct.unpack_from("<I", raw_bytes, opt_off + 60)[0] or 0x400

        sec_table_off = opt_off + opt_sz
        if sec_table_off + num_sec * 40 > len(raw_bytes):
            return empty

        sec_entries: list[tuple[int, int, int, int, int]] = []
        dump_matches = 0
        non_empty = 0
        for i in range(num_sec):
            o = sec_table_off + i * 40
            vsz, vaddr, rsz, roff = struct.unpack_from("<IIII", raw_bytes, o + 8)
            sec_entries.append((o, vsz, vaddr, rsz, roff))
            if rsz > 0 and vaddr >= sec_align:
                non_empty += 1
                if roff == vaddr and (rsz >= vsz or roff + rsz <= len(raw_bytes)):
                    dump_matches += 1

        # Memory dump heuristic: >= 2 non-empty sections have raw_offset == virtual_address (and file_align != sec_align)
        if non_empty < 2 or dump_matches < 2 or file_align == sec_align:
            return empty

        # Build disk-aligned PE copy (never modifying the original dump file!)
        new_hdr_size = max(0x400, ((sec_table_off + num_sec * 40 + file_align - 1) // file_align) * file_align)
        out_hdr = bytearray(raw_bytes[: min(len(raw_bytes), new_hdr_size)])
        if len(out_hdr) < new_hdr_size:
            out_hdr.extend(b"\x00" * (new_hdr_size - len(out_hdr)))
        struct.pack_into("<I", out_hdr, opt_off + 60, new_hdr_size)

        body = bytearray()
        cur_roff = new_hdr_size
        for o, vsz, vaddr, rsz, roff in sec_entries:
            chunk = raw_bytes[roff : min(len(raw_bytes), roff + rsz)] if (rsz > 0 and roff < len(raw_bytes)) else b""
            aligned_rsz = ((len(chunk) + file_align - 1) // file_align) * file_align if chunk else 0
            padded = chunk.ljust(aligned_rsz, b"\x00")
            new_roff = cur_roff if aligned_rsz > 0 else 0
            struct.pack_into("<II", out_hdr, o + 16, aligned_rsz, new_roff)
            body.extend(padded)
            cur_roff += aligned_rsz

        dest_dir.mkdir(parents=True, exist_ok=True)
        safe_stem = re.sub(r"[^A-Za-z0-9_.\-]", "_", stem)[:64] or "dump"
        dest_path = dest_dir / f"{safe_stem}_realigned.bin"
        realigned_bytes = bytes(out_hdr + body)
        dest_path.write_bytes(realigned_bytes)
        realigned_sha = hashlib.sha256(realigned_bytes).hexdigest()
        return {
            "is_memory_dump": True,
            "realigned_copy_path": str(dest_path),
            "realigned_sha256": realigned_sha,
            "sections_matched": dump_matches,
        }
    except Exception:
        return empty


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 .. 8.0).

    Uses exact single-pass C-level `Counter(data)` up to 2 MB, and stratified 64 x 8 KB (512 KB)
    sampling across the entire buffer above 2 MB (~30x faster on 17+ MB payloads with <0.005 bit error).
    """
    n = len(data)
    if n == 0:
        return 0.0
    if n <= 2_097_152:
        counts = Counter(data)
        total = n
    else:
        mv = memoryview(data)
        win = 8192
        step = max(1, (n - win) // 63)
        counts = Counter()
        total = 0
        for i in range(64):
            off = min(n - win, i * step)
            sl = mv[off : off + win]
            counts.update(sl)
            total += len(sl)
    ent = 0.0
    inv_n = 1.0 / total
    log2 = math.log2
    for c in counts.values():
        p = c * inv_n
        ent -= p * log2(p)
    return round(ent, 4)


def _identify_overlay_magic(head: bytes) -> str:
    for magic, label in _OVERLAY_MAGICS:
        if magic in head[:64]:
            return label
    return "unknown"


def analyze_pe_timestamp(raw_ts: int, *, has_repro_debug: bool = False) -> dict[str, Any]:
    """Decode PE COFF `TimeDateStamp` into UTC ISO-8601 and flag forged/anomalous/repro timestamps."""
    ts = int(raw_ts or 0)
    utc_iso: str | None = None
    if ts > 0:
        try:
            utc_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            utc_iso = None

    now_epoch = int(time.time())
    anomalous = False
    reason: str | None = None
    if ts == 0:
        anomalous = True
        reason = "zero_timestamp"
    elif ts == _DELPHI_1992_EPOCH:
        anomalous = True
        reason = "delphi_fixed_1992_timestamp"
    elif ts < _PRE_1995_EPOCH:
        anomalous = True
        reason = "reproducible_build_hash_timestamp" if has_repro_debug else "pre_1995_timestamp"
    elif ts > now_epoch + 86400:
        anomalous = True
        reason = "reproducible_build_hash_timestamp" if has_repro_debug else "future_timestamp"
    elif utc_iso is None:
        anomalous = True
        reason = "unparseable_timestamp"

    return {
        "raw": ts,
        "hex": hex(ts),
        "utc": utc_iso,
        "forged_or_anomalous_timestamp": anomalous,
        "anomaly_reason": reason,
        "is_reproducible_build": has_repro_debug,
    }


def parse_windows_manifest_safe(xml_raw: str | bytes | None) -> dict[str, Any]:
    """Safely parse embedded `RT_MANIFEST` XML (anti-XXE: blocks DOCTYPE/ENTITY) for UAC and identity."""
    empty: dict[str, Any] = {
        "present": False,
        "requested_execution_level": None,
        "ui_access": False,
        "requires_uac_elevation": False,
        "uac_warning": None,
        "assembly_identity": {},
        "xxe_blocked": False,
    }
    if not xml_raw:
        return empty

    if isinstance(xml_raw, bytes):
        text = xml_raw.decode("utf-8", errors="replace")
    else:
        text = str(xml_raw)
    cleaned = text.lstrip("\ufeff").strip("\x00 \t\r\n")
    if not cleaned:
        return empty

    # Trim any trailing binary garbage after `</assembly>`
    end_tag = cleaned.lower().rfind("</assembly>")
    if end_tag >= 0:
        cleaned = cleaned[: end_tag + len("</assembly>")]
    start_tag = cleaned.find("<")
    if start_tag > 0:
        cleaned = cleaned[start_tag:]

    low_clean = cleaned.lower()
    if "<!doctype" in low_clean or "<!entity" in low_clean:
        return {
            **empty,
            "present": True,
            "xxe_blocked": True,
            "uac_warning": "Blocked unsafe XML DOCTYPE/ENTITY declaration inside RT_MANIFEST.",
        }

    exec_level: str | None = None
    ui_access = False
    identity: dict[str, str] = {}

    try:
        root = ET.fromstring(cleaned)
        for elem in root.iter():
            local_name = elem.tag.split("}", 1)[-1] if "}" in elem.tag else elem.tag
            lname_low = local_name.lower()
            if lname_low == "requestedexecutionlevel":
                for attr_k, attr_v in elem.attrib.items():
                    ak = attr_k.split("}", 1)[-1].lower()
                    if ak == "level" and attr_v:
                        exec_level = attr_v.strip()
                    elif ak == "uiaccess":
                        ui_access = attr_v.strip().lower() == "true"
            elif lname_low == "assemblyidentity" and not identity:
                for attr_k, attr_v in elem.attrib.items():
                    ak = attr_k.split("}", 1)[-1]
                    if ak in ("name", "version", "processorArchitecture", "type") and attr_v:
                        identity[ak] = attr_v.strip()
    except ET.ParseError:
        # Resilient fallback regex extraction for slightly non-conformant vendor manifest XML
        m_lvl = _EXEC_LEVEL_RE.search(cleaned)
        if m_lvl:
            exec_level = m_lvl.group(1).strip()
        m_ui = _UI_ACCESS_RE.search(cleaned)
        if m_ui:
            ui_access = m_ui.group(1).strip().lower() == "true"

    requires_uac = bool(exec_level and exec_level.lower() == "requireadministrator")
    uac_warning: str | None = None
    if requires_uac:
        uac_warning = "UAC ELEVATION REQUIRED: Manifest requests full Administrator privileges (requireAdministrator)."
    elif exec_level and exec_level.lower() == "highestavailable":
        uac_warning = "Manifest requests highestAvailable privilege elevation."
    elif ui_access:
        uac_warning = "Manifest requests uiAccess=true (UIPI bypass capability if signed in trusted location)."

    return {
        "present": True,
        "requested_execution_level": exec_level,
        "ui_access": ui_access,
        "requires_uac_elevation": requires_uac,
        "uac_warning": uac_warning,
        "assembly_identity": identity,
        "xxe_blocked": False,
    }


def _summarize_resources(entries: list[dict[str, Any]]) -> dict[str, Any]:
    by_type_map: dict[str, dict[str, Any]] = {}
    total_size = 0
    for r in entries:
        rtype = str(r.get("type") or "UNKNOWN")
        sz = int(r.get("size") or 0)
        ent = float(r.get("entropy") or 0.0)
        total_size += sz
        bucket = by_type_map.get(rtype)
        if bucket is None:
            by_type_map[rtype] = {
                "type": rtype,
                "count": 1,
                "total_size": sz,
                "max_entropy": ent,
            }
        else:
            bucket["count"] += 1
            bucket["total_size"] += sz
            if ent > bucket["max_entropy"]:
                bucket["max_entropy"] = ent

    by_type = sorted(by_type_map.values(), key=lambda b: (-int(b["total_size"]), str(b["type"])))
    return {
        "total_count": len(entries),
        "total_size_bytes": total_size,
        "by_type": by_type,
    }


class TriageAnalyzer:
    """Performs fast structural triage across PE, ELF, Mach-O, .NET, APK, archives, and scripts."""

    _CACHE_PROFILE = "v3_runtime_memdump"

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.config = config or get_config()

    def analyze(self, case: Case) -> Evidence:
        """Run structural triage, cache by SHA-256 (warm <=0.2s, cold <=3s), update `Case.target`, and persist `Evidence`."""
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        hashes: dict[str, Any] = {
            "md5": case.target.md5,
            "sha1": case.target.sha1,
            "sha256": case.target.sha256,
            "size_bytes": case.target.size_bytes,
        }
        if not hashes["sha256"]:
            hashes = dict(compute_hashes(target_path))

        quick_kind = detect_target_kind_quick(target_path)
        lief_cap = self.capabilities.get_engine("lief")
        pefile_cap = self.capabilities.get_engine("pefile")

        engine_name = "struct_fallback"
        engine_version: str | None = "pure-python"
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE
        limitations: list[str] = []

        # Determine engine & check SHA-256 cache BEFORE reading large files from disk (warm <= 0.05s)
        if quick_kind in (TargetKind.ANDROID_APK, TargetKind.ARCHIVE):
            engine_name = "zipfile_triage"
            engine_version = "stdlib"
        elif quick_kind == TargetKind.SCRIPT:
            engine_name = "script_triage"
            engine_version = "pure-python"
        elif lief_cap and lief_cap.available:
            engine_name = "lief"
            engine_version = lief_cap.version
        elif pefile_cap and pefile_cap.available and quick_kind in (TargetKind.NATIVE_PE, TargetKind.DOTNET):
            engine_name = "pefile"
            engine_version = pefile_cap.version
            fallback_used = True
            fallback_reason = "LIEF unavailable; degraded to pefile."
            completeness = CompletenessStatus.DEGRADED
        else:
            engine_name = "struct_fallback"
            fallback_used = quick_kind in (
                TargetKind.NATIVE_PE,
                TargetKind.DOTNET,
                TargetKind.NATIVE_ELF,
                TargetKind.NATIVE_MACHO,
            )
            if fallback_used:
                fallback_reason = "LIEF and pefile unavailable; using pure-Python struct header fallback."
                completeness = CompletenessStatus.DEGRADED

        cached = self.cache.get(
            sha256=str(hashes["sha256"]),
            tool_name="triage_binary",
            engine=engine_name,
            engine_version=engine_version,
            profile=self._CACHE_PROFILE,
        )

        if cached is not None:
            parsed = cached
            overall_entropy = float((parsed.get("headers") or {}).get("overall_entropy") or 0.0)
            if overall_entropy == 0.0 and int(hashes.get("size_bytes") or 0) > 0:
                overall_entropy = shannon_entropy(target_path.read_bytes())
        else:
            raw_bytes = target_path.read_bytes()
            overall_entropy = shannon_entropy(raw_bytes)
            parsed, used_eng, used_ver, fb, fb_reason, comp, lims = self._dispatch_parse(
                target_path=target_path,
                raw_bytes=raw_bytes,
                overall_entropy=overall_entropy,
                quick_kind=quick_kind,
                lief_available=bool(lief_cap and lief_cap.available),
                lief_version=lief_cap.version if lief_cap else None,
                pefile_available=bool(pefile_cap and pefile_cap.available),
                pefile_version=pefile_cap.version if pefile_cap else None,
            )
            engine_name = used_eng
            engine_version = used_ver
            fallback_used = fb
            fallback_reason = fb_reason
            completeness = comp
            limitations.extend(lims)
            parsed.setdefault("headers", {})["overall_entropy"] = overall_entropy
            # B3: Runtime language / bundler identification (Go, Rust, Nuitka, PyInstaller, Electron, AutoIt, .NET bundle, NSIS/Inno)
            if quick_kind in (TargetKind.NATIVE_PE, TargetKind.DOTNET, TargetKind.NATIVE_ELF, TargetKind.NATIVE_MACHO):
                rt_prof = detect_runtime_profile(
                    raw_bytes,
                    sections=list(parsed.get("sections") or []),
                    imports=list(parsed.get("imports") or []),
                    overlay=dict(parsed.get("overlay") or {}),
                    is_dotnet=bool((parsed.get("headers") or {}).get("is_dotnet", False)),
                )
                parsed["runtime_profile"] = rt_prof
                parsed["headers"]["runtime_language"] = rt_prof.get("primary")

            # B6: Unpacked PE memory dump detection & header realignment copy
            if raw_bytes.startswith(b"MZ"):
                extracted_dir = self.case_store.case_dir(case.case_id) / "extracted"
                md_info = detect_and_realign_pe_memory_dump(
                    raw_bytes,
                    dest_dir=extracted_dir,
                    stem=target_path.stem,
                )
                parsed["memory_dump"] = md_info
                if md_info.get("is_memory_dump"):
                    parsed["headers"]["is_memory_dump"] = True
                    limitations.append(
                        f"Detected PE memory dump layout ({md_info['sections_matched']} sections with raw==virtual); "
                        f"saved disk-aligned static copy to '{md_info['realigned_copy_path']}' and routed to `native_pe_elf`."
                    )

            self.cache.set(
                parsed,
                sha256=str(hashes["sha256"]),
                tool_name="triage_binary",
                engine=engine_name,
                engine_version=engine_version,
                profile=self._CACHE_PROFILE,
            )
            # Share PE forensics (imphash/resources/Rich/Authenticode/sections/imports) via SHA-256 cache
            if isinstance(parsed.get("pe_forensics"), dict):
                self.cache.set(
                    {
                        "imphash": parsed["pe_forensics"].get("imphash"),
                        "pe_forensics": parsed["pe_forensics"],
                        "headers": parsed.get("headers") or {},
                        "sections": parsed.get("sections") or [],
                        "imports": parsed.get("imports") or [],
                        "overlay": parsed.get("overlay") or {},
                        "overall_entropy": overall_entropy,
                    },
                    sha256=str(hashes["sha256"]),
                    tool_name="pe_forensics_shared",
                    engine="shared",
                    engine_version="1",
                    profile="v1",
                )

        elapsed_ms = int((time.monotonic() - t0) * 1000)

        headers: dict[str, Any] = dict(parsed.get("headers") or {})
        headers["overall_entropy"] = overall_entropy
        sections: list[dict[str, Any]] = list(parsed.get("sections") or [])
        imports: list[dict[str, Any]] = list(parsed.get("imports") or [])
        exports: list[dict[str, Any]] = list(parsed.get("exports") or [])
        mitigations: dict[str, Any] = dict(parsed.get("mitigations") or {})
        overlay: dict[str, Any] = dict(
            parsed.get("overlay")
            or {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"}
        )
        pe_forensics: dict[str, Any] | None = parsed.get("pe_forensics")
        resources: list[dict[str, Any]] | None = parsed.get("resources")
        runtime_profile: dict[str, Any] | None = parsed.get("runtime_profile")
        memory_dump_info: dict[str, Any] | None = parsed.get("memory_dump")

        if isinstance(pe_forensics, dict) and pe_forensics.get("imphash"):
            hashes["imphash"] = pe_forensics["imphash"]

        # Update Case target profile cleanly
        detected_kind_str = str(headers.get("target_kind") or quick_kind.value)
        try:
            case.target.target_kind = TargetKind(detected_kind_str)
        except ValueError:
            case.target.target_kind = quick_kind
        if headers.get("arch"):
            case.target.arch = str(headers["arch"])
        if isinstance(runtime_profile, dict) and runtime_profile.get("primary"):
            case.target.runtime_language = str(runtime_profile["primary"])
        if isinstance(memory_dump_info, dict) and memory_dump_info.get("is_memory_dump"):
            case.target.is_memory_dump = True
            case.target.is_packed_or_vm = False
            case.recommended_playbook = "native_pe_elf"
        if case.phase == CasePhase.INTAKE:
            case.phase = CasePhase.TRIAGE
        self.case_store.save_case(case)

        wx_sections = [s["name"] for s in sections if s.get("is_wx")]
        high_ent_sections = [
            {"name": s["name"], "entropy": s["entropy"]}
            for s in sections
            if float(s.get("entropy", 0.0)) >= 7.0
        ]

        facets: dict[str, Any] = {
            "headers": headers,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "mitigations": mitigations,
            "overlay": overlay,
            "hashes": hashes,
        }
        if isinstance(pe_forensics, dict):
            facets["pe_forensics"] = pe_forensics
            facets["manifest"] = dict(pe_forensics.get("manifest") or {})
            facets["version_info"] = dict(pe_forensics.get("version_info") or {})
            facets["authenticode"] = dict(pe_forensics.get("authenticode") or {})
            facets["tls_callbacks"] = list(pe_forensics.get("tls_callbacks") or [])
        if resources is not None:
            facets["resources"] = resources
        if parsed.get("archive_manifest") is not None:
            facets["archive_manifest"] = parsed["archive_manifest"]
        if parsed.get("security_alerts") is not None:
            facets["security_alerts"] = parsed["security_alerts"]
        if parsed.get("archive_iocs") is not None:
            facets["iocs"] = parsed["archive_iocs"]

        summary: dict[str, Any] = {
            "filename": case.target.filename,
            "size_bytes": hashes["size_bytes"],
            "sha256": hashes["sha256"],
            "md5": hashes["md5"],
            "target_kind": case.target.target_kind.value,
            "arch": headers.get("arch"),
            "bits": headers.get("bits"),
            "subsystem": headers.get("subsystem"),
            "entry_point": headers.get("entry_point"),
            "overall_entropy": overall_entropy,
            "sections_count": len(sections),
            "wx_sections": wx_sections,
            "high_entropy_sections": high_ent_sections,
            "imports_count": len(imports),
            "imported_libraries_count": len({imp.get("library", "") for imp in imports if imp.get("library")}),
            "exports_count": len(exports),
            "mitigations": mitigations,
            "overlay": overlay,
            "runtime_language": (runtime_profile or {}).get("primary"),
            "runtime_profile": runtime_profile,
            "is_memory_dump": bool((memory_dump_info or {}).get("is_memory_dump", False)),
            "memory_dump": memory_dump_info if (memory_dump_info or {}).get("is_memory_dump") else None,
            "cached": cached is not None,
        }
        if isinstance(pe_forensics, dict):
            ts_info = dict(pe_forensics.get("compile_timestamp") or {})
            manifest_info = dict(pe_forensics.get("manifest") or {})
            ver_info = dict(pe_forensics.get("version_info") or {})
            auth_info = dict(pe_forensics.get("authenticode") or {})
            rich_info = dict(pe_forensics.get("rich_header") or {})
            res_sum = dict(pe_forensics.get("resources_summary") or {})
            tls_list = list(pe_forensics.get("tls_callbacks") or [])

            summary["imphash"] = pe_forensics.get("imphash")
            summary["compile_timestamp"] = ts_info
            summary["forged_or_anomalous_timestamp"] = bool(ts_info.get("forged_or_anomalous_timestamp", False))
            summary["manifest"] = manifest_info
            summary["version_info"] = ver_info
            summary["authenticode"] = {
                "is_signed": bool(auth_info.get("is_signed", False)),
                "certificate_table_size": int(auth_info.get("certificate_table_size", 0)),
                "subject": auth_info.get("subject"),
                "issuer": auth_info.get("issuer"),
                "certificates_count": int(auth_info.get("certificates_count", 0)),
            }
            summary["tls_callbacks"] = tls_list
            summary["tls_callbacks_count"] = len(tls_list)
            summary["pdb_path"] = pe_forensics.get("pdb_path")
            summary["rich_header"] = {
                "present": bool(rich_info.get("present", False)),
                "entries_count": int(rich_info.get("entries_count", 0)),
            }
            summary["resources_summary"] = res_sum

        if case.target.target_kind == TargetKind.SCRIPT:
            summary["script_profile"] = {
                "language": headers.get("language"),
                "line_count": headers.get("line_count"),
                "max_line_length": headers.get("max_line_length"),
                "obfuscation_markers": headers.get("obfuscation_markers", []),
            }
        elif case.target.target_kind in (TargetKind.ANDROID_APK, TargetKind.ARCHIVE):
            summary["archive_profile"] = {
                "entry_count": headers.get("zip_entry_count"),
                "has_android_manifest": headers.get("has_android_manifest"),
                "dex_count": headers.get("dex_count"),
                "native_lib_count": headers.get("native_lib_count"),
                "package_subtype": headers.get("package_subtype"),
                "category_counts": headers.get("category_counts"),
                "zip_slip_count": headers.get("zip_slip_count", 0),
                "zip_bomb_count": headers.get("zip_bomb_count", 0),
                "manifest_alerts_count": headers.get("manifest_alerts_count", 0),
                "prompt_injection_count": headers.get("prompt_injection_count", 0),
                "ioc_count": headers.get("ioc_count", 0),
            }

        ev_id = self.evidence_store.generate_evidence_id("triage_binary", str(hashes["sha256"]), seed=engine_name)
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=str(hashes["sha256"]),
            completeness=completeness,
            provenance=Provenance(
                tool_name="triage_binary",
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

    def _dispatch_parse(
        self,
        *,
        target_path: Path,
        raw_bytes: bytes,
        overall_entropy: float,
        quick_kind: TargetKind,
        lief_available: bool,
        lief_version: str | None,
        pefile_available: bool,
        pefile_version: str | None,
    ) -> tuple[dict[str, Any], str, str | None, bool, str | None, CompletenessStatus, list[str]]:
        if quick_kind in (TargetKind.ANDROID_APK, TargetKind.ARCHIVE):
            return (
                self._parse_zip_container(target_path, quick_kind),
                "zipfile_triage",
                "stdlib",
                False,
                None,
                CompletenessStatus.COMPLETE,
                [],
            )

        if quick_kind == TargetKind.SCRIPT:
            return (
                self._parse_script(target_path, raw_bytes, overall_entropy),
                "script_triage",
                "pure-python",
                False,
                None,
                CompletenessStatus.COMPLETE,
                [],
            )

        limitations: list[str] = []
        lief_failure: str | None = None
        if lief_available:
            try:
                parsed = self._parse_with_lief(target_path, raw_bytes, quick_kind)
                if parsed is not None:
                    return parsed, "lief", lief_version, False, None, CompletenessStatus.COMPLETE, []
                lief_failure = "LIEF parsed the file but the format is not PE/ELF/Mach-O"
            except Exception as exc:
                lief_failure = f"{type(exc).__name__}: {str(exc)[:200]}"
            limitations.append(f"LIEF parsing failed ({lief_failure}); attempting fallback.")
        else:
            lief_failure = "LIEF engine not available in this environment"

        if pefile_available and raw_bytes.startswith(b"MZ"):
            try:
                parsed = self._parse_with_pefile(target_path, raw_bytes)
                return (
                    parsed,
                    "pefile",
                    pefile_version,
                    True,
                    f"LIEF failed ({lief_failure}); degraded to pefile.",
                    CompletenessStatus.DEGRADED,
                    limitations,
                )
            except Exception as exc:
                limitations.append(f"pefile parsing failed ({type(exc).__name__}: {exc}); falling back to struct parser.")

        parsed = self._parse_struct_fallback(raw_bytes, quick_kind)
        is_binary = quick_kind in (
            TargetKind.NATIVE_PE,
            TargetKind.DOTNET,
            TargetKind.NATIVE_ELF,
            TargetKind.NATIVE_MACHO,
        )
        return (
            parsed,
            "struct_fallback",
            "pure-python",
            is_binary,
            (f"Parsed with zero-dependency struct fallback (LIEF: {lief_failure})." if is_binary else None),
            CompletenessStatus.DEGRADED if is_binary else CompletenessStatus.PARTIAL,
            limitations,
        )

    def _parse_with_lief(self, target_path: Path, raw_bytes: bytes, quick_kind: TargetKind) -> dict[str, Any] | None:
        import lief

        lief.logging.disable()
        # Block 13 (A2): never hand the path to LIEF (ANSI fopen on Windows silently returns None for `ç`).
        binary = lief_parse_bytes(raw_bytes, label=target_path.name)

        if isinstance(binary, lief.PE.Binary):
            return self._extract_lief_pe(binary, raw_bytes)
        if isinstance(binary, lief.ELF.Binary):
            return self._extract_lief_elf(binary, raw_bytes)
        if isinstance(binary, lief.MachO.Binary):
            return self._extract_lief_macho(binary, raw_bytes)
        return None

    def _extract_lief_pe(self, pe: Any, raw_bytes: bytes) -> dict[str, Any]:
        import lief

        opt = pe.optional_header
        hdr = pe.header
        machine_str = str(hdr.machine).split(".")[-1]
        is_64 = "64" in machine_str or str(opt.magic).endswith("PE32_PLUS")
        arch = (
            "x86_64"
            if "AMD64" in machine_str
            else ("arm64" if "ARM64" in machine_str else ("x86" if "I386" in machine_str else machine_str.lower()))
        )

        has_clr = False
        try:
            clr_dir = pe.data_directory(lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER)
            has_clr = bool(clr_dir and clr_dir.rva > 0 and clr_dir.size > 0)
        except Exception:
            has_clr = bool(getattr(pe, "has_clr_runtime_header", False))

        target_kind = TargetKind.DOTNET if has_clr else TargetKind.NATIVE_PE
        image_base = int(getattr(opt, "imagebase", 0))
        entry_rva = int(getattr(opt, "addressof_entrypoint", 0))
        entry_va = image_base + entry_rva

        # Authenticode / Certificate Table (`IMAGE_DIRECTORY_ENTRY_SECURITY`)
        cert_table_offset = 0
        cert_table_size = 0
        try:
            sec_dir = pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)
            if sec_dir is not None:
                cert_table_offset = int(getattr(sec_dir, "rva", 0))
                cert_table_size = int(getattr(sec_dir, "size", 0))
        except Exception:
            pass

        sigs = list(getattr(pe, "signatures", []) or [])
        certs_extracted: list[dict[str, Any]] = []
        for sig in sigs[:8]:
            for cert in list(getattr(sig, "certificates", []) or [])[:12]:
                serial_raw = getattr(cert, "serial_number", b"")
                serial_hex = bytes(serial_raw).hex() if isinstance(serial_raw, (bytes, bytearray)) else str(serial_raw)
                certs_extracted.append(
                    {
                        "subject": str(getattr(cert, "subject", "") or "").strip(),
                        "issuer": str(getattr(cert, "issuer", "") or "").strip(),
                        "serial_number": serial_hex,
                    }
                )
        is_signed = bool(cert_table_size > 0 or sigs or getattr(pe, "has_signatures", False))
        verification_status: str | None = None
        if is_signed and hasattr(pe, "verify_signature"):
            try:
                verification_status = str(pe.verify_signature()).split(".")[-1]
            except Exception:
                verification_status = None

        authenticode = {
            "is_signed": is_signed,
            "certificate_table_offset": cert_table_offset,
            "certificate_table_size": cert_table_size,
            "certificates_count": len(certs_extracted),
            "subject": certs_extracted[0]["subject"] if certs_extracted else None,
            "issuer": certs_extracted[0]["issuer"] if certs_extracted else None,
            "verification_status": verification_status,
            "certificates": certs_extracted,
        }

        dll_chars = int(getattr(opt, "dll_characteristics", 0))
        mitigations = {
            "aslr": bool(dll_chars & 0x0040),
            "high_entropy_va": bool(dll_chars & 0x0020),
            "dep_nx": bool(dll_chars & 0x0100),
            "no_seh": bool(dll_chars & 0x0400),
            "cfg": bool(dll_chars & 0x4000),
            "authenticode_present": is_signed,
        }

        sections: list[dict[str, Any]] = []
        max_raw_end = 0
        for sec in pe.sections:
            raw_off = int(getattr(sec, "offset", getattr(sec, "pointerto_raw_data", 0)))
            raw_sz = int(getattr(sec, "size", getattr(sec, "sizeof_raw_data", 0)))
            vsize = int(getattr(sec, "virtual_size", 0))
            vaddr = image_base + int(getattr(sec, "virtual_address", 0))
            chars = int(getattr(sec, "characteristics", 0))
            r = bool(chars & 0x40000000)
            w = bool(chars & 0x80000000)
            x = bool(chars & 0x20000000)
            perm = f"{'r' if r else '-'}{'w' if w else '-'}{'x' if x else '-'}"
            # Use LIEF's C++ section entropy (~15 ms on 17 MB vs seconds in Python)
            if raw_sz > 0 and raw_off < len(raw_bytes):
                try:
                    ent = round(float(sec.entropy), 4)
                except Exception:
                    ent = shannon_entropy(raw_bytes[raw_off : raw_off + raw_sz])
            else:
                ent = 0.0
            anomalies: list[str] = []
            if w and x:
                anomalies.append("writable_and_executable")
            if raw_sz == 0 and vsize > 0:
                anomalies.append("zero_raw_size")
            if ent >= 7.2:
                anomalies.append("high_entropy")
            if raw_off + raw_sz > max_raw_end:
                max_raw_end = raw_off + raw_sz
            sections.append(
                {
                    "name": str(sec.name).rstrip("\x00"),
                    "virtual_address": hex(vaddr),
                    "virtual_size": vsize,
                    "raw_offset": hex(raw_off),
                    "raw_size": raw_sz,
                    "entropy": ent,
                    "permissions": perm,
                    "is_wx": bool(w and x),
                    "anomalies": anomalies,
                }
            )

        imports: list[dict[str, Any]] = []
        for imp in pe.imports:
            lib = str(imp.name)
            for entry in imp.entries:
                fn_name = str(entry.name) if entry.name else f"ordinal_{entry.ordinal}"
                imports.append({"library": lib, "function": fn_name})

        exports: list[dict[str, Any]] = []
        if getattr(pe, "has_exports", False):
            exp_obj = pe.get_export()
            if exp_obj is not None:
                for entry in exp_obj.entries:
                    exports.append(
                        {
                            "name": str(entry.name or ""),
                            "ordinal": int(entry.ordinal),
                            "address": hex(image_base + int(entry.address)),
                        }
                    )

        # Imphash (pefile-compatible MD5 over normalized import table)
        imphash: str | None = None
        if imports:
            try:
                imphash = str(lief.PE.get_imphash(pe, lief.PE.IMPHASH_MODE.PEFILE)).lower() or None
            except Exception:
                imphash = None

        # TLS Callbacks (`IMAGE_DIRECTORY_ENTRY_TLS`)
        tls_callbacks: list[str] = []
        if getattr(pe, "has_tls", False) and getattr(pe, "tls", None) is not None:
            try:
                for cb_addr in list(getattr(pe.tls, "callbacks", []) or [])[:64]:
                    val = int(cb_addr)
                    if val > 0:
                        tls_callbacks.append(hex(val))
            except Exception:
                pass

        # Debug Directory / PDB Path & Repro Flag
        debug_entries: list[dict[str, Any]] = []
        pdb_path: str | None = None
        has_repro_debug = False
        if getattr(pe, "has_debug", False):
            for dbg in list(getattr(pe, "debug", []) or [])[:16]:
                dtype = type(dbg).__name__
                dbg_enum = str(getattr(dbg, "type", dtype)).split(".")[-1]
                if "REPRO" in dbg_enum.upper() or dtype.lower() == "repro":
                    has_repro_debug = True
                fname = getattr(dbg, "filename", None)
                fname_str = str(fname).rstrip("\x00").strip() if fname else None
                if fname_str and pdb_path is None:
                    pdb_path = fname_str
                debug_entries.append(
                    {
                        "type": dbg_enum,
                        "timestamp": int(getattr(dbg, "timestamp", 0)),
                        "pdb_path": fname_str,
                    }
                )

        # Compile Timestamp (`TimeDateStamp`)
        raw_ts = int(getattr(hdr, "time_date_stamps", 0))
        ts_info = analyze_pe_timestamp(raw_ts, has_repro_debug=has_repro_debug)

        # Rich Header
        rich_entries: list[dict[str, int]] = []
        rich_key: str | None = None
        has_rich = bool(getattr(pe, "has_rich_header", False) and getattr(pe, "rich_header", None) is not None)
        if has_rich:
            try:
                rh = pe.rich_header
                rich_key = hex(int(getattr(rh, "key", 0)))
                for rentry in list(getattr(rh, "entries", []) or [])[:64]:
                    rich_entries.append(
                        {
                            "id": int(getattr(rentry, "id", 0)),
                            "build_id": int(getattr(rentry, "build_id", 0)),
                            "count": int(getattr(rentry, "count", 0)),
                        }
                    )
            except Exception:
                pass
        rich_header = {
            "present": bool(rich_entries or has_rich),
            "key": rich_key,
            "entries_count": len(rich_entries),
            "entries": rich_entries,
        }

        # Resources (`RT_MANIFEST`, `VS_VERSION_INFO`, `RT_RCDATA`, `RT_ICON`, etc.)
        manifest_raw: str | bytes | None = None
        version_fields: dict[str, str] = {}
        resources_list: list[dict[str, Any]] = []

        if getattr(pe, "has_resources", False):
            try:
                rm = pe.resources_manager
                if getattr(rm, "has_manifest", False):
                    manifest_raw = rm.manifest
                if getattr(rm, "has_version", False):
                    for ver_obj in list(getattr(rm, "version", []) or [])[:4]:
                        sfi = getattr(ver_obj, "string_file_info", None)
                        if sfi is not None:
                            for lang_table in list(getattr(sfi, "children", []) or []):
                                for kv in list(getattr(lang_table, "entries", []) or []):
                                    k = str(getattr(kv, "key", "") or "").strip()
                                    v = str(getattr(kv, "value", "") or "").rstrip("\x00").strip()
                                    if k and v and k not in version_fields:
                                        version_fields[k] = v
            except Exception:
                pass

            try:
                resources_list = self._walk_lief_resources(pe.resources)
            except Exception:
                resources_list = []

        if not manifest_raw and (b"assembly" in raw_bytes or b"ASSEMBLY" in raw_bytes):
            m_raw = _RAW_MANIFEST_RE.search(raw_bytes)
            if m_raw:
                manifest_raw = m_raw.group(0)

        manifest_info = parse_windows_manifest_safe(manifest_raw)
        version_info: dict[str, Any] = {"present": bool(version_fields)}
        for k in _VERSION_INFO_KEYS:
            if k in version_fields:
                version_info[k] = version_fields[k]
        for extra_k, extra_v in version_fields.items():
            if extra_k not in version_info and len(version_info) < 20:
                version_info[extra_k] = extra_v

        resources_summary = _summarize_resources(resources_list)

        overlay_size = max(0, len(raw_bytes) - max_raw_end) if max_raw_end > 0 else 0
        overlay_bytes = raw_bytes[max_raw_end:] if overlay_size > 0 else b""
        overlay = {
            "has_overlay": overlay_size > 0,
            "offset": max_raw_end if overlay_size > 0 else 0,
            "size": overlay_size,
            "ratio": round(overlay_size / max(1, len(raw_bytes)), 4),
            "entropy": shannon_entropy(overlay_bytes) if overlay_size > 0 else 0.0,
            "magic_hint": _identify_overlay_magic(overlay_bytes) if overlay_size > 0 else "none",
        }

        headers = {
            "format": "PE32+" if is_64 else "PE32",
            "target_kind": target_kind.value,
            "arch": arch,
            "bits": 64 if is_64 else 32,
            "endian": "little",
            "image_base": hex(image_base),
            "entry_point": hex(entry_va),
            "entry_point_rva": hex(entry_rva),
            "subsystem": str(getattr(opt, "subsystem", "")).split(".")[-1],
            "timestamp": raw_ts,
            "timestamp_utc": ts_info["utc"],
            "forged_or_anomalous_timestamp": ts_info["forged_or_anomalous_timestamp"],
            "timestamp_anomaly_reason": ts_info["anomaly_reason"],
            "imphash": imphash,
            "pdb_path": pdb_path,
            "uac_execution_level": manifest_info["requested_execution_level"],
            "requires_uac_elevation": manifest_info["requires_uac_elevation"],
            "tls_callbacks": tls_callbacks,
            "is_dotnet": has_clr,
            "is_dll": bool(int(getattr(hdr, "characteristics", 0)) & 0x2000),
            "is_signed": is_signed,
        }
        pe_forensics = {
            "imphash": imphash,
            "compile_timestamp": ts_info,
            "manifest": manifest_info,
            "version_info": version_info,
            "authenticode": authenticode,
            "tls_callbacks": tls_callbacks,
            "pdb_path": pdb_path,
            "debug_entries": debug_entries,
            "rich_header": rich_header,
            "resources_summary": resources_summary,
        }
        return {
            "headers": headers,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "mitigations": mitigations,
            "overlay": overlay,
            "pe_forensics": pe_forensics,
            "resources": resources_list,
        }

    @staticmethod
    def _walk_lief_resources(root_node: Any) -> list[dict[str, Any]]:
        """Traverse the 3-level PE Resource Tree (Type -> Name/ID -> Language -> Data) safely."""
        out: list[dict[str, Any]] = []
        if root_node is None:
            return out

        def _node_label(node: Any, *, is_type_level: bool = False) -> str:
            if getattr(node, "has_name", False) and getattr(node, "name", ""):
                clean_name = str(node.name).rstrip("\x00")
                return f"CUSTOM:{clean_name}" if is_type_level else clean_name
            raw_id = int(getattr(node, "id", 0)) & 0xFFFF
            if is_type_level:
                return _PE_RESOURCE_TYPE_NAMES.get(raw_id, f"RT_{raw_id}")
            return str(raw_id)

        for type_node in list(getattr(root_node, "childs", []) or [])[:64]:
            type_label = _node_label(type_node, is_type_level=True)
            for name_node in list(getattr(type_node, "childs", []) or [])[:256]:
                res_name = _node_label(name_node, is_type_level=False)
                leaf_candidates = (
                    [name_node]
                    if getattr(name_node, "is_data", False)
                    else list(getattr(name_node, "childs", []) or [])[:16]
                )
                for leaf in leaf_candidates:
                    if not getattr(leaf, "is_data", False):
                        continue
                    content = bytes(getattr(leaf, "content", b"") or b"")
                    out.append(
                        {
                            "type": type_label,
                            "name": res_name,
                            "language_id": int(getattr(leaf, "id", 0)) & 0xFFFF,
                            "offset": hex(int(getattr(leaf, "offset", 0))),
                            "size": len(content),
                            "entropy": shannon_entropy(content),
                            "magic_hint": _identify_overlay_magic(content[:64]) if content else "empty",
                        }
                    )
                    if len(out) >= 300:
                        return out
        return out

    def _extract_lief_elf(self, elf: Any, raw_bytes: bytes) -> dict[str, Any]:
        hdr = elf.header
        machine = str(getattr(hdr, "machine_type", "")).split(".")[-1].lower()
        is_64 = "64" in str(getattr(hdr, "identity_class", ""))
        sections: list[dict[str, Any]] = []
        max_raw_end = 0
        for sec in elf.sections:
            raw_off = int(getattr(sec, "file_offset", 0))
            raw_sz = int(getattr(sec, "size", 0))
            flags = int(getattr(sec, "flags", 0))
            w = bool(flags & 0x1)
            x = bool(flags & 0x4)
            sec_bytes = raw_bytes[raw_off : raw_off + raw_sz] if raw_sz > 0 and raw_off < len(raw_bytes) else b""
            ent = shannon_entropy(sec_bytes)
            if raw_off + raw_sz > max_raw_end:
                max_raw_end = raw_off + raw_sz
            sections.append(
                {
                    "name": str(sec.name),
                    "virtual_address": hex(int(getattr(sec, "virtual_address", 0))),
                    "virtual_size": raw_sz,
                    "raw_offset": hex(raw_off),
                    "raw_size": raw_sz,
                    "entropy": ent,
                    "permissions": f"r{'w' if w else '-'}{'x' if x else '-'}",
                    "is_wx": bool(w and x),
                    "anomalies": (["writable_and_executable"] if (w and x) else [])
                    + (["high_entropy"] if ent >= 7.2 else []),
                }
            )
        imports = [{"library": "", "function": str(sym.name)} for sym in elf.imported_symbols if sym.name]
        exports = [
            {"name": str(sym.name), "ordinal": 0, "address": hex(int(sym.value))}
            for sym in elf.exported_symbols
            if sym.name
        ]
        mitigations = {
            "dep_nx": bool(getattr(elf, "has_nx", False)),
            "pie": bool(getattr(elf, "is_pie", False)),
            "canary": any("__stack_chk_fail" in i["function"] for i in imports),
            "relro": str(getattr(elf, "relro", "")).split(".")[-1] if hasattr(elf, "relro") else "unknown",
        }
        headers = {
            "format": "ELF64" if is_64 else "ELF32",
            "target_kind": TargetKind.NATIVE_ELF.value,
            "arch": machine,
            "bits": 64 if is_64 else 32,
            "endian": "little" if "LSB" in str(getattr(hdr, "identity_data", "LSB")) else "big",
            "entry_point": hex(int(getattr(hdr, "entrypoint", 0))),
            "subsystem": str(getattr(hdr, "file_type", "")).split(".")[-1],
            "interpreter": str(getattr(elf, "interpreter", "") or ""),
        }
        overlay = {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"}
        return {
            "headers": headers,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "mitigations": mitigations,
            "overlay": overlay,
        }

    def _extract_lief_macho(self, macho: Any, raw_bytes: bytes) -> dict[str, Any]:
        hdr = macho.header
        cpu = str(getattr(hdr, "cpu_type", "")).split(".")[-1].lower()
        is_64 = "64" in cpu
        sections = [
            {
                "name": f"{sec.segment_name}.{sec.name}",
                "virtual_address": hex(int(sec.virtual_address)),
                "virtual_size": int(sec.size),
                "raw_offset": hex(int(sec.offset)),
                "raw_size": int(sec.size),
                "entropy": round(float(sec.entropy), 4),
                "permissions": "r--",
                "is_wx": False,
                "anomalies": ["high_entropy"] if float(sec.entropy) >= 7.2 else [],
            }
            for sec in macho.sections
        ]
        imports = [{"library": "", "function": str(sym.name)} for sym in macho.imported_symbols if sym.name]
        exports = [
            {"name": str(sym.name), "ordinal": 0, "address": hex(int(sym.value))}
            for sym in macho.exported_symbols
            if sym.name
        ]
        headers = {
            "format": "Mach-O 64" if is_64 else "Mach-O 32",
            "target_kind": TargetKind.NATIVE_MACHO.value,
            "arch": cpu,
            "bits": 64 if is_64 else 32,
            "endian": "little",
            "entry_point": hex(int(getattr(macho, "entrypoint", 0))),
            "subsystem": str(getattr(hdr, "file_type", "")).split(".")[-1],
        }
        mitigations = {"pie": bool(getattr(macho, "is_pie", False)), "dep_nx": bool(getattr(macho, "has_nx", False))}
        overlay = {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"}
        return {
            "headers": headers,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "mitigations": mitigations,
            "overlay": overlay,
        }

    def _parse_with_pefile(self, target_path: Path, raw_bytes: bytes) -> dict[str, Any]:
        import pefile

        pe = pefile.PE(data=raw_bytes, fast_load=False)
        try:
            opt = pe.OPTIONAL_HEADER
            fh = pe.FILE_HEADER
            is_64 = opt.Magic == 0x20B
            image_base = int(opt.ImageBase)
            entry_rva = int(opt.AddressOfEntryPoint)
            dll_chars = int(opt.DllCharacteristics)
            clr_dir = opt.DATA_DIRECTORY[14] if len(opt.DATA_DIRECTORY) > 14 else None
            has_clr = bool(clr_dir and clr_dir.VirtualAddress > 0 and clr_dir.Size > 0)

            sections: list[dict[str, Any]] = []
            for sec in pe.sections:
                name = sec.Name.decode("utf-8", errors="replace").rstrip("\x00")
                chars = int(sec.Characteristics)
                r, w, x = bool(chars & 0x40000000), bool(chars & 0x80000000), bool(chars & 0x20000000)
                ent = round(float(sec.get_entropy()), 4)
                anomalies = []
                if w and x:
                    anomalies.append("writable_and_executable")
                if sec.SizeOfRawData == 0 and sec.Misc_VirtualSize > 0:
                    anomalies.append("zero_raw_size")
                if ent >= 7.2:
                    anomalies.append("high_entropy")
                sections.append(
                    {
                        "name": name,
                        "virtual_address": hex(image_base + int(sec.VirtualAddress)),
                        "virtual_size": int(sec.Misc_VirtualSize),
                        "raw_offset": hex(int(sec.PointerToRawData)),
                        "raw_size": int(sec.SizeOfRawData),
                        "entropy": ent,
                        "permissions": f"{'r' if r else '-'}{'w' if w else '-'}{'x' if x else '-'}",
                        "is_wx": bool(w and x),
                        "anomalies": anomalies,
                    }
                )

            imports: list[dict[str, Any]] = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    lib = entry.dll.decode("utf-8", errors="replace")
                    for imp in entry.imports:
                        fn = imp.name.decode("utf-8", errors="replace") if imp.name else f"ordinal_{imp.ordinal}"
                        imports.append({"library": lib, "function": fn})

            exports: list[dict[str, Any]] = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    exports.append(
                        {
                            "name": sym.name.decode("utf-8", errors="replace") if sym.name else "",
                            "ordinal": int(sym.ordinal),
                            "address": hex(image_base + int(sym.address)),
                        }
                    )

            imphash: str | None = None
            try:
                imphash = pe.get_imphash() or None
            except Exception:
                imphash = None

            # Authenticode (`DATA_DIRECTORY[4]`)
            sec_dd = opt.DATA_DIRECTORY[4] if len(opt.DATA_DIRECTORY) > 4 else None
            cert_off = int(sec_dd.VirtualAddress) if sec_dd else 0
            cert_sz = int(sec_dd.Size) if sec_dd else 0
            is_signed = bool(cert_off > 0 and cert_sz > 0)
            authenticode = {
                "is_signed": is_signed,
                "certificate_table_offset": cert_off,
                "certificate_table_size": cert_sz,
                "certificates_count": 1 if is_signed else 0,
                "subject": None,
                "issuer": None,
                "verification_status": None,
                "certificates": [],
            }

            # TLS Callbacks
            tls_callbacks: list[str] = []
            if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS is not None:
                try:
                    cb_va = int(pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks)
                    if cb_va > image_base:
                        cb_rva = cb_va - image_base
                        ptr_size = 8 if is_64 else 4
                        ptr_fmt = "<Q" if is_64 else "<I"
                        for idx in range(64):
                            raw_ptr = pe.get_data(cb_rva + idx * ptr_size, ptr_size)
                            if len(raw_ptr) < ptr_size:
                                break
                            fn_va = struct.unpack(ptr_fmt, raw_ptr)[0]
                            if fn_va == 0:
                                break
                            tls_callbacks.append(hex(fn_va))
                except Exception:
                    pass

            # Debug / PDB & Repro
            debug_entries: list[dict[str, Any]] = []
            pdb_path: str | None = None
            has_repro = False
            if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
                for dbg in pe.DIRECTORY_ENTRY_DEBUG[:16]:
                    dtype_num = int(dbg.struct.Type)
                    if dtype_num == 16:  # IMAGE_DEBUG_TYPE_REPRO
                        has_repro = True
                    p_str: str | None = None
                    if getattr(dbg, "entry", None) is not None and hasattr(dbg.entry, "PdbFileName"):
                        raw_pdb = dbg.entry.PdbFileName
                        if isinstance(raw_pdb, bytes):
                            p_str = raw_pdb.decode("utf-8", errors="replace").rstrip("\x00").strip()
                            if p_str and pdb_path is None:
                                pdb_path = p_str
                    debug_entries.append({"type": str(dtype_num), "timestamp": int(dbg.struct.TimeDateStamp), "pdb_path": p_str})

            raw_ts = int(fh.TimeDateStamp)
            ts_info = analyze_pe_timestamp(raw_ts, has_repro_debug=has_repro)

            # Rich Header
            rich_entries: list[dict[str, int]] = []
            if getattr(pe, "RICH_HEADER", None) is not None:
                vals = list(getattr(pe.RICH_HEADER, "values", []) or [])
                for i in range(0, len(vals) - 1, 2):
                    comp_id = int(vals[i])
                    cnt = int(vals[i + 1])
                    rich_entries.append({"id": (comp_id >> 16) & 0xFFFF, "build_id": comp_id & 0xFFFF, "count": cnt})
            rich_header = {
                "present": bool(rich_entries),
                "key": None,
                "entries_count": len(rich_entries),
                "entries": rich_entries,
            }

            # Version Info
            version_fields: dict[str, str] = {}
            for fl in getattr(pe, "FileInfo", []) or []:
                for fi in fl:
                    for st in getattr(fi, "StringTable", []) or []:
                        for k_b, v_b in st.entries.items():
                            k_s = k_b.decode("utf-8", errors="replace").strip() if isinstance(k_b, bytes) else str(k_b)
                            v_s = v_b.decode("utf-8", errors="replace").rstrip("\x00").strip() if isinstance(v_b, bytes) else str(v_b)
                            if k_s and v_s and k_s not in version_fields:
                                version_fields[k_s] = v_s
            version_info: dict[str, Any] = {"present": bool(version_fields)}
            for k in _VERSION_INFO_KEYS:
                if k in version_fields:
                    version_info[k] = version_fields[k]

            # Resources & Manifest
            resources_list: list[dict[str, Any]] = []
            manifest_raw: bytes | None = None
            if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                for r_type in pe.DIRECTORY_ENTRY_RESOURCE.entries[:64]:
                    if r_type.name is not None:
                        t_label = f"CUSTOM:{r_type.name}"
                    else:
                        t_label = _PE_RESOURCE_TYPE_NAMES.get(int(r_type.struct.Id), f"RT_{int(r_type.struct.Id)}")
                    if not hasattr(r_type, "directory"):
                        continue
                    for r_name in r_type.directory.entries[:256]:
                        n_label = str(r_name.name) if r_name.name is not None else str(r_name.struct.Id)
                        if not hasattr(r_name, "directory"):
                            continue
                        for r_lang in r_name.directory.entries[:16]:
                            if not hasattr(r_lang, "data"):
                                continue
                            data_rva = int(r_lang.data.struct.OffsetToData)
                            data_sz = int(r_lang.data.struct.Size)
                            blob = pe.get_data(data_rva, min(data_sz, 4 * 1024 * 1024)) if data_sz > 0 else b""
                            if t_label == "RT_MANIFEST" and manifest_raw is None and blob:
                                manifest_raw = blob
                            resources_list.append(
                                {
                                    "type": t_label,
                                    "name": n_label,
                                    "language_id": int(r_lang.struct.Id),
                                    "offset": hex(data_rva),
                                    "size": data_sz,
                                    "entropy": shannon_entropy(blob),
                                    "magic_hint": _identify_overlay_magic(blob[:64]) if blob else "empty",
                                }
                            )
            if manifest_raw is None:
                m_raw = _RAW_MANIFEST_RE.search(raw_bytes)
                if m_raw:
                    manifest_raw = m_raw.group(0)
            manifest_info = parse_windows_manifest_safe(manifest_raw)
            resources_summary = _summarize_resources(resources_list)

            ov_offset = pe.get_overlay_data_start_offset() or 0
            ov_bytes = raw_bytes[ov_offset:] if ov_offset and ov_offset < len(raw_bytes) else b""
            overlay = {
                "has_overlay": bool(ov_bytes),
                "offset": ov_offset if ov_bytes else 0,
                "size": len(ov_bytes),
                "ratio": round(len(ov_bytes) / max(1, len(raw_bytes)), 4),
                "entropy": shannon_entropy(ov_bytes) if ov_bytes else 0.0,
                "magic_hint": _identify_overlay_magic(ov_bytes) if ov_bytes else "none",
            }
            mitigations = {
                "aslr": bool(dll_chars & 0x0040),
                "high_entropy_va": bool(dll_chars & 0x0020),
                "dep_nx": bool(dll_chars & 0x0100),
                "no_seh": bool(dll_chars & 0x0400),
                "cfg": bool(dll_chars & 0x4000),
                "authenticode_present": is_signed,
            }
            headers = {
                "format": "PE32+" if is_64 else "PE32",
                "target_kind": TargetKind.DOTNET.value if has_clr else TargetKind.NATIVE_PE.value,
                "arch": "x86_64" if is_64 else "x86",
                "bits": 64 if is_64 else 32,
                "endian": "little",
                "image_base": hex(image_base),
                "entry_point": hex(image_base + entry_rva),
                "entry_point_rva": hex(entry_rva),
                "subsystem": str(opt.Subsystem),
                "timestamp": raw_ts,
                "timestamp_utc": ts_info["utc"],
                "forged_or_anomalous_timestamp": ts_info["forged_or_anomalous_timestamp"],
                "timestamp_anomaly_reason": ts_info["anomaly_reason"],
                "imphash": imphash,
                "pdb_path": pdb_path,
                "uac_execution_level": manifest_info["requested_execution_level"],
                "requires_uac_elevation": manifest_info["requires_uac_elevation"],
                "tls_callbacks": tls_callbacks,
                "is_dotnet": has_clr,
                "is_dll": bool(fh.Characteristics & 0x2000),
                "is_signed": is_signed,
            }
            pe_forensics = {
                "imphash": imphash,
                "compile_timestamp": ts_info,
                "manifest": manifest_info,
                "version_info": version_info,
                "authenticode": authenticode,
                "tls_callbacks": tls_callbacks,
                "pdb_path": pdb_path,
                "debug_entries": debug_entries,
                "rich_header": rich_header,
                "resources_summary": resources_summary,
            }
            return {
                "headers": headers,
                "sections": sections,
                "imports": imports,
                "exports": exports,
                "mitigations": mitigations,
                "overlay": overlay,
                "pe_forensics": pe_forensics,
                "resources": resources_list,
            }
        finally:
            pe.close()

    def _parse_struct_fallback(self, raw_bytes: bytes, quick_kind: TargetKind) -> dict[str, Any]:
        headers: dict[str, Any] = {
            "format": quick_kind.value,
            "target_kind": quick_kind.value,
            "arch": None,
            "bits": None,
            "endian": "little",
            "leading_bytes_hex": raw_bytes[:16].hex(),
        }
        sections: list[dict[str, Any]] = []
        pe_forensics: dict[str, Any] | None = None
        if raw_bytes.startswith(b"MZ") and len(raw_bytes) >= 0x40:
            e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
            if e_lfanew + 24 <= len(raw_bytes) and raw_bytes[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                machine, num_sections, timestamp, _, _, opt_size, _ = struct.unpack_from(
                    "<HHIIIHH", raw_bytes, e_lfanew + 4
                )
                ts_info = analyze_pe_timestamp(timestamp)
                m_raw = _RAW_MANIFEST_RE.search(raw_bytes)
                manifest_info = parse_windows_manifest_safe(m_raw.group(0) if m_raw else None)
                headers["format"] = "PE32+" if machine == 0x8664 else "PE32"
                headers["arch"] = "x86_64" if machine == 0x8664 else ("x86" if machine == 0x014C else hex(machine))
                headers["bits"] = 64 if machine == 0x8664 else 32
                headers["timestamp"] = timestamp
                headers["timestamp_utc"] = ts_info["utc"]
                headers["forged_or_anomalous_timestamp"] = ts_info["forged_or_anomalous_timestamp"]
                pe_forensics = {
                    "imphash": None,
                    "compile_timestamp": ts_info,
                    "manifest": manifest_info,
                    "version_info": {"present": False},
                    "authenticode": {
                        "is_signed": False,
                        "certificate_table_offset": 0,
                        "certificate_table_size": 0,
                        "certificates_count": 0,
                        "subject": None,
                        "issuer": None,
                        "verification_status": None,
                        "certificates": [],
                    },
                    "tls_callbacks": [],
                    "pdb_path": None,
                    "debug_entries": [],
                    "rich_header": {"present": False, "key": None, "entries_count": 0, "entries": []},
                    "resources_summary": {"total_count": 0, "total_size_bytes": 0, "by_type": []},
                }
                sec_start = e_lfanew + 24 + opt_size
                for i in range(min(num_sections, 64)):
                    off = sec_start + i * 40
                    if off + 40 > len(raw_bytes):
                        break
                    sname = raw_bytes[off : off + 8].decode("ascii", errors="replace").rstrip("\x00")
                    vsize, vaddr, raw_sz, raw_off = struct.unpack_from("<IIII", raw_bytes, off + 8)
                    chars = struct.unpack_from("<I", raw_bytes, off + 36)[0]
                    w, x = bool(chars & 0x80000000), bool(chars & 0x20000000)
                    sec_data = raw_bytes[raw_off : raw_off + raw_sz] if raw_sz > 0 and raw_off < len(raw_bytes) else b""
                    ent = shannon_entropy(sec_data)
                    sections.append(
                        {
                            "name": sname,
                            "virtual_address": hex(vaddr),
                            "virtual_size": vsize,
                            "raw_offset": hex(raw_off),
                            "raw_size": raw_sz,
                            "entropy": ent,
                            "permissions": f"r{'w' if w else '-'}{'x' if x else '-'}",
                            "is_wx": bool(w and x),
                            "anomalies": (["writable_and_executable"] if (w and x) else [])
                            + (["high_entropy"] if ent >= 7.2 else []),
                        }
                    )
        result: dict[str, Any] = {
            "headers": headers,
            "sections": sections,
            "imports": [],
            "exports": [],
            "mitigations": {},
            "overlay": {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"},
        }
        if pe_forensics is not None:
            result["pe_forensics"] = pe_forensics
            result["resources"] = []
        return result

    def _parse_zip_container(self, target_path: Path, quick_kind: TargetKind) -> dict[str, Any]:
        from reatlas.analyzers.archive_analyzer import ArchiveAnalyzer, open_safe_zip

        entries: list[dict[str, Any]] = []
        has_manifest = False
        dex_files: list[str] = []
        native_libs: list[str] = []
        container_fmt = "zip"
        with open_safe_zip(target_path) as (zf, container_fmt):
            for info in zf.infolist()[:5000]:
                if info.filename == "AndroidManifest.xml":
                    has_manifest = True
                if info.filename.endswith(".dex"):
                    dex_files.append(info.filename)
                if info.filename.startswith("lib/") and info.filename.endswith(".so"):
                    native_libs.append(info.filename)
                entries.append(
                    {
                        "name": info.filename,
                        "raw_size": info.compress_size,
                        "virtual_size": info.file_size,
                        "entropy": 0.0,
                        "permissions": "---",
                        "is_wx": False,
                        "anomalies": [],
                    }
                )
        is_apk = bool(has_manifest or dex_files)
        if is_apk:
            headers = {
                "format": "APK",
                "target_kind": TargetKind.ANDROID_APK.value,
                "arch": "dalvik",
                "zip_entry_count": len(entries),
                "has_android_manifest": has_manifest,
                "dex_count": len(dex_files),
                "dex_files": dex_files[:20],
                "native_lib_count": len(native_libs),
                "native_libs": native_libs[:50],
                "package_subtype": "android_apk",
            }
            return {
                "headers": headers,
                "sections": entries[:200],
                "imports": [],
                "exports": [],
                "mitigations": {},
                "overlay": {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"},
            }

        # Non-APK archive/extension (.vsix, .zip, .whl, .crx, .jar): run safe in-memory audit
        arch_analyzer = ArchiveAnalyzer(
            case_store=self.case_store,
            evidence_store=self.evidence_store,
            cache=self.cache,
            config=self.config,
        )
        dummy_hashes = compute_hashes(target_path)
        from reatlas.core.schemas import TargetArtifact, utc_now

        temp_case = Case(
            case_id="case_triage_tmp",
            name=target_path.name,
            created_at=utc_now(),
            updated_at=utc_now(),
            target=TargetArtifact(
                path=str(target_path),
                filename=target_path.name,
                size_bytes=int(dummy_hashes["size_bytes"]),
                md5=str(dummy_hashes["md5"]),
                sha1=str(dummy_hashes["sha1"]),
                sha256=str(dummy_hashes["sha256"]),
                target_kind=TargetKind.ARCHIVE,
            ),
        )
        audit = arch_analyzer.analyze_archive_data(temp_case)
        headers = {
            "format": f"ARCHIVE:{audit['package_subtype'].upper()}",
            "container_format": container_fmt,
            "target_kind": TargetKind.ARCHIVE.value,
            "arch": "archive",
            "zip_entry_count": audit["total_entries"],
            "has_android_manifest": False,
            "dex_count": 0,
            "native_lib_count": len(audit["native_binaries"]),
            "package_subtype": audit["package_subtype"],
            "category_counts": audit["category_counts"],
            "zip_slip_count": sum(1 for a in audit["security_alerts"] if a["kind"] == "zip_slip"),
            "zip_bomb_count": sum(1 for a in audit["security_alerts"] if a["kind"] == "zip_bomb"),
            "manifest_alerts_count": len(audit["manifest_findings"]),
            "prompt_injection_count": len(audit["prompt_injection_alerts"]),
            "ioc_count": len(audit["iocs"]),
        }
        return {
            "headers": headers,
            "sections": audit["entries"][:200],
            "imports": [],
            "exports": [],
            "mitigations": {},
            "overlay": {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"},
            "archive_manifest": audit["manifests_parsed"],
            "security_alerts": audit["all_alerts"],
            "archive_iocs": audit["iocs"],
        }

    def _parse_script(self, target_path: Path, raw_bytes: bytes, overall_entropy: float) -> dict[str, Any]:
        text = raw_bytes.decode("utf-8", errors="replace")
        lines = text.splitlines()
        max_len = max((len(line) for line in lines), default=0)
        lower = text.lower()
        markers = [m for m in _SCRIPT_OBF_MARKERS if m in lower]
        ext_map = {
            ".ps1": "powershell",
            ".psm1": "powershell",
            ".js": "javascript",
            ".jse": "jscript_encoded",
            ".vbs": "vbscript",
            ".vbe": "vbscript_encoded",
            ".bat": "batch",
            ".cmd": "batch",
            ".py": "python",
            ".sh": "shell",
            ".hta": "hta",
        }
        lang = ext_map.get(target_path.suffix.lower(), "script")
        headers = {
            "format": f"SCRIPT:{lang}",
            "target_kind": TargetKind.SCRIPT.value,
            "arch": "text",
            "language": lang,
            "line_count": len(lines),
            "max_line_length": max_len,
            "overall_entropy": overall_entropy,
            "obfuscation_markers": markers,
        }
        return {
            "headers": headers,
            "sections": [],
            "imports": [],
            "exports": [],
            "mitigations": {},
            "overlay": {"has_overlay": False, "offset": 0, "size": 0, "ratio": 0.0, "entropy": 0.0, "magic_hint": "none"},
        }
