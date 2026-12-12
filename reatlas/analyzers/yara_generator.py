"""Evidence-based defensive YARA rule generator with dual exact/family synthesis and 100-PE anti-FP validation.

Design & Safety Guarantees:
- Strictly static & defensive: never executes analyzed files or benign corpus files.
- Always synthesizes TWO complementary rules:
  1. `<name>_exact`: high-precision signature (may use `pe.imphash()` + strict literal/hex anchors).
  2. `<name>_family`: generic family signature WITHOUT `pe.imphash()`.
     When `is_packed_or_vm=True` on a PE, forbids random/obfuscated section names and generic Windows
     manifest/XML strings as anchors; instead combines structural predicates (`raw_data_size == 0`,
     executable section with `math.entropy(...) > 7.5`), a Capstone-wildcarded Entry-Point hex stub
     (e.g. `9C 48 C7 04 24 ?? ?? ?? ?? E8`), and high-signal `pe.imports(...)` predicates.
- Reuses cached PE forensics (imphash/headers/sections/imports) from `TriageAnalyzer` / `ArtifactCache`.
- Validates BOTH rules against a configurable benign control corpus (`REATLAS_BENIGN_DIR`, default:
  100 PEs deterministically sampled from `System32` + `SysWOW64`), auto-tightening until 0 FP.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import struct
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import Case, Evidence, Finding, TargetKind
from reatlas.core.yara_io import yara_match_path
from reatlas.state.case_store import CaseStore, atomic_write_text
from reatlas.state.evidence_store import EvidenceStore
from reatlas.state.notebook import InvestigationNotebook

_DEFAULT_BENIGN_ANCHORS = (
    Path(r"C:\Windows\System32\hostname.exe"),
    Path(r"C:\Windows\System32\whoami.exe"),
)
_DEFAULT_BENIGN_DIRS = (
    Path(r"C:\Windows\System32"),
    Path(r"C:\Windows\SysWOW64"),
)

_DEFAULT_CORPUS_TARGET = 100
_MAX_BENIGN_FILES = 150
_MAX_BENIGN_FILE_BYTES = 2 * 1024 * 1024
_MAX_TARGET_SCAN_BYTES = 64 * 1024 * 1024

_CACHED_DEFAULT_BENIGN_LIST: list[Path] | None = None

_STANDARD_SECTIONS = {
    ".text",
    ".rdata",
    ".data",
    ".rsrc",
    ".reloc",
    ".pdata",
    ".xdata",
    ".idata",
    ".edata",
    ".bss",
    ".tls",
    ".didat",
    ".mrdata",
    ".00cfg",
    ".gfids",
    ".giats",
    ".crt",
    ".rodata",
    ".init",
    ".fini",
    ".plt",
    ".got",
    ".got.plt",
    ".symtab",
    ".strtab",
    ".shstrtab",
    ".comment",
    ".eh_frame",
    ".eh_frame_hdr",
    ".dynsym",
    ".dynstr",
    ".dynamic",
    ".interp",
    ".gnu.hash",
    ".gnu.version",
    ".gnu.version_r",
    ".init_array",
    ".fini_array",
    ".data.rel.ro",
    "code",
    "data",
    "bss",
}

_MANIFEST_NOISY_TOKENS = (
    "requestedexecutionlevel",
    "requestedprivileges",
    "requireadministrator",
    "highestavailable",
    "asinvoker",
    "uiaccess",
    "trustinfo",
    "assemblyidentity",
    "compatibility",
    "supportedos",
    "dpiaware",
    "dpiawareness",
    "longpathaware",
    "manifestversion",
    "processorarchitecture",
    "publickeytoken",
    "common-controls",
    "schemas.microsoft.com",
    "urn:schemas-microsoft-com",
    "http://schemas.",
    "https://schemas.",
    "<assembly",
    "</assembly",
    "<trustinfo",
    "</trustinfo",
    "<security",
    "</security",
    "<dependency",
    "xmlns=",
    'version="1.0"',
    "standalone=",
    "windows.settings",
    "ms_windows",
    "e2011457-1546-43c5-a5fe-008deee3d3f0",
    "35138b9a-5d96-4fbd-8e2d-a2440225f93a",
    "4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38",
    "1f676c76-80e1-4239-95bb-83d0f6d0da78",
    "8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a",
)

_HIGH_SIGNAL_FAMILY_IMPORTS: dict[str, int] = {
    "cryptunprotectdata": 100,
    "bcryptdecrypt": 92,
    "winhttpsendrequest": 90,
    "winhttpopen": 86,
    "httpsendrequestw": 88,
    "httpsendrequesta": 88,
    "internetopenurlw": 88,
    "internetopenurla": 88,
    "internetopenw": 82,
    "internetopena": 82,
    "urldownloadtofilew": 92,
    "urldownloadtofilea": 92,
    "virtualallocex": 95,
    "writeprocessmemory": 95,
    "createremotethread": 95,
    "ntunmapviewofsection": 95,
    "queueuserapc": 90,
    "setthreadcontext": 90,
    "setwindowshookexw": 90,
    "setwindowshookexa": 90,
    "getasynckeystate": 86,
    "getclipboarddata": 84,
    "bitblt": 80,
    "shellexecutew": 78,
    "shellexecutea": 78,
    "shellexecuteexw": 78,
    "d3d11createdevice": 86,
    "d3d11createdeviceandswapchain": 88,
    "dwmextendframeintoclientarea": 84,
    "immgetcontext": 76,
    "deviceiocontrol": 82,
    "credreadw": 94,
    "minidumpwritedump": 94,
    "virtualprotect": 72,
    "createprocessw": 70,
    "regsetvalueexw": 76,
    "openscmanagerw": 78,
}

_NOISY_EXACT_LOWER = {
    "!this program cannot be run in dos mode.",
    "this program cannot be run in dos mode.",
    "this program cannot be run in dos mode",
    "this program must be run under win32",
    "microsoft corporation",
    "microsoft windows",
    "operating system",
    "vs_version_info",
    "stringfileinfo",
    "varfileinfo",
    "translation",
    "filedescription",
    "companyname",
    "productname",
    "legalcopyright",
    "originalfilename",
    "internalname",
    "fileversion",
    "productversion",
    "paddingxxpadding",
    "requestedexecutionlevel",
    "requestedprivileges",
    "trustinfo",
    "compatibility",
    "supportedos",
    "schemas.microsoft.com",
    "www.microsoft.com",
    "www.w3.org",
    "crl.microsoft.com",
    "ocsp.digicert.com",
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "advapi32.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
    "ws2_32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "shell32.dll",
    "gdi32.dll",
    "comctl32.dll",
    "rpcrt4.dll",
    "sechost.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "shlwapi.dll",
    "wininet.dll",
    "winhttp.dll",
    "psapi.dll",
    "version.dll",
    "iphlpapi.dll",
    "netapi32.dll",
    "mscoree.dll",
    "getlasterror",
    "setlasterror",
    "getcurrentprocess",
    "getcurrentprocessid",
    "getcurrentthread",
    "getcurrentthreadid",
    "gettickcount",
    "gettickcount64",
    "getsystemtimeasfiletime",
    "queryperformancecounter",
    "unhandledexceptionfilter",
    "setunhandledexceptionfilter",
    "terminateprocess",
    "isprocessorfeaturepresent",
    "rtlvirtualunwind",
    "rtllookupfunctionentry",
    "rtlcapturecontext",
    "initializeslisthead",
    "getmodulehandlew",
    "getmodulehandlea",
    "getmodulefilenamew",
    "getmodulefilenamea",
    "getprocaddress",
    "loadlibrarya",
    "loadlibraryw",
    "loadlibraryexa",
    "loadlibraryexw",
    "freelibrary",
    "virtualalloc",
    "virtualfree",
    "virtualprotect",
    "heapalloc",
    "heapfree",
    "heaprealloc",
    "getprocessheap",
    "exitprocess",
    "closehandle",
    "createfilea",
    "createfilew",
    "readfile",
    "writefile",
    "getstdhandle",
    "getcommandlinea",
    "getcommandlinew",
    "getenvironmentstringsw",
    "freeenvironmentstringsw",
    "multibytetowidechar",
    "widechartomultibyte",
    "entercriticalsection",
    "leavecriticalsection",
    "deletecriticalsection",
    "initializecriticalsectionex",
    "isdebuggerpresent",
    "sleep",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "strlen",
    "wcslen",
    "strcmp",
    "strncmp",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "printf",
    "wprintf",
    "fprintf",
    "sprintf",
    "_initterm",
    "_initterm_e",
    "_cexit",
    "_exit",
    "_amsg_exit",
    "_wcmdln",
    "_acmdln",
    "__getmainargs",
    "__wgetmainargs",
    "__set_app_type",
    "__setusermatherr",
    "__c_specific_handler",
    "__cxxframehandler3",
    "__security_cookie",
    "__security_init_cookie",
}

_NOISY_SUBSTRINGS = (
    "api-ms-win-",
    "ext-ms-win-",
    "schemas.microsoft.com",
    "urn:schemas-microsoft-com",
    "microsoft.windows.",
    "microsoft corporation",
    "all rights reserved",
    "paddingxxpadding",
    "windows.system",
    "vcruntime",
    "msvcp1",
    "ucrtbase",
    "appmodel",
    "bad allocation",
    "bad exception",
    "string too long",
    "invalid string position",
    "vector too long",
    "unknown exception",
    "cor_enable_profiling",
    "rsds",
    "c:\\windows\\system32\\",
    "\\systemroot\\",
)

_NOISY_PREFIXES = (
    "__",
    "??_",
    "?_",
    ".?av",
    "_crt",
    "_o_",
    "_imp_",
    "rtl",
    "ntdll",
    "api-ms-",
    "ext-ms-",
    "std::",
)

_HIGH_SIGNAL_SCRIPT_TOKENS = (
    "-encodedcommand",
    "frombase64string",
    "gzipstream",
    "memorystream",
    "invoke-expression",
    "deflatestream",
    "wscript.shell",
    "activexobject",
    "string.fromcharcode",
    "zlib.decompress",
    "base64.b64decode",
    "marshal.loads",
    "bypass",
    "hidden",
    "downloadstring",
    "downloadfile",
    "amsiutils",
)

_ASCII_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,120}")
_UTF16_PRINTABLE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,120}")
_NON_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")
_CLEAN_SECTION_NAME_RE = re.compile(r"^\.?[A-Za-z0-9_]{3,8}$")


def sanitize_yara_identifier(name: str, *, fallback: str = "ReAtlas_AutoRule") -> str:
    """Convert any string into a valid YARA rule identifier (`[A-Za-z_][A-Za-z0-9_]{0,127}`)."""
    cleaned = _NON_IDENT_RE.sub("_", (name or "").strip()).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"R_{cleaned}"
    return cleaned[:110]


def _escape_yara_string(value: str) -> str:
    """Escape a Python string safely for a double-quoted YARA string literal."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        else:
            out.append(f"\\x{code:02x}")
    return "".join(out)


def _escape_yara_meta(value: str) -> str:
    """Escape a value safely for a YARA `meta` quoted string."""
    clean = (value or "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return clean.replace("\\", "\\\\").replace('"', '\\"')[:512]


def _string_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_manifest_boilerplate(text: str) -> bool:
    low = (text or "").strip().lower()
    if any(tok in low for tok in _MANIFEST_NOISY_TOKENS):
        return True
    if low.startswith("<?xml") or (low.startswith("<") and low.endswith(">") and "manifest" in low):
        return True
    return False


def _is_random_section_name(name: str) -> bool:
    s = (name or "").strip()
    if not s:
        return True
    low = s.lower()
    if low in _STANDARD_SECTIONS:
        return False
    # Known packer section prefixes (.vmp0, UPX0, .themida, etc.) are NOT random garbage,
    # whereas VMProtect random names like `.F\`m`, `.g'c`, `.h,y` contain punctuation or weird mixed case
    if not _CLEAN_SECTION_NAME_RE.match(s):
        return True
    return False


def _is_noisy_string(text: str, *, forbid_manifest: bool = False) -> bool:
    s = text.strip()
    if len(s) < 6 or len(s) > 120:
        return True
    low = s.lower()
    if low in _NOISY_EXACT_LOWER:
        return True
    if any(sub in low for sub in _NOISY_SUBSTRINGS):
        return True
    if any(low.startswith(pref) for pref in _NOISY_PREFIXES):
        return True
    if forbid_manifest and _is_manifest_boilerplate(s):
        return True
    alnum = sum(1 for c in s if c.isalnum())
    if alnum < 4:
        return True
    if len(set(s)) <= 3:
        return True
    if s.startswith("?") and "@@" in s:
        return True
    if low.startswith("http://schemas.") or low.startswith("https://schemas."):
        return True
    if "<assembly" in low or "</assembly" in low or "xmlns=" in low or "manifestversion" in low:
        return True
    if low in _STANDARD_SECTIONS:
        return True
    return False


def _nice_filesize_bound(size_bytes: int) -> str:
    """Return a clean YARA `filesize < ...` upper bound with generous headroom for variants."""
    cap = max(64 * 1024, int(size_bytes) * 4)
    if cap < 1024 * 1024:
        kb = int(math.ceil(cap / (64 * 1024)) * 64)
        return f"{kb}KB"
    mb = max(1, int(math.ceil(cap / (1024 * 1024))))
    if mb > 100:
        mb = min(500, ((mb + 49) // 50) * 50)
    return f"{mb}MB"


def _compute_pe_imphash(target_path: Path, raw_bytes: bytes) -> str | None:
    """Compute canonical PE imphash via `pefile` only if not already cached by triage."""
    if not raw_bytes.startswith(b"MZ"):
        return None
    try:
        import pefile

        pe = pefile.PE(data=raw_bytes, fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            ih = pe.get_imphash()
            if ih and len(ih) == 32:
                return ih.lower()
        finally:
            pe.close()
    except Exception:
        return None
    return None


def _yara_probe_condition(imports_block: str, condition_expr: str, target_path: Path, strings_block: str = "") -> bool:
    """Verify a single YARA condition/snippet compiles and matches `target_path`."""
    try:
        import yara

        src = f"{imports_block}\nrule _reatlas_probe {{\n"
        if strings_block:
            src += f"    strings:\n{strings_block}\n"
        src += f"    condition:\n        {condition_expr}\n}}\n"
        compiled = yara.compile(source=src)
        return bool(yara_match_path(compiled, target_path, timeout=15))
    except Exception:
        return False


def _check_yara_pe_imphash_matches(imphash: str, target_path: Path) -> bool:
    return _yara_probe_condition('import "pe"', f'pe.imphash() == "{imphash}"', target_path)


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


def extract_wildcarded_ep_stub(
    raw_bytes: bytes,
    *,
    headers: dict[str, Any],
    sections: list[dict[str, Any]],
) -> str | None:
    """Disassemble the PE Entry Point with Capstone and produce a wildcarded YARA hex stub.

    Replaces immediate/displacement/relative-branch operands with `??` while keeping opcodes intact
    (e.g. `9C 48 C7 04 24 ?? ?? ?? ?? E8`), trimming any leading/trailing wildcards for YARA syntax validity.
    """
    if not raw_bytes.startswith(b"MZ") or len(raw_bytes) < 0x80:
        return None

    image_base = _parse_hex_int(headers.get("image_base"))
    entry_rva = _parse_hex_int(headers.get("entry_point_rva"))
    bits = int(headers.get("bits") or 64)
    arch = str(headers.get("arch") or "x86_64").lower()
    if "arm" in arch:
        return None

    if entry_rva <= 0:
        try:
            e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
            if e_lfanew + 0x38 <= len(raw_bytes) and raw_bytes[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                magic = struct.unpack_from("<H", raw_bytes, e_lfanew + 24)[0]
                bits = 64 if magic == 0x20B else 32
                entry_rva = struct.unpack_from("<I", raw_bytes, e_lfanew + 40)[0]
                image_base = (
                    struct.unpack_from("<Q", raw_bytes, e_lfanew + 48)[0]
                    if bits == 64
                    else struct.unpack_from("<I", raw_bytes, e_lfanew + 52)[0]
                )
        except Exception:
            return None

    if entry_rva <= 0:
        return None

    ep_file_off: int | None = None
    for sec in sections:
        sec_va = _parse_hex_int(sec.get("virtual_address"))
        sec_rva = sec_va - image_base if sec_va >= image_base else sec_va
        vsize = int(sec.get("virtual_size") or 0)
        rsize = int(sec.get("raw_size") or 0)
        roff = _parse_hex_int(sec.get("raw_offset"))
        span = max(vsize, rsize)
        if span > 0 and sec_rva <= entry_rva < sec_rva + span:
            delta = entry_rva - sec_rva
            if delta < rsize and roff + delta < len(raw_bytes):
                ep_file_off = roff + delta
            break

    if ep_file_off is None or ep_file_off + 8 > len(raw_bytes):
        return None

    chunk = raw_bytes[ep_file_off : ep_file_off + 32]
    try:
        import capstone
    except Exception:
        return None

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)
    md.detail = True
    tokens: list[str] = []
    for insn in md.disasm(chunk, image_base + entry_rva):
        ib = bytes(insn.bytes)
        if not ib:
            continue
        mnem = insn.mnemonic.lower()
        if mnem in ("int3", "nop") and len(tokens) >= 6:
            break
        mask = [False] * len(ib)
        # Wildcard relative branch targets (`call rel32`, `jmp rel32`, `jcc`)
        if mnem in ("call", "jmp") or mnem.startswith("j"):
            if len(ib) >= 5 and ib[0] in (0xE8, 0xE9):
                for k in range(1, len(ib)):
                    mask[k] = True
            elif len(ib) >= 6 and ib[0] == 0x0F and 0x80 <= ib[1] <= 0x8F:
                for k in range(2, len(ib)):
                    mask[k] = True
        # Wildcard large immediates (>= 2 bytes) and 4-byte displacements via Capstone detail offsets
        imm_off = int(getattr(insn, "imm_offset", 0) or 0)
        imm_sz = int(getattr(insn, "imm_size", 0) or 0)
        if imm_sz >= 2 and 0 < imm_off < len(ib):
            for k in range(imm_off, min(len(ib), imm_off + imm_sz)):
                mask[k] = True
        disp_off = int(getattr(insn, "disp_offset", 0) or 0)
        disp_sz = int(getattr(insn, "disp_size", 0) or 0)
        if disp_sz >= 4 and 0 < disp_off < len(ib):
            for k in range(disp_off, min(len(ib), disp_off + disp_sz)):
                mask[k] = True

        for idx_b, byte_val in enumerate(ib):
            tokens.append("??" if mask[idx_b] else f"{byte_val:02X}")

        if len(tokens) >= 16:
            break

    # Trim leading/trailing wildcards (YARA syntax requirement)
    while tokens and tokens[0] == "??":
        tokens.pop(0)
    while tokens and tokens[-1] == "??":
        tokens.pop()

    fixed_count = sum(1 for t in tokens if t != "??")
    if len(tokens) < 6 or fixed_count < 4:
        return None
    return " ".join(tokens[:24])


def _detect_literal_modifiers(text: str, raw_bytes: bytes, *, is_script: bool) -> str | None:
    """Verify that `text` physically appears in `raw_bytes` and return the matching YARA modifiers."""
    try:
        asc = text.encode("ascii")
    except UnicodeEncodeError:
        return None
    if len(asc) < 6:
        return None
    has_ascii = asc in raw_bytes
    has_wide = text.encode("utf-16le") in raw_bytes
    if not has_ascii and not has_wide:
        return None
    mods: list[str] = []
    if has_ascii:
        mods.append("ascii")
    if has_wide:
        mods.append("wide")
    if is_script:
        mods.append("nocase")
    return " ".join(mods)


def _extract_unique_hex_anchors(
    raw_bytes: bytes,
    *,
    benign_blobs: list[bytes] | None = None,
    count: int = 3,
    anchor_len: int = 16,
) -> list[str]:
    """Extract distinctive non-zero hex byte anchors from the target that do not appear in benign blobs."""
    n = len(raw_bytes)
    if n < anchor_len:
        return []
    benign_list = benign_blobs or []
    start = 0x100 if (raw_bytes.startswith(b"MZ") and n > 0x200) else 0
    span = max(1, n - start - anchor_len)
    step = max(anchor_len, span // 40)

    scored: list[tuple[float, bytes]] = []
    seen: set[bytes] = set()
    for off in range(start, n - anchor_len + 1, step):
        chunk = raw_bytes[off : off + anchor_len]
        if chunk in seen:
            continue
        seen.add(chunk)
        distinct = len(set(chunk))
        if distinct < 8:
            continue
        if chunk.count(0x00) > anchor_len // 3 or chunk.count(0xCC) > 4 or chunk.count(0x90) > 4:
            continue
        if any(chunk in blob for blob in benign_list):
            continue
        counts = Counter(chunk)
        ent = -sum((c / anchor_len) * math.log2(c / anchor_len) for c in counts.values())
        scored.append((ent + distinct * 0.1, chunk))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [" ".join(f"{b:02X}" for b in chunk) for _, chunk in scored[:count]]


def _sample_default_windows_benign_pes(target_count: int = _DEFAULT_CORPUS_TARGET) -> list[Path]:
    """Deterministically sample up to 100 benign PEs from System32 + SysWOW64 using fast `os.scandir()`."""
    global _CACHED_DEFAULT_BENIGN_LIST
    if _CACHED_DEFAULT_BENIGN_LIST is not None:
        return list(_CACHED_DEFAULT_BENIGN_LIST[:target_count])

    anchors: list[Path] = [p.resolve() for p in _DEFAULT_BENIGN_ANCHORS if p.is_file()]
    anchor_keys = {str(p).lower() for p in anchors}

    pool_sys32: list[Path] = []
    pool_wow64: list[Path] = []

    for idx_d, directory in enumerate(_DEFAULT_BENIGN_DIRS):
        if not directory.is_dir():
            continue
        bucket = pool_sys32 if idx_d == 0 else pool_wow64
        try:
            with os.scandir(directory) as it:
                for entry in it:
                    name_low = entry.name.lower()
                    if not (name_low.endswith(".exe") or name_low.endswith(".dll")):
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        sz = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
                    if 4096 <= sz <= _MAX_BENIGN_FILE_BYTES:
                        p = Path(entry.path)
                        if str(p.resolve()).lower() not in anchor_keys:
                            bucket.append(p)
        except OSError:
            continue

    pool_sys32.sort(key=lambda p: p.name.lower())
    pool_wow64.sort(key=lambda p: p.name.lower())

    def _stride_pick(items: list[Path], want: int) -> list[Path]:
        if not items or want <= 0:
            return []
        if len(items) <= want:
            return items
        step = len(items) / want
        return [items[int(i * step)] for i in range(want)]

    need = max(0, target_count - len(anchors))
    half = need // 2
    picked_sys32 = _stride_pick(pool_sys32, need - half if pool_wow64 else need)
    picked_wow64 = _stride_pick(pool_wow64, target_count - len(anchors) - len(picked_sys32))

    combined = anchors + picked_sys32 + picked_wow64
    if len(combined) < target_count and len(pool_sys32) > len(picked_sys32):
        used = {str(p).lower() for p in combined}
        for p in pool_sys32:
            if str(p).lower() not in used:
                combined.append(p)
                used.add(str(p).lower())
                if len(combined) >= target_count:
                    break

    _CACHED_DEFAULT_BENIGN_LIST = combined[:target_count]
    return list(_CACHED_DEFAULT_BENIGN_LIST)


class YaraRuleGenerator:
    """Synthesizes dual exact + family evidence-anchored YARA rules with 100-PE anti-FP validation."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        notebook: InvestigationNotebook,
        capabilities: CapabilityRegistry,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.notebook = notebook
        self.capabilities = capabilities
        self.config = config or get_config()

    def generate(
        self,
        case: Case,
        *,
        rule_name: str | None = None,
        output_path: str | Path | None = None,
        benign_corpus: list[str | Path] | None = None,
        include_default_benign: bool = True,
        max_strings: int = 12,
    ) -> dict[str, Any]:
        """Generate, compile, dual-validate, and persist `<name>_exact` + `<name>_family` YARA rules."""
        t0 = time.monotonic()

        yara_cap = self.capabilities.get_engine("yara")
        if not (yara_cap and yara_cap.available):
            raise RuntimeError("yara-python is required to compile and validate generated YARA rules.")

        target_path = Path(case.target.path)
        if not target_path.is_file():
            raise FileNotFoundError(f"Case target artifact not found on disk: '{target_path}'.")

        raw_bytes = target_path.read_bytes()
        if len(raw_bytes) > _MAX_TARGET_SCAN_BYTES:
            raw_bytes = raw_bytes[:_MAX_TARGET_SCAN_BYTES]

        evidences = self.notebook.load_full_evidences(case.case_id, exclude_reports=True)
        findings = self.notebook.list_findings(case.case_id)

        default_base = f"ReAtlas_Auto_{target_path.stem}_{case.target.sha256[:8]}"
        base_name = sanitize_yara_identifier(rule_name or default_base, fallback=default_base)
        for suffix in ("_exact", "_family"):
            if base_name.lower().endswith(suffix):
                base_name = base_name[: -len(suffix)]
        exact_rule_name = f"{base_name}_exact"
        family_rule_name = f"{base_name}_family"

        # Resolve configurable benign corpus (`REATLAS_BENIGN_DIR` + explicit + 100 System32/SysWOW64 PEs)
        env_benign_raw = os.environ.get("REATLAS_BENIGN_DIR", "").strip()
        env_benign = Path(env_benign_raw).expanduser() if env_benign_raw else self.config.benign_dir
        effective_extra: list[str | Path] = list(benign_corpus or [])
        if env_benign is not None:
            effective_extra.insert(0, env_benign)

        benign_files, skipped_same_target = self._resolve_benign_corpus(
            target_path=target_path,
            target_sha256=case.target.sha256,
            target_size=case.target.size_bytes,
            extra_paths=effective_extra,
            include_defaults=include_default_benign and (env_benign is None),
        )

        evidence_ids_used = [e.evidence_id for e in evidences]
        mitre_ids = self._collect_mitre_ids(evidences, findings)
        is_script = case.target.target_kind == TargetKind.SCRIPT
        is_pe = case.target.target_kind in (TargetKind.NATIVE_PE, TargetKind.DOTNET) and raw_bytes.startswith(b"MZ")
        is_packed_or_vm = bool(case.target.is_packed_or_vm)

        # Pull cached PE headers/sections/imports/imphash from triage evidence (A8: zero redundant pefile parsing!)
        pe_headers, pe_sections, pe_imports, cached_imphash = self._extract_triage_pe_context(case, evidences)

        imphash: str | None = None
        use_pe_imphash = False
        if is_pe:
            candidate_ih = cached_imphash or _compute_pe_imphash(target_path, raw_bytes)
            if candidate_ih and _check_yara_pe_imphash_matches(candidate_ih, target_path):
                imphash = candidate_ih
                use_pe_imphash = True

        magic_conds = self._build_magic_conditions(case.target.target_kind, raw_bytes)
        filesize_cond = f"filesize < {_nice_filesize_bound(case.target.size_bytes)}"

        # ------------------------------------------------------------------
        # 1. Synthesize & validate `<name>_exact` rule
        # ------------------------------------------------------------------
        exact_candidates = self._collect_candidates(
            case=case,
            raw_bytes=raw_bytes,
            evidences=evidences,
            is_script=is_script,
            forbid_packed_noise=is_packed_or_vm,
            max_candidates=max(24, max_strings * 3),
        )
        exact_result = self._build_and_tighten_single_rule(
            rule_name=exact_rule_name,
            rule_tier="exact",
            case=case,
            target_path=target_path,
            raw_bytes=raw_bytes,
            benign_files=benign_files,
            evidence_ids=evidence_ids_used,
            mitre_ids=mitre_ids,
            magic_conds=magic_conds,
            filesize_cond=filesize_cond,
            imphash=imphash if use_pe_imphash else None,
            candidates=exact_candidates,
            max_strings=max_strings,
            structural_conds=[],
            key_imports=[],
            ep_stub_hex=None,
            use_math=False,
        )

        # ------------------------------------------------------------------
        # 2. Synthesize & validate `<name>_family` rule (NEVER uses imphash!)
        # ------------------------------------------------------------------
        family_structural: list[str] = []
        family_imports: list[tuple[str, str]] = []
        family_ep_stub: str | None = None
        family_use_math = False

        if is_pe:
            family_imports = self._select_verified_key_imports(pe_imports, target_path=target_path)
            if is_packed_or_vm:
                family_structural, family_use_math = self._build_packed_structural_predicates(
                    pe_sections, target_path=target_path
                )
                ep_stub = extract_wildcarded_ep_stub(raw_bytes, headers=pe_headers, sections=pe_sections)
                if ep_stub and _yara_probe_condition(
                    "",
                    "$ep_stub",
                    target_path,
                    strings_block=f"        $ep_stub = {{ {ep_stub} }}",
                ):
                    family_ep_stub = ep_stub

        family_candidates = self._collect_candidates(
            case=case,
            raw_bytes=raw_bytes,
            evidences=evidences,
            is_script=is_script,
            forbid_packed_noise=True,  # Always forbid random section names & manifest XML in family rule
            max_candidates=max(16, max_strings * 2),
        )
        # For packed/VM PEs where we have strong structural + EP stub + key imports, keep literal strings minimal/clean
        if is_packed_or_vm and is_pe and (family_structural or family_ep_stub or family_imports):
            family_candidates = [
                c for c in family_candidates if c["prefix"] in ("ioc", "str") and not _is_manifest_boilerplate(c["value"])
            ][:6]

        family_result = self._build_and_tighten_single_rule(
            rule_name=family_rule_name,
            rule_tier="family",
            case=case,
            target_path=target_path,
            raw_bytes=raw_bytes,
            benign_files=benign_files,
            evidence_ids=evidence_ids_used,
            mitre_ids=mitre_ids,
            magic_conds=magic_conds,
            filesize_cond=filesize_cond,
            imphash=None,  # Family rule NEVER depends on imphash
            candidates=family_candidates,
            max_strings=min(8, max_strings),
            structural_conds=family_structural,
            key_imports=family_imports,
            ep_stub_hex=family_ep_stub,
            use_math=family_use_math,
        )

        # Combine both rules into a single valid `.yar` document with deduplicated module imports
        need_pe_mod = bool(exact_result["uses_pe"] or family_result["uses_pe"])
        need_math_mod = bool(exact_result["uses_math"] or family_result["uses_math"])
        header_lines: list[str] = []
        if need_pe_mod:
            header_lines.append('import "pe"')
        if need_math_mod:
            header_lines.append('import "math"')
        header_prefix = ("\n".join(header_lines) + "\n\n") if header_lines else ""

        combined_source = header_prefix + exact_result["rule_body"] + "\n" + family_result["rule_body"]

        # Final combined compilation check
        comb_compiled, comb_matched, comb_fps, comb_err = self._validate_rule(
            rule_source=combined_source,
            target_path=target_path,
            benign_files=benign_files,
        )
        if not comb_compiled:
            raise RuntimeError(f"Combined exact+family YARA rule failed compilation: {comb_err}")

        # Persist atomically inside Case dir and optional custom output path
        default_rule_path = self.case_store.case_dir(case.case_id) / "generated_rule.yar"
        atomic_write_text(default_rule_path, combined_source)
        final_path = default_rule_path
        if output_path is not None and str(output_path).strip():
            custom = Path(output_path).expanduser().resolve()
            atomic_write_text(custom, combined_source)
            final_path = custom

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        preview = (
            combined_source
            if len(combined_source) <= 2800
            else (combined_source[:2800] + "\n/* ... truncated in preview ... */")
        )

        total_tightening = exact_result["tightening_rounds"] + family_result["tightening_rounds"]
        total_dropped = exact_result["dropped_noisy_count"] + family_result["dropped_noisy_count"]

        return {
            "action": "generate_yara",
            "case_id": case.case_id,
            "rule_name": exact_rule_name,
            "family_rule_name": family_rule_name,
            "rules_generated": [exact_rule_name, family_rule_name],
            "rule_path": str(final_path),
            "case_rule_path": str(default_rule_path),
            "size_bytes": len(combined_source.encode("utf-8")),
            "duration_ms": elapsed_ms,
            "target": {
                "filename": case.target.filename,
                "sha256": case.target.sha256,
                "target_kind": case.target.target_kind.value,
                "imphash": imphash,
                "is_packed_or_vm": is_packed_or_vm,
            },
            "evidence_ids_used": evidence_ids_used[:20],
            "mitre_attack": mitre_ids,
            "indicators_selected": {
                "strings_count": exact_result["strings_count"],
                "hex_anchors_count": exact_result["hex_anchors_count"],
                "exact_strings_count": exact_result["strings_count"],
                "exact_hex_anchors_count": exact_result["hex_anchors_count"],
                "uses_pe_imphash": exact_result["uses_pe_imphash"],
                "family_strings_count": family_result["strings_count"],
                "family_structural_predicates": family_result["structural_count"],
                "family_key_imports_count": family_result["key_imports_count"],
                "family_ep_stub": family_result["ep_stub_hex"],
                "magic_conditions": magic_conds,
                "filesize_bound": filesize_cond,
                "samples": exact_result["samples"][:6],
            },
            "validation": {
                "compiled": comb_compiled,
                "matched_target": bool(exact_result["matched_target"] and family_result["matched_target"]),
                "exact_matched_target": exact_result["matched_target"],
                "family_matched_target": family_result["matched_target"],
                "benign_tested_count": len(benign_files),
                "benign_tested_files": [p.name for p in benign_files[:20]],
                "skipped_same_target": skipped_same_target,
                "benign_fp_count": len(comb_fps),
                "exact_fp_count": len(exact_result["false_positives"]),
                "family_fp_count": len(family_result["false_positives"]),
                "false_positives": comb_fps[:10],
                "tightening_rounds": total_tightening,
                "dropped_noisy_count": total_dropped,
            },
            "rule_preview": preview,
        }

    # ------------------------------------------------------------------
    # Single-rule builder & auto-tightening loop
    # ------------------------------------------------------------------
    def _build_and_tighten_single_rule(
        self,
        *,
        rule_name: str,
        rule_tier: str,
        case: Case,
        target_path: Path,
        raw_bytes: bytes,
        benign_files: list[Path],
        evidence_ids: list[str],
        mitre_ids: list[str],
        magic_conds: list[str],
        filesize_cond: str,
        imphash: str | None,
        candidates: list[dict[str, Any]],
        max_strings: int,
        structural_conds: list[str],
        key_imports: list[tuple[str, str]],
        ep_stub_hex: str | None,
        use_math: bool,
    ) -> dict[str, Any]:
        active_candidates = list(candidates[:max_strings])
        reserve_candidates = list(candidates[max_strings:])
        dropped_noisy: list[str] = []
        hex_anchors: list[str] = []
        tightening_rounds = 0
        require_all_strings = False
        cur_imphash = imphash
        cur_structural = list(structural_conds)
        cur_imports = list(key_imports)
        cur_ep_stub = ep_stub_hex

        has_non_string_anchors = bool(cur_imphash or cur_structural or cur_imports or cur_ep_stub)
        if not active_candidates and not has_non_string_anchors:
            benign_blobs = self._load_benign_blobs(benign_files)
            hex_anchors = _extract_unique_hex_anchors(raw_bytes, benign_blobs=benign_blobs, count=3)

        rule_body = ""
        uses_pe = False
        uses_math_eff = False
        compiled = False
        matched_target = False
        false_positives: list[dict[str, Any]] = []

        for round_idx in range(4):
            rule_body, uses_pe, uses_math_eff = self._render_yara_rule_body(
                rule_name=rule_name,
                rule_tier=rule_tier,
                case=case,
                evidence_ids=evidence_ids,
                mitre_ids=mitre_ids,
                magic_conds=magic_conds,
                filesize_cond=filesize_cond,
                imphash=cur_imphash,
                candidates=active_candidates,
                hex_anchors=hex_anchors,
                structural_conds=cur_structural,
                key_imports=cur_imports,
                ep_stub_hex=cur_ep_stub,
                use_math=use_math,
                require_all=require_all_strings,
            )
            full_src = self._wrap_imports(rule_body, uses_pe=uses_pe, uses_math=uses_math_eff)
            compiled, matched_target, false_positives, compile_err = self._validate_rule(
                rule_source=full_src,
                target_path=target_path,
                benign_files=benign_files,
            )
            if not compiled:
                raise RuntimeError(f"Generated YARA rule '{rule_name}' failed compilation: {compile_err}")
            if matched_target and not false_positives:
                break

            tightening_rounds += 1
            fp_idents: set[str] = set()
            for fp in false_positives:
                for sid in fp.get("matched_strings") or []:
                    fp_idents.add(str(sid))

            # Drop any string candidates that triggered on benign files
            kept: list[dict[str, Any]] = []
            for idx, cand in enumerate(active_candidates, start=1):
                ident = f"${cand['prefix']}_{idx}"
                if ident in fp_idents:
                    dropped_noisy.append(str(cand["value"]))
                else:
                    kept.append(cand)

            benign_blobs = self._load_benign_blobs(benign_files)
            while len(kept) < max_strings and reserve_candidates:
                nxt = reserve_candidates.pop(0)
                val_asc = nxt["value"].encode("ascii", errors="ignore")
                val_w = nxt["value"].encode("utf-16le", errors="ignore")
                if any((val_asc and val_asc in b) or (val_w and val_w in b) for b in benign_blobs):
                    dropped_noisy.append(str(nxt["value"]))
                    continue
                kept.append(nxt)

            active_candidates = kept
            require_all_strings = True

            # Add unique hex anchors if still triggering FP or running low on string anchors
            if round_idx >= 1 or (len(active_candidates) < 2 and not cur_ep_stub and not cur_structural):
                hex_anchors = _extract_unique_hex_anchors(raw_bytes, benign_blobs=benign_blobs, count=3)

            if cur_imphash and not fp_idents:
                cur_imphash = None

        # Final safeguard: pure unique hex anchors + structural/stub anchors if FP persists
        if not matched_target or false_positives:
            benign_blobs = self._load_benign_blobs(benign_files)
            hex_anchors = _extract_unique_hex_anchors(raw_bytes, benign_blobs=benign_blobs, count=4)
            if hex_anchors:
                tightening_rounds += 1
                active_candidates = []
                rule_body, uses_pe, uses_math_eff = self._render_yara_rule_body(
                    rule_name=rule_name,
                    rule_tier=rule_tier,
                    case=case,
                    evidence_ids=evidence_ids,
                    mitre_ids=mitre_ids,
                    magic_conds=magic_conds,
                    filesize_cond=filesize_cond,
                    imphash=cur_imphash,
                    candidates=[],
                    hex_anchors=hex_anchors,
                    structural_conds=cur_structural,
                    key_imports=cur_imports,
                    ep_stub_hex=cur_ep_stub,
                    use_math=use_math,
                    require_all=True,
                )
                full_src = self._wrap_imports(rule_body, uses_pe=uses_pe, uses_math=uses_math_eff)
                compiled, matched_target, false_positives, compile_err = self._validate_rule(
                    rule_source=full_src,
                    target_path=target_path,
                    benign_files=benign_files,
                )
                if not compiled:
                    raise RuntimeError(f"Generated YARA fallback rule '{rule_name}' failed compilation: {compile_err}")

        return {
            "rule_body": rule_body,
            "uses_pe": uses_pe,
            "uses_math": uses_math_eff,
            "uses_pe_imphash": bool(cur_imphash),
            "compiled": compiled,
            "matched_target": matched_target,
            "false_positives": false_positives,
            "tightening_rounds": tightening_rounds,
            "dropped_noisy_count": len(dropped_noisy),
            "strings_count": len(active_candidates),
            "hex_anchors_count": len(hex_anchors),
            "structural_count": len(cur_structural),
            "key_imports_count": len(cur_imports),
            "ep_stub_hex": cur_ep_stub,
            "samples": [c["value"][:80] for c in active_candidates[:8]],
        }

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _extract_triage_pe_context(
        self,
        case: Case,
        evidences: list[Evidence],
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], str | None]:
        """Reuse cached PE headers/sections/imports/imphash from triage evidence or shared cache."""
        for ev in reversed(evidences):
            if ev.provenance.tool_name == "triage_binary":
                headers = dict(ev.facets.get("headers") or {})
                sections = [s for s in (ev.facets.get("sections") or []) if isinstance(s, dict)]
                imports = [i for i in (ev.facets.get("imports") or []) if isinstance(i, dict)]
                pe_f = ev.facets.get("pe_forensics") if isinstance(ev.facets.get("pe_forensics"), dict) else {}
                ih = str(pe_f.get("imphash") or headers.get("imphash") or "").strip().lower() or None
                return headers, sections, imports, ih
        return {}, [], [], None

    def _build_packed_structural_predicates(
        self,
        sections: list[dict[str, Any]],
        *,
        target_path: Path,
    ) -> tuple[list[str], bool]:
        """Build YARA `pe` + `math` structural predicates for packed/VM PEs, verified against `target_path`."""
        conds: list[str] = []
        uses_math = False

        # 1. Original sections with raw_size == 0 and virtual_size > 0
        has_zero_raw = any(
            int(s.get("raw_size") or 0) == 0 and int(s.get("virtual_size") or 0) > 0 for s in sections
        )
        if has_zero_raw:
            expr = (
                "for any i in (0..pe.number_of_sections - 1): "
                "(pe.sections[i].raw_data_size == 0 and pe.sections[i].virtual_size > 0)"
            )
            if _yara_probe_condition('import "pe"', expr, target_path):
                conds.append(expr)

        # 2. Executable (RX/RWX) section with high entropy (> 7.5, or > 7.2 if between 7.2 and 7.5)
        max_rx_ent = 0.0
        for s in sections:
            perms = str(s.get("permissions") or "").lower()
            if "x" in perms and int(s.get("raw_size") or 0) > 0:
                max_rx_ent = max(max_rx_ent, float(s.get("entropy") or 0.0))

        for thresh in (7.5, 7.2):
            if max_rx_ent > thresh:
                expr = (
                    "for any i in (0..pe.number_of_sections - 1): "
                    "((pe.sections[i].characteristics & pe.SECTION_MEM_EXECUTE) != 0 and "
                    "pe.sections[i].raw_data_size > 0 and "
                    f"math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) > {thresh})"
                )
                if _yara_probe_condition('import "pe"\nimport "math"', expr, target_path):
                    conds.append(expr)
                    uses_math = True
                    break

        return conds, uses_math

    @staticmethod
    def _select_verified_key_imports(
        imports: list[dict[str, Any]],
        *,
        target_path: Path,
        max_imports: int = 5,
    ) -> list[tuple[str, str]]:
        """Select high-signal `(dll, func)` pairs for `pe.imports(...)` and verify each against `target_path`."""
        ranked: list[tuple[int, str, str]] = []
        seen: set[tuple[str, str]] = set()
        for imp in imports:
            dll = str(imp.get("library") or "").strip()
            fn = str(imp.get("function") or "").strip()
            if not dll or not fn or fn.startswith("ordinal_"):
                continue
            score = _HIGH_SIGNAL_FAMILY_IMPORTS.get(fn.lower())
            if score is None:
                continue
            key = (dll.lower(), fn.lower())
            if key in seen:
                continue
            seen.add(key)
            ranked.append((score, dll, fn))

        ranked.sort(key=lambda x: (-x[0], x[1].lower(), x[2].lower()))
        verified: list[tuple[str, str]] = []
        for _score, dll, fn in ranked[: max_imports * 2]:
            expr = f'pe.imports("{_escape_yara_meta(dll)}", "{_escape_yara_meta(fn)}")'
            if _yara_probe_condition('import "pe"', expr, target_path):
                verified.append((dll, fn))
                if len(verified) >= max_imports:
                    break
        return verified

    def _collect_mitre_ids(self, evidences: list[Evidence], findings: list[Finding]) -> list[str]:
        mitre: set[str] = set()
        for f in findings:
            for tid in f.mitre_attack:
                if tid.strip():
                    mitre.add(tid.strip().upper())
        for ev in evidences:
            if ev.provenance.tool_name == "analyze_capabilities":
                for item in ev.facets.get("attck_techniques") or []:
                    tid = item.get("id") if isinstance(item, dict) else item
                    if tid and str(tid).strip():
                        mitre.add(str(tid).strip().upper())
            elif ev.provenance.tool_name == "scan_yara":
                for tid in ev.summary.get("mitre_attack") or []:
                    if tid and str(tid).strip():
                        mitre.add(str(tid).strip().upper())
        return sorted(mitre)

    def _collect_candidates(
        self,
        *,
        case: Case,
        raw_bytes: bytes,
        evidences: list[Evidence],
        is_script: bool,
        forbid_packed_noise: bool,
        max_candidates: int,
    ) -> list[dict[str, Any]]:
        """Rank high-specificity literal indicators from retained evidence and verified raw bytes."""
        scored: dict[str, dict[str, Any]] = {}

        script_code_lines: list[str] = []
        if is_script:
            for ln in raw_bytes.decode("utf-8", errors="ignore").splitlines():
                st = ln.strip()
                if st and not st.startswith(("#", "//", "REM ", "rem ", "'")):
                    script_code_lines.append(st.lower())

        def _consider(value: str, *, prefix: str, base_score: float, source: str) -> None:
            clean = (value or "").strip()
            if _is_noisy_string(clean, forbid_manifest=forbid_packed_noise):
                return
            key = clean.lower()
            if is_script and script_code_lines and not any(key in cl for cl in script_code_lines):
                base_score = min(base_score, 10.0)
            if key in scored:
                if base_score > scored[key]["score"]:
                    scored[key]["score"] = base_score
                return
            mods = _detect_literal_modifiers(clean, raw_bytes, is_script=is_script)
            if mods is None:
                return
            ent = _string_entropy(clean)
            length_bonus = min(len(clean), 64) * 0.12
            score = base_score + ent * 1.5 + length_bonus
            scored[key] = {
                "value": clean,
                "prefix": prefix,
                "modifiers": mods,
                "score": round(score, 3),
                "source": source,
            }

        # Tier 1: Non-random anomalous section names (FORBIDDEN when `forbid_packed_noise=True` / packed/VM!)
        if not forbid_packed_noise:
            for ev in evidences:
                if ev.provenance.tool_name == "triage_binary":
                    for sec in ev.facets.get("sections") or []:
                        if not isinstance(sec, dict):
                            continue
                        sname = str(sec.get("name") or "").strip()
                        if (
                            sname
                            and sname.lower() not in _STANDARD_SECTIONS
                            and not _is_random_section_name(sname)
                            and len(sname) >= 4
                        ):
                            asc = sname.encode("ascii", errors="ignore")
                            if asc and asc in raw_bytes and len(asc) >= 4:
                                key = sname.lower()
                                scored[key] = {
                                    "value": sname,
                                    "prefix": "sec",
                                    "modifiers": "ascii",
                                    "score": 95.0,
                                    "source": f"section:{ev.evidence_id}",
                                }

        # Tier 2: Retained IOCs & interesting strings
        for ev in evidences:
            if ev.provenance.tool_name == "extract_strings_iocs":
                for row in ev.facets.get("iocs") or []:
                    if isinstance(row, dict) and row.get("value"):
                        _consider(str(row["value"]), prefix="ioc", base_score=90.0, source=f"ioc:{ev.evidence_id}")
                for row in ev.facets.get("interesting_strings") or []:
                    if isinstance(row, dict) and row.get("string"):
                        _consider(str(row["string"]), prefix="str", base_score=70.0, source=f"interesting:{ev.evidence_id}")
                for row in (ev.facets.get("static_strings") or [])[:1500]:
                    text = row.get("string") if isinstance(row, dict) else str(row)
                    if text:
                        _consider(text, prefix="str", base_score=40.0, source=f"static:{ev.evidence_id}")

        # Tier 3: Raw-file scan for script tokens or rare literal strings when evidence is light
        if is_script:
            text_body = raw_bytes.decode("utf-8", errors="ignore")
            for line in text_body.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                low = stripped.lower()
                for tok in _HIGH_SIGNAL_SCRIPT_TOKENS:
                    idx = low.find(tok)
                    if idx != -1:
                        frag = stripped[idx : min(len(stripped), idx + 48)].split(" ")[0].strip("\"'();,")
                        if len(frag) >= 6:
                            _consider(frag, prefix="scr", base_score=85.0, source="script_token")
                for m in re.finditer(r"[A-Za-z0-9+/]{28,64}={0,2}", stripped):
                    chunk = m.group(0)[:48]
                    _consider(chunk, prefix="enc", base_score=80.0, source="script_encoded_chunk")

        if len(scored) < max_candidates:
            for m in _ASCII_PRINTABLE_RE.finditer(raw_bytes):
                s = m.group(0).decode("ascii", errors="ignore")
                _consider(s, prefix="str", base_score=35.0, source="raw_ascii")
                if len(scored) >= max_candidates * 4:
                    break
            for m in _UTF16_PRINTABLE_RE.finditer(raw_bytes):
                s = m.group(0).decode("utf-16le", errors="ignore")
                _consider(s, prefix="str", base_score=38.0, source="raw_utf16le")
                if len(scored) >= max_candidates * 6:
                    break

        ordered = sorted(scored.values(), key=lambda x: (-x["score"], x["value"]))
        selected: list[dict[str, Any]] = []
        for cand in ordered:
            low = cand["value"].lower()
            if any(low in prev["value"].lower() or prev["value"].lower() in low for prev in selected):
                continue
            selected.append(cand)
            if len(selected) >= max_candidates:
                break
        return selected

    @staticmethod
    def _build_magic_conditions(kind: TargetKind, raw_bytes: bytes) -> list[str]:
        conds: list[str] = []
        if kind in (TargetKind.NATIVE_PE, TargetKind.DOTNET) and raw_bytes.startswith(b"MZ"):
            conds.append("uint16(0) == 0x5A4D")
            if len(raw_bytes) >= 0x40:
                e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
                if e_lfanew + 4 <= len(raw_bytes) and raw_bytes[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                    conds.append("uint32(uint32(0x3C)) == 0x00004550")
        elif kind == TargetKind.NATIVE_ELF and raw_bytes.startswith(b"\x7fELF"):
            conds.append("uint32(0) == 0x464C457F")
        elif kind in (TargetKind.ANDROID_APK, TargetKind.ARCHIVE) and raw_bytes.startswith(b"PK\x03\x04"):
            conds.append("uint32(0) == 0x04034B50")
        return conds

    @staticmethod
    def _wrap_imports(rule_body: str, *, uses_pe: bool, uses_math: bool) -> str:
        prefix: list[str] = []
        if uses_pe:
            prefix.append('import "pe"')
        if uses_math:
            prefix.append('import "math"')
        return ("\n".join(prefix) + "\n\n" + rule_body) if prefix else rule_body

    def _render_yara_rule_body(
        self,
        *,
        rule_name: str,
        rule_tier: str,
        case: Case,
        evidence_ids: list[str],
        mitre_ids: list[str],
        magic_conds: list[str],
        filesize_cond: str,
        imphash: str | None,
        candidates: list[dict[str, Any]],
        hex_anchors: list[str],
        structural_conds: list[str],
        key_imports: list[tuple[str, str]],
        ep_stub_hex: str | None,
        use_math: bool,
        require_all: bool,
    ) -> tuple[str, bool, bool]:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        uses_pe = bool(imphash or structural_conds or key_imports)
        uses_math_eff = bool(use_math and any("math." in c for c in structural_conds))

        desc = (
            f"High-precision exact defensive YARA rule for {case.target.filename}"
            if rule_tier == "exact"
            else f"Generic family defensive YARA rule (no imphash) for {case.target.filename}"
        )

        lines: list[str] = [f"rule {rule_name} {{", "    meta:"]
        lines.append('        author = "ReAtlas"')
        lines.append(f'        tier = "{rule_tier}"')
        lines.append(f'        description = "{_escape_yara_meta(desc)}"')
        lines.append(f'        case_id = "{_escape_yara_meta(case.case_id)}"')
        lines.append(f'        sha256 = "{_escape_yara_meta(case.target.sha256)}"')
        lines.append(f'        target_kind = "{_escape_yara_meta(case.target.target_kind.value)}"')
        lines.append(f'        evidence_ids = "{_escape_yara_meta(",".join(evidence_ids[:15]) or "none")}"')
        lines.append(f'        date = "{date_str}"')
        lines.append(f'        mitre_attack = "{_escape_yara_meta(",".join(mitre_ids) or "none")}"')
        if imphash:
            lines.append(f'        imphash = "{_escape_yara_meta(imphash)}"')

        string_defs: list[str] = []
        str_idents: list[str] = []
        hex_idents: list[str] = []

        if ep_stub_hex:
            string_defs.append(f"        $ep_stub = {{ {ep_stub_hex} }}")

        for idx, cand in enumerate(candidates, start=1):
            ident = f"${cand['prefix']}_{idx}"
            lit = _escape_yara_string(cand["value"])
            mods = cand["modifiers"]
            string_defs.append(f'        {ident} = "{lit}" {mods}')
            str_idents.append(ident)

        for idx, hx in enumerate(hex_anchors, start=1):
            ident = f"$hex_{idx}"
            string_defs.append(f"        {ident} = {{ {hx} }}")
            hex_idents.append(ident)

        if string_defs:
            lines.append("")
            lines.append("    strings:")
            lines.extend(string_defs)

        cond_parts: list[str] = []
        cond_parts.extend(magic_conds)
        cond_parts.append(filesize_cond)
        if imphash:
            cond_parts.append(f'pe.imphash() == "{imphash}"')

        for sc in structural_conds:
            cond_parts.append(f"({sc})")

        if key_imports:
            imp_exprs = [f'pe.imports("{_escape_yara_meta(d)}", "{_escape_yara_meta(f)}")' for d, f in key_imports]
            if len(imp_exprs) == 1:
                cond_parts.append(imp_exprs[0])
            else:
                cond_parts.append("(" + " and ".join(imp_exprs) + ")")

        if ep_stub_hex:
            cond_parts.append("$ep_stub")

        if str_idents:
            if len(str_idents) == 1:
                cond_parts.append(str_idents[0])
            elif require_all or len(str_idents) <= 3:
                cond_parts.append(f"all of ({', '.join(str_idents)})")
            else:
                ratio = 0.75 if rule_tier == "exact" else 0.60
                threshold = max(2 if rule_tier == "family" else 3, int(math.ceil(len(str_idents) * ratio)))
                cond_parts.append(f"{threshold} of ({', '.join(str_idents)})")

        if hex_idents:
            if len(hex_idents) == 1:
                cond_parts.append(hex_idents[0])
            else:
                cond_parts.append(f"all of ({', '.join(hex_idents)})")

        lines.append("")
        lines.append("    condition:")
        lines.append("        " + " and\n        ".join(cond_parts))
        lines.append("}")
        lines.append("")
        return "\n".join(lines), uses_pe, uses_math_eff

    @staticmethod
    def _validate_rule(
        *,
        rule_source: str,
        target_path: Path,
        benign_files: list[Path],
    ) -> tuple[bool, bool, list[dict[str, Any]], str | None]:
        import yara

        try:
            compiled = yara.compile(source=rule_source)
        except Exception as exc:
            return False, False, [], str(exc)

        target_matches = yara_match_path(compiled, target_path, timeout=30)
        matched_target = len(target_matches) > 0

        false_positives: list[dict[str, Any]] = []
        for bpath in benign_files:
            try:
                bmatches = yara_match_path(compiled, bpath, timeout=15)
            except Exception:
                continue
            if bmatches:
                matched_sids: list[str] = []
                matched_rules: list[str] = []
                for m in bmatches:
                    rname = str(getattr(m, "rule", ""))
                    if rname and rname not in matched_rules:
                        matched_rules.append(rname)
                    for sm in getattr(m, "strings", []) or []:
                        ident = str(getattr(sm, "identifier", ""))
                        if ident and ident not in matched_sids:
                            matched_sids.append(ident)
                false_positives.append(
                    {
                        "path": str(bpath),
                        "filename": bpath.name,
                        "matched_rules": matched_rules,
                        "matched_strings": matched_sids,
                    }
                )

        return True, matched_target, false_positives, None

    @staticmethod
    def _resolve_benign_corpus(
        *,
        target_path: Path,
        target_sha256: str,
        target_size: int,
        extra_paths: list[str | Path] | None,
        include_defaults: bool,
    ) -> tuple[list[Path], list[str]]:
        candidates: list[Path] = []
        if include_defaults:
            candidates.extend(_sample_default_windows_benign_pes(_DEFAULT_CORPUS_TARGET))

        for item in extra_paths or []:
            p = Path(item).expanduser().resolve()
            if p.is_file():
                candidates.append(p)
            elif p.is_dir():
                try:
                    with os.scandir(p) as it:
                        dir_files = sorted(
                            (Path(e.path) for e in it if e.is_file(follow_symlinks=False)),
                            key=lambda x: x.name.lower(),
                        )
                    candidates.extend(dir_files[:_MAX_BENIGN_FILES])
                except OSError:
                    continue

        resolved_target = target_path.resolve()
        benign: list[Path] = []
        skipped_same: list[str] = []
        seen_paths: set[str] = set()

        for p in candidates:
            try:
                rp = p.resolve()
            except OSError:
                continue
            key = str(rp).lower()
            if key in seen_paths:
                continue
            seen_paths.add(key)

            try:
                st = rp.stat()
            except OSError:
                continue
            if st.st_size == 0 or st.st_size > _MAX_BENIGN_FILE_BYTES:
                continue

            if rp == resolved_target:
                skipped_same.append(rp.name)
                continue
            # Only hash benign files when byte size matches target (avoids hashing 100 unrelated PEs!)
            if st.st_size == target_size:
                try:
                    h = hashlib.sha256(rp.read_bytes()).hexdigest()
                    if h.lower() == target_sha256.lower():
                        skipped_same.append(rp.name)
                        continue
                except OSError:
                    continue

            benign.append(rp)
            if len(benign) >= _MAX_BENIGN_FILES:
                break

        return benign, skipped_same

    @staticmethod
    def _load_benign_blobs(benign_files: list[Path]) -> list[bytes]:
        blobs: list[bytes] = []
        for p in benign_files[:30]:
            try:
                blobs.append(p.read_bytes())
            except OSError:
                continue
        return blobs
