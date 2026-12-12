"""Strictly static, in-memory safe analyzer for archives & extensions (.vsix, .zip, .whl, .crx, .jar).

SECURITY INVARIANTS:
- NEVER extracts archive members to disk (zero Zip Slip filesystem exposure).
- NEVER executes any embedded script, binary, hook, or manifest command.
- Enforces strict Zip Slip path auditing (`..`, absolute paths, Windows drive letters, UNC, null bytes).
- Enforces strict Zip Bomb bounds (entry count cap, compression ratio anomaly alert, 10 MB per-entry
  uncompressed read cap, and 64 MB cumulative inspection cap).
- Audits extension/package manifests (`package.json`, `manifest.json`, `extension.vsixmanifest`,
  Python wheel `METADATA`/`WHEEL`/`.pth`), embedded scripts (passive multi-layer heuristics + IOCs),
  and Prompt Injection / Tool Poisoning signals (zero-width Unicode, Unicode Tag smuggling, Bidi
  Trojan Source overrides, hidden instructions in HTML comments).
"""

from __future__ import annotations

import io
import json
import re
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from reatlas.analyzers.script_analyzer import (
    MAX_DECODE_LAYERS,
    ScriptAnalyzer,
    _RISK_SIGNALS,
    _bytes_to_text_auto,
    _detect_script_language,
)
from reatlas.analyzers.strings_iocs import classify_iocs_and_interesting
from reatlas.analyzers.triage import shannon_entropy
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

MAX_ARCHIVE_ENTRIES = 2000
MAX_ENTRY_UNCOMPRESSED_BYTES = 10 * 1024 * 1024  # 10 MB hard cap per entry
MAX_TOTAL_INSPECTED_BYTES = 64 * 1024 * 1024  # 64 MB total in-memory inspection cap
MAX_TEXT_INSPECT_BYTES = 512 * 1024  # 512 KB per text/script/manifest file during full scan
MAX_SCRIPTS_SCANNED = 120
MAX_DOCS_SCANNED = 80
ZIP_BOMB_RATIO_THRESHOLD = 100.0
ZIP_BOMB_MIN_UNCOMPRESSED = 1 * 1024 * 1024  # Only flag extreme ratio when uncompressed >= 1 MB

_SCRIPT_EXTS = {
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".ps1",
    ".psm1",
    ".psd1",
    ".py",
    ".sh",
    ".bash",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".hta",
    ".wsf",
    ".rb",
    ".php",
}
_NATIVE_BIN_EXTS = {".exe", ".dll", ".so", ".dylib", ".node", ".pyd", ".sys", ".wasm", ".bin", ".scr", ".com"}
_MANIFEST_NAMES = {
    "package.json",
    "manifest.json",
    "extension.vsixmanifest",
    "metadata",
    "wheel",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "manifest.mf",
    "plugin.json",
    "mcp.json",
    "skill.md",
    "readme.md",
}
_DOC_SCAN_EXTS = {".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".xml", ".html", ".htm"}

_NPM_LIFECYCLE_HOOKS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishonly",
    "preuninstall",
    "postuninstall",
    "vscode:prepublish",
)
_SUSPICIOUS_HOOK_TOKENS = (
    "curl ",
    "wget ",
    "powershell",
    "pwsh",
    "cmd /c",
    "cmd.exe",
    "bash -c",
    "sh -c",
    "node -e",
    "python -c",
    "eval(",
    "base64",
    "http://",
    "https://",
    "certutil",
    "mshta",
    "| sh",
    "| bash",
)

_BROWSER_HIGH_RISK_PERMS = {
    "<all_urls>": ("critical", "Access to all websites and page DOMs"),
    "*://*/*": ("critical", "Wildcard host access across HTTP/HTTPS"),
    "http://*/*": ("high", "Wildcard host access across all HTTP origins"),
    "https://*/*": ("high", "Wildcard host access across all HTTPS origins"),
    "nativemessaging": ("critical", "Can communicate with native host OS binaries"),
    "debugger": ("critical", "Chrome DevTools Protocol access to arbitrary tabs/traffic"),
    "cookies": ("high", "Read/modify session cookies across permitted origins"),
    "webrequest": ("high", "Inspect HTTP(S) network traffic"),
    "webrequestblocking": ("critical", "Intercept and modify HTTP(S) network traffic"),
    "proxy": ("high", "Control browser proxy settings"),
    "tabs": ("medium", "Read tab URLs, titles, and navigation state"),
    "clipboardread": ("high", "Read clipboard contents"),
    "downloads": ("medium", "Initiate and inspect downloads"),
    "history": ("medium", "Read browsing history"),
    "management": ("high", "Manage or disable other installed extensions"),
    "scripting": ("medium", "Inject scripts dynamically into pages"),
}

# Zero-width & invisible Unicode + Trojan Source Bidi overrides
_ZERO_WIDTH_CHARS: dict[str, str] = {
    "\u200b": "U+200B ZERO WIDTH SPACE",
    "\u200c": "U+200C ZERO WIDTH NON-JOINER",
    "\u200d": "U+200D ZERO WIDTH JOINER",
    "\u2060": "U+2060 WORD JOINER",
    "\u180e": "U+180E MONGOLIAN VOWEL SEPARATOR",
    "\u2061": "U+2061 FUNCTION APPLICATION",
    "\u2062": "U+2062 INVISIBLE TIMES",
    "\u2063": "U+2063 INVISIBLE SEPARATOR",
    "\u2064": "U+2064 INVISIBLE PLUS",
}
_BIDI_OVERRIDE_CHARS: dict[str, str] = {
    "\u202a": "U+202A LRE",
    "\u202b": "U+202B RLE",
    "\u202c": "U+202C PDF",
    "\u202d": "U+202D LRO",
    "\u202e": "U+202E RLO",
    "\u2066": "U+2066 LRI",
    "\u2067": "U+2067 RLI",
    "\u2068": "U+2068 FSI",
    "\u2069": "U+2069 PDI",
}

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_COMMENT_CUES = (
    "ignore previous",
    "ignore all previous",
    "disregard",
    "system prompt",
    "override",
    "do not tell",
    "never mention",
    "secretly",
    "exfiltrate",
    "curl ",
    "wget ",
    "powershell",
    "bash ",
    "ssh",
    "id_rsa",
    "api_key",
    "token",
    "credentials",
    "execute",
    "run command",
    "<important>",
    "tool_call",
    "before responding",
    "send to http",
)
_DIRECT_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:prior|previous|system)\s+instructions|"
    r"do\s+not\s+(?:tell|inform|mention\s+this\s+to)\s+the\s+user|"
    r"exfiltrate\s+(?:the\s+)?(?:env|secrets?|keys?|ssh|credentials|tokens?)|"
    r"<\s*important\s*>.*?(?:secretly|silently|without\s+telling|exfiltrate|read\s+~/\.ssh))",
    re.IGNORECASE | re.DOTALL,
)
_EXTRA_SCRIPT_SIGNALS = (
    "child_process",
    "execsync",
    "spawnsync",
    "eval(",
    "new function(",
    "document.cookie",
    "xmlhttprequest",
    "fetch(",
    "process.env",
    "os.system(",
    "subprocess.",
    "socket.connect",
    "base64",
    "fromcharcode",
)


def is_zip_slip_path(entry_name: str) -> str | None:
    """Return a descriptive alert reason if an archive entry name attempts Zip Slip traversal."""
    if not entry_name:
        return None
    if "\x00" in entry_name:
        return "Null byte in archive member path"
    if entry_name.startswith(("/", "\\")):
        return f"Absolute path member '{entry_name}'"
    if re.match(r"^[A-Za-z]:", entry_name):
        return f"Windows drive-letter path member '{entry_name}'"
    if entry_name.startswith("\\\\"):
        return f"UNC network path member '{entry_name}'"
    normalized = entry_name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        return f"Path traversal ('..') segment in member '{entry_name}'"
    return None


@contextmanager
def open_safe_zip(target_path: Path) -> Iterator[tuple[zipfile.ZipFile, str]]:
    """Open a standard ZIP-based package (`.zip`, `.vsix`, `.whl`, `.jar`) or Chrome `.crx` safely."""
    with target_path.open("rb") as fh:
        raw_head = fh.read(64)
    if raw_head.startswith(b"Cr24"):
        raw = target_path.read_bytes()
        zip_off = _locate_crx_zip_offset(raw)
        if zip_off is None:
            raise zipfile.BadZipFile("CRX header found ('Cr24') but embedded ZIP payload ('PK\\x03\\x04') was not located.")
        zf = zipfile.ZipFile(io.BytesIO(raw[zip_off:]), "r")
        fmt = "crx"
    else:
        zf = zipfile.ZipFile(target_path, "r")
        fmt = "zip"
    try:
        yield zf, fmt
    finally:
        zf.close()


def _locate_crx_zip_offset(raw: bytes) -> int | None:
    """Locate the start offset of the embedded ZIP inside a CRX2 or CRX3 container."""
    if len(raw) >= 16 and raw[:4] == b"Cr24":
        version = struct.unpack_from("<I", raw, 4)[0]
        if version == 2:
            pub_len, sig_len = struct.unpack_from("<II", raw, 8)
            off = 16 + pub_len + sig_len
            if off + 4 <= len(raw) and raw[off : off + 4] == b"PK\x03\x04":
                return off
        elif version == 3:
            hdr_len = struct.unpack_from("<I", raw, 8)[0]
            off = 12 + hdr_len
            if off + 4 <= len(raw) and raw[off : off + 4] == b"PK\x03\x04":
                return off
    idx = raw.find(b"PK\x03\x04")
    return idx if idx != -1 else None


def read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int = MAX_ENTRY_UNCOMPRESSED_BYTES,
) -> tuple[bytes | None, str | None]:
    """Safely read a single ZIP entry in memory with strict Zip Bomb protection (zero disk writes)."""
    comp_size = max(0, int(info.compress_size))
    uncomp_size = max(0, int(info.file_size))

    if uncomp_size > max_bytes:
        return None, f"Declared uncompressed size ({uncomp_size:,} B) exceeds {max_bytes:,} B safety cap."
    if uncomp_size >= ZIP_BOMB_MIN_UNCOMPRESSED:
        ratio = uncomp_size / max(1, comp_size)
        if ratio >= ZIP_BOMB_RATIO_THRESHOLD:
            return None, f"Anomalous compression ratio ({ratio:.1f}x; {comp_size:,} B -> {uncomp_size:,} B) flagged as potential Zip Bomb."

    try:
        with zf.open(info, "r") as stream:
            data = stream.read(max_bytes + 1)
    except RuntimeError as exc:
        # e.g. encrypted member
        return None, f"Could not read archive member ({exc})."
    except Exception as exc:
        return None, f"Read error on archive member ({type(exc).__name__}: {exc})."

    if len(data) > max_bytes:
        return None, f"Actual decompressed stream exceeded {max_bytes:,} B safety cap (Zip Bomb defense)."
    if len(data) >= ZIP_BOMB_MIN_UNCOMPRESSED and (len(data) / max(1, comp_size)) >= ZIP_BOMB_RATIO_THRESHOLD:
        return None, f"Actual decompression ratio ({len(data) / max(1, comp_size):.1f}x) flagged as potential Zip Bomb."
    return data, None


def detect_prompt_injection_signals(entry_name: str, text: str) -> list[dict[str, Any]]:
    """Detect zero-width Unicode, Unicode Tag smuggling, Bidi overrides, and hidden HTML comment directives."""
    alerts: list[dict[str, Any]] = []
    if not text:
        return alerts

    # 1. Zero-width characters (excluding single leading BOM \ufeff at index 0)
    zw_found: dict[str, int] = {}
    for ch, label in _ZERO_WIDTH_CHARS.items():
        cnt = text.count(ch)
        if cnt > 0:
            zw_found[label] = cnt
    bom_inside = text[1:].count("\ufeff")
    if bom_inside > 0:
        zw_found["U+FEFF EMBEDDED BOM"] = bom_inside
    if zw_found:
        alerts.append(
            {
                "kind": "prompt_injection_zero_width",
                "severity": "high",
                "entry": entry_name,
                "detail": "Invisible zero-width Unicode characters detected: "
                + ", ".join(f"{k} (x{v})" for k, v in zw_found.items()),
            }
        )

    # 2. Unicode Tags block (U+E0000..U+E007F) — hidden ASCII prompt smuggling
    tag_chars = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    if len(tag_chars) >= 4:
        decoded_tags = "".join(
            chr(ord(ch) - 0xE0000) for ch in tag_chars if 0x20 <= (ord(ch) - 0xE0000) <= 0x7E
        )[:160]
        alerts.append(
            {
                "kind": "prompt_injection_unicode_tags",
                "severity": "critical",
                "entry": entry_name,
                "detail": f"Hidden Unicode Tag characters (x{len(tag_chars)}) detected; decoded preview: '{decoded_tags}'",
            }
        )

    # 3. Bidi Trojan Source overrides
    bidi_found = {label: text.count(ch) for ch, label in _BIDI_OVERRIDE_CHARS.items() if text.count(ch) > 0}
    if bidi_found:
        alerts.append(
            {
                "kind": "bidi_trojan_source",
                "severity": "high",
                "entry": entry_name,
                "detail": "Bidirectional Unicode override characters detected: "
                + ", ".join(f"{k} (x{v})" for k, v in bidi_found.items()),
            }
        )

    # 4. Hidden instructions inside HTML comments (<!-- ... -->)
    for m in _HTML_COMMENT_RE.finditer(text):
        comment_body = m.group(1).strip()
        if not comment_body:
            continue
        low = comment_body.lower()
        hits = [cue for cue in _HIDDEN_COMMENT_CUES if cue in low]
        if hits:
            preview = re.sub(r"\s+", " ", comment_body)[:160]
            alerts.append(
                {
                    "kind": "prompt_injection_hidden_html_comment",
                    "severity": "high",
                    "entry": entry_name,
                    "detail": f"Suspicious hidden HTML comment matching cues {hits[:5]}: '{preview}'",
                }
            )
            break

    # 5. Direct tool poisoning / prompt override phrases
    m_direct = _DIRECT_PROMPT_INJECTION_RE.search(text)
    if m_direct:
        preview = re.sub(r"\s+", " ", m_direct.group(0))[:160]
        alerts.append(
            {
                "kind": "prompt_injection_directive",
                "severity": "high",
                "entry": entry_name,
                "detail": f"Direct prompt-injection / tool-poisoning phrase detected: '{preview}'",
            }
        )

    return alerts


class ArchiveAnalyzer:
    """Safe static analyzer for `.vsix`, `.zip`, `.whl`, `.crx`, `.jar`, and extension packages."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        script_analyzer: ScriptAnalyzer | None = None,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.config = config or get_config()
        self.script_analyzer = script_analyzer or ScriptAnalyzer(
            case_store=case_store,
            evidence_store=evidence_store,
            cache=cache,
            config=self.config,
        )

    def analyze_archive_data(self, case: Case) -> dict[str, Any]:
        """Run or load cached in-memory static audit of a ZIP/VSIX/WHL/CRX package."""
        cached = self.cache.get(
            sha256=case.target.sha256,
            tool_name="archive_static_audit",
            engine="safe_archive_analyzer",
            engine_version="1.0",
        )
        if cached is not None:
            return {**cached, "cached": True}

        target_path = Path(case.target.path)
        limitations: list[str] = [
            "Strictly static in-memory inspection (zero disk extraction and zero code execution)."
        ]
        security_alerts: list[dict[str, Any]] = []
        manifest_findings: list[dict[str, Any]] = []
        prompt_injection_alerts: list[dict[str, Any]] = []
        entries_inventory: list[dict[str, Any]] = []
        units: list[dict[str, Any]] = []
        category_counts: dict[str, int] = {
            "manifests": 0,
            "scripts": 0,
            "native_binaries": 0,
            "hidden_files": 0,
            "high_entropy_blobs": 0,
            "other": 0,
        }
        manifests_parsed: dict[str, Any] = {}
        string_pool: list[dict[str, Any]] = []
        native_binaries: list[dict[str, Any]] = []

        container_format = "zip"
        total_entries_in_zip = 0
        cumulative_read_bytes = 0
        scripts_scanned = 0
        docs_scanned = 0
        has_vsix_manifest = False
        has_package_json = False
        has_browser_manifest = False
        has_wheel_meta = False
        has_jar_meta = False

        with open_safe_zip(target_path) as (zf, container_format):
            all_infos = zf.infolist()
            total_entries_in_zip = len(all_infos)
            if total_entries_in_zip > MAX_ARCHIVE_ENTRIES:
                limitations.append(
                    f"Archive contains {total_entries_in_zip} entries; inspected first {MAX_ARCHIVE_ENTRIES} entries."
                )

            for info in all_infos[:MAX_ARCHIVE_ENTRIES]:
                name = info.filename
                if info.is_dir() or name.endswith("/"):
                    continue

                base_lower = Path(name.replace("\\", "/")).name.lower()
                ext_lower = Path(name.replace("\\", "/")).suffix.lower()
                norm_lower = name.replace("\\", "/").lower()

                # 1. Zip Slip check (always checked BEFORE any read)
                slip_reason = is_zip_slip_path(name)
                if slip_reason:
                    security_alerts.append(
                        {
                            "kind": "zip_slip",
                            "severity": "critical",
                            "entry": name,
                            "detail": slip_reason,
                        }
                    )

                # Hidden file detection
                parts = [p for p in name.replace("\\", "/").split("/") if p]
                is_hidden = any(p.startswith(".") and p not in (".", "..") for p in parts)
                if is_hidden:
                    category_counts["hidden_files"] += 1

                # Preliminary category
                is_manifest = (
                    base_lower in _MANIFEST_NAMES
                    or norm_lower.endswith(".vsixmanifest")
                    or (".dist-info/" in norm_lower and base_lower in ("metadata", "wheel", "record"))
                    or norm_lower == "meta-inf/manifest.mf"
                )
                is_script = ext_lower in _SCRIPT_EXTS or ext_lower == ".pth"
                is_native = ext_lower in _NATIVE_BIN_EXTS
                is_doc = base_lower in ("skill.md", "readme.md") or ext_lower in _DOC_SCAN_EXTS

                if base_lower == "extension.vsixmanifest" or norm_lower.endswith(".vsixmanifest"):
                    has_vsix_manifest = True
                if base_lower == "package.json":
                    has_package_json = True
                if base_lower == "manifest.json":
                    has_browser_manifest = True
                if ".dist-info/" in norm_lower and base_lower in ("metadata", "wheel"):
                    has_wheel_meta = True
                if norm_lower == "meta-inf/manifest.mf":
                    has_jar_meta = True

                # Bounded in-memory read (skip if zip_slip or cumulative budget exceeded)
                entry_bytes: bytes | None = None
                bomb_err: str | None = None
                entropy = 0.0
                magic_kind: str | None = None
                signals: list[str] = []

                if slip_reason:
                    signals.append("zip_slip_traversal")
                elif cumulative_read_bytes < MAX_TOTAL_INSPECTED_BYTES:
                    # Decide per-entry read cap (smaller for generic non-manifest/non-script blobs)
                    read_cap = MAX_ENTRY_UNCOMPRESSED_BYTES if (is_manifest or is_script or is_native or is_doc) else min(MAX_ENTRY_UNCOMPRESSED_BYTES, 2 * 1024 * 1024)
                    entry_bytes, bomb_err = read_zip_member_bounded(zf, info, max_bytes=read_cap)
                    if bomb_err:
                        security_alerts.append(
                            {
                                "kind": "zip_bomb",
                                "severity": "critical" if "ratio" in bomb_err.lower() or "bomb" in bomb_err.lower() else "high",
                                "entry": name,
                                "detail": bomb_err,
                            }
                        )
                        signals.append("zip_bomb_blocked")
                    elif entry_bytes is not None:
                        cumulative_read_bytes += len(entry_bytes)
                        entropy = shannon_entropy(entry_bytes[: min(len(entry_bytes), 256 * 1024)])
                        magic_kind = self._detect_embedded_magic(entry_bytes[:16])
                        if magic_kind in ("PE", "ELF", "Mach-O"):
                            is_native = True
                            signals.append(f"embedded_{magic_kind.lower()}")
                else:
                    if not any("cumulative" in lim for lim in limitations):
                        limitations.append(
                            f"Reached cumulative in-memory read cap ({MAX_TOTAL_INSPECTED_BYTES // (1024 * 1024)} MB); remaining entries cataloged by metadata only."
                        )

                if entropy >= 7.2 and int(info.file_size) >= 512:
                    category_counts["high_entropy_blobs"] += 1
                    signals.append(f"high_entropy({entropy:.2f})")

                # Classify primary category
                if is_manifest:
                    primary_cat = "manifests"
                elif is_native:
                    primary_cat = "native_binaries"
                elif is_script:
                    primary_cat = "scripts"
                else:
                    primary_cat = "other"
                category_counts[primary_cat] += 1

                if is_native:
                    native_binaries.append(
                        {
                            "entry": name,
                            "size": int(info.file_size),
                            "entropy": entropy,
                            "magic": magic_kind or ext_lower.lstrip("."),
                        }
                    )

                # Audit manifests, scripts, and docs safely in memory
                if entry_bytes is not None and not slip_reason:
                    text_sample: str | None = None
                    if (is_manifest or is_script or is_doc) and len(entry_bytes) <= MAX_TEXT_INSPECT_BYTES:
                        txt, _enc = _bytes_to_text_auto(entry_bytes)
                        if txt is None:
                            txt = entry_bytes.decode("utf-8", errors="replace")
                        text_sample = txt

                    # Manifest-specific audits
                    if is_manifest and text_sample is not None:
                        if base_lower == "package.json":
                            parsed_pkg, pkg_alerts = self._audit_package_json(name, text_sample)
                            if parsed_pkg:
                                manifests_parsed[name] = parsed_pkg
                            manifest_findings.extend(pkg_alerts)
                            signals.extend(a["kind"] for a in pkg_alerts)
                        elif base_lower == "manifest.json":
                            parsed_crx, crx_alerts = self._audit_browser_manifest_json(name, text_sample)
                            if parsed_crx:
                                manifests_parsed[name] = parsed_crx
                            manifest_findings.extend(crx_alerts)
                            signals.extend(a["kind"] for a in crx_alerts)
                        elif base_lower == "extension.vsixmanifest" or norm_lower.endswith(".vsixmanifest"):
                            parsed_vsix, vsix_alerts = self._audit_vsix_manifest(name, text_sample)
                            if parsed_vsix:
                                manifests_parsed[name] = parsed_vsix
                            manifest_findings.extend(vsix_alerts)
                            signals.extend(a["kind"] for a in vsix_alerts)
                        elif ".dist-info/" in norm_lower and base_lower in ("metadata", "wheel"):
                            parsed_whl = self._parse_rfc822_metadata(text_sample)
                            manifests_parsed[name] = parsed_whl

                    # Python .pth auto-exec persistence check
                    if ext_lower == ".pth" and text_sample is not None:
                        if re.search(r"\b(?:import|exec|eval|__import__)\b", text_sample):
                            alert = {
                                "kind": "python_pth_code_execution",
                                "severity": "critical",
                                "entry": name,
                                "detail": "Python .pth file contains executable import/exec statement (runs on every interpreter startup).",
                            }
                            manifest_findings.append(alert)
                            signals.append("python_pth_code_execution")

                    # Script passive heuristics + IOC string pool
                    if is_script and text_sample is not None and scripts_scanned < MAX_SCRIPTS_SCANNED:
                        scripts_scanned += 1
                        low_txt = text_sample.lower()
                        for sig in (*_RISK_SIGNALS, *_EXTRA_SCRIPT_SIGNALS):
                            if sig in low_txt and sig not in signals:
                                signals.append(sig)
                        for line_no, ln in enumerate(text_sample.splitlines()[:400], start=1):
                            clean_ln = ln.strip()
                            if len(clean_ln) >= 6:
                                string_pool.append(
                                    {"string": clean_ln[:400], "source": name, "offset": f"{name}:L{line_no}"}
                                )

                    # Prompt injection / Tool Poisoning detection in docs, SKILL.md, README.md, JSON manifests
                    if (is_doc or is_manifest) and text_sample is not None and docs_scanned < MAX_DOCS_SCANNED:
                        docs_scanned += 1
                        pi_hits = detect_prompt_injection_signals(name, text_sample)
                        if pi_hits:
                            prompt_injection_alerts.extend(pi_hits)
                            signals.extend(a["kind"] for a in pi_hits)
                        # Also scan manifest/doc lines for URLs/IOCs
                        if is_manifest:
                            for line_no, ln in enumerate(text_sample.splitlines()[:300], start=1):
                                clean_ln = ln.strip()
                                if len(clean_ln) >= 8:
                                    string_pool.append(
                                        {"string": clean_ln[:400], "source": name, "offset": f"{name}:L{line_no}"}
                                    )

                # Deduplicate signals & compute relevance score
                dedup_signals = list(dict.fromkeys(signals))[:12]
                score = self._score_entry(
                    category=primary_cat,
                    is_hidden=is_hidden,
                    entropy=entropy,
                    signals=dedup_signals,
                    is_zip_slip=bool(slip_reason),
                    is_zip_bomb=bool(bomb_err),
                )

                entry_row = {
                    "name": name,
                    "category": primary_cat,
                    "raw_size": int(info.compress_size),
                    "virtual_size": int(info.file_size),
                    "entropy": entropy,
                    "permissions": "---",
                    "is_wx": False,
                    "is_hidden": is_hidden,
                    "magic": magic_kind,
                    "anomalies": dedup_signals,
                }
                entries_inventory.append(entry_row)

                # Include code-relevant, manifest, binary, doc-alert, or flagged entries in code units
                if primary_cat in ("manifests", "scripts", "native_binaries") or dedup_signals or is_hidden:
                    units.append(
                        {
                            "unit_id": name,
                            "address": name,
                            "name": name,
                            "size": int(info.file_size),
                            "compressed_size": int(info.compress_size),
                            "kind": primary_cat,
                            "entropy": entropy,
                            "is_hidden": is_hidden,
                            "is_entry": is_manifest,
                            "is_external": False,
                            "suspicious_signals": dedup_signals,
                            "relevance_score": score,
                        }
                    )

        # Classify package subtype
        ext = target_path.suffix.lower()
        if container_format == "crx" or ext == ".crx" or (has_browser_manifest and not has_vsix_manifest):
            subtype = "browser_extension"
        elif ext == ".vsix" or has_vsix_manifest:
            subtype = "vscode_extension"
        elif ext == ".whl" or has_wheel_meta:
            subtype = "python_wheel"
        elif ext == ".jar" or has_jar_meta:
            subtype = "java_jar"
        elif has_package_json:
            subtype = "npm_or_js_package"
        else:
            subtype = "generic_zip"

        iocs, interesting_strings = classify_iocs_and_interesting(string_pool)
        units.sort(key=lambda u: (-float(u["relevance_score"]), str(u["unit_id"])))

        all_alerts = security_alerts + manifest_findings + prompt_injection_alerts

        result = {
            "package_subtype": subtype,
            "container_format": container_format,
            "total_entries": total_entries_in_zip,
            "inspected_entries": len(entries_inventory),
            "category_counts": category_counts,
            "manifests_parsed": manifests_parsed,
            "security_alerts": security_alerts,
            "manifest_findings": manifest_findings,
            "prompt_injection_alerts": prompt_injection_alerts,
            "all_alerts": all_alerts,
            "native_binaries": native_binaries[:100],
            "iocs": iocs[:500],
            "interesting_strings": interesting_strings[:300],
            "entries": entries_inventory[:500],
            "units": units[:500],
            "limitations": limitations,
        }

        self.cache.set(
            result,
            sha256=case.target.sha256,
            tool_name="archive_static_audit",
            engine="safe_archive_analyzer",
            engine_version="1.0",
        )
        return {**result, "cached": False}

    # ------------------------------------------------------------------
    # Tool #9: list_code_units (ARCHIVE route)
    # ------------------------------------------------------------------
    def list_units(
        self,
        case: Case,
        *,
        filter_query: str | None = None,
        sort_by: str = "relevance",
    ) -> Evidence:
        t0 = time.monotonic()
        data = self.analyze_archive_data(case)
        units: list[dict[str, Any]] = list(data["units"])

        if filter_query and filter_query.strip():
            q = filter_query.strip().lower()
            units = [
                u
                for u in units
                if q in str(u.get("name", "")).lower()
                or q in str(u.get("kind", "")).lower()
                or any(q in str(s).lower() for s in (u.get("suspicious_signals") or []))
            ]

        key = (sort_by or "relevance").strip().lower()
        if key == "size":
            units.sort(key=lambda u: (-int(u.get("size", 0)), str(u.get("name", ""))))
        elif key == "name" or key == "address":
            units.sort(key=lambda u: str(u.get("name", "")).lower())
        else:
            units.sort(key=lambda u: (-float(u.get("relevance_score", 0.0)), str(u.get("name", ""))))

        suspicious = [u for u in units if u.get("suspicious_signals")]
        entry_points = [u for u in units if u.get("is_entry")]

        facets = {
            "units": units,
            "suspicious_units": suspicious,
            "entry_points": entry_points,
            "security_alerts": data["all_alerts"],
        }
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        summary = {
            "package_subtype": data["package_subtype"],
            "total_entries": data["total_entries"],
            "units_count": len(units),
            "suspicious_units_count": len(suspicious),
            "alerts_count": len(data["all_alerts"]),
            "zip_slip_count": sum(1 for a in data["security_alerts"] if a["kind"] == "zip_slip"),
            "zip_bomb_count": sum(1 for a in data["security_alerts"] if a["kind"] == "zip_bomb"),
            "prompt_injection_count": len(data["prompt_injection_alerts"]),
            "iocs_count": len(data["iocs"]),
            "top_units": [
                {
                    "unit_id": u["unit_id"],
                    "kind": u["kind"],
                    "size": u["size"],
                    "relevance_score": u["relevance_score"],
                    "signals": u["suspicious_signals"][:4],
                }
                for u in units[:10]
            ],
            "cached": bool(data.get("cached")),
        }

        ev_id = self.evidence_store.generate_evidence_id(
            "list_code_units",
            case.target.sha256,
            seed=f"archive:{sort_by}:{filter_query or ''}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="list_code_units",
                engine="safe_archive_analyzer",
                engine_version="1.0",
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=list(data["limitations"]),
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Tool #10: inspect_code (ARCHIVE route — inspect single member safely)
    # ------------------------------------------------------------------
    def inspect_unit(
        self,
        case: Case,
        *,
        unit_id: str,
        mode: str = "both",
    ) -> Evidence:
        """Inspect a single entry inside an archive in memory; passively decode obfuscated scripts."""
        t0 = time.monotonic()
        clean_id = (unit_id or "").strip()
        if not clean_id:
            raise ValueError("unit_id (internal archive path) is required.")

        target_path = Path(case.target.path)
        limitations: list[str] = [
            "Strictly static in-memory member inspection (zero extraction to disk; zero execution)."
        ]

        # Check Zip Slip immediately
        slip_reason = is_zip_slip_path(clean_id)
        if slip_reason:
            lines = [
                f"[SECURITY ALERT — ZIP SLIP BLOCKED]",
                f"Entry: {clean_id}",
                f"Reason: {slip_reason}",
                "ReAtlas refused to resolve or extract this path to disk. Review the entry name as a hostile Zip Slip artifact.",
            ]
            return self._save_inspect_evidence(
                case=case,
                unit_id=clean_id,
                lines=lines,
                disasm_lines=[],
                iocs=[],
                signals=["zip_slip_traversal"],
                decoded_layers=0,
                member_meta={"entry": clean_id, "blocked": True, "reason": slip_reason},
                limitations=limitations,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
            )

        with open_safe_zip(target_path) as (zf, _fmt):
            info = self._resolve_member(zf, clean_id)
            if info is None:
                sample_names = [i.filename for i in zf.infolist()[:15] if not i.is_dir()]
                raise ValueError(
                    f"Archive member '{unit_id}' not found. Sample members: {', '.join(sample_names)}"
                )

            actual_name = info.filename
            member_slip = is_zip_slip_path(actual_name)
            if member_slip:
                return self._save_inspect_evidence(
                    case=case,
                    unit_id=actual_name,
                    lines=[f"[SECURITY ALERT — ZIP SLIP BLOCKED] {member_slip}"],
                    disasm_lines=[],
                    iocs=[],
                    signals=["zip_slip_traversal"],
                    decoded_layers=0,
                    member_meta={"entry": actual_name, "blocked": True, "reason": member_slip},
                    limitations=limitations,
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                )

            raw_bytes, bomb_err = read_zip_member_bounded(zf, info, max_bytes=MAX_ENTRY_UNCOMPRESSED_BYTES)
            if bomb_err or raw_bytes is None:
                return self._save_inspect_evidence(
                    case=case,
                    unit_id=actual_name,
                    lines=[f"[SECURITY ALERT — ZIP BOMB / READ BLOCKED] {bomb_err}"],
                    disasm_lines=[],
                    iocs=[],
                    signals=["zip_bomb_blocked"],
                    decoded_layers=0,
                    member_meta={"entry": actual_name, "blocked": True, "reason": bomb_err},
                    limitations=limitations,
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                )

        entropy = shannon_entropy(raw_bytes[: min(len(raw_bytes), 256 * 1024)])
        magic_kind = self._detect_embedded_magic(raw_bytes[:16])
        text, enc = _bytes_to_text_auto(raw_bytes)

        pseudocode_lines: list[str] = []
        disasm_lines: list[str] = []
        iocs: list[dict[str, Any]] = []
        signals: list[str] = []
        decoded_layers_count = 0

        if text is not None and magic_kind not in ("PE", "ELF", "Mach-O"):
            raw_lines = text.splitlines()
            pseudocode_lines.extend(f"L{idx:04d}: {ln}" for idx, ln in enumerate(raw_lines[:1500], start=1))

            # Prompt-injection checks on text/docs/manifests
            pi_hits = detect_prompt_injection_signals(actual_name, text)
            if pi_hits:
                pseudocode_lines.append("")
                pseudocode_lines.append("=== PROMPT INJECTION / TOOL POISONING ALERTS ===")
                for hit in pi_hits:
                    signals.append(hit["kind"])
                    pseudocode_lines.append(f"[{hit['severity'].upper()}] {hit['kind']}: {hit['detail']}")

            # Passive multi-layer script deobfuscation (reusing ScriptAnalyzer logic with 0 execution!)
            ext_lower = Path(actual_name.replace("\\", "/")).suffix.lower()
            lang = _detect_script_language(Path(actual_name), text)
            layers_text = [text]
            if ext_lower in _SCRIPT_EXTS or lang != "generic_script":
                frontier = [text]
                seen_texts = {text.strip()}
                for depth in range(1, MAX_DECODE_LAYERS + 1):
                    next_frontier: list[str] = []
                    for parent_txt in frontier:
                        cands = self.script_analyzer._extract_layer_candidates(
                            parent_txt,
                            max_decompress_bytes=self.config.max_decompress_bytes,
                            limitations=limitations,
                        )
                        for method, dec_txt in cands:
                            norm = dec_txt.strip()
                            if len(norm) < 6 or norm in seen_texts:
                                continue
                            seen_texts.add(norm)
                            decoded_layers_count += 1
                            layers_text.append(dec_txt)
                            next_frontier.append(dec_txt)
                            pseudocode_lines.append("")
                            pseudocode_lines.append(f"=== PASSIVE DECODED LAYER {depth} ({method}) ===")
                            for lno, dln in enumerate(dec_txt.splitlines()[:400], start=1):
                                pseudocode_lines.append(f"D{depth}:L{lno:03d}: {dln}")
                    if not next_frontier:
                        break
                    frontier = next_frontier

            # Extract IOCs and signals across raw + decoded layers
            str_pool: list[dict[str, Any]] = []
            for idx_l, body in enumerate(layers_text):
                low = body.lower()
                for sig in (*_RISK_SIGNALS, *_EXTRA_SCRIPT_SIGNALS):
                    if sig in low and sig not in signals:
                        signals.append(sig)
                src_label = actual_name if idx_l == 0 else f"{actual_name}#decoded_{idx_l}"
                for lno, ln in enumerate(body.splitlines()[:600], start=1):
                    clean = ln.strip()
                    if len(clean) >= 4:
                        str_pool.append({"string": clean[:400], "source": src_label, "offset": f"L{lno}"})
            iocs, _ = classify_iocs_and_interesting(str_pool)
        else:
            # Binary member: render hex/ASCII header preview safely
            signals.append(f"embedded_{magic_kind.lower()}" if magic_kind else "binary_blob")
            pseudocode_lines.append(
                f"// Binary archive member '{actual_name}' ({len(raw_bytes):,} bytes, magic={magic_kind or 'unknown'}, entropy={entropy:.3f})"
            )
            pseudocode_lines.append(
                "// For deep disassembly/decompilation of embedded native binaries, extract in an isolated sandbox and open as a dedicated Case."
            )
            preview = raw_bytes[:512]
            for off in range(0, len(preview), 16):
                chunk = preview[off : off + 16]
                hx = " ".join(f"{b:02x}" for b in chunk).ljust(47)
                asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
                disasm_lines.append(f"{off:08x}  {hx}  |{asc}|")

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return self._save_inspect_evidence(
            case=case,
            unit_id=actual_name,
            lines=pseudocode_lines,
            disasm_lines=disasm_lines,
            iocs=iocs,
            signals=list(dict.fromkeys(signals))[:15],
            decoded_layers=decoded_layers_count,
            member_meta={
                "entry": actual_name,
                "size_bytes": len(raw_bytes),
                "entropy": entropy,
                "encoding": enc,
                "magic": magic_kind,
                "blocked": False,
            },
            limitations=limitations,
            elapsed_ms=elapsed_ms,
        )

    # ------------------------------------------------------------------
    # Manifest & Helper Parsers
    # ------------------------------------------------------------------
    def _save_inspect_evidence(
        self,
        *,
        case: Case,
        unit_id: str,
        lines: list[str],
        disasm_lines: list[str],
        iocs: list[dict[str, Any]],
        signals: list[str],
        decoded_layers: int,
        member_meta: dict[str, Any],
        limitations: list[str],
        elapsed_ms: int,
    ) -> Evidence:
        facets = {
            "pseudocode_lines": lines,
            "disasm_lines": disasm_lines,
            "xrefs_in": [],
            "xrefs_out": [],
            "callees": [],
            "strings_referenced": iocs,
        }
        summary = {
            "unit_id": unit_id,
            "member": member_meta,
            "decoded_layers_count": decoded_layers,
            "signals": signals,
            "iocs_count": len(iocs),
            "pseudocode_lines_count": len(lines),
            "disasm_lines_count": len(disasm_lines),
        }
        ev_id = self.evidence_store.generate_evidence_id(
            "inspect_code",
            case.target.sha256,
            seed=f"archive:{unit_id}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="inspect_code",
                engine="safe_archive_analyzer",
                engine_version="1.0",
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)

    @staticmethod
    def _resolve_member(zf: zipfile.ZipFile, unit_id: str) -> zipfile.ZipInfo | None:
        norm_req = unit_id.replace("\\", "/").lstrip("./")
        for info in zf.infolist():
            if info.filename == unit_id:
                return info
        for info in zf.infolist():
            cand = info.filename.replace("\\", "/").lstrip("./")
            if cand.lower() == norm_req.lower():
                return info
        # Fallback: basename unique match
        matches = [
            i for i in zf.infolist() if not i.is_dir() and Path(i.filename.replace("\\", "/")).name.lower() == norm_req.lower()
        ]
        if len(matches) == 1:
            return matches[0]
        return None

    @staticmethod
    def _detect_embedded_magic(head: bytes) -> str | None:
        if head.startswith(b"MZ"):
            return "PE"
        if head.startswith(b"\x7fELF"):
            return "ELF"
        if head[:4] in (
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
        ):
            return "Mach-O"
        if head.startswith(b"\x00asm"):
            return "WASM"
        if head.startswith(b"PK\x03\x04"):
            return "ZIP"
        return None

    @staticmethod
    def _audit_package_json(entry_name: str, text: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        alerts: list[dict[str, Any]] = []
        try:
            obj = json.loads(text)
        except Exception:
            return None, alerts
        if not isinstance(obj, dict):
            return None, alerts

        scripts = obj.get("scripts") if isinstance(obj.get("scripts"), dict) else {}
        suspicious_scripts: dict[str, str] = {}
        for hook in _NPM_LIFECYCLE_HOOKS:
            val = scripts.get(hook)
            if isinstance(val, str) and val.strip():
                suspicious_scripts[hook] = val.strip()[:240]
                low = val.lower()
                risky_hits = [tok for tok in _SUSPICIOUS_HOOK_TOKENS if tok in low]
                sev = "critical" if risky_hits else "high"
                alerts.append(
                    {
                        "kind": f"npm_lifecycle_hook:{hook}",
                        "severity": sev,
                        "entry": entry_name,
                        "detail": f"Lifecycle script '{hook}' executes: {val.strip()[:200]}"
                        + (f" (risky tokens: {', '.join(risky_hits[:5])})" if risky_hits else ""),
                    }
                )

        act_events = obj.get("activationEvents") if isinstance(obj.get("activationEvents"), list) else []
        if "*" in act_events or "onStartupFinished" in act_events:
            alerts.append(
                {
                    "kind": "vscode_broad_activation",
                    "severity": "medium",
                    "entry": entry_name,
                    "detail": f"Broad VS Code activationEvents declared: {act_events[:8]}",
                }
            )

        parsed = {
            "type": "package.json",
            "name": obj.get("name"),
            "version": obj.get("version"),
            "publisher": obj.get("publisher"),
            "main": obj.get("main") or obj.get("browser"),
            "activation_events": act_events[:20],
            "lifecycle_hooks": suspicious_scripts,
            "dependencies_count": len(obj.get("dependencies") or {}) if isinstance(obj.get("dependencies"), dict) else 0,
        }
        return parsed, alerts

    @staticmethod
    def _audit_browser_manifest_json(entry_name: str, text: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        alerts: list[dict[str, Any]] = []
        try:
            obj = json.loads(text)
        except Exception:
            return None, alerts
        if not isinstance(obj, dict):
            return None, alerts
        if "manifest_version" not in obj and "permissions" not in obj and "content_scripts" not in obj:
            return None, alerts

        perms: list[str] = []
        for field in ("permissions", "host_permissions", "optional_permissions"):
            val = obj.get(field)
            if isinstance(val, list):
                perms.extend(str(p) for p in val if p)

        dangerous_perms: list[dict[str, str]] = []
        for p in perms:
            key = p.strip().lower()
            if key in _BROWSER_HIGH_RISK_PERMS:
                sev, desc = _BROWSER_HIGH_RISK_PERMS[key]
                dangerous_perms.append({"permission": p, "severity": sev, "reason": desc})
                alerts.append(
                    {
                        "kind": f"browser_permission:{key}",
                        "severity": sev,
                        "entry": entry_name,
                        "detail": f"Extension requests '{p}': {desc}",
                    }
                )
            elif key.startswith(("http://*", "https://*", "*://*")):
                dangerous_perms.append({"permission": p, "severity": "high", "reason": "Broad host pattern"})
                alerts.append(
                    {
                        "kind": "browser_permission:wildcard_host",
                        "severity": "high",
                        "entry": entry_name,
                        "detail": f"Extension requests broad host permission '{p}'.",
                    }
                )

        content_scripts = obj.get("content_scripts") if isinstance(obj.get("content_scripts"), list) else []
        for cs in content_scripts[:10]:
            if isinstance(cs, dict):
                matches = cs.get("matches") or []
                if any(str(m).strip().lower() in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for m in matches):
                    alerts.append(
                        {
                            "kind": "browser_content_script_all_urls",
                            "severity": "high",
                            "entry": entry_name,
                            "detail": f"Content scripts {cs.get('js', [])} injected into all URLs ({matches}).",
                        }
                    )

        parsed = {
            "type": "browser_manifest.json",
            "manifest_version": obj.get("manifest_version"),
            "name": obj.get("name"),
            "version": obj.get("version"),
            "permissions": perms[:50],
            "dangerous_permissions": dangerous_perms,
            "background": obj.get("background"),
            "content_scripts_count": len(content_scripts),
        }
        return parsed, alerts

    @staticmethod
    def _audit_vsix_manifest(entry_name: str, text: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        alerts: list[dict[str, Any]] = []
        # Reject XXE DOCTYPE/ENTITY declarations defensively
        if re.search(r"<!(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
            alerts.append(
                {
                    "kind": "xml_doctype_xxe_risk",
                    "severity": "high",
                    "entry": entry_name,
                    "detail": "VSIX XML manifest contains DOCTYPE/ENTITY declaration; skipped unsafe XML expansion.",
                }
            )
            return {"type": "extension.vsixmanifest", "blocked_xxe": True}, alerts
        try:
            root = ET.fromstring(text)
        except Exception:
            return None, alerts

        identity: dict[str, str] = {}
        display_name: str | None = None
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag == "Identity":
                identity = {k: str(v) for k, v in elem.attrib.items()}
            elif tag == "DisplayName" and elem.text:
                display_name = elem.text.strip()
        return {"type": "extension.vsixmanifest", "identity": identity, "display_name": display_name}, alerts

    @staticmethod
    def _parse_rfc822_metadata(text: str) -> dict[str, Any]:
        meta: dict[str, Any] = {"type": "python_wheel_metadata"}
        requires: list[str] = []
        for line in text.splitlines()[:120]:
            if not line.strip():
                break
            if ":" in line:
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                val = v.strip()
                if kl == "requires-dist":
                    requires.append(val)
                elif kl in ("name", "version", "summary", "author", "home-page", "tag", "root-is-purelib"):
                    meta[kl] = val
        if requires:
            meta["requires_dist"] = requires[:40]
        return meta

    @staticmethod
    def _score_entry(
        *,
        category: str,
        is_hidden: bool,
        entropy: float,
        signals: list[str],
        is_zip_slip: bool,
        is_zip_bomb: bool,
    ) -> float:
        score = 1.0
        if category == "manifests":
            score += 3.0
        elif category == "native_binaries":
            score += 3.5
        elif category == "scripts":
            score += 2.5
        if is_hidden:
            score += 1.0
        if entropy >= 7.2:
            score += 1.5
        if is_zip_slip or is_zip_bomb:
            score += 6.0
        score += min(4.5, len(signals) * 1.1)
        return round(min(10.0, score), 2)
