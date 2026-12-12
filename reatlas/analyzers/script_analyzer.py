r"""Strictly static and passive multi-layer obfuscated script analyzer.

SECURITY INVARIANT (ARCHITECTURE.md §1 & §6):
- NEVER executes analyzed scripts (no eval, exec, subprocess PowerShell/Node/WScript/Python).
- Decodes up to MAX_LAYERS = 5 static obfuscation layers:
  1. PowerShell `-EncodedCommand` / `-enc` (UTF-16LE Base64)
  2. Base64 blobs with automatic gzip / zlib / raw deflate decompression via `safe_decompress_bytes` (max 10 MB)
  3. Hex byte arrays / `\xNN` / `fromhex` strings (with optional compression detection)
  4. Char-code joins (`[char]`, `String.fromCharCode`, `chr()`, `Chr()`, `bytes([...])`)
  5. Backtick deobfuscation & simple string literal concatenation folding (`'a'+'b'`)
- Extracts IOCs across ALL decoded layers and exposes decoded layers + functions/blocks
  to `list_code_units` and `inspect_code`.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from pathlib import Path
from typing import Any

from reatlas.analyzers.strings_iocs import classify_iocs_and_interesting
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    build_facet_index,
)
from reatlas.core.security import FileLimitError, safe_decompress_bytes
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

MAX_DECODE_LAYERS = 5
MAX_ARTIFACTS_TOTAL = 40

# EncodedCommand patterns (PowerShell)
_PS_ENC_RE = re.compile(
    r"(?:^|[\s;|&])-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?",
    re.IGNORECASE,
)

# Explicit Base64 API calls & general long Base64 string literals
_EXPLICIT_B64_RE = re.compile(
    r"(?:FromBase64String|b64decode|atob)\s*\(\s*[bBuUrR]?['\"]([A-Za-z0-9+/=\s]{16,})['\"]\s*\)",
    re.IGNORECASE,
)
_GENERIC_B64_RE = re.compile(r"['\"]([A-Za-z0-9+/]{28,}={0,2})['\"]")

# Hex patterns: \xNN runs, fromhex("..."), or 0xNN comma lists
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_HEX_FROMHEX_RE = re.compile(r"(?:fromhex|FromHexString)\s*\(\s*['\"]([0-9a-fA-F\s]{16,})['\"]\s*\)", re.IGNORECASE)
_HEX_BYTES_LIST_RE = re.compile(r"(?:0x[0-9a-fA-F]{2}\s*,\s*){7,}0x[0-9a-fA-F]{2}")

# Char-code join patterns across PS1 / JS / PY / VBS
_JS_FROMCHARCODE_RE = re.compile(r"String\.fromCharCode\s*\(\s*([\d\s,]+)\s*\)", re.IGNORECASE)
_PS_CHAR_ARRAY_RE = re.compile(r"\[char\[\]\]\s*\(\s*([\d\s,]+)\s*\)", re.IGNORECASE)
_PS_CHAR_CHAIN_RE = re.compile(r"(?:\[char\]\s*\(?\s*\d{2,3}\s*\)?\s*\+\s*){4,}\[char\]\s*\(?\s*\d{2,3}\s*\)?", re.IGNORECASE)
_PY_CHR_LIST_RE = re.compile(r"(?:chr\s*\(\s*\d{2,3}\s*\)\s*[,+]\s*){4,}chr\s*\(\s*\d{2,3}\s*\)", re.IGNORECASE)
_PY_BYTES_LIST_RE = re.compile(r"bytes\s*\(\s*\[\s*([\d\s,]+)\s*\]\s*\)")
_VBS_CHR_CHAIN_RE = re.compile(r"(?:ChrW?\s*\(\s*\d{2,3}\s*\)\s*[&+]\s*){4,}ChrW?\s*\(\s*\d{2,3}\s*\)", re.IGNORECASE)

# String literal concatenation ('a' + 'b' + 'c')
_STR_CONCAT_RE = re.compile(
    r"(?:(?:'[^'\r\n]{1,40}'|\"[^\"\r\n]{1,40}\")\s*\+\s*){3,}(?:'[^'\r\n]{1,40}'|\"[^\"\r\n]{1,40}\")"
)

# Backtick-obfuscated PowerShell words (e.g. I`nv`ok`e-Ex`pression)
_PS_BACKTICK_RE = re.compile(r"(?:[A-Za-z0-9_-]*`[A-Za-z0-9_-]+){2,}")

# Function / block extraction regexes
_FN_DEF_RE = re.compile(
    r"^\s*(?:(?:global:|script:)?function\s+([A-Za-z_][A-Za-z0-9_\-]*)|"
    r"def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|"
    r"(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|"
    r"(?:Sub|Function)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()",
    re.IGNORECASE,
)

_RISK_SIGNALS = (
    "invoke-expression",
    "iex ",
    "iex(",
    "downloadstring",
    "downloadfile",
    "frombase64string",
    "encodedcommand",
    "wscript.shell",
    "activexobject",
    "createobject",
    "eval(",
    "exec(",
    "__import__",
    "subprocess",
    "amsiutils",
    "amsiinitfailed",
    "gzipstream",
    "deflatestream",
    "zlib.decompress",
    "virtualalloc",
    "powershell",
    "cmd.exe",
    "http://",
    "https://",
)


def _detect_script_language(path: Path, text: str) -> str:
    ext = path.suffix.lower()
    if ext in (".ps1", ".psm1", ".psd1"):
        return "powershell"
    if ext in (".js", ".jse", ".mjs", ".cjs"):
        return "javascript"
    if ext in (".vbs", ".vbe"):
        return "vbscript"
    if ext in (".bat", ".cmd"):
        return "batch"
    if ext == ".py":
        return "python"
    if ext == ".sh":
        return "shell"
    low = text[:2000].lower()
    if "powershell" in low or "frombase64string" in low or "$env:" in low or "invoke-expression" in low:
        return "powershell"
    if "wscript.shell" in low or "activexobject" in low or "string.fromcharcode" in low:
        return "javascript"
    if "import " in low and ("base64" in low or "zlib" in low or "exec(" in low):
        return "python"
    if "@echo off" in low:
        return "batch"
    return "generic_script"


def _is_mostly_printable(text: str) -> bool:
    if not text or len(text) < 4:
        return False
    printable = sum(1 for ch in text if ch in ("\r", "\n", "\t") or 32 <= ord(ch) <= 126 or ord(ch) >= 160)
    return (printable / len(text)) >= 0.72


def _bytes_to_text_auto(raw: bytes) -> tuple[str | None, str]:
    """Decode raw bytes passively to UTF-16LE or UTF-8 when they look like text."""
    if not raw:
        return None, "empty"
    if raw.startswith(b"\xff\xfe"):
        txt = raw[2:].decode("utf-16le", errors="replace")
        return (txt, "utf-16le-bom") if _is_mostly_printable(txt) else (None, "binary")
    if raw.startswith(b"\xfe\xff"):
        txt = raw[2:].decode("utf-16be", errors="replace")
        return (txt, "utf-16be-bom") if _is_mostly_printable(txt) else (None, "binary")

    # Heuristic UTF-16LE check (even length, frequent zero bytes at odd offsets)
    if len(raw) >= 6 and len(raw) % 2 == 0:
        sample = raw[: min(256, len(raw))]
        odd_zeros = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        even_printable = sum(1 for i in range(0, len(sample), 2) if sample[i] in (9, 10, 13) or 32 <= sample[i] <= 126)
        pairs = len(sample) // 2
        if pairs > 0 and (odd_zeros / pairs) >= 0.65 and (even_printable / pairs) >= 0.70:
            txt = raw.decode("utf-16le", errors="replace").rstrip("\x00")
            if _is_mostly_printable(txt):
                return txt, "utf-16le"

    txt = raw.decode("utf-8", errors="replace")
    if _is_mostly_printable(txt):
        return txt, "utf-8"
    return None, "binary"


def _try_decompress_and_decode(
    raw: bytes,
    *,
    hint_deflate: bool,
    max_decompress_bytes: int,
    limitations: list[str],
) -> tuple[str | None, str | None]:
    """Check for gzip/zlib/raw_deflate compression safely (max 10 MB) and decode to text."""
    methods: list[str] = []
    if len(raw) >= 2 and raw[:2] == b"\x1f\x8b":
        methods.append("gzip")
    elif len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        methods.append("zlib")
    if hint_deflate:
        for m in ("raw_deflate", "gzip", "zlib"):
            if m not in methods:
                methods.append(m)

    for m in methods:
        try:
            decompressed = safe_decompress_bytes(raw, method=m, max_bytes=max_decompress_bytes)  # type: ignore[arg-type]
            txt, enc = _bytes_to_text_auto(decompressed)
            if txt:
                return txt, f"{m}+{enc}"
        except FileLimitError as bomb_exc:
            limitations.append(f"Blocked potential decompression bomb ({m}): {bomb_exc}")
            return None, None
        except Exception:
            continue

    txt, enc = _bytes_to_text_auto(raw)
    if txt:
        return txt, enc
    return None, None


def _decode_b64_safe(b64_text: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", b64_text)
    if len(cleaned) < 12:
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        return base64.b64decode(cleaned, validate=False)
    except Exception:
        return None


class ScriptAnalyzer:
    """Passive static multi-layer deobfuscation & code-unit inspector for scripts."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.config = config or get_config()

    def analyze_script_data(self, case: Case) -> dict[str, Any]:
        """Run or fetch cached multi-layer passive script decoding (max 5 layers, 0 execution)."""
        cached = self.cache.get(
            sha256=case.target.sha256,
            tool_name="script_passive_decode",
            engine="static_script_analyzer",
            engine_version="1.0",
        )
        if cached is not None:
            return {**cached, "cached": True}

        target_path = Path(case.target.path)
        raw_bytes = target_path.read_bytes()
        text0, enc0 = _bytes_to_text_auto(raw_bytes)
        if text0 is None:
            text0 = raw_bytes.decode("utf-8", errors="replace")
            enc0 = "utf-8-lossy"

        language = _detect_script_language(target_path, text0)
        limitations: list[str] = [
            "Strictly static passive analysis (zero script execution). Dynamic runtime-only transforms "
            "(e.g., environment-keyed XOR or remote second-stage fetch) require isolated sandbox observation."
        ]

        layers: list[dict[str, Any]] = [
            {
                "layer_id": "layer_0",
                "depth": 0,
                "parent_layer": None,
                "method": f"original_source ({enc0})",
                "text": text0,
                "length": len(text0),
                "signals": self._scan_signals(text0),
            }
        ]
        seen_hashes: set[str] = {hashlib.sha256(text0.strip().encode("utf-8", "ignore")).hexdigest()}

        frontier = [layers[0]]
        max_reached = 0
        max_decomp = self.config.max_decompress_bytes

        for depth in range(1, MAX_DECODE_LAYERS + 1):
            next_frontier: list[dict[str, Any]] = []
            layer_idx = 0
            for parent in frontier:
                candidates = self._extract_layer_candidates(
                    parent["text"],
                    max_decompress_bytes=max_decomp,
                    limitations=limitations,
                )
                for method, decoded_text in candidates:
                    if len(layers) >= MAX_ARTIFACTS_TOTAL:
                        limitations.append(
                            f"Reached safety cap of {MAX_ARTIFACTS_TOTAL} decoded script artifacts."
                        )
                        break
                    norm = decoded_text.strip()
                    if len(norm) < 6:
                        continue
                    h = hashlib.sha256(norm.encode("utf-8", "ignore")).hexdigest()
                    if h in seen_hashes:
                        continue
                    seen_hashes.add(h)
                    layer_id = f"layer_{depth}_{layer_idx}"
                    layer_idx += 1
                    rec = {
                        "layer_id": layer_id,
                        "depth": depth,
                        "parent_layer": parent["layer_id"],
                        "method": method,
                        "text": decoded_text,
                        "length": len(decoded_text),
                        "signals": self._scan_signals(decoded_text),
                    }
                    layers.append(rec)
                    next_frontier.append(rec)
                    max_reached = max(max_reached, depth)
                if len(layers) >= MAX_ARTIFACTS_TOTAL:
                    break
            if not next_frontier or len(layers) >= MAX_ARTIFACTS_TOTAL:
                break
            frontier = next_frontier

        # Aggregate IOCs across every layer passively
        string_pool: list[dict[str, Any]] = []
        for lyr in layers:
            for line_no, line in enumerate(lyr["text"].splitlines(), start=1):
                clean_line = line.strip()
                if len(clean_line) >= 4:
                    string_pool.append(
                        {
                            "string": clean_line,
                            "source": lyr["layer_id"],
                            "offset": f"{lyr['layer_id']}:L{line_no}",
                        }
                    )
        iocs, interesting = classify_iocs_and_interesting(string_pool)

        # Build code units: layers + extracted functions/blocks
        units: list[dict[str, Any]] = []
        blocks: dict[str, dict[str, Any]] = {}

        for lyr in layers:
            lid = lyr["layer_id"]
            sigs = lyr["signals"]
            score = round(
                min(10.0, 2.0 + lyr["depth"] * 1.5 + len(sigs) * 1.2 + (1.0 if lyr["depth"] > 0 else 0.0)),
                2,
            )
            unit_row = {
                "unit_id": lid,
                "address": lid,
                "name": f"{lid} ({lyr['method']})",
                "size": lyr["length"],
                "kind": "decoded_layer" if lyr["depth"] > 0 else "script_root",
                "depth": lyr["depth"],
                "parent_layer": lyr["parent_layer"],
                "method": lyr["method"],
                "is_entry": lyr["depth"] == 0,
                "is_external": False,
                "suspicious_signals": sigs,
                "relevance_score": score,
            }
            units.append(unit_row)
            blocks[lid] = {
                "unit_id": lid,
                "name": unit_row["name"],
                "kind": unit_row["kind"],
                "method": lyr["method"],
                "depth": lyr["depth"],
                "parent_layer": lyr["parent_layer"],
                "lines": lyr["text"].splitlines(),
                "signals": sigs,
            }

            # Also extract named functions inside each layer
            fn_blocks = self._extract_named_functions(lyr["text"], layer_id=lid)
            for fb in fn_blocks:
                fid = fb["unit_id"]
                if fid in blocks:
                    continue
                units.append(
                    {
                        "unit_id": fid,
                        "address": f"{lid}:L{fb['start_line']}",
                        "name": fb["name"],
                        "size": sum(len(x) for x in fb["lines"]),
                        "kind": "script_function",
                        "depth": lyr["depth"],
                        "parent_layer": lid,
                        "method": "static_block_parser",
                        "is_entry": fb["name"].lower() in ("main", "run", "start", "init"),
                        "is_external": False,
                        "suspicious_signals": fb["signals"],
                        "relevance_score": round(min(10.0, 2.5 + len(fb["signals"]) * 1.5), 2),
                    }
                )
                blocks[fid] = fb

        result = {
            "language": language,
            "layers_count": len(layers),
            "max_depth_reached": max_reached,
            "layers_meta": [
                {
                    "layer_id": lyr["layer_id"],
                    "depth": lyr["depth"],
                    "parent_layer": lyr["parent_layer"],
                    "method": lyr["method"],
                    "length": lyr["length"],
                    "signals": lyr["signals"],
                    "preview": lyr["text"][:220],
                }
                for lyr in layers
            ],
            "units": units,
            "blocks": blocks,
            "iocs": iocs,
            "interesting_strings": interesting,
            "limitations": limitations,
            "cached": False,
        }
        self.cache.set(
            result,
            sha256=case.target.sha256,
            tool_name="script_passive_decode",
            engine="static_script_analyzer",
            engine_version="1.0",
        )
        return result

    # ------------------------------------------------------------------
    # Tool #9: list_code_units (Script route)
    # ------------------------------------------------------------------
    def list_units(
        self,
        case: Case,
        *,
        filter_query: str | None = None,
        sort_by: str = "relevance",
    ) -> Evidence:
        t0 = time.monotonic()
        data = self.analyze_script_data(case)
        units = list(data["units"])

        if filter_query:
            q = filter_query.strip().lower()
            units = [
                u
                for u in units
                if q in str(u.get("unit_id", "")).lower()
                or q in str(u.get("name", "")).lower()
                or q in str(u.get("method", "")).lower()
                or any(q in s.lower() for s in (u.get("suspicious_signals") or []))
            ]

        key = (sort_by or "relevance").strip().lower()
        if key == "size":
            units.sort(key=lambda u: -int(u.get("size", 0)))
        elif key == "name":
            units.sort(key=lambda u: str(u.get("name", "")).lower())
        elif key == "address":
            units.sort(key=lambda u: (int(u.get("depth", 0)), str(u.get("unit_id", ""))))
        else:
            units.sort(key=lambda u: (-float(u.get("relevance_score", 0.0)), -int(u.get("depth", 0))))

        suspicious_units = [u for u in units if u.get("suspicious_signals") or int(u.get("depth", 0)) > 0]
        entry_points = [u for u in units if u.get("is_entry")]

        facets = {
            "units": units,
            "suspicious_units": suspicious_units,
            "entry_points": entry_points,
            "decoded_layers": data["layers_meta"],
            "iocs": data["iocs"],
        }
        summary = {
            "engine": "static_script_analyzer",
            "target_kind": case.target.target_kind.value,
            "language": data["language"],
            "layers_count": data["layers_count"],
            "max_depth_reached": data["max_depth_reached"],
            "total_units": len(data["units"]),
            "filtered_units": len(units),
            "ioc_count": len(data["iocs"]),
            "sample_iocs": data["iocs"][:10],
            "layers_overview": data["layers_meta"][:8],
            "cached": bool(data.get("cached", False)),
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "list_code_units",
            case.target.sha256,
            seed=f"script:{sort_by}:{filter_query or ''}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="list_code_units",
                engine="static_script_analyzer",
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
    # Tool #10: inspect_code (Script route)
    # ------------------------------------------------------------------
    def inspect_unit(
        self,
        case: Case,
        *,
        unit_id: str,
        mode: str = "both",
    ) -> Evidence:
        t0 = time.monotonic()
        data = self.analyze_script_data(case)
        blocks: dict[str, dict[str, Any]] = data["blocks"]

        clean = (unit_id or "layer_0").strip()
        target_block = blocks.get(clean)
        if target_block is None:
            # Try case-insensitive match by unit_id or name
            low = clean.lower()
            if low in ("latest", "deepest", "decoded"):
                # Pick deepest decoded layer
                deepest = max(data["layers_meta"], key=lambda m: (m["depth"], m["length"]))
                target_block = blocks.get(deepest["layer_id"])
            elif low in ("all", "layers"):
                combined: list[str] = []
                for lyr in data["layers_meta"]:
                    lid = lyr["layer_id"]
                    combined.append(f"=== {lid} (depth={lyr['depth']}, method={lyr['method']}) ===")
                    combined.extend(blocks[lid]["lines"])
                    combined.append("")
                target_block = {
                    "unit_id": "all_layers",
                    "name": "All Decoded Layers",
                    "kind": "decoded_layers_bundle",
                    "method": "multi_layer_passive_decode",
                    "depth": data["max_depth_reached"],
                    "lines": combined,
                    "signals": sorted({s for m in data["layers_meta"] for s in m["signals"]}),
                }
            else:
                for bid, blk in blocks.items():
                    if bid.lower() == low or str(blk.get("name", "")).lower() == low:
                        target_block = blk
                        break

        if target_block is None:
            available = list(blocks.keys())[:15]
            raise ValueError(
                f"Script unit '{unit_id}' not found. Available units: {', '.join(available)}"
            )

        lines = list(target_block.get("lines") or [])
        block_iocs, _ = classify_iocs_and_interesting(
            [{"string": ln, "source": target_block["unit_id"]} for ln in lines if len(ln.strip()) >= 4]
        )

        facets = {
            "pseudocode_lines": lines,
            "disasm_lines": [],
            "xrefs_in": [],
            "xrefs_out": [],
            "callees": [{"name": s, "kind": "script_signal"} for s in (target_block.get("signals") or [])],
            "strings_referenced": block_iocs or data["iocs"][:50],
        }
        summary = {
            "engine": "static_script_analyzer",
            "mode": mode,
            "language": data["language"],
            "unit_id": target_block["unit_id"],
            "name": target_block["name"],
            "kind": target_block["kind"],
            "decode_method": target_block.get("method"),
            "depth": target_block.get("depth", 0),
            "total_lines": len(lines),
            "layers_count": data["layers_count"],
            "max_depth_reached": data["max_depth_reached"],
            "signals": target_block.get("signals") or [],
            "iocs_in_unit": block_iocs[:15],
            "cached": bool(data.get("cached", False)),
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "inspect_code",
            case.target.sha256,
            seed=f"script:{target_block['unit_id']}:{mode}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="inspect_code",
                engine="static_script_analyzer",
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
    # Passive Static Layer Decoders
    # ------------------------------------------------------------------
    def _extract_layer_candidates(
        self,
        text: str,
        *,
        max_decompress_bytes: int,
        limitations: list[str],
    ) -> list[tuple[str, str]]:
        candidates: list[tuple[str, str]] = []
        hint_deflate = any(
            k in text.lower()
            for k in ("deflatestream", "gzipstream", "compressionmode", "zlib.decompress", "wbits=-15")
        )

        # 1. PowerShell -EncodedCommand (UTF-16LE Base64)
        for m in _PS_ENC_RE.finditer(text):
            raw = _decode_b64_safe(m.group(1))
            if not raw:
                continue
            txt, enc = _try_decompress_and_decode(
                raw,
                hint_deflate=hint_deflate,
                max_decompress_bytes=max_decompress_bytes,
                limitations=limitations,
            )
            if txt:
                candidates.append((f"ps_encodedcommand:{enc}", txt))

        # 2. Explicit Base64 API calls (FromBase64String / b64decode / atob)
        seen_b64: set[str] = set()
        for m in _EXPLICIT_B64_RE.finditer(text):
            blob = re.sub(r"\s+", "", m.group(1))
            if blob in seen_b64:
                continue
            seen_b64.add(blob)
            raw = _decode_b64_safe(blob)
            if not raw:
                continue
            txt, enc = _try_decompress_and_decode(
                raw,
                hint_deflate=hint_deflate,
                max_decompress_bytes=max_decompress_bytes,
                limitations=limitations,
            )
            if txt:
                candidates.append((f"base64_call:{enc}", txt))

        # 3. Generic long quoted Base64 strings
        for m in _GENERIC_B64_RE.finditer(text):
            blob = m.group(1)
            if blob in seen_b64 or len(blob) > 2_000_000:
                continue
            seen_b64.add(blob)
            raw = _decode_b64_safe(blob)
            if not raw or len(raw) < 8:
                continue
            txt, enc = _try_decompress_and_decode(
                raw,
                hint_deflate=hint_deflate,
                max_decompress_bytes=max_decompress_bytes,
                limitations=limitations,
            )
            if txt and len(txt.strip()) >= 8:
                candidates.append((f"base64_literal:{enc}", txt))
            if len(candidates) >= 20:
                break

        # 4. Hex payloads (\xNN, fromhex, 0xNN lists)
        for m in _HEX_ESC_RE.finditer(text):
            hex_str = m.group(0).replace("\\x", "").replace("\\X", "")
            try:
                raw = bytes.fromhex(hex_str)
                txt, enc = _try_decompress_and_decode(
                    raw,
                    hint_deflate=hint_deflate,
                    max_decompress_bytes=max_decompress_bytes,
                    limitations=limitations,
                )
                if txt:
                    candidates.append((f"hex_escape:{enc}", txt))
            except ValueError:
                pass

        for m in _HEX_FROMHEX_RE.finditer(text):
            hex_str = re.sub(r"\s+", "", m.group(1))
            if len(hex_str) % 2 == 0:
                try:
                    raw = bytes.fromhex(hex_str)
                    txt, enc = _try_decompress_and_decode(
                        raw,
                        hint_deflate=hint_deflate,
                        max_decompress_bytes=max_decompress_bytes,
                        limitations=limitations,
                    )
                    if txt:
                        candidates.append((f"hex_fromhex:{enc}", txt))
                except ValueError:
                    pass

        for m in _HEX_BYTES_LIST_RE.finditer(text):
            nums = [int(tok, 16) for tok in re.findall(r"0x([0-9a-fA-F]{2})", m.group(0))]
            raw = bytes(nums)
            txt, enc = _try_decompress_and_decode(
                raw,
                hint_deflate=hint_deflate,
                max_decompress_bytes=max_decompress_bytes,
                limitations=limitations,
            )
            if txt:
                candidates.append((f"hex_array:{enc}", txt))

        # 5. Char-code joins (JS / PS1 / Python / VBS)
        for label, rx in (
            ("js_fromCharCode", _JS_FROMCHARCODE_RE),
            ("ps_char_array", _PS_CHAR_ARRAY_RE),
            ("py_bytes_list", _PY_BYTES_LIST_RE),
        ):
            for m in rx.finditer(text):
                nums = [int(n) for n in re.findall(r"\d+", m.group(1))]
                if len(nums) >= 6 and all(0 <= n <= 0x10FFFF for n in nums):
                    decoded = "".join(chr(n) for n in nums)
                    if _is_mostly_printable(decoded):
                        candidates.append((label, decoded))

        for label, rx in (
            ("ps_char_chain", _PS_CHAR_CHAIN_RE),
            ("py_chr_chain", _PY_CHR_LIST_RE),
            ("vbs_chr_chain", _VBS_CHR_CHAIN_RE),
        ):
            for m in rx.finditer(text):
                nums = [int(n) for n in re.findall(r"\d+", m.group(0))]
                if len(nums) >= 5 and all(0 <= n <= 0x10FFFF for n in nums):
                    decoded = "".join(chr(n) for n in nums)
                    if _is_mostly_printable(decoded):
                        candidates.append((label, decoded))

        # 6. Backtick deobfuscation (PowerShell) and simple string concatenation folding
        backtick_hits = _PS_BACKTICK_RE.findall(text)
        if len(backtick_hits) >= 2:
            cleaned = _PS_BACKTICK_RE.sub(lambda m: m.group(0).replace("`", ""), text)
            if cleaned != text:
                candidates.append(("ps_backtick_fold", cleaned))

        concat_hits = list(_STR_CONCAT_RE.finditer(text))
        if concat_hits:
            folded = text
            for m in reversed(concat_hits):
                parts = re.findall(r"'([^'\r\n]*)'|\"([^\"\r\n]*)\"", m.group(0))
                joined = "".join(a or b for a, b in parts)
                folded = folded[: m.start()] + f'"{joined}"' + folded[m.end() :]
            if folded != text:
                candidates.append(("string_concat_fold", folded))

        return candidates

    @staticmethod
    def _scan_signals(text: str) -> list[str]:
        low = text.lower()
        return [sig.strip() for sig in _RISK_SIGNALS if sig in low][:15]

    def _extract_named_functions(self, text: str, *, layer_id: str) -> list[dict[str, Any]]:
        lines = text.splitlines()
        found: list[dict[str, Any]] = []
        for idx, line in enumerate(lines):
            m = _FN_DEF_RE.match(line)
            if not m:
                continue
            fn_name = next((g for g in m.groups() if g), None)
            if not fn_name:
                continue
            # Capture a bounded slice of lines for the function body
            end_idx = min(len(lines), idx + 80)
            slice_lines = lines[idx:end_idx]
            body_text = "\n".join(slice_lines)
            found.append(
                {
                    "unit_id": f"{layer_id}::{fn_name}",
                    "name": fn_name,
                    "kind": "script_function",
                    "method": "static_block_parser",
                    "start_line": idx + 1,
                    "depth": int(layer_id.split("_")[1]) if "_" in layer_id and layer_id.split("_")[1].isdigit() else 0,
                    "lines": slice_lines,
                    "signals": self._scan_signals(body_text),
                }
            )
            if len(found) >= 30:
                break
        return found
