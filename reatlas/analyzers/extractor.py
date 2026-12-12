"""Static embedded payload extractor (`extract_embedded`) — strictly zero execution, Zip-Slip & anti-bomb guarded.

Supported static extractors:
- UPX (`upx -d` on an isolated copy when `upx` CLI is available)
- PyInstaller (pure-Python CArchive + PYZ parser; optional `.pyc` decompilation via `pycdc` if installed)
- Electron `app.asar` (pure-Python Chromium Pickle + ASAR header parser)
- NSIS / Inno Setup (via `7z` CLI when available, strictly validated for Zip Slip & size limits)
- AutoIt (`AU3!EA06` / `AU3!EA05` compiled script container carving)
- .NET manifest resources & Costura.Fody (`costura.*.dll.compressed` raw-deflate decompression via `dnfile`)
- Overlay & `RT_RCDATA` carving for embedded PE (`MZ`), ZIP (`PK\\x03\\x04`), 7z (`7z\\xbc\\xaf\\x27\\x1c`), CAB (`MSCF`)
- Bloco 13 C1 dump ingestion (`minidump`, `pe_sieve`, `pe_dump`; see `dump_ingest.py`) reading an analyst-produced
  dump given by `source_path` (or the target itself). ReAtlas never produces dumps nor runs the sample.

Every extracted file is saved read-only under `<case_dir>/extracted/<safe_ascii_name>` and linked as a child Case
via `CaseStore.attach_child_case(...)`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import struct
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.runner import SafeSubprocessRunner
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    build_facet_index,
)
from reatlas.core.security import ensure_within_directory
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

MAX_SINGLE_ITEM_BYTES = 50 * 1024 * 1024
MAX_TOTAL_EXTRACTED_BYTES = 128 * 1024 * 1024
MAX_EXTRACTED_ITEMS = 64
MAX_DECOMPRESS_RATIO = 100

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_AUTOIT_SIG = b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7d"


def _safe_ascii_filename(raw_name: str, *, prefix: str, index: int, default_ext: str = ".bin") -> str:
    """Convert any untrusted archive/resource name into a flat, safe ASCII filename (immune to Zip Slip)."""
    leaf = raw_name.replace("\\", "/").split("/")[-1]
    cleaned = _SAFE_NAME_RE.sub("_", leaf).strip("._")
    if not cleaned:
        cleaned = f"item_{index:03d}{default_ext}"
    if len(cleaned) > 80:
        stem, ext = os.path.splitext(cleaned)
        cleaned = f"{stem[:64]}{ext[:12]}"
    return f"{prefix}_{index:03d}_{cleaned}"


def _bounded_zlib_decompress(data: bytes, *, max_out: int = MAX_SINGLE_ITEM_BYTES, wbits: int = zlib.MAX_WBITS) -> bytes:
    """Decompress zlib/deflate stream with strict output cap and anti-compression-bomb ratio guard."""
    if not data:
        return b""
    dobj = zlib.decompressobj(wbits)
    out = dobj.decompress(data, max_out + 1)
    if len(out) > max_out or dobj.unconsumed_tail:
        raise ValueError(f"Decompressed payload exceeds safety cap ({max_out} bytes) — possible decompression bomb.")
    if len(data) >= 64 and (len(out) / max(1, len(data))) > MAX_DECOMPRESS_RATIO and len(out) > 2 * 1024 * 1024:
        raise ValueError("Decompression ratio exceeds anti-bomb threshold (100x).")
    return out


def _estimate_pe_image_file_size(buf: bytes, offset: int) -> int | None:
    """Validate a carved MZ/PE header at `offset` and return its exact raw file length (capped)."""
    if offset + 0x40 >= len(buf) or buf[offset : offset + 2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", buf, offset + 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew > 0x4000 or offset + e_lfanew + 24 >= len(buf):
        return None
    if buf[offset + e_lfanew : offset + e_lfanew + 4] != b"PE\x00\x00":
        return None
    num_sections = struct.unpack_from("<H", buf, offset + e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", buf, offset + e_lfanew + 20)[0]
    if num_sections == 0 or num_sections > 96 or opt_size < 0x60:
        return None
    sec_table = offset + e_lfanew + 24 + opt_size
    if sec_table + num_sections * 40 > len(buf):
        return None
    max_end = sec_table + num_sections * 40 - offset
    for i in range(num_sections):
        so = sec_table + i * 40
        raw_sz = struct.unpack_from("<I", buf, so + 16)[0]
        raw_ptr = struct.unpack_from("<I", buf, so + 20)[0]
        if raw_ptr and raw_sz:
            max_end = max(max_end, raw_ptr + raw_sz)
    if max_end < 512 or offset + max_end > len(buf) or max_end > MAX_SINGLE_ITEM_BYTES:
        return None
    return max_end


def _find_pe_overlay_offset(data: bytes) -> int | None:
    sz = _estimate_pe_image_file_size(data, 0)
    if sz is not None and sz < len(data):
        return sz
    return None


def _compact_dump_summary(ds: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    md = ds.get("minidump")
    if md is not None:
        out["minidump"] = {
            k: md.get(k)
            for k in ("parsed", "modules_count", "memory_segments", "memory_info_regions", "captured_bytes", "exec_private_without_pe")
        }
        out["minidump"]["carved_images"] = [
            {k: c.get(k) for k in ("carve_reason", "image_base", "size_of_image", "captured_pct", "module_name", "saved")}
            for c in (md.get("carved_images") or [])[:10]
        ]
        out["minidump"]["exec_private_regions"] = len(md.get("exec_private_regions") or [])
    ps = ds.get("pe_sieve")
    if ps is not None:
        out["pe_sieve"] = {
            "reports_found": ps.get("reports_found"),
            "pe_files_attached": len(ps.get("pe_files_attached") or []),
            "non_pe_files": len(ps.get("non_pe_files") or []),
        }
    pd = ds.get("pe_dump")
    if pd is not None:
        out["pe_dump"] = {k: v for k, v in pd.items() if k != "new_imports_sample"}
        out["pe_dump"]["new_imports_sample"] = (pd.get("new_imports_sample") or [])[:15]
    return out


class EmbeddedExtractor:
    """Static payload extractor storing read-only artifacts in `<case_dir>/extracted/` and attaching child Cases."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.config = config or get_config()
        self.runner = SafeSubprocessRunner(default_timeout_sec=60)

    def _find_tool(self, names: tuple[str, ...]) -> Path | None:
        for nm in names:
            found = shutil.which(nm)
            if found:
                return Path(found)
        if self.config.tools_dir.is_dir():
            for nm in names:
                for p in self.config.tools_dir.rglob(nm):
                    if p.is_file():
                        return p
        return None

    def extract(
        self,
        case: Case,
        *,
        extractors: list[str] | None = None,
        max_items: int = MAX_EXTRACTED_ITEMS,
        max_total_mb: float = 128.0,
        attach_children: bool = True,
        source_path: str | None = None,
    ) -> Evidence:
        """Run applicable static extractors on `case.target.path` without ever executing the artifact."""
        t0 = time.monotonic()
        target_path = Path(case.target.path)
        if not target_path.is_file():
            raise FileNotFoundError(f"Target file not found for extract_embedded: '{target_path}'.")
        src = Path(source_path).expanduser() if source_path else None
        if src is not None and not src.exists():
            raise FileNotFoundError(f"source_path not found: '{src}'.")

        eff_max_items = max(1, min(int(max_items), 128))
        eff_max_total = max(1024 * 1024, min(int(float(max_total_mb) * 1024 * 1024), MAX_TOTAL_EXTRACTED_BYTES))
        wanted = {e.strip().lower() for e in (extractors or ["auto"]) if e and e.strip()}
        run_all = "auto" in wanted or "all" in wanted

        out_dir = self.case_store.case_dir(case.case_id) / "extracted"
        out_dir.mkdir(parents=True, exist_ok=True)

        limitations: list[str] = []
        extractors_attempted: list[str] = []
        items: list[dict[str, Any]] = []
        seen_hashes: set[str] = {case.target.sha256.lower()}
        total_written = 0

        def _save_item(
            raw_bytes: bytes,
            *,
            raw_name: str,
            extractor: str,
            item_type: str,
            relation: str = "embedded",
            meta: dict[str, Any] | None = None,
        ) -> bool:
            nonlocal total_written
            if len(items) >= eff_max_items:
                return False
            if not raw_bytes:
                return False
            if len(raw_bytes) > MAX_SINGLE_ITEM_BYTES:
                limitations.append(f"Skipped '{raw_name}' ({len(raw_bytes)} B > {MAX_SINGLE_ITEM_BYTES} B limit).")
                return False
            if total_written + len(raw_bytes) > eff_max_total:
                limitations.append(f"Reached max_total_mb extraction cap ({eff_max_total // (1024 * 1024)} MB).")
                return False
            digest = hashlib.sha256(raw_bytes).hexdigest()
            if digest in seen_hashes:
                return False
            seen_hashes.add(digest)

            safe_name = _safe_ascii_filename(raw_name, prefix=extractor, index=len(items) + 1)
            dest = ensure_within_directory(out_dir, out_dir / safe_name)
            # If overwriting an existing read-only file from a prior run, make writable first
            if dest.exists():
                try:
                    os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
            dest.write_bytes(raw_bytes)
            try:
                os.chmod(dest, stat.S_IREAD)
            except OSError:
                pass
            total_written += len(raw_bytes)

            child_case_id: str | None = None
            if attach_children:
                try:
                    _, child_case = self.case_store.attach_child_case(
                        case.case_id,
                        dest,
                        relation=relation,
                        name=f"{case.name}:{safe_name}",
                    )
                    child_case_id = child_case.case_id
                except Exception as exc:
                    limitations.append(f"Could not attach child case for '{safe_name}': {exc}")

            items.append(
                {
                    "filename": safe_name,
                    "original_name": raw_name[:120],
                    "extractor": extractor,
                    "type": item_type,
                    "relation": relation,
                    "size_bytes": len(raw_bytes),
                    "sha256": digest,
                    "saved_path": str(dest),
                    "child_case_id": child_case_id,
                    **(meta or {}),
                }
            )
            return True

        dump_kinds = {"minidump", "pe_sieve", "pe_dump", "dump"}
        dump_summary: dict[str, Any] = {}
        target_is_minidump = target_path.open("rb").read(4) == b"MDMP"
        if wanted & dump_kinds or src is not None or (run_all and target_is_minidump):
            from reatlas.analyzers import dump_ingest

            dsrc = src or target_path
            kinds = set(wanted & dump_kinds)
            if not kinds or "dump" in kinds:
                if dsrc.is_dir():
                    kinds = {"pe_sieve"}
                elif dsrc.open("rb").read(4) == b"MDMP":
                    kinds = {"minidump"}
                else:
                    kinds = {"pe_dump"}
            if "pe_sieve" in kinds:
                extractors_attempted.append("pe_sieve")
                if dsrc.is_dir():
                    dump_summary.update(dump_ingest.ingest_pe_sieve_folder(dsrc, _save_item, limitations))
                else:
                    limitations.append("pe_sieve expects source_path to be the pe-sieve output folder.")
            if "minidump" in kinds:
                extractors_attempted.append("minidump")
                if dsrc.is_file():
                    dump_summary.update(dump_ingest.ingest_minidump(dsrc, _save_item, limitations))
                else:
                    limitations.append("minidump expects source_path to be a .dmp file.")
            if "pe_dump" in kinds:
                extractors_attempted.append("pe_dump")
                if dsrc.is_file():
                    dump_summary.update(
                        dump_ingest.ingest_pe_dump(
                            dsrc,
                            target_path if dsrc.resolve() != target_path.resolve() else None,
                            _save_item,
                            limitations,
                            work_dir=out_dir / "_work",
                        )
                    )
                else:
                    limitations.append("pe_dump expects source_path to be a dumped PE file.")
            wanted = wanted - dump_kinds
            if src is not None or target_is_minidump:
                run_all = False  # target-based carving only when explicitly requested alongside a dump

        file_size = target_path.stat().st_size
        read_cap = min(file_size, 96 * 1024 * 1024)
        with target_path.open("rb") as fh:
            data = fh.read(read_cap)
        if file_size > read_cap:
            limitations.append(f"Target exceeds 96 MB static carving window; scanned first {read_cap // (1024 * 1024)} MB.")

        # 1. UPX static unpack on isolated copy
        if run_all or "upx" in wanted:
            if b"UPX0" in data[:65536] or b"UPX1" in data[:65536] or b"UPX!" in data[:65536]:
                extractors_attempted.append("upx")
                self._extract_upx(target_path, _save_item, limitations)

        # 2. PyInstaller CArchive + PYZ (pure Python + optional pycdc)
        if run_all or "pyinstaller" in wanted:
            if _PYINSTALLER_COOKIE in data:
                extractors_attempted.append("pyinstaller")
                self._extract_pyinstaller(data, _save_item, limitations)

        # 3. Electron app.asar (pure Python)
        if run_all or "electron" in wanted or "asar" in wanted:
            if target_path.suffix.lower() == ".asar" or b'{"files":{' in data:
                extractors_attempted.append("electron_asar")
                self._extract_asar(data, _save_item, limitations)

        # 4. AutoIt compiled script container (pure Python)
        if run_all or "autoit" in wanted:
            if b"AU3!EA06" in data or b"AU3!EA05" in data or _AUTOIT_SIG in data:
                extractors_attempted.append("autoit")
                self._extract_autoit(data, _save_item, limitations)

        # 5. .NET ManifestResource & Costura.Fody (via dnfile)
        if run_all or "dotnet" in wanted or "costura" in wanted:
            if data[:2] == b"MZ":
                if self._extract_dotnet_resources(target_path, _save_item, limitations):
                    extractors_attempted.append("dotnet_resources")

        # 6. NSIS / Inno Setup via `7z` if available
        if run_all or "nsis" in wanted or "inno" in wanted:
            if b"NullsoftInst" in data or b"Inno Setup Setup Data" in data:
                extractors_attempted.append("nsis_inno")
                self._extract_nsis_inno(target_path, _save_item, limitations)

        # 7. PE overlay & RT_RCDATA carving (PE / ZIP / 7z / CAB)
        if run_all or "carve" in wanted or "overlay" in wanted:
            if data[:2] == b"MZ":
                extractors_attempted.append("pe_carving")
                self._carve_pe_overlay_and_rcdata(target_path, data, _save_item, limitations)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        facets: dict[str, Any] = {"extracted_items": items}
        md = dump_summary.get("minidump") or {}
        if md.get("modules"):
            facets["dump_modules"] = md["modules"]
        if md.get("exec_private_regions"):
            facets["dump_exec_regions"] = md["exec_private_regions"]
        ps = dump_summary.get("pe_sieve") or {}
        if ps.get("non_pe_files"):
            facets["dump_non_pe_files"] = ps["non_pe_files"]
        summary = {
            "extracted_count": len(items),
            "total_extracted_bytes": total_written,
            "extracted_dir": str(out_dir),
            "extractors_attempted": extractors_attempted,
            "child_cases_created": [i["child_case_id"] for i in items if i.get("child_case_id")][:20],
            **({"dump_ingest": _compact_dump_summary(dump_summary)} if dump_summary else {}),
            "top_items": [
                {
                    "filename": i["filename"],
                    "extractor": i["extractor"],
                    "type": i["type"],
                    "size_bytes": i["size_bytes"],
                    "sha256": i["sha256"][:16],
                    "child_case_id": i["child_case_id"],
                }
                for i in items[:10]
            ],
        }
        ev_id = self.evidence_store.generate_evidence_id("extract_embedded", case.target.sha256, seed=f"ext{len(items)}")
        ev = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.COMPLETE if items or not limitations else CompletenessStatus.PARTIAL,
            provenance=Provenance(
                tool_name="extract_embedded",
                engine="reatlas_static_extractor",
                fallback_used=False,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(ev)

    # ------------------------------------------------------------------
    # Individual Static Extractors
    # ------------------------------------------------------------------
    def _extract_upx(self, target_path: Path, save_item: Any, limitations: list[str]) -> None:
        upx_exe = self._find_tool(("upx.exe", "upx"))
        if upx_exe is None:
            limitations.append("UPX markers detected, but `upx` CLI is not installed on PATH/tools_dir; static UPX unpack skipped.")
            return
        with tempfile.TemporaryDirectory(prefix="reatlas_upx_") as td:
            copy_path = Path(td) / "packed_copy.bin"
            shutil.copy2(target_path, copy_path)
            res = self.runner.run([upx_exe, "-d", "-q", copy_path], timeout_sec=30)
            if res.returncode == 0 and copy_path.is_file():
                save_item(
                    copy_path.read_bytes(),
                    raw_name=f"{target_path.stem}_unpacked{target_path.suffix or '.exe'}",
                    extractor="upx",
                    item_type="pe_unpacked",
                    relation="unpacked_dump",
                )
            else:
                limitations.append(f"UPX static unpack failed ({(res.stderr or res.stdout)[:160].strip()}).")

    def _extract_pyinstaller(self, data: bytes, save_item: Any, limitations: list[str]) -> None:
        cookie_pos = data.rfind(_PYINSTALLER_COOKIE)
        if cookie_pos < 0:
            return
        # Support both PyInstaller 2.0 (24B cookie) and 2.1+ (88B cookie with 64B pylibname)
        rem = len(data) - cookie_pos
        if rem >= 88:
            pkg_len, toc_off, toc_len, pyver = struct.unpack_from("!IIII", data, cookie_pos + 8)
            cookie_sz = 88
        elif rem >= 24:
            pkg_len, toc_off, toc_len, pyver = struct.unpack_from("!IIII", data, cookie_pos + 8)
            cookie_sz = 24
        else:
            return

        overlay_start = cookie_pos + cookie_sz - pkg_len
        if overlay_start < 0 or overlay_start + toc_off + toc_len > len(data) or toc_len == 0:
            limitations.append("PyInstaller MEI cookie found, but CArchive TOC bounds could not be validated cleanly.")
            return

        pycdc_exe = self._find_tool(("pycdc.exe", "pycdc"))
        toc_pos = overlay_start + toc_off
        toc_end = toc_pos + toc_len
        extracted_any = False

        while toc_pos + 18 <= toc_end:
            entry_len, entry_pos, cmpr_sz, uncmpr_sz, cmpr_flag, type_b = struct.unpack_from("!IIIIBB", data, toc_pos)
            if entry_len < 18 or toc_pos + entry_len > toc_end:
                break
            raw_name = data[toc_pos + 18 : toc_pos + entry_len].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            toc_pos += entry_len
            tchar = chr(type_b)
            if tchar not in ("s", "z", "x", "b", "m", "M", "o"):
                continue
            blob_start = overlay_start + entry_pos
            blob_end = blob_start + cmpr_sz
            if blob_start < 0 or blob_end > len(data) or cmpr_sz == 0:
                continue
            raw_blob = data[blob_start:blob_end]
            try:
                payload = _bounded_zlib_decompress(raw_blob) if cmpr_flag else raw_blob
            except Exception as exc:
                limitations.append(f"PyInstaller entry '{raw_name}' skipped: {exc}")
                continue

            ext_name = f"{raw_name}.pyc" if tchar == "s" and not raw_name.endswith(".pyc") else raw_name
            item_kind = "pyinstaller_script" if tchar == "s" else ("pyinstaller_pyz" if tchar == "z" else "pyinstaller_entry")
            if save_item(payload, raw_name=ext_name, extractor="pyinstaller", item_type=item_kind):
                extracted_any = True

            # Optional static `.pyc` decompilation with `pycdc` (strictly static, never executes Python code)
            if tchar == "s" and pycdc_exe is not None:
                try:
                    with tempfile.TemporaryDirectory(prefix="reatlas_pycdc_") as td:
                        pyc_tmp = Path(td) / "script.pyc"
                        # Prepend standard 16-byte Python 3.12 pyc header if missing magic
                        if payload[:2] not in (b"\x42\x0d", b"\x61\x0d", b"\xa7\x0d", b"\xcb\x0d"):
                            pyc_tmp.write_bytes(b"\xcb\x0d\x0d\x0a" + b"\x00" * 12 + payload)
                        else:
                            pyc_tmp.write_bytes(payload)
                        dec = self.runner.run([pycdc_exe, pyc_tmp], timeout_sec=15)
                        if dec.returncode == 0 and dec.stdout.strip():
                            save_item(
                                dec.stdout.encode("utf-8"),
                                raw_name=f"{raw_name}.decompiled.py",
                                extractor="pyinstaller_pycdc",
                                item_type="python_source",
                            )
                except Exception:
                    pass

            # Parse inner PYZ archive statically (header: b'PYZ\x00' + 4B magic + 4B toc_offset)
            if tchar == "z" and payload[:4] == b"PYZ\x00" and len(payload) > 16:
                try:
                    pyz_toc_off = struct.unpack_from("!I", payload, 8)[0]
                    if 12 <= pyz_toc_off < len(payload):
                        # Save metadata note about PYZ presence without using unsafe marshal.loads on untrusted bytecode!
                        limitations.append(
                            f"PyInstaller PYZ archive '{raw_name}' extracted safely as raw bytes "
                            "(unsafe `marshal.loads` on untrusted bytecode is intentionally avoided)."
                        )
                except Exception:
                    pass

        if extracted_any and pycdc_exe is None:
            limitations.append("PyInstaller bytecode extracted; install `pycdc` on PATH for automatic `.pyc` -> `.py` decompilation.")

    def _extract_asar(self, data: bytes, save_item: Any, limitations: list[str]) -> None:
        # Pure-Python ASAR parser: 4B pickle_size(4) + 4B header_size_pickle + 4B header_json_padded_size + 4B header_json_len + JSON
        candidates: list[int] = [0]
        if data[:4] != b"\x04\x00\x00\x00":
            pos = data.find(b'{"files":{')
            if pos >= 16:
                candidates = [pos - 16]
            else:
                return

        for base in candidates:
            if base < 0 or base + 16 > len(data):
                continue
            try:
                p0, hdr_size, _hdr_inner, json_len = struct.unpack_from("<IIII", data, base)
                if p0 != 4 or json_len < 10 or json_len > 8 * 1024 * 1024:
                    continue
                json_start = base + 16
                json_end = json_start + json_len
                if json_end > len(data):
                    continue
                header_obj = json.loads(data[json_start:json_end].decode("utf-8"))
                if not isinstance(header_obj, dict) or not isinstance(header_obj.get("files"), dict):
                    continue
                files_base = base + 8 + hdr_size
            except Exception:
                continue

            def _walk(node: dict[str, Any], prefix: str, depth: int) -> None:
                if depth > 4:
                    return
                for fname, meta in node.items():
                    if not isinstance(meta, dict):
                        continue
                    rel = f"{prefix}/{fname}" if prefix else fname
                    if "files" in meta and isinstance(meta["files"], dict):
                        _walk(meta["files"], rel, depth + 1)
                    elif "offset" in meta and "size" in meta:
                        try:
                            off = int(meta["offset"])
                            sz = int(meta["size"])
                            if sz <= 0 or sz > MAX_SINGLE_ITEM_BYTES:
                                continue
                            s_off = files_base + off
                            if s_off + sz <= len(data):
                                save_item(
                                    data[s_off : s_off + sz],
                                    raw_name=rel,
                                    extractor="electron_asar",
                                    item_type="asar_entry",
                                )
                        except Exception:
                            continue

            _walk(header_obj["files"], "", 0)
            return

    def _extract_autoit(self, data: bytes, save_item: Any, limitations: list[str]) -> None:
        idx = data.find(_AUTOIT_SIG)
        if idx < 0:
            idx = data.find(b"AU3!EA06")
        if idx < 0:
            idx = data.find(b"AU3!EA05")
        if idx < 0:
            return
        chunk = data[idx : min(len(data), idx + 8 * 1024 * 1024)]
        if chunk:
            save_item(chunk, raw_name="autoit_script_container.au3bin", extractor="autoit", item_type="autoit_compiled")

    def _extract_dotnet_resources(self, target_path: Path, save_item: Any, limitations: list[str]) -> bool:
        try:
            import dnfile  # type: ignore[import-untyped]
        except Exception:
            return False

        pe = None
        found_clr = False
        try:
            pe = dnfile.dnPE(str(target_path))
            if not getattr(pe, "net", None) or not getattr(pe.net, "resources", None):
                return False
            found_clr = True
            for res in pe.net.resources:
                rname = str(getattr(res, "name", "") or "dotnet_resource")
                rdata = getattr(res, "data", None)
                if not isinstance(rdata, (bytes, bytearray)) or not rdata:
                    continue
                raw_b = bytes(rdata)
                low_name = rname.lower()
                if low_name.startswith("costura.") and low_name.endswith(".compressed"):
                    try:
                        decomp = _bounded_zlib_decompress(raw_b, wbits=-zlib.MAX_WBITS)
                        out_name = rname[len("costura.") : -len(".compressed")]
                        save_item(decomp, raw_name=out_name, extractor="costura_fody", item_type="dotnet_embedded_dll")
                        continue
                    except Exception as exc:
                        limitations.append(f"Costura resource '{rname}' decompression skipped: {exc}")
                if raw_b[:2] == b"MZ" or raw_b[:4] == b"PK\x03\x04" or low_name.endswith((".dll", ".exe", ".zip", ".bin")):
                    save_item(raw_b, raw_name=rname, extractor="dotnet_resource", item_type="dotnet_manifest_resource")
        except Exception:
            return found_clr
        finally:
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass
        return found_clr

    def _extract_nsis_inno(self, target_path: Path, save_item: Any, limitations: list[str]) -> None:
        sevenz = self._find_tool(("7z.exe", "7z", "7zz"))
        if sevenz is None:
            limitations.append("NSIS/Inno installer signature detected, but `7z` CLI is not installed; static installer extraction skipped.")
            return
        with tempfile.TemporaryDirectory(prefix="reatlas_7z_") as td:
            res = self.runner.run([sevenz, "x", "-y", "-bd", f"-o{td}", target_path], timeout_sec=45)
            if res.returncode != 0:
                limitations.append(f"7z static extraction returned exit={res.returncode}.")
                return
            root_td = Path(td).resolve()
            for p in sorted(root_td.rglob("*")):
                if p.is_symlink() or not p.is_file():
                    continue
                try:
                    ensure_within_directory(root_td, p)
                    rel = str(p.relative_to(root_td)).replace("\\", "/")
                    if p.stat().st_size <= MAX_SINGLE_ITEM_BYTES:
                        save_item(p.read_bytes(), raw_name=rel, extractor="nsis_inno_7z", item_type="installer_payload")
                except Exception:
                    continue

    def _carve_pe_overlay_and_rcdata(
        self,
        target_path: Path,
        data: bytes,
        save_item: Any,
        limitations: list[str],
    ) -> None:
        # 1. Inspect PE RT_RCDATA resources via pefile
        try:
            import pefile  # type: ignore[import-untyped]

            pe = pefile.PE(str(target_path), fast_load=True)
            try:
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
                if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                    for rtype in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                        t_id = getattr(rtype, "id", None)
                        t_name = str(getattr(rtype, "name", "") or "")
                        if t_id != 10 and "rcdata" not in t_name.lower():
                            continue
                        if not hasattr(rtype, "directory"):
                            continue
                        for rentry in rtype.directory.entries:
                            if not hasattr(rentry, "directory"):
                                continue
                            rlabel = str(getattr(rentry, "name", None) or getattr(rentry, "id", "rcdata"))
                            for lang in rentry.directory.entries:
                                ds = getattr(lang, "data", None)
                                if not ds or not getattr(ds, "struct", None):
                                    continue
                                rva = int(ds.struct.OffsetToData)
                                sz = int(ds.struct.Size)
                                if sz < 64 or sz > MAX_SINGLE_ITEM_BYTES:
                                    continue
                                blob = pe.get_data(rva, sz)
                                self._carve_blob(blob, f"rcdata_{rlabel}", "rcdata_carve", save_item)
            finally:
                pe.close()
        except Exception:
            pass

        # 2. Scan PE overlay for embedded PE / ZIP / 7z / CAB
        ov_off = _find_pe_overlay_offset(data)
        if ov_off is not None and (len(data) - ov_off) >= 64:
            overlay = data[ov_off:]
            self._carve_blob(overlay, "overlay", "overlay_carve", save_item)

    def _carve_blob(self, blob: bytes, label: str, extractor: str, save_item: Any) -> None:
        # Embedded PE (`MZ` + valid `PE\x00\x00`)
        search_pos = 0
        carved_pe = 0
        while carved_pe < 4:
            idx = blob.find(b"MZ", search_pos)
            if idx < 0:
                break
            pe_len = _estimate_pe_image_file_size(blob, idx)
            if pe_len is not None:
                save_item(blob[idx : idx + pe_len], raw_name=f"{label}_pe_{idx:x}.exe", extractor=extractor, item_type="carved_pe")
                carved_pe += 1
                search_pos = idx + pe_len
            else:
                search_pos = idx + 2

        # Embedded ZIP (`PK\x03\x04` ... `PK\x05\x06`)
        z_idx = blob.find(b"PK\x03\x04")
        if z_idx >= 0:
            eocd = blob.rfind(b"PK\x05\x06")
            if eocd > z_idx and (eocd + 22) <= len(blob):
                cmt_len = struct.unpack_from("<H", blob, eocd + 20)[0]
                z_end = min(len(blob), eocd + 22 + cmt_len)
                if (z_end - z_idx) >= 30:
                    save_item(blob[z_idx:z_end], raw_name=f"{label}_archive.zip", extractor=extractor, item_type="carved_zip")

        # Embedded 7z (`7z\xbc\xaf\x27\x1c`)
        s7_idx = blob.find(b"7z\xbc\xaf\x27\x1c")
        if s7_idx >= 0 and (len(blob) - s7_idx) >= 32:
            save_item(blob[s7_idx : min(len(blob), s7_idx + MAX_SINGLE_ITEM_BYTES)], raw_name=f"{label}_archive.7z", extractor=extractor, item_type="carved_7z")

        # Embedded Microsoft CAB (`MSCF\x00\x00\x00\x00`)
        cab_idx = blob.find(b"MSCF\x00\x00\x00\x00")
        if cab_idx >= 0 and cab_idx + 12 <= len(blob):
            cab_sz = struct.unpack_from("<I", blob, cab_idx + 8)[0]
            if 64 <= cab_sz <= len(blob) - cab_idx:
                save_item(blob[cab_idx : cab_idx + cab_sz], raw_name=f"{label}_archive.cab", extractor=extractor, item_type="carved_cab")
