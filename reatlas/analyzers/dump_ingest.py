"""Static ingestion of analyst-produced dumps (Bloco 13, C1) — the ReAtlas NEVER produces dumps itself.

Dumps are created by the analyst inside an isolated VM (pe-sieve, x64dbg+Scylla, procdump). ReAtlas only *reads*
them, offline:

- ``minidump``: Windows ``.dmp`` files parsed with the ``minidump`` package (pure Python; API verified on 0.0.24:
  ``MinidumpFile.parse_external``, ``.modules.modules[*].name/baseaddress/size``, ``.memory_info.infos[*]``
  with ``BaseAddress/AllocationBase/RegionSize/State/Protect/Type`` enums, ``.memory_segments_64`` /
  ``.memory_segments`` with ``start_virtual_address/size/start_file_address``). PE images are carved from
  (a) the main module, (b) private/mapped executable regions that start with a valid ``MZ``/``PE`` header and
  (c) ``MEM_IMAGE`` allocations that are not in the module list (manually mapped / hollowed images).
- ``pe_sieve``: an output folder of pe-sieve. The report JSON layout could NOT be verified offline (no local docs),
  so the parser is deliberately tolerant: every PE file actually present in the folder becomes a child case; report
  entries are linked to a file only when one of their string values names that file, and only their scalar fields
  are copied verbatim (no field name is assumed).
- ``pe_dump``: a single dumped PE (x64dbg/Scylla, pe-sieve). Memory layout (raw == virtual) is realigned with the
  existing Bloco 12 B6 routine; the import table of the dump is compared with the original target's imports.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any, Callable

MAX_IMAGE_BYTES = 48 * 1024 * 1024
EXEC_PROTECT = {0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000

SaveItem = Callable[..., bool]


def _enum_val(v: Any) -> int | None:
    if v is None:
        return None
    return int(getattr(v, "value", v))


def pe_header_info(buf: bytes) -> dict[str, Any] | None:
    """Return basic PE header facts if `buf` starts with a valid MZ/PE header, else None."""
    if len(buf) < 0x100 or buf[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(buf) or e_lfanew > 0x1000:
        return None
    if buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    machine, nsec, _ts, _p, _n, opt_sz, chars = struct.unpack_from("<HHIIIHH", buf, e_lfanew + 4)
    opt = e_lfanew + 24
    if opt + opt_sz > len(buf) or not (0 < nsec <= 96):
        return None
    magic = struct.unpack_from("<H", buf, opt)[0]
    if magic not in (0x10B, 0x20B):
        return None
    size_of_image = struct.unpack_from("<I", buf, opt + 56)[0]
    sec_align = struct.unpack_from("<I", buf, opt + 32)[0]
    file_align = struct.unpack_from("<I", buf, opt + 36)[0]
    sections = []
    st = opt + opt_sz
    for i in range(nsec):
        o = st + i * 40
        if o + 40 > len(buf):
            break
        name = buf[o : o + 8].rstrip(b"\x00").decode("latin-1", "replace")
        vsz, va, rsz, roff = struct.unpack_from("<IIII", buf, o + 8)
        ch = struct.unpack_from("<I", buf, o + 36)[0]
        sections.append({"name": name, "vsize": vsz, "va": va, "rsize": rsz, "roff": roff, "chars": ch, "hdr_off": o})
    return {
        "machine": machine,
        "is_dll": bool(chars & 0x2000),
        "pe32_plus": magic == 0x20B,
        "size_of_image": size_of_image,
        "section_alignment": sec_align,
        "file_alignment": file_align,
        "sections": sections,
    }


def memory_image_to_raw_eq_virtual(img: bytes) -> bytes:
    """Rewrite section headers of a memory-mapped image so PointerToRawData == VirtualAddress.

    The result is a valid on-disk PE in "virtual layout" that the Bloco 12 B6 realigner recognises and
    converts into a file-aligned copy during `triage_binary`.
    """
    info = pe_header_info(img)
    if info is None:
        return img
    out = bytearray(img)
    for s in info["sections"]:
        va, vsz = s["va"], s["vsize"] or s["rsize"]
        if va >= len(out):
            struct.pack_into("<II", out, s["hdr_off"] + 16, 0, 0)
            continue
        size = min(vsz, len(out) - va)
        struct.pack_into("<II", out, s["hdr_off"] + 16, size, va)
    return bytes(out)


class _VaReader:
    """Reads virtual address ranges from minidump memory segments (zero-fill for absent pages)."""

    def __init__(self, fh: Any, segments: list[Any]) -> None:
        self.fh = fh
        self.segs = sorted(
            ((int(s.start_virtual_address), int(s.size), int(s.start_file_address)) for s in segments),
            key=lambda t: t[0],
        )

    def read(self, va: int, size: int) -> tuple[bytes, int]:
        """Return (bytes, present_byte_count)."""
        out = bytearray(size)
        present = 0
        end = va + size
        for start, sz, foff in self.segs:
            s_end = start + sz
            if s_end <= va or start >= end:
                continue
            lo, hi = max(va, start), min(end, s_end)
            self.fh.seek(foff + (lo - start))
            chunk = self.fh.read(hi - lo)
            out[lo - va : lo - va + len(chunk)] = chunk
            present += len(chunk)
        return bytes(out), present

    def has(self, va: int) -> bool:
        return any(start <= va < start + sz for start, sz, _ in self.segs)


def ingest_minidump(
    dump_path: Path,
    save_item: SaveItem,
    limitations: list[str],
    *,
    max_regions: int = 4000,
) -> dict[str, Any]:
    """Parse a Windows minidump and carve PE images. Returns facets/summary fragments."""
    try:
        from minidump.minidumpfile import MinidumpFile
    except Exception as exc:  # pragma: no cover - dependency missing
        limitations.append(f"minidump package unavailable ({type(exc).__name__}: {exc}); install `minidump`.")
        return {"minidump": {"parsed": False}}

    result: dict[str, Any] = {"parsed": False}
    with dump_path.open("rb") as fh:
        try:
            mf = MinidumpFile.parse_external(fh, filename=dump_path.name)
        except Exception as exc:
            limitations.append(f"Minidump parse failed ({type(exc).__name__}: {str(exc)[:160]}).")
            return {"minidump": result}
        result["parsed"] = True
        modules = list(getattr(mf.modules, "modules", []) or []) if mf.modules else []
        segs: list[Any] = []
        if mf.memory_segments_64 is not None:
            segs.extend(mf.memory_segments_64.memory_segments)
        if mf.memory_segments is not None:
            segs.extend(mf.memory_segments.memory_segments)
        reader = _VaReader(fh, segs)
        infos = list(getattr(mf.memory_info, "infos", []) or []) if mf.memory_info else []
        result.update(
            {
                "modules_count": len(modules),
                "memory_segments": len(segs),
                "memory_info_regions": len(infos),
                "captured_bytes": sum(int(s.size) for s in segs),
            }
        )
        if not segs:
            limitations.append("Minidump has no memory list streams (MiniDumpNormal without memory?): nothing to carve.")
        if not infos:
            limitations.append(
                "Minidump has no MemoryInfoList stream: page protections unknown; carving falls back to page-aligned MZ scan."
            )

        mod_rows = []
        module_bases = set()
        for m in modules:
            base, size = int(m.baseaddress), int(m.size)
            module_bases.add(base)
            mod_rows.append(
                {
                    "name": str(m.name or "")[-160:],
                    "base": hex(base),
                    "size": size,
                    "captured": reader.has(base),
                }
            )

        carved: list[dict[str, Any]] = []
        carved_bases: set[int] = set()

        def _carve(base: int, why: str, extra: dict[str, Any]) -> None:
            if base in carved_bases:
                return
            head, present = reader.read(base, 0x1000)
            if present == 0:
                return
            info = pe_header_info(head)
            if info is None:
                return
            soi = int(info["size_of_image"])
            if soi <= 0 or soi > MAX_IMAGE_BYTES:
                limitations.append(f"Image at {hex(base)} declares SizeOfImage={soi}; skipped (cap {MAX_IMAGE_BYTES}).")
                return
            img, present = reader.read(base, soi)
            carved_bases.add(base)
            fixed = memory_image_to_raw_eq_virtual(img)
            label = Path(str(extra.get("module_name") or "image").replace("\\", "/")).name or "image"
            meta = {
                "source": "minidump",
                "carve_reason": why,
                "image_base": hex(base),
                "size_of_image": soi,
                "captured_pct": round(100.0 * present / max(1, soi), 1),
                "is_dll": info["is_dll"],
                **extra,
            }
            ok = save_item(
                fixed,
                raw_name=f"dump_{base:x}_{label}.bin",
                extractor="minidump",
                item_type="pe_image_memory_layout",
                relation="unpacked_dump",
                meta=meta,
            )
            carved.append({**meta, "saved": bool(ok)})

        # (a) main module = first module in the list (the process image)
        if modules:
            m0 = modules[0]
            _carve(int(m0.baseaddress), "main_module", {"module_name": str(m0.name or "")[-120:]})

        # (b)/(c) executable private/mapped regions and unlisted MEM_IMAGE allocations
        exec_regions = []
        alloc_seen: set[int] = set()
        for mi in infos[:max_regions]:
            state = _enum_val(mi.State)
            prot = _enum_val(mi.Protect)
            mtype = _enum_val(mi.Type)
            if state != MEM_COMMIT:
                continue
            base = int(mi.BaseAddress)
            alloc = int(mi.AllocationBase or base)
            if mtype in (MEM_PRIVATE, MEM_MAPPED) and prot in EXEC_PROTECT:
                head, present = reader.read(base, 0x40)
                exec_regions.append(
                    {
                        "base": hex(base),
                        "allocation_base": hex(alloc),
                        "size": int(mi.RegionSize),
                        "protect": EXEC_PROTECT[prot],
                        "type": "private" if mtype == MEM_PRIVATE else "mapped",
                        "captured": present > 0,
                        "starts_with_mz": head[:2] == b"MZ",
                    }
                )
                for cand in (alloc, base):
                    _carve(cand, f"{'private' if mtype == MEM_PRIVATE else 'mapped'}_{EXEC_PROTECT[prot]}_region", {})
            elif mtype == MEM_IMAGE and alloc not in module_bases and alloc not in alloc_seen:
                alloc_seen.add(alloc)
                _carve(alloc, "unlisted_mem_image", {})

        if not infos:
            for start, sz, _ in reader.segs:
                for off in range(0, min(sz, 64 * 1024 * 1024), 0x1000):
                    va = start + off
                    if va in module_bases:
                        continue
                    head, _p = reader.read(va, 2)
                    if head == b"MZ":
                        _carve(va, "page_aligned_mz_scan", {})

        result["modules"] = mod_rows[:200]
        result["exec_private_regions"] = exec_regions[:500]
        result["carved_images"] = carved
        result["exec_private_without_pe"] = sum(1 for r in exec_regions if not r["starts_with_mz"])
    return {"minidump": result}


def _scalar_fields(d: dict[str, Any], limit: int = 16) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[str(k)[:40]] = v if not isinstance(v, str) else v[:200]
        if len(out) >= limit:
            break
    return out


def _walk_dicts(obj: Any, depth: int = 0):
    if depth > 8:
        return
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk_dicts(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:5000]:
            yield from _walk_dicts(v, depth + 1)


def ingest_pe_sieve_folder(folder: Path, save_item: SaveItem, limitations: list[str]) -> dict[str, Any]:
    """Attach every dumped PE present in a pe-sieve output folder; link report entries that name the file."""
    reports: dict[str, Any] = {}
    for jp in sorted(folder.glob("*.json"))[:20]:
        try:
            reports[jp.name] = json.loads(jp.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            limitations.append(f"Could not parse '{jp.name}' as JSON ({type(exc).__name__}).")
    limitations.append(
        "pe-sieve report schema not verified offline: files present in the folder are authoritative; report entries "
        "are linked only when one of their string values names the file, and only their scalar fields are copied."
    )
    files = [p for p in sorted(folder.iterdir()) if p.is_file() and p.suffix.lower() != ".json"][:400]
    entries = [d for rep in reports.values() for d in _walk_dicts(rep)]
    attached: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    for p in files:
        try:
            head = p.open("rb").read(0x1000)
        except OSError:
            continue
        linked = [
            _scalar_fields(d)
            for d in entries
            if any(isinstance(v, str) and Path(v.replace("\\", "/")).name.lower() == p.name.lower() for v in d.values())
        ][:3]
        if pe_header_info(head) is None:
            others.append({"file": p.name, "size": p.stat().st_size, "report_entries": linked})
            continue
        data = p.read_bytes()
        meta = {"source": "pe_sieve", "dump_file": p.name, "report_entries": linked}
        ok = save_item(
            data,
            raw_name=p.name,
            extractor="pe_sieve",
            item_type="pe_image",
            relation="unpacked_dump",
            meta=meta,
        )
        attached.append({**meta, "saved": bool(ok), "size": len(data)})
    return {
        "pe_sieve": {
            "reports_found": sorted(reports),
            "pe_files_attached": attached,
            "non_pe_files": others[:100],
        }
    }


def _import_summary(data: bytes, label: str) -> dict[str, Any]:
    from reatlas.core.lief_io import lief_parse_bytes

    try:
        b = lief_parse_bytes(data, label=label)
    except Exception as exc:
        return {"parsed": False, "error": f"{type(exc).__name__}: {str(exc)[:120]}"}
    imps: set[str] = set()
    dlls: set[str] = set()
    for lib in getattr(b, "imports", []) or []:
        dlls.add(str(lib.name).lower())
        for e in lib.entries:
            if e.name:
                imps.add(f"{str(lib.name).lower()}!{e.name}")
    sections = [str(s.name) for s in getattr(b, "sections", [])]
    imp_dir_section = None
    try:
        import lief

        d = b.data_directory(lief.PE.DataDirectory.TYPES.IMPORT_TABLE)
        if d.rva:
            sec = b.section_from_rva(d.rva)
            imp_dir_section = str(sec.name) if sec is not None else None
    except Exception:
        pass
    return {
        "parsed": True,
        "imports": imps,
        "dlls": dlls,
        "sections": sections,
        "import_directory_section": imp_dir_section,
    }


def ingest_pe_dump(
    dump_path: Path,
    original_path: Path | None,
    save_item: SaveItem,
    limitations: list[str],
    *,
    work_dir: Path,
) -> dict[str, Any]:
    """Attach a single dumped PE (realigned when in memory layout) and compare its imports with the original."""
    from reatlas.analyzers.triage import detect_and_realign_pe_memory_dump

    raw = dump_path.read_bytes()
    if pe_header_info(raw[:0x1000]) is None:
        limitations.append(f"'{dump_path.name}' is not a PE file (no valid MZ/PE header); pe_dump skipped.")
        return {"pe_dump": {"is_pe": False}}
    md = detect_and_realign_pe_memory_dump(raw, dest_dir=work_dir, stem=dump_path.stem)
    payload = raw
    if md.get("is_memory_dump") and md.get("realigned_copy_path"):
        payload = Path(md["realigned_copy_path"]).read_bytes()
    dump_imp = _import_summary(payload, dump_path.name)
    orig_imp = _import_summary(original_path.read_bytes(), original_path.name) if original_path else {"parsed": False}
    delta: dict[str, Any] = {}
    if dump_imp.get("parsed"):
        new_imps = sorted(dump_imp["imports"] - (orig_imp.get("imports") or set()))
        delta = {
            "dump_import_count": len(dump_imp["imports"]),
            "original_import_count": len(orig_imp.get("imports") or set()) if orig_imp.get("parsed") else None,
            "imports_reconstructed": len(new_imps),
            "new_imports_sample": new_imps[:40],
            "new_dlls": sorted(dump_imp["dlls"] - (orig_imp.get("dlls") or set()))[:40],
            "import_directory_section": dump_imp.get("import_directory_section"),
            "import_directory_in_new_section": bool(
                orig_imp.get("parsed")
                and dump_imp.get("import_directory_section")
                and dump_imp["import_directory_section"] not in (orig_imp.get("sections") or [])
            ),
        }
        if not dump_imp["imports"]:
            limitations.append(
                "Dump has no parseable import table (IAT not rebuilt). Rebuild it in the VM with Scylla "
                "(IAT Autosearch → Get Imports → Fix Dump) or use pe-sieve with import reconstruction."
            )
    meta = {
        "source": "pe_dump",
        "was_memory_layout": bool(md.get("is_memory_dump")),
        "sections_matched": md.get("sections_matched", 0),
        **{k: v for k, v in delta.items() if k != "new_imports_sample"},
    }
    ok = save_item(
        payload,
        raw_name=f"{dump_path.stem}_dump.bin",
        extractor="pe_dump",
        item_type="pe_image",
        relation="unpacked_dump",
        meta=meta,
    )
    return {"pe_dump": {"is_pe": True, "saved": bool(ok), **delta, "was_memory_layout": bool(md.get("is_memory_dump"))}}
