"""Synthetic Windows minidump builder for tests (Bloco 13, C1).

Produces a small, standards-shaped ``MDMP`` file with ModuleListStream (4), Memory64ListStream (9) and
MemoryInfoListStream (16), laid out as documented for MINIDUMP_HEADER / MINIDUMP_DIRECTORY and as parsed by the
``minidump`` package (0.0.24). Nothing is ever executed: process memory is fabricated from bytes in the test.
"""

from __future__ import annotations

import struct
from pathlib import Path

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_PRIVATE = 0x20000
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_READWRITE = 0x04


def map_pe_to_memory(pe: bytes) -> bytes:
    """Map an on-disk PE into its in-memory layout (headers at 0, sections at their RVAs)."""
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    soi = struct.unpack_from("<I", pe, opt + 56)[0]
    hdr_size = struct.unpack_from("<I", pe, opt + 60)[0]
    img = bytearray(soi)
    img[:hdr_size] = pe[:hdr_size]
    st = opt + opt_sz
    for i in range(nsec):
        o = st + i * 40
        vsz, va, rsz, roff = struct.unpack_from("<IIII", pe, o + 8)
        chunk = pe[roff : roff + min(rsz, vsz or rsz)]
        img[va : va + len(chunk)] = chunk
    return bytes(img)


def build_synthetic_minidump(
    out_path: Path,
    *,
    modules: list[tuple[str, int, bytes]],
    regions: list[tuple[int, bytes, int, int]] | None = None,
) -> Path:
    """Write a minidump.

    modules: ``(name, base, memory_image_bytes)`` — first one is the main process image (MEM_IMAGE, RX).
    regions: extra ``(base, bytes, protect, type)`` committed regions (e.g. private RWX with an injected PE).
    """
    regions = list(regions or [])
    mem_ranges: list[tuple[int, bytes, int, int, int]] = []  # base, data, protect, type, alloc_base
    for _name, base, img in modules:
        mem_ranges.append((base, img, PAGE_EXECUTE_READ, MEM_IMAGE, base))
    for base, data, prot, mtype in regions:
        mem_ranges.append((base, data, prot, mtype, base))
    mem_ranges.sort(key=lambda r: r[0])

    n_streams = 3
    header_size = 32
    dir_rva = header_size
    cursor = dir_rva + n_streams * 12

    # ModuleListStream
    names_blob = bytearray()
    mod_entries = bytearray()
    mod_stream_size = 4 + 108 * len(modules)
    mod_rva = cursor
    names_rva = mod_rva + mod_stream_size
    name_offsets = []
    for name, _base, _img in modules:
        enc = name.encode("utf-16-le")
        name_offsets.append(names_rva + len(names_blob))
        names_blob += struct.pack("<I", len(enc)) + enc + b"\x00\x00"
    for (name, base, img), nrva in zip(modules, name_offsets):
        mod_entries += struct.pack("<QIIII", base, len(img), 0, 0, nrva)
        mod_entries += b"\x00" * 52  # VS_FIXEDFILEINFO
        mod_entries += struct.pack("<IIII", 0, 0, 0, 0)  # CvRecord, MiscRecord
        mod_entries += struct.pack("<QQ", 0, 0)
    mod_stream = struct.pack("<I", len(modules)) + bytes(mod_entries)
    cursor = names_rva + len(names_blob)

    # MemoryInfoListStream
    info_rva = cursor
    info = struct.pack("<IIQ", 16, 48, len(mem_ranges))
    for base, data, prot, mtype, alloc in mem_ranges:
        info += struct.pack("<QQIIQIIII", base, alloc, prot, 0, len(data), MEM_COMMIT, prot, mtype, 0)
    cursor = info_rva + len(info)

    # Memory64ListStream (descriptors, then contiguous data at BaseRva)
    m64_rva = cursor
    m64_size = 16 + 16 * len(mem_ranges)
    base_rva = m64_rva + m64_size
    m64 = struct.pack("<QQ", len(mem_ranges), base_rva)
    for base, data, *_ in mem_ranges:
        m64 += struct.pack("<QQ", base, len(data))
    data_blob = b"".join(r[1] for r in mem_ranges)

    header = b"MDMP" + struct.pack("<HHIIIIII", 0xA793, 0, n_streams, dir_rva, 0, 0, 0, 0)
    directory = struct.pack("<III", 4, len(mod_stream), mod_rva)
    directory += struct.pack("<III", 16, len(info), info_rva)
    directory += struct.pack("<III", 9, m64_size, m64_rva)
    blob = header + directory + mod_stream + bytes(names_blob) + info + m64 + data_blob
    out_path.write_bytes(blob)
    return out_path
