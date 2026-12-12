"""Reusable deterministic synthetic PE32+ (x86-64) builder for smoke tests and defensive unit tests.

Produces small, valid, LIEF/pefile/Ghidra-parseable PE32+ executables using only stdlib `struct`.
Never executes any generated artifact.
"""

from __future__ import annotations

import struct
from pathlib import Path


def _align_up(val: int, align: int) -> int:
    return ((val + align - 1) // align) * align


def build_synthetic_pe64(
    out_path: Path,
    *,
    ep_code: bytes | None = None,
    extra_section_name: str = ".mysec",
    extra_section_data: bytes | None = None,
    extra_section_characteristics: int = 0x60000020,
    extra_sections: list[tuple[str, bytes, int, int | None]] | None = None,
    timestamp: int = 0,
    manifest_xml: bytes | None = None,
    tls_callback_rva: int | None = None,
    minimal_loader_imports: bool = True,
    custom_imports: dict[str, list[str]] | None = None,
    memory_dump_layout: bool = False,
) -> Path:
    """Construct a valid, LIEF/pefile/Ghidra-parseable PE32+ (x86-64) executable via `struct.pack`.

    Parameters
    ----------
    out_path:
        Destination path to write the synthetic PE bytes.
    ep_code:
        Optional x86-64 machine code placed at the entry point (`.text` RVA `0x1000`).
    extra_section_name:
        Name of optional extra section when `extra_section_data` is provided.
    extra_section_data:
        Optional raw bytes for an extra section.
    extra_section_characteristics:
        PE section characteristics flags for `extra_section_data` (default RX code `0x60000020`).
    extra_sections:
        Optional list of `(name, raw_bytes, characteristics, virtual_size_override)` tuples.
        If `raw_bytes` is empty and `virtual_size_override > 0`, emits a `raw_size == 0` section.
    timestamp:
        COFF `TimeDateStamp` value.
    manifest_xml:
        Optional XML bytes placed in a `.mdata` section for manifest parser tests.
    tls_callback_rva:
        Optional RVA of a TLS callback to populate `IMAGE_DIRECTORY_ENTRY_TLS`.
    minimal_loader_imports:
        When True and `custom_imports` is None, adds `KERNEL32.dll` (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`).
    custom_imports:
        Optional mapping `{dll_name: [func_name, ...]}` replacing the default import table.
    memory_dump_layout:
        When True, writes sections with `PointerToRawData == VirtualAddress` and `SizeOfRawData == VirtualSize`
        (simulating an unaligned memory dump PE for B6 tests).
    """
    imagebase = 0x140000000
    sec_align = 0x1000
    file_align = 0x200

    # Prepare `.text` (RVA 0x1000)
    text_buf = bytearray(0x400)
    stub = ep_code or b"\x48\x83\xec\x28\x31\xc0\x48\x83\xc4\x28\xc3"
    text_buf[0 : len(stub)] = stub
    for i in range(len(stub), 0x400):
        text_buf[i] = 0xCC

    # Prepare `.idata` (RVA 0x2000) supporting arbitrary multi-DLL import tables + optional TLS directory
    idata_rva = 0x2000
    imports_map: dict[str, list[str]] = {}
    if custom_imports is not None:
        imports_map = {dll: list(fns) for dll, fns in custom_imports.items() if fns}
    elif minimal_loader_imports:
        imports_map = {"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]}

    has_imports = bool(imports_map)
    # Allocate generous `.idata` buffer (at least 0x400 bytes, expanded for large import tables)
    est_idata = 0x400
    if has_imports:
        total_fns = sum(len(v) for v in imports_map.values())
        est_idata = max(0x400, _align_up(0x400 + len(imports_map) * 64 + total_fns * 64, file_align))
    idata_buf = bytearray(est_idata)
    import_dir_size = 0
    tls_dir_offset = 0x200

    if has_imports:
        dll_list = list(imports_map.items())
        desc_count = len(dll_list) + 1  # null terminator descriptor
        import_dir_size = desc_count * 20
        # Place TLS directory after descriptors if descriptors exceed 0x200
        tls_dir_offset = max(0x200, _align_up(import_dir_size + 0x40, 0x20))
        cursor = _align_up(tls_dir_offset + 0x100, 0x20)
        # Ensure buffer is big enough
        needed_space = cursor + sum((len(fns) + 1) * 16 + len(dll) + 4 + sum(len(f) + 4 for f in fns) for dll, fns in dll_list) + 0x200
        if needed_space > len(idata_buf):
            idata_buf.extend(b"\x00" * (_align_up(needed_space, file_align) - len(idata_buf)))

        for d_idx, (dll_name, fn_names) in enumerate(dll_list):
            ilt_off = cursor
            cursor += (len(fn_names) + 1) * 8
            iat_off = cursor
            cursor += (len(fn_names) + 1) * 8

            dll_bytes = dll_name.encode("ascii", errors="ignore") + b"\x00"
            dll_off = cursor
            idata_buf[dll_off : dll_off + len(dll_bytes)] = dll_bytes
            cursor = _align_up(cursor + len(dll_bytes), 4)

            struct.pack_into(
                "<IIIII",
                idata_buf,
                d_idx * 20,
                idata_rva + ilt_off,
                0,
                0,
                idata_rva + dll_off,
                idata_rva + iat_off,
            )

            for f_idx, fn_name in enumerate(fn_names):
                hint_name_off = cursor
                fn_bytes = fn_name.encode("ascii", errors="ignore") + b"\x00"
                idata_buf[hint_name_off : hint_name_off + 2] = b"\x00\x00"
                idata_buf[hint_name_off + 2 : hint_name_off + 2 + len(fn_bytes)] = fn_bytes
                cursor = _align_up(cursor + 2 + len(fn_bytes), 2)
                struct.pack_into("<Q", idata_buf, ilt_off + f_idx * 8, idata_rva + hint_name_off)
                struct.pack_into("<Q", idata_buf, iat_off + f_idx * 8, idata_rva + hint_name_off)

    if tls_callback_rva is not None:
        # IMAGE_TLS_DIRECTORY64 @ tls_dir_offset
        if tls_dir_offset + 0x80 > len(idata_buf):
            idata_buf.extend(b"\x00" * (_align_up(tls_dir_offset + 0x100, file_align) - len(idata_buf)))
        struct.pack_into(
            "<QQQQII",
            idata_buf,
            tls_dir_offset,
            0,
            0,
            imagebase + idata_rva + tls_dir_offset + 0x50,
            imagebase + idata_rva + tls_dir_offset + 0x60,
            0,
            0,
        )
        struct.pack_into("<QQ", idata_buf, tls_dir_offset + 0x60, imagebase + int(tls_callback_rva), 0)

    # Section spec: (name_bytes, data_bytes, characteristics, virtual_size_override)
    sec_specs: list[tuple[bytes, bytes, int, int | None]] = [
        (b".text", bytes(text_buf), 0x60000020, None),
        (b".idata", bytes(idata_buf), 0xC0000040, None),
    ]
    if manifest_xml is not None:
        raw_m = manifest_xml + b"\x00" * 32
        padded_m = raw_m + b"\x00" * (_align_up(len(raw_m), file_align) - len(raw_m))
        sec_specs.append((b".mdata", padded_m, 0x40000040, None))
    if extra_section_data is not None:
        raw_ex = bytes(extra_section_data)
        padded_ex = raw_ex + b"\x00" * (_align_up(max(1, len(raw_ex)), file_align) - len(raw_ex))
        sec_name_b = extra_section_name.encode("ascii", errors="ignore")[:8]
        sec_specs.append((sec_name_b, padded_ex, extra_section_characteristics, None))
    if extra_sections:
        for s_name, s_data, s_chars, s_vsz in extra_sections:
            sec_specs.append((s_name.encode("ascii", errors="ignore")[:8], bytes(s_data), int(s_chars), s_vsz))

    hdr_size = 0x1000 if memory_dump_layout else 0x400
    hdr = bytearray(hdr_size)
    hdr[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", hdr, 0x3C, e_lfanew)
    hdr[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH",
        hdr,
        e_lfanew + 4,
        0x8664,
        len(sec_specs),
        int(timestamp) & 0xFFFFFFFF,
        0,
        0,
        0xF0,
        0x0022,
    )

    opt = e_lfanew + 24
    struct.pack_into("<H", hdr, opt, 0x20B)  # PE32+
    struct.pack_into("<I", hdr, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<QII", hdr, opt + 24, imagebase, sec_align, file_align)
    struct.pack_into("<H", hdr, opt + 68, 3)  # WINDOWS_CUI
    struct.pack_into("<I", hdr, opt + 108, 16)  # NumberOfRvaAndSizes

    if has_imports:
        struct.pack_into("<II", hdr, opt + 112 + 8 * 1, idata_rva, import_dir_size)
    if tls_callback_rva is not None:
        struct.pack_into("<II", hdr, opt + 112 + 8 * 9, idata_rva + tls_dir_offset, 40)

    sec_table_off = opt + 0xF0
    cur_rva = 0x1000
    cur_roff = hdr_size
    body = bytearray()
    for idx, (sname, sbytes, schars, vsz_override) in enumerate(sec_specs):
        o = sec_table_off + idx * 40
        hdr[o : o + 8] = sname.ljust(8, b"\x00")[:8]
        if len(sbytes) == 0 and vsz_override is not None and vsz_override > 0:
            vsz = int(vsz_override)
            rsz = 0
            roff = 0
            padded = b""
        elif memory_dump_layout:
            vsz = _align_up(max(len(sbytes), vsz_override or 1), sec_align)
            rsz = vsz
            roff = cur_rva
            padded = sbytes.ljust(rsz, b"\x00")
            # Ensure body reaches cur_rva - hdr_size
            target_body_off = cur_rva - hdr_size
            if len(body) < target_body_off:
                body.extend(b"\x00" * (target_body_off - len(body)))
        else:
            vsz = int(vsz_override) if vsz_override is not None else len(sbytes)
            rsz = _align_up(len(sbytes), file_align)
            roff = cur_roff
            padded = sbytes.ljust(rsz, b"\x00")

        struct.pack_into("<IIII", hdr, o + 8, vsz, cur_rva, rsz, roff)
        struct.pack_into("<I", hdr, o + 36, schars)
        body.extend(padded)
        cur_rva += _align_up(max(vsz, 1), sec_align)
        if not memory_dump_layout:
            cur_roff += rsz

    struct.pack_into("<II", hdr, opt + 56, cur_rva, hdr_size)  # SizeOfImage, SizeOfHeaders
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(hdr + body))
    return out_path
