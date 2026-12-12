"""Bloco 13 — Parte C (dumps, protection_state, unpack_delta) and Parte D3/D4 (local KB, TLSH, winapi KB)."""

from __future__ import annotations

import json
import random
import shutil
import struct
from pathlib import Path

import pytest

from reatlas.core.synthetic_minidump import (
    MEM_PRIVATE,
    PAGE_EXECUTE_READWRITE,
    build_synthetic_minidump,
    map_pe_to_memory,
)
from reatlas.core.synthetic_pe import build_synthetic_pe64
from reatlas.mcp_server.tools import ReAtlasServices

CHOICE = Path(r"C:\Windows\System32\choice.exe")


@pytest.fixture()
def exotic(tmp_path: Path) -> Path:
    d = tmp_path / "dump çã (1)"
    d.mkdir()
    return d


# ------------------------------------------------------------------ C1
def test_c1_minidump_carves_main_and_injected_images(services: ReAtlasServices, exotic: Path) -> None:
    orig = build_synthetic_pe64(exotic / "orig ç.exe", custom_imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]})
    main = build_synthetic_pe64(exotic / "main.bin", custom_imports={"WINHTTP.dll": ["WinHttpOpen", "WinHttpSendRequest"]})
    inj = build_synthetic_pe64(exotic / "inj.bin", custom_imports={"ADVAPI32.dll": ["RegSetValueExW"]}, extra_section_data=b"INJ" * 100)
    dmp = build_synthetic_minidump(
        exotic / "proc ç.dmp",
        modules=[("C:\\vm\\orig.exe", 0x140000000, map_pe_to_memory(main.read_bytes())), ("C:\\Windows\\System32\\ntdll.dll", 0x7FF800000000, b"\x00" * 0x2000)],
        regions=[(0x2A0000, map_pe_to_memory(inj.read_bytes()), PAGE_EXECUTE_READWRITE, MEM_PRIVATE),
                 (0x3B0000, b"\xfc\x48\x83\xe4" + b"\x90" * 4092, PAGE_EXECUTE_READWRITE, MEM_PRIVATE)],
    )
    cid = services.triage_binary(target_path=str(orig)).model_dump(mode="json")["case_id"]
    env = services.extract_embedded(case_id=cid, extractors=["minidump"], options={"dump_path": str(dmp)}).model_dump(mode="json")
    assert env["ok"], env.get("error")
    md = env["summary"]["dump_ingest"]["minidump"]
    assert md["parsed"] and md["modules_count"] == 2 and md["exec_private_without_pe"] == 1
    reasons = {c["carve_reason"] for c in md["carved_images"]}
    assert {"main_module", "private_RWX_region"} <= reasons
    case = services.case_store.get_case(cid)
    kids = [c for c in case.child_cases if c.get("relation") == "unpacked_dump"]
    assert len(kids) == 2
    child = services.triage_binary(case_id=kids[0]["case_id"]).model_dump(mode="json")
    assert child["summary"]["is_memory_dump"] is True


def test_c1_pe_sieve_folder_tolerant(services: ReAtlasServices, exotic: Path) -> None:
    orig = build_synthetic_pe64(exotic / "orig.exe")
    ps = exotic / "process_4242"
    ps.mkdir()
    build_synthetic_pe64(ps / "140000000.orig.exe", custom_imports={"CRYPT32.dll": ["CryptUnprotectData"]})
    (ps / "2a0000.shc").write_bytes(b"\xfc\x48\x83" * 50)
    (ps / "dump_report.json").write_text(json.dumps({"dumps": [{"dump_file": "140000000.orig.exe", "module": "140000000"}]}))
    env = services.extract_embedded(target_path=str(orig), extractors=["pe_sieve"], source_path=str(ps)).model_dump(mode="json")
    assert env["ok"]
    assert env["summary"]["dump_ingest"]["pe_sieve"] == {"reports_found": ["dump_report.json"], "pe_files_attached": 1, "non_pe_files": 1}
    item = env["page"]["items"][0]
    assert item["relation"] == "unpacked_dump" and item["report_entries"][0]["module"] == "140000000"
    assert any("not verified offline" in lim for lim in env["limitations"])


def test_c1_pe_dump_realign_and_iat_delta(services: ReAtlasServices, exotic: Path) -> None:
    orig = build_synthetic_pe64(exotic / "orig.exe", custom_imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]})
    dump = build_synthetic_pe64(exotic / "x64dbg dump.bin", custom_imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualAlloc"],
                                                                            "WININET.dll": ["InternetOpenW"]}, memory_dump_layout=True)
    env = services.extract_embedded(target_path=str(orig), extractors=["pe_dump"], source_path=str(dump)).model_dump(mode="json")
    pd = env["summary"]["dump_ingest"]["pe_dump"]
    assert pd["was_memory_layout"] and pd["imports_reconstructed"] == 2 and pd["new_dlls"] == ["wininet.dll"]


# ------------------------------------------------------------------ C3
def _prot_code() -> bytes:
    base = 0x140001000
    buf = bytearray(b"\xcc" * 0x400)

    def call(frm: int, to: int) -> bytes:
        return b"\xe8" + struct.pack("<i", to - (frm + 5))

    e = b"\x48\x83\xec\x28"
    for off in (0x40, 0x80, 0xC0):
        e += call(base + len(e), base + off)
    e += b"\x48\x83\xc4\x28\xc3"
    buf[0 : len(e)] = e
    buf[0x40:0x48] = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3"
    f2 = b"\x68\x78\x56\x34\x12" + call(base + 0x85, 0x140003010) + b"\xc3"
    buf[0x80 : 0x80 + len(f2)] = f2
    junk = b"\x48\x87\xc0\x9c\x9d\x48\x89\xdb\xf8\xf9\xf5\x51\x59\x48\x87\xdb\x9c\x9d\x52\x5a\x31\xc0\xc3"
    buf[0xC0 : 0xC0 + len(junk)] = junk
    return bytes(buf)


def test_c3_protection_state_on_synthetic_dump(services: ReAtlasServices, exotic: Path) -> None:
    vmp = bytes(random.Random(7).randrange(256) for _ in range(0x1000))
    p = build_synthetic_pe64(exotic / "prot dump ç.bin", ep_code=_prot_code(), extra_sections=[(".vmp0", vmp, 0x60000020, None)],
                             custom_imports={"KERNEL32.dll": ["GetProcAddress"]}, memory_dump_layout=True)
    cid = services.triage_binary(target_path=str(p)).model_dump(mode="json")["case_id"]
    env = services.list_code_units(case_id=cid, limit=50).model_dump(mode="json")
    pm = env["summary"]["protection_map"]
    states = {u["address"]: u["protection_state"] for u in env["page"]["items"]}
    assert states.get("0x140001080") == "virtualized"
    assert states.get("0x1400010c0") == "mutated"
    assert states.get("0x140001040") == "intact"
    assert pm["virtualized"] >= 1 and "virtualizadas" in pm["sentence"]


def test_c3_protection_state_absent_on_plain_native(services: ReAtlasServices, tmp_path: Path) -> None:
    if not CHOICE.is_file():
        pytest.skip("choice.exe required")
    dst = tmp_path / "c.exe"
    shutil.copyfile(CHOICE, dst)
    env = services.list_code_units(target_path=str(dst)).model_dump(mode="json")
    assert "protection_map" not in env["summary"]


# ------------------------------------------------------------------ C2
def test_c2_unpack_delta(services: ReAtlasServices, exotic: Path) -> None:
    vmp = bytes(random.Random(3).randrange(256) for _ in range(0x3000))
    payload = (b"https://c2.example-bad.test/gate.php\x00Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
               b"Decrypting configuration blob\x00").ljust(0x800, b"\x00")
    a = build_synthetic_pe64(exotic / "packed ç.exe", extra_sections=[(".code1", b"", 0x60000020, 0x1000), (".vmp0", vmp, 0x60000020, None)],
                             custom_imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]})
    b = build_synthetic_pe64(exotic / "dump ç.bin", extra_sections=[(".code1", payload, 0x60000020, None), (".vmp0", vmp, 0x60000020, None)],
                             custom_imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect", "CreateFileW"],
                                             "WININET.dll": ["InternetOpenUrlW"]}, memory_dump_layout=True)
    cid = services.triage_binary(target_path=str(a)).model_dump(mode="json")["case_id"]
    ex = services.extract_embedded(case_id=cid, extractors=["pe_dump"], source_path=str(b)).model_dump(mode="json")
    child = ex["page"]["items"][0]["child_case_id"]
    env = services.diff_binaries(path_a=str(a), path_b=f"case:{child}", skip_capa=True, include_full_diff=False,
                                 options={"mode": "unpack_delta"}).model_dump(mode="json")
    assert env["ok"], env.get("error")
    ud = env["summary"]["unpack_delta"]
    assert ud["counts"]["sections"] == 1 and ud["revealed_sections"][0]["change"] == "raw_size_0_to_content"
    assert ud["counts"]["imports"] == 2 and ud["counts"]["iocs"] >= 1
    names = {f["name"] for f in env["facets_available"]}
    assert {"revealed_functions", "revealed_strings", "revealed_iocs"} <= names
    leads = services.case_manage(action="leads", case_id=cid).model_dump(mode="json")["summary"]["leads"]
    assert not any(l["title"].startswith("Compare original vs dump") for l in leads)


# ------------------------------------------------------------------ D3
def test_d3_tlsh_pure_python_matches_native() -> None:
    tlsh = pytest.importorskip("tlsh")
    from reatlas.core.tlsh_py import tlsh_diff_py, tlsh_py

    files = [p for p in sorted(Path(r"C:\Windows\System32").glob("*.exe"))[:25] if p.stat().st_size < 3_000_000]
    digests = []
    for p in files:
        data = p.read_bytes()
        native = tlsh.hash(data)
        native = "" if native == "TNULL" else native
        assert tlsh_py(data) == native, p
        digests.append(native)
    for x, y in zip(digests, digests[1:]):
        if x and y:
            assert tlsh_diff_py(x, y) == tlsh.diff(x, y)
    assert tlsh_py(b"a" * 49) == ""


def test_d3_similar_case_and_annotation_propagation(services: ReAtlasServices, tmp_path: Path) -> None:
    if not CHOICE.is_file():
        pytest.skip("choice.exe required")
    d = tmp_path / "kb çã"
    d.mkdir()
    first = d / "primeiro.exe"
    shutil.copyfile(CHOICE, first)
    second = d / "variante ç.exe"
    second.write_bytes(CHOICE.read_bytes() + b"OVERLAY-VARIANT-" * 8)
    cid1 = services.triage_binary(target_path=str(first)).model_dump(mode="json")["case_id"]
    services.list_code_units(case_id=cid1)
    services.code_workbench(case_id=cid1, action="rename", address="0x140003be8", name="parse_choice_args")
    tri2 = services.triage_binary(target_path=str(second)).model_dump(mode="json")
    sims = tri2["summary"]["similar_cases"]
    assert sims and sims[0]["case_id"] == cid1 and sims[0]["epistemic"] == "inference"
    lu = services.list_code_units(case_id=tri2["case_id"]).model_dump(mode="json")
    prop = lu["summary"]["kb_propagated_annotations"]
    assert prop["epistemic"] == "inference" and any(x["name"] == "parse_choice_args" and x["source_case"] == cid1 for x in prop["sample"])
    ann = services.annotations.load(tri2["case_id"])["names"]["0x140003be8"]
    assert ann["epistemic"] == "inference" and ann["source_case_id"] == cid1
    sim = services.case_manage(action="similar", case_id=tri2["case_id"]).model_dump(mode="json")["summary"]
    assert any(r.startswith("shared_functions=") for r in sim["similar_cases"][0]["reasons"])
    leads = services.case_manage(action="leads", case_id=tri2["case_id"]).model_dump(mode="json")["summary"]["leads"]
    assert any(l["title"].startswith("Diff against similar case") for l in leads)
    # analyst names are never overwritten by propagation
    services.code_workbench(case_id=tri2["case_id"], action="rename", address="0x140003be8", name="my_name")
    services.kb.propagate_annotations(tri2["case_id"])
    assert services.annotations.load(tri2["case_id"])["names"]["0x140003be8"]["name"] == "my_name"


def test_d3_kb_yara_rules_reused(services: ReAtlasServices, tmp_path: Path) -> None:
    if not CHOICE.is_file():
        pytest.skip("choice.exe required")
    d = tmp_path / "yara kb ç"
    d.mkdir()
    a = d / "a.exe"
    shutil.copyfile(CHOICE, a)
    cid = services.triage_binary(target_path=str(a)).model_dump(mode="json")["case_id"]
    gen = services.notebook_record(case_id=cid, action="generate_yara").model_dump(mode="json")
    assert gen["ok"] and gen["summary"]["kb_yara_rules"]
    y = services.scan_yara(case_id=cid, category="kb").model_dump(mode="json")
    assert y["ok"] and y["summary"]["match_count"] >= 1
    h = services.hunt_directory(directory=str(d), rules="kb").model_dump(mode="json")
    assert h["ok"] and h["summary"]["yara_matched_files"] >= 1


# ------------------------------------------------------------------ D4
def test_d4_winapi_kb_lookup_and_line_annotation() -> None:
    from reatlas.analyzers import winapi_kb

    st = winapi_kb.stats()
    assert st["apis"] >= 300 and st["curated"] >= 100
    e = winapi_kb.lookup("CRYPT32.dll!CryptUnprotectData")
    assert "T1555.003" in e["attack"] and e["source"].startswith("capa-rules")
    assert winapi_kb.lookup("sym.imp.KERNEL32.dll_VirtualAllocEx")["name"] == "VirtualAllocEx"
    assert winapi_kb.lookup("ShellExecuteExW")["name"] in ("ShellExecuteEx", "ShellExecute")
    assert winapi_kb.lookup("GetLastError") is None  # generic APIs are not annotated
    out, notes = winapi_kb.annotate_lines(["  r = CryptUnprotectData(&in, 0, 0, 0, 0, 0, &out);", "  x = y + 1;"])
    assert "// [KB] " in out[0] and "T1555.003" in out[0] and out[1] == "  x = y + 1;"
    assert notes[0]["api"] == "CryptUnprotectData"
