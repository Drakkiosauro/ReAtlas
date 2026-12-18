"""Block 13, E1: opt-in isolated function emulation (`code_workbench(action="emulate")`).

All targets are synthetic PE32+ files built in the test; nothing runs on the host CPU (Unicorn only).
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from reatlas.core.synthetic_pe import build_synthetic_pe64
from reatlas.mcp_server.tools import ReAtlasServices

unicorn = pytest.importorskip("unicorn")

BASE = 0x140001000
KEY = 0x5A

# decrypt(out=rcx, in=rdx, len=r8): out[i] = in[i] ^ 0x5A; returns out
DECRYPT = bytes.fromhex(
    "31C0"          # xor eax, eax
    "4D85C0"        # test r8, r8
    "7414"          # jz done
    "448A0C02"      # loop: mov r9b, [rdx+rax]
    "4180F15A"      # xor r9b, 0x5A
    "44880C01"      # mov [rcx+rax], r9b
    "48FFC0"        # inc rax
    "4C39C0"        # cmp rax, r8
    "72EC"          # jb loop
    "4889C8"        # done: mov rax, rcx
    "C3"            # ret
)
OFF_ALLOC, OFF_LOOP, OFF_UNMAPPED, OFF_SYSCALL = 0x40, 0x80, 0x90, 0xA0


def _alloc_fn(disp: int) -> bytes:
    # p = HeapAlloc(0, 0, 0x100); *(u32*)p = 'HOK!'; return p
    return (bytes.fromhex("4883EC28" "31C9" "31D2" "41B800010000")
            + b"\xff\x15" + struct.pack("<i", disp)
            + b"\xc7\x00" + b"HOK!"
            + bytes.fromhex("4883C428" "C3"))


def _code(disp: int) -> bytes:
    buf = bytearray(b"\xcc" * 0xC0)
    buf[0 : len(DECRYPT)] = DECRYPT
    a = _alloc_fn(disp)
    buf[OFF_ALLOC : OFF_ALLOC + len(a)] = a
    buf[OFF_LOOP : OFF_LOOP + 2] = b"\xeb\xfe"                       # jmp $
    buf[OFF_UNMAPPED : OFF_UNMAPPED + 9] = bytes.fromhex("488B042500000000C3")  # mov rax, [0]
    buf[OFF_SYSCALL : OFF_SYSCALL + 3] = bytes.fromhex("0F05C3")     # syscall
    return bytes(buf)


@pytest.fixture()
def emu_pe(tmp_path: Path) -> Path:
    import pefile

    out = tmp_path / "emu ç sample.exe"
    imports = {"KERNEL32.dll": ["GetProcessHeap", "HeapAlloc"]}
    build_synthetic_pe64(out, ep_code=_code(0), custom_imports=imports, minimal_loader_imports=False)
    pe = pefile.PE(data=out.read_bytes())
    slot = next(i.address for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports if i.name == b"HeapAlloc")
    pe.close()
    call_end = BASE + OFF_ALLOC + 4 + 2 + 2 + 6 + 6  # rip after `call [rip+disp]`
    build_synthetic_pe64(out, ep_code=_code(slot - call_end), custom_imports=imports, minimal_loader_imports=False)
    return out


@pytest.fixture()
def emu_services(services: ReAtlasServices) -> ReAtlasServices:
    services.config.emulation_enabled = True
    return services


def _emu(s: ReAtlasServices, target: Path, **kw) -> dict:
    return s.code_workbench(action="emulate", target_path=str(target), **kw).model_dump(mode="json")


def test_emulation_is_disabled_by_default(services: ReAtlasServices, emu_pe: Path, monkeypatch) -> None:
    from reatlas.core.config import ReAtlasConfig

    monkeypatch.delenv("REATLAS_ENABLE_EMULATION", raising=False)
    assert ReAtlasConfig().emulation_enabled is False
    assert services.config.emulation_enabled is False
    env = _emu(services, emu_pe, address=hex(BASE), args=["buf:8", "hex:00", 1])
    assert not env["ok"]
    assert env["error"]["code"] == "FEATURE_DISABLED"
    assert "REATLAS_ENABLE_EMULATION" in env["error"]["message"]


def test_env_flag_enables(monkeypatch) -> None:
    from reatlas.core.config import ReAtlasConfig

    monkeypatch.setenv("REATLAS_ENABLE_EMULATION", "1")
    assert ReAtlasConfig().emulation_enabled is True


def test_emulate_xor_decrypt_recovers_plaintext(emu_services: ReAtlasServices, emu_pe: Path) -> None:
    secret = b"http://evil.example/cfg"
    enc = bytes(b ^ KEY for b in secret)
    env = _emu(emu_services, emu_pe, address=hex(BASE), args=[f"buf:{len(secret)}", f"hex:{enc.hex()}", len(secret)])
    assert env["ok"], env.get("error")
    sm = env["summary"]
    assert sm["stop_reason"] == "returned" and sm["returned"] is True
    assert sm["epistemic_kind"] == "inference"
    out_buf = sm["arg_buffers"][0]
    assert secret.decode() in out_buf["strings"]
    assert int(sm["return_value"], 16) == int(out_buf["va"], 16)
    assert any(secret.decode() in s for s in sm["decoded_strings_preview"])
    assert env["completeness"] == "complete"


def test_emulate_import_stub_allocates_and_logs(emu_services: ReAtlasServices, emu_pe: Path) -> None:
    env = _emu(emu_services, emu_pe, address=hex(BASE + OFF_ALLOC))
    assert env["ok"], env.get("error")
    sm = env["summary"]
    assert sm["stop_reason"] == "returned", sm
    assert sm["api_call_counts"] == {"KERNEL32.dll!HeapAlloc": 1}
    assert "HeapAlloc(0x0, 0x0, 0x100" in sm["api_calls_preview"][0]
    assert any(w["region"] == "heap" and "HOK!" in w["ascii_preview"] for w in sm["written_ranges_preview"])


@pytest.mark.parametrize("off,reason", [(OFF_LOOP, "instruction_limit"), (OFF_UNMAPPED, "unmapped_access"),
                                        (OFF_SYSCALL, "syscall_blocked")])
def test_emulate_stops_safely(emu_services: ReAtlasServices, emu_pe: Path, off: int, reason: str) -> None:
    env = _emu(emu_services, emu_pe, address=hex(BASE + off), max_instructions=2000)
    assert env["ok"], env.get("error")
    sm = env["summary"]
    assert sm["stop_reason"] == reason, sm
    assert sm["instructions_executed"] <= 2001
    assert env["completeness"] == "partial"
    assert any("did not return normally" in lim for lim in env["limitations"])


def test_emulate_rejects_bad_input(emu_services: ReAtlasServices, emu_pe: Path) -> None:
    assert not _emu(emu_services, emu_pe, address="0x1000")["ok"]  # outside image
    assert not _emu(emu_services, emu_pe, address=hex(BASE), args=["nonsense"])["ok"]
    assert not _emu(emu_services, emu_pe, address=hex(BASE), convention="cdecl")["ok"]  # x86-only convention


def test_parse_arg_forms() -> None:
    from reatlas.analyzers.emulator import parse_arg

    assert parse_arg(16).value == 16 and parse_arg("0x10").value == 16
    assert parse_arg("str:ab").data == b"ab\x00"
    assert parse_arg("wstr:a").data == b"a\x00\x00\x00"
    assert parse_arg({"hex": "de ad"}).data == b"\xde\xad"
    assert parse_arg("buf:4").data == b"\x00" * 4
    with pytest.raises(ValueError):
        parse_arg("buf:0")
