"""Opt-in isolated function emulation (Block 13, E1) — `code_workbench(action="emulate")`.

THIS IS THE ONLY PLACE IN REATLAS THAT RUNS CODE FROM THE TARGET. It is OFF by default and only works when the
operator sets `REATLAS_ENABLE_EMULATION=1` in the server/CLI environment (an AI client cannot turn it on through tool
arguments) and the optional `unicorn` dependency is installed (`pip install "reatlas[emu]"`).

Isolation model:
- Unicorn CPU emulator only: the code never runs on the host CPU, never touches the host OS and has no real syscalls.
- The PE image is mapped at its preferred base from file bytes; every import slot points at a stub that only records
  the call and returns a canned value (allocation APIs get a pointer from a private bump heap; everything else 0).
- `syscall`/`sysenter`/`int` stop emulation. Any access outside mapped memory stops emulation.
- Hard caps: instruction count, wall-clock timeout, image size, written-bytes tracking and output size.

Results are emulation artefacts and must be recorded as `inference` in the notebook, never as `observation`.
"""

from __future__ import annotations

import collections
import re
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_MAX_INSNS = 50_000
HARD_MAX_INSNS = 1_000_000
DEFAULT_TIMEOUT_MS = 5_000
HARD_TIMEOUT_MS = 30_000
MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_ARGS = 8
MAX_ARG_BUFFER = 1024 * 1024
STACK_SIZE = 1024 * 1024
HEAP_SIZE = 16 * 1024 * 1024
MAX_TRACKED_WRITES = 2_000_000
TRACE_TAIL = 48
MAX_API_LOG = 300
MAX_RANGES = 200
PAGE = 0x1000

CONVENTIONS_64 = ("ms64",)
CONVENTIONS_32 = ("cdecl", "stdcall", "fastcall", "thiscall")

# CRT DLLs use cdecl even on x86 (caller cleans the stack)
_CDECL_DLL_RE = re.compile(r"^(msvcr\w*|msvcrt|ucrtbase\w*|vcruntime\w*|api-ms-win-crt-[\w-]+)\.dll$", re.I)
# name -> index of the size argument (allocation APIs return a pointer into the private heap)
_ALLOC_APIS: dict[str, int] = {
    "virtualalloc": 1, "virtualallocex": 2, "heapalloc": 2, "rtlallocateheap": 2, "localalloc": 1,
    "globalalloc": 1, "malloc": 0, "??2@yapeax_k@z": 0, "??2@yapax@z": 0, "??_u@yapeax_k@z": 0, "??_u@yapax@z": 0,
}
_EXIT_APIS = {"exitprocess", "exitthread", "terminateprocess", "terminatethread", "rtlexituserprocess", "abort", "exit",
              "_exit", "ntterminateprocess"}
_HEAP_HANDLE_APIS = {"getprocessheap", "heapcreate"}
_FAKE_HEAP_HANDLE = 0x0000_0000_0001_0000


def emulation_enabled(config: Any) -> bool:
    return bool(getattr(config, "emulation_enabled", False))


def disabled_message() -> str:
    return (
        "Function emulation is DISABLED (default). It is the only ReAtlas feature that runs code from the target "
        "(inside the Unicorn CPU emulator, isolated, no real syscalls), so it can only be enabled by the operator: set "
        "REATLAS_ENABLE_EMULATION=1 in the environment of the ReAtlas MCP server / CLI, install the optional engine with "
        "`pip install \"reatlas[emu]\"`, and restart. Tool arguments cannot enable it."
    )


def unicorn_version() -> str | None:
    try:
        import unicorn

        return str(getattr(unicorn, "__version__", "installed"))
    except Exception:
        return None


# --------------------------------------------------------------------------- argument parsing
@dataclass
class ArgSpec:
    kind: str  # int | bytes
    value: int = 0
    data: bytes = b""
    label: str = ""


def parse_arg(raw: Any) -> ArgSpec:
    """Accept ints, '0x..', decimal strings, 'str:', 'wstr:', 'hex:', 'buf:N' or {'string'|'wstring'|'hex'|'buffer'}."""
    if isinstance(raw, bool):
        return ArgSpec("int", int(raw), label=str(raw))
    if isinstance(raw, int):
        return ArgSpec("int", raw, label=hex(raw))
    if isinstance(raw, dict):
        if "string" in raw:
            return ArgSpec("bytes", data=str(raw["string"]).encode("latin-1", "replace") + b"\x00", label="str")
        if "wstring" in raw:
            return ArgSpec("bytes", data=str(raw["wstring"]).encode("utf-16-le") + b"\x00\x00", label="wstr")
        if "hex" in raw:
            return parse_arg(f"hex:{raw['hex']}")
        if "buffer" in raw:
            return parse_arg(f"buf:{raw['buffer']}")
        if "int" in raw:
            return parse_arg(raw["int"])
        raise ValueError(f"Unsupported emulate arg object {raw!r}; use string|wstring|hex|buffer|int.")
    s = str(raw).strip()
    low = s.lower()
    if low.startswith("str:"):
        return ArgSpec("bytes", data=s[4:].encode("latin-1", "replace") + b"\x00", label="str")
    if low.startswith("wstr:"):
        return ArgSpec("bytes", data=s[5:].encode("utf-16-le") + b"\x00\x00", label="wstr")
    if low.startswith("hex:"):
        h = re.sub(r"[\s,]", "", s[4:])
        try:
            return ArgSpec("bytes", data=bytes.fromhex(h), label="hex")
        except ValueError as exc:
            raise ValueError(f"Invalid hex emulate arg '{s[:60]}'.") from exc
    if low.startswith("buf:"):
        n = int(s[4:], 0)
        if not 1 <= n <= MAX_ARG_BUFFER:
            raise ValueError(f"buf:N must be 1..{MAX_ARG_BUFFER}.")
        return ArgSpec("bytes", data=b"\x00" * n, label="buf")
    try:
        return ArgSpec("int", int(s, 0), label=s)
    except ValueError as exc:
        raise ValueError(
            f"Invalid emulate arg '{s[:60]}'. Use an int, 0x.., 'str:text', 'wstr:text', 'hex:9C48..' or 'buf:256'."
        ) from exc


# --------------------------------------------------------------------------- helpers
def _align(v: int, a: int = PAGE) -> int:
    return (v + a - 1) & ~(a - 1)


def _strings(data: bytes, base: int, min_len: int = 4, limit: int = 60) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append({"va": hex(base + m.start()), "encoding": "ascii", "string": m.group(0)[:300].decode("ascii")})
        if len(out) >= limit:
            return out
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        out.append({"va": hex(base + m.start()), "encoding": "utf16le",
                    "string": m.group(0)[:600].decode("utf-16-le", "replace")})
        if len(out) >= limit:
            break
    return out


@dataclass
class _Region:
    name: str
    base: int
    size: int

    def contains(self, a: int) -> bool:
        return self.base <= a < self.base + self.size


@dataclass
class _State:
    is64: bool
    regions: list[_Region] = field(default_factory=list)
    thunks: dict[int, dict[str, Any]] = field(default_factory=dict)
    api_calls: list[dict[str, Any]] = field(default_factory=list)
    api_counts: collections.Counter = field(default_factory=collections.Counter)
    writes: set[int] = field(default_factory=set)
    writes_dropped: int = 0
    trace: collections.deque = field(default_factory=lambda: collections.deque(maxlen=TRACE_TAIL))
    executed: set[int] = field(default_factory=set)
    insn_count: int = 0
    max_insns: int = DEFAULT_MAX_INSNS
    stop_reason: str | None = None
    stop_detail: dict[str, Any] = field(default_factory=dict)
    heap_next: int = 0
    heap_end: int = 0
    deadline: float = 0.0

    def region_of(self, a: int) -> str:
        for r in self.regions:
            if r.contains(a):
                return r.name
        return "?"


class FunctionEmulator:
    """Maps a PE image into Unicorn and runs one function with caps; returns a JSON-able report."""

    def __init__(self, target: Path) -> None:
        self.target = Path(target)

    # ------------------------------------------------------------------ public
    def run(
        self,
        address: int,
        *,
        args: list[Any] | None = None,
        convention: str | None = None,
        max_instructions: int | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        import pefile
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_CODE,
            UC_HOOK_INSN,
            UC_HOOK_INTR,
            UC_HOOK_MEM_UNMAPPED,
            UC_HOOK_MEM_WRITE,
            UC_MODE_32,
            UC_MODE_64,
            UC_PROT_ALL,
            Uc,
            UcError,
        )
        from unicorn import x86_const as X

        t0 = time.monotonic()
        limitations: list[str] = [
            "Emulation result (Unicorn, isolated): imports are stubs that return canned values (allocators -> private "
            "heap pointer, everything else 0), there are no real syscalls, files, registry, network or threads. Paths "
            "that depend on real API results may differ from a real run. Record conclusions as `inference`.",
        ]
        # data= (not a path): pefile's mmap path fails on some non-ASCII Windows paths
        pe = pefile.PE(data=self.target.read_bytes(), fast_load=True)
        try:
            machine = pe.FILE_HEADER.Machine
            if machine == 0x8664:
                is64 = True
            elif machine == 0x14C:
                is64 = False
            else:
                raise ValueError(f"emulate supports x86/x86-64 PE only (machine 0x{machine:x}).")
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            imagebase = int(pe.OPTIONAL_HEADER.ImageBase)
            size_of_image = _align(int(pe.OPTIONAL_HEADER.SizeOfImage))
            if not 0 < size_of_image <= MAX_IMAGE_BYTES:
                raise ValueError(f"SizeOfImage {size_of_image:#x} outside emulation limit ({MAX_IMAGE_BYTES:#x}).")
            image = pe.get_memory_mapped_image(ImageBase=imagebase)
            imports: list[tuple[int, str, str]] = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                dll = entry.dll.decode("latin-1", "replace") if entry.dll else "?"
                for imp in entry.imports:
                    nm = imp.name.decode("latin-1", "replace") if imp.name else f"ord_{imp.ordinal}"
                    if imp.address:
                        imports.append((int(imp.address), dll, nm))
            sections = [
                (s.Name.rstrip(b"\x00").decode("latin-1", "replace"), imagebase + s.VirtualAddress,
                 max(s.Misc_VirtualSize, s.SizeOfRawData))
                for s in pe.sections
            ]
        finally:
            pe.close()

        if not imagebase <= address < imagebase + size_of_image:
            raise ValueError(f"Address {address:#x} is outside the mapped image "
                             f"[{imagebase:#x}, {imagebase + size_of_image:#x}).")

        conv = (convention or ("ms64" if is64 else "cdecl")).lower()
        if conv not in (CONVENTIONS_64 if is64 else CONVENTIONS_32):
            raise ValueError(f"convention must be one of {CONVENTIONS_64 if is64 else CONVENTIONS_32} for this target.")
        specs = [parse_arg(a) for a in (args or [])]
        if len(specs) > MAX_ARGS:
            raise ValueError(f"At most {MAX_ARGS} arguments.")
        max_insns = max(1, min(int(max_instructions or DEFAULT_MAX_INSNS), HARD_MAX_INSNS))
        tmo_ms = max(50, min(int(timeout_ms or DEFAULT_TIMEOUT_MS), HARD_TIMEOUT_MS))

        uc = Uc(UC_ARCH_X86, UC_MODE_64 if is64 else UC_MODE_32)
        st = _State(is64=is64, max_insns=max_insns)
        psz = 8 if is64 else 4
        pack = (lambda v: struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)) if is64 else (lambda v: struct.pack("<I", v & 0xFFFFFFFF))

        # ---- image
        uc.mem_map(imagebase, size_of_image, UC_PROT_ALL)
        uc.mem_write(imagebase, bytes(image[:size_of_image]))
        st.regions.append(_Region("image:headers", imagebase, sections[0][1] - imagebase if sections else PAGE))
        for name, va, sz in sections:
            st.regions.append(_Region(f"image:{name or '?'}", va, _align(max(sz, 1))))

        # ---- private regions placed in free address space
        def _place(size: int, name: str) -> int:
            size = _align(size)
            cands = ([0x0000_7FF0_0000_0000, 0x0000_0001_0000_0000, 0x0000_0000_1000_0000] if is64
                     else [0x1000_0000, 0x2000_0000, 0x0100_0000, 0x7000_0000, 0x0020_0000])
            used = [(r.base, r.base + r.size) for r in st.regions]
            for base in cands:
                b = base
                for _ in range(64):
                    if all(b + size <= lo or b >= hi for lo, hi in used):
                        uc.mem_map(b, size, UC_PROT_ALL)
                        st.regions.append(_Region(name, b, size))
                        return b
                    b += _align(size, 0x100000) + 0x100000
            raise RuntimeError(f"Could not place emulation region '{name}'.")

        stack_base = _place(STACK_SIZE, "stack")
        heap_base = _place(HEAP_SIZE, "heap")
        st.heap_next, st.heap_end = heap_base, heap_base + HEAP_SIZE
        n_thunks = max(1, len(imports))
        thunk_base = _place(n_thunks * 16 + PAGE, "api_stubs")
        stop_page = thunk_base + _align(n_thunks * 16)
        uc.mem_write(stop_page, b"\xcc" * PAGE)
        sentinel = stop_page + 0x10

        # ---- import stubs (ret / ret imm16 for x86 stdcall) written into the IAT
        from reatlas.analyzers import winapi_kb

        uc.mem_write(thunk_base, b"\xcc" * (n_thunks * 16))
        for i, (slot, dll, nm) in enumerate(imports):
            t = thunk_base + i * 16
            nparams = None
            ent = winapi_kb.lookup(nm, include_generic=True)
            if ent is not None and isinstance(ent.get("params"), list):
                nparams = len(ent["params"])
            stdcall = (not is64) and not _CDECL_DLL_RE.match(dll)
            if stdcall and nparams:
                uc.mem_write(t, b"\xc2" + struct.pack("<H", nparams * 4))
            else:
                uc.mem_write(t, b"\xc3")
            st.thunks[t] = {"dll": dll, "name": nm, "nparams": nparams, "stdcall": stdcall}
            if imagebase <= slot < imagebase + size_of_image:
                uc.mem_write(slot, pack(t))
        if not is64 and any(v["stdcall"] and not v["nparams"] for v in st.thunks.values()):
            limitations.append("x86: some imported stdcall APIs have unknown arity in the KB; their stubs use a plain "
                               "`ret`, so the caller's stack may be unbalanced after such calls.")

        # ---- x64 fake TEB/PEB (zeroed, self pointers) so gs:[0x30]/gs:[0x60] reads work; BeingDebugged = 0
        if is64:
            teb = _place(2 * PAGE, "teb_peb")
            uc.mem_write(teb + 0x30, pack(teb))
            uc.mem_write(teb + 0x60, pack(teb + PAGE))
            uc.reg_write(X.UC_X86_REG_GS_BASE, teb)
        else:
            limitations.append("x86: no TEB/PEB is mapped (fs: segment not set up); fs:[..] accesses stop emulation.")

        # ---- arguments
        arg_vals: list[int] = []
        arg_buffers: list[dict[str, Any]] = []
        for i, sp in enumerate(specs):
            if sp.kind == "int":
                arg_vals.append(sp.value)
                continue
            ptr = self._heap_alloc(st, len(sp.data))
            if ptr is None:
                raise ValueError("Argument buffers exceed the private heap.")
            uc.mem_write(ptr, sp.data)
            arg_buffers.append({"index": i, "kind": sp.label, "va": ptr, "size": len(sp.data)})
            st.regions.insert(0, _Region(f"arg{i}:{sp.label}", ptr, len(sp.data)))
            arg_vals.append(ptr)

        sp_top = stack_base + STACK_SIZE - 0x1000
        if is64:
            stack_args = arg_vals[4:]
            rsp = (sp_top - 0x28 - 8 * len(stack_args)) & ~0xF
            rsp -= 8  # entry state: rsp % 16 == 8 (return address pushed)
            uc.mem_write(rsp, pack(sentinel))
            for j, v in enumerate(stack_args):
                uc.mem_write(rsp + 0x28 + 8 * j, pack(v))
            for reg, v in zip((X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_R8, X.UC_X86_REG_R9), arg_vals):
                uc.reg_write(reg, v)
            uc.reg_write(X.UC_X86_REG_RSP, rsp)
            uc.reg_write(X.UC_X86_REG_RBP, 0)
        else:
            regs_args: list[int] = []
            stack_args = list(arg_vals)
            if conv == "fastcall":
                regs_args, stack_args = arg_vals[:2], arg_vals[2:]
                for reg, v in zip((X.UC_X86_REG_ECX, X.UC_X86_REG_EDX), regs_args):
                    uc.reg_write(reg, v)
            elif conv == "thiscall" and arg_vals:
                uc.reg_write(X.UC_X86_REG_ECX, arg_vals[0])
                stack_args = arg_vals[1:]
            esp = (sp_top - 4 * len(stack_args)) & ~0xF
            esp -= 4
            uc.mem_write(esp, pack(sentinel))
            for j, v in enumerate(stack_args):
                uc.mem_write(esp + 4 + 4 * j, pack(v))
            uc.reg_write(X.UC_X86_REG_ESP, esp)

        # ---- hooks
        reg_sp = X.UC_X86_REG_RSP if is64 else X.UC_X86_REG_ESP
        reg_ax = X.UC_X86_REG_RAX if is64 else X.UC_X86_REG_EAX
        reg_args64 = (X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_R8, X.UC_X86_REG_R9)

        def _read_ptr(a: int) -> int:
            return struct.unpack("<Q" if is64 else "<I", bytes(uc.mem_read(a, psz)))[0]

        def _api_args(n: int) -> list[int]:
            spv = uc.reg_read(reg_sp)
            out = []
            for k in range(n):
                try:
                    if is64:
                        out.append(uc.reg_read(reg_args64[k]) if k < 4 else _read_ptr(spv + 0x28 + 8 * (k - 4)))
                    else:
                        out.append(_read_ptr(spv + 4 + 4 * k))
                except Exception:
                    break
            return out

        def _stop(reason: str, **detail: Any) -> None:
            if st.stop_reason is None:
                st.stop_reason = reason
                st.stop_detail = detail
            uc.emu_stop()

        def on_code(uc_: Any, addr: int, size: int, _ud: Any) -> None:
            st.insn_count += 1
            st.trace.append((addr, size))
            if len(st.executed) < 500_000:
                st.executed.add(addr)
            if addr in st.thunks:
                info = st.thunks[addr]
                key = info["name"].lower()
                n = min(info["nparams"] or 4, 6)
                av = _api_args(n)
                ret_addr = _read_ptr(uc.reg_read(reg_sp))
                ret = 0
                if key in _ALLOC_APIS:
                    idx = _ALLOC_APIS[key]
                    size_req = av[idx] if idx < len(av) else 0
                    ret = self._heap_alloc(st, max(1, min(size_req, HEAP_SIZE))) or 0
                elif key == "calloc" and len(av) >= 2:
                    ret = self._heap_alloc(st, max(1, min(av[0] * av[1], HEAP_SIZE))) or 0
                elif key in _HEAP_HANDLE_APIS:
                    ret = _FAKE_HEAP_HANDLE
                st.api_counts[f"{info['dll']}!{info['name']}"] += 1
                if len(st.api_calls) < MAX_API_LOG:
                    st.api_calls.append({
                        "n": st.insn_count, "api": f"{info['dll']}!{info['name']}",
                        "args": [hex(v) for v in av], "returned": hex(ret), "caller": hex(ret_addr),
                    })
                uc.reg_write(reg_ax, ret)
                if key in _EXIT_APIS:
                    _stop("api_exit", api=f"{info['dll']}!{info['name']}", caller=hex(ret_addr))
                return
            if st.insn_count >= st.max_insns:
                _stop("instruction_limit", at=hex(addr))
            elif (st.insn_count & 0x3FF) == 0 and time.monotonic() > st.deadline:
                _stop("timeout", at=hex(addr))

        def on_write(uc_: Any, access: int, addr: int, size: int, value: int, _ud: Any) -> None:
            if len(st.writes) + size > MAX_TRACKED_WRITES:
                st.writes_dropped += size
                return
            st.writes.update(range(addr, addr + size))

        def on_unmapped(uc_: Any, access: int, addr: int, size: int, value: int, _ud: Any) -> bool:
            kinds = {19: "read", 20: "write", 21: "fetch"}  # UC_MEM_READ/WRITE/FETCH_UNMAPPED
            pc = uc.reg_read(X.UC_X86_REG_RIP if is64 else X.UC_X86_REG_EIP)
            st.stop_reason = st.stop_reason or "unmapped_access"
            st.stop_detail = st.stop_detail or {"access": kinds.get(access, str(access)), "address": hex(addr),
                                                "size": size, "pc": hex(pc)}
            return False

        def on_intr(uc_: Any, intno: int, _ud: Any) -> None:
            pc = uc.reg_read(X.UC_X86_REG_RIP if is64 else X.UC_X86_REG_EIP)
            _stop("interrupt_blocked", interrupt=intno, pc=hex(pc))

        def on_syscall(uc_: Any, _ud: Any) -> None:
            pc = uc.reg_read(X.UC_X86_REG_RIP if is64 else X.UC_X86_REG_EIP)
            _stop("syscall_blocked", pc=hex(pc), number=hex(uc.reg_read(reg_ax)))

        uc.hook_add(UC_HOOK_CODE, on_code)
        uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
        uc.hook_add(UC_HOOK_INTR, on_intr)
        for ins in (X.UC_X86_INS_SYSCALL, X.UC_X86_INS_SYSENTER):
            try:
                uc.hook_add(UC_HOOK_INSN, on_syscall, None, 1, 0, ins)
            except Exception:
                pass

        st.deadline = time.monotonic() + tmo_ms / 1000.0
        error: str | None = None
        try:
            uc.emu_start(address, sentinel, timeout=tmo_ms * 1000, count=max_insns + 1)
        except UcError as exc:
            error = str(exc)
        pc = uc.reg_read(X.UC_X86_REG_RIP if is64 else X.UC_X86_REG_EIP)
        if st.stop_reason is None:
            if pc == sentinel:
                st.stop_reason = "returned"
            elif error:
                st.stop_reason = "cpu_error"
                st.stop_detail = {"error": error, "pc": hex(pc)}
            elif time.monotonic() >= st.deadline:
                st.stop_reason = "timeout"
                st.stop_detail = {"at": hex(pc)}
            else:
                st.stop_reason = "instruction_limit" if st.insn_count >= max_insns else "stopped"
                st.stop_detail = {"at": hex(pc)}

        # ---- report
        ret_val = uc.reg_read(reg_ax)
        reg_names = (("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
                      "r14", "r15", "rip") if is64 else ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"))
        regs = {n: hex(uc.reg_read(getattr(X, f"UC_X86_REG_{n.upper()}"))) for n in reg_names}

        ranges = self._ranges(st.writes)
        written: list[dict[str, Any]] = []
        found_strings: list[dict[str, Any]] = []
        for lo, hi in ranges[:MAX_RANGES]:
            try:
                data = bytes(uc.mem_read(lo, hi - lo))
            except Exception:
                continue
            region = st.region_of(lo)
            strs = _strings(data, lo, limit=20)
            row = {"va": hex(lo), "size": hi - lo, "region": region,
                   "hex_preview": data[:64].hex(" "),
                   "ascii_preview": "".join(chr(b) if 32 <= b < 127 else "." for b in data[:64])}
            if strs:
                row["strings"] = [s["string"] for s in strs][:10]
                for s in strs:
                    found_strings.append({**s, "region": region})
            written.append(row)
        buffers_out = []
        for b in arg_buffers:
            data = bytes(uc.mem_read(b["va"], b["size"]))
            buffers_out.append({**b, "va": hex(b["va"]), "hex_preview": data[:128].hex(" "),
                                "ascii_preview": "".join(chr(c) if 32 <= c < 127 else "." for c in data[:128]),
                                "strings": [s["string"] for s in _strings(data, b["va"], limit=10)]})
        if len(ranges) > MAX_RANGES:
            limitations.append(f"{len(ranges)} written ranges; only the first {MAX_RANGES} are reported.")
        if st.writes_dropped:
            limitations.append(f"Write tracking cap reached; {st.writes_dropped} written bytes were not tracked.")
        if st.stop_reason not in ("returned", "api_exit"):
            limitations.append(f"Emulation did not return normally (stop_reason={st.stop_reason}); the outputs reflect "
                               "a partial execution.")

        trace = self._disasm_trace(uc, st, is64)
        found_strings.sort(key=lambda s: -len(s["string"]))
        return {
            "status": "emulated",
            "engine": f"unicorn {unicorn_version()}",
            "arch": "x86-64" if is64 else "x86",
            "convention": conv,
            "start": hex(address),
            "stop_reason": st.stop_reason,
            "stop_detail": st.stop_detail,
            "returned": st.stop_reason == "returned",
            "return_value": hex(ret_val),
            "instructions_executed": st.insn_count,
            "unique_instructions": len(st.executed),
            "limits": {"max_instructions": max_insns, "timeout_ms": tmo_ms},
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "args": [s.label if s.kind == "bytes" else hex(s.value) for s in specs],
            "arg_buffers": buffers_out,
            "api_calls_total": sum(st.api_counts.values()),
            "api_call_counts": dict(st.api_counts.most_common(40)),
            "api_calls": st.api_calls,
            "registers": regs,
            "written_ranges": written,
            "decoded_strings": found_strings[:80],
            "trace_tail": trace,
            "limitations": limitations,
        }

    # ------------------------------------------------------------------ internals
    @staticmethod
    def _heap_alloc(st: _State, size: int) -> int | None:
        size = (max(1, size) + 0xF) & ~0xF
        if st.heap_next + size > st.heap_end:
            return None
        p = st.heap_next
        st.heap_next += size
        return p

    @staticmethod
    def _ranges(addrs: set[int]) -> list[tuple[int, int]]:
        if not addrs:
            return []
        s = sorted(addrs)
        out: list[tuple[int, int]] = []
        lo = prev = s[0]
        for a in s[1:]:
            if a != prev + 1:
                out.append((lo, prev + 1))
                lo = a
            prev = a
        out.append((lo, prev + 1))
        return out

    @staticmethod
    def _disasm_trace(uc: Any, st: _State, is64: bool) -> list[str]:
        try:
            import capstone

            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
        except Exception:
            md = None
        out = []
        for addr, size in st.trace:
            label = ""
            if addr in st.thunks:
                label = f"  ; [stub] {st.thunks[addr]['dll']}!{st.thunks[addr]['name']}"
            try:
                code = bytes(uc.mem_read(addr, size))
            except Exception:
                out.append(f"{addr:#x}: ??{label}")
                continue
            text = code.hex(" ")
            if md is not None:
                for _a, _s, mnem, ops in md.disasm_lite(code, addr):
                    text = f"{mnem} {ops}".strip()
                    break
            out.append(f"{addr:#x}: {text}{label}")
        return out
