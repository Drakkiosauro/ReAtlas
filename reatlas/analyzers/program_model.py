"""Relational program model for `code_workbench` (Block 13, B1).

The model is built ONCE per SHA-256 and cached in `ArtifactCache` (`tool_name="program_model"`), so every navigation
query (xrefs, call graph, shortest paths, string references, resolve) is a pure-Python lookup afterwards.

Engines (fallback chain):
1. **radare2** — one session: `aaa; aflj; axlj; izj; iij; iEj; iSj; iej; ij` (all verified against r2 6.2.6 JSON).
2. **capstone+lief** — pure-Python linear sweep of executable sections: functions = entry + exports + direct call
   targets; xrefs = direct `call`/`jmp`, RIP-relative memory operands (`[rip+disp]`) and absolute immediates that
   land inside the image. Strings come from the native extractor mapped back to VAs. Less complete than r2
   (no indirect-flow recovery, no switch tables) and declared as such in `limitations`.

Ghidra is intentionally **not** in this chain yet: the existing Java scripts only export function lists and single
decompilations; exporting a full reference table would need a new script and a cold import (40-60 s). The gap is
documented in `ARCHITECTURE.md` §4.2.
"""

from __future__ import annotations

import bisect
import json
import re
import time
from collections import deque
from pathlib import Path
from typing import Any, Iterable

from reatlas.core.lief_io import lief_parse_quiet

MODEL_PROFILE = "v2"
_MARKERS = ("AFL", "AXL", "IZ", "II", "IEX", "IS", "IE", "INFO")


def _hx(v: int | None) -> str | None:
    return hex(v) if isinstance(v, int) else None


def parse_address(value: Any) -> int | None:
    """Parse `0x...`, decimal, or bare hex (>= 6 chars) into an int; return None for symbols."""
    if isinstance(value, int):
        return value
    s = str(value or "").strip().lower()
    if not s:
        return None
    try:
        if s.startswith("0x"):
            return int(s, 16)
        if s.isdigit():
            return int(s, 10)
        if re.fullmatch(r"[0-9a-f]{6,16}", s):
            return int(s, 16)
    except ValueError:
        return None
    for prefix in ("fcn.", "sub_", "loc.", "fun_", "sub.", "fcn_"):
        if s.startswith(prefix) and re.fullmatch(r"[0-9a-f]{4,16}", s[len(prefix):]):
            return int(s[len(prefix):], 16)
    return None


class ProgramModel:
    """Indexed, JSON-serializable view of functions, imports, strings and cross references."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data
        self.engine: str = str(data.get("engine") or "unknown")
        self.imagebase: int = int(data.get("imagebase") or 0)
        self.entry: int | None = data.get("entry")
        self.functions: list[dict[str, Any]] = sorted(data.get("functions") or [], key=lambda f: f["addr"])
        self.imports: list[dict[str, Any]] = list(data.get("imports") or [])
        self.exports: list[dict[str, Any]] = list(data.get("exports") or [])
        self.strings: list[dict[str, Any]] = list(data.get("strings") or [])
        self.sections: list[dict[str, Any]] = list(data.get("sections") or [])
        self.xrefs: list[dict[str, Any]] = list(data.get("xrefs") or [])
        self.limitations: list[str] = list(data.get("limitations") or [])

        self._fn_starts = [f["addr"] for f in self.functions]
        self._fn_ranges = sorted(
            (int(f.get("minaddr") or f["addr"]), int(f.get("maxaddr") or f["addr"] + max(1, int(f.get("size") or 1))), f["addr"])
            for f in self.functions
        )
        self._fn_mins = [r[0] for r in self._fn_ranges]
        self.fn_by_addr = {f["addr"]: f for f in self.functions}
        self.fn_by_name: dict[str, dict[str, Any]] = {}
        for f in self.functions:
            self.fn_by_name.setdefault(str(f["name"]).lower(), f)
        self.imp_by_addr = {int(i["plt"]): i for i in self.imports if isinstance(i.get("plt"), int) and i["plt"]}
        self.str_by_addr = {int(s["vaddr"]): s for s in self.strings if isinstance(s.get("vaddr"), int)}
        self.xrefs_to_idx: dict[int, list[dict[str, Any]]] = {}
        self.xrefs_from_fn: dict[int, list[dict[str, Any]]] = {}
        for x in self.xrefs:
            self.xrefs_to_idx.setdefault(int(x["to"]), []).append(x)
            fa = x.get("from_fcn")
            if fa is None:
                fa = self.function_start_for(int(x["from"]))
                x["from_fcn"] = fa
            if fa is not None:
                self.xrefs_from_fn.setdefault(int(fa), []).append(x)

    # ------------------------------------------------------------------ lookups
    def function_start_for(self, addr: int) -> int | None:
        """Containing function start. Handles non-contiguous functions (r2 `minaddr` < `addr`)."""
        # 1) exact body [addr, addr+size)
        i = bisect.bisect_right(self._fn_starts, addr) - 1
        if i >= 0:
            f = self.functions[i]
            if f["addr"] <= addr < f["addr"] + max(1, int(f.get("size") or 1)):
                return f["addr"]
        # 2) [minaddr, maxaddr) interval of any function (closest start wins)
        j = bisect.bisect_right(self._fn_mins, addr) - 1
        best: tuple[int, int] | None = None
        steps = 0
        while j >= 0 and steps < 256:
            lo, hi, start = self._fn_ranges[j]
            if lo <= addr < hi:
                span = hi - lo
                if best is None or span < best[0]:
                    best = (span, start)
            j -= 1
            steps += 1
        return best[1] if best else None

    def section_for(self, va: int) -> dict[str, Any] | None:
        for s in self.sections:
            lo = int(s.get("vaddr") or 0)
            if lo <= va < lo + max(int(s.get("vsize") or 0), int(s.get("size") or 0)):
                return s
        return None

    def va_to_offset(self, va: int) -> int | None:
        s = self.section_for(va)
        if not s:
            return None
        delta = va - int(s["vaddr"])
        if delta >= int(s.get("size") or 0):
            return None
        return int(s.get("paddr") or 0) + delta

    def offset_to_va(self, off: int) -> int | None:
        for s in self.sections:
            p = int(s.get("paddr") or 0)
            if p <= off < p + int(s.get("size") or 0):
                return int(s["vaddr"]) + (off - p)
        return None

    def name_of(self, addr: int) -> str | None:
        if addr in self.fn_by_addr:
            return str(self.fn_by_addr[addr]["name"])
        if addr in self.imp_by_addr:
            imp = self.imp_by_addr[addr]
            return f"{imp.get('lib', '')}!{imp['name']}".lstrip("!")
        return None

    def resolve_target(self, query: str) -> list[dict[str, Any]]:
        """Resolve an address / function name / `DLL!Import` / string text into candidate model nodes."""
        q = (query or "").strip()
        if not q:
            return []
        out: list[dict[str, Any]] = []
        addr = parse_address(q)
        if addr is not None:
            if addr in self.imp_by_addr:
                out.append({"kind": "import", "addr": addr, "name": self.name_of(addr)})
            elif addr in self.str_by_addr:
                out.append({"kind": "string", "addr": addr, "name": self.str_by_addr[addr]["string"][:80]})
            else:
                fs = self.function_start_for(addr)
                out.append({"kind": "function" if addr in self.fn_by_addr else "address", "addr": addr,
                            "name": self.name_of(addr) or (self.name_of(fs) if fs is not None else None)})
            return out
        low = q.lower()
        api = low.split("!")[-1]
        lib = low.split("!")[0] if "!" in low else None
        for imp in self.imports:
            nm = str(imp.get("name") or "").lower()
            if nm == api or nm.rstrip("aw") == api.rstrip("aw") and len(api) > 4:
                imp_lib = str(imp.get("lib") or "").lower().replace(".dll", "")
                if lib is None or not imp_lib or lib.replace(".dll", "") == imp_lib:
                    out.append({"kind": "import", "addr": imp.get("plt"), "name": f"{imp.get('lib')}!{imp['name']}"})
        if out:
            return out
        f = self.fn_by_name.get(low) or self.fn_by_name.get("sym." + low) or self.fn_by_name.get("fcn." + low)
        if f:
            return [{"kind": "function", "addr": f["addr"], "name": f["name"]}]
        for s in self.strings:
            if low in str(s.get("string") or "").lower():
                out.append({"kind": "string", "addr": s["vaddr"], "name": str(s["string"])[:80]})
                if len(out) >= 25:
                    break
        return out

    # ------------------------------------------------------------------ graph
    def call_edges(self) -> dict[int, set[int]]:
        """Caller-function -> callee (function start or import slot). Cached after first use.

        CALL/ICOD edges always count; CODE (jump) edges count only when they leave the current function
        (tail calls / jumps into another function), so intra-function branches never create graph edges.
        """
        cached = getattr(self, "_edges_cache", None)
        if cached is not None:
            return cached
        edges: dict[int, set[int]] = {}
        for x in self.xrefs:
            xtype = str(x.get("type")).upper()
            if xtype not in ("CALL", "ICOD", "CODE"):
                continue
            src = x.get("from_fcn")
            if src is None:
                continue
            dst = int(x["to"])
            if dst in self.imp_by_addr:
                edges.setdefault(int(src), set()).add(dst)
                continue
            dst_fn = dst if dst in self.fn_by_addr else self.function_start_for(dst)
            if dst_fn is None and x.get("refname"):
                # radare2 names targets inside non-contiguous functions as `fcn.X+off`
                ref_fn = self.fn_by_name.get(str(x["refname"]).split("+")[0].lower())
                dst_fn = ref_fn["addr"] if ref_fn else None
            if dst_fn is None or dst_fn == src:
                continue
            edges.setdefault(int(src), set()).add(dst_fn)
        self._edges_cache = edges
        return edges

    def reverse_edges(self) -> dict[int, set[int]]:
        rev: dict[int, set[int]] = {}
        for s, ds in self.call_edges().items():
            for d in ds:
                rev.setdefault(d, set()).add(s)
        return rev

    def shortest_paths(self, src: int, dst: int, *, max_nodes: int = 20000, max_paths: int = 5) -> list[list[int]]:
        """BFS over the call graph (callers -> callees); returns up to `max_paths` shortest paths."""
        edges = self.call_edges()
        parents: dict[int, list[int]] = {src: []}
        depth = {src: 0}
        q: deque[int] = deque([src])
        visited = 0
        found_depth: int | None = None
        while q and visited < max_nodes:
            cur = q.popleft()
            visited += 1
            if found_depth is not None and depth[cur] >= found_depth:
                continue
            for nxt in edges.get(cur, ()):
                if nxt not in depth:
                    depth[nxt] = depth[cur] + 1
                    parents[nxt] = [cur]
                    q.append(nxt)
                elif depth[nxt] == depth[cur] + 1:
                    parents[nxt].append(cur)
                if nxt == dst:
                    found_depth = depth[nxt]
        if dst not in parents:
            return []
        paths: list[list[int]] = []

        def _walk(node: int, acc: list[int]) -> None:
            if len(paths) >= max_paths:
                return
            if node == src:
                paths.append([src, *reversed(acc)])
                return
            for p in parents.get(node, []):
                _walk(p, [*acc, node])

        _walk(dst, [])
        return paths

    def neighborhood(self, root: int, *, depth: int, direction: str) -> tuple[list[int], list[tuple[int, int]]]:
        fwd = self.call_edges()
        rev = self.reverse_edges()
        seen = {root}
        out_edges: set[tuple[int, int]] = set()
        frontier = [root]
        for _ in range(max(1, min(depth, 4))):
            nxt_frontier: list[int] = []
            for n in frontier:
                if direction in ("callees", "both"):
                    for d in fwd.get(n, ()):
                        out_edges.add((n, d))
                        if d not in seen:
                            seen.add(d)
                            nxt_frontier.append(d)
                if direction in ("callers", "both"):
                    for s in rev.get(n, ()):
                        out_edges.add((s, n))
                        if s not in seen:
                            seen.add(s)
                            nxt_frontier.append(s)
            frontier = nxt_frontier
            if len(seen) > 5000:
                break
        return sorted(seen), sorted(out_edges)


# ---------------------------------------------------------------------- builders
def _split_marked(text: str) -> dict[str, str]:
    out: dict[str, list[str]] = {}
    cur: str | None = None
    for line in (text or "").splitlines():
        st = line.strip()
        if st.startswith("==RA_") and st.endswith("=="):
            cur = st[5:-2]
            out.setdefault(cur, [])
            continue
        if cur is not None:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def _json_or(text: str, default: Any) -> Any:
    t = (text or "").strip()
    if not t:
        return default
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        return default


def build_model_radare2(r2: Any, target_path: Path, *, light: bool = False, timeout_sec: int = 180) -> dict[str, Any]:
    """Run ONE radare2 session and normalize everything the workbench needs."""
    cmds = []
    for m, c in zip(_MARKERS, ("aflj", "axlj", "izj", "iij", "iEj", "iSj", "iej", "ij")):
        cmds.append(f"?e ==RA_{m}==")
        cmds.append(c)
    t0 = time.monotonic()
    res = r2.run_r2_command(target_path, "; ".join(cmds), analyze=True, analysis_cmd="aa" if light else "aaa",
                            timeout_sec=timeout_sec)
    parts = _split_marked(res["stdout"])
    afl = _json_or(parts.get("AFL", ""), [])
    axl = _json_or(parts.get("AXL", ""), [])
    iz = _json_or(parts.get("IZ", ""), [])
    ii = _json_or(parts.get("II", ""), [])
    iex = _json_or(parts.get("IEX", ""), [])
    isec = _json_or(parts.get("IS", ""), [])
    ie = _json_or(parts.get("IE", ""), [])
    info = _json_or(parts.get("INFO", ""), {})
    if isinstance(isec, dict):
        isec = isec.get("sections") or []
    binfo = (info or {}).get("bin") or {}

    functions = []
    for f in afl if isinstance(afl, list) else []:
        if not isinstance(f, dict) or f.get("addr") is None:
            continue
        functions.append(
            {
                "addr": int(f["addr"]),
                "name": str(f.get("name") or f"fcn.{int(f['addr']):x}"),
                "size": int(f.get("size") or f.get("realsz") or 0),
                "minaddr": int(f.get("minaddr") or f["addr"]),
                "maxaddr": int(f.get("maxaddr") or (int(f["addr"]) + int(f.get("size") or 1))),
                "nbbs": int(f.get("nbbs") or 0),
                "ninstrs": int(f.get("ninstrs") or 0),
            }
        )
    imports = [
        {"name": str(i.get("name") or ""), "lib": str(i.get("libname") or ""), "plt": int(i.get("plt") or 0)}
        for i in (ii if isinstance(ii, list) else [])
        if isinstance(i, dict) and i.get("name")
    ]
    if any(not imp["lib"] for imp in imports):
        # radare2 6.x `iij` may omit `libname` for PE imports: recover the DLL from the PE import table (LIEF, bytes)
        try:
            from reatlas.core.lief_io import lief_parse_pe_quiet

            pe = lief_parse_pe_quiet(target_path)
            by_name: dict[str, str] = {}
            for lib in getattr(pe, "imports", []) or []:
                for e in lib.entries:
                    if e.name:
                        by_name.setdefault(str(e.name), str(lib.name))
            for imp in imports:
                if not imp["lib"]:
                    imp["lib"] = by_name.get(imp["name"], "")
        except Exception:
            pass
    exports = [
        {"name": str(e.get("name") or ""), "addr": int(e.get("vaddr") or 0)}
        for e in (iex if isinstance(iex, list) else [])
        if isinstance(e, dict) and e.get("name")
    ]
    strings = [
        {
            "vaddr": int(s.get("vaddr") or 0),
            "paddr": int(s.get("paddr") or 0),
            "string": str(s.get("string") or ""),
            "section": str(s.get("section") or ""),
            "type": str(s.get("type") or ""),
        }
        for s in (iz if isinstance(iz, list) else [])
        if isinstance(s, dict) and s.get("string")
    ]
    sections = [
        {
            "name": str(s.get("name") or ""),
            "vaddr": int(s.get("vaddr") or 0),
            "vsize": int(s.get("vsize") or 0),
            "paddr": int(s.get("paddr") or 0),
            "size": int(s.get("size") or 0),
            "perm": str(s.get("perm") or ""),
        }
        for s in (isec if isinstance(isec, list) else [])
        if isinstance(s, dict)
    ]
    fn_names = {f["name"]: f["addr"] for f in functions}
    xrefs = []
    for x in axl if isinstance(axl, list) else []:
        if not isinstance(x, dict) or x.get("from") is None or x.get("addr") is None:
            continue
        fname = str(x.get("name") or "")
        base = fname.split("+")[0]
        xrefs.append(
            {
                "from": int(x["from"]),
                "to": int(x["addr"]),
                "type": str(x.get("type") or "").upper(),
                "from_fcn": fn_names.get(base),
                "refname": str(x.get("refname") or ""),
            }
        )
    entry = None
    if isinstance(ie, list) and ie and isinstance(ie[0], dict):
        entry = int(ie[0].get("vaddr") or 0) or None
    return {
        "engine": "radare2",
        "engine_version": getattr(r2, "version", None),
        "analysis": "aa" if light else "aaa",
        "imagebase": int(binfo.get("baddr") or 0),
        "arch": str(binfo.get("arch") or ""),
        "bits": int(binfo.get("bits") or 0),
        "entry": entry,
        "functions": functions,
        "imports": imports,
        "exports": exports,
        "strings": strings,
        "sections": sections,
        "xrefs": xrefs,
        "build_ms": int((time.monotonic() - t0) * 1000),
        "limitations": [],
    }


def build_model_capstone(target_path: Path, *, data: bytes | None = None, max_insns: int = 2_000_000) -> dict[str, Any]:
    """Pure-Python fallback (LIEF + Capstone linear sweep). Declares its blind spots in `limitations`."""
    import capstone
    import lief

    t0 = time.monotonic()
    raw = data if data is not None else Path(target_path).read_bytes()
    binary = lief_parse_quiet(target_path, data=raw)
    if binary is None or not isinstance(binary, lief.PE.Binary):
        raise RuntimeError("capstone fallback model currently supports PE images only (LIEF could not parse a PE).")
    imagebase = int(binary.optional_header.imagebase)
    is64 = binary.header.machine == lief.PE.Header.MACHINE_TYPES.AMD64
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
    md.detail = True
    md.skipdata = True

    sections = []
    for s in binary.sections:
        chars = int(s.characteristics)
        perm = ("r" if chars & 0x40000000 else "-") + ("w" if chars & 0x80000000 else "-") + ("x" if chars & 0x20000000 else "-")
        sections.append({"name": str(s.name).rstrip("\x00"), "vaddr": imagebase + int(s.virtual_address),
                         "vsize": int(s.virtual_size), "paddr": int(s.offset), "size": int(s.size), "perm": perm})
    image_lo = imagebase
    image_hi = imagebase + int(binary.optional_header.sizeof_image)

    imports = []
    for imp in binary.imports:
        for e in imp.entries:
            if e.name:
                imports.append({"name": str(e.name), "lib": str(imp.name), "plt": imagebase + int(e.iat_address)})
    imp_addrs = {i["plt"] for i in imports}
    entry = imagebase + int(binary.optional_header.addressof_entrypoint)
    exports = []
    if binary.has_exports:
        for e in binary.get_export().entries:
            exports.append({"name": str(e.name), "addr": imagebase + int(e.address)})

    fn_starts: set[int] = {entry} | {e["addr"] for e in exports}
    xrefs: list[dict[str, Any]] = []
    n = 0
    for s in sections:
        if "x" not in s["perm"] or s["size"] == 0:
            continue
        code = raw[s["paddr"] : s["paddr"] + s["size"]]
        for insn in md.disasm(code, s["vaddr"]):
            n += 1
            if n > max_insns:
                break
            if insn.id == 0:
                continue
            mnem = insn.mnemonic
            for op in insn.operands:
                tgt = None
                kind = "DATA"
                if op.type == capstone.x86.X86_OP_IMM:
                    tgt = int(op.imm)
                    kind = "CALL" if mnem == "call" else ("CODE" if mnem.startswith("j") else "DATA")
                elif op.type == capstone.x86.X86_OP_MEM:
                    if op.mem.base == capstone.x86.X86_REG_RIP:
                        tgt = insn.address + insn.size + int(op.mem.disp)
                    elif op.mem.base == 0 and op.mem.index == 0:
                        tgt = int(op.mem.disp)
                    kind = "CALL" if mnem == "call" else ("CODE" if mnem.startswith("j") else "DATA")
                if tgt is None or not (image_lo <= tgt < image_hi):
                    continue
                if kind == "CALL" and tgt not in imp_addrs:
                    fn_starts.add(tgt)
                xrefs.append({"from": insn.address, "to": tgt, "type": kind, "from_fcn": None, "refname": ""})
    starts = sorted(fn_starts)
    functions = []
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + 0x40
        sec = next((s for s in sections if s["vaddr"] <= a < s["vaddr"] + max(s["vsize"], s["size"])), None)
        if sec is None:
            continue
        hi = min(nxt, sec["vaddr"] + max(sec["vsize"], sec["size"]))
        name = "entry0" if a == entry else next((e["name"] for e in exports if e["addr"] == a), f"fcn.{a:08x}")
        functions.append({"addr": a, "name": name, "size": hi - a, "minaddr": a, "maxaddr": hi, "nbbs": 0, "ninstrs": 0})

    from reatlas.analyzers.strings_iocs import extract_native_strings

    strings = []
    for row in extract_native_strings(raw, min_length=5, max_strings=20000):
        try:
            off = int(str(row.get("offset") or "0"), 16)
        except ValueError:
            continue
        va = None
        for s in sections:
            if s["paddr"] <= off < s["paddr"] + s["size"]:
                va = s["vaddr"] + off - s["paddr"]
                break
        if va is not None:
            strings.append({"vaddr": va, "paddr": off, "string": str(row.get("string") or ""), "section": "",
                            "type": str(row.get("encoding") or "")})
    return {
        "engine": "capstone+lief",
        "engine_version": capstone.__version__,
        "analysis": "linear_sweep",
        "imagebase": imagebase,
        "arch": "x86",
        "bits": 64 if is64 else 32,
        "entry": entry,
        "functions": functions,
        "imports": imports,
        "exports": exports,
        "strings": strings,
        "sections": sections,
        "xrefs": xrefs,
        "build_ms": int((time.monotonic() - t0) * 1000),
        "limitations": [
            "Capstone/LIEF linear-sweep model: functions are inferred from entry/exports/direct call targets; "
            "indirect calls, jump tables and data-in-code are not resolved. Use radare2 for a complete model."
        ],
    }


def iter_hex(addrs: Iterable[int]) -> list[str]:
    return [hex(a) for a in addrs]
