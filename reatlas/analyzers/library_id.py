"""Library-code recognition so the investigator skips CRT/STL/third-party code (Block 13, B3).

All recognizers are offline and static:

* **FLIRT** — Mandiant capa FLIRT signatures in `tools/capa-sigs/*.sig` (MSVC CRT/ATL/MFC + common libs) matched with
  `python-flirt` (`flirt.parse_sig` / `flirt.compile` / `FlirtMatcher.match`, same algorithm as `viv_utils.flirt`)
  against the bytes at every function start of the `ProgramModel`. A function is library code only when all
  candidate signatures agree on one name.
* **MSVC RTTI** — pure Python: TypeDescriptor names (`.?AV...@@`) -> CompleteObjectLocator (signature/self-RVA check)
  -> vtable -> virtual functions, producing `Class::vfunc_N` names (x64 and x86 layouts).
* **Go** — `pclntab` (Go 1.18+ magic 0xFFFFFFF0 / 1.20+ 0xFFFFFFF1) parsed in pure Python: function names, entry VAs
  and source files; Go version / modules from the `\xff Go buildinf:` blob.
* **Rust** — legacy symbol demangling (`_ZN...17h<hash>E`) and crate names/versions recovered from panic paths
  (`.cargo/registry/src/.../<crate>-<ver>/`).
* **String/constant fingerprints** — `reatlas/kb/libraries.yaml` (ImGui, nlohmann::json, libcurl, OpenSSL/BoringSSL,
  zlib, mbedTLS, cpr, Boost, spdlog, Lua, MinHook).

Limitations: MSVC C++ *function* demangling (`?name@Class@@...`) is not implemented (LIEF's `demangle` needs the
"extended" build, unavailable here); only RTTI type names are demangled. Itanium C++ (`_Z`) is demangled for the
nested-name subset (no templates/argument types). `cxxfilt` is installed but fails on Windows (needs libc).
"""

from __future__ import annotations

import glob
import re
import struct
import threading
from pathlib import Path
from typing import Any

import yaml

_FLIRT_LOCK = threading.Lock()
_FLIRT_MATCHER: Any = None
_FLIRT_SIG_COUNT = 0
_KB_LIBS = Path(__file__).resolve().parents[1] / "kb" / "libraries.yaml"


# ---------------------------------------------------------------------- FLIRT
def get_flirt_matcher(sigs_dir: Path | None) -> tuple[Any, int]:
    """Compile (once per process) one matcher per `.sig` file under `sigs_dir`.

    Returns `(list[(label, matcher)], total_signatures)`. Keeping files separate lets callers gate the ATL/MFC set,
    which otherwise produces false positives on non-MFC binaries (observed: an MFC name on a choice.exe function).
    """
    global _FLIRT_MATCHER, _FLIRT_SIG_COUNT
    with _FLIRT_LOCK:
        if _FLIRT_MATCHER is not None:
            return _FLIRT_MATCHER, _FLIRT_SIG_COUNT
        if not sigs_dir or not Path(sigs_dir).is_dir():
            return None, 0
        import flirt

        matchers: list[tuple[str, Any]] = []
        total = 0
        for f in sorted(glob.glob(str(Path(sigs_dir) / "*.sig"))):
            sigs = flirt.parse_sig(Path(f).read_bytes())
            if sigs:
                matchers.append((Path(f).stem, flirt.compile(sigs)))
                total += len(sigs)
        if not matchers:
            return None, 0
        _FLIRT_MATCHER = matchers
        _FLIRT_SIG_COUNT = total
        return _FLIRT_MATCHER, _FLIRT_SIG_COUNT


def has_atl_mfc_markers(raw: bytes, import_libs: list[str]) -> bool:
    libs = [x.lower() for x in import_libs]
    if any(x.startswith(("mfc", "atl")) for x in libs):
        return True
    return any(m in raw for m in (b"@ATL@@", b"CAtlException", b"AfxWinMain", b"CWinApp", b"@CWnd@@"))


def flirt_match_functions(
    raw: bytes,
    functions: list[dict[str, Any]],
    va_to_off: Any,
    matcher: Any,
) -> dict[int, str]:
    """Return `{function_va: library_name}` for functions with an unambiguous FLIRT match."""
    found: dict[int, str] = {}
    pending_refs: list[tuple[int, str, list[tuple[str, int]]]] = []
    matchers = matcher if isinstance(matcher, list) else [("sigs", matcher)]
    for f in functions:
        va = int(f["addr"])
        off = va_to_off(va)
        if off is None or off >= len(raw):
            continue
        buf = raw[off : off + 0x10000]
        names: set[str] = set()
        refs_for_name: dict[str, list[tuple[str, int]]] = {}
        all_matches = [m for _lbl, mt in matchers for m in mt.match(buf)]
        for m in all_matches:
            best = next((n for n, t, o in m.names if o == 0 and t != "reference"), None)
            if not best:
                continue
            names.add(best)
            refs = [(n, o) for n, t, o in m.names if t == "reference"]
            if refs:
                refs_for_name.setdefault(best, refs)
        if len(names) != 1:
            continue
        name = next(iter(names))
        if name in refs_for_name:
            pending_refs.append((va, name, refs_for_name[name]))
        else:
            found[va] = name
    # Second pass: accept reference-bearing signatures only when every referenced name resolved somewhere.
    known_names = set(found.values())
    for va, name, refs in pending_refs:
        if all(r == "." or r in known_names for r, _ in refs):
            found[va] = name
    return found


# ---------------------------------------------------------------------- PE helpers
class PELayout:
    def __init__(self, raw: bytes, binary: Any) -> None:
        import lief

        self.raw = raw
        self.imagebase = int(binary.optional_header.imagebase)
        self.is64 = binary.header.machine == lief.PE.Header.MACHINE_TYPES.AMD64
        self.ptr = 8 if self.is64 else 4
        self.sections = []
        for s in binary.sections:
            chars = int(s.characteristics)
            self.sections.append({
                "name": str(s.name).rstrip("\x00"), "rva": int(s.virtual_address), "vsize": int(s.virtual_size),
                "off": int(s.offset), "size": int(s.size), "exec": bool(chars & 0x20000000),
            })

    def rva_to_off(self, rva: int) -> int | None:
        for s in self.sections:
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["size"]):
                d = rva - s["rva"]
                return s["off"] + d if d < s["size"] else None
        return None

    def va_to_off(self, va: int) -> int | None:
        return self.rva_to_off(va - self.imagebase)

    def off_to_rva(self, off: int) -> int | None:
        for s in self.sections:
            if s["off"] <= off < s["off"] + s["size"]:
                return s["rva"] + off - s["off"]
        return None

    def is_exec_va(self, va: int) -> bool:
        rva = va - self.imagebase
        return any(s["exec"] and s["rva"] <= rva < s["rva"] + max(s["vsize"], s["size"]) for s in self.sections)

    def read_ptr(self, off: int) -> int:
        fmt = "<Q" if self.is64 else "<I"
        return struct.unpack_from(fmt, self.raw, off)[0]


# ---------------------------------------------------------------------- MSVC RTTI
def demangle_msvc_type(name: str) -> tuple[str, bool]:
    """`.?AVFoo@Bar@@` -> `Bar::Foo` (simple names). Templates (`?$`) are returned raw with demangled=False."""
    core = name
    for pre in (".?AV", ".?AU", ".?AW4", ".?AT"):
        if core.startswith(pre):
            core = core[len(pre):]
            break
    if "?$" in core or "@" not in core:
        return name, False
    parts = [p for p in core.rstrip("@").split("@") if p]
    if not parts or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", p) for p in parts):
        return name, False
    return "::".join(reversed(parts)), True


def parse_msvc_rtti(layout: PELayout, *, max_classes: int = 5000) -> dict[str, Any]:
    raw = layout.raw
    # 1. TypeDescriptors: name follows pVFTable + spare (2 pointers)
    td_by_rva: dict[int, str] = {}
    for m in re.finditer(rb"\.\?A[VU][A-Za-z0-9_@?$<>]{1,400}?@@\x00", raw):
        name_off = m.start()
        td_off = name_off - 2 * layout.ptr
        rva = layout.off_to_rva(td_off)
        if rva is None:
            continue
        td_by_rva[rva] = m.group(0)[:-1].decode("ascii", "replace")
        if len(td_by_rva) >= max_classes:
            break
    if not td_by_rva:
        return {"classes": [], "vfuncs": {}}
    td_va_set = {layout.imagebase + r: r for r in td_by_rva}

    # 2. CompleteObjectLocators
    cols: dict[int, dict[str, Any]] = {}
    for s in layout.sections:
        if s["exec"] or s["size"] < 24:
            continue
        blob = raw[s["off"] : s["off"] + s["size"]]
        for i in range(0, len(blob) - 24, 4):
            sig = struct.unpack_from("<I", blob, i)[0]
            if layout.is64 and sig == 1:
                td_rva, _chd, self_rva = struct.unpack_from("<III", blob, i + 12)
                col_rva = s["rva"] + i
                if self_rva == col_rva and td_rva in td_by_rva:
                    cols[col_rva] = {"td_rva": td_rva, "offset": struct.unpack_from("<I", blob, i + 4)[0]}
            elif not layout.is64 and sig == 0:
                td_va = struct.unpack_from("<I", blob, i + 12)[0]
                if td_va in td_va_set:
                    cols[s["rva"] + i] = {"td_rva": td_va_set[td_va], "offset": struct.unpack_from("<I", blob, i + 4)[0]}
    # 3. vtables: pointer to COL immediately precedes the vtable
    col_va = {layout.imagebase + r: r for r in cols}
    classes: list[dict[str, Any]] = []
    vfuncs: dict[int, str] = {}
    step = layout.ptr
    for s in layout.sections:
        if s["exec"] or s["size"] < step * 2:
            continue
        blob = raw[s["off"] : s["off"] + s["size"]]
        fmt = "<Q" if layout.is64 else "<I"
        for i in range(0, len(blob) - step * 2, step):
            v = struct.unpack_from(fmt, blob, i)[0]
            if v not in col_va:
                continue
            col = cols[col_va[v]]
            cname, ok = demangle_msvc_type(td_by_rva[col["td_rva"]])
            vt_va = layout.imagebase + s["rva"] + i + step
            funcs = []
            j = i + step
            while j + step <= len(blob) and len(funcs) < 512:
                fva = struct.unpack_from(fmt, blob, j)[0]
                if not layout.is_exec_va(fva):
                    break
                funcs.append(fva)
                j += step
            for n, fva in enumerate(funcs):
                vfuncs.setdefault(fva, f"{cname}::vfunc_{n}")
            classes.append({"class": cname, "mangled": td_by_rva[col["td_rva"]], "demangled": ok,
                            "vtable": hex(vt_va), "col_offset": col["offset"], "virtual_functions": len(funcs)})
    for rva, nm in td_by_rva.items():
        if not any(c["mangled"] == nm for c in classes):
            cname, ok = demangle_msvc_type(nm)
            classes.append({"class": cname, "mangled": nm, "demangled": ok, "vtable": None, "virtual_functions": 0})
    return {"classes": classes, "vfuncs": vfuncs}


# ---------------------------------------------------------------------- Go
_GO_MAGICS = {b"\xf1\xff\xff\xff": "1.20+", b"\xf0\xff\xff\xff": "1.18-1.19"}


def parse_go_pclntab(raw: bytes, *, imagebase: int = 0, text_va_hint: int | None = None, max_funcs: int = 200000) -> dict[str, Any]:
    """Parse Go 1.18+ pclntab from raw file bytes (no execution, no external tool)."""
    for magic, label in _GO_MAGICS.items():
        for m in re.finditer(re.escape(magic) + rb"\x00\x00[\x01\x02\x04][\x04\x08]", raw):
            base = m.start()
            ptr = raw[base + 7]
            fmt = "<Q" if ptr == 8 else "<I"
            try:
                vals = [struct.unpack_from(fmt, raw, base + 8 + k * ptr)[0] for k in range(8)]
            except struct.error:
                continue
            nfunc, _nfiles, text_start, funcname_off, _cu_off, filetab_off, _pctab_off, pcln_off = vals
            if not (0 < nfunc < max_funcs) or funcname_off >= len(raw) or pcln_off >= len(raw):
                continue
            ftab = base + pcln_off
            funcnames = base + funcname_off
            funcs: list[dict[str, Any]] = []
            ok = True
            for k in range(nfunc):
                try:
                    entry_off, func_off = struct.unpack_from("<II", raw, ftab + k * 8)
                    fstruct = ftab + func_off
                    _entry, name_off = struct.unpack_from("<Ii", raw, fstruct)
                except struct.error:
                    ok = False
                    break
                if name_off < 0 or funcnames + name_off >= len(raw):
                    ok = False
                    break
                end = raw.find(b"\x00", funcnames + name_off, funcnames + name_off + 512)
                name = raw[funcnames + name_off : end].decode("utf-8", "replace") if end > 0 else ""
                funcs.append({"address": (text_start or (text_va_hint or 0)) + entry_off, "name": name})
            if not ok or not funcs or not all(f["name"] for f in funcs[:20]):
                continue
            version = None
            bi = raw.find(b"\xff Go buildinf:")
            vm = re.search(rb"go1\.\d+(?:\.\d+)?", raw[bi : bi + 4096] if bi >= 0 else raw[:0]) or re.search(rb"go1\.\d+(?:\.\d+)?", raw)
            if vm:
                version = vm.group(0).decode()
            deps = sorted({d.decode("utf-8", "replace") for d in re.findall(rb"\ndep\t([^\t\n]{2,200})\t", raw)})
            main_mod = re.search(rb"\nmod\t([^\t\n]{2,200})\t", raw)
            return {
                "pclntab_offset": hex(base), "pclntab_format": label, "ptr_size": ptr, "text_start": hex(text_start),
                "function_count": len(funcs), "functions": funcs, "go_version": version,
                "main_module": main_mod.group(1).decode("utf-8", "replace") if main_mod else None, "dependencies": deps[:300],
                "user_functions": [f for f in funcs if f["name"].startswith("main.")],
            }
    return {}


GO_RUNTIME_PREFIXES = (
    "runtime.", "internal/", "sync.", "syscall.", "reflect.", "strconv.", "unicode", "fmt.", "os.", "io.", "bufio.",
    "bytes.", "strings.", "errors.", "sort.", "math", "time.", "context.", "net", "crypto/", "encoding/", "compress/",
    "path", "regexp", "hash", "vendor/", "golang.org/", "type:", "go:", "slices.", "maps.", "iter.", "unique.",
    "weak.", "log", "text/", "html/", "mime", "archive/", "container/", "debug/", "embed.", "expvar.", "flag.",
    "go/", "image", "index/", "plugin.", "testing", "github.com/", "gopkg.in/", "google.golang.org/", "cmp.", "structs.",
)


# ---------------------------------------------------------------------- Rust / Itanium
def demangle_itanium_nested(sym: str) -> str | None:
    """Demangle `_ZN<len><id>...E` nested names (covers Rust legacy symbols). Returns None if unsupported."""
    s = sym
    if s.startswith("__ZN"):
        s = s[1:]
    if not s.startswith("_ZN"):
        return None
    i = 3
    parts: list[str] = []
    while i < len(s) and s[i] != "E":
        m = re.match(r"\d+", s[i:])
        if not m:
            return None
        n = int(m.group(0))
        i += len(m.group(0))
        if n <= 0 or i + n > len(s):
            return None
        parts.append(s[i : i + n])
        i += n
    if not parts:
        return None
    if re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):  # Rust legacy hash suffix
        parts = parts[:-1]
    rep = {"$LT$": "<", "$GT$": ">", "$u20$": " ", "$u27$": "'", "$u5b$": "[", "$u5d$": "]", "$u7b$": "{",
           "$u7d$": "}", "$RF$": "&", "$BP$": "*", "$C$": ",", "$SP$": "@", "..": "::", "$u7e$": "~"}
    out = []
    for p in parts:
        for a, b in rep.items():
            p = p.replace(a, b)
        out.append(p)
    return "::".join(out)


def rust_profile(raw: bytes) -> dict[str, Any]:
    crates: dict[str, str] = {}
    for m in re.finditer(rb"(?:\.cargo[\\/]registry[\\/]src[\\/][^\\/]{1,80}[\\/])([A-Za-z0-9_\-]{1,64})-(\d+\.\d+\.\d+[A-Za-z0-9.\-+]*)[\\/]", raw):
        crates.setdefault(m.group(1).decode(), m.group(2).decode())
    rustc = re.search(rb"/rustc/([0-9a-f]{40})/", raw)
    syms = []
    for m in re.finditer(rb"_ZN[0-9A-Za-z_$.]{4,400}E", raw):
        d = demangle_itanium_nested(m.group(0).decode("ascii", "replace"))
        if d:
            syms.append(d)
        if len(syms) >= 2000:
            break
    if not crates and not rustc and not syms:
        return {}
    return {"crates": [{"crate": k, "version": v} for k, v in sorted(crates.items())],
            "rustc_commit": rustc.group(1).decode() if rustc else None,
            "demangled_symbols_sample": syms[:50], "demangled_symbols_count": len(syms)}


# ---------------------------------------------------------------------- fingerprints
def load_library_kb() -> dict[str, Any]:
    return yaml.safe_load(_KB_LIBS.read_text(encoding="utf-8"))


def fingerprint_libraries(raw: bytes, rtti_names: list[str] | None = None) -> list[dict[str, Any]]:
    kb = load_library_kb()
    rtti_blob = "\n".join(rtti_names or [])
    out: list[dict[str, Any]] = []
    for lib in kb.get("libraries") or []:
        pats = [str(p) for p in lib.get("patterns") or []]
        if lib.get("kind") == "rtti_namespace":
            hits = [p for p in pats if p in rtti_blob]
            if len(hits) < int(lib.get("min_hits") or 1):
                continue
            count = sum(rtti_blob.count(p) for p in hits)
            out.append({"id": lib["id"], "name": lib["name"], "evidence": hits, "rtti_classes": count,
                        "source": lib.get("source"), "method": "rtti_namespace"})
            continue
        hits = [p for p in pats if p.encode("utf-8") in raw]
        req = [str(r) for r in lib.get("required_any") or []]
        if req and not any(r.encode("utf-8") in raw for r in req):
            continue
        if len(hits) < int(lib.get("min_hits") or 1):
            continue
        row = {"id": lib["id"], "name": lib["name"], "evidence": hits, "source": lib.get("source"), "method": "strings"}
        if lib.get("version_regex"):
            vm = re.search(str(lib["version_regex"]).encode(), raw)
            if vm:
                row["version"] = vm.group(1).decode("ascii", "replace")
        out.append(row)
    return out


# ---------------------------------------------------------------------- orchestrator
class LibraryRecognizer:
    """Runs every recognizer once per SHA-256 (cached) and annotates/labels code units."""

    PROFILE = "lib_v2"

    def __init__(self, *, cache: Any, annotations: Any, sigs_dir: Path | None) -> None:
        self.cache = cache
        self.annotations = annotations
        self.sigs_dir = sigs_dir

    def recognize(self, case: Any, units: list[dict[str, Any]]) -> dict[str, Any]:
        cached = self.cache.get(sha256=case.target.sha256, tool_name="library_id", engine="reatlas",
                                engine_version=None, profile=self.PROFILE)
        if cached is not None and cached.get("unit_count") == len(units):
            result = cached
        else:
            result = self._compute(case, units)
            self.cache.set(result, sha256=case.target.sha256, tool_name="library_id", engine="reatlas",
                           engine_version=None, profile=self.PROFILE)
        self._apply_annotations(case, result)
        return result

    def _compute(self, case: Any, units: list[dict[str, Any]]) -> dict[str, Any]:
        import lief

        from reatlas.core.lief_io import lief_parse_quiet

        target = Path(case.target.path)
        raw = target.read_bytes()
        binary = lief_parse_quiet(target, data=raw)
        names: dict[int, dict[str, Any]] = {}
        lims: list[str] = []
        out: dict[str, Any] = {"unit_count": len(units), "engines": [], "limitations": lims}
        addrs = []
        for u in units:
            try:
                addrs.append(int(str(u.get("address") or u.get("unit_id")), 16))
            except ValueError:
                continue
        if isinstance(binary, lief.PE.Binary):
            layout = PELayout(raw, binary)
            matcher, nsig = get_flirt_matcher(self.sigs_dir)
            if matcher is not None:
                libs = [str(i.name) for i in binary.imports]
                if not has_atl_mfc_markers(raw, libs):
                    matcher = [(lbl, m) for lbl, m in matcher if "atlmfc" not in lbl]
                    out["flirt_atlmfc_skipped"] = "no ATL/MFC markers (imports/RTTI/strings) in this binary"
                fl = flirt_match_functions(raw, [{"addr": a} for a in addrs], layout.va_to_off, matcher)
                for va, nm in fl.items():
                    clean = nm if nm and nm != "?" else f"flirt_lib_{va:x}"
                    tag = "library:msvc_crt" if not any(k in nm for k in ("ATL@", "Afx", "CWnd")) else "library:msvc_atl_mfc"
                    names[va] = {"name": clean, "source": "flirt", "tag": tag}
                out["engines"].append(f"flirt({nsig} sigs)")
            else:
                lims.append("FLIRT signatures not found (tools/capa-sigs); MSVC CRT recognition skipped.")
            rt = parse_msvc_rtti(layout)
            for va, nm in rt["vfuncs"].items():
                if va not in names:
                    lib = "std::" in nm or nm.startswith("type_info")
                    names[va] = {"name": nm, "source": "msvc_rtti", "tag": "library:msvc_stl" if lib else "rtti:class_method",
                                 "is_library": lib}
            out["rtti_classes"] = rt["classes"][:500]
            out["rtti_class_count"] = len(rt["classes"])
            out["engines"].append("msvc_rtti")
            text = next((s for s in binary.sections if str(s.name).startswith(".text")), None)
            hint = int(binary.optional_header.imagebase) + int(text.virtual_address) if text is not None else None
        else:
            hint = None
            rt = {"classes": []}
        go = parse_go_pclntab(raw, text_va_hint=hint)
        if go:
            out["go"] = {k: v for k, v in go.items() if k not in ("functions", "user_functions")}
            out["go"]["user_function_count"] = len(go["user_functions"])
            for f in go["functions"]:
                is_lib = f["name"].startswith(GO_RUNTIME_PREFIXES)
                names.setdefault(int(f["address"]), {"name": f["name"], "source": "go_pclntab",
                                                    "tag": "library:go_runtime" if is_lib else "go:user",
                                                    "is_library": is_lib})
            out["engines"].append("go_pclntab")
        rust = rust_profile(raw)
        if rust:
            out["rust"] = rust
            out["engines"].append("rust_paths")
        out["libraries"] = fingerprint_libraries(raw, [c.get("mangled", "") for c in rt.get("classes", [])])
        out["names"] = {hex(k): v for k, v in names.items()}
        return out

    def _apply_annotations(self, case: Any, result: dict[str, Any]) -> None:
        items = []
        for addr, rec in (result.get("names") or {}).items():
            items.append({"address": addr, "name": rec["name"], "tags": [rec["tag"]] if rec.get("tag") else [],
                          "kind": "function"})
        self.annotations.prune_system_names(case.case_id, "system:library_id", {i["address"] for i in items})
        if items:
            self.annotations.bulk_rename(case.case_id, items, who="system:library_id", epistemic="observation")

    @staticmethod
    def classify_units(units: list[dict[str, Any]], result: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        names = result.get("names") or {}
        lib_units, user_units = [], []
        for u in units:
            try:
                key = hex(int(str(u.get("address") or u.get("unit_id")), 16))
            except ValueError:
                user_units.append(u)
                continue
            rec = names.get(key)
            nm = str(u.get("name") or "")
            r2_lib = nm.startswith(("sym.imp.", "sub.", "loc.imp.")) or ".dll_" in nm
            if rec and rec.get("is_library", True) or r2_lib:
                u["library"] = {"name": rec["name"] if rec else nm, "source": rec["source"] if rec else "import_thunk",
                                "tag": rec.get("tag") if rec else "library:import_thunk"}
                lib_units.append(u)
            else:
                if rec:
                    u["recognized_as"] = {"name": rec["name"], "source": rec["source"]}
                user_units.append(u)
        return lib_units, user_units
