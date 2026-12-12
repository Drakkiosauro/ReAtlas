"""Per-function protection map (Bloco 13, C3): `intact` / `mutated` / `virtualized` / `unknown`.

Static Capstone heuristics only (no emulation, nothing executed). Criteria (documented in ARCHITECTURE §4.2):

- **protector section**: an executable section whose name is not a standard compiler section (``.text``, ``CODE``,
  ``.init``…) and whose entropy is >= 7.0 *or* whose name matches a known protector prefix (``.vmp``, ``.themida``,
  ``.winlice``, ``.enigma``, ``.boot``…), or any section with entropy >= 7.6 that is executable.
- **virtualized**: within the first 6 instructions the function (a) is a direct ``jmp``/``call`` thunk into a protector
  section, or (b) matches the VM-entry stub ``push imm32`` (or ``pushfq``) followed by ``call``/``jmp`` into a
  protector section — the same pattern `detect_protections` uses for the entry point (VMProtect 2/3 style).
- **mutated**: the function lives inside a protector section, or >= 30 % of its first 64 instructions (minimum 12)
  are obfuscation idioms (self-``xchg``/``mov``, ``lea r,[r]``, ``push r``/``pop r`` pairs, ``pushf``/``popf``,
  ``cmc``/``clc``/``stc``, ``bswap``, ``jmp`` to the next instruction, ``not``+``not`` pairs).
- **intact**: none of the above with >= 1 decoded instruction. **unknown**: bytes not present in the file (raw size 0)
  or Capstone could not decode.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

STANDARD_CODE_SECTIONS = {
    ".text", "text", "code", ".code", ".init", ".fini", ".plt", ".textbss", "init", "page", ".itext", ".orpc",
    ".00cfg", ".retplne", ".gfids", ".rdata", ".data", ".pdata", ".idata", ".reloc", ".rsrc", ".tls", ".crt",
}
PROTECTOR_PREFIXES = (".vmp", ".themida", ".winlice", ".enigma", ".boot", ".svmp", ".mpress", ".aspack", ".petite", ".packed")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")


def _entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in Counter(buf).values())


class _Image:
    def __init__(self, path: Path) -> None:
        from reatlas.core.lief_io import lief_parse_pe_quiet

        self.data = path.read_bytes()
        self.bin = lief_parse_pe_quiet(path)
        if self.bin is None:
            raise ValueError("not a PE parseable by LIEF")
        self.base = int(self.bin.optional_header.imagebase)
        self.bits = 64 if self.bin.header.machine.name == "AMD64" else 32
        self.sections = []
        for s in self.bin.sections:
            raw = self.data[int(s.offset) : int(s.offset) + int(s.size)] if s.size else b""
            name = str(s.name)
            execu = bool(int(s.characteristics) & 0x20000000)
            ent = _entropy(raw[: 4 * 1024 * 1024])
            lname = name.lower()
            protector = execu and (
                lname.startswith(PROTECTOR_PREFIXES)
                or (lname not in STANDARD_CODE_SECTIONS and ent >= 7.0)
                or ent >= 7.6
            ) or lname.startswith(PROTECTOR_PREFIXES)
            self.sections.append(
                {
                    "name": name,
                    "va": self.base + int(s.virtual_address),
                    "vsize": max(int(s.virtual_size), int(s.size)),
                    "offset": int(s.offset),
                    "rsize": int(s.size),
                    "exec": execu,
                    "entropy": round(ent, 2),
                    "protector": bool(protector),
                }
            )

    def section_for(self, va: int) -> dict[str, Any] | None:
        for s in self.sections:
            if s["va"] <= va < s["va"] + s["vsize"]:
                return s
        return None

    def read(self, va: int, size: int) -> bytes:
        s = self.section_for(va)
        if s is None or s["rsize"] == 0:
            return b""
        delta = va - s["va"]
        if delta >= s["rsize"]:
            return b""
        off = s["offset"] + delta
        return self.data[off : off + min(size, s["rsize"] - delta)]


def _branch_target(op_str: str) -> int | None:
    op = op_str.strip()
    return int(op, 16) if _HEX_RE.match(op) else None


def _idiom_count(insns: list[Any]) -> int:
    n = 0
    prev = None
    for i, ins in enumerate(insns):
        m, ops = ins.mnemonic, [o.strip() for o in ins.op_str.split(",")]
        if m in ("xchg", "mov") and len(ops) == 2 and ops[0] == ops[1]:
            n += 1
        elif m == "lea" and len(ops) == 2 and ops[1] in (f"[{ops[0]}]", f"qword ptr [{ops[0]}]"):
            n += 1
        elif m in ("pushfq", "pushfd", "popfq", "popfd", "cmc", "clc", "stc", "bswap"):
            n += 1
        elif m == "jmp" and _branch_target(ins.op_str) == ins.address + ins.size:
            n += 1
        elif prev is not None and prev.mnemonic == "push" and m == "pop" and prev.op_str == ins.op_str:
            n += 2
        elif prev is not None and prev.mnemonic == "not" and m == "not" and prev.op_str == ins.op_str:
            n += 2
        prev = ins
    return n


def classify_function(img: _Image, md: Any, va: int, size: int) -> dict[str, Any]:
    sec = img.section_for(va)
    buf = img.read(va, max(16, min(size or 256, 512)))
    if not buf:
        return {"protection_state": "unknown", "why": "bytes not present in file (raw_size=0 or outside sections)"}
    insns = list(md.disasm(buf, va))[:64]
    if not insns:
        return {"protection_state": "unknown", "why": "Capstone decoded 0 instructions"}
    head = insns[:6]
    first = head[0]
    first_push_imm = first.mnemonic == "push" and _branch_target(first.op_str) is not None
    flag_save = any(i.mnemonic in ("pushfq", "pushfd") for i in head[:3])
    for ins in head:
        if ins.mnemonic in ("call", "jmp"):
            tgt = _branch_target(ins.op_str)
            tsec = img.section_for(tgt) if tgt is not None else None
            if tsec is not None and tsec["protector"] and (sec is None or tsec is not sec):
                if ins is first and ins.mnemonic == "jmp":
                    return {"protection_state": "virtualized", "why": f"jmp thunk into protector section {tsec['name']}"}
                if first_push_imm or flag_save:
                    return {
                        "protection_state": "virtualized",
                        "why": f"VM entry stub `{first.mnemonic} {first.op_str}` -> {ins.mnemonic} {tsec['name']}",
                    }
            break
    if sec is not None and sec["protector"]:
        return {"protection_state": "mutated", "why": f"code inside protector section {sec['name']} (entropy {sec['entropy']})"}
    if len(insns) >= 12:
        ratio = _idiom_count(insns) / len(insns)
        if ratio >= 0.30:
            return {"protection_state": "mutated", "why": f"obfuscation idioms {ratio:.0%} of first {len(insns)} insns"}
    return {"protection_state": "intact", "why": "native prologue/body without VM stub or junk idioms"}


def build_protection_map(path: Path, units: list[dict[str, Any]], *, max_units: int = 20000) -> dict[str, Any]:
    """Annotate `units` in place with `protection_state` and return aggregate stats."""
    import capstone

    img = _Image(path)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if img.bits == 64 else capstone.CS_MODE_32)
    counts: Counter[str] = Counter()
    for u in units[:max_units]:
        try:
            va = int(str(u.get("address")), 16) if isinstance(u.get("address"), str) else int(u.get("address") or 0)
        except ValueError:
            continue
        res = classify_function(img, md, va, int(u.get("size") or 0))
        u["protection_state"] = res["protection_state"]
        u["protection_why"] = res["why"]
        counts[res["protection_state"]] += 1
    return {
        "counts": dict(counts),
        "protector_sections": [
            {k: s[k] for k in ("name", "entropy", "rsize", "exec")} for s in img.sections if s["protector"]
        ],
        "readable": counts.get("intact", 0),
        "virtualized": counts.get("virtualized", 0),
        "mutated": counts.get("mutated", 0),
        "unknown": counts.get("unknown", 0),
    }
