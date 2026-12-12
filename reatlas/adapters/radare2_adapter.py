"""Radare2 (`radare2.exe` & `rabin2.exe` 6.2.6) adapter following `ENGINE_OUTPUTS.md` §2."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from reatlas.adapters.base import BaseAdapter

_SAFE_ADDR_OR_SYM_RE = re.compile(r"^[A-Za-z0-9_.\-:]+$")


def _to_hex(addr: Any) -> str:
    if isinstance(addr, int):
        return hex(addr)
    if isinstance(addr, str):
        s = addr.strip()
        if s.startswith(("0x", "0X")):
            return s.lower()
        try:
            return hex(int(s, 10))
        except ValueError:
            return s
    return "0x0"


def _parse_json_any(raw: str) -> Any:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for opener, closer in (("{", "}"), ("[", "]")):
            start = text.find(opener)
            end = text.rfind(closer)
            if start >= 0 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except json.JSONDecodeError:
                    continue
        return None


class Radare2Adapter(BaseAdapter):
    """Non-interactive CLI adapter for `rabin2` and `radare2` (quiet JSON mode, zero stderr bleed)."""

    engine_name = "radare2"

    @property
    def rabin2_path(self) -> Path | None:
        cap = self.capabilities.get_engine("rabin2")
        if cap and cap.available and cap.path:
            return Path(cap.path)
        r2_exe = self.binary_path
        if r2_exe is not None:
            sibling = r2_exe.parent / ("rabin2.exe" if r2_exe.suffix.lower() == ".exe" else "rabin2")
            if sibling.is_file():
                return sibling
        return None

    def get_info(self, target_path: Path, *, timeout_sec: int = 30) -> dict[str, Any]:
        """Run `rabin2 -Ij` and return normalized binary info."""
        exe = self.rabin2_path
        if exe is None:
            raise FileNotFoundError("rabin2 binary not available.")
        res = self.run(["-Ij", target_path], binary=exe, timeout_sec=timeout_sec)
        data = _parse_json_any(res.stdout)
        info = data.get("info", {}) if isinstance(data, dict) else {}
        return {
            "info": info,
            "duration_ms": res.duration_ms,
            "stderr": res.stderr.strip(),
        }

    def get_sections(self, target_path: Path, *, timeout_sec: int = 30) -> list[dict[str, Any]]:
        """Run `rabin2 -Sj` and normalize section addresses to hex."""
        exe = self.rabin2_path
        if exe is None:
            raise FileNotFoundError("rabin2 binary not available.")
        res = self.run(["-Sj", target_path], binary=exe, timeout_sec=timeout_sec)
        data = _parse_json_any(res.stdout)
        raw_sections = data.get("sections", []) if isinstance(data, dict) else []
        out: list[dict[str, Any]] = []
        for s in raw_sections:
            if not isinstance(s, dict):
                continue
            out.append(
                {
                    "name": str(s.get("name") or ""),
                    "size": int(s.get("size", 0)),
                    "vsize": int(s.get("vsize", 0)),
                    "perm": str(s.get("perm") or ""),
                    "paddr": _to_hex(s.get("paddr", 0)),
                    "vaddr": _to_hex(s.get("vaddr", 0)),
                }
            )
        return out

    def get_imports(self, target_path: Path, *, timeout_sec: int = 30) -> list[dict[str, Any]]:
        """Run `rabin2 -ij` and return normalized imports."""
        exe = self.rabin2_path
        if exe is None:
            raise FileNotFoundError("rabin2 binary not available.")
        res = self.run(["-ij", target_path], binary=exe, timeout_sec=timeout_sec)
        data = _parse_json_any(res.stdout)
        raw_imports = data.get("imports", []) if isinstance(data, dict) else []
        out: list[dict[str, Any]] = []
        for imp in raw_imports:
            if not isinstance(imp, dict):
                continue
            out.append(
                {
                    "name": str(imp.get("name") or ""),
                    "lib": str(imp.get("libname") or ""),
                    "ordinal": imp.get("ordinal"),
                    "plt": _to_hex(imp.get("plt", 0)),
                }
            )
        return out

    def run_r2_command(
        self,
        target_path: Path,
        command: str,
        *,
        analyze: bool = True,
        analysis_cmd: str = "aaa",
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Run a quiet, non-interactive radare2 command (`-q -e scr.color=0 -e log.quiet=true`)."""
        full_cmd = f"{analysis_cmd}; {command}" if (analyze and analysis_cmd) else command
        res = self.run(
            [
                "-q",
                "-e",
                "scr.color=0",
                "-e",
                "log.quiet=true",
                "-e",
                "bin.relocs.apply=true",
                "-c",
                full_cmd,
                target_path,
            ],
            timeout_sec=timeout_sec,
        )
        if res.timed_out:
            raise TimeoutError(f"radare2 command timed out after {timeout_sec}s.")
        return {
            "returncode": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr.strip(),
            "duration_ms": res.duration_ms,
        }

    def list_functions(
        self,
        target_path: Path,
        *,
        timeout_sec: int = 90,
        light_mode: bool = False,
    ) -> list[dict[str, Any]]:
        """Run `aaa; aflj; agCj` (or fast `aa` when `light_mode=True`) and normalize function records + callees."""
        eff_timeout = min(timeout_sec, 20) if light_mode else timeout_sec
        cmd = "?e ==REATLAS_AFL==; aflj; ?e ==REATLAS_AGC==; agCj"
        res = self.run_r2_command(
            target_path,
            cmd,
            analyze=True,
            analysis_cmd="aa" if light_mode else "aaa",
            timeout_sec=eff_timeout,
        )
        stdout = res["stdout"]
        sections = self._split_marked_output(stdout, ("REATLAS_AFL", "REATLAS_AGC"))
        parsed = _parse_json_any(sections.get("REATLAS_AFL", stdout))
        if not isinstance(parsed, list):
            return []

        callees_by_name: dict[str, list[str]] = {}
        raw_cg = _parse_json_any(sections.get("REATLAS_AGC", ""))
        if isinstance(raw_cg, list):
            for node in raw_cg:
                if not isinstance(node, dict):
                    continue
                n_name = str(node.get("name") or "")
                imps = [str(x) for x in (node.get("imports") or []) if x]
                if n_name and imps:
                    callees_by_name[n_name] = imps[:64]

        functions: list[dict[str, Any]] = []
        for fn in parsed:
            if not isinstance(fn, dict):
                continue
            fname = str(fn.get("name") or "")
            fn_callees = callees_by_name.get(fname, [])
            functions.append(
                {
                    "address": _to_hex(fn.get("addr", 0)),
                    "name": fname,
                    "size": int(fn.get("size", 0) or fn.get("realsz", 0)),
                    "nbbs": int(fn.get("nbbs", 0)),
                    "ninstrs": int(fn.get("ninstrs", 0)),
                    "indegree": int(fn.get("indegree", 0)),
                    "outdegree": int(fn.get("outdegree", 0) or len(fn_callees)),
                    "calltype": str(fn.get("calltype") or ""),
                    "signature": str(fn.get("signature") or ""),
                    "callees": fn_callees,
                }
            )
        return functions

    def inspect_function_bundle(
        self,
        target_path: Path,
        unit_id: str,
        *,
        mode: str = "both",
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Run a single `aaa` Radare2 session fetching `afij`, `axtj`, `afxj`, and optional `pdfj`/`pdc`."""
        safe_unit = self._validate_unit_id(unit_id)
        cmds: list[str] = [
            f"s {safe_unit}",
            "?e ==REATLAS_AFI==",
            f"afij @ {safe_unit}",
            "?e ==REATLAS_AXT==",
            f"axtj @ {safe_unit}",
            "?e ==REATLAS_AFX==",
            f"afxj @ {safe_unit}",
        ]
        if mode in ("disasm", "both", "xrefs"):
            cmds.extend(["?e ==REATLAS_PDF==", f"pdfj @ {safe_unit}"])
        if mode in ("decompile", "both"):
            cmds.extend(["?e ==REATLAS_PDC==", f"pdc @ {safe_unit}"])

        res = self.run_r2_command(target_path, "; ".join(cmds), analyze=True, timeout_sec=timeout_sec)
        parts = self._split_marked_output(
            res["stdout"],
            ("REATLAS_AFI", "REATLAS_AXT", "REATLAS_AFX", "REATLAS_PDF", "REATLAS_PDC"),
        )

        # 1. Function metadata from `afij` (primary) and `pdfj` (fallback)
        afi_raw = _parse_json_any(parts.get("REATLAS_AFI", ""))
        afi_obj = afi_raw[0] if isinstance(afi_raw, list) and afi_raw and isinstance(afi_raw[0], dict) else (
            afi_raw if isinstance(afi_raw, dict) else {}
        )
        pdf_raw = _parse_json_any(parts.get("REATLAS_PDF", ""))
        pdf_obj = pdf_raw if isinstance(pdf_raw, dict) else {}

        fn_name = str(afi_obj.get("name") or pdf_obj.get("name") or safe_unit)
        raw_addr = afi_obj.get("addr") if afi_obj.get("addr") is not None else (
            afi_obj.get("offset") if afi_obj.get("offset") is not None else pdf_obj.get("addr")
        )
        fn_addr = _to_hex(raw_addr) if raw_addr is not None else safe_unit
        fn_size = int(afi_obj.get("size") or afi_obj.get("realsz") or pdf_obj.get("size") or 0)
        fn_sig = str(afi_obj.get("signature") or f"{fn_name}()")

        # 2. Disassembly ops
        ops: list[dict[str, Any]] = []
        call_name_by_addr: dict[str, str] = {}
        for op in pdf_obj.get("ops") or []:
            if not isinstance(op, dict):
                continue
            op_addr = _to_hex(op.get("addr", op.get("offset", 0)))
            disasm_text = str(op.get("disasm") or op.get("opcode") or "")
            op_type = str(op.get("type") or "")
            ops.append(
                {
                    "address": op_addr,
                    "bytes": str(op.get("bytes") or ""),
                    "disasm": disasm_text,
                    "type": op_type,
                    "esil": str(op.get("esil") or ""),
                    "jump": _to_hex(op["jump"]) if op.get("jump") is not None else None,
                }
            )
            if op_type.lower() in ("call", "ucall", "icall"):
                call_name_by_addr[op_addr] = disasm_text

        # 3. Incoming xrefs from `axtj`
        raw_in = _parse_json_any(parts.get("REATLAS_AXT", ""))
        xrefs_in: list[dict[str, Any]] = [
            {
                "from": _to_hex(x.get("from", 0)),
                "type": str(x.get("type") or ""),
                "opcode": str(x.get("opcode") or ""),
                "fcn_name": str(x.get("fcn_name") or ""),
            }
            for x in (raw_in if isinstance(raw_in, list) else [])
            if isinstance(x, dict)
        ]

        # 4. Outgoing function xrefs & callees from `afxj` + `pdfj`
        raw_afx = _parse_json_any(parts.get("REATLAS_AFX", ""))
        xrefs_out: list[dict[str, Any]] = []
        callees: list[dict[str, Any]] = []
        seen_callees: set[str] = set()
        for x in (raw_afx if isinstance(raw_afx, list) else []):
            if not isinstance(x, dict):
                continue
            xtype = str(x.get("type") or "")
            xfrom = _to_hex(x.get("from", 0))
            xto = _to_hex(x.get("to", 0))
            xrefs_out.append({"from": xfrom, "to": xto, "type": xtype, "opcode": call_name_by_addr.get(xfrom, "")})
            if xtype.upper() == "CALL":
                label = call_name_by_addr.get(xfrom) or f"call {xto}"
                key = f"{xto}:{label}"
                if key not in seen_callees:
                    seen_callees.add(key)
                    callees.append(
                        {
                            "name": label,
                            "address": xto,
                            "call_site": xfrom,
                            "is_external": "imp." in label.lower(),
                        }
                    )

        # Ensure any calls observed in `pdfj` ops (e.g. indirect `ucall` via IAT) are also in `callees`
        for op in ops:
            if op["type"].lower() in ("call", "ucall", "icall"):
                label = op["disasm"]
                key_site = op["address"]
                if not any(c.get("call_site") == key_site for c in callees) and label not in seen_callees:
                    seen_callees.add(label)
                    callees.append(
                        {
                            "name": label,
                            "address": op.get("jump") or op["address"],
                            "call_site": key_site,
                            "is_external": "imp." in label.lower(),
                        }
                    )

        # 5. Pseudocode from `pdc`
        pseudocode = parts.get("REATLAS_PDC", "").strip()

        return {
            "name": fn_name,
            "address": fn_addr,
            "size": fn_size,
            "signature": fn_sig,
            "ops": ops,
            "pseudocode": pseudocode,
            "xrefs_in": xrefs_in,
            "xrefs_out": xrefs_out,
            "callees": callees,
            "duration_ms": res["duration_ms"],
        }

    @staticmethod
    def _split_marked_output(text: str, markers: tuple[str, ...]) -> dict[str, str]:
        """Split a multi-command radare2 stdout stream delimited by `==<MARKER>==` lines."""
        out: dict[str, list[str]] = {}
        current: str | None = None
        marker_map = {f"=={m}==": m for m in markers}
        for line in (text or "").splitlines():
            stripped = line.strip()
            if stripped in marker_map:
                current = marker_map[stripped]
                out.setdefault(current, [])
                continue
            if current is not None:
                out[current].append(line)
        return {k: "\n".join(v).strip() for k, v in out.items()}

    def disassemble_function(
        self,
        target_path: Path,
        unit_id: str,
        *,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Run `aaa; pdfj @ <unit_id>` and return normalized instruction rows."""
        safe_unit = self._validate_unit_id(unit_id)
        res = self.run_r2_command(target_path, f"pdfj @ {safe_unit}", analyze=True, timeout_sec=timeout_sec)
        parsed = _parse_json_any(res["stdout"])
        if not isinstance(parsed, dict):
            return {"name": safe_unit, "address": safe_unit, "size": 0, "ops": [], "duration_ms": res["duration_ms"]}
        ops: list[dict[str, Any]] = []
        for op in parsed.get("ops") or []:
            if not isinstance(op, dict):
                continue
            ops.append(
                {
                    "address": _to_hex(op.get("addr", 0)),
                    "bytes": str(op.get("bytes") or ""),
                    "disasm": str(op.get("disasm") or op.get("opcode") or ""),
                    "type": str(op.get("type") or ""),
                    "esil": str(op.get("esil") or ""),
                }
            )
        return {
            "name": str(parsed.get("name") or safe_unit),
            "address": _to_hex(parsed.get("addr", 0)),
            "size": int(parsed.get("size", 0)),
            "ops": ops,
            "duration_ms": res["duration_ms"],
        }

    def decompile_function(
        self,
        target_path: Path,
        unit_id: str,
        *,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Run `aaa; pdc @ <unit_id>` for fallback pseudo-C decompilation."""
        safe_unit = self._validate_unit_id(unit_id)
        res = self.run_r2_command(target_path, f"pdc @ {safe_unit}", analyze=True, timeout_sec=timeout_sec)
        return {
            "name": safe_unit,
            "pseudocode": res["stdout"].strip(),
            "duration_ms": res["duration_ms"],
        }

    def get_xrefs(
        self,
        target_path: Path,
        unit_id: str,
        *,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Run `aaa; axtj @ <unit_id>` (incoming xrefs) and `afxj @ <unit_id>` (function outgoing xrefs)."""
        safe_unit = self._validate_unit_id(unit_id)
        res = self.run_r2_command(
            target_path,
            f"?e ==REATLAS_AXT==; axtj @ {safe_unit}; ?e ==REATLAS_AFX==; afxj @ {safe_unit}",
            analyze=True,
            timeout_sec=timeout_sec,
        )
        parts = self._split_marked_output(res["stdout"], ("REATLAS_AXT", "REATLAS_AFX"))
        raw_in = _parse_json_any(parts.get("REATLAS_AXT", ""))
        raw_out = _parse_json_any(parts.get("REATLAS_AFX", ""))
        xrefs_in = [
            {
                "from": _to_hex(x.get("from", 0)),
                "type": str(x.get("type") or ""),
                "opcode": str(x.get("opcode") or ""),
                "fcn_name": str(x.get("fcn_name") or ""),
            }
            for x in (raw_in if isinstance(raw_in, list) else [])
            if isinstance(x, dict)
        ]
        xrefs_out = [
            {
                "from": _to_hex(x.get("from", 0)),
                "to": _to_hex(x.get("to", 0)),
                "type": str(x.get("type") or ""),
                "opcode": str(x.get("opcode") or ""),
            }
            for x in (raw_out if isinstance(raw_out, list) else [])
            if isinstance(x, dict)
        ]
        return {
            "unit_id": safe_unit,
            "xrefs_in": xrefs_in,
            "xrefs_out": xrefs_out,
            "duration_ms": res["duration_ms"],
        }

    @staticmethod
    def _validate_unit_id(unit_id: str) -> str:
        clean = (unit_id or "").strip()
        if not clean or not _SAFE_ADDR_OR_SYM_RE.match(clean):
            raise ValueError(f"Unsafe or invalid radare2 target identifier: '{unit_id}'.")
        return clean
