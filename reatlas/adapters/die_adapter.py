"""Detect It Easy (`diec.exe` 4.0.0) adapter matching verified JSON schemas in `ENGINE_OUTPUTS.md`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from reatlas.adapters.base import BaseAdapter

_PACKER_TYPES = {"packer", "protector", "cryptor", "crypter", "obfuscator", "joiner", "sfx", "bundler"}
_VM_PROTECTOR_KEYWORDS = (
    "vmprotect",
    "themida",
    "winlicense",
    "oreans",
    "code virtualizer",
    "enigma protector",
    "enigma virtual box",
    "obsidium",
    "safengine",
)
_RUNTIME_BUNDLER_KEYWORDS = (
    "pyinstaller",
    "py2exe",
    "nuitka",
    "nsis",
    "inno setup",
    "autoit",
    "sfx",
    "iexpress",
)
_DOTNET_OBFUSCATOR_KEYWORDS = (
    "confuserex",
    "confuser",
    ".net reactor",
    "eziriz",
    "dotfuscator",
    "smartassembly",
    "babel",
    "deepsea",
    "crypto obfuscator",
    "costura",
)


def _safe_int(value: Any, default: int = 0) -> int:
    """Convert DIE `offset`/`size` fields defensively (strings in `-j -d`, ints in `-j -e`)."""
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        clean = value.strip()
        if not clean:
            return default
        try:
            return int(clean, 0)
        except ValueError:
            return default
    return default


def _parse_json_output(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        # Attempt recovery if leading non-JSON lines appeared
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                return {}
        return {}


class DieAdapter(BaseAdapter):
    """Adapter for Detect It Easy CLI (`diec.exe`)."""

    engine_name = "diec"

    def scan_detections(
        self,
        target_path: Path,
        *,
        deep: bool = True,
        heuristic: bool = False,
        timeout_sec: int = 45,
    ) -> dict[str, Any]:
        """Run `diec -j -d --nocolor` (optionally `-u`) and normalize detections."""
        args: list[str | Path] = ["-j", "--nocolor"]
        if deep:
            args.append("-d")
        if heuristic:
            args.append("-u")
        args.append(target_path)

        res = self.run(args, timeout_sec=timeout_sec)
        if res.timed_out:
            raise TimeoutError(f"diec detection timed out after {timeout_sec}s.")
        raw = _parse_json_output(res.stdout)

        detections: list[dict[str, Any]] = []
        compilers: list[dict[str, Any]] = []
        linkers: list[dict[str, Any]] = []
        packers: list[dict[str, Any]] = []
        protectors: list[dict[str, Any]] = []
        vm_protectors: list[dict[str, Any]] = []
        runtime_bundlers: list[dict[str, Any]] = []
        dotnet_obfuscators: list[dict[str, Any]] = []
        filetypes: list[str] = []

        for block in raw.get("detects") or []:
            if not isinstance(block, dict):
                continue
            ftype = str(block.get("filetype") or "")
            if ftype and ftype not in filetypes:
                filetypes.append(ftype)
            parent_part = str(block.get("parentfilepart") or "")
            block_offset = _safe_int(block.get("offset"), 0)
            block_size = _safe_int(block.get("size"), 0)

            for item in block.get("values") or []:
                if not isinstance(item, dict):
                    continue
                det_type = str(item.get("type") or "").strip().lower()
                name = str(item.get("name") or "").strip()
                version = str(item.get("version") or "").strip()
                info = str(item.get("info") or "").strip()
                display = str(item.get("string") or f"{det_type}: {name}").strip()

                entry = {
                    "filetype": ftype,
                    "parentfilepart": parent_part,
                    "offset": block_offset,
                    "size": block_size,
                    "type": det_type,
                    "name": name,
                    "version": version,
                    "info": info,
                    "string": display,
                }
                detections.append(entry)

                haystack = f"{name} {info} {display}".lower()
                if det_type == "compiler":
                    compilers.append(entry)
                elif det_type == "linker":
                    linkers.append(entry)

                is_vm = any(kw in haystack for kw in _VM_PROTECTOR_KEYWORDS)
                is_bundler = any(kw in haystack for kw in _RUNTIME_BUNDLER_KEYWORDS)
                is_dotnet_obf = any(kw in haystack for kw in _DOTNET_OBFUSCATOR_KEYWORDS)

                if is_vm:
                    vm_protectors.append(entry)
                    protectors.append(entry)
                elif is_dotnet_obf:
                    dotnet_obfuscators.append(entry)
                    protectors.append(entry)
                elif is_bundler:
                    runtime_bundlers.append(entry)
                    packers.append(entry)
                elif det_type in _PACKER_TYPES or "packer" in det_type or "protector" in det_type:
                    if "protector" in det_type or "cryptor" in det_type or "obfuscator" in det_type:
                        protectors.append(entry)
                    else:
                        packers.append(entry)

        return {
            "returncode": res.returncode,
            "duration_ms": res.duration_ms,
            "filetypes": filetypes,
            "detections": detections,
            "compilers": compilers,
            "linkers": linkers,
            "packers": packers,
            "protectors": protectors,
            "vm_protectors": vm_protectors,
            "runtime_bundlers": runtime_bundlers,
            "dotnet_obfuscators": dotnet_obfuscators,
            "stderr": res.stderr.strip(),
        }

    def scan_entropy(self, target_path: Path, *, timeout_sec: int = 30) -> dict[str, Any]:
        """Run `diec -j -e --nocolor` (separate JSON call per `ENGINE_OUTPUTS.md` §1)."""
        res = self.run(["-j", "-e", "--nocolor", target_path], timeout_sec=timeout_sec)
        if res.timed_out:
            raise TimeoutError(f"diec entropy scan timed out after {timeout_sec}s.")
        raw = _parse_json_output(res.stdout)

        records: list[dict[str, Any]] = []
        for rec in raw.get("records") or []:
            if not isinstance(rec, dict):
                continue
            records.append(
                {
                    "name": str(rec.get("name") or ""),
                    "offset": _safe_int(rec.get("offset"), 0),
                    "size": _safe_int(rec.get("size"), 0),
                    "entropy": round(float(rec.get("entropy", 0.0)), 4),
                    "status": str(rec.get("status") or ""),
                }
            )

        return {
            "returncode": res.returncode,
            "duration_ms": res.duration_ms,
            "status": str(raw.get("status") or ""),
            "total": round(float(raw.get("total", 0.0)), 4),
            "records": records,
            "stderr": res.stderr.strip(),
        }
