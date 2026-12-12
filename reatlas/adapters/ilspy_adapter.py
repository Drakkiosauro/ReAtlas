"""ILSpy CLI (`ilspycmd.cmd` 11.2.0) adapter following `ENGINE_OUTPUTS.md` §7.

Important Windows `.cmd` shim detail verified against ILSpy CLI 11.2.0:
- Always pass `--disable-updatecheck`.
- Always pass `--ignore-decompilation-errors` when decompiling obfuscated assemblies.
- Use `-l cisde` (NOT comma-separated `c,i,s,d,e`, which Windows `.cmd` `%*` splits) to list
  Class, Interface, Struct, Delegate, and Enum declarations reliably.
- `--json` is used exclusively with `--dump-table` / `--dump-pdb`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from reatlas.adapters.base import BaseAdapter

_SAFE_TYPE_OR_MEMBER_RE = re.compile(r"^[A-Za-z0-9_.+<>$`:,\[\]()\-~@!]+$")


class IlsPyAdapter(BaseAdapter):
    """Thin wrapper around `ilspycmd.cmd` / `ilspycmd` for .NET assemblies."""

    engine_name = "ilspycmd"

    def list_types(self, assembly_path: Path, *, timeout_sec: int = 60) -> dict[str, Any]:
        """List all Class/Interface/Struct/Delegate/Enum types using `-l cisde`."""
        res = self.run(
            ["--disable-updatecheck", "-l", "cisde", assembly_path],
            timeout_sec=timeout_sec,
        )
        if res.timed_out:
            raise TimeoutError(f"ilspycmd -l timed out after {timeout_sec}s.")

        types: list[dict[str, Any]] = []
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                kind, full_name = parts[0], parts[1].strip()
            else:
                kind, full_name = "Type", parts[0]
            if "." in full_name:
                ns, short = full_name.rsplit(".", 1)
            else:
                ns, short = "", full_name
            types.append(
                {
                    "kind": kind,
                    "full_name": full_name,
                    "namespace": ns,
                    "name": short,
                }
            )

        return {
            "returncode": res.returncode,
            "types": types,
            "duration_ms": res.duration_ms,
            "stderr": res.stderr.strip()[:300],
        }

    def list_resources(self, assembly_path: Path, *, timeout_sec: int = 60) -> dict[str, Any]:
        """List embedded resources (including entries inside `.resources` containers)."""
        res = self.run(
            ["--disable-updatecheck", "--list-resources", assembly_path],
            timeout_sec=timeout_sec,
        )
        if res.timed_out:
            raise TimeoutError(f"ilspycmd --list-resources timed out after {timeout_sec}s.")
        resources = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        return {
            "returncode": res.returncode,
            "resources": resources,
            "duration_ms": res.duration_ms,
            "stderr": res.stderr.strip()[:300],
        }

    def dump_table(
        self,
        assembly_path: Path,
        table_name: str = "TypeDef",
        *,
        timeout_sec: int = 60,
    ) -> dict[str, Any]:
        """Dump an ECMA-335 metadata table in JSON format via `--dump-table <table> --json`."""
        clean_table = re.sub(r"[^A-Za-z0-9_]", "", table_name or "TypeDef")
        res = self.run(
            ["--disable-updatecheck", "--dump-table", clean_table, "--json", assembly_path],
            timeout_sec=timeout_sec,
        )
        if res.timed_out:
            raise TimeoutError(f"ilspycmd --dump-table {clean_table} timed out after {timeout_sec}s.")
        parsed = json.loads(res.stdout) if res.stdout.strip() else {}
        return {
            "returncode": res.returncode,
            "table": clean_table,
            "row_count": int(parsed.get("rowCount", 0)) if isinstance(parsed, dict) else 0,
            "rows": list(parsed.get("rows") or []) if isinstance(parsed, dict) else [],
            "duration_ms": res.duration_ms,
            "stderr": res.stderr.strip()[:300],
        }

    def decompile_type(
        self,
        assembly_path: Path,
        type_name: str,
        *,
        il_mode: bool = False,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Decompile a specific .NET type to C# (or IL when `il_mode=True`)."""
        clean = self._validate_target(type_name)
        args: list[str | Path] = ["--disable-updatecheck", "--ignore-decompilation-errors"]
        if il_mode:
            args.append("-il")
        args.extend(["-t", clean, assembly_path])
        res = self.run(args, timeout_sec=timeout_sec)
        if res.timed_out:
            raise TimeoutError(f"ilspycmd decompile_type('{clean}') timed out after {timeout_sec}s.")
        return {
            "returncode": res.returncode,
            "target": clean,
            "mode": "il" if il_mode else "csharp",
            "source_code": res.stdout,
            "duration_ms": res.duration_ms,
            "stderr": res.stderr.strip()[:400],
        }

    def decompile_member(
        self,
        assembly_path: Path,
        member_id: str,
        *,
        il_mode: bool = False,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Decompile a single metadata token (`0x0600xxxx`) or XML DocID (`M:...`) via `-m`."""
        clean = self._validate_target(member_id)
        args: list[str | Path] = ["--disable-updatecheck", "--ignore-decompilation-errors"]
        if il_mode:
            args.append("-il")
        args.extend(["-m", clean, assembly_path])
        res = self.run(args, timeout_sec=timeout_sec)
        if res.timed_out:
            raise TimeoutError(f"ilspycmd decompile_member('{clean}') timed out after {timeout_sec}s.")
        return {
            "returncode": res.returncode,
            "target": clean,
            "mode": "il" if il_mode else "csharp",
            "source_code": res.stdout,
            "duration_ms": res.duration_ms,
            "stderr": res.stderr.strip()[:400],
        }

    @staticmethod
    def _validate_target(value: str) -> str:
        clean = (value or "").strip()
        if not clean or len(clean) > 300 or not _SAFE_TYPE_OR_MEMBER_RE.match(clean):
            raise ValueError(f"Invalid .NET type or member identifier: '{value}'.")
        return clean
