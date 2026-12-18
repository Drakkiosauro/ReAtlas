"""JADX 1.5.6 CLI adapter (`jadx.bat`) following `ENGINE_OUTPUTS.md` §6.

- Uses `-s` (resources/manifest only) with SHA-256 disk cache for fast APK triage.
- Uses `--single-class` + `--single-class-output` + `--no-res` for on-demand Java decompilation.
- Always passes `--log-level quiet` and `-Pdex-input.verify-checksum=no`.
- Never disables JADX ZIP/XML security protections.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from reatlas.adapters.base import BaseAdapter

_SAFE_CLASS_NAME_RE = re.compile(r"^[A-Za-z0-9_$.]+$")


class JadxAdapter(BaseAdapter):
    """Thin adapter around `jadx.bat` / `jadx`."""

    engine_name = "jadx"

    def run(self, args, **kwargs):  # noqa: ANN001, ANN003, ANN201
        # jadx.bat needs Java; fall back to the bundled tools/jdk25 when the system has none
        if kwargs.get("java_home") is None:
            kwargs["java_home"] = self.capabilities.tools_java_home()
        return super().run(args, **kwargs)

    def cache_root_for(self, sha256: str) -> Path:
        return self.config.cache_dir / "jadx" / sha256.lower()

    def extract_resources_cached(
        self,
        apk_path: Path,
        *,
        sha256: str,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Extract decoded AndroidManifest.xml and resources with `jadx -s`, cached by SHA-256."""
        out_dir = self.cache_root_for(sha256) / "resources_extract"
        marker = out_dir / ".reatlas_jadx_res.json"
        if marker.is_file():
            try:
                cached = json.loads(marker.read_text(encoding="utf-8"))
                manifest_p = cached.get("manifest_path")
                if not manifest_p or Path(manifest_p).is_file():
                    cached["cached"] = True
                    return cached
            except Exception:
                pass

        out_dir.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic()
        res = self.run(
            [
                "-s",
                "-d",
                out_dir,
                "--log-level",
                "quiet",
                "-Pdex-input.verify-checksum=no",
                apk_path,
            ],
            timeout_sec=timeout_sec,
        )
        if res.timed_out:
            raise TimeoutError(f"jadx -s timed out after {timeout_sec}s.")

        manifest_candidates = [
            out_dir / "resources" / "AndroidManifest.xml",
            out_dir / "AndroidManifest.xml",
        ]
        manifest_path: Path | None = None
        for cand in manifest_candidates:
            if cand.is_file():
                manifest_path = cand
                break

        res_files: list[str] = []
        res_dir = out_dir / "resources"
        if res_dir.is_dir():
            for item in sorted(res_dir.rglob("*")):
                if item.is_file():
                    res_files.append(item.relative_to(res_dir).as_posix())
                    if len(res_files) >= 500:
                        break

        info: dict[str, Any] = {
            "returncode": res.returncode,
            "out_dir": str(out_dir),
            "manifest_path": str(manifest_path) if manifest_path else None,
            "resource_files": res_files,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "stderr": res.stderr.strip()[:400],
            "cached": False,
        }
        if manifest_path is not None or res.returncode == 0:
            marker.write_text(json.dumps(info, indent=2), encoding="utf-8")
        return info

    def decompile_class(
        self,
        apk_path: Path,
        class_name: str,
        *,
        sha256: str,
        timeout_sec: int = 90,
    ) -> dict[str, Any]:
        """Decompile a single Java/Kotlin class on demand with `jadx --single-class`."""
        clean = (class_name or "").strip()
        if clean.startswith("L") and clean.endswith(";"):
            clean = clean[1:-1].replace("/", ".")
        else:
            clean = clean.replace("/", ".")
        if not clean or not _SAFE_CLASS_NAME_RE.match(clean):
            raise ValueError(f"Invalid Android/Java class identifier: '{class_name}'.")

        classes_dir = self.cache_root_for(sha256) / "classes"
        classes_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
        out_java = classes_dir / f"{digest}.java"

        if out_java.is_file() and out_java.stat().st_size > 0:
            return {
                "class_name": clean,
                "source_code": out_java.read_text(encoding="utf-8", errors="replace"),
                "output_path": str(out_java),
                "cached": True,
                "duration_ms": 0,
            }

        t0 = time.monotonic()
        res = self.run(
            [
                "--single-class",
                clean,
                "--single-class-output",
                out_java,
                "--no-res",
                "--log-level",
                "quiet",
                "-Pdex-input.verify-checksum=no",
                apk_path,
            ],
            timeout_sec=timeout_sec,
        )
        if res.timed_out:
            raise TimeoutError(f"jadx --single-class timed out after {timeout_sec}s.")

        source_code = ""
        if out_java.is_file():
            source_code = out_java.read_text(encoding="utf-8", errors="replace")
        elif res.stdout.strip():
            source_code = res.stdout

        if not source_code.strip():
            raise RuntimeError(
                f"jadx could not decompile class '{clean}' (rc={res.returncode}): {res.stderr.strip()[:250]}"
            )

        return {
            "class_name": clean,
            "source_code": source_code,
            "output_path": str(out_java),
            "cached": False,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "stderr": res.stderr.strip()[:300],
        }
