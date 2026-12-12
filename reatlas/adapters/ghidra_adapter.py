"""Ghidra 12.2 Headless adapter with SHA-256 project persistence, `-noanalysis` reuse, and dot/Unicode/8.3 safety.

Follows `ENGINE_OUTPUTS.md` §5 and `ARCHITECTURE.md` §7:
- Injects `JAVA_HOME=<tools/jdk25>` AND prepends `<tools/jdk25>/bin` to child `PATH`.
- Always passes `stdin=subprocess.DEVNULL` via `SafeSubprocessRunner` (prevents `launch.bat` `pause` hang).
- Detects leading-dot path components (e.g., `~/.reatlas`) rejected by Ghidra's `ProjectLocator` across ALL
  paths passed to Ghidra (`proj_dir`, `scripts_dir`, `out_json`, `-import`, `java_home`), both on Windows
  and POSIX:
  * Highest precedence: `REATLAS_GHIDRA_PROJECTS_DIR`.
  * On Windows: converts via 8.3 `GetShortPathNameW` when that eliminates leading dots and batch-unsafe chars;
    otherwise falls back to a dot-free root (`%LOCALAPPDATA%\\ReAtlas\\ghidra`).
  * On POSIX: falls back to `$XDG_CACHE_HOME/reatlas/ghidra` or `~/reatlas_ghidra`.
  * Cleans up any legacy invalid projects once and records a single-shot migration note in `limitations`.
- Safely handles Windows paths containing spaces, non-ASCII characters (`ç`, `ã`, etc.), or `.bat` metacharacters
  via pure-ASCII read-only target staging (`sample_<sha12>.<ext>`).
- Runs native `.java` `GhidraScript` subclasses (`ReAtlasListFunctions.java`, `DecompileTarget.java`) that write
  clean JSON directly to a temporary file path (never parses Ghidra stdout).
- Supports cheap real smoke test (`smoke_test()`) importing a minimal synthetic PE64 in the exact same projects
  root used by `project_dir_for()`.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from reatlas.adapters.base import BaseAdapter
from reatlas.core.schemas import utc_now
from reatlas.core.synthetic_pe import build_synthetic_pe64

_PROJECT_LOCKS_GUARD = threading.Lock()
_PROJECT_LOCKS: dict[str, threading.RLock] = {}

_BATCH_UNSAFE_CHARS = frozenset(" \t!&%^()=;,'`@$~")
_BATCH_UNSAFE_AFTER_SHORT = frozenset(" \t!&%^()=;,'`@$%")
_CLEAN_ASCII_EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,6}$")
_BAT_NOISE_PATTERNS = (
    "press any key to continue",
    "pressione qualquer tecla para continuar",
    "appuyez sur une touche pour continuer",
    "drücken sie eine beliebige taste",
    "presione una tecla para continuar",
)


def _get_sha_lock(sha256: str) -> threading.RLock:
    key = sha256.lower()
    with _PROJECT_LOCKS_GUARD:
        lock = _PROJECT_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROJECT_LOCKS[key] = lock
        return lock


def has_dot_component(path: str | Path) -> bool:
    """Return True if any component of `path` starts with '.' (rejected by Ghidra `ProjectLocator`)."""
    p = Path(path)
    return any(part.startswith(".") for part in p.parts if part not in ("", ".", ".."))


def needs_ascii_batch_staging(path: str | Path) -> bool:
    """Return True if `path` contains spaces, non-ASCII characters, or Windows `.bat` metacharacters."""
    text = str(path)
    for ch in text:
        if ord(ch) >= 128 or ch in _BATCH_UNSAFE_CHARS:
            return True
    return False


def _is_ghidra_unsafe_after_short(path: str | Path) -> bool:
    """Check whether a path (after optional 8.3 conversion, which legitimately contains `~1`) is still unsafe."""
    if has_dot_component(path):
        return True
    text = str(path)
    for ch in text:
        if ord(ch) >= 128 or ch in _BATCH_UNSAFE_AFTER_SHORT:
            return True
    return False


def to_windows_short_path(path: Path) -> Path:
    """Convert an existing path (or deepest existing ancestor + tail) to a Windows 8.3 short path when needed.

    Triggered whenever the path has spaces/Unicode/batch metacharacters OR a leading-dot component
    (such as `~/.reatlas`) that Ghidra's `ProjectLocator` rejects.
    """
    resolved = path.resolve()
    if os.name != "nt":
        return resolved
    if not (needs_ascii_batch_staging(resolved) or has_dot_component(resolved)):
        return resolved

    def _query_short(existing: Path) -> Path:
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            raw_str = str(existing)
            needed = kernel32.GetShortPathNameW(raw_str, None, 0)
            if needed and needed > 0:
                buf = ctypes.create_unicode_buffer(needed + 4)
                written = kernel32.GetShortPathNameW(raw_str, buf, needed + 4)
                if written and written > 0 and buf.value:
                    return Path(buf.value)
        except Exception:
            pass
        return existing

    # Walk up to the deepest existing ancestor so missing child segments still get short parent paths
    tail: list[str] = []
    cur = resolved
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            return resolved
        tail.append(cur.name)
        cur = parent

    short_base = _query_short(cur)
    for part in reversed(tail):
        short_base = short_base / part
    return short_base


def resolve_dotfree_fallback_root(*, is_windows: bool | None = None) -> Path:
    """Return a guaranteed leading-dot-free Ghidra projects fallback directory for Windows or POSIX."""
    win = (os.name == "nt") if is_windows is None else bool(is_windows)
    candidates: list[Path] = []
    if win:
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            candidates.append(Path(local_app) / "ReAtlas" / "ghidra")
        candidates.append(Path.home() / "ReAtlas" / "ghidra")
        candidates.append(Path(tempfile.gettempdir()) / "reatlas_ghidra")
        sys_drive = os.environ.get("SystemDrive", "C:")
        candidates.append(Path(f"{sys_drive}\\Windows\\Temp\\reatlas_ghidra"))
    else:
        xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
        if xdg_cache:
            candidates.append(Path(xdg_cache).expanduser() / "reatlas" / "ghidra")
        candidates.append(Path.home() / "reatlas_ghidra")
        candidates.append(Path(tempfile.gettempdir()) / "reatlas_ghidra")

    for cand in candidates:
        effective = to_windows_short_path(cand) if win and os.name == "nt" else cand
        if not has_dot_component(effective) and (not win or not _is_ghidra_unsafe_after_short(effective)):
            return effective
    return candidates[-1]


def _create_ascii_temp_dir() -> tempfile.TemporaryDirectory[str]:
    """Create a temporary directory guaranteed to resolve to a dot-free, ASCII, batch-safe path."""
    candidates: list[str | None] = [None]
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            la_tmp = Path(local_app) / "ReAtlas" / "tmp"
            try:
                la_tmp.mkdir(parents=True, exist_ok=True)
                candidates.append(str(la_tmp))
            except Exception:
                pass
        sys_drive = os.environ.get("SystemDrive", "C:")
        win_temp = Path(f"{sys_drive}\\Windows\\Temp")
        if win_temp.is_dir():
            candidates.append(str(win_temp))
    else:
        candidates.append("/tmp")

    for base in candidates:
        try:
            td = tempfile.TemporaryDirectory(prefix="reatlas_gh_", dir=base)
            short_td = to_windows_short_path(Path(td.name))
            if not _is_ghidra_unsafe_after_short(short_td):
                return td
            if base is not None and not has_dot_component(short_td):
                return td
            td.cleanup()
        except Exception:
            continue
    return tempfile.TemporaryDirectory(prefix="reatlas_gh_")


def _extract_clean_ghidra_error(stdout: str, stderr: str, returncode: int) -> str:
    """Filter `.bat` `pause` prompts and noisy JVM banners to surface actionable Ghidra headless errors."""
    combined_lines = (stderr or "").splitlines() + (stdout or "").splitlines()
    filtered: list[str] = []
    high_signal: list[str] = []
    for raw_line in combined_lines:
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if any(pat in low for pat in _BAT_NOISE_PATTERNS):
            continue
        filtered.append(line)
        if any(tok in low for tok in ("error", "exception", "abort", "failed", "unable", "locked", "invalid")):
            high_signal.append(line)

    chosen = high_signal[-6:] if high_signal else filtered[-6:]
    detail = " | ".join(chosen) if chosen else f"process exited with code {returncode} without error output"
    return detail[:600]


class GhidraAdapter(BaseAdapter):
    """Headless Ghidra 12.2 adapter with dot-free project paths, SHA-256 persistence, and Windows ASCII/8.3 staging."""

    engine_name = "ghidra"

    @property
    def scripts_dir(self) -> Path:
        return Path(__file__).resolve().parent / "ghidra_scripts"

    @property
    def jdk25_home(self) -> Path | None:
        cap = self.capabilities.get_engine("jdk25")
        if cap and cap.available and cap.path:
            return Path(cap.path)
        ghidra_cap = self.probe()
        java_from_details = (ghidra_cap.details or {}).get("java_home_for_ghidra")
        return Path(java_from_details) if java_from_details else None

    def resolve_projects_root(self) -> tuple[Path, list[str]]:
        """Resolve a Ghidra-safe (dot-free, batch-safe) root directory for persisted projects.

        Precedence:
        1. `REATLAS_GHIDRA_PROJECTS_DIR` env var / `config.ghidra_projects_dir_override`.
        2. `config.cache_dir / "ghidra"` converted via Windows 8.3 if that eliminates leading dots.
        3. Dot-free fallback (`%LOCALAPPDATA%\\ReAtlas\\ghidra` on Windows;
           `$XDG_CACHE_HOME/reatlas/ghidra` or `~/reatlas_ghidra` on POSIX).

        Performs one-time cleanup of invalid legacy dot-path projects and returns any single-shot
        migration limitation messages.
        """
        migration_notes: list[str] = []

        env_raw = os.environ.get("REATLAS_GHIDRA_PROJECTS_DIR", "").strip()
        if env_raw:
            base = Path(env_raw).expanduser()
        elif self.config.ghidra_projects_dir_override is not None:
            base = self.config.ghidra_projects_dir_override.expanduser()
        else:
            base = self.config.cache_dir / "ghidra"

        resolved_base = base.resolve()
        effective = resolved_base
        used_fallback = False

        if has_dot_component(resolved_base) or (os.name == "nt" and needs_ascii_batch_staging(resolved_base)):
            short_base = to_windows_short_path(resolved_base) if os.name == "nt" else resolved_base
            if not has_dot_component(short_base) and (os.name != "nt" or not _is_ghidra_unsafe_after_short(short_base)):
                effective = short_base
            else:
                effective = resolve_dotfree_fallback_root()
                used_fallback = True

        # One-time migration cleanup of any legacy invalid projects under `<cache_dir>/ghidra`
        legacy_root = (self.config.cache_dir / "ghidra").resolve()
        marker_path = effective / "reatlas_migration_done.json"
        try:
            if legacy_root.is_dir() and not marker_path.is_file():
                cleaned_items: list[str] = []
                if used_fallback and legacy_root != effective.resolve():
                    for child in list(legacy_root.iterdir()):
                        try:
                            if child.is_dir():
                                shutil.rmtree(child, ignore_errors=True)
                            else:
                                child.unlink(missing_ok=True)
                            cleaned_items.append(child.name)
                        except OSError:
                            continue
                    if cleaned_items:
                        effective.mkdir(parents=True, exist_ok=True)
                        marker_path.write_text(
                            json.dumps(
                                {
                                    "migrated_at": utc_now().isoformat(),
                                    "legacy_root": str(legacy_root),
                                    "effective_root": str(effective),
                                    "cleaned_count": len(cleaned_items),
                                },
                                indent=2,
                            ),
                            encoding="utf-8",
                        )
                        migration_notes.append(
                            f"Migrated Ghidra projects directory from dot-prefixed path '{legacy_root}' to "
                            f"'{effective}' and removed {len(cleaned_items)} legacy invalid project item(s)."
                        )
                else:
                    # Same logical root (e.g. Windows 8.3 alias): prune any corrupted partial projects once
                    for child in list(legacy_root.iterdir()):
                        if not child.is_dir():
                            continue
                        if child.name.startswith(".") or not (child / "reatlas_project_meta.json").is_file():
                            has_gpr = any(child.glob("*.gpr"))
                            has_rep = any(p.is_dir() for p in child.glob("*.rep"))
                            if not (has_gpr and has_rep):
                                shutil.rmtree(child, ignore_errors=True)
                                cleaned_items.append(child.name)
                    if cleaned_items:
                        effective.mkdir(parents=True, exist_ok=True)
                        marker_path.write_text(
                            json.dumps(
                                {
                                    "migrated_at": utc_now().isoformat(),
                                    "legacy_root": str(legacy_root),
                                    "effective_root": str(effective),
                                    "cleaned_count": len(cleaned_items),
                                },
                                indent=2,
                            ),
                            encoding="utf-8",
                        )
                        migration_notes.append(
                            f"Cleaned {len(cleaned_items)} invalid/partial legacy Ghidra project directory(ies) "
                            f"under '{effective}'."
                        )
        except Exception:
            pass

        return effective, migration_notes

    def project_dir_for(self, sha256: str) -> Path:
        root, _ = self.resolve_projects_root()
        return root / sha256.lower()

    @staticmethod
    def project_name_for(sha256: str) -> str:
        return f"proj_{sha256.lower()[:16]}"

    def _meta_path(self, sha256: str) -> Path:
        return self.project_dir_for(sha256) / "reatlas_project_meta.json"

    def has_persisted_project(self, sha256: str) -> bool:
        proj_dir = self.project_dir_for(sha256)
        proj_name = self.project_name_for(sha256)
        meta_path = self._meta_path(sha256)
        return (
            (proj_dir / f"{proj_name}.gpr").is_file()
            and (proj_dir / f"{proj_name}.rep").is_dir()
            and meta_path.is_file()
        )

    def _read_meta(self, sha256: str) -> dict[str, Any] | None:
        meta_path = self._meta_path(sha256)
        if not meta_path.is_file():
            return None
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _write_meta(
        self,
        sha256: str,
        *,
        program_name: str,
        target_path: Path,
        staged_ascii: bool = False,
    ) -> None:
        proj_dir = self.project_dir_for(sha256)
        proj_dir.mkdir(parents=True, exist_ok=True)
        meta = {
            "sha256": sha256.lower(),
            "project_name": self.project_name_for(sha256),
            "program_name": program_name,
            "source_filename": target_path.name,
            "staged_ascii": staged_ascii,
            "ghidra_version": self.version,
            "updated_at": utc_now().isoformat(),
        }
        self._meta_path(sha256).write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def _cleanup_corrupted_project(self, sha256: str) -> None:
        proj_dir = self.project_dir_for(sha256)
        if proj_dir.exists():
            shutil.rmtree(proj_dir, ignore_errors=True)

    def _clear_stale_locks(self, proj_dir: Path, proj_name: str) -> None:
        for lock_name in (f"{proj_name}.lock", f"{proj_name}.lock~"):
            lock_file = proj_dir / lock_name
            if lock_file.exists():
                lock_file.unlink(missing_ok=True)

    def _prepare_safe_scripts_dir(self, tmp_root: Path) -> Path:
        """Return a dot-free, batch-safe `scripts_dir` (8.3 short path, or staged copy inside `tmp_root`)."""
        safe_scripts = to_windows_short_path(self.scripts_dir)
        if not _is_ghidra_unsafe_after_short(safe_scripts):
            return safe_scripts
        staged_scripts = tmp_root / "scripts"
        staged_scripts.mkdir(parents=True, exist_ok=True)
        for java_file in self.scripts_dir.glob("*.java"):
            shutil.copyfile(java_file, staged_scripts / java_file.name)
        return to_windows_short_path(staged_scripts)

    @staticmethod
    def _stage_target_if_needed(target_path: Path, *, sha256: str, tmp_root: Path) -> tuple[Path, bool]:
        """Copy `target_path` read-only into a dot-free ASCII temporary file whenever path is unsafe for Ghidra."""
        if not needs_ascii_batch_staging(target_path) and not has_dot_component(target_path):
            return target_path, False

        raw_suffix = target_path.suffix
        safe_suffix = raw_suffix.lower() if _CLEAN_ASCII_EXT_RE.match(raw_suffix) else ".bin"
        sha12 = (sha256.strip().lower()[:12] or "target000000")
        staged_name = f"sample_{sha12}{safe_suffix}"
        staged_path = tmp_root / staged_name
        shutil.copyfile(target_path, staged_path)
        try:
            os.chmod(staged_path, stat.S_IREAD)
        except Exception:
            pass
        return to_windows_short_path(staged_path), True

    @staticmethod
    def _remove_tmp_readonly(root: Path) -> None:
        for item in root.rglob("*"):
            try:
                os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
            except Exception:
                pass

    def _prepare_safe_java_home(self) -> tuple[Path, list[str]]:
        java_home = self.jdk25_home
        if java_home is None or not java_home.is_dir():
            raise RuntimeError("JDK 25+ required for Ghidra 12.2 was not found.")
        warnings: list[str] = []
        safe_java = to_windows_short_path(java_home)
        if has_dot_component(safe_java):
            real_java = Path(os.path.realpath(str(java_home)))
            safe_java = to_windows_short_path(real_java)
            if has_dot_component(safe_java):
                warnings.append(
                    f"Ghidra JAVA_HOME ('{safe_java}') contains a dot-prefixed path component; "
                    "consider moving JDK 25 or setting REATLAS_GHIDRA_JAVA_HOME to a dot-free path."
                )
        return safe_java, warnings

    def _invoke_headless(
        self,
        args: list[str | Path],
        *,
        timeout_sec: int = 180,
    ) -> dict[str, Any]:
        safe_java_home, java_warnings = self._prepare_safe_java_home()
        safe_binary = to_windows_short_path(self.binary_path) if self.binary_path else None
        res = self.run(
            args,
            binary=safe_binary,
            timeout_sec=timeout_sec,
            java_home=safe_java_home,
            prepend_path=[safe_java_home / "bin"],
            env_overrides={
                "GHIDRA_HEADLESS_MAXMEM": "2G",
                "JAVA_TOOL_OPTIONS": "-Dfile.encoding=UTF-8 -Dsun.jnu.encoding=UTF-8",
            },
        )
        if res.timed_out:
            raise TimeoutError(f"Ghidra headless timed out after {timeout_sec}s.")
        return {
            "returncode": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "duration_ms": res.duration_ms,
            "warnings": java_warnings,
        }

    def smoke_test(self, *, timeout_sec: int = 60) -> tuple[bool, str | None]:
        """Run a real, cheap smoke test importing a minimal synthetic PE64 in the effective projects root."""
        if not self.is_available:
            cap = self.probe()
            return False, cap.error or "Ghidra headless unavailable."

        root, _ = self.resolve_projects_root()
        smoke_proj_dir: Path | None = None
        try:
            with _create_ascii_temp_dir() as tmp_dir_str:
                tmp_root = to_windows_short_path(Path(tmp_dir_str))
                try:
                    smoke_pe = build_synthetic_pe64(tmp_root / "smoke_pe64.exe")
                    smoke_sha = hashlib.sha256(smoke_pe.read_bytes()).hexdigest()
                    smoke_id = f"smoke_{smoke_sha[:12]}"
                    smoke_proj_dir = root / smoke_id
                    if smoke_proj_dir.exists():
                        shutil.rmtree(smoke_proj_dir, ignore_errors=True)
                    smoke_proj_dir.mkdir(parents=True, exist_ok=True)
                    safe_proj_dir = to_windows_short_path(smoke_proj_dir)
                    if has_dot_component(safe_proj_dir):
                        return False, f"Resolved Ghidra smoke project directory still contains dot component: '{safe_proj_dir}'."

                    out_json = tmp_root / "smoke_out.json"
                    safe_scripts = self._prepare_safe_scripts_dir(tmp_root)
                    args: list[str | Path] = [
                        safe_proj_dir,
                        f"proj_{smoke_id}",
                        "-import",
                        to_windows_short_path(smoke_pe),
                        "-overwrite",
                        "-noanalysis",
                        "-scriptPath",
                        safe_scripts,
                        "-postScript",
                        "ReAtlasListFunctions.java",
                        out_json,
                    ]
                    run_info = self._invoke_headless(args, timeout_sec=timeout_sec)
                    if not out_json.is_file():
                        err = _extract_clean_ghidra_error(
                            run_info["stdout"],
                            run_info["stderr"],
                            run_info["returncode"],
                        )
                        return False, f"Ghidra smoke test failed (rc={run_info['returncode']}): {err}"
                    data = json.loads(out_json.read_text(encoding="utf-8"))
                    if not isinstance(data, dict) or "program_name" not in data:
                        return False, "Ghidra smoke test produced malformed JSON output."
                    return True, None
                finally:
                    self._remove_tmp_readonly(tmp_root)
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"
        finally:
            if smoke_proj_dir is not None and smoke_proj_dir.exists():
                shutil.rmtree(smoke_proj_dir, ignore_errors=True)

    def _run_script(
        self,
        *,
        target_path: Path,
        sha256: str,
        script_name: str,
        extra_script_args: list[str],
        timeout_sec: int = 180,
        analysis_timeout_sec: int = 120,
    ) -> dict[str, Any]:
        """Run a GhidraScript, reusing the persisted SHA-256 project with `-noanalysis` when present."""
        lock = _get_sha_lock(sha256)
        with lock:
            effective_root, migration_notes = self.resolve_projects_root()
            proj_dir = effective_root / sha256.lower()
            proj_name = self.project_name_for(sha256)
            proj_dir.mkdir(parents=True, exist_ok=True)

            # Attempt 1: warm reuse with `-process <program> -noanalysis -readOnly` if project exists
            if self.has_persisted_project(sha256):
                meta = self._read_meta(sha256) or {}
                program_name = str(meta.get("program_name") or target_path.name)
                self._clear_stale_locks(proj_dir, proj_name)
                safe_proj_dir = to_windows_short_path(proj_dir)
                t0 = time.monotonic()
                with _create_ascii_temp_dir() as tmp_dir_str:
                    tmp_root = to_windows_short_path(Path(tmp_dir_str))
                    out_json = tmp_root / "output.json"
                    safe_scripts = self._prepare_safe_scripts_dir(tmp_root)
                    args: list[str | Path] = [
                        safe_proj_dir,
                        proj_name,
                        "-process",
                        program_name,
                        "-noanalysis",
                        "-readOnly",
                        "-scriptPath",
                        safe_scripts,
                        "-postScript",
                        script_name,
                        out_json,
                        *extra_script_args,
                    ]
                    run_info = self._invoke_headless(args, timeout_sec=timeout_sec)
                    all_lims = list(migration_notes) + list(run_info.get("warnings") or [])
                    if out_json.is_file():
                        data = json.loads(out_json.read_text(encoding="utf-8"))
                        return {
                            "data": data,
                            "project_reused": True,
                            "project_dir": str(proj_dir),
                            "program_name": str(data.get("program_name") or program_name),
                            "staged_ascii": bool(meta.get("staged_ascii", False)),
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                            "subprocess_ms": run_info["duration_ms"],
                            "limitations": all_lims,
                        }

            # Always ensure a completely clean project directory before cold `-import`
            self._cleanup_corrupted_project(sha256)
            proj_dir.mkdir(parents=True, exist_ok=True)
            safe_proj_dir = to_windows_short_path(proj_dir)

            # Cold import + analysis once (persists .gpr / .rep on disk for subsequent calls)
            t0 = time.monotonic()
            with _create_ascii_temp_dir() as tmp_dir_str:
                tmp_root = to_windows_short_path(Path(tmp_dir_str))
                try:
                    import_target, was_staged = self._stage_target_if_needed(
                        target_path,
                        sha256=sha256,
                        tmp_root=tmp_root,
                    )
                    out_json = tmp_root / "output.json"
                    safe_scripts = self._prepare_safe_scripts_dir(tmp_root)
                    args = [
                        safe_proj_dir,
                        proj_name,
                        "-import",
                        import_target,
                        "-overwrite",
                        "-analysisTimeoutPerFile",
                        str(max(30, int(analysis_timeout_sec))),
                        "-max-cpu",
                        "4",
                        "-scriptPath",
                        safe_scripts,
                        "-postScript",
                        script_name,
                        out_json,
                        *extra_script_args,
                    ]
                    try:
                        run_info = self._invoke_headless(args, timeout_sec=timeout_sec)
                    except BaseException:
                        self._cleanup_corrupted_project(sha256)
                        raise

                    if not out_json.is_file():
                        self._cleanup_corrupted_project(sha256)
                        clean_err = _extract_clean_ghidra_error(
                            run_info["stdout"],
                            run_info["stderr"],
                            run_info["returncode"],
                        )
                        raise RuntimeError(
                            f"Ghidra headless '{script_name}' failed (rc={run_info['returncode']}): {clean_err}"
                        )
                    data = json.loads(out_json.read_text(encoding="utf-8"))
                    program_name = str(data.get("program_name") or import_target.name)
                    self._write_meta(
                        sha256,
                        program_name=program_name,
                        target_path=target_path,
                        staged_ascii=was_staged,
                    )
                    all_lims = list(migration_notes) + list(run_info.get("warnings") or [])
                    return {
                        "data": data,
                        "project_reused": False,
                        "project_dir": str(proj_dir),
                        "program_name": program_name,
                        "staged_ascii": was_staged,
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                        "subprocess_ms": run_info["duration_ms"],
                        "limitations": all_lims,
                    }
                finally:
                    self._remove_tmp_readonly(tmp_root)

    def list_functions(
        self,
        target_path: Path,
        *,
        sha256: str,
        timeout_sec: int = 180,
    ) -> dict[str, Any]:
        """Run `ReAtlasListFunctions.java` and return parsed functions + project reuse metadata."""
        return self._run_script(
            target_path=target_path,
            sha256=sha256,
            script_name="ReAtlasListFunctions.java",
            extra_script_args=[],
            timeout_sec=timeout_sec,
        )

    def decompile_target(
        self,
        target_path: Path,
        *,
        sha256: str,
        unit_id: str,
        mode: str = "both",
        timeout_sec: int = 180,
        decompile_timeout_sec: int = 45,
    ) -> dict[str, Any]:
        """Run `DecompileTarget.java` for a single function/address, reusing persisted project if warm."""
        clean_unit = (unit_id or "").strip()
        if not clean_unit:
            raise ValueError("unit_id cannot be empty.")
        clean_mode = (mode or "both").strip().lower()
        if clean_mode not in ("both", "decompile", "disasm", "xrefs"):
            clean_mode = "both"

        return self._run_script(
            target_path=target_path,
            sha256=sha256,
            script_name="DecompileTarget.java",
            extra_script_args=[clean_unit, clean_mode, str(max(5, int(decompile_timeout_sec)))],
            timeout_sec=timeout_sec,
        )
