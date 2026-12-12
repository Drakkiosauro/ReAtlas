"""Safe subprocess execution tailored for Windows and cross-platform RE engines.

Enforces all 5 universal Windows subprocess rules documented in `docs/ENGINE_OUTPUTS.md`:
1. Always pass `stdin=subprocess.DEVNULL` (prevents Ghidra `launch.bat` `pause` hangs).
2. Never merge `stderr` into `stdout` (`capture_output=True` separately).
3. Pass explicit command lists (`shell=False`) with exact `.exe`/`.bat`/`.cmd` paths.
4. Always decode UTF-8 with `errors="replace"` and set `PYTHONIOENCODING=utf-8`.
5. Inject isolated `JAVA_HOME` + prepended `PATH` only into child process env when requested.
"""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence


@dataclass(slots=True)
class SubprocessResult:
    """Structured result of a safe subprocess invocation."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    truncated_stdout: bool = False
    truncated_stderr: bool = False


class SafeSubprocessRunner:
    """Isolated, timeout-bounded, non-interactive subprocess runner."""

    def __init__(
        self,
        *,
        default_timeout_sec: int = 120,
        max_output_bytes: int = 32 * 1024 * 1024,
    ) -> None:
        self.default_timeout_sec = max(1, default_timeout_sec)
        self.max_output_bytes = max(4096, max_output_bytes)

    def run(
        self,
        command: Sequence[str | Path],
        *,
        timeout_sec: int | None = None,
        cwd: Path | None = None,
        env_overrides: Mapping[str, str] | None = None,
        java_home: Path | None = None,
        prepend_path: Sequence[Path] | None = None,
    ) -> SubprocessResult:
        """Run an external tool safely with strict stdout/stderr separation and DEVNULL stdin."""
        argv = [str(part) for part in command]
        if not argv:
            raise ValueError("Command cannot be empty.")

        timeout = self.default_timeout_sec if timeout_sec is None else max(1, int(timeout_sec))
        env = self._build_env(
            env_overrides=env_overrides,
            java_home=java_home,
            prepend_path=prepend_path,
        )

        t0 = time.monotonic()
        proc = subprocess.Popen(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
        )
        try:
            out_bytes, err_bytes = proc.communicate(timeout=timeout)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            stdout, trunc_out = self._decode_capped(out_bytes)
            stderr, trunc_err = self._decode_capped(err_bytes)
            return SubprocessResult(
                command=argv,
                returncode=int(proc.returncode or 0),
                stdout=stdout,
                stderr=stderr,
                duration_ms=elapsed_ms,
                timed_out=False,
                truncated_stdout=trunc_out,
                truncated_stderr=trunc_err,
            )
        except subprocess.TimeoutExpired:
            self._kill_process_tree(proc)
            try:
                out_bytes, err_bytes = proc.communicate(timeout=3)
            except Exception:
                out_bytes, err_bytes = b"", b""
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            stdout, trunc_out = self._decode_capped(out_bytes)
            stderr, trunc_err = self._decode_capped(err_bytes)
            return SubprocessResult(
                command=argv,
                returncode=-1,
                stdout=stdout,
                stderr=stderr or f"Subprocess timed out after {timeout}s.",
                duration_ms=elapsed_ms,
                timed_out=True,
                truncated_stdout=trunc_out,
                truncated_stderr=trunc_err,
            )

    @staticmethod
    def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
        """Terminate process and any child processes (critical for `.bat` -> `java.exe` on Windows)."""
        pid = getattr(proc, "pid", None)
        if os.name == "nt" and pid:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5,
                )
            except Exception:
                pass
        try:
            proc.kill()
        except Exception:
            pass

    def _build_env(
        self,
        *,
        env_overrides: Mapping[str, str] | None,
        java_home: Path | None,
        prepend_path: Sequence[Path] | None,
    ) -> dict[str, str]:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["NO_COLOR"] = "1"

        path_prefixes: list[str] = []
        if java_home is not None:
            java_home_str = str(java_home)
            env["JAVA_HOME"] = java_home_str
            # Rule from ENGINE_OUTPUTS.md §5: Ghidra launch.bat checks PATH before JAVA_HOME
            path_prefixes.append(str(java_home / "bin"))

        if prepend_path:
            for item in prepend_path:
                path_prefixes.append(str(item))

        if path_prefixes:
            existing_path = env.get("PATH", "")
            env["PATH"] = os.pathsep.join(path_prefixes) + (os.pathsep + existing_path if existing_path else "")

        if env_overrides:
            for k, v in env_overrides.items():
                env[str(k)] = str(v)

        return env

    def _decode_capped(self, raw: bytes | None) -> tuple[str, bool]:
        if not raw:
            return "", False
        truncated = len(raw) > self.max_output_bytes
        view = raw[: self.max_output_bytes] if truncated else raw
        return view.decode("utf-8", errors="replace"), truncated
