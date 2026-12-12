"""Persistent background job manager for long-running static analyses (e.g. `analyze_capabilities(force=True)`).

Persists job metadata atomically under `<case_dir>/jobs/<job_id>.json`, supports configurable timeouts,
and cancels active jobs cleanly with full process-tree termination (`taskkill /F /T` on Windows).
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from reatlas.core.runner import SafeSubprocessRunner
from reatlas.core.schemas import utc_now
from reatlas.state.case_store import CaseStore, atomic_write_json


class BackgroundJobManager:
    """Thread-safe background subprocess/task runner persisted per Case."""

    def __init__(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self._lock = threading.RLock()
        self._active_procs: dict[str, subprocess.Popen[bytes]] = {}
        self._cancel_events: dict[str, threading.Event] = {}

    def jobs_dir(self, case_id: str) -> Path:
        d = self.case_store.case_dir(case_id) / "jobs"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def job_path(self, case_id: str, job_id: str) -> Path:
        return self.jobs_dir(case_id) / f"{job_id}.json"

    def _write_job(self, record: dict[str, Any]) -> dict[str, Any]:
        record["updated_at"] = utc_now().isoformat()
        atomic_write_json(self.job_path(str(record["case_id"]), str(record["job_id"])), record)
        return record

    def list_jobs(self, case_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        d = self.case_store.case_dir(case_id) / "jobs"
        if not d.is_dir():
            return []
        rows: list[dict[str, Any]] = []
        for jf in sorted(d.glob("job_*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(jf.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    rows.append(data)
            except Exception:
                continue
            if len(rows) >= limit:
                break
        return rows

    def get_job(self, case_id: str, job_id: str) -> dict[str, Any] | None:
        p = self.job_path(case_id, job_id)
        if not p.is_file():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def register_process(self, job_id: str, proc: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._active_procs[job_id] = proc

    def is_cancelled(self, job_id: str) -> bool:
        with self._lock:
            ev = self._cancel_events.get(job_id)
            return bool(ev and ev.is_set())

    def cancel_job(self, case_id: str, job_id: str) -> dict[str, Any]:
        """Cancel a running background job and kill its child process tree."""
        with self._lock:
            ev = self._cancel_events.get(job_id)
            if ev is not None:
                ev.set()
            proc = self._active_procs.pop(job_id, None)
        if proc is not None:
            SafeSubprocessRunner._kill_process_tree(proc)

        rec = self.get_job(case_id, job_id)
        if rec is None:
            raise KeyError(f"Background job '{job_id}' not found in case '{case_id}'.")
        if rec.get("status") in ("running", "queued"):
            rec["status"] = "cancelled"
            rec["stage"] = "cancelled_by_user"
            rec["error"] = "Job cancelled and process tree terminated."
            rec["completed_at"] = utc_now().isoformat()
            self._write_job(rec)
        return rec

    def start_subprocess_job(
        self,
        *,
        case_id: str,
        tool_name: str,
        command: list[str | Path],
        timeout_sec: int,
        on_success: Callable[[str, str, int], str],
        env_overrides: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Spawn a background subprocess job persisted under `<case_dir>/jobs/<job_id>.json`.

        `on_success(stdout, stderr, duration_ms)` parses the output, persists `Evidence`, and returns `evidence_id`.
        """
        job_id = f"job_{uuid.uuid4().hex[:10]}"
        now_iso = utc_now().isoformat()
        argv = [str(x) for x in command]
        cancel_ev = threading.Event()
        with self._lock:
            self._cancel_events[job_id] = cancel_ev

        record: dict[str, Any] = {
            "job_id": job_id,
            "case_id": case_id,
            "tool_name": tool_name,
            "status": "running",
            "progress_pct": 10,
            "stage": "starting_engine",
            "timeout_sec": max(10, int(timeout_sec)),
            "started_at": now_iso,
            "updated_at": now_iso,
            "completed_at": None,
            "evidence_id": None,
            "error": None,
            "pid": None,
        }
        self._write_job(record)

        def _worker() -> None:
            t0 = time.monotonic()
            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            env["NO_COLOR"] = "1"
            if env_overrides:
                env.update({str(k): str(v) for k, v in env_overrides.items()})

            proc: subprocess.Popen[bytes] | None = None
            try:
                proc = subprocess.Popen(
                    argv,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                )
                self.register_process(job_id, proc)
                record["pid"] = proc.pid
                record["progress_pct"] = 25
                record["stage"] = "analyzing"
                self._write_job(record)

                deadline = t0 + max(10, int(timeout_sec))
                while proc.poll() is None:
                    if cancel_ev.is_set():
                        SafeSubprocessRunner._kill_process_tree(proc)
                        record["status"] = "cancelled"
                        record["stage"] = "cancelled_by_user"
                        record["error"] = "Job cancelled and process tree terminated."
                        record["completed_at"] = utc_now().isoformat()
                        self._write_job(record)
                        return
                    if time.monotonic() > deadline:
                        SafeSubprocessRunner._kill_process_tree(proc)
                        record["status"] = "timed_out"
                        record["stage"] = "timed_out"
                        record["error"] = f"{tool_name} background job timed out after {timeout_sec}s."
                        record["completed_at"] = utc_now().isoformat()
                        self._write_job(record)
                        return
                    elapsed_frac = min(0.85, (time.monotonic() - t0) / max(1.0, float(timeout_sec)))
                    new_pct = max(int(record["progress_pct"]), int(25 + elapsed_frac * 65))
                    if new_pct != record["progress_pct"]:
                        record["progress_pct"] = new_pct
                        self._write_job(record)
                    time.sleep(0.25)

                out_b, err_b = proc.communicate(timeout=5)
                if cancel_ev.is_set():
                    record["status"] = "cancelled"
                    record["completed_at"] = utc_now().isoformat()
                    self._write_job(record)
                    return

                dur_ms = int((time.monotonic() - t0) * 1000)
                stdout = (out_b or b"").decode("utf-8", errors="replace")
                stderr = (err_b or b"").decode("utf-8", errors="replace")
                if int(proc.returncode or 0) != 0 or not stdout.strip():
                    record["status"] = "failed"
                    record["stage"] = "engine_error"
                    record["error"] = (stderr.strip() or f"exit={proc.returncode}")[:400]
                    record["completed_at"] = utc_now().isoformat()
                    self._write_job(record)
                    return

                record["progress_pct"] = 92
                record["stage"] = "persisting_evidence"
                self._write_job(record)

                ev_id = on_success(stdout, stderr, dur_ms)
                record["status"] = "completed"
                record["progress_pct"] = 100
                record["stage"] = "completed"
                record["evidence_id"] = ev_id
                record["duration_ms"] = dur_ms
                record["completed_at"] = utc_now().isoformat()
                self._write_job(record)
            except Exception as exc:
                if proc is not None and proc.poll() is None:
                    SafeSubprocessRunner._kill_process_tree(proc)
                record["status"] = "failed"
                record["stage"] = "exception"
                record["error"] = f"{type(exc).__name__}: {exc}"[:400]
                record["completed_at"] = utc_now().isoformat()
                self._write_job(record)
            finally:
                with self._lock:
                    self._active_procs.pop(job_id, None)
                    self._cancel_events.pop(job_id, None)

        thread = threading.Thread(target=_worker, name=f"reatlas-{job_id}", daemon=True)
        thread.start()
        return dict(record)
