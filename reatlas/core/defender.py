"""Strictly read-only Windows Defender threat-history query helper (for A7 TARGET_VANISHED & C3 reputation_lookup).

Safety invariants:
- Strictly read-only: ONLY queries `Get-MpThreatDetection` and `Get-MpThreat`.
- NEVER restores quarantined files, NEVER modifies Defender exclusions, and NEVER executes target artifacts.
- Never interpolates untrusted file paths into PowerShell commands (all path/filename filtering runs in Python).
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from reatlas.core.runner import SafeSubprocessRunner

_DEFENDER_PS_QUERY = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$th=@{};"
    "foreach($t in (Get-MpThreat)){if($t.ThreatID){$th[[string]$t.ThreatID]=[string]$t.ThreatName}};"
    "$rows=@(foreach($d in (Get-MpThreatDetection)){"
    "$tid=[string]$d.ThreatID;"
    "$tn=if($th.ContainsKey($tid)){$th[$tid]}else{''};"
    "$idt=if($d.InitialDetectionTime){$d.InitialDetectionTime.ToUniversalTime().ToString('o')}else{$null};"
    "$ldt=if($d.LastThreatStatusChangeTime){$d.LastThreatStatusChangeTime.ToUniversalTime().ToString('o')}else{$null};"
    "[PSCustomObject]@{"
    "ThreatID=$tid;"
    "ThreatName=$tn;"
    "InitialDetectionTime=$idt;"
    "LastThreatStatusChangeTime=$ldt;"
    "ProcessName=[string]$d.ProcessName;"
    "ActionSuccess=$d.ActionSuccess;"
    "Resources=@($d.Resources)"
    "}"
    "});"
    "if($rows.Count -eq 0){'[]'}else{$rows|ConvertTo-Json -Depth 4 -Compress}"
)


def _normalize_win_resource(resource: str) -> str:
    """Strip Defender resource prefixes like `file:_` or `containerfile:_` and normalize slashes/case."""
    s = (resource or "").strip()
    for prefix in ("file:_", "containerfile:_", "file:", "containerfile:", "process:_"):
        if s.lower().startswith(prefix):
            s = s[len(prefix) :]
            break
    # Remove trailing inner archive member suffix (`->...`)
    if "->" in s:
        s = s.split("->", 1)[0]
    return s.replace("/", "\\").strip().lower()


def query_defender_detections(
    *,
    target_path: str | Path | None = None,
    filename: str | None = None,
    timeout_sec: int = 6,
) -> dict[str, Any]:
    """Query Windows Defender threat history read-only and filter entries matching `target_path` or `filename`."""
    if os.name != "nt":
        return {
            "available": False,
            "source": "windows_defender",
            "detections": [],
            "note": "Windows Defender query skipped on non-Windows platform.",
        }

    pwsh = shutil.which("powershell.exe") or shutil.which("powershell")
    if not pwsh:
        return {
            "available": False,
            "source": "windows_defender",
            "detections": [],
            "note": "powershell.exe not available for read-only Defender history query.",
        }

    runner = SafeSubprocessRunner(default_timeout_sec=max(2, int(timeout_sec)))
    try:
        res = runner.run(
            [pwsh, "-NoProfile", "-NonInteractive", "-Command", _DEFENDER_PS_QUERY],
            timeout_sec=max(2, int(timeout_sec)),
        )
    except Exception as exc:
        return {
            "available": False,
            "source": "windows_defender",
            "detections": [],
            "note": f"Defender query error: {exc}",
        }

    if res.timed_out:
        return {
            "available": False,
            "source": "windows_defender",
            "detections": [],
            "note": f"Read-only Defender query timed out after {timeout_sec}s.",
        }

    raw_out = (res.stdout or "").strip()
    if res.returncode != 0 or not raw_out:
        return {
            "available": False,
            "source": "windows_defender",
            "detections": [],
            "note": (res.stderr.strip()[:200] or "Windows Defender telemetry unavailable or restricted."),
        }

    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError:
        return {
            "available": False,
            "source": "windows_defender",
            "detections": [],
            "note": "Could not parse Windows Defender JSON output.",
        }

    rows = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])

    norm_target = str(target_path).replace("/", "\\").strip().lower() if target_path else ""
    norm_name = (filename or (Path(target_path).name if target_path else "")).strip().lower()

    matched: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        resources_raw = row.get("Resources") or []
        if isinstance(resources_raw, str):
            resources_list = [resources_raw]
        elif isinstance(resources_raw, list):
            resources_list = [str(r) for r in resources_raw if r]
        else:
            resources_list = []

        hit_exact = False
        hit_name = False
        for res_str in resources_list:
            norm_res = _normalize_win_resource(res_str)
            if norm_target and (norm_res == norm_target or norm_target in norm_res):
                hit_exact = True
                break
            if norm_name and len(norm_name) >= 4 and (norm_res.endswith("\\" + norm_name) or norm_res == norm_name):
                hit_name = True

        if (not norm_target and not norm_name) or hit_exact or hit_name:
            matched.append(
                {
                    "threat_id": str(row.get("ThreatID") or ""),
                    "threat_name": str(row.get("ThreatName") or "") or None,
                    "initial_detection_time": row.get("InitialDetectionTime"),
                    "last_status_change_time": row.get("LastThreatStatusChangeTime"),
                    "process_name": str(row.get("ProcessName") or "") or None,
                    "action_success": row.get("ActionSuccess"),
                    "resources": resources_list[:10],
                    "match_basis": "exact_path" if hit_exact else ("filename" if hit_name else "unfiltered"),
                }
            )

    # Prefer exact path matches and most recent detections first
    matched.sort(
        key=lambda d: (
            0 if d.get("match_basis") == "exact_path" else 1,
            str(d.get("initial_detection_time") or ""),
        ),
        reverse=False,
    )
    # Sort within same match_basis newest first
    exact_matches = sorted(
        [m for m in matched if m["match_basis"] == "exact_path"],
        key=lambda d: str(d.get("initial_detection_time") or ""),
        reverse=True,
    )
    other_matches = sorted(
        [m for m in matched if m["match_basis"] != "exact_path"],
        key=lambda d: str(d.get("initial_detection_time") or ""),
        reverse=True,
    )
    ordered = exact_matches + other_matches

    return {
        "available": True,
        "source": "windows_defender",
        "total_history_scanned": len(rows),
        "detections": ordered[:20],
        "note": None,
    }
