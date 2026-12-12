"""Local-first hash reputation lookup (`reputation_lookup`) with strictly opt-in online hash-only queries.

Privacy & Safety Invariants:
- Local sources always run first on Windows: read-only Windows Defender threat history (`Get-MpThreatDetection`
  + `Get-MpThreat`) and read-only Authenticode/Windows system catalog trust check.
- NEVER uploads any file, file path, username, or hostname to any external service.
- Online lookups (MalwareBazaar, VirusTotal) send ONLY the lowercase SHA-256 hex digest and ONLY when
  the user explicitly configures `REATLAS_MB_API_KEY` / `REATLAS_VT_API_KEY` (OFF by default).
- Disabled/unconfigured online sources are transparently reported in `limitations`.
- Caches results per SHA-256 with configurable TTL (`health_cache_ttl_sec`).
- Produces a ready-to-record epistemic `observation` template anchored to the saved `evidence_id`.
"""

from __future__ import annotations

import json
import os
import platform
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from reatlas.core.lief_io import lief_parse_pe_quiet
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.defender import query_defender_detections
from reatlas.core.runner import SafeSubprocessRunner
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    build_facet_index,
    utc_now,
)
from reatlas.core.security import compute_hashes
from reatlas.state.case_store import CaseStore, atomic_write_json
from reatlas.state.evidence_store import EvidenceStore

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _query_authenticode_catalog_local(target_path: str | None) -> dict[str, Any]:
    """Strictly read-only Authenticode + Windows System Catalog trust check (never executes target)."""
    if not target_path or not Path(target_path).is_file():
        return {"checked": False, "status": "no_local_file"}

    p = Path(target_path)
    result: dict[str, Any] = {
        "checked": True,
        "embedded_pkcs7": False,
        "catalog_or_authenticode_status": "Unknown",
        "signer_subject": None,
        "is_os_binary": False,
    }

    try:
        import lief  # type: ignore[import-untyped]

        lief.logging.disable()
        pe = lief_parse_pe_quiet(p)
        if pe is not None:
            cert_dir = pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)
            result["embedded_pkcs7"] = bool(cert_dir and cert_dir.size > 0) or bool(getattr(pe, "signatures", None))
    except Exception:
        pass

    if platform.system().lower() == "windows":
        # Safe read-only PowerShell `Get-AuthenticodeSignature -LiteralPath $env:REATLAS_SIG_TARGET`
        runner = SafeSubprocessRunner(default_timeout_sec=8)
        ps_cmd = (
            "$ErrorActionPreference='SilentlyContinue'; "
            "$s = Get-AuthenticodeSignature -LiteralPath $env:REATLAS_SIG_TARGET; "
            "if ($s) { [PSCustomObject]@{ "
            "Status=[string]$s.Status; "
            "StatusMessage=[string]$s.StatusMessage; "
            "IsOSBinary=[bool]$s.IsOSBinary; "
            "Subject=if($s.SignerCertificate){[string]$s.SignerCertificate.Subject}else{$null}; "
            "Issuer=if($s.SignerCertificate){[string]$s.SignerCertificate.Issuer}else{$null}; "
            "Thumbprint=if($s.SignerCertificate){[string]$s.SignerCertificate.Thumbprint}else{$null} "
            "} | ConvertTo-Json -Compress }"
        )
        res = runner.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            timeout_sec=8,
            env_overrides={"REATLAS_SIG_TARGET": str(p)},
        )
        if not res.timed_out and res.stdout.strip():
            try:
                parsed = json.loads(res.stdout.strip())
                if isinstance(parsed, dict):
                    result["catalog_or_authenticode_status"] = str(parsed.get("Status") or "Unknown")
                    result["status_message"] = str(parsed.get("StatusMessage") or "")[:240]
                    result["is_os_binary"] = bool(parsed.get("IsOSBinary"))
                    result["signer_subject"] = parsed.get("Subject")
                    result["signer_issuer"] = parsed.get("Issuer")
                    result["thumbprint"] = parsed.get("Thumbprint")
            except Exception:
                pass
    return result


def _query_malwarebazaar_hash(sha256: str, api_key: str, *, timeout_sec: int = 10) -> dict[str, Any]:
    """Strictly hash-only MalwareBazaar lookup (never transmits file, path, username, or hostname)."""
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("ascii")
    req = urllib.request.Request(
        "https://mb-api.abuse.ch/api/v1/",
        data=body,
        headers={
            "Auth-Key": api_key,
            "User-Agent": "ReAtlas-Defensive-RE/1.0",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    qstatus = str(payload.get("query_status") or "")
    if qstatus != "ok":
        return {"source": "malwarebazaar", "queried": True, "found": False, "query_status": qstatus}
    rows = payload.get("data") or []
    top = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}
    return {
        "source": "malwarebazaar",
        "queried": True,
        "found": True,
        "signature": top.get("signature"),
        "family": top.get("signature"),
        "tags": list(top.get("tags") or [])[:20],
        "first_seen": top.get("first_seen"),
        "last_seen": top.get("last_seen"),
        "delivery_method": top.get("delivery_method"),
        "file_type": top.get("file_type"),
    }


def _query_virustotal_hash(sha256: str, api_key: str, *, timeout_sec: int = 10) -> dict[str, Any]:
    """Strictly hash-only VirusTotal v3 lookup (GET /files/<sha256>, zero uploads)."""
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    req = urllib.request.Request(
        url,
        headers={
            "x-apikey": api_key,
            "User-Agent": "ReAtlas-Defensive-RE/1.0",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"source": "virustotal", "queried": True, "found": False, "http_status": 404}
        raise

    attrs = ((payload.get("data") or {}).get("attributes") or {}) if isinstance(payload, dict) else {}
    stats = dict(attrs.get("last_analysis_stats") or {})
    pop = dict(attrs.get("popular_threat_classification") or {})
    return {
        "source": "virustotal",
        "queried": True,
        "found": True,
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "undetected": int(stats.get("undetected") or 0),
        "harmless": int(stats.get("harmless") or 0),
        "family": pop.get("suggested_threat_label"),
        "tags": list(attrs.get("tags") or [])[:20],
        "first_submission_date": attrs.get("first_submission_date"),
        "meaningful_name": attrs.get("meaningful_name"),
    }


class ReputationLookupAnalyzer:
    """Local-first hash reputation lookup with TTL cache and opt-in online hash-only providers."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.config = config or get_config()

    @property
    def cache_path(self) -> Path:
        return self.config.cache_dir / "reputation_cache.json"

    def _read_cache(self, sha256: str) -> dict[str, Any] | None:
        if not self.cache_path.is_file():
            return None
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            entry = data.get(sha256) if isinstance(data, dict) else None
            if not isinstance(entry, dict):
                return None
            ttl = max(60, int(self.config.health_cache_ttl_sec))
            if (time.time() - float(entry.get("cached_at", 0.0))) > ttl:
                return None
            return entry
        except Exception:
            return None

    def _write_cache(self, sha256: str, payload: dict[str, Any]) -> None:
        try:
            data: dict[str, Any] = {}
            if self.cache_path.is_file():
                raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    data = raw
            data[sha256] = {**payload, "cached_at": time.time()}
            # Cap cache entries at 500
            if len(data) > 500:
                oldest = sorted(data.items(), key=lambda kv: float((kv[1] or {}).get("cached_at", 0.0)))[: len(data) - 500]
                for k, _ in oldest:
                    data.pop(k, None)
            atomic_write_json(self.cache_path, data)
        except Exception:
            pass

    def lookup(
        self,
        *,
        case: Case | None = None,
        target_path: str | None = None,
        sha256: str | None = None,
        online: bool = True,
        refresh: bool = False,
    ) -> Evidence:
        """Query local Defender + Authenticode/Catalog and optional opt-in hash-only online reputation sources."""
        t0 = time.monotonic()

        eff_path: str | None = target_path
        eff_filename: str | None = None
        eff_sha256: str | None = (sha256 or "").strip().lower() or None

        if case is not None:
            eff_sha256 = eff_sha256 or case.target.sha256.lower()
            eff_path = eff_path or case.target.path
            eff_filename = case.target.filename
        elif eff_path:
            p = Path(eff_path).expanduser().resolve()
            if not p.is_file():
                raise FileNotFoundError(f"Target file not found for reputation_lookup: '{eff_path}'.")
            eff_filename = p.name
            eff_sha256 = eff_sha256 or str(compute_hashes(p)["sha256"]).lower()

        if not eff_sha256 or not _SHA256_RE.match(eff_sha256):
            raise ValueError(
                "reputation_lookup requires a valid 64-hex 'sha256', an existing 'case_id', or a readable 'target_path'."
            )

        mb_key = (os.environ.get("REATLAS_MB_API_KEY") or self.config.mb_api_key or "").strip()
        vt_key = (os.environ.get("REATLAS_VT_API_KEY") or self.config.vt_api_key or "").strip()
        cache_scope = f"{eff_sha256}:on={int(bool(online))}:mb={int(bool(mb_key))}:vt={int(bool(vt_key))}"

        cached_entry = None if refresh else self._read_cache(cache_scope)
        from_cache = cached_entry is not None

        limitations: list[str] = []
        sources: list[dict[str, Any]] = []
        families: list[str] = []
        tags: list[str] = []
        first_seen: str | None = None

        if cached_entry is not None:
            sources = list(cached_entry.get("sources") or [])
            families = list(cached_entry.get("families") or [])
            tags = list(cached_entry.get("tags") or [])
            first_seen = cached_entry.get("first_seen")
            limitations = list(cached_entry.get("limitations") or [])
        else:
            # 1. Local Windows Defender history (always active on Windows, strictly read-only)
            def_res = query_defender_detections(target_path=eff_path, filename=eff_filename, timeout_sec=6)
            def_dets = list(def_res.get("detections") or [])
            sources.append(
                {
                    "source": "windows_defender_local",
                    "kind": "local",
                    "available": bool(def_res.get("available")),
                    "matched": bool(def_dets),
                    "detections_count": len(def_dets),
                    "detections": def_dets[:10],
                    "error": def_res.get("error"),
                }
            )
            for det in def_dets:
                tname = str(det.get("threat_name") or "").strip()
                if tname and tname not in families:
                    families.append(tname)
                if not first_seen and det.get("initial_detection_time"):
                    first_seen = str(det["initial_detection_time"])
            if not def_res.get("available") and def_res.get("error"):
                limitations.append(f"Local Windows Defender telemetry unavailable: {def_res['error']}")

            # 2. Local Authenticode / Windows System Catalog trust check (always active if local file exists)
            auth_res = _query_authenticode_catalog_local(eff_path)
            sources.append(
                {
                    "source": "authenticode_catalog_local",
                    "kind": "local",
                    "available": bool(auth_res.get("checked")),
                    "matched": str(auth_res.get("catalog_or_authenticode_status") or "").lower() == "valid",
                    **auth_res,
                }
            )

            # 3. Opt-in online hash-only MalwareBazaar
            if online and mb_key:
                try:
                    mb_res = _query_malwarebazaar_hash(eff_sha256, mb_key)
                    sources.append({"kind": "online_hash_only", **mb_res})
                    if mb_res.get("found"):
                        if mb_res.get("family") and str(mb_res["family"]) not in families:
                            families.append(str(mb_res["family"]))
                        for tg in mb_res.get("tags") or []:
                            if str(tg) not in tags:
                                tags.append(str(tg))
                        if not first_seen and mb_res.get("first_seen"):
                            first_seen = str(mb_res["first_seen"])
                except Exception as exc:
                    limitations.append(f"MalwareBazaar hash lookup failed: {type(exc).__name__}: {exc}")
                    sources.append(
                        {"source": "malwarebazaar", "kind": "online_hash_only", "queried": True, "found": False, "error": str(exc)[:200]}
                    )
            else:
                reason = (
                    "disabled by `online=False`"
                    if not online
                    else "opt-in API key `REATLAS_MB_API_KEY` not configured (offline by default)"
                )
                limitations.append(f"MalwareBazaar skipped: {reason}.")
                sources.append({"source": "malwarebazaar", "kind": "online_hash_only", "queried": False, "skipped_reason": reason})

            # 4. Opt-in online hash-only VirusTotal
            if online and vt_key:
                try:
                    vt_res = _query_virustotal_hash(eff_sha256, vt_key)
                    sources.append({"kind": "online_hash_only", **vt_res})
                    if vt_res.get("found"):
                        if vt_res.get("family") and str(vt_res["family"]) not in families:
                            families.append(str(vt_res["family"]))
                        for tg in vt_res.get("tags") or []:
                            if str(tg) not in tags:
                                tags.append(str(tg))
                        if not first_seen and vt_res.get("first_submission_date"):
                            first_seen = str(vt_res["first_submission_date"])
                except Exception as exc:
                    limitations.append(f"VirusTotal hash lookup failed: {type(exc).__name__}: {exc}")
                    sources.append(
                        {"source": "virustotal", "kind": "online_hash_only", "queried": True, "found": False, "error": str(exc)[:200]}
                    )
            else:
                reason = (
                    "disabled by `online=False`"
                    if not online
                    else "opt-in API key `REATLAS_VT_API_KEY` not configured (offline by default)"
                )
                limitations.append(f"VirusTotal skipped: {reason}.")
                sources.append({"source": "virustotal", "kind": "online_hash_only", "queried": False, "skipped_reason": reason})

            self._write_cache(
                cache_scope,
                {
                    "sources": sources,
                    "families": families,
                    "tags": tags,
                    "first_seen": first_seen,
                    "limitations": limitations,
                },
            )

        # Compute consolidated detections count
        defender_hits = next((s.get("detections_count", 0) for s in sources if s.get("source") == "windows_defender_local"), 0)
        mb_found = any(s.get("source") == "malwarebazaar" and s.get("found") for s in sources)
        vt_mal = next((int(s.get("malicious", 0)) for s in sources if s.get("source") == "virustotal" and s.get("found")), 0)
        auth_src = next((s for s in sources if s.get("source") == "authenticode_catalog_local"), {})
        auth_status = str(auth_src.get("catalog_or_authenticode_status") or "Unknown")

        has_threat_hit = bool(defender_hits > 0 or mb_found or vt_mal > 0)
        if has_threat_hit:
            verdict = "KNOWN_THREAT_HIT"
            obs_severity = "high"
            obs_title = f"Reputation hit for SHA-256 {eff_sha256[:12]} ({', '.join(families[:3]) or 'malware'})"
        elif auth_status.lower() == "valid" and auth_src.get("is_os_binary"):
            verdict = "TRUSTED_OS_SIGNED"
            obs_severity = "info"
            obs_title = f"Verified Windows OS/Authenticode signature for {eff_filename or eff_sha256[:12]}"
        else:
            verdict = "NO_REPUTATION_HIT"
            obs_severity = "info"
            obs_title = f"Local reputation check recorded no detections for {eff_sha256[:12]}"

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id("reputation_lookup", eff_sha256, seed="rep")
        obs_detail = (
            f"Hash-only / local reputation lookup for SHA-256 {eff_sha256}: verdict={verdict}, "
            f"defender_hits={defender_hits}, malwarebazaar_found={mb_found}, vt_malicious={vt_mal}, "
            f"authenticode_status={auth_status}, families={families[:5]}, tags={tags[:8]}."
        )
        suggested_observation = {
            "epistemic_kind": "observation",
            "category": "reputation",
            "title": obs_title,
            "detail": obs_detail,
            "severity": obs_severity,
            "confidence": 0.9 if has_threat_hit else 0.75,
            "evidence_ids": [ev_id],
        }

        facets = {"sources": sources, "families": families, "tags": tags}
        summary = {
            "sha256": eff_sha256,
            "verdict": verdict,
            "cached": from_cache,
            "defender_hits": defender_hits,
            "authenticode_status": auth_status,
            "is_os_binary": bool(auth_src.get("is_os_binary")),
            "signer_subject": auth_src.get("signer_subject"),
            "online_queried": [s["source"] for s in sources if s.get("kind") == "online_hash_only" and s.get("queried")],
            "families": families[:10],
            "tags": tags[:15],
            "first_submission": first_seen,
            "suggested_observation": suggested_observation,
            "checked_at": utc_now().isoformat(),
        }

        eff_case_id = case.case_id if case is not None else "standalone"
        ev = Evidence(
            evidence_id=ev_id,
            case_id=eff_case_id,
            target_sha256=eff_sha256,
            completeness=CompletenessStatus.COMPLETE if (mb_key or vt_key) else CompletenessStatus.PARTIAL,
            provenance=Provenance(
                tool_name="reputation_lookup",
                engine="reatlas_reputation_local_first",
                fallback_used=False,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        if case is not None:
            return self.evidence_store.save_evidence(ev)
        return self.evidence_store.save_standalone_evidence(ev)
