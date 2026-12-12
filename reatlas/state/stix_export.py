"""STIX 2.1 Bundle exporter for ReAtlas Cases (IOCs, MITRE ATT&CK techniques, File SCO, and Analysis SDO).

Produces deterministic, schema-conformant STIX 2.1 JSON (`spec_version="2.1"`) strictly from
retained Case evidence and findings without uploading any data externally.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from reatlas import __version__
from reatlas.core.schemas import Case, Evidence, Finding

_REATLAS_NAMESPACE = uuid.UUID("a3f41a2b-77e1-4c28-9f1d-0e5e9a3d1012")


def _det_stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_REATLAS_NAMESPACE, f'{stix_type}:{seed}')}"


def _stix_ts(dt: datetime | None = None) -> str:
    val = dt or datetime.now(timezone.utc)
    if val.tzinfo is None:
        val = val.replace(tzinfo=timezone.utc)
    return val.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _escape_stix_pattern_val(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _ioc_to_stix_pattern(ioc_type: str, value: str) -> tuple[str | None, str]:
    esc = _escape_stix_pattern_val(value)
    t = ioc_type.lower()
    if t in ("url", "discord_webhook", "pastebin_raw", "github_raw"):
        return f"[url:value = '{esc}']", "malicious-activity"
    if t in ("domain", "tunnel_domain"):
        return f"[domain-name:value = '{esc}']", "malicious-activity"
    if t == "ipv4":
        return f"[ipv4-addr:value = '{esc}']", "malicious-activity"
    if t == "email":
        return f"[email-addr:value = '{esc}']", "malicious-activity"
    if t == "registry_key":
        return f"[windows-registry-key:key = '{esc}']", "malicious-activity"
    if t in ("file_path", "browser_credential_path", "discord_token_path"):
        return f"[file:name = '{esc}']", "anomalous-activity"
    if t == "crypto_wallet":
        return f"[artifact:payload_bin = '{esc}']", "malicious-activity"
    if t in ("telegram_bot_token", "telegram_chat_id", "command"):
        return f"[process:command_line = '{esc}']", "anomalous-activity"
    return None, "anomalous-activity"


def build_stix_bundle(
    case: Case,
    findings: list[Finding],
    evidences: list[Evidence],
) -> dict[str, Any]:
    """Build a complete STIX 2.1 Bundle JSON dictionary from a ReAtlas Case, Findings, and Evidences."""
    now_str = _stix_ts()
    created_str = _stix_ts(case.created_at)
    objects: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add(obj: dict[str, Any]) -> None:
        oid = str(obj["id"])
        if oid not in seen_ids:
            seen_ids.add(oid)
            objects.append(obj)

    # 1. Identity SDO (ReAtlas)
    identity_id = _det_stix_id("identity", "reatlas-defensive-analyzer")
    _add(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": created_str,
            "modified": now_str,
            "name": f"ReAtlas Defensive Reverse Engineering ({__version__})",
            "identity_class": "system",
        }
    )

    # 2. File SCO for target artifact
    file_id = _det_stix_id("file", case.target.sha256)
    file_hashes: dict[str, str] = {"SHA-256": case.target.sha256}
    if case.target.sha1:
        file_hashes["SHA-1"] = case.target.sha1
    if case.target.md5:
        file_hashes["MD5"] = case.target.md5
    _add(
        {
            "type": "file",
            "spec_version": "2.1",
            "id": file_id,
            "name": case.target.filename,
            "size": case.target.size_bytes,
            "hashes": file_hashes,
        }
    )

    # 3. Malware SDO (representing the analyzed specimen/case)
    malware_id = _det_stix_id("malware", f"{case.case_id}:{case.target.sha256}")
    malware_desc = f"Analyzed artifact '{case.target.filename}' (case_id={case.case_id}, kind={case.target.target_kind.value}"
    if case.target.detected_protector:
        malware_desc += f", protector={case.target.detected_protector}"
    malware_desc += ")."
    _add(
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": malware_id,
            "created": created_str,
            "modified": now_str,
            "created_by_ref": identity_id,
            "name": case.name or case.target.filename,
            "description": malware_desc,
            "is_family": False,
            "malware_types": ["unknown"],
            "sample_refs": [file_id],
        }
    )

    # 4. Malware-Analysis SDO
    analysis_id = _det_stix_id("malware-analysis", case.case_id)
    _add(
        {
            "type": "malware-analysis",
            "spec_version": "2.1",
            "id": analysis_id,
            "created": created_str,
            "modified": now_str,
            "created_by_ref": identity_id,
            "product": "ReAtlas",
            "version": __version__,
            "analysis_started": created_str,
            "analysis_ended": now_str,
            "result": "suspicious" if (case.target.is_packed_or_vm or findings) else "unknown",
            "sample_ref": file_id,
        }
    )

    # 5. Primary SHA-256 Indicator SDO
    sha_ind_id = _det_stix_id("indicator", f"sha256:{case.target.sha256}")
    _add(
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": sha_ind_id,
            "created": created_str,
            "modified": now_str,
            "created_by_ref": identity_id,
            "name": f"SHA-256 for {case.target.filename}",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[file:hashes.'SHA-256' = '{case.target.sha256}']",
            "pattern_type": "stix",
            "valid_from": created_str,
        }
    )
    _add(
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": _det_stix_id("relationship", f"{sha_ind_id}:indicates:{malware_id}"),
            "created": now_str,
            "modified": now_str,
            "relationship_type": "indicates",
            "source_ref": sha_ind_id,
            "target_ref": malware_id,
        }
    )

    # 6. Collect ATT&CK techniques from findings, capa, and YARA evidences
    attck_map: dict[str, dict[str, str]] = {}
    for f in findings:
        for tid in f.mitre_attack:
            clean = tid.strip().upper()
            if clean:
                attck_map.setdefault(clean, {"id": clean, "name": f.title, "tactic": ""})
    for ev in evidences:
        if ev.provenance.tool_name == "analyze_capabilities":
            for item in ev.facets.get("attck_techniques") or []:
                if isinstance(item, dict):
                    tid = str(item.get("id") or "").strip().upper()
                    if tid:
                        attck_map.setdefault(
                            tid,
                            {
                                "id": tid,
                                "name": str(item.get("technique") or item.get("subtechnique") or tid),
                                "tactic": str(item.get("tactic") or ""),
                            },
                        )
        elif ev.provenance.tool_name == "scan_yara":
            for ym in ev.facets.get("matches") or []:
                if isinstance(ym, dict):
                    raw_tid = str(ym.get("mitre_attack") or "").strip()
                    for part in raw_tid.replace(";", ",").split(","):
                        tid = part.strip().upper()
                        if tid.startswith("T"):
                            attck_map.setdefault(tid, {"id": tid, "name": str(ym.get("rule") or tid), "tactic": ""})

    for tid, meta in sorted(attck_map.items()):
        ap_id = _det_stix_id("attack-pattern", tid)
        _add(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": ap_id,
                "created": created_str,
                "modified": now_str,
                "created_by_ref": identity_id,
                "name": meta["name"] or tid,
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": tid,
                        "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                    }
                ],
            }
        )
        _add(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _det_stix_id("relationship", f"{malware_id}:uses:{ap_id}"),
                "created": now_str,
                "modified": now_str,
                "relationship_type": "uses",
                "source_ref": malware_id,
                "target_ref": ap_id,
            }
        )

    # 7. Collect IOCs from retained evidences
    ioc_count = 0
    seen_iocs: set[tuple[str, str]] = set()
    for ev in evidences:
        for row in ev.facets.get("iocs") or []:
            if not isinstance(row, dict):
                continue
            itype = str(row.get("type") or "").strip().lower()
            ival = str(row.get("value") or "").strip()
            if not itype or not ival:
                continue
            key = (itype, ival.lower())
            if key in seen_iocs:
                continue
            seen_iocs.add(key)
            pattern, ind_type = _ioc_to_stix_pattern(itype, ival)
            if not pattern:
                continue
            ind_id = _det_stix_id("indicator", f"{itype}:{ival.lower()}")
            _add(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": ind_id,
                    "created": created_str,
                    "modified": now_str,
                    "created_by_ref": identity_id,
                    "name": f"{itype}: {ival[:80]}",
                    "indicator_types": [ind_type],
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": created_str,
                    "labels": [itype],
                }
            )
            _add(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": _det_stix_id("relationship", f"{ind_id}:indicates:{malware_id}"),
                    "created": now_str,
                    "modified": now_str,
                    "relationship_type": "indicates",
                    "source_ref": ind_id,
                    "target_ref": malware_id,
                }
            )
            ioc_count += 1
            if ioc_count >= 500:
                break

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(_REATLAS_NAMESPACE, f'bundle:{case.case_id}:{case.target.sha256}')}",
        "objects": objects,
    }
