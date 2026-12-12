"""Android APK / DEX analyzer (`JADX -> fallback zipfile + pure-Python AXML/DEX parser`).

Extracts facets matching `ARCHITECTURE.md` §4:
- `manifest`, `permissions`, `components`, `native_libs`, `certificates`, `classes`, `suspicious_apis`
- Also powers `list_code_units` and `inspect_code` for `TargetKind.ANDROID_APK`.
"""

from __future__ import annotations

import hashlib
import re
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from reatlas.adapters.jadx_adapter import JadxAdapter
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    build_facet_index,
)
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_MAX_DEX_STRINGS = 40_000
_MAX_DEX_CLASSES = 20_000

_DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.WRITE_SETTINGS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.GET_ACCOUNTS",
    "android.permission.PACKAGE_USAGE_STATS",
}

_SUSPICIOUS_API_PATTERNS: list[tuple[str, str]] = [
    ("DexClassLoader", "dynamic_code_loading"),
    ("PathClassLoader", "dynamic_code_loading"),
    ("InMemoryDexClassLoader", "dynamic_code_loading"),
    ("dalvik/system/DexFile", "dynamic_code_loading"),
    ("java/lang/Runtime;->exec", "command_execution"),
    ("ProcessBuilder", "command_execution"),
    ("SmsManager", "sms_access"),
    ("AccessibilityService", "accessibility_abuse_surface"),
    ("DeviceAdminReceiver", "device_admin"),
    ("TelephonyManager", "device_fingerprinting"),
    ("javax/crypto/Cipher", "cryptography"),
    ("HttpURLConnection", "network"),
    ("okhttp3/OkHttpClient", "network"),
    ("java/net/Socket", "network"),
    ("java/lang/Class;->forName", "reflection"),
    ("getDeclaredMethod", "reflection"),
    ("System;->loadLibrary", "native_code_load"),
    ("loadLibrary", "native_code_load"),
    ("getRuntime", "command_execution"),
    ("/system/bin/su", "root_check_or_exec"),
    ("frida", "anti_instrumentation"),
]

_FRAMEWORK_CLASS_PREFIXES = (
    "android.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "java.",
    "javax.",
    "dalvik.",
    "com.google.android.",
    "com.google.common.",
    "org.jetbrains.",
    "okhttp3.",
    "okio.",
)

_ASCII_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,200}")


def _read_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    limit = min(len(buf), offset + 5)
    while pos < limit:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            break
        shift += 7
    return result, pos


def _dex_descriptor_to_fqcn(desc: str) -> str:
    s = (desc or "").strip()
    if s.startswith("L") and s.endswith(";"):
        return s[1:-1].replace("/", ".")
    return s.replace("/", ".")


def _parse_dex_bytes(dex_bytes: bytes, dex_name: str) -> dict[str, Any]:
    """Pure-Python DEX binary header + string/type/class_def parser (read-only, bounded)."""
    if len(dex_bytes) < 0x70 or not dex_bytes.startswith(b"dex\n"):
        return {"dex_name": dex_name, "valid": False, "classes": [], "strings": []}

    version = dex_bytes[4:7].decode("ascii", errors="ignore")
    (
        file_size,
        header_size,
        _endian,
        _link_size,
        _link_off,
        _map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        _proto_ids_size,
        _proto_ids_off,
        _field_ids_size,
        _field_ids_off,
        _method_ids_size,
        _method_ids_off,
        class_defs_size,
        class_defs_off,
    ) = struct.unpack_from("<18I", dex_bytes, 0x20)

    strings: list[str] = []
    str_count = min(string_ids_size, _MAX_DEX_STRINGS)
    if string_ids_off and string_ids_off + str_count * 4 <= len(dex_bytes):
        for i in range(str_count):
            (str_data_off,) = struct.unpack_from("<I", dex_bytes, string_ids_off + i * 4)
            if 0 < str_data_off < len(dex_bytes):
                _utf16_len, p = _read_uleb128(dex_bytes, str_data_off)
                end = dex_bytes.find(b"\x00", p, min(len(dex_bytes), p + 2048))
                if end == -1:
                    end = min(len(dex_bytes), p + 256)
                strings.append(dex_bytes[p:end].decode("utf-8", errors="replace"))
            else:
                strings.append("")

    type_names: list[str] = []
    type_count = min(type_ids_size, _MAX_DEX_STRINGS)
    if type_ids_off and type_ids_off + type_count * 4 <= len(dex_bytes):
        for i in range(type_count):
            (desc_idx,) = struct.unpack_from("<I", dex_bytes, type_ids_off + i * 4)
            if 0 <= desc_idx < len(strings):
                type_names.append(strings[desc_idx])
            else:
                type_names.append("")

    classes: list[dict[str, Any]] = []
    cls_count = min(class_defs_size, _MAX_DEX_CLASSES)
    if class_defs_off and class_defs_off + cls_count * 32 <= len(dex_bytes):
        for i in range(cls_count):
            (class_idx, access_flags, superclass_idx, _iface_off, source_file_idx) = struct.unpack_from(
                "<5I", dex_bytes, class_defs_off + i * 32
            )
            desc = type_names[class_idx] if 0 <= class_idx < len(type_names) else f"class_{i}"
            super_desc = type_names[superclass_idx] if 0 <= superclass_idx < len(type_names) else ""
            src_file = strings[source_file_idx] if 0 <= source_file_idx < len(strings) else ""
            fqcn = _dex_descriptor_to_fqcn(desc)
            if not fqcn:
                continue
            classes.append(
                {
                    "class_name": fqcn,
                    "descriptor": desc,
                    "superclass": _dex_descriptor_to_fqcn(super_desc),
                    "source_file": src_file,
                    "access_flags": hex(access_flags),
                    "dex_file": dex_name,
                }
            )

    return {
        "dex_name": dex_name,
        "valid": True,
        "dex_version": version,
        "file_size": file_size,
        "header_size": header_size,
        "string_count": string_ids_size,
        "class_count": class_defs_size,
        "classes": classes,
        "strings": strings,
    }


def _parse_xml_manifest_text(xml_text: str) -> dict[str, Any]:
    """Parse decoded XML AndroidManifest.xml cleanly."""
    root = ET.fromstring(xml_text)

    def _attr(elem: ET.Element, name: str) -> str | None:
        return elem.attrib.get(f"{_ANDROID_NS}{name}") or elem.attrib.get(name)

    package = root.attrib.get("package") or ""
    version_name = _attr(root, "versionName") or ""
    version_code = _attr(root, "versionCode") or ""

    uses_sdk = root.find("uses-sdk")
    min_sdk = _attr(uses_sdk, "minSdkVersion") if uses_sdk is not None else None
    target_sdk = _attr(uses_sdk, "targetSdkVersion") if uses_sdk is not None else None

    permissions: list[dict[str, Any]] = []
    seen_perms: set[str] = set()
    for tag in ("uses-permission", "uses-permission-sdk-23", "permission"):
        for elem in root.findall(tag):
            pname = _attr(elem, "name")
            if pname and pname not in seen_perms:
                seen_perms.add(pname)
                permissions.append(
                    {
                        "name": pname,
                        "dangerous": pname in _DANGEROUS_PERMISSIONS,
                        "declared": tag == "permission",
                    }
                )

    app_elem = root.find("application")
    app_info: dict[str, Any] = {}
    components: list[dict[str, Any]] = []
    if app_elem is not None:
        app_name = _attr(app_elem, "name") or ""
        debuggable = (_attr(app_elem, "debuggable") or "").lower() == "true"
        allow_backup = (_attr(app_elem, "allowBackup") or "").lower() != "false"
        cleartext = (_attr(app_elem, "usesCleartextTraffic") or "").lower() == "true"
        app_info = {
            "application_class": app_name,
            "debuggable": debuggable,
            "allow_backup": allow_backup,
            "uses_cleartext_traffic": cleartext,
        }
        if app_name:
            full_app = f"{package}{app_name}" if app_name.startswith(".") and package else app_name
            components.append(
                {
                    "type": "application",
                    "name": full_app,
                    "exported": False,
                    "intent_actions": [],
                }
            )

        for comp_tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app_elem.findall(comp_tag):
                cname = _attr(comp, "name") or ""
                if not cname:
                    continue
                if cname.startswith(".") and package:
                    full_name = f"{package}{cname}"
                elif "." not in cname and package:
                    full_name = f"{package}.{cname}"
                else:
                    full_name = cname

                actions: list[str] = []
                categories: list[str] = []
                for flt in comp.findall("intent-filter"):
                    for act in flt.findall("action"):
                        an = _attr(act, "name")
                        if an:
                            actions.append(an)
                    for cat in flt.findall("category"):
                        cn = _attr(cat, "name")
                        if cn:
                            categories.append(cn)

                raw_exp = _attr(comp, "exported")
                if raw_exp is not None:
                    exported = raw_exp.lower() == "true"
                else:
                    # On Android < 12, components with an intent-filter default to exported=True
                    exported = bool(actions)

                components.append(
                    {
                        "type": comp_tag,
                        "name": full_name,
                        "exported": exported,
                        "permission": _attr(comp, "permission") or "",
                        "intent_actions": actions,
                        "intent_categories": categories,
                        "is_launcher": (
                            "android.intent.action.MAIN" in actions
                            and "android.intent.category.LAUNCHER" in categories
                        ),
                    }
                )

    return {
        "package": package,
        "version_name": version_name,
        "version_code": version_code,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "application": app_info,
        "permissions": permissions,
        "components": components,
        "parsed_from": "xml",
    }


def _parse_binary_axml_fallback(raw: bytes) -> dict[str, Any]:
    """Best-effort pure-Python binary AXML string-pool parser when JADX is unavailable."""
    strings: list[str] = []
    # Check AXML header: RES_XML_TYPE = 0x0003
    if len(raw) >= 36 and struct.unpack_from("<H", raw, 0)[0] == 0x0003:
        # String pool chunk starts at offset 8: type 0x0001
        sp_type, sp_hdr_sz, sp_chunk_sz = struct.unpack_from("<HHI", raw, 8)
        if sp_type == 0x0001 and sp_chunk_sz <= len(raw):
            str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<5I", raw, 16)
            is_utf8 = bool(flags & (1 << 8))
            offsets_base = 8 + sp_hdr_sz
            pool_base = 8 + strings_start
            for i in range(min(str_count, 5000)):
                off_pos = offsets_base + i * 4
                if off_pos + 4 > len(raw):
                    break
                (rel_off,) = struct.unpack_from("<I", raw, off_pos)
                pos = pool_base + rel_off
                if pos + 2 >= len(raw):
                    continue
                try:
                    if is_utf8:
                        # Skip UTF-16 length (1-2 bytes) + UTF-8 length (1-2 bytes)
                        p = pos
                        p += 2 if (raw[p] & 0x80) else 1
                        if p >= len(raw):
                            continue
                        if raw[p] & 0x80:
                            byte_len = ((raw[p] & 0x7F) << 8) | raw[p + 1]
                            p += 2
                        else:
                            byte_len = raw[p]
                            p += 1
                        s = raw[p : p + byte_len].decode("utf-8", errors="replace")
                    else:
                        (char_len,) = struct.unpack_from("<H", raw, pos)
                        p = pos + 2
                        if char_len & 0x8000:
                            (low16,) = struct.unpack_from("<H", raw, p)
                            char_len = ((char_len & 0x7FFF) << 16) | low16
                            p += 2
                        s = raw[p : p + char_len * 2].decode("utf-16le", errors="replace")
                    if s:
                        strings.append(s)
                except Exception:
                    continue

    # Fallback ASCII/UTF-16 regex extraction if AXML header wasn't standard
    if not strings:
        for m in _ASCII_PRINTABLE_RE.finditer(raw):
            strings.append(m.group(0).decode("ascii", errors="ignore"))
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){4,150}")
        for m in utf16_re.finditer(raw):
            strings.append(m.group(0).decode("utf-16le", errors="ignore"))

    permissions: list[dict[str, Any]] = []
    seen_perms: set[str] = set()
    package = ""
    components: list[dict[str, Any]] = []

    for s in strings:
        if s.startswith("android.permission.") and s not in seen_perms:
            seen_perms.add(s)
            permissions.append(
                {
                    "name": s,
                    "dangerous": s in _DANGEROUS_PERMISSIONS,
                    "declared": False,
                }
            )
        elif not package and re.match(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,6}$", s):
            if not s.startswith(("android.", "http.", "schemas.")):
                package = s
        elif re.match(r"^[a-z][a-z0-9_]*(\.[A-Za-z0-9_$]+){1,8}$", s) and any(
            s.endswith(suffix) for suffix in ("Activity", "Service", "Receiver", "Provider", "Application")
        ):
            comp_type = "component"
            for suffix, tag in (
                ("Activity", "activity"),
                ("Service", "service"),
                ("Receiver", "receiver"),
                ("Provider", "provider"),
                ("Application", "application"),
            ):
                if s.endswith(suffix):
                    comp_type = tag
                    break
            components.append(
                {
                    "type": comp_type,
                    "name": s,
                    "exported": False,
                    "intent_actions": [],
                }
            )

    return {
        "package": package,
        "version_name": "",
        "version_code": "",
        "min_sdk": None,
        "target_sdk": None,
        "application": {},
        "permissions": permissions,
        "components": components,
        "parsed_from": "binary_axml_fallback",
    }


class ApkAnalyzer:
    """Android APK / DEX structural analyzer + class listing/decompilation."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        jadx_adapter: JadxAdapter | None = None,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.config = config or get_config()
        self.jadx = jadx_adapter or JadxAdapter(capabilities=capabilities, config=self.config)

    # ------------------------------------------------------------------
    # Tool #11: analyze_apk
    # ------------------------------------------------------------------
    def analyze(
        self,
        case: Case,
        *,
        include_resources: bool = False,
        timeout_sec: int = 120,
    ) -> Evidence:
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        data = self._collect_apk_data(
            case,
            target_path,
            include_resources=include_resources,
            timeout_sec=timeout_sec,
        )

        manifest = data["manifest"]
        permissions = data["permissions"]
        components = data["components"]
        native_libs = data["native_libs"]
        certificates = data["certificates"]
        classes = data["classes"]
        suspicious_apis = data["suspicious_apis"]

        dangerous_perms = [p["name"] for p in permissions if p.get("dangerous")]
        exported_comps = [c for c in components if c.get("exported")]

        facets: dict[str, Any] = {
            "manifest": manifest,
            "permissions": permissions,
            "components": components,
            "native_libs": native_libs,
            "certificates": certificates,
            "classes": classes,
            "suspicious_apis": suspicious_apis,
        }
        if include_resources:
            facets["resources"] = data.get("resource_files") or []

        summary = {
            "engine": data["engine"],
            "package": manifest.get("package") or "",
            "version_name": manifest.get("version_name") or "",
            "version_code": manifest.get("version_code") or "",
            "min_sdk": manifest.get("min_sdk"),
            "target_sdk": manifest.get("target_sdk"),
            "debuggable": bool((manifest.get("application") or {}).get("debuggable", False)),
            "uses_cleartext_traffic": bool((manifest.get("application") or {}).get("uses_cleartext_traffic", False)),
            "permissions_count": len(permissions),
            "dangerous_permissions_count": len(dangerous_perms),
            "dangerous_permissions": dangerous_perms[:20],
            "components_count": len(components),
            "exported_components_count": len(exported_comps),
            "exported_components": [
                {"type": c["type"], "name": c["name"], "intent_actions": c.get("intent_actions", [])[:3]}
                for c in exported_comps[:15]
            ],
            "native_libs_count": len(native_libs),
            "native_abis": sorted({n["abi"] for n in native_libs}),
            "certificates_count": len(certificates),
            "dex_files_count": len(data.get("dex_files") or []),
            "classes_count": len(classes),
            "suspicious_apis_count": len(suspicious_apis),
            "sample_suspicious_apis": suspicious_apis[:12],
            "cached": bool(data.get("cached", False)),
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "analyze_apk",
            case.target.sha256,
            seed=f"{data['engine']}:res={include_resources}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus(data["completeness"]),
            provenance=Provenance(
                tool_name="analyze_apk",
                engine=data["engine"],
                engine_version=data.get("engine_version"),
                fallback_used=bool(data.get("fallback_used", False)),
                fallback_reason=data.get("fallback_reason"),
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=list(data.get("limitations") or []),
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Tool #9: list_code_units (APK route)
    # ------------------------------------------------------------------
    def list_units(
        self,
        case: Case,
        *,
        filter_query: str | None = None,
        sort_by: str = "relevance",
    ) -> Evidence:
        target_path = Path(case.target.path)
        t0 = time.monotonic()
        data = self._collect_apk_data(case, target_path, include_resources=False, timeout_sec=90)

        pkg = str((data["manifest"] or {}).get("package") or "")
        comp_names = {c["name"] for c in data["components"]}
        exported_names = {c["name"] for c in data["components"] if c.get("exported")}

        units: list[dict[str, Any]] = []
        for cls in data["classes"]:
            cname = str(cls.get("class_name") or "")
            is_framework = cname.startswith(_FRAMEWORK_CLASS_PREFIXES)
            is_app_pkg = bool(pkg and cname.startswith(pkg))
            is_comp = cname in comp_names
            is_exported = cname in exported_names

            signals: list[str] = []
            score = 1.0
            if is_exported:
                score += 5.0
                signals.append("exported_component")
            elif is_comp:
                score += 3.5
                signals.append("manifest_component")
            if is_app_pkg:
                score += 2.5
                signals.append("app_package")
            if is_framework:
                score = 0.2

            units.append(
                {
                    "unit_id": cname,
                    "address": cls.get("dex_file") or "classes.dex",
                    "name": cname,
                    "size": 0,
                    "kind": "android_class",
                    "superclass": cls.get("superclass") or "",
                    "source_file": cls.get("source_file") or "",
                    "is_entry": is_comp,
                    "is_external": is_framework,
                    "suspicious_signals": signals,
                    "relevance_score": round(score, 2),
                }
            )

        if filter_query:
            q = filter_query.strip().lower()
            units = [
                u
                for u in units
                if q in str(u["name"]).lower()
                or q in str(u.get("superclass", "")).lower()
                or any(q in s for s in (u.get("suspicious_signals") or []))
            ]

        key = (sort_by or "relevance").strip().lower()
        if key == "name":
            units.sort(key=lambda u: str(u["name"]).lower())
        elif key == "address":
            units.sort(key=lambda u: (str(u["address"]), str(u["name"]).lower()))
        else:
            units.sort(key=lambda u: (-float(u["relevance_score"]), str(u["name"]).lower()))

        entry_points = [u for u in units if u.get("is_entry")]
        suspicious_units = [u for u in units if u.get("suspicious_signals")][:100]

        facets = {
            "units": units,
            "suspicious_units": suspicious_units,
            "entry_points": entry_points,
        }
        summary = {
            "engine": data["engine"],
            "target_kind": case.target.target_kind.value,
            "package": pkg,
            "total_units": len(data["classes"]),
            "filtered_units": len(units),
            "entry_points_count": len(entry_points),
            "entry_points": [e["unit_id"] for e in entry_points[:12]],
            "cached": bool(data.get("cached", False)),
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "list_code_units",
            case.target.sha256,
            seed=f"apk:{sort_by}:{filter_query or ''}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus(data["completeness"]),
            provenance=Provenance(
                tool_name="list_code_units",
                engine=data["engine"],
                engine_version=data.get("engine_version"),
                fallback_used=bool(data.get("fallback_used", False)),
                fallback_reason=data.get("fallback_reason"),
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=list(data.get("limitations") or []),
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Tool #10: inspect_code (APK route via JADX --single-class)
    # ------------------------------------------------------------------
    def inspect_unit(
        self,
        case: Case,
        *,
        unit_id: str,
        mode: str = "both",
        timeout_sec: int = 90,
    ) -> Evidence:
        target_path = Path(case.target.path)
        t0 = time.monotonic()
        clean_cls = _dex_descriptor_to_fqcn(unit_id)
        if not clean_cls:
            raise ValueError("unit_id must be a valid Java/Android class name (e.g. 'com.example.MainActivity').")

        pseudocode_lines: list[str] = []
        engine_name = "jadx"
        engine_version: str | None = self.jadx.version if self.jadx.is_available else "pure-python"
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE
        limitations: list[str] = []
        cached_hit = False

        if self.jadx.is_available:
            try:
                j_res = self.jadx.decompile_class(
                    target_path,
                    clean_cls,
                    sha256=case.target.sha256,
                    timeout_sec=timeout_sec,
                )
                pseudocode_lines = str(j_res.get("source_code") or "").splitlines()
                cached_hit = bool(j_res.get("cached", False))
            except Exception as exc:
                fallback_used = True
                fallback_reason = f"JADX single-class decompilation failed ({exc}); fell back to DEX metadata view."
                completeness = CompletenessStatus.DEGRADED
                limitations.append(fallback_reason)
                engine_name = "dex_metadata_fallback"
                engine_version = "pure-python"
        else:
            fallback_used = True
            fallback_reason = "JADX unavailable; fell back to pure-Python DEX metadata view."
            completeness = CompletenessStatus.DEGRADED
            limitations.append(fallback_reason)
            engine_name = "dex_metadata_fallback"
            engine_version = "pure-python"

        # If JADX failed or unavailable, synthesize structural class summary from DEX metadata
        if not pseudocode_lines:
            apk_data = self._collect_apk_data(case, target_path, include_resources=False, timeout_sec=60)
            match = next((c for c in apk_data["classes"] if c["class_name"] == clean_cls), None)
            if match is None:
                raise ValueError(f"Android class '{clean_cls}' not found in APK DEX tables.")
            pseudocode_lines = [
                f"// Pure-Python DEX metadata summary (JADX unavailable/failed)",
                f"// DEX file: {match.get('dex_file')}",
                f"// Source file: {match.get('source_file') or 'unknown'}",
                f"// Access flags: {match.get('access_flags')}",
                f"class {match['class_name']} extends {match.get('superclass') or 'java.lang.Object'} {{",
                "    // Install or enable JADX for full Java/Smali method body decompilation.",
                "}",
            ]

        facets = {
            "pseudocode_lines": pseudocode_lines,
            "disasm_lines": [],
            "xrefs_in": [],
            "xrefs_out": [],
            "callees": [],
            "strings_referenced": [],
        }
        summary = {
            "engine": engine_name,
            "mode": mode,
            "unit_id": clean_cls,
            "name": clean_cls,
            "pseudocode_line_count": len(pseudocode_lines),
            "cached": cached_hit,
        }

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "inspect_code",
            case.target.sha256,
            seed=f"apk:{engine_name}:{clean_cls}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(
                tool_name="inspect_code",
                engine=engine_name,
                engine_version=engine_version,
                fallback_used=fallback_used,
                fallback_reason=fallback_reason,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)

    # ------------------------------------------------------------------
    # Internal APK structural collector
    # ------------------------------------------------------------------
    def _collect_apk_data(
        self,
        case: Case,
        target_path: Path,
        *,
        include_resources: bool,
        timeout_sec: int,
    ) -> dict[str, Any]:
        engine_tag = "jadx" if self.jadx.is_available else "zipfile_axml_dex_fallback"
        engine_ver = self.jadx.version if self.jadx.is_available else "pure-python"
        profile = f"res={include_resources}"
        cached = self.cache.get(
            sha256=case.target.sha256,
            tool_name="analyze_apk",
            engine=engine_tag,
            engine_version=engine_ver,
            profile=profile,
        )
        if cached is not None:
            return {**cached, "cached": True}

        limitations: list[str] = []
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE.value
        active_engine = engine_tag
        active_version = engine_ver

        manifest_data: dict[str, Any] | None = None
        resource_files: list[str] = []

        # 1. Try JADX -s for decoded AndroidManifest.xml + resources
        if self.jadx.is_available:
            try:
                j_res = self.jadx.extract_resources_cached(
                    target_path,
                    sha256=case.target.sha256,
                    timeout_sec=timeout_sec,
                )
                resource_files = list(j_res.get("resource_files") or [])
                mpath = j_res.get("manifest_path")
                if mpath and Path(mpath).is_file():
                    xml_text = Path(mpath).read_text(encoding="utf-8", errors="replace")
                    if "<manifest" in xml_text:
                        manifest_data = _parse_xml_manifest_text(xml_text)
                        manifest_data["parsed_from"] = "jadx_xml"
            except Exception as exc:
                fallback_used = True
                fallback_reason = f"JADX resource decode failed ({exc}); fell back to pure-Python ZIP/AXML/DEX parser."
                completeness = CompletenessStatus.DEGRADED.value
                active_engine = "zipfile_axml_dex_fallback"
                active_version = "pure-python"
                limitations.append(fallback_reason)
        else:
            fallback_used = True
            fallback_reason = "JADX unavailable; using pure-Python ZIP/AXML/DEX structural parser."
            completeness = CompletenessStatus.DEGRADED.value
            limitations.append(fallback_reason)

        # 2. Always parse ZIP container + DEX files + native libs + certs safely via zipfile
        native_libs: list[dict[str, Any]] = []
        certificates: list[dict[str, Any]] = []
        dex_files: list[dict[str, Any]] = []
        all_classes: list[dict[str, Any]] = []
        suspicious_apis: list[dict[str, Any]] = []
        seen_apis: set[tuple[str, str]] = set()

        raw_head = target_path.read_bytes()[:8]
        if raw_head.startswith(b"dex\n"):
            # Standalone .dex file
            parsed_dex = _parse_dex_bytes(target_path.read_bytes(), target_path.name)
            dex_files.append(
                {
                    "name": target_path.name,
                    "dex_version": parsed_dex.get("dex_version"),
                    "class_count": parsed_dex.get("class_count", 0),
                    "string_count": parsed_dex.get("string_count", 0),
                }
            )
            all_classes.extend(parsed_dex.get("classes") or [])
            self._scan_dex_suspicious_apis(parsed_dex.get("strings") or [], target_path.name, suspicious_apis, seen_apis)
            manifest_data = manifest_data or {
                "package": "",
                "version_name": "",
                "version_code": "",
                "min_sdk": None,
                "target_sdk": None,
                "application": {},
                "permissions": [],
                "components": [],
                "parsed_from": "standalone_dex",
            }
        else:
            with zipfile.ZipFile(target_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > 100_000:
                    limitations.append("APK entry count exceeds 100,000 safety limit; truncated enumeration.")
                    infos = infos[:100_000]

                for info in infos:
                    name = info.filename
                    if include_resources and not resource_files and len(resource_files) < 500:
                        resource_files.append(name)

                    if name == "AndroidManifest.xml" and manifest_data is None:
                        if info.file_size <= 4 * 1024 * 1024:
                            mbytes = zf.read(name)
                            if mbytes.lstrip().startswith(b"<") and b"<manifest" in mbytes[:1024]:
                                try:
                                    manifest_data = _parse_xml_manifest_text(mbytes.decode("utf-8", errors="replace"))
                                    manifest_data["parsed_from"] = "zip_plain_xml"
                                except Exception:
                                    manifest_data = _parse_binary_axml_fallback(mbytes)
                            else:
                                manifest_data = _parse_binary_axml_fallback(mbytes)

                    elif name.startswith("lib/") and name.endswith(".so"):
                        parts = name.split("/")
                        abi = parts[1] if len(parts) >= 3 else "unknown"
                        native_libs.append(
                            {
                                "path": name,
                                "abi": abi,
                                "name": parts[-1],
                                "size_bytes": int(info.file_size),
                                "compressed_bytes": int(info.compress_size),
                            }
                        )

                    elif name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                        cert_bytes = zf.read(name) if info.file_size <= 2 * 1024 * 1024 else b""
                        cert_strings = [
                            m.group(0).decode("ascii", errors="ignore")
                            for m in _ASCII_PRINTABLE_RE.finditer(cert_bytes)
                        ][:25]
                        certificates.append(
                            {
                                "entry": name,
                                "size_bytes": int(info.file_size),
                                "sha256": hashlib.sha256(cert_bytes).hexdigest() if cert_bytes else "",
                                "extracted_fields": cert_strings,
                            }
                        )

                    elif name.endswith(".dex") and info.file_size <= 32 * 1024 * 1024:
                        dex_bytes = zf.read(name)
                        parsed_dex = _parse_dex_bytes(dex_bytes, name)
                        dex_files.append(
                            {
                                "name": name,
                                "valid": bool(parsed_dex.get("valid")),
                                "dex_version": parsed_dex.get("dex_version"),
                                "class_count": int(parsed_dex.get("class_count", 0)),
                                "string_count": int(parsed_dex.get("string_count", 0)),
                            }
                        )
                        all_classes.extend(parsed_dex.get("classes") or [])
                        self._scan_dex_suspicious_apis(
                            parsed_dex.get("strings") or [],
                            name,
                            suspicious_apis,
                            seen_apis,
                        )

            # Check APK Signature Scheme v2/v3 magic passively
            try:
                tail = target_path.read_bytes()[-65536:]
                if b"APK Sig Block 42" in tail:
                    certificates.append(
                        {
                            "entry": "APK_SIG_BLOCK_V2_V3",
                            "size_bytes": 0,
                            "sha256": "",
                            "extracted_fields": ["APK Signature Scheme v2/v3 block detected"],
                        }
                    )
            except Exception:
                pass

        if manifest_data is None:
            manifest_data = {
                "package": "",
                "version_name": "",
                "version_code": "",
                "min_sdk": None,
                "target_sdk": None,
                "application": {},
                "permissions": [],
                "components": [],
                "parsed_from": "missing",
            }
            limitations.append("AndroidManifest.xml not found or could not be parsed.")
            completeness = CompletenessStatus.PARTIAL.value
        elif manifest_data.get("parsed_from") == "binary_axml_fallback" and not fallback_used:
            fallback_used = True
            fallback_reason = "JADX did not emit decoded AndroidManifest.xml; parsed binary AXML with pure-Python fallback."
            completeness = CompletenessStatus.DEGRADED.value
            limitations.append(fallback_reason)

        permissions = list(manifest_data.pop("permissions", []))
        components = list(manifest_data.pop("components", []))

        result = {
            "engine": active_engine,
            "engine_version": active_version,
            "completeness": completeness,
            "fallback_used": fallback_used,
            "fallback_reason": fallback_reason,
            "limitations": limitations,
            "manifest": manifest_data,
            "permissions": permissions,
            "components": components,
            "native_libs": native_libs,
            "certificates": certificates,
            "dex_files": dex_files,
            "classes": all_classes,
            "suspicious_apis": suspicious_apis,
            "resource_files": resource_files,
            "cached": False,
        }
        self.cache.set(
            result,
            sha256=case.target.sha256,
            tool_name="analyze_apk",
            engine=engine_tag,
            engine_version=engine_ver,
            profile=profile,
        )
        return result

    @staticmethod
    def _scan_dex_suspicious_apis(
        strings: list[str],
        dex_name: str,
        out: list[dict[str, Any]],
        seen: set[tuple[str, str]],
    ) -> None:
        for s in strings:
            if len(s) < 2 or len(s) > 200:
                continue
            for token, category in _SUSPICIOUS_API_PATTERNS:
                if token in s:
                    key = (category, s)
                    if key not in seen:
                        seen.add(key)
                        out.append(
                            {
                                "api": s,
                                "matched_token": token,
                                "category": category,
                                "dex_file": dex_name,
                            }
                        )
                        if len(out) >= 300:
                            return
                    break
