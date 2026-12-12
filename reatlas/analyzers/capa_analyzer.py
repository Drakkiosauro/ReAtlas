"""Mandiant CAPA analyzer (`capa -r -s -j`) with SHA-256 caching and YARA/import heuristics fallback."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from reatlas.analyzers.triage import TriageAnalyzer
from reatlas.analyzers.yara_scanner import YaraAnalyzer
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.runner import SafeSubprocessRunner
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    TargetKind,
    build_facet_index,
)
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore
from reatlas.state.jobs import BackgroundJobManager

_CAPA_SUPPORTED_KINDS = {TargetKind.NATIVE_PE, TargetKind.DOTNET, TargetKind.NATIVE_ELF}
_CAPA_FAST_PATH_MAX_BYTES = 16 * 1024 * 1024

# Lightweight defensive import-cluster heuristics used in fast-path/fallback AND as complement to full capa
# Tuple format: (title, namespace, attck_ids, mbc_entries, api_set, min_hits)
# Each mbc_entry is (id, objective, behavior, method)
_IMPORT_HEURISTICS: list[tuple[str, str, list[str], list[tuple[str, str, str, str]], set[str], int]] = [
    (
        "Process Injection API Cluster",
        "host-interaction/process/inject",
        ["T1055"],
        [("E1055", "Defense Evasion", "Process Injection", "")],
        {"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc", "setthreadcontext"},
        2,
    ),
    (
        "Dynamic API Resolution & Memory Protection Stub",
        "load-code/pe",
        ["T1129"],
        [],
        {"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress", "virtualprotect", "virtualalloc"},
        3,
    ),
    (
        "Windows Registry Persistence APIs",
        "persistence/registry",
        ["T1547.001"],
        [("F0012", "Persistence", "Registry Run Keys / Startup Folder", "")],
        {"regcreatekeyexa", "regcreatekeyexw", "regsetvalueexa", "regsetvalueexw"},
        2,
    ),
    (
        "Windows Service Creation/Control",
        "persistence/service",
        ["T1543.003"],
        [("F0011", "Persistence", "Create or Modify System Process", "Windows Service")],
        {"openscmanagera", "openscmanagerw", "createservicea", "createservicew", "startservicea", "startservicew"},
        2,
    ),
    (
        "HTTP / WinINet / WinHTTP Client Communication",
        "communication/http/client",
        ["T1071.001"],
        [("C0002", "Communication", "HTTP Communication", "")],
        {"internetopena", "internetopenw", "internetconnecta", "internetconnectw", "httpsendrequesta", "httpsendrequestw", "winhttpopen", "winhttpsendrequest", "urldownloadtofilea", "urldownloadtofilew"},
        2,
    ),
    (
        "Winsock Socket Communication",
        "communication/socket",
        ["T1095"],
        [("C0001", "Communication", "Socket Communication", "")],
        {"wsastartup", "wsasocketa", "wsasocketw", "socket", "connect", "send", "recv"},
        2,
    ),
    (
        "DPAPI / Browser Credential Decryption (CryptUnprotectData)",
        "collection/credentials/browser",
        ["T1555.003"],
        [("B0028", "Credential Access", "Steal Credentials", "DPAPI / Web Browser")],
        {"cryptunprotectdata"},
        1,
    ),
    (
        "Windows Crypto API Usage",
        "data-manipulation/encryption",
        ["T1027"],
        [("C0027", "Cryptography", "Encrypt/Decrypt Data", "")],
        {"cryptacquirecontexta", "cryptacquirecontextw", "cryptencrypt", "cryptdecrypt", "bcryptencrypt", "bcryptdecrypt"},
        2,
    ),
    (
        "Native Process Execution APIs (ShellExecute / CreateProcess)",
        "host-interaction/process/create",
        ["T1106"],
        [("C0017", "Execution", "Create Process", "")],
        {"shellexecutew", "shellexecutea", "shellexecuteexw", "shellexecuteexa", "createprocessw", "createprocessa"},
        1,
    ),
    (
        "Clipboard Data Access (GetClipboardData)",
        "collection/clipboard",
        ["T1115"],
        [],
        {"getclipboarddata"},
        1,
    ),
    (
        "Screen Capture APIs (BitBlt + GetDC)",
        "collection/screenshot",
        ["T1113"],
        [("E1113", "Collection", "Screen Capture", "")],
        {"bitblt", "getdc", "getwindowdc", "createcompatibledc"},
        2,
    ),
    (
        "Input Capture / Keylogging APIs (SetWindowsHookEx / GetAsyncKeyState)",
        "collection/keylog",
        ["T1056.001"],
        [("F0002", "Collection", "Keylogging", "")],
        {"setwindowshookexw", "setwindowshookexa", "getasynckeystate"},
        1,
    ),
    (
        "Anti-Debugging API Checks",
        "anti-analysis/anti-debugging",
        ["T1622"],
        [("B0001", "Anti-Behavioral Analysis", "Debugger Detection", "")],
        {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "ntsetinformationthread", "outputdebugstringa", "outputdebugstringw"},
        2,
    ),
    (
        "Token & Privilege Escalation APIs",
        "host-interaction/process/modify-token",
        ["T1134"],
        [],
        {"openprocesstoken", "lookupprivilegevaluea", "lookupprivilegevaluew", "adjusttokenprivileges"},
        2,
    ),
    (
        "Kernel Driver / Device IOCTL Communication",
        "host-interaction/driver/ioctl",
        ["T1068"],
        [],
        {"deviceiocontrol", "createfilea", "createfilew", "ntdeviceiocontrolfile"},
        2,
    ),
]

_BROWSER_CRED_STRINGS: tuple[bytes, ...] = (
    b"local state",
    b"login data",
    b"web data",
    b"\\cookies",
    b"chrome\\user data",
    b"edge\\user data",
    b"brave-browser\\user data",
    b"opera software",
    b"logins.json",
    b"key4.db",
)

_DISCORD_TOKEN_STRINGS: tuple[bytes, ...] = (
    b"discord\\local storage\\leveldb",
    b"discordcanary\\local storage\\leveldb",
    b"discordptb\\local storage\\leveldb",
    b"lightcord\\local storage\\leveldb",
    b"discord/local storage/leveldb",
)

_WALLET_STEALER_STRINGS: tuple[bytes, ...] = (
    b"exodus\\exodus.wallet",
    b"atomic\\local storage\\leveldb",
    b"nkbihfbeogaeaoehlefnkodbefgpgknn",  # MetaMask Chrome extension ID
    b"bfnaelmomeimhlpmgjnjophhpkkoljpa",  # Phantom
    b"fhbohimaelbohpjbbldcngcnapndodjp",  # Binance
    b"hnfanknocfeofbddgcijnmhnfnkdnaad",  # Coinbase Wallet
    b"ejbalbakoplchlghecdalmeeeajnimhm",  # MetaMask Edge
    b"electrum\\wallets",
    b"coinomi\\coinomi\\wallets",
)

_MAX_CLUSTER_SCAN_BYTES = 24 * 1024 * 1024


class CapaAnalyzer:
    """Maps binary capabilities to MITRE ATT&CK and MBC using Mandiant `capa` or YARA/import fallback."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        triage_analyzer: TriageAnalyzer,
        yara_analyzer: YaraAnalyzer,
        job_manager: BackgroundJobManager | None = None,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.triage_analyzer = triage_analyzer
        self.yara_analyzer = yara_analyzer
        self.job_manager = job_manager
        self.config = config or get_config()
        self.runner = SafeSubprocessRunner(
            default_timeout_sec=self.config.default_timeout_sec,
            max_output_bytes=self.config.max_subprocess_output_bytes,
        )

    def _resolve_capa_binaries(
        self,
        rules_path: str | None = None,
    ) -> tuple[Path | None, str | None, Path | None, Path | None]:
        capa_cli = self.capabilities.get_engine("capa_cli")
        capa_rules = self.capabilities.get_engine("capa_rules")
        capa_sigs = self.capabilities.get_engine("capa_sigs")
        eff_rules = Path(rules_path) if rules_path else (Path(capa_rules.path) if capa_rules and capa_rules.path else None)
        eff_sigs = Path(capa_sigs.path) if capa_sigs and capa_sigs.path else None
        if (
            capa_cli
            and capa_cli.available
            and capa_cli.path
            and eff_rules
            and eff_rules.exists()
            and eff_sigs
            and eff_sigs.exists()
        ):
            return Path(capa_cli.path), capa_cli.version, eff_rules, eff_sigs
        return None, None, eff_rules, eff_sigs

    def should_run_background(
        self,
        case: Case,
        *,
        rules_path: str | None = None,
        force: bool = False,
    ) -> bool:
        """Return True when `analyze_capabilities(force=True)` should execute asynchronously in background."""
        if not force or self.job_manager is None:
            return False
        if case.target.target_kind not in _CAPA_SUPPORTED_KINDS:
            return False
        is_large = case.target.size_bytes > _CAPA_FAST_PATH_MAX_BYTES
        is_protected = bool(case.target.is_packed_or_vm)
        if not (is_large or is_protected):
            return False
        capa_exe, capa_version, eff_rules, eff_sigs = self._resolve_capa_binaries(rules_path)
        if capa_exe is None or eff_rules is None or eff_sigs is None:
            return False
        # If result is already cached by SHA-256, return synchronously without spinning up a job
        cached = self.cache.get(
            sha256=case.target.sha256,
            tool_name="analyze_capabilities",
            engine="flare-capa",
            engine_version=capa_version,
            profile=f"rules={eff_rules.name}",
        )
        return cached is None

    def start_background_analysis(
        self,
        case: Case,
        *,
        rules_path: str | None = None,
        timeout_sec: int = 180,
    ) -> dict[str, Any]:
        """Launch Mandiant `capa` as a persistent background job and persist Evidence on completion."""
        if self.job_manager is None:
            raise RuntimeError("BackgroundJobManager is not configured on CapaAnalyzer.")
        capa_exe, capa_version, eff_rules, eff_sigs = self._resolve_capa_binaries(rules_path)
        if capa_exe is None or eff_rules is None or eff_sigs is None:
            raise RuntimeError("Mandiant capa CLI, capa-rules, or capa-sigs unavailable for background job.")

        target_path = Path(case.target.path)
        profile = f"rules={eff_rules.name}"
        cmd: list[str | Path] = [
            capa_exe,
            "-q",
            "--color",
            "never",
            "-r",
            eff_rules,
            "-s",
            eff_sigs,
            "-j",
            target_path,
        ]

        def _on_success(stdout: str, _stderr: str, dur_ms: int) -> str:
            raw_json = json.loads(stdout)
            parsed = self._normalize_capa_json(raw_json)
            self.cache.set(
                parsed,
                sha256=case.target.sha256,
                tool_name="analyze_capabilities",
                engine="flare-capa",
                engine_version=capa_version,
                profile=profile,
            )
            ev = self._build_capa_primary_evidence(
                case=case,
                parsed=parsed,
                capa_version=capa_version,
                cached=False,
                elapsed_ms=dur_ms,
            )
            return ev.evidence_id

        return self.job_manager.start_subprocess_job(
            case_id=case.case_id,
            tool_name="analyze_capabilities",
            command=cmd,
            timeout_sec=max(10, min(int(timeout_sec), 600)),
            on_success=_on_success,
        )

    def analyze(
        self,
        case: Case,
        *,
        rules_path: str | None = None,
        timeout_sec: int = 120,
        force: bool = False,
    ) -> Evidence:
        """Execute Mandiant `capa -r -s -j` (cached by SHA-256) or adaptively switch to fast-path / fallback."""
        target_path = Path(case.target.path)
        t0 = time.monotonic()

        is_large = case.target.size_bytes > _CAPA_FAST_PATH_MAX_BYTES
        is_protected = bool(case.target.is_packed_or_vm)
        if not force and (is_protected or is_large) and case.target.target_kind in _CAPA_SUPPORTED_KINDS:
            reasons: list[str] = []
            if is_protected:
                prot = case.target.detected_protector or "packed/VM-protected heuristic"
                reasons.append(f"packed/VM protection detected ({prot})")
            if is_large:
                size_mb = case.target.size_bytes / (1024 * 1024)
                reasons.append(f"file size {size_mb:.2f} MB > 16 MB threshold")
            reason = (
                f"Adaptive fast-path activated ({'; '.join(reasons)}): full Vivisect/CAPA analysis was skipped "
                "to prevent multi-minute timeouts on virtualized/oversized binaries; used fast YARA capabilities + "
                "import clusters + PE manifest/TLS metadata instead. Pass `force=True` to force full CAPA."
            )
            return self._run_fallback(case=case, reason=reason, t0=t0, fast_path=True)

        capa_cli = self.capabilities.get_engine("capa_cli")
        capa_rules = self.capabilities.get_engine("capa_rules")
        capa_sigs = self.capabilities.get_engine("capa_sigs")

        eff_rules = Path(rules_path) if rules_path else (Path(capa_rules.path) if capa_rules and capa_rules.path else None)
        eff_sigs = Path(capa_sigs.path) if capa_sigs and capa_sigs.path else None

        can_run_capa = bool(
            case.target.target_kind in _CAPA_SUPPORTED_KINDS
            and capa_cli
            and capa_cli.available
            and capa_cli.path
            and eff_rules
            and eff_rules.exists()
            and eff_sigs
            and eff_sigs.exists()
        )

        if can_run_capa and capa_cli and capa_cli.path and eff_rules and eff_sigs:
            try:
                return self._run_capa_primary(
                    case=case,
                    target_path=target_path,
                    capa_exe=Path(capa_cli.path),
                    capa_version=capa_cli.version,
                    rules_dir=eff_rules,
                    sigs_dir=eff_sigs,
                    timeout_sec=timeout_sec,
                    t0=t0,
                )
            except Exception as exc:
                reason = f"Mandiant capa failed ({exc}); degraded to YARA capabilities + import heuristics."
                return self._run_fallback(case=case, reason=reason, t0=t0)

        if case.target.target_kind not in _CAPA_SUPPORTED_KINDS:
            reason = f"Target kind '{case.target.target_kind.value}' is outside capa's PE/.NET/ELF scope; using YARA + import heuristics."
        else:
            reason = "capa CLI, capa-rules, or capa-sigs unavailable; using YARA capabilities + import heuristics."
        return self._run_fallback(case=case, reason=reason, t0=t0)

    def _run_capa_primary(
        self,
        *,
        case: Case,
        target_path: Path,
        capa_exe: Path,
        capa_version: str | None,
        rules_dir: Path,
        sigs_dir: Path,
        timeout_sec: int,
        t0: float,
    ) -> Evidence:
        profile = f"rules={rules_dir.name}"
        cached = self.cache.get(
            sha256=case.target.sha256,
            tool_name="analyze_capabilities",
            engine="flare-capa",
            engine_version=capa_version,
            profile=profile,
        )

        if cached is not None:
            parsed = cached
        else:
            res = self.runner.run(
                [
                    capa_exe,
                    "-q",
                    "--color",
                    "never",
                    "-r",
                    rules_dir,
                    "-s",
                    sigs_dir,
                    "-j",
                    target_path,
                ],
                timeout_sec=timeout_sec,
            )
            if res.timed_out:
                raise TimeoutError(f"capa timed out after {timeout_sec}s")
            if res.returncode != 0 or not res.stdout.strip():
                err_head = (res.stderr.strip() or f"exit={res.returncode}")[:300]
                raise RuntimeError(f"capa exited {res.returncode}: {err_head}")

            raw_json = json.loads(res.stdout)
            parsed = self._normalize_capa_json(raw_json)
            self.cache.set(
                parsed,
                sha256=case.target.sha256,
                tool_name="analyze_capabilities",
                engine="flare-capa",
                engine_version=capa_version,
                profile=profile,
            )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return self._build_capa_primary_evidence(
            case=case,
            parsed=parsed,
            capa_version=capa_version,
            cached=cached is not None,
            elapsed_ms=elapsed_ms,
        )

    def _build_capa_primary_evidence(
        self,
        *,
        case: Case,
        parsed: dict[str, Any],
        capa_version: str | None,
        cached: bool,
        elapsed_ms: int,
    ) -> Evidence:
        capabilities = list(parsed.get("capabilities") or [])
        attck = list(parsed.get("attck_techniques") or [])
        mbc = list(parsed.get("mbc_behaviors") or [])
        rule_matches = list(parsed.get("rule_matches") or [])

        # Complement full capa with import/string/overlay/manifest clusters without duplicating capa hits
        self._merge_complementary_clusters(
            case=case,
            capabilities=capabilities,
            attck=attck,
            mbc=mbc,
            rule_matches=rule_matches,
        )

        facets = {
            "capabilities": capabilities,
            "attck_techniques": attck,
            "mbc_behaviors": mbc,
            "rule_matches": rule_matches,
        }
        summary = {
            "capabilities_count": len(capabilities),
            "attck_count": len(attck),
            "mbc_count": len(mbc),
            "top_capabilities": [c["name"] for c in capabilities[:15]],
            "attck_ids": [a["id"] for a in attck[:20] if a.get("id")],
            "mbc_ids": [m["id"] for m in mbc[:20] if m.get("id")],
            "extractor": parsed.get("extractor"),
            "cached": cached,
        }
        limitations: list[str] = []
        if case.target.is_packed_or_vm:
            limitations.append(
                "Target is flagged as packed/VM-protected; static capa results likely under-report hidden payload capabilities."
            )

        ev_id = self.evidence_store.generate_evidence_id("analyze_capabilities", case.target.sha256, seed="capa")
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.PARTIAL if case.target.is_packed_or_vm else CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="analyze_capabilities",
                engine="flare-capa",
                engine_version=capa_version,
                fallback_used=False,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)

    @staticmethod
    def _normalize_capa_json(raw: dict[str, Any]) -> dict[str, Any]:
        """Parse verified `capa 10.0.0` JSON schema from `ENGINE_OUTPUTS.md` §3."""
        analysis = (raw.get("meta") or {}).get("analysis") or {}
        rules_map = raw.get("rules") or {}

        capabilities: list[dict[str, Any]] = []
        rule_matches: list[dict[str, Any]] = []
        attck_by_id: dict[str, dict[str, Any]] = {}
        mbc_by_id: dict[str, dict[str, Any]] = {}

        for rule_name, rule_obj in rules_map.items():
            if not isinstance(rule_obj, dict):
                continue
            meta = rule_obj.get("meta") or {}
            # Skip pure lib helper rules if marked lib=True
            if meta.get("lib") is True:
                continue

            namespace = str(meta.get("namespace") or "uncategorized")
            scopes = meta.get("scopes") or {}
            raw_matches = rule_obj.get("matches") or []

            addrs: list[str] = []
            for pair in raw_matches:
                if isinstance(pair, list) and pair:
                    loc = pair[0]
                    if isinstance(loc, dict):
                        if loc.get("type") == "absolute" and isinstance(loc.get("value"), int):
                            addrs.append(hex(loc["value"]))
                        elif loc.get("value") is not None:
                            addrs.append(str(loc["value"]))

            attck_entries = meta.get("attack") or []
            attck_ids: list[str] = []
            for a in attck_entries:
                if isinstance(a, dict):
                    tid = str(a.get("id") or "").strip()
                    if tid:
                        attck_ids.append(tid)
                        attck_by_id[tid] = {
                            "id": tid,
                            "tactic": str(a.get("tactic") or ""),
                            "technique": str(a.get("technique") or ""),
                            "subtechnique": str(a.get("subtechnique") or ""),
                        }

            mbc_entries = meta.get("mbc") or []
            mbc_ids: list[str] = []
            for m in mbc_entries:
                if isinstance(m, dict):
                    mid = str(m.get("id") or "").strip()
                    if mid:
                        mbc_ids.append(mid)
                        mbc_by_id[mid] = {
                            "id": mid,
                            "objective": str(m.get("objective") or ""),
                            "behavior": str(m.get("behavior") or ""),
                            "method": str(m.get("method") or ""),
                        }

            capabilities.append(
                {
                    "name": str(rule_name),
                    "namespace": namespace,
                    "scope": str(scopes.get("static") or "unknown"),
                    "match_count": len(raw_matches),
                    "addresses": addrs[:25],
                    "attck": attck_ids,
                    "mbc": mbc_ids,
                }
            )
            rule_matches.append(
                {
                    "rule": str(rule_name),
                    "namespace": namespace,
                    "addresses": addrs[:50],
                    "match_count": len(raw_matches),
                }
            )

        capabilities.sort(key=lambda c: (c["namespace"], c["name"]))
        return {
            "extractor": analysis.get("extractor"),
            "capabilities": capabilities,
            "attck_techniques": sorted(attck_by_id.values(), key=lambda x: x["id"]),
            "mbc_behaviors": sorted(mbc_by_id.values(), key=lambda x: x["id"]),
            "rule_matches": rule_matches,
        }

    def _get_or_run_triage(self, case: Case) -> Evidence:
        for eid in reversed(case.evidence_ids):
            ev = self.evidence_store.get_evidence(eid, case_id=case.case_id)
            if ev is not None and ev.provenance.tool_name == "triage_binary":
                return ev
        return self.triage_analyzer.analyze(case)

    def _collect_heuristic_clusters(
        self,
        case: Case,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[dict[str, Any]]]:
        """Extract stealer, execution, screen/keylog, overlay, manifest, and TLS capability clusters."""
        capabilities: list[dict[str, Any]] = []
        attck_by_id: dict[str, dict[str, Any]] = {}
        mbc_by_id: dict[str, dict[str, Any]] = {}
        rule_matches: list[dict[str, Any]] = []

        triage_ev = self._get_or_run_triage(case)
        imports_list = [imp for imp in (triage_ev.facets.get("imports") or []) if isinstance(imp, dict)]
        imp_names = {str(imp.get("function") or "").lower() for imp in imports_list}
        imp_dlls = {
            str(imp.get("library") or "").lower().removesuffix(".dll")
            for imp in imports_list
            if imp.get("library")
        }

        # Scan ASCII & UTF-16LE lowercase bytes cheaply (bounded) for stealer/browser/wallet string clusters
        target_path = Path(case.target.path)
        raw_low = b""
        raw_u16_low = b""
        if target_path.is_file():
            try:
                with target_path.open("rb") as fh:
                    blob = fh.read(_MAX_CLUSTER_SCAN_BYTES)
                raw_low = blob.lower()
            except OSError:
                raw_low = b""

        def _find_markers(markers: tuple[bytes, ...]) -> list[str]:
            if not raw_low:
                return []
            found: list[str] = []
            for mk in markers:
                u16_mk = mk.decode("ascii").encode("utf-16le")
                if mk in raw_low or u16_mk in raw_low:
                    found.append(mk.decode("ascii"))
            return found

        browser_str_hits = _find_markers(_BROWSER_CRED_STRINGS)
        discord_str_hits = _find_markers(_DISCORD_TOKEN_STRINGS)
        wallet_str_hits = _find_markers(_WALLET_STEALER_STRINGS)

        def _register_mbc(mbc_entries: list[tuple[str, str, str, str]]) -> list[str]:
            ids: list[str] = []
            for mid, obj, beh, meth in mbc_entries:
                ids.append(mid)
                mbc_by_id.setdefault(
                    mid,
                    {"id": mid, "objective": obj, "behavior": beh, "method": meth},
                )
            return ids

        # 1. Import cluster heuristics
        has_dpapi_or_browser = False
        for title, ns, tids, mbc_entries, api_set, min_hits in _IMPORT_HEURISTICS:
            hits = sorted(imp_names.intersection(api_set))
            # Screen capture specifically requires `bitblt` + at least one DC API
            if ns == "collection/screenshot":
                if "bitblt" not in imp_names or not imp_names.intersection({"getdc", "getwindowdc", "createcompatibledc"}):
                    continue
            if len(hits) < min_hits:
                continue

            addresses = list(hits)
            if ns == "collection/credentials/browser":
                has_dpapi_or_browser = True
                if browser_str_hits:
                    addresses.extend(f"str:{s}" for s in browser_str_hits[:6])

            mbc_ids = _register_mbc(mbc_entries)
            capabilities.append(
                {
                    "name": title,
                    "namespace": ns,
                    "scope": "imports",
                    "match_count": len(addresses),
                    "addresses": addresses[:25],
                    "attck": list(tids),
                    "mbc": mbc_ids,
                }
            )
            rule_matches.append({"rule": title, "namespace": ns, "matched_apis": hits, "source": "import_heuristics"})
            for tid in tids:
                attck_by_id.setdefault(tid, {"id": tid, "tactic": "", "technique": title, "subtechnique": ""})

        # 1b. BCryptDecrypt + browser credential database strings -> T1555.003 (Chrome v80+ AES-GCM stealer)
        if not has_dpapi_or_browser and browser_str_hits and ("bcryptdecrypt" in imp_names or len(browser_str_hits) >= 2):
            title = "Browser Credential Store Targeting / Decryption (Local State / Login Data / Cookies)"
            ns = "collection/credentials/browser"
            tids = ["T1555.003"]
            mbc_ids = _register_mbc([("B0028", "Credential Access", "Steal Credentials", "Web Browser")])
            matched_items = (["bcryptdecrypt"] if "bcryptdecrypt" in imp_names else []) + [
                f"str:{s}" for s in browser_str_hits[:8]
            ]
            capabilities.append(
                {
                    "name": title,
                    "namespace": ns,
                    "scope": "imports+strings",
                    "match_count": len(matched_items),
                    "addresses": matched_items,
                    "attck": tids,
                    "mbc": mbc_ids,
                }
            )
            rule_matches.append({"rule": title, "namespace": ns, "matched_strings": browser_str_hits, "source": "stealer_cluster"})
            attck_by_id.setdefault("T1555.003", {"id": "T1555.003", "tactic": "Credential Access", "technique": title, "subtechnique": ""})

        # 1c. Discord token paths & Crypto wallet paths/IDs -> T1555 / T1005 / MBC "Steal Credentials"
        if discord_str_hits or wallet_str_hits:
            combined_hits = [f"discord:{s}" for s in discord_str_hits] + [f"wallet:{s}" for s in wallet_str_hits]
            title = "Discord Token / Cryptocurrency Wallet Credential Targeting"
            ns = "collection/credentials/token-wallet"
            tids = ["T1555", "T1005"]
            mbc_ids = _register_mbc([("B0028", "Credential Access", "Steal Credentials", "Token / Wallet")])
            capabilities.append(
                {
                    "name": title,
                    "namespace": ns,
                    "scope": "strings",
                    "match_count": len(combined_hits),
                    "addresses": combined_hits[:20],
                    "attck": tids,
                    "mbc": mbc_ids,
                }
            )
            rule_matches.append({"rule": title, "namespace": ns, "matched_strings": combined_hits[:20], "source": "stealer_cluster"})
            attck_by_id.setdefault("T1555", {"id": "T1555", "tactic": "Credential Access", "technique": title, "subtechnique": ""})
            attck_by_id.setdefault("T1005", {"id": "T1005", "tactic": "Collection", "technique": "Data from Local System (Tokens/Wallets)", "subtechnique": ""})

        # 1d. Game overlay / ImGui (d3d11 + dwmapi + imm32) -> informational, NO ATT&CK
        overlay_dll_hits = sorted(imp_dlls.intersection({"d3d11", "dwmapi", "imm32"}))
        has_imgui_str = bool(raw_low and (b"dear imgui" in raw_low or b"imgui_impl_dx11" in raw_low or b"imgui_impl_win32" in raw_low))
        if len(overlay_dll_hits) == 3 or (has_imgui_str and "d3d11" in imp_dlls):
            title = "Game overlay / ImGui"
            ns = "gui/overlay"
            overlay_refs = [f"dll:{d}.dll" for d in overlay_dll_hits] + (["str:imgui"] if has_imgui_str else [])
            capabilities.append(
                {
                    "name": title,
                    "namespace": ns,
                    "scope": "imports",
                    "match_count": len(overlay_refs),
                    "addresses": overlay_refs,
                    "attck": [],
                    "mbc": [],
                }
            )
            rule_matches.append({"rule": title, "namespace": ns, "matched_dlls": overlay_dll_hits, "source": "overlay_cluster"})

        # 2. Manifest UAC & TLS Callback metadata signals
        headers = dict(triage_ev.facets.get("headers") or {})
        manifest = dict(triage_ev.facets.get("manifest") or headers.get("manifest") or {})
        exec_level = str(manifest.get("requested_execution_level") or headers.get("uac_execution_level") or "")
        if exec_level == "requireAdministrator":
            tid = "T1548.002"
            title = "Requests Administrator Elevation via Embedded Windows Manifest (requireAdministrator)"
            capabilities.append(
                {
                    "name": title,
                    "namespace": "host-interaction/uac/elevation",
                    "scope": "manifest",
                    "match_count": 1,
                    "addresses": ["RT_MANIFEST"],
                    "attck": [tid],
                    "mbc": [],
                }
            )
            rule_matches.append({"rule": title, "namespace": "host-interaction/uac/elevation", "source": "pe_manifest"})
            attck_by_id.setdefault(tid, {"id": tid, "tactic": "Privilege Escalation", "technique": title, "subtechnique": ""})

        tls_callbacks = list(triage_ev.facets.get("tls_callbacks") or headers.get("tls_callbacks") or [])
        if tls_callbacks:
            tid = "T1622"
            title = f"PE TLS Callbacks Registered ({len(tls_callbacks)} pre-entry point callback(s))"
            cb_addrs = [str(cb.get("va") if isinstance(cb, dict) else cb) for cb in tls_callbacks[:10]]
            capabilities.append(
                {
                    "name": title,
                    "namespace": "anti-analysis/tls-callback",
                    "scope": "pe_header",
                    "match_count": len(tls_callbacks),
                    "addresses": cb_addrs,
                    "attck": [tid],
                    "mbc": [],
                }
            )
            rule_matches.append({"rule": title, "namespace": "anti-analysis/tls-callback", "source": "pe_tls"})
            attck_by_id.setdefault(tid, {"id": tid, "tactic": "Defense Evasion", "technique": title, "subtechnique": ""})

        return capabilities, attck_by_id, mbc_by_id, rule_matches

    def _merge_complementary_clusters(
        self,
        *,
        case: Case,
        capabilities: list[dict[str, Any]],
        attck: list[dict[str, Any]],
        mbc: list[dict[str, Any]],
        rule_matches: list[dict[str, Any]],
    ) -> None:
        """Merge heuristic clusters into full capa output without duplicating techniques/capabilities capa already found."""
        try:
            extra_caps, extra_attck, extra_mbc, extra_matches = self._collect_heuristic_clusters(case)
        except Exception:
            return

        existing_attck_ids = {str(a.get("id") or "").upper() for a in attck if isinstance(a, dict)}
        existing_mbc_ids = {str(m.get("id") or "").upper() for m in mbc if isinstance(m, dict)}
        existing_cap_names = {str(c.get("name") or "").lower() for c in capabilities if isinstance(c, dict)}
        existing_namespaces = {str(c.get("namespace") or "").lower() for c in capabilities if isinstance(c, dict)}

        match_by_rule = {str(rm.get("rule") or ""): rm for rm in extra_matches}

        for cap in extra_caps:
            cname_low = str(cap.get("name") or "").lower()
            c_ns = str(cap.get("namespace") or "").lower()
            c_tids = [str(t).upper() for t in (cap.get("attck") or []) if t]
            # Skip if capa already covered ALL ATT&CK IDs of this cluster (except informational overlay which has none)
            if cname_low in existing_cap_names:
                continue
            if c_tids and all(tid in existing_attck_ids for tid in c_tids):
                continue
            if not c_tids and c_ns in existing_namespaces:
                continue

            capabilities.append(cap)
            existing_cap_names.add(cname_low)
            existing_namespaces.add(c_ns)
            rm = match_by_rule.get(str(cap.get("name") or ""))
            if rm is not None:
                rule_matches.append(rm)
            for tid in c_tids:
                if tid not in existing_attck_ids and tid in extra_attck:
                    attck.append(extra_attck[tid])
                    existing_attck_ids.add(tid)
            for mid in cap.get("mbc") or []:
                mid_u = str(mid).upper()
                if mid_u not in existing_mbc_ids and mid in extra_mbc:
                    mbc.append(extra_mbc[mid])
                    existing_mbc_ids.add(mid_u)

        attck.sort(key=lambda x: str(x.get("id") or ""))
        mbc.sort(key=lambda x: str(x.get("id") or ""))

    def _run_fallback(self, *, case: Case, reason: str, t0: float, fast_path: bool = False) -> Evidence:
        capabilities: list[dict[str, Any]] = []
        attck_by_id: dict[str, dict[str, Any]] = {}
        mbc_by_id: dict[str, dict[str, Any]] = {}
        rule_matches: list[dict[str, Any]] = []
        limitations = [reason]

        # 1. YARA capabilities (+ anti_analysis when on packed/VM fast-path)
        yara_cap = self.capabilities.get_engine("yara")
        if yara_cap and yara_cap.available:
            yara_cats = ("capabilities", "anti_analysis") if fast_path else ("capabilities",)
            seen_rules: set[str] = set()
            for ycat in yara_cats:
                try:
                    yev = self.yara_analyzer.scan(case, category=ycat, persist_evidence=False)
                    for m in yev.facets.get("matches") or []:
                        rname = str(m.get("rule") or "")
                        if not rname or rname in seen_rules:
                            continue
                        seen_rules.add(rname)
                        raw_tid = str(m.get("mitre_attack") or "").strip()
                        tids = [t.strip() for t in raw_tid.replace(";", ",").split(",") if t.strip()]
                        capabilities.append(
                            {
                                "name": rname,
                                "namespace": f"yara/{ycat}",
                                "scope": "file",
                                "match_count": len(m.get("strings") or []),
                                "addresses": [s["offset"] for s in (m.get("strings") or [])[:10]],
                                "attck": tids,
                                "mbc": [],
                            }
                        )
                        rule_matches.append({"rule": rname, "namespace": f"yara/{ycat}", "source": "yara"})
                        for tid in tids:
                            attck_by_id[tid] = {
                                "id": tid,
                                "tactic": "",
                                "technique": str(m.get("description") or rname),
                                "subtechnique": "",
                            }
                except Exception as exc:
                    limitations.append(f"YARA {ycat} fallback failed: {exc}")

        # 2. Import + string + overlay + PE manifest/TLS heuristic clusters (shared with full capa complement)
        h_caps, h_attck, h_mbc, h_matches = self._collect_heuristic_clusters(case)
        capabilities.extend(h_caps)
        rule_matches.extend(h_matches)
        for tid, aobj in h_attck.items():
            attck_by_id.setdefault(tid, aobj)
        for mid, mobj in h_mbc.items():
            mbc_by_id.setdefault(mid, mobj)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        attck_list = sorted(attck_by_id.values(), key=lambda x: x["id"])
        mbc_list = sorted(mbc_by_id.values(), key=lambda x: x["id"])
        facets = {
            "capabilities": capabilities,
            "attck_techniques": attck_list,
            "mbc_behaviors": mbc_list,
            "rule_matches": rule_matches,
        }
        summary = {
            "capabilities_count": len(capabilities),
            "attck_count": len(attck_list),
            "mbc_count": len(mbc_list),
            "top_capabilities": [c["name"] for c in capabilities[:15]],
            "attck_ids": [a["id"] for a in attck_list[:20]],
            "mbc_ids": [m["id"] for m in mbc_list[:20]],
            "fallback_mode": True,
            "fast_path": fast_path,
            "force_available": True,
        }
        seed = "fast_path" if fast_path else "fallback"
        ev_id = self.evidence_store.generate_evidence_id("analyze_capabilities", case.target.sha256, seed=seed)
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.DEGRADED,
            provenance=Provenance(
                tool_name="analyze_capabilities",
                engine="yara_capabilities+import_heuristics",
                engine_version="fallback",
                fallback_used=True,
                fallback_reason=reason,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)
