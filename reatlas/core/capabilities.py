"""Automatic engine capability discovery and graceful fallback chains."""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.runner import SafeSubprocessRunner

_JAVA_MAJOR_RE = re.compile(r'version\s+"(\d+)(?:\.\d+)*')


class EngineCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: str  # "python_lib" | "external_tool" | "asset"
    available: bool
    functional: bool | Literal["unknown"] = "unknown"
    functional_error: str | None = None
    version: str | None = None
    path: str | None = None
    source: str | None = None  # "env" | "workspace_tools" | "venv" | "path" | "default_dir" | "import"
    details: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class FallbackChainStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str
    active_engine: str
    degraded: bool
    chain: list[str]
    notes: str | None = None


class CapabilityReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str
    python_version: str
    tools_dir: str
    engines: dict[str, EngineCapability]
    fallback_chains: list[FallbackChainStatus]
    ready_count: int
    total_count: int


class CapabilityRegistry:
    """Probes Python analysis libraries, external RE engines, and rule/signature assets."""

    _PYTHON_LIB_SPECS: dict[str, tuple[str, str]] = {
        "lief": ("lief", "lief"),
        "pefile": ("pefile", "pefile"),
        "yara": ("yara", "yara-python"),
        "capstone": ("capstone", "capstone"),
        "r2pipe": ("r2pipe", "r2pipe"),
        "flare_capa": ("capa", "flare-capa"),
        "flare_floss": ("floss", "flare-floss"),
        "dnfile": ("dnfile", "dnfile"),
        "dncil": ("dncil", "dncil"),
        "mcp": ("mcp", "mcp"),
        "unicorn": ("unicorn", "unicorn"),  # optional [emu] extra; only used by opt-in emulation
    }

    _ALL_ENGINE_KEYS: tuple[str, ...] = (
        "lief",
        "pefile",
        "yara",
        "capstone",
        "r2pipe",
        "flare_capa",
        "flare_floss",
        "dnfile",
        "dncil",
        "mcp",
        "diec",
        "radare2",
        "rabin2",
        "jdk25",
        "ghidra",
        "jadx",
        "ilspycmd",
        "capa_cli",
        "floss_cli",
        "capa_rules",
        "capa_sigs",
        "unicorn",
    )

    def __init__(self, config: ReAtlasConfig | None = None) -> None:
        self.config = config or get_config()
        self.runner = SafeSubprocessRunner(default_timeout_sec=15)
        self._cached_report: CapabilityReport | None = None
        self._engine_cache: dict[str, EngineCapability] = {}

    def _probe_single_engine(
        self,
        name: str,
        *,
        run_smoke_tests: bool = False,
        force_smoke: bool = False,
    ) -> EngineCapability | None:
        if name in self._PYTHON_LIB_SPECS:
            mod_name, dist_name = self._PYTHON_LIB_SPECS[name]
            return self._probe_python_lib(name, mod_name, dist_name)
        if name == "diec":
            return self._probe_diec()
        if name == "radare2":
            return self._probe_radare2()
        if name == "rabin2":
            return self._probe_rabin2()
        if name == "jdk25":
            return self._probe_jdk25()
        if name == "ghidra":
            jdk_cap = self.get_engine("jdk25") or self._probe_jdk25()
            return self._probe_ghidra(jdk_cap, run_smoke=run_smoke_tests, force_smoke=force_smoke)
        if name == "jadx":
            return self._probe_jadx()
        if name == "ilspycmd":
            return self._probe_ilspycmd()
        if name == "capa_cli":
            return self._probe_venv_or_path_cli("capa_cli", "capa")
        if name == "floss_cli":
            return self._probe_venv_or_path_cli("floss_cli", "floss")
        if name == "capa_rules":
            return self._probe_asset_dir(
                "capa_rules",
                override=self.config.capa_rules_dir,
                workspace_rel="capa-rules",
                glob_pattern="*.yml",
            )
        if name == "capa_sigs":
            return self._probe_asset_dir(
                "capa_sigs",
                override=self.config.capa_sigs_dir,
                workspace_rel="capa-sigs",
                glob_pattern="*.sig",
            )
        return None

    def probe(self, *, refresh: bool = False, run_smoke_tests: bool | None = None) -> CapabilityReport:
        """Probe all engines (reusing per-engine cache unless `refresh=True`).

        When `refresh=True` or `run_smoke_tests=True`, executes real cheap smoke tests
        (e.g. Ghidra minimal synthetic PE64 import in the effective projects root) and caches
        results with TTL in `<cache_dir>/engine_health_cache.json`.
        """
        do_smoke = bool(refresh) if run_smoke_tests is None else bool(run_smoke_tests)
        if self._cached_report is not None and not refresh and not do_smoke:
            return self._cached_report
        if refresh:
            self._engine_cache.clear()
        elif do_smoke:
            # Force re-evaluating ghidra with smoke check while keeping fast probes cached
            self._engine_cache.pop("ghidra", None)

        engines: dict[str, EngineCapability] = {}
        for key in self._ALL_ENGINE_KEYS:
            cap = self._engine_cache.get(key)
            if cap is None:
                cap = self._probe_single_engine(key, run_smoke_tests=do_smoke, force_smoke=bool(refresh))
                if cap is not None:
                    self._engine_cache[key] = cap
            if cap is not None:
                engines[key] = cap

        chains = self._build_fallback_chains(engines)
        ready_count = sum(1 for cap in engines.values() if cap.available and cap.functional is not False)

        report = CapabilityReport(
            platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
            python_version=platform.python_version(),
            tools_dir=str(self.config.tools_dir),
            engines=engines,
            fallback_chains=chains,
            ready_count=ready_count,
            total_count=len(engines),
        )
        self._cached_report = report
        return report

    def get_engine(self, name: str, *, refresh: bool = False) -> EngineCapability | None:
        """Lazily probe only the requested engine (avoids full-suite CLI spawns on fast paths)."""
        if not refresh:
            if name in self._engine_cache:
                return self._engine_cache[name]
            if self._cached_report is not None:
                return self._cached_report.engines.get(name)
        cap = self._probe_single_engine(name, run_smoke_tests=bool(refresh), force_smoke=bool(refresh))
        if cap is not None:
            self._engine_cache[name] = cap
            if refresh and self._cached_report is not None:
                self._cached_report.engines[name] = cap
        return cap

    # ------------------------------------------------------------------
    # Disk-backed TTL health cache for expensive smoke tests
    # ------------------------------------------------------------------
    @property
    def _health_cache_path(self) -> Path:
        return self.config.cache_dir / "engine_health_cache.json"

    def _read_health_cache(self, cache_key: str) -> dict[str, Any] | None:
        path = self._health_cache_path
        if not path.is_file():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return None
            entry = raw.get(cache_key)
            if not isinstance(entry, dict):
                return None
            checked_at = float(entry.get("checked_at", 0.0))
            if (time.time() - checked_at) > float(self.config.health_cache_ttl_sec):
                return None
            return entry
        except Exception:
            return None

    def _write_health_cache(self, cache_key: str, entry: dict[str, Any]) -> None:
        path = self._health_cache_path
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            existing: dict[str, Any] = {}
            if path.is_file():
                try:
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        existing = loaded
                except Exception:
                    existing = {}
            existing[cache_key] = {**entry, "checked_at": time.time()}
            # Bound cache file size to latest 32 keys
            if len(existing) > 32:
                ordered = sorted(existing.items(), key=lambda kv: float((kv[1] or {}).get("checked_at", 0.0)), reverse=True)
                existing = dict(ordered[:32])
            path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
        except Exception:
            pass

    def _run_ghidra_smoke_test(self, ghidra_cap: EngineCapability) -> tuple[bool, str | None]:
        """Run GhidraAdapter.smoke_test() against the exact effective projects directory."""
        from reatlas.adapters.ghidra_adapter import GhidraAdapter

        self._engine_cache["ghidra"] = ghidra_cap
        adapter = GhidraAdapter(capabilities=self, config=self.config)
        return adapter.smoke_test(timeout_sec=60)

    def _probe_python_lib(self, name: str, module_name: str, dist_name: str) -> EngineCapability:
        try:
            mod = importlib.import_module(module_name)
            version: str | None = None
            try:
                version = importlib.metadata.version(dist_name)
            except importlib.metadata.PackageNotFoundError:
                version = getattr(mod, "__version__", None)
            mod_file = getattr(mod, "__file__", None)
            return EngineCapability(
                name=name,
                kind="python_lib",
                available=True,
                functional=True,
                version=str(version) if version is not None else "installed",
                path=str(mod_file) if mod_file else None,
                source="import",
            )
        except Exception as exc:
            return EngineCapability(
                name=name,
                kind="python_lib",
                available=False,
                functional=False,
                functional_error=str(exc),
                error=str(exc),
            )

    def _probe_diec(self) -> EngineCapability:
        path, source = self._resolve_binary(
            override=self.config.diec_path,
            workspace_candidates=[
                self.config.tools_dir / "die" / "diec.exe",
                self.config.tools_dir / "die" / "diec",
            ],
            which_names=["diec", "diec.exe"],
        )
        if not path:
            return EngineCapability(
                name="diec",
                kind="external_tool",
                available=False,
                functional=False,
                functional_error="diec binary not found",
                error="diec binary not found",
            )
        res = self.runner.run([path, "--version"], timeout_sec=10)
        version = self._first_nonempty_line(res.stdout or res.stderr)
        err = None if res.returncode == 0 else (res.stderr.strip() or f"exit={res.returncode}")
        return EngineCapability(
            name="diec",
            kind="external_tool",
            available=res.returncode == 0,
            functional=res.returncode == 0,
            functional_error=err,
            version=version,
            path=str(path),
            source=source,
            error=err,
        )

    def _probe_radare2(self) -> EngineCapability:
        workspace_hits = sorted(self.config.tools_dir.glob("radare2/**/radare2.exe")) if self.config.tools_dir.is_dir() else []
        workspace_hits += sorted(self.config.tools_dir.glob("radare2/**/radare2")) if self.config.tools_dir.is_dir() else []
        path, source = self._resolve_binary(
            override=self.config.r2_path,
            workspace_candidates=workspace_hits,
            which_names=["radare2", "r2", "radare2.exe"],
        )
        if not path:
            return EngineCapability(
                name="radare2",
                kind="external_tool",
                available=False,
                functional=False,
                functional_error="radare2 not found",
                error="radare2 not found",
            )
        res = self.runner.run([path, "-v"], timeout_sec=10)
        version = self._first_nonempty_line(res.stdout or res.stderr)
        err = None if res.returncode == 0 else (res.stderr.strip() or f"exit={res.returncode}")
        return EngineCapability(
            name="radare2",
            kind="external_tool",
            available=res.returncode == 0,
            functional=res.returncode == 0,
            functional_error=err,
            version=version,
            path=str(path),
            source=source,
            error=err,
        )

    def _probe_rabin2(self) -> EngineCapability:
        workspace_hits = sorted(self.config.tools_dir.glob("radare2/**/rabin2.exe")) if self.config.tools_dir.is_dir() else []
        workspace_hits += sorted(self.config.tools_dir.glob("radare2/**/rabin2")) if self.config.tools_dir.is_dir() else []
        path, source = self._resolve_binary(
            override=self.config.rabin2_path,
            workspace_candidates=workspace_hits,
            which_names=["rabin2", "rabin2.exe"],
        )
        if not path:
            return EngineCapability(
                name="rabin2",
                kind="external_tool",
                available=False,
                functional=False,
                functional_error="rabin2 not found",
                error="rabin2 not found",
            )
        res = self.runner.run([path, "-v"], timeout_sec=10)
        version = self._first_nonempty_line(res.stdout or res.stderr)
        err = None if res.returncode == 0 else (res.stderr.strip() or f"exit={res.returncode}")
        return EngineCapability(
            name="rabin2",
            kind="external_tool",
            available=res.returncode == 0,
            functional=res.returncode == 0,
            functional_error=err,
            version=version,
            path=str(path),
            source=source,
            error=err,
        )

    def _probe_jdk25(self) -> EngineCapability:
        candidates: list[tuple[Path, str]] = []
        if self.config.ghidra_java_home is not None:
            candidates.append((self.config.ghidra_java_home, "env"))
        if self.config.tools_dir.is_dir():
            for java_exe in sorted(self.config.tools_dir.glob("jdk25/**/bin/java.exe")):
                candidates.append((java_exe.parents[1], "workspace_tools"))
            for java_bin in sorted(self.config.tools_dir.glob("jdk25/**/bin/java")):
                if java_bin.is_file():
                    candidates.append((java_bin.parents[1], "workspace_tools"))
        env_java = os.environ.get("JAVA_HOME", "").strip()
        if env_java:
            candidates.append((Path(env_java), "env"))

        for home, source in candidates:
            java_bin = home / "bin" / ("java.exe" if os.name == "nt" else "java")
            if not java_bin.is_file():
                continue
            res = self.runner.run([java_bin, "-version"], timeout_sec=10)
            combined = (res.stderr + "\n" + res.stdout).strip()
            match = _JAVA_MAJOR_RE.search(combined)
            major = int(match.group(1)) if match else 0
            if res.returncode == 0 and major >= 25:
                return EngineCapability(
                    name="jdk25",
                    kind="external_tool",
                    available=True,
                    functional=True,
                    version=self._first_nonempty_line(combined),
                    path=str(home),
                    source=source,
                    details={"major_version": major, "java_bin": str(java_bin)},
                )

        return EngineCapability(
            name="jdk25",
            kind="external_tool",
            available=False,
            functional=False,
            functional_error="JDK >= 25 not found (required by Ghidra 12.2)",
            error="JDK >= 25 not found (required by Ghidra 12.2)",
        )

    def _probe_ghidra(
        self,
        jdk25: EngineCapability,
        *,
        run_smoke: bool = False,
        force_smoke: bool = False,
    ) -> EngineCapability:
        candidates: list[tuple[Path, str]] = []
        if self.config.ghidra_home is not None:
            headless_name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
            candidates.append((self.config.ghidra_home / "support" / headless_name, "env"))
            if self.config.ghidra_home.is_file():
                candidates.append((self.config.ghidra_home, "env"))
        if self.config.tools_dir.is_dir():
            for bat in sorted(self.config.tools_dir.glob("ghidra/**/support/analyzeHeadless.bat")):
                candidates.append((bat, "workspace_tools"))
            for sh in sorted(self.config.tools_dir.glob("ghidra/**/support/analyzeHeadless")):
                if sh.is_file():
                    candidates.append((sh, "workspace_tools"))

        which_hit = shutil.which("analyzeHeadless.bat") or shutil.which("analyzeHeadless")
        if which_hit:
            candidates.append((Path(which_hit), "path"))

        for headless, source in candidates:
            if not headless.is_file():
                continue
            ghidra_root = headless.parents[1]
            app_props = ghidra_root / "Ghidra" / "application.properties"
            version = None
            min_java = 21
            if app_props.is_file():
                text = app_props.read_text(encoding="utf-8", errors="replace")
                for line in text.splitlines():
                    if line.startswith("application.version="):
                        version = line.split("=", 1)[1].strip()
                    elif line.startswith("application.java.min="):
                        try:
                            min_java = int(line.split("=", 1)[1].strip())
                        except ValueError:
                            pass

            jdk_ok = jdk25.available if min_java >= 25 else True
            err = None if jdk_ok else f"Ghidra {version} requires JDK {min_java}+ (tools/jdk25 not found)."
            base_cap = EngineCapability(
                name="ghidra",
                kind="external_tool",
                available=jdk_ok,
                functional="unknown" if jdk_ok else False,
                functional_error=None if jdk_ok else err,
                version=version or "installed",
                path=str(headless),
                source=source,
                details={
                    "ghidra_root": str(ghidra_root),
                    "required_java_min": min_java,
                    "java_home_for_ghidra": jdk25.path if jdk25.available else None,
                },
                error=err,
            )
            if not jdk_ok:
                return base_cap

            # Compute TTL health cache key bound to effective projects root
            from reatlas.adapters.ghidra_adapter import GhidraAdapter

            self._engine_cache["ghidra"] = base_cap
            adapter = GhidraAdapter(capabilities=self, config=self.config)
            eff_root, _ = adapter.resolve_projects_root()
            base_cap.details["projects_root"] = str(eff_root)

            key_raw = f"ghidra|{headless}|{version}|{jdk25.path}|{eff_root}"
            cache_key = hashlib.sha256(key_raw.encode("utf-8")).hexdigest()[:24]

            cached_entry = None if force_smoke else self._read_health_cache(cache_key)
            if cached_entry is not None:
                base_cap.functional = bool(cached_entry.get("functional", False))
                base_cap.functional_error = cached_entry.get("functional_error")
                return base_cap

            if run_smoke:
                ok, smoke_err = self._run_ghidra_smoke_test(base_cap)
                base_cap.functional = ok
                base_cap.functional_error = smoke_err
                self._write_health_cache(
                    cache_key,
                    {
                        "engine": "ghidra",
                        "functional": ok,
                        "functional_error": smoke_err,
                        "projects_root": str(eff_root),
                    },
                )
            return base_cap

        return EngineCapability(
            name="ghidra",
            kind="external_tool",
            available=False,
            functional=False,
            functional_error="analyzeHeadless not found",
            error="analyzeHeadless not found",
        )

    def _probe_jadx(self) -> EngineCapability:
        defaults = [
            Path(r"C:\tools\jadx\bin\jadx.bat"),
            self.config.tools_dir / "jadx" / "bin" / "jadx.bat",
            self.config.tools_dir / "jadx" / "bin" / "jadx",
        ]
        path, source = self._resolve_binary(
            override=self.config.jadx_path,
            workspace_candidates=defaults,
            which_names=["jadx.bat", "jadx"],
        )
        if not path:
            return EngineCapability(
                name="jadx",
                kind="external_tool",
                available=False,
                functional=False,
                functional_error="jadx not found",
                error="jadx not found",
            )
        res = self.runner.run([path, "--version"], timeout_sec=15, java_home=self.tools_java_home())
        version = self._first_nonempty_line(res.stdout or res.stderr)
        err = None if res.returncode == 0 else (res.stderr.strip() or f"exit={res.returncode}")
        return EngineCapability(
            name="jadx",
            kind="external_tool",
            available=res.returncode == 0,
            functional=res.returncode == 0,
            functional_error=err,
            version=version,
            path=str(path),
            source=source,
            error=err,
        )

    def tools_java_home(self) -> Path | None:
        """JAVA_HOME for Java CLIs (JADX) when the system has no Java: the JDK 25 found by `jdk25` (e.g. tools/jdk25)."""
        if os.environ.get("JAVA_HOME", "").strip() or shutil.which("java"):
            return None
        cap = self.get_engine("jdk25")
        return Path(cap.path) if cap is not None and cap.available and cap.path else None

    def _probe_ilspycmd(self) -> EngineCapability:
        dotnet_tools = Path.home() / ".dotnet" / "tools"
        defaults = [
            dotnet_tools / "ilspycmd.cmd",
            dotnet_tools / "ilspycmd.exe",
            dotnet_tools / "ilspycmd",
        ]
        path, source = self._resolve_binary(
            override=self.config.ilspy_path,
            workspace_candidates=defaults,
            which_names=["ilspycmd.cmd", "ilspycmd.exe", "ilspycmd"],
        )
        if not path:
            return EngineCapability(
                name="ilspycmd",
                kind="external_tool",
                available=False,
                functional=False,
                functional_error="ilspycmd not found",
                error="ilspycmd not found",
            )
        res = self.runner.run([path, "--version"], timeout_sec=15)
        version = self._first_nonempty_line(res.stdout or res.stderr)
        err = None if res.returncode == 0 else (res.stderr.strip() or f"exit={res.returncode}")
        return EngineCapability(
            name="ilspycmd",
            kind="external_tool",
            available=res.returncode == 0,
            functional=res.returncode == 0,
            functional_error=err,
            version=version,
            path=str(path),
            source=source,
            error=err,
        )

    def _probe_venv_or_path_cli(self, cap_name: str, exe_stem: str) -> EngineCapability:
        scripts_dir = Path(sys.executable).resolve().parent
        venv_candidates = [
            scripts_dir / f"{exe_stem}.exe",
            scripts_dir / exe_stem,
        ]
        path: Path | None = None
        source: str | None = None
        for cand in venv_candidates:
            if cand.is_file():
                path = cand
                source = "venv"
                break
        if path is None:
            hit = shutil.which(f"{exe_stem}.exe") or shutil.which(exe_stem)
            if hit:
                path = Path(hit)
                source = "path"
        if path is None:
            return EngineCapability(
                name=cap_name,
                kind="external_tool",
                available=False,
                functional=False,
                functional_error=f"{exe_stem} CLI not found",
                error=f"{exe_stem} CLI not found",
            )
        res = self.runner.run([path, "--version"], timeout_sec=20)
        version = self._first_nonempty_line(res.stdout or res.stderr)
        err = None if res.returncode == 0 else (res.stderr.strip() or f"exit={res.returncode}")
        return EngineCapability(
            name=cap_name,
            kind="external_tool",
            available=res.returncode == 0,
            functional=res.returncode == 0,
            functional_error=err,
            version=version,
            path=str(path),
            source=source,
            error=err,
        )

    def _probe_asset_dir(
        self,
        name: str,
        *,
        override: Path | None,
        workspace_rel: str,
        glob_pattern: str,
    ) -> EngineCapability:
        candidates: list[tuple[Path, str]] = []
        if override is not None:
            candidates.append((override, "env"))
        candidates.append((self.config.tools_dir / workspace_rel, "workspace_tools"))

        for directory, source in candidates:
            if directory.is_dir():
                count = sum(1 for _ in directory.rglob(glob_pattern))
                if count > 0:
                    return EngineCapability(
                        name=name,
                        kind="asset",
                        available=True,
                        functional=True,
                        version=f"{count} files ({glob_pattern})",
                        path=str(directory),
                        source=source,
                        details={"file_count": count, "pattern": glob_pattern},
                    )
        err = f"Directory '{workspace_rel}' with {glob_pattern} files not found."
        return EngineCapability(
            name=name,
            kind="asset",
            available=False,
            functional=False,
            functional_error=err,
            error=err,
        )

    def _resolve_binary(
        self,
        *,
        override: Path | None,
        workspace_candidates: list[Path],
        which_names: list[str],
    ) -> tuple[Path | None, str | None]:
        if override is not None and override.is_file():
            return override.resolve(), "env"
        for cand in workspace_candidates:
            if cand.is_file():
                src = "workspace_tools" if str(self.config.tools_dir) in str(cand) else "default_dir"
                return cand.resolve(), src
        for name in which_names:
            hit = shutil.which(name)
            if hit:
                return Path(hit).resolve(), "path"
        return None, None

    @staticmethod
    def _first_nonempty_line(text: str) -> str | None:
        for line in text.splitlines():
            clean = line.strip()
            if clean:
                return clean
        return None

    @staticmethod
    def _build_fallback_chains(e: dict[str, EngineCapability]) -> list[FallbackChainStatus]:
        def pick(domain: str, ordered: list[tuple[str, bool]], note_if_degraded: str | None) -> FallbackChainStatus:
            chain = [label for label, _ in ordered]
            for idx, (label, is_ok) in enumerate(ordered):
                if is_ok:
                    return FallbackChainStatus(
                        domain=domain,
                        active_engine=label,
                        degraded=idx > 0,
                        chain=chain,
                        notes=None if idx == 0 else note_if_degraded,
                    )
            return FallbackChainStatus(
                domain=domain,
                active_engine="unavailable",
                degraded=True,
                chain=chain,
                notes=note_if_degraded,
            )

        def _usable(cap: EngineCapability) -> bool:
            return bool(cap.available and cap.functional is not False)

        capa_full = _usable(e["capa_cli"]) and _usable(e["capa_rules"]) and _usable(e["capa_sigs"])
        floss_full = _usable(e["floss_cli"]) and _usable(e["flare_floss"])

        ghidra_cap = e["ghidra"]
        native_note = (
            f"Ghidra headless failed functional smoke test ({ghidra_cap.functional_error}); degrading to Radare2 or Capstone."
            if (ghidra_cap.available and ghidra_cap.functional is False)
            else "Ghidra headless unavailable; degrading to Radare2 or linear Capstone disassembly."
        )

        return [
            pick(
                "triage",
                [("lief", _usable(e["lief"])), ("pefile", _usable(e["pefile"])), ("struct_fallback", True)],
                "Using fallback binary header parser; some format details may be partial.",
            ),
            pick(
                "protections",
                [
                    ("diec", _usable(e["diec"])),
                    ("lief_pefile_yara_heuristics", _usable(e["lief"]) or _usable(e["pefile"]) or _usable(e["yara"])),
                    ("entropy_magic_fallback", True),
                ],
                "DIE unavailable; relying on entropy, section anomaly, and YARA packer heuristics.",
            ),
            pick(
                "yara",
                [("yara-python", _usable(e["yara"]))],
                "yara-python unavailable; YARA scanning disabled.",
            ),
            pick(
                "capabilities",
                [
                    ("flare-capa+rules+sigs", capa_full),
                    ("yara_capabilities+import_heuristics", _usable(e["yara"])),
                    ("import_heuristics", True),
                ],
                "Full capa requires CLI + capa-rules + capa-sigs; using YARA/import heuristics fallback.",
            ),
            pick(
                "strings_iocs",
                [("flare-floss", floss_full), ("native_utf8_utf16_extractor", True)],
                "FLOSS unavailable; static strings and IOC extraction still active.",
            ),
            pick(
                "native_code",
                [
                    ("ghidra_12_headless", _usable(e["ghidra"])),
                    ("radare2", _usable(e["radare2"])),
                    ("capstone", _usable(e["capstone"])),
                ],
                native_note,
            ),
            pick(
                "android_apk",
                [("jadx", _usable(e["jadx"])), ("zipfile_axml_dex_fallback", True)],
                "JADX unavailable; falling back to pure-Python ZIP/APK structural triage.",
            ),
            pick(
                "dotnet",
                [
                    ("ilspycmd+dnfile", _usable(e["ilspycmd"]) and _usable(e["dnfile"])),
                    ("ilspycmd", _usable(e["ilspycmd"])),
                    ("dnfile+dncil", _usable(e["dnfile"])),
                ],
                "ilspycmd unavailable; falling back to dnfile/dncil CLR metadata inspection.",
            ),
            pick(
                "obfuscated_script",
                [("static_script_analyzer", True)],
                None,
            ),
        ]
