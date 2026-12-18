"""Configuration and workspace discovery for ReAtlas."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _env_path(name: str) -> Path | None:
    raw = os.environ.get(name, "").strip()
    return Path(raw).expanduser() if raw else None


def _default_tools_dir() -> Path:
    """Resolve `../tools/` relative to the `reatlas/` project root when present."""
    env_tools = _env_path("REATLAS_TOOLS_DIR")
    if env_tools is not None:
        return env_tools

    # Package file is <workspace>/reatlas/reatlas/core/config.py
    # Project root is <workspace>/reatlas; workspace root is <workspace>.
    project_root = Path(__file__).resolve().parents[2]
    workspace_tools = project_root.parent / "tools"
    if workspace_tools.is_dir():
        return workspace_tools

    cwd_tools = Path.cwd() / "tools"
    if cwd_tools.is_dir():
        return cwd_tools

    return workspace_tools


@dataclass(slots=True)
class ReAtlasConfig:
    """Central runtime configuration for ReAtlas."""

    home_dir: Path = field(default_factory=lambda: _env_path("REATLAS_HOME") or (Path.home() / ".reatlas"))
    tools_dir: Path = field(default_factory=_default_tools_dir)

    # Response context-budget limits (MCP anti-overflow)
    soft_limit_chars: int = field(default_factory=lambda: _env_int("REATLAS_SOFT_LIMIT_CHARS", 8000, minimum=512))
    hard_limit_bytes: int = field(default_factory=lambda: _env_int("REATLAS_HARD_LIMIT_BYTES", 32768, minimum=1024))

    # Execution & safety limits
    default_timeout_sec: int = field(default_factory=lambda: _env_int("REATLAS_DEFAULT_TIMEOUT", 120, minimum=5))
    max_file_size_bytes: int = field(
        default_factory=lambda: _env_int("REATLAS_MAX_FILE_SIZE_MB", 256, minimum=1) * 1024 * 1024
    )
    max_decompress_bytes: int = field(
        default_factory=lambda: _env_int("REATLAS_MAX_DECOMPRESS_MB", 10, minimum=1) * 1024 * 1024
    )
    max_subprocess_output_bytes: int = field(
        default_factory=lambda: _env_int("REATLAS_MAX_SUBPROCESS_MB", 32, minimum=1) * 1024 * 1024
    )
    default_page_limit: int = 50
    max_page_limit: int = 500
    max_regex_length: int = 200

    # Explicit engine overrides via environment variables
    diec_path: Path | None = field(default_factory=lambda: _env_path("REATLAS_DIEC_PATH"))
    r2_path: Path | None = field(default_factory=lambda: _env_path("REATLAS_R2_PATH"))
    rabin2_path: Path | None = field(default_factory=lambda: _env_path("REATLAS_RABIN2_PATH"))
    ghidra_home: Path | None = field(default_factory=lambda: _env_path("REATLAS_GHIDRA_HOME"))
    ghidra_java_home: Path | None = field(default_factory=lambda: _env_path("REATLAS_GHIDRA_JAVA_HOME"))
    ghidra_projects_dir_override: Path | None = field(
        default_factory=lambda: _env_path("REATLAS_GHIDRA_PROJECTS_DIR")
    )
    jadx_path: Path | None = field(default_factory=lambda: _env_path("REATLAS_JADX_PATH"))
    ilspy_path: Path | None = field(default_factory=lambda: _env_path("REATLAS_ILSPY_PATH"))
    capa_rules_dir: Path | None = field(default_factory=lambda: _env_path("REATLAS_CAPA_RULES_DIR"))
    capa_sigs_dir: Path | None = field(default_factory=lambda: _env_path("REATLAS_CAPA_SIGS_DIR"))
    benign_dir: Path | None = field(default_factory=lambda: _env_path("REATLAS_BENIGN_DIR"))
    health_cache_ttl_sec: int = field(
        default_factory=lambda: _env_int("REATLAS_HEALTH_CACHE_TTL_SEC", 3600, minimum=10)
    )

    # Opt-in hash-only reputation API keys (OFF by default; never upload files)
    mb_api_key: str | None = field(default_factory=lambda: os.environ.get("REATLAS_MB_API_KEY", "").strip() or None)
    vt_api_key: str | None = field(default_factory=lambda: os.environ.get("REATLAS_VT_API_KEY", "").strip() or None)

    # Opt-in isolated function emulation (Block 13, E1). OFF by default: the only feature that runs target code
    # (inside Unicorn, no real syscalls). Only the operator can enable it via the environment, never a tool argument.
    emulation_enabled: bool = field(default_factory=lambda: _env_flag("REATLAS_ENABLE_EMULATION"))

    # Optional allowlist for strict multi-tenant or HTTP server deployments
    allowed_roots: list[Path] = field(default_factory=list)

    @property
    def cases_dir(self) -> Path:
        return self.home_dir / "cases"

    @property
    def cache_dir(self) -> Path:
        return self.home_dir / "cache"

    @property
    def ghidra_projects_dir(self) -> Path:
        if self.ghidra_projects_dir_override is not None:
            return self.ghidra_projects_dir_override
        return self.cache_dir / "ghidra"

    @property
    def package_root(self) -> Path:
        return Path(__file__).resolve().parents[1]

    @property
    def playbooks_dir(self) -> Path:
        return self.package_root / "playbooks"

    @property
    def rules_dir(self) -> Path:
        return self.package_root / "rules"

    def ensure_dirs(self) -> None:
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)


_DEFAULT_CONFIG: ReAtlasConfig | None = None


def get_config(*, reload: bool = False) -> ReAtlasConfig:
    """Return the process-wide configuration instance."""
    global _DEFAULT_CONFIG
    if _DEFAULT_CONFIG is None or reload:
        _DEFAULT_CONFIG = ReAtlasConfig()
    return _DEFAULT_CONFIG
