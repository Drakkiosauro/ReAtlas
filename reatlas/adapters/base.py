"""Abstract base class for thin external RE engine adapters."""

from __future__ import annotations

from abc import ABC
from pathlib import Path
from typing import Mapping, Sequence

from reatlas.core.capabilities import CapabilityRegistry, EngineCapability
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.runner import SafeSubprocessRunner, SubprocessResult


class BaseAdapter(ABC):
    """Thin wrapper around an external CLI engine using `SafeSubprocessRunner`."""

    engine_name: str = ""

    def __init__(
        self,
        *,
        capabilities: CapabilityRegistry | None = None,
        config: ReAtlasConfig | None = None,
        runner: SafeSubprocessRunner | None = None,
    ) -> None:
        self.config = config or get_config()
        self.capabilities = capabilities or CapabilityRegistry(self.config)
        self.runner = runner or SafeSubprocessRunner(
            default_timeout_sec=self.config.default_timeout_sec,
            max_output_bytes=self.config.max_subprocess_output_bytes,
        )

    def probe(self, *, refresh: bool = False) -> EngineCapability:
        """Return the `EngineCapability` record for this adapter's primary binary."""
        cap = self.capabilities.get_engine(self.engine_name, refresh=refresh)
        if cap is None:
            return EngineCapability(
                name=self.engine_name,
                kind="external_tool",
                available=False,
                error=f"Engine '{self.engine_name}' not registered in CapabilityRegistry.",
            )
        return cap

    @property
    def is_available(self) -> bool:
        return self.probe().available

    @property
    def version(self) -> str | None:
        return self.probe().version

    @property
    def binary_path(self) -> Path | None:
        cap = self.probe()
        return Path(cap.path) if cap.available and cap.path else None

    def run(
        self,
        args: Sequence[str | Path],
        *,
        binary: Path | None = None,
        timeout_sec: int | None = None,
        cwd: Path | None = None,
        env_overrides: Mapping[str, str] | None = None,
        java_home: Path | None = None,
        prepend_path: Sequence[Path] | None = None,
    ) -> SubprocessResult:
        """Execute this adapter's binary safely (never `shell=True`, always `stdin=DEVNULL`)."""
        exe = binary or self.binary_path
        if exe is None or not exe.is_file():
            raise FileNotFoundError(
                f"Engine '{self.engine_name}' is not available (resolved path={exe})."
            )
        return self.runner.run(
            [exe, *args],
            timeout_sec=timeout_sec,
            cwd=cwd,
            env_overrides=env_overrides,
            java_home=java_home,
            prepend_path=prepend_path,
        )
