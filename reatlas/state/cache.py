"""Content-addressed SHA-256 + engine-version analysis cache."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import utc_now

CACHE_FORMAT_VERSION = "1.0"


class ArtifactCache:
    """Gzip-compressed disk cache keyed by target SHA-256, tool, engine, and version."""

    def __init__(self, config: ReAtlasConfig | None = None) -> None:
        self.config = config or get_config()
        self.root = self.config.cache_dir / "artifacts"
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    @staticmethod
    def make_key(
        *,
        sha256: str,
        tool_name: str,
        engine: str,
        engine_version: str | None = None,
        profile: str = "default",
    ) -> str:
        raw = f"{sha256.lower()}|{tool_name}|{engine}|{engine_version or 'unknown'}|{profile}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _entry_path(self, sha256: str, cache_key: str) -> Path:
        prefix = sha256.lower()[:2] if len(sha256) >= 2 else "00"
        return self.root / prefix / f"{sha256.lower()[:16]}_{cache_key[:24]}.json.gz"

    def get(
        self,
        *,
        sha256: str,
        tool_name: str,
        engine: str,
        engine_version: str | None = None,
        profile: str = "default",
    ) -> dict[str, Any] | None:
        """Retrieve a cached payload if format version and metadata match."""
        key = self.make_key(
            sha256=sha256,
            tool_name=tool_name,
            engine=engine,
            engine_version=engine_version,
            profile=profile,
        )
        path = self._entry_path(sha256, key)
        if not path.is_file():
            return None
        with self._lock:
            try:
                with gzip.open(path, "rt", encoding="utf-8") as fh:
                    wrapper = json.load(fh)
                if wrapper.get("cache_format_version") != CACHE_FORMAT_VERSION:
                    return None
                if wrapper.get("cache_key") != key:
                    return None
                payload = wrapper.get("payload")
                return payload if isinstance(payload, dict) else None
            except Exception:
                return None

    def set(
        self,
        payload: dict[str, Any],
        *,
        sha256: str,
        tool_name: str,
        engine: str,
        engine_version: str | None = None,
        profile: str = "default",
    ) -> Path:
        """Atomically persist a derived analysis payload to the gzip disk cache."""
        key = self.make_key(
            sha256=sha256,
            tool_name=tool_name,
            engine=engine,
            engine_version=engine_version,
            profile=profile,
        )
        path = self._entry_path(sha256, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        wrapper = {
            "cache_format_version": CACHE_FORMAT_VERSION,
            "cache_key": key,
            "sha256": sha256.lower(),
            "tool_name": tool_name,
            "engine": engine,
            "engine_version": engine_version,
            "profile": profile,
            "cached_at": utc_now().isoformat(),
            "payload": payload,
        }

        with self._lock:
            fd, tmp_name = tempfile.mkstemp(prefix=".cache_", suffix=".tmp", dir=str(path.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as raw_fh:
                    with gzip.GzipFile(fileobj=raw_fh, mode="wb") as gz:
                        gz.write(json.dumps(wrapper, ensure_ascii=False, default=str).encode("utf-8"))
                    raw_fh.flush()
                    os.fsync(raw_fh.fileno())
                os.replace(tmp_path, path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            return path

    def invalidate_target(self, sha256: str) -> int:
        """Delete all cached entries for a given target SHA-256."""
        prefix = sha256.lower()[:2] if len(sha256) >= 2 else "00"
        bucket = self.root / prefix
        if not bucket.is_dir():
            return 0
        removed = 0
        with self._lock:
            for item in bucket.glob(f"{sha256.lower()[:16]}_*.json.gz"):
                item.unlink(missing_ok=True)
                removed += 1
        return removed
