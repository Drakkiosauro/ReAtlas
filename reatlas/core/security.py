"""Path validation, hashing, decompression-bomb protection, and quick format detection."""

from __future__ import annotations

import gzip
import hashlib
import re
import zipfile
import zlib
from pathlib import Path
from typing import Literal

from reatlas.core.schemas import TargetKind

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-.]{0,127}$")
_SCRIPT_EXTENSIONS = {
    ".ps1",
    ".psm1",
    ".psd1",
    ".js",
    ".jse",
    ".mjs",
    ".cjs",
    ".vbs",
    ".vbe",
    ".bat",
    ".cmd",
    ".py",
    ".sh",
    ".hta",
    ".wsf",
}
_PE_CLR_OFFSET_MAGIC = b"BSJB"


class PathSecurityError(ValueError):
    """Raised when a path fails containment, traversal, or syntax checks."""


class FeatureDisabledError(RuntimeError):
    """An opt-in feature (e.g. function emulation) was requested but the operator has not enabled it."""


class FileLimitError(ValueError):
    """Raised when a file or decompressed payload exceeds configured safety bounds."""


class TargetVanishedError(FileNotFoundError):
    """Raised when a previously recorded Case target artifact disappears from disk (e.g. AV quarantine)."""

    def __init__(
        self,
        message: str,
        *,
        case_id: str | None = None,
        target_path: str | None = None,
        recovery_hint: str | None = None,
        defender_detection: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.case_id = case_id
        self.target_path = target_path
        self.recovery_hint = recovery_hint
        self.defender_detection = defender_detection


def sanitize_identifier(value: str, *, field_name: str = "identifier") -> str:
    """Validate an ASCII-only store identifier (case_id, evidence_id, finding_id)."""
    clean = (value or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean or "\x00" in clean:
        raise PathSecurityError(f"Invalid {field_name}: '{value}'.")
    if not _SAFE_ID_RE.match(clean):
        raise PathSecurityError(
            f"Invalid {field_name}: '{value}'. Only ASCII letters, digits, '_', '-', and '.' are allowed."
        )
    return clean


def ensure_within_directory(base_dir: Path, candidate: Path) -> Path:
    """Ensure `candidate` resolves strictly inside `base_dir` (defends against traversal/symlinks)."""
    base_resolved = base_dir.resolve()
    cand_resolved = candidate.resolve()
    try:
        cand_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise PathSecurityError(f"Path '{candidate}' escapes base directory '{base_dir}'.") from exc
    return cand_resolved


def validate_safe_path(
    raw_path: str | Path,
    *,
    allowed_roots: list[Path] | None = None,
    must_exist: bool = True,
    allow_dir: bool = False,
    max_file_size_bytes: int | None = None,
) -> Path:
    """Resolve and validate a target path against null bytes, traversal, allowlist, and size caps."""
    text = str(raw_path).strip()
    if not text or "\x00" in text:
        raise PathSecurityError("Empty or null-byte path rejected.")

    path = Path(text).expanduser()
    try:
        resolved = path.resolve(strict=must_exist)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Target path does not exist: {raw_path}") from exc
    except OSError as exc:
        raise PathSecurityError(f"Unable to resolve path '{raw_path}': {exc}") from exc

    if allowed_roots:
        matched = False
        for root in allowed_roots:
            try:
                resolved.relative_to(root.resolve())
                matched = True
                break
            except ValueError:
                continue
        if not matched:
            raise PathSecurityError(f"Access denied: '{resolved}' is outside allowed roots.")

    if must_exist:
        if resolved.is_dir() and not allow_dir:
            raise PathSecurityError(f"Expected a file but got a directory: '{resolved}'.")
        if resolved.is_file() and max_file_size_bytes is not None:
            size = resolved.stat().st_size
            if size > max_file_size_bytes:
                raise FileLimitError(
                    f"File size ({size} bytes) exceeds limit ({max_file_size_bytes} bytes): '{resolved}'."
                )

    return resolved


def compute_hashes(path: Path, *, chunk_size: int = 65536) -> dict[str, str | int]:
    """Stream-hash a file for MD5, SHA-1, SHA-256, and exact byte length."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    total = 0

    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size_bytes": total,
    }


def safe_decompress_bytes(
    data: bytes,
    *,
    method: Literal["gzip", "zlib", "raw_deflate"] = "gzip",
    max_bytes: int = 10 * 1024 * 1024,
) -> bytes:
    """Decompress bytes with a strict output cap to defend against decompression bombs."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive.")

    if method == "gzip":
        wbits = 16 + zlib.MAX_WBITS
    elif method == "zlib":
        wbits = zlib.MAX_WBITS
    elif method == "raw_deflate":
        wbits = -zlib.MAX_WBITS
    else:
        raise ValueError(f"Unsupported decompression method: {method}")

    if method == "gzip":
        # Validate header with gzip module via incremental streaming where possible
        try:
            with gzip.GzipFile(fileobj=_BytesView(data), mode="rb") as gz:
                out = gz.read(max_bytes + 1)
                if len(out) > max_bytes:
                    raise FileLimitError(f"Decompressed gzip output exceeds limit of {max_bytes} bytes.")
                return out
        except FileLimitError:
            raise
        except OSError:
            pass

    decompressor = zlib.decompressobj(wbits)
    out = decompressor.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or decompressor.unconsumed_tail:
        raise FileLimitError(f"Decompressed {method} output exceeds limit of {max_bytes} bytes.")
    tail = decompressor.flush(max(1, max_bytes - len(out) + 1))
    if len(out) + len(tail) > max_bytes:
        raise FileLimitError(f"Decompressed {method} output exceeds limit of {max_bytes} bytes.")
    return out + tail


class _BytesView:
    """Minimal file-like read wrapper for gzip.GzipFile without extra copies."""

    def __init__(self, data: bytes) -> None:
        self._data = memoryview(data)
        self._pos = 0

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            chunk = self._data[self._pos :].tobytes()
            self._pos = len(self._data)
            return chunk
        end = min(len(self._data), self._pos + size)
        chunk = self._data[self._pos : end].tobytes()
        self._pos = end
        return chunk

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._pos = max(0, min(len(self._data), offset))
        elif whence == 1:
            self._pos = max(0, min(len(self._data), self._pos + offset))
        elif whence == 2:
            self._pos = max(0, min(len(self._data), len(self._data) + offset))
        return self._pos

    def tell(self) -> int:
        return self._pos


def detect_target_kind_quick(path: Path) -> TargetKind:
    """Lightweight read-only magic/extension classifier for initial Case intake."""
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return TargetKind.UNKNOWN

    if len(head) >= 2 and head[:2] == b"MZ":
        # Quick heuristic for .NET CLR assembly vs native PE
        if _has_clr_marker(path, head):
            return TargetKind.DOTNET
        return TargetKind.NATIVE_PE

    if head.startswith(b"\x7fELF"):
        return TargetKind.NATIVE_ELF

    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        return TargetKind.NATIVE_MACHO

    if head.startswith(b"PK\x03\x04"):
        if _is_android_apk(path):
            return TargetKind.ANDROID_APK
        return TargetKind.ARCHIVE

    if head.startswith(b"Cr24"):
        return TargetKind.ARCHIVE

    if head.startswith(b"dex\n"):
        return TargetKind.ANDROID_APK

    suffix = path.suffix.lower()
    if suffix in _SCRIPT_EXTENSIONS:
        return TargetKind.SCRIPT

    # Check if text-like with script markers
    if head and _looks_like_text(head):
        sample = head.decode("utf-8", errors="ignore").lower()
        if any(
            marker in sample
            for marker in (
                "#!/",
                "powershell",
                "wscript.shell",
                "invoke-expression",
                "frombase64string",
                "activexobject",
                "function ",
                "import ",
                "@echo off",
            )
        ):
            return TargetKind.SCRIPT

    return TargetKind.UNKNOWN


def _has_clr_marker(path: Path, head: bytes) -> bool:
    """Check PE COM Descriptor directory or CLR metadata signature."""
    try:
        if len(head) >= 0x40:
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            if 0 < e_lfanew < 4096 - 256 and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                opt_offset = e_lfanew + 24
                magic = int.from_bytes(head[opt_offset : opt_offset + 2], "little")
                # DataDirectory[14] = CLR Runtime Header (8 bytes: RVA, Size)
                if magic == 0x10B:  # PE32
                    dd_start = opt_offset + 96
                elif magic == 0x20B:  # PE32+
                    dd_start = opt_offset + 112
                else:
                    dd_start = -1
                if dd_start > 0:
                    clr_entry_offset = dd_start + 14 * 8
                    if clr_entry_offset + 8 <= len(head):
                        clr_rva = int.from_bytes(head[clr_entry_offset : clr_entry_offset + 4], "little")
                        clr_size = int.from_bytes(head[clr_entry_offset + 4 : clr_entry_offset + 8], "little")
                        if clr_rva > 0 and clr_size > 0:
                            return True
        if _PE_CLR_OFFSET_MAGIC in head:
            return True
    except Exception:
        return False
    return False


def _is_android_apk(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist()[:500])
            if "AndroidManifest.xml" in names:
                return True
            if any(name.endswith(".dex") for name in names):
                return True
    except Exception:
        return False
    return False


def _looks_like_text(sample: bytes) -> bool:
    if b"\x00\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 128)
    return (printable / max(1, len(sample))) >= 0.85
