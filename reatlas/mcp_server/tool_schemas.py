"""Strict Pydantic v2 request schemas with tolerant alias normalization and unknown-key rejection (Block 12)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError


def _apply_aliases(
    raw: dict[str, Any],
    alias_map: dict[str, str],
    *,
    list_fields: frozenset[str] = frozenset(),
) -> tuple[dict[str, Any], dict[str, str]]:
    """Map tolerant aliases to canonical field names and record all transformations in `normalized_fields`."""
    out: dict[str, Any] = {}
    normalized: dict[str, str] = {}

    for k, v in raw.items():
        if v is None:
            continue
        canonical = alias_map.get(k, k)
        if canonical != k:
            if canonical in out and out[canonical] != v:
                raise ValueError(
                    f"Conflicting values supplied for canonical field '{canonical}' and alias '{k}'."
                )
            out[canonical] = v
            normalized[canonical] = f"aliased from '{k}'"
        else:
            out[k] = v

    for lf in list_fields:
        if lf in out and isinstance(out[lf], str):
            val = out[lf].strip()
            out[lf] = [val] if val else []
            normalized[lf] = f"wrapped single string into list ['{val}']"

    return out, normalized


def _format_pydantic_error(tool: str, exc: ValidationError) -> ValueError:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc") or ())
        etype = err.get("type") or ""
        msg = err.get("msg") or "invalid value"
        if etype == "extra_forbidden":
            parts.append(f"unknown field '{loc}' (ReAtlas strictly rejects unknown fields)")
        else:
            parts.append(f"field '{loc}': {msg}")
    return ValueError(f"Validation failed for '{tool}': {'; '.join(parts)}.")


class HuntDirectoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    root_path: str = Field(..., min_length=1)
    recursive: bool = True
    max_files: int = Field(default=2000, ge=1, le=10000)
    max_file_mb: float = Field(default=200.0, gt=0.0, le=2048.0)
    include_globs: list[str] | None = None
    exclude_globs: list[str] | None = None
    rules: str = "builtin"
    case_id: str | None = None
    include_recycle_bin: bool = False
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=200)


_HUNT_ALIASES: dict[str, str] = {
    "path": "root_path",
    "dir": "root_path",
    "directory": "root_path",
    "folder": "root_path",
    "rule": "rules",
    "yara_rules": "rules",
    "include": "include_globs",
    "exclude": "exclude_globs",
}


def parse_hunt_request(raw: dict[str, Any]) -> tuple[HuntDirectoryRequest, dict[str, str]]:
    mapped, norm = _apply_aliases(raw, _HUNT_ALIASES, list_fields=frozenset({"include_globs", "exclude_globs"}))
    try:
        return HuntDirectoryRequest.model_validate(mapped), norm
    except ValidationError as exc:
        raise _format_pydantic_error("hunt_directory", exc) from exc


class ExtractEmbeddedRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_path: str | None = None
    case_id: str | None = None
    extractors: list[str] | None = None
    max_items: int = Field(default=64, ge=1, le=128)
    max_total_mb: float = Field(default=128.0, gt=0.0, le=256.0)
    attach_children: bool = True
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=200)
    source_path: str | None = None


_EXTRACT_ALIASES: dict[str, str] = {
    "dump_path": "source_path",
    "dump_dir": "source_path",
    "source": "source_path",
    "path": "target_path",
    "file_path": "target_path",
    "extractor": "extractors",
    "mode": "extractors",
}


def parse_extract_request(raw: dict[str, Any]) -> tuple[ExtractEmbeddedRequest, dict[str, str]]:
    mapped, norm = _apply_aliases(raw, _EXTRACT_ALIASES, list_fields=frozenset({"extractors"}))
    try:
        return ExtractEmbeddedRequest.model_validate(mapped), norm
    except ValidationError as exc:
        raise _format_pydantic_error("extract_embedded", exc) from exc


class ReputationLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str | None = None
    target_path: str | None = None
    sha256: str | None = None
    online: bool = True
    refresh: bool = False


_REP_ALIASES: dict[str, str] = {
    "path": "target_path",
    "file_path": "target_path",
    "hash": "sha256",
    "file_hash": "sha256",
}


def parse_reputation_request(raw: dict[str, Any]) -> tuple[ReputationLookupRequest, dict[str, str]]:
    mapped, norm = _apply_aliases(raw, _REP_ALIASES)
    try:
        return ReputationLookupRequest.model_validate(mapped), norm
    except ValidationError as exc:
        raise _format_pydantic_error("reputation_lookup", exc) from exc


class DiffBinariesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_a: str = Field(..., min_length=1)
    target_b: str = Field(..., min_length=1)
    output_format: str = "json"
    output_path: str | None = None
    skip_capa: bool = False
    use_floss: bool = False
    mode: str = Field(default="full", pattern="^(full|unpack_delta)$")


_DIFF_ALIASES: dict[str, str] = {
    "path_a": "target_a",
    "file_a": "target_a",
    "baseline": "target_a",
    "path_b": "target_b",
    "file_b": "target_b",
    "variant": "target_b",
    "format": "output_format",
    "floss": "use_floss",
}


def parse_diff_request(raw: dict[str, Any]) -> tuple[DiffBinariesRequest, dict[str, str]]:
    mapped, norm = _apply_aliases(raw, _DIFF_ALIASES)
    try:
        return DiffBinariesRequest.model_validate(mapped), norm
    except ValidationError as exc:
        raise _format_pydantic_error("diff_binaries", exc) from exc
