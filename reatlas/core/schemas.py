"""Fixed Pydantic v2 data schemas and epistemic invariants for ReAtlas."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class TargetKind(str, Enum):
    NATIVE_PE = "native_pe"
    NATIVE_ELF = "native_elf"
    NATIVE_MACHO = "native_macho"
    DOTNET = "dotnet"
    ANDROID_APK = "android_apk"
    SCRIPT = "script"
    ARCHIVE = "archive"
    UNKNOWN = "unknown"


class TargetArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    filename: str
    size_bytes: int = Field(ge=0)
    mtime: float | None = None
    md5: str
    sha1: str
    sha256: str
    target_kind: TargetKind = TargetKind.UNKNOWN
    arch: str | None = None
    is_packed_or_vm: bool = False
    detected_protector: str | None = None
    is_memory_dump: bool = False
    runtime_language: str | None = None
    previous_paths: list[dict[str, Any]] = Field(default_factory=list)
    # Block 13 (A4): same-SHA-256 copies used for a single call (staging, ASCII copies) without rebinding identity.
    alternate_paths: list[dict[str, Any]] = Field(default_factory=list)


class CasePhase(str, Enum):
    INTAKE = "intake"
    TRIAGE = "triage"
    DETECTION = "detection"
    DEEP_ANALYSIS = "deep_analysis"
    REPORTING = "reporting"
    CLOSED = "closed"


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    case_id: str
    name: str
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    phase: CasePhase = CasePhase.INTAKE
    recommended_playbook: str | None = None
    target: TargetArtifact
    evidence_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    notes: list[dict[str, Any]] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
    degraded_engines: list[str] = Field(default_factory=list)
    parent_case_id: str | None = None
    relation_to_parent: str | None = None
    child_cases: list[dict[str, Any]] = Field(default_factory=list)

    # Block 13 (A4): per-call path override. When set, `target.path` points to a same-SHA-256 alternate copy for
    # this call only; `CaseStore` always persists the canonical path stored here.
    _canonical_path: str | None = PrivateAttr(default=None)
    _canonical_filename: str | None = PrivateAttr(default=None)

    @property
    def canonical_target_path(self) -> str:
        return self._canonical_path or self.target.path


class CompletenessStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    TRUNCATED = "truncated"
    DEGRADED = "degraded"


class Provenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str
    engine: str
    engine_version: str | None = None
    fallback_used: bool = False
    fallback_reason: str | None = None
    duration_ms: int = Field(default=0, ge=0)


class FacetDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    item_kind: Literal["list", "text_lines", "object"]
    total_items: int = Field(ge=0)


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    evidence_id: str
    case_id: str
    target_sha256: str
    created_at: datetime = Field(default_factory=utc_now)
    completeness: CompletenessStatus
    provenance: Provenance
    summary: dict[str, Any] = Field(default_factory=dict)
    facets: dict[str, Any] = Field(default_factory=dict)
    facet_index: list[FacetDescriptor] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class EpistemicKind(str, Enum):
    OBSERVATION = "observation"
    INFERENCE = "inference"
    UNKNOWN = "unknown"


class FindingSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(str, Enum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    SUPERSEDED = "superseded"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    case_id: str
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    epistemic_kind: EpistemicKind
    category: str
    title: str
    detail: str
    severity: FindingSeverity = FindingSeverity.INFO
    confidence: float = Field(ge=0.0, le=1.0)
    status: FindingStatus = FindingStatus.OPEN
    evidence_ids: list[str] = Field(default_factory=list)
    locations: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    superseded_by: str | None = None

    @model_validator(mode="after")
    def _enforce_epistemic_evidence_anchor(self) -> Finding:
        """Anti-hallucination invariant: OBSERVATION and INFERENCE must cite >=1 evidence_id."""
        cleaned = [eid.strip() for eid in self.evidence_ids if eid and eid.strip()]
        self.evidence_ids = cleaned
        if self.epistemic_kind in (EpistemicKind.OBSERVATION, EpistemicKind.INFERENCE) and not cleaned:
            raise ValueError(
                f"Finding with epistemic_kind='{self.epistemic_kind.value}' requires at least one evidence_id. "
                "Use epistemic_kind='unknown' for unverified gaps or attach a valid evidence_id."
            )
        return self


class NextCallHint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str = "inspect_evidence"
    arguments: dict[str, Any] = Field(default_factory=dict)


class PaginatedResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    facet: str
    offset: int = Field(ge=0)
    limit: int = Field(ge=1)
    returned_items: int = Field(ge=0)
    total_items: int = Field(ge=0)
    filtered_items: int = Field(ge=0)
    has_more: bool
    next_offset: int | None = None
    next_call: NextCallHint | None = None
    items: list[Any] = Field(default_factory=list)
    note: str | None = None


class ToolError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    retryable: bool = False
    recovery_hint: str | None = None


class ToolEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ok: bool
    tool: str
    case_id: str | None = None
    evidence_id: str | None = None
    completeness: CompletenessStatus | None = None
    summary: dict[str, Any] | None = None
    page: PaginatedResult | None = None
    facets_available: list[FacetDescriptor] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    next_call: NextCallHint | None = None
    error: ToolError | None = None


def build_facet_index(facets: dict[str, Any]) -> list[FacetDescriptor]:
    """Compute lightweight FacetDescriptor entries for any Evidence facets map."""
    descriptors: list[FacetDescriptor] = []
    for name, value in facets.items():
        if isinstance(value, list):
            descriptors.append(FacetDescriptor(name=name, item_kind="list", total_items=len(value)))
        elif isinstance(value, str):
            line_count = len(value.splitlines()) if value else 0
            descriptors.append(FacetDescriptor(name=name, item_kind="text_lines", total_items=line_count))
        elif isinstance(value, dict):
            descriptors.append(FacetDescriptor(name=name, item_kind="object", total_items=len(value)))
        else:
            descriptors.append(FacetDescriptor(name=name, item_kind="object", total_items=0 if value is None else 1))
    return descriptors
