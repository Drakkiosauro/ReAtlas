"""Context-budget enforcement middleware (8KB soft / 32KB hard) and structured errors."""

from __future__ import annotations

import json
from typing import Any, Callable, TypeVar

from pydantic import ValidationError

from reatlas.core.pagination import RegexValidationError
from reatlas.core.schemas import (
    CompletenessStatus,
    NextCallHint,
    ToolEnvelope,
    ToolError,
)
from reatlas.core.security import FeatureDisabledError, FileLimitError, PathSecurityError, TargetVanishedError
from reatlas.state.notebook import EvidenceAnchorError

T = TypeVar("T")


def make_error_envelope(
    tool: str,
    *,
    code: str,
    message: str,
    retryable: bool = False,
    recovery_hint: str | None = None,
    case_id: str | None = None,
) -> ToolEnvelope:
    """Build a uniform error `ToolEnvelope`."""
    return ToolEnvelope(
        ok=False,
        tool=tool,
        case_id=case_id,
        error=ToolError(
            code=code,
            message=message,
            retryable=retryable,
            recovery_hint=recovery_hint,
        ),
    )


def run_with_error_envelope(
    tool_name: str,
    fn: Callable[[], ToolEnvelope],
    *,
    case_id: str | None = None,
    soft_limit_chars: int = 8000,
    hard_limit_bytes: int = 32768,
    postprocess: Callable[[ToolEnvelope], ToolEnvelope] | None = None,
) -> ToolEnvelope:
    """Execute a tool handler, map domain exceptions to structured errors, and enforce budget.

    `postprocess` (Block 13) runs only on successful envelopes (e.g. to attach `new_leads_count` + top leads);
    failures inside it never break the tool result.
    """
    try:
        envelope = fn()
        if postprocess is not None and envelope.ok:
            try:
                envelope = postprocess(envelope)
            except Exception:  # pragma: no cover - enrichment must never break a tool
                pass
    except TargetVanishedError as exc:
        env = make_error_envelope(
            tool_name,
            code="TARGET_VANISHED",
            message=str(exc),
            retryable=True,
            recovery_hint=exc.recovery_hint
            or (
                "The target file disappeared during analysis (likely quarantined by antivirus/Defender). "
                "Copy the artifact to an isolated static-analysis folder and call `case_manage(action='rebind')`."
            ),
            case_id=exc.case_id or case_id,
        )
        if exc.defender_detection:
            env.summary = {"defender_detection": exc.defender_detection}
        return env
    except FileNotFoundError as exc:
        return make_error_envelope(
            tool_name,
            code="FILE_NOT_FOUND",
            message=str(exc),
            recovery_hint="Verify that the target path exists and is readable.",
            case_id=case_id,
        )
    except PathSecurityError as exc:
        return make_error_envelope(
            tool_name,
            code="PATH_DENIED",
            message=str(exc),
            recovery_hint="Supply a valid local file path or ASCII identifier without traversal.",
            case_id=case_id,
        )
    except FeatureDisabledError as exc:
        return make_error_envelope(
            tool_name,
            code="FEATURE_DISABLED",
            message=str(exc),
            recovery_hint=(
                "This feature is opt-in and can only be enabled by the human operator in the server environment. "
                "Do not retry; continue with static analysis or ask the user whether they want to enable it."
            ),
            case_id=case_id,
        )
    except (FileLimitError, RegexValidationError, EvidenceAnchorError, ValidationError, ValueError) as exc:
        return make_error_envelope(
            tool_name,
            code="VALIDATION_ERROR",
            message=str(exc),
            recovery_hint="Check tool arguments, regex complexity, or referenced evidence_id anchors.",
            case_id=case_id,
        )
    except KeyError as exc:
        msg = exc.args[0] if exc.args else str(exc)
        return make_error_envelope(
            tool_name,
            code="NOT_FOUND",
            message=str(msg),
            recovery_hint="List available cases with `case_manage(action='list')` or evidence with `inspect_evidence(evidence_id='list')`.",
            case_id=case_id,
        )
    except TimeoutError as exc:
        return make_error_envelope(
            tool_name,
            code="TIMEOUT",
            message=str(exc),
            retryable=True,
            recovery_hint="Retry with a higher timeout or narrower scope.",
            case_id=case_id,
        )
    except Exception as exc:  # pragma: no cover - defensive catch-all
        return make_error_envelope(
            tool_name,
            code="INTERNAL_ERROR",
            message=f"{type(exc).__name__}: {exc}",
            recovery_hint="Inspect server logs or run `capabilities_status` to check environment health.",
            case_id=case_id,
        )

    return enforce_budget(
        envelope,
        soft_limit_chars=soft_limit_chars,
        hard_limit_bytes=hard_limit_bytes,
    )


def _measure_envelope(envelope: ToolEnvelope) -> tuple[int, int]:
    serialized = json.dumps(envelope.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":"))
    return len(serialized), len(serialized.encode("utf-8"))


def _within_budget(envelope: ToolEnvelope, soft_limit_chars: int, hard_limit_bytes: int) -> bool:
    chars, nbytes = _measure_envelope(envelope)
    return chars <= soft_limit_chars and nbytes <= hard_limit_bytes


def enforce_budget(
    envelope: ToolEnvelope,
    *,
    soft_limit_chars: int = 8000,
    hard_limit_bytes: int = 32768,
) -> ToolEnvelope:
    """Enforce soft char & hard byte limits without EVER producing invalid JSON.

    If an envelope exceeds the budget:
    1. Progressively trims `page.items` (updating `returned_items`, `has_more`, `next_offset`, `next_call`).
    2. Compacts large string/list values inside `summary` while preserving `evidence_id` and `next_call`.
    3. As a final guarantee, returns a compact summary stub preserving `evidence_id`, `facets_available`,
       and `next_call` pointing to `inspect_evidence`.
    """
    if _within_budget(envelope, soft_limit_chars, hard_limit_bytes):
        return envelope

    working = envelope.model_copy(deep=True)
    budget_note = (
        f"Response compacted to stay within MCP context budget "
        f"(soft={soft_limit_chars} chars, hard={hard_limit_bytes} bytes)."
    )

    # Stage 1: Trim paginated items cleanly if a page is attached
    if working.page is not None and working.page.items:
        items = list(working.page.items)
        while len(items) > 1 and not _within_budget(working, soft_limit_chars, hard_limit_bytes):
            new_len = max(1, len(items) // 2)
            items = items[:new_len]
            working.page.items = items
            working.page.returned_items = len(items)
            working.page.has_more = (working.page.offset + len(items)) < working.page.filtered_items
            working.page.next_offset = (working.page.offset + len(items)) if working.page.has_more else None
            if working.page.has_more and working.page.next_offset is not None:
                prev_args = dict(working.page.next_call.arguments) if working.page.next_call else {}
                prev_args.update(
                    {
                        "evidence_id": working.page.evidence_id,
                        "facet": working.page.facet,
                        "offset": working.page.next_offset,
                        "limit": max(1, len(items)),
                    }
                )
                if working.case_id:
                    prev_args.setdefault("case_id", working.case_id)
                hint = NextCallHint(tool="inspect_evidence", arguments=prev_args)
                working.page.next_call = hint
                working.next_call = hint

        if not _within_budget(working, soft_limit_chars, hard_limit_bytes) and len(working.page.items) == 1:
            # Single item itself exceeds budget — truncate its preview safely
            only_item = working.page.items[0]
            preview_str = json.dumps(only_item, ensure_ascii=False, default=str)[: max(256, soft_limit_chars // 4)]
            working.page.items = [{"_truncated_item_preview": preview_str, "_truncated": True}]

        if budget_note not in working.limitations:
            working.limitations.append(budget_note)
        if _within_budget(working, soft_limit_chars, hard_limit_bytes):
            return working

    # Stage 2: Compact large fields inside `summary`
    if working.summary is not None:
        working.summary = _compact_dict(working.summary, max_str=max(256, soft_limit_chars // 4), max_list=10)
        if budget_note not in working.limitations:
            working.limitations.append(budget_note)
        if working.evidence_id and working.next_call is None:
            default_facet = working.facets_available[0].name if working.facets_available else None
            args: dict[str, Any] = {"evidence_id": working.evidence_id, "offset": 0, "limit": 25}
            if working.case_id:
                args["case_id"] = working.case_id
            if default_facet:
                args["facet"] = default_facet
            working.next_call = NextCallHint(tool="inspect_evidence", arguments=args)
        if _within_budget(working, soft_limit_chars, hard_limit_bytes):
            return working

    # Stage 3: Final guaranteed-small stub preserving evidence_id & next_call
    next_hint = working.next_call
    if next_hint is None and working.evidence_id:
        args = {"evidence_id": working.evidence_id, "offset": 0, "limit": 20}
        if working.case_id:
            args["case_id"] = working.case_id
        if working.facets_available:
            args["facet"] = working.facets_available[0].name
        next_hint = NextCallHint(tool="inspect_evidence", arguments=args)

    stub = ToolEnvelope(
        ok=working.ok,
        tool=working.tool,
        case_id=working.case_id,
        evidence_id=working.evidence_id,
        completeness=CompletenessStatus.TRUNCATED if working.ok else working.completeness,
        summary={
            "truncated": True,
            "reason": budget_note,
            "preserved_evidence_id": working.evidence_id,
            "hint": "Use `inspect_evidence` with smaller `limit` or `filter_query` to read full retained data.",
        },
        page=None,
        facets_available=working.facets_available[:20],
        limitations=[budget_note],
        next_call=next_hint,
        error=working.error,
    )
    return stub


def _compact_dict(data: dict[str, Any], *, max_str: int, max_list: int, depth: int = 0) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        if isinstance(v, str) and len(v) > max_str:
            out[k] = v[:max_str] + f"\n... [truncated {len(v) - max_str} chars]"
        elif isinstance(v, list) and len(v) > max_list:
            out[k] = [
                _compact_value(item, max_str=max_str // 2, max_list=max_list // 2, depth=depth + 1)
                for item in v[:max_list]
            ]
            out[f"{k}_truncated_total"] = len(v)
        elif isinstance(v, dict) and depth < 2:
            out[k] = _compact_dict(v, max_str=max_str // 2, max_list=max_list, depth=depth + 1)
        else:
            out[k] = _compact_value(v, max_str=max_str, max_list=max_list, depth=depth + 1)
    return out


def _compact_value(val: Any, *, max_str: int, max_list: int, depth: int) -> Any:
    if isinstance(val, str) and len(val) > max_str:
        return val[:max_str] + f"... [+{len(val) - max_str} chars]"
    if isinstance(val, list) and len(val) > max_list:
        return val[:max_list]
    if isinstance(val, dict) and depth < 2:
        return _compact_dict(val, max_str=max_str, max_list=max_list, depth=depth + 1)
    return val
