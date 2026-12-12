"""Facet pagination, ReDoS-safe regex filtering, and deterministic `next_call` generation."""

from __future__ import annotations

import json
import re
from typing import Any

from reatlas.core.schemas import CompletenessStatus, Evidence, NextCallHint, PaginatedResult

# Detect classic catastrophic backtracking shapes (nested quantifiers, quantified alternation with overlap)
_REDOS_NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]"
    r"|\((?:[^()\\]|\\.)*\{[0-9]+,[0-9]*\}(?:[^()\\]|\\.)*\)\s*[+*{]"
    r"|\(\?:?(?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*[+*{]"
)
_BACKREF_RE = re.compile(r"\\[1-9]")

NO_PROOF_OF_ABSENCE_NOTE = (
    "No Proof of Absence: an empty, filtered, or partial page only reflects this query/view "
    "and does not establish that matching artifacts are absent from the binary."
)


class RegexValidationError(ValueError):
    """Raised when a user-supplied regex is invalid or potentially vulnerable to ReDoS."""


def validate_regex_safe(pattern: str, *, max_length: int = 200) -> re.Pattern[str]:
    """Compile a case-insensitive regex after checking length and ReDoS-prone constructs."""
    if not pattern:
        raise RegexValidationError("Regex pattern cannot be empty.")
    if len(pattern) > max_length:
        raise RegexValidationError(
            f"Regex length ({len(pattern)}) exceeds maximum allowed ({max_length} chars)."
        )
    if _BACKREF_RE.search(pattern):
        raise RegexValidationError("Backreferences (\\1..\\9) are disallowed in filter regexes.")
    if _REDOS_NESTED_QUANTIFIER_RE.search(pattern):
        raise RegexValidationError(
            "Potentially catastrophic nested quantifier or quantified alternation rejected for ReDoS safety."
        )
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise RegexValidationError(f"Invalid regular expression: {exc}") from exc


def _normalize_facet_items(raw_value: Any) -> list[Any]:
    """Convert any stored facet (list, multiline text, dict, scalar) into a sliceable item list."""
    if raw_value is None:
        return []
    if isinstance(raw_value, list):
        return raw_value
    if isinstance(raw_value, str):
        return [
            {"line": idx + 1, "text": line}
            for idx, line in enumerate(raw_value.splitlines())
        ]
    if isinstance(raw_value, dict):
        return [{"key": k, "value": v} for k, v in raw_value.items()]
    return [raw_value]


def _item_to_searchable_text(item: Any) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, (int, float, bool)):
        return str(item)
    try:
        return json.dumps(item, ensure_ascii=False, default=str)
    except Exception:
        return str(item)


def paginate_facet(
    evidence: Evidence,
    *,
    facet: str | None = None,
    offset: int = 0,
    limit: int = 50,
    max_limit: int = 500,
    filter_query: str | None = None,
    regex: bool = False,
    max_regex_length: int = 200,
) -> PaginatedResult:
    """Slice and optionally filter a retained facet of an `Evidence` record."""
    if not evidence.facets:
        return PaginatedResult(
            evidence_id=evidence.evidence_id,
            facet=facet or "default",
            offset=0,
            limit=max(1, min(limit, max_limit)),
            returned_items=0,
            total_items=0,
            filtered_items=0,
            has_more=False,
            next_offset=None,
            next_call=None,
            items=[],
            note=NO_PROOF_OF_ABSENCE_NOTE,
        )

    selected_facet = facet.strip() if facet else next(iter(evidence.facets.keys()))
    if selected_facet not in evidence.facets:
        available = ", ".join(evidence.facets.keys())
        raise KeyError(f"Facet '{selected_facet}' not found in '{evidence.evidence_id}'. Available: {available}")

    safe_offset = max(0, int(offset))
    safe_limit = max(1, min(int(limit), max_limit))

    all_items = _normalize_facet_items(evidence.facets[selected_facet])
    total_items = len(all_items)

    clean_query = filter_query.strip() if filter_query else None
    if clean_query:
        if regex:
            compiled = validate_regex_safe(clean_query, max_length=max_regex_length)
            filtered = [item for item in all_items if compiled.search(_item_to_searchable_text(item))]
        else:
            needle = clean_query.lower()
            filtered = [item for item in all_items if needle in _item_to_searchable_text(item).lower()]
    else:
        filtered = all_items

    filtered_items = len(filtered)
    sliced = filtered[safe_offset : safe_offset + safe_limit]
    returned_items = len(sliced)
    has_more = (safe_offset + returned_items) < filtered_items
    next_offset = (safe_offset + returned_items) if has_more else None

    next_call: NextCallHint | None = None
    if has_more and next_offset is not None:
        args: dict[str, Any] = {
            "evidence_id": evidence.evidence_id,
            "case_id": evidence.case_id,
            "facet": selected_facet,
            "offset": next_offset,
            "limit": safe_limit,
        }
        if clean_query:
            args["filter_query"] = clean_query
            if regex:
                args["regex"] = True
        next_call = NextCallHint(tool="inspect_evidence", arguments=args)

    note: str | None = None
    if returned_items == 0 or evidence.completeness != CompletenessStatus.COMPLETE or clean_query:
        note = NO_PROOF_OF_ABSENCE_NOTE

    return PaginatedResult(
        evidence_id=evidence.evidence_id,
        facet=selected_facet,
        offset=safe_offset,
        limit=safe_limit,
        returned_items=returned_items,
        total_items=total_items,
        filtered_items=filtered_items,
        has_more=has_more,
        next_offset=next_offset,
        next_call=next_call,
        items=sliced,
        note=note,
    )
