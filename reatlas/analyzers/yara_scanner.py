"""YARA scanning analyzer with per-category compilation cache and zero-FP authorial rules."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    build_facet_index,
)
from reatlas.core.security import validate_safe_path
from reatlas.core.yara_io import yara_compile_paths, yara_match_path
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

VALID_YARA_CATEGORIES = ("all", "packers", "crypto", "anti_analysis", "capabilities", "scripts", "kb")


class YaraAnalyzer:
    """Compiles and runs categorized YARA rulepacks or custom rule files via `yara-python`."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        capabilities: CapabilityRegistry,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.capabilities = capabilities
        self.config = config or get_config()
        self._compiled_cache: dict[tuple[str, str], tuple[Any, int]] = {}
        self._lock = threading.Lock()

    def scan(
        self,
        case: Case,
        *,
        category: str = "all",
        custom_rule_path: str | None = None,
        persist_evidence: bool = True,
    ) -> Evidence:
        """Scan a Case's target binary with built-in category rules or a custom `.yar` file."""
        cat = (category or "all").strip().lower()
        if not custom_rule_path and cat not in VALID_YARA_CATEGORIES:
            raise ValueError(
                f"Invalid YARA category '{category}'. Valid: {', '.join(VALID_YARA_CATEGORIES)}."
            )

        yara_cap = self.capabilities.get_engine("yara")
        if not (yara_cap and yara_cap.available):
            raise RuntimeError("yara-python is unavailable in this environment.")

        t0 = time.monotonic()
        compiled, rules_compiled, source_label = self._get_compiled_rules(
            category=cat,
            custom_rule_path=custom_rule_path,
        )
        raw_matches = yara_match_path(compiled, Path(case.target.path), timeout=60)
        elapsed_ms = int((time.monotonic() - t0) * 1000)

        matches: list[dict[str, Any]] = []
        category_counts: dict[str, int] = {c: 0 for c in VALID_YARA_CATEGORIES if c not in ("all", "kb")}
        mitre_set: set[str] = set()

        for m in raw_matches:
            meta = dict(m.meta) if getattr(m, "meta", None) else {}
            rule_cat = str(meta.get("category") or m.namespace or "custom").lower()
            if rule_cat in category_counts:
                category_counts[rule_cat] += 1
            else:
                category_counts[rule_cat] = category_counts.get(rule_cat, 0) + 1

            mitre = str(meta.get("mitre_attack") or "").strip()
            if mitre:
                for tok in mitre.replace(";", ",").split(","):
                    if tok.strip():
                        mitre_set.add(tok.strip().upper())

            matched_strings: list[dict[str, Any]] = []
            for sm in list(getattr(m, "strings", []) or [])[:12]:
                ident = getattr(sm, "identifier", "")
                for inst in list(getattr(sm, "instances", []) or [])[:3]:
                    raw_data = getattr(inst, "matched_data", b"")
                    if isinstance(raw_data, bytes):
                        preview = raw_data[:64].decode("utf-8", errors="replace")
                    else:
                        preview = str(raw_data)[:64]
                    matched_strings.append(
                        {
                            "identifier": str(ident),
                            "offset": hex(int(getattr(inst, "offset", 0))),
                            "length": int(getattr(inst, "matched_length", len(raw_data))),
                            "preview": preview,
                        }
                    )

            matches.append(
                {
                    "rule": str(m.rule),
                    "namespace": str(m.namespace),
                    "category": rule_cat,
                    "severity": str(meta.get("severity") or "info"),
                    "mitre_attack": mitre,
                    "description": str(meta.get("description") or ""),
                    "tags": list(getattr(m, "tags", []) or []),
                    "strings": matched_strings[:15],
                }
            )

        diagnostics = {
            "category_requested": cat,
            "rules_source": source_label,
            "rules_compiled": rules_compiled,
            "scan_time_ms": elapsed_ms,
        }
        facets = {
            "matches": matches,
            "categories": category_counts,
            "scan_diagnostics": diagnostics,
        }
        summary = {
            "match_count": len(matches),
            "matched_rules": [m["rule"] for m in matches],
            "categories": {k: v for k, v in category_counts.items() if v > 0},
            "mitre_attack": sorted(mitre_set),
            "rules_compiled": rules_compiled,
            "scan_time_ms": elapsed_ms,
        }

        ev_id = self.evidence_store.generate_evidence_id(
            "scan_yara",
            case.target.sha256,
            seed=f"{cat}:{custom_rule_path or 'builtin'}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="scan_yara",
                engine="yara-python",
                engine_version=yara_cap.version,
                fallback_used=False,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
        )
        if persist_evidence:
            return self.evidence_store.save_evidence(evidence)
        return evidence

    def _get_compiled_rules(
        self,
        *,
        category: str,
        custom_rule_path: str | None,
    ) -> tuple[Any, int, str]:
        import yara  # noqa: F401 (availability probe)

        if custom_rule_path:
            validated = validate_safe_path(
                custom_rule_path,
                allowed_roots=self.config.allowed_roots or None,
                must_exist=True,
                allow_dir=False,
                max_file_size_bytes=5 * 1024 * 1024,
            )
            compiled = yara_compile_paths(filepath=validated)
            count = sum(1 for _ in compiled)
            return compiled, count, str(validated)

        if category == "kb":
            # Bloco 13 (D3): rules generated in previous cases, copied into ~/.reatlas/kb/yara by the local KB
            kb_dir = self.config.home_dir / "kb" / "yara"
            kb_files = sorted(kb_dir.glob("*.yar")) if kb_dir.is_dir() else []
            if not kb_files:
                raise FileNotFoundError(
                    f"No KB YARA rules yet in '{kb_dir}'. Run notebook_record(action='generate_yara') in a case first."
                )
            compiled = yara_compile_paths(filepaths={f"kb_{i}_{p.stem}": str(p) for i, p in enumerate(kb_files)})
            return compiled, sum(1 for _ in compiled), f"kb:{len(kb_files)} files"

        rules_root = self.config.rules_dir
        cache_key = (category, str(rules_root))
        with self._lock:
            if cache_key in self._compiled_cache:
                compiled, count = self._compiled_cache[cache_key]
                return compiled, count, f"builtin:{category}"

            if category == "all":
                filepaths: dict[str, str] = {}
                for sub in ("packers", "crypto", "anti_analysis", "capabilities", "scripts"):
                    sub_dir = rules_root / sub
                    if sub_dir.is_dir():
                        for yar_file in sorted(sub_dir.glob("*.yar")):
                            filepaths[f"{sub}.{yar_file.stem}"] = str(yar_file)
                if not filepaths:
                    raise FileNotFoundError(f"No built-in YARA rules found in '{rules_root}'.")
                compiled = yara_compile_paths(filepaths=filepaths)
            else:
                cat_dir = rules_root / category
                files = sorted(cat_dir.glob("*.yar")) if cat_dir.is_dir() else []
                if not files:
                    raise FileNotFoundError(f"No YARA rules found for category '{category}' in '{cat_dir}'.")
                filepaths = {f"{category}.{f.stem}": str(f) for f in files}
                compiled = yara_compile_paths(filepaths=filepaths)

            count = sum(1 for _ in compiled)
            self._compiled_cache[cache_key] = (compiled, count)
            return compiled, count, f"builtin:{category}"
