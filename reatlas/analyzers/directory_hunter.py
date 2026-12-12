"""Defensive directory hunter (`hunt_directory`) — fast static sweep across folders without executing artifacts.

Safety & robustness guarantees:
- Strictly static read-only inspection (zero execution).
- Ignores symlinks and Windows NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`).
- Skips `$Recycle.Bin` and `System Volume Information` unless `include_recycle_bin=True`.
- Respects `max_files` and `max_file_mb` caps.
- Tolerates files vanishing mid-scan (e.g., Windows Defender quarantine) by recording structured entries in `errors`.
- Never auto-creates Cases for every scanned file; persists a single paginated Evidence record and suggests
  `next_call` for the top-risk hit(s).
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from reatlas.analyzers.protections import _SUSPICIOUS_SECTION_MAP, inspect_pe_entry_point_stub
from reatlas.analyzers.yara_scanner import YaraAnalyzer
from reatlas.core.lief_io import lief_parse_pe_quiet
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.schemas import (
    CompletenessStatus,
    Evidence,
    Provenance,
    TargetKind,
    build_facet_index,
)
from reatlas.core.security import detect_target_kind_quick, validate_safe_path
from reatlas.core.yara_io import yara_compile_paths, yara_match_path
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

_REPARSE_POINT_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_SKIPPED_SYSTEM_DIRS = {"$recycle.bin", "system volume information"}
_STEALER_OR_HIGH_RISK_IMPORTS = frozenset(
    {
        "cryptunprotectdata",
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntunmapviewofsection",
        "setwindowshookexw",
        "setwindowshookexa",
        "getasynckeystate",
        "getclipboarddata",
        "winhttpsendrequest",
        "httpsendrequestw",
        "httpsendrequesta",
        "urldownloadtofilew",
        "urldownloadtofilea",
        "minidumpwritedump",
    }
)
_EXECUTABLE_OR_SCRIPT_EXTS = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".ocx",
        ".cpl",
        ".msi",
        ".ps1",
        ".vbs",
        ".js",
        ".jse",
        ".bat",
        ".cmd",
        ".hta",
        ".apk",
        ".jar",
        ".zip",
        ".vsix",
        ".crx",
        ".whl",
    }
)


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs and (attrs & _REPARSE_POINT_ATTR):
            return True
    except OSError:
        return True
    return False


def _sha256_and_sampled_entropy(path: Path, size_bytes: int) -> tuple[str, float, bytes]:
    """Compute exact SHA-256 and fast entropy (exact up to 4 MB, evenly sampled above) + first 4 KB header."""
    h = hashlib.sha256()
    header = b""
    counts: Counter[int] = Counter()
    sampled_total = 0
    sample_every = 1 if size_bytes <= 4 * 1024 * 1024 else max(2, (size_bytes // (2 * 1024 * 1024)))
    chunk_idx = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            if not header:
                header = chunk[:4096]
            h.update(chunk)
            if chunk_idx % sample_every == 0:
                counts.update(chunk)
                sampled_total += len(chunk)
            chunk_idx += 1

    import math

    if sampled_total == 0:
        ent = 0.0
    else:
        ent = round(-sum((c / sampled_total) * math.log2(c / sampled_total) for c in counts.values() if c), 4)
    return h.hexdigest(), ent, header


def _fast_pe_inspect(path: Path, size_bytes: int) -> dict[str, Any]:
    """Fast LIEF/pefile static check (NO DIE subprocess): imphash, Authenticode, UAC, protections, high-risk APIs."""
    info: dict[str, Any] = {
        "imphash": None,
        "signed": False,
        "uac_level": None,
        "is_packed_or_vm": False,
        "detected_protector": None,
        "high_risk_imports": [],
        "section_anomalies": [],
        "max_section_entropy": 0.0,
    }
    try:
        import lief  # type: ignore[import-untyped]

        lief.logging.disable()
        pe = lief_parse_pe_quiet(path)
        if pe is None:
            return info

        # Authenticode embedded certificate presence
        try:
            cert_dir = pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)
            info["signed"] = bool(cert_dir and cert_dir.size > 0) or bool(getattr(pe, "signatures", None))
        except Exception:
            pass

        # Imphash (prefer pefile standard MD5 imphash for parity with triage)
        try:
            import pefile  # type: ignore[import-untyped]

            p = pefile.PE(str(path), fast_load=True)
            try:
                p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                ih = p.get_imphash()
                if ih:
                    info["imphash"] = ih.lower()
            finally:
                p.close()
        except Exception:
            pass

        # Imports scan
        hr_hits: list[str] = []
        seen_hr: set[str] = set()
        for imp in pe.imports:
            for ent in imp.entries:
                fname = (ent.name or "").strip()
                low = fname.lower()
                if low in _STEALER_OR_HIGH_RISK_IMPORTS and low not in seen_hr:
                    seen_hr.add(low)
                    hr_hits.append(fname)
        info["high_risk_imports"] = sorted(hr_hits)

        # Sections: entropy, W^X, zero-raw-size, packer section names
        max_ent = 0.0
        zero_raw_exec = 0
        high_ent_exec = False
        packer_hits: list[str] = []
        ep_rva = int(pe.optional_header.addressof_entrypoint)
        sec_dicts: list[dict[str, Any]] = []

        for sec in pe.sections:
            sname = (sec.name or "").strip("\x00")
            s_low = sname.lower()
            s_ent = float(sec.entropy)
            max_ent = max(max_ent, s_ent)
            chars = int(sec.characteristics)
            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)
            raw_sz = int(sec.sizeof_raw_data)
            vsize = int(sec.virtual_size)

            sec_dicts.append(
                {
                    "name": sname,
                    "virtual_address": int(sec.virtual_address),
                    "virtual_size": vsize,
                    "raw_offset": int(sec.offset),
                    "raw_size": raw_sz,
                    "entropy": s_ent,
                    "is_wx": is_exec and is_write,
                    "permissions": f"{'r' if (chars & 0x40000000) else '-'}{'w' if is_write else '-'}{'x' if is_exec else '-'}",
                }
            )

            if s_ent >= 7.2 and is_exec:
                high_ent_exec = True
            if is_exec and is_write:
                info["section_anomalies"].append(f"WX:{sname}")
            if raw_sz == 0 and vsize >= 0x1000:
                zero_raw_exec += 1
            for sig, (label, _prof) in _SUSPICIOUS_SECTION_MAP.items():
                if sig in s_low and label not in packer_hits:
                    packer_hits.append(label)

        info["max_section_entropy"] = round(max_ent, 4)

        # Fast 64-byte EP stub VM signature check via Capstone (seeks only 64 bytes!)
        try:
            arch_str = "x86_64" if "64" in str(pe.header.machine).lower() else "x86"
            ep_res = inspect_pe_entry_point_stub(
                None,
                headers={"entry_point": hex(ep_rva), "arch": arch_str, "image_base": hex(int(pe.optional_header.imagebase))},
                sections=sec_dicts,
                imports=[{"function": f} for f in hr_hits],
                target_path=path,
            )
            if ep_res.get("detected_protector"):
                packer_hits.insert(0, str(ep_res["detected_protector"]))
        except Exception:
            pass

        if packer_hits:
            info["is_packed_or_vm"] = True
            info["detected_protector"] = packer_hits[0]
        elif (high_ent_exec and zero_raw_exec >= 1) or (max_ent >= 7.5 and info["section_anomalies"]):
            info["is_packed_or_vm"] = True
            info["detected_protector"] = "High-entropy/structural packer heuristic"

        # Quick UAC manifest check (bounded read of resource XML if small)
        try:
            if pe.has_resources and pe.resources_manager is not None:
                rm = pe.resources_manager
                if getattr(rm, "has_manifest", False):
                    mxml = str(rm.manifest or "")
                    low_xml = mxml.lower()
                    if "requireadministrator" in low_xml:
                        info["uac_level"] = "requireAdministrator"
                    elif "highestavailable" in low_xml:
                        info["uac_level"] = "highestAvailable"
        except Exception:
            pass
    except Exception:
        pass
    return info


class DirectoryHunter:
    """Defensive directory scanner ranking suspicious files by static risk score + YARA + imphash clusters."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        yara_analyzer: YaraAnalyzer,
        capabilities: CapabilityRegistry,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.yara_analyzer = yara_analyzer
        self.capabilities = capabilities
        self.config = config or get_config()

    def _compile_hunt_rules(
        self,
        rules_spec: str,
        case_id: str | None,
    ) -> tuple[list[tuple[str, Any]], list[str]]:
        """Compile builtin + optional case/custom YARA rules ONCE for the entire directory sweep."""
        compiled_sets: list[tuple[str, Any]] = []
        limitations: list[str] = []

        try:
            import yara  # type: ignore[import-untyped]  # noqa: F401 (availability probe)
        except Exception:
            limitations.append("yara-python is unavailable; directory hunt skipped YARA matching.")
            return compiled_sets, limitations

        spec = (rules_spec or "builtin").strip()
        spec_low = spec.lower()

        # Always load builtin rules unless a pure custom .yar path was requested explicitly without 'builtin'
        load_builtin = spec_low in ("builtin", "all", "", "kb") or spec_low.startswith("case:")
        if spec_low in ("kb", "all"):
            kb_dir = self.config.home_dir / "kb" / "yara"
            kb_files = sorted(kb_dir.glob("*.yar")) if kb_dir.is_dir() else []
            if kb_files:
                try:
                    compiled_sets.append(
                        ("kb", yara_compile_paths(filepaths={f"kb_{i}_{p.stem}": str(p) for i, p in enumerate(kb_files)}))
                    )
                except Exception as exc:
                    limitations.append(f"Failed to compile KB YARA rules: {exc}")
            elif spec_low == "kb":
                limitations.append("No KB YARA rules yet (~/.reatlas/kb/yara); ran builtin rules only.")
        if load_builtin:
            builtin_dir = self.config.rules_dir
            index_yar = builtin_dir / "index.yar"
            if index_yar.is_file():
                try:
                    compiled_sets.append(("builtin", yara_compile_paths(filepath=index_yar)))
                except Exception as exc:
                    limitations.append(f"Failed to compile builtin YARA index: {exc}")
            elif builtin_dir.is_dir():
                filepaths = {
                    f"builtin_{i}_{p.stem}": str(p)
                    for i, p in enumerate(sorted(builtin_dir.rglob("*.yar")))
                    if p.is_file() and p.name != "index.yar"
                }
                if filepaths:
                    try:
                        compiled_sets.append(("builtin", yara_compile_paths(filepaths=filepaths)))
                    except Exception as exc:
                        limitations.append(f"Failed to compile builtin YARA rules: {exc}")

        # Resolve `case:<case_id>` or explicit `case_id` generated rules
        effective_case_id = None
        if spec_low.startswith("case:"):
            effective_case_id = spec.split(":", 1)[1].strip() or case_id
        elif case_id:
            effective_case_id = case_id.strip()

        if effective_case_id:
            try:
                cdir = self.case_store.case_dir(effective_case_id)
                case_yar_files: list[Path] = []
                for sub in ("rules", "exports"):
                    sd = cdir / sub
                    if sd.is_dir():
                        case_yar_files.extend(sorted(sd.glob("*.yar")))
                if case_yar_files:
                    fp_map = {f"case_{i}_{p.stem}": str(p) for i, p in enumerate(case_yar_files)}
                    compiled_sets.append((f"case:{effective_case_id}", yara_compile_paths(filepaths=fp_map)))
                elif spec_low.startswith("case:"):
                    limitations.append(
                        f"No generated `.yar` rules found under case '{effective_case_id}'; ran builtin rules only."
                    )
            except Exception as exc:
                limitations.append(f"Could not load YARA rules for case '{effective_case_id}': {exc}")

        # Custom `.yar` file path
        if not load_builtin and spec:
            custom_path = Path(spec).expanduser().resolve()
            if not custom_path.is_file():
                raise FileNotFoundError(f"Custom YARA rule file not found: '{spec}'.")
            compiled_sets.append(("custom", yara_compile_paths(filepath=custom_path)))

        return compiled_sets, limitations

    def hunt(
        self,
        *,
        root_path: str | Path,
        recursive: bool = True,
        max_files: int = 2000,
        max_file_mb: float = 200.0,
        include_globs: list[str] | None = None,
        exclude_globs: list[str] | None = None,
        rules: str = "builtin",
        case_id: str | None = None,
        include_recycle_bin: bool = False,
    ) -> Evidence:
        """Scan `root_path` defensively, rank files 0–100, group by imphash/family, and persist Evidence."""
        t0 = time.monotonic()
        resolved_root = validate_safe_path(
            root_path,
            allowed_roots=self.config.allowed_roots or None,
            must_exist=True,
            allow_dir=True,
        )
        if not resolved_root.is_dir():
            raise ValueError(f"hunt_directory requires an existing directory path, got: '{resolved_root}'.")

        safe_max_files = max(1, min(int(max_files), 10000))
        max_file_bytes = max(1, int(float(max_file_mb) * 1024 * 1024))
        inc_globs = [g.strip() for g in (include_globs or []) if g and g.strip()]
        exc_globs = [g.strip() for g in (exclude_globs or []) if g and g.strip()]

        compiled_yara, limitations = self._compile_hunt_rules(rules, case_id)

        ranked: list[dict[str, Any]] = []
        matches_facet: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []

        scanned_count = 0
        truncated_by_max_files = False

        # Iterative BFS walk so symlinks, junctions, and $Recycle.Bin are never traversed
        dir_queue: list[Path] = [resolved_root]
        while dir_queue:
            cur_dir = dir_queue.pop(0)
            try:
                entries = list(os.scandir(cur_dir))
            except OSError as exc:
                errors.append({"path": str(cur_dir), "error_type": type(exc).__name__, "message": str(exc)[:240]})
                continue

            entries.sort(key=lambda e: e.name.lower())
            for entry in entries:
                ep = Path(entry.path)
                name_low = entry.name.lower()

                # Never follow symlinks or NTFS junctions
                if _is_symlink_or_junction(ep):
                    skipped.append({"path": str(ep), "reason": "symlink_or_junction"})
                    continue

                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError as exc:
                    errors.append({"path": str(ep), "error_type": type(exc).__name__, "message": str(exc)[:240]})
                    continue

                if is_dir:
                    if not include_recycle_bin and name_low in _SKIPPED_SYSTEM_DIRS:
                        skipped.append({"path": str(ep), "reason": "recycle_bin_or_system_dir"})
                        continue
                    if recursive:
                        dir_queue.append(ep)
                    continue

                if scanned_count >= safe_max_files:
                    truncated_by_max_files = True
                    break

                # Glob filtering against relative path or filename
                try:
                    rel_str = str(ep.relative_to(resolved_root)).replace("\\", "/")
                except ValueError:
                    rel_str = ep.name
                if inc_globs and not any(
                    fnmatch.fnmatch(ep.name, g) or fnmatch.fnmatch(rel_str, g) for g in inc_globs
                ):
                    skipped.append({"path": str(ep), "reason": "excluded_by_include_globs"})
                    continue
                if exc_globs and any(
                    fnmatch.fnmatch(ep.name, g) or fnmatch.fnmatch(rel_str, g) for g in exc_globs
                ):
                    skipped.append({"path": str(ep), "reason": "excluded_by_exclude_globs"})
                    continue

                # Stat + size cap (tolerate AV quarantine vanishing between scandir & stat/open)
                try:
                    st = ep.stat()
                    fsize = int(st.st_size)
                except FileNotFoundError as exc:
                    errors.append(
                        {
                            "path": str(ep),
                            "error_type": "TARGET_VANISHED",
                            "message": f"File disappeared during scan (possible AV quarantine): {exc}",
                        }
                    )
                    continue
                except OSError as exc:
                    errors.append({"path": str(ep), "error_type": type(exc).__name__, "message": str(exc)[:240]})
                    continue

                if fsize == 0:
                    skipped.append({"path": str(ep), "reason": "empty_file"})
                    continue
                if fsize > max_file_bytes:
                    skipped.append({"path": str(ep), "reason": f"exceeds_max_file_mb ({fsize} bytes)"})
                    continue

                scanned_count += 1
                try:
                    rec = self._scan_single_file(ep, fsize, compiled_yara)
                    ranked.append(rec)
                    if rec["yara_matches"]:
                        matches_facet.append(
                            {
                                "path": rec["path"],
                                "filename": rec["filename"],
                                "sha256": rec["sha256"],
                                "risk_score": rec["risk_score"],
                                "yara_family": rec["yara_family"],
                                "yara_matches": rec["yara_matches"],
                            }
                        )
                except FileNotFoundError as exc:
                    errors.append(
                        {
                            "path": str(ep),
                            "error_type": "TARGET_VANISHED",
                            "message": f"File vanished mid-read (possible AV quarantine): {exc}",
                        }
                    )
                except OSError as exc:
                    errors.append({"path": str(ep), "error_type": type(exc).__name__, "message": str(exc)[:240]})
                except Exception as exc:
                    errors.append({"path": str(ep), "error_type": type(exc).__name__, "message": str(exc)[:240]})

            if truncated_by_max_files:
                break

        if truncated_by_max_files:
            limitations.append(
                f"Directory scan stopped after reaching max_files={safe_max_files}; remaining files were not scanned."
            )
        if errors:
            limitations.append(
                f"{len(errors)} file(s) could not be read (permission denied or vanished mid-scan, e.g. AV quarantine); see `errors` facet."
            )

        ranked.sort(key=lambda r: (-int(r["risk_score"]), -len(r["yara_matches"]), str(r["filename"]).lower()))
        matches_facet.sort(key=lambda r: (-int(r["risk_score"]), str(r["filename"]).lower()))

        # Group by imphash and by YARA family
        imphash_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        family_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for rec in ranked:
            if rec.get("imphash"):
                imphash_groups[str(rec["imphash"])].append(
                    {"filename": rec["filename"], "path": rec["path"], "sha256": rec["sha256"], "risk_score": rec["risk_score"]}
                )
            if rec.get("yara_family"):
                family_groups[str(rec["yara_family"])].append(
                    {"filename": rec["filename"], "path": rec["path"], "sha256": rec["sha256"], "risk_score": rec["risk_score"]}
                )

        by_imphash = [
            {"imphash": ih, "count": len(items), "max_risk": max(i["risk_score"] for i in items), "files": items[:25]}
            for ih, items in sorted(imphash_groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        ]
        by_family = [
            {"family": fam, "count": len(items), "max_risk": max(i["risk_score"] for i in items), "files": items[:25]}
            for fam, items in sorted(family_groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        ]

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        high_risk_count = sum(1 for r in ranked if int(r["risk_score"]) >= 50)
        facets: dict[str, Any] = {
            "ranked": ranked,
            "matches": matches_facet,
            "errors": errors,
            "skipped": skipped[:500],
            "by_imphash": by_imphash,
            "by_family": by_family,
        }
        top_hits = [
            {
                "filename": r["filename"],
                "path": r["path"],
                "sha256": r["sha256"][:16],
                "risk_score": r["risk_score"],
                "target_kind": r["target_kind"],
                "yara_family": r["yara_family"],
                "reasons": r["risk_reasons"][:4],
            }
            for r in ranked[:5]
        ]

        summary: dict[str, Any] = {
            "root_path": str(resolved_root),
            "recursive": bool(recursive),
            "rules_source": rules,
            "files_scanned": len(ranked),
            "yara_matched_files": len(matches_facet),
            "high_risk_files": high_risk_count,
            "errors_count": len(errors),
            "skipped_count": len(skipped),
            "imphash_clusters": len(by_imphash),
            "yara_families": len(by_family),
            "top_hits": top_hits,
            "truncated_by_max_files": truncated_by_max_files,
        }

        root_seed = hashlib.sha256(str(resolved_root).encode("utf-8", errors="replace")).hexdigest()
        ev_id = self.evidence_store.generate_evidence_id("hunt_directory", root_seed, seed=f"n{len(ranked)}")
        eff_case_id = case_id.strip() if (case_id and case_id.strip() and self.case_store.get_case(case_id.strip())) else "standalone"
        ev = Evidence(
            evidence_id=ev_id,
            case_id=eff_case_id,
            target_sha256=root_seed,
            completeness=CompletenessStatus.PARTIAL if (errors or truncated_by_max_files) else CompletenessStatus.COMPLETE,
            provenance=Provenance(
                tool_name="hunt_directory",
                engine="reatlas_directory_hunter",
                fallback_used=False,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        if eff_case_id != "standalone":
            return self.evidence_store.save_evidence(ev)
        return self.evidence_store.save_standalone_evidence(ev)

    def _scan_single_file(
        self,
        path: Path,
        size_bytes: int,
        compiled_yara: list[tuple[str, Any]],
    ) -> dict[str, Any]:
        sha256, entropy, _header = _sha256_and_sampled_entropy(path, size_bytes)
        kind = detect_target_kind_quick(path)

        pe_info: dict[str, Any] = {
            "imphash": None,
            "signed": False,
            "uac_level": None,
            "is_packed_or_vm": False,
            "detected_protector": None,
            "high_risk_imports": [],
            "section_anomalies": [],
            "max_section_entropy": entropy,
        }
        if kind in (TargetKind.NATIVE_PE, TargetKind.DOTNET):
            pe_info = _fast_pe_inspect(path, size_bytes)

        yara_hits: list[dict[str, str]] = []
        seen_rules: set[str] = set()
        for source_label, rules_obj in compiled_yara:
            try:
                matched = yara_match_path(rules_obj, path, timeout=5)
                for m in matched:
                    if m.rule in seen_rules:
                        continue
                    seen_rules.add(m.rule)
                    meta = dict(m.meta or {})
                    yara_hits.append(
                        {
                            "rule": str(m.rule),
                            "source": source_label,
                            "severity": str(meta.get("severity") or "medium").lower(),
                            "category": str(meta.get("category") or source_label),
                        }
                    )
            except Exception:
                continue

        # Risk scoring 0..100 with transparent reasons
        score = 0
        reasons: list[str] = []

        if yara_hits:
            has_case_or_custom = any(h["source"] != "builtin" for h in yara_hits)
            has_high_yara = any(h["severity"] in ("high", "critical") for h in yara_hits)
            if has_case_or_custom:
                score += 45
                reasons.append(f"Case/custom YARA match ({yara_hits[0]['rule']})")
            elif has_high_yara:
                score += 35
                reasons.append(f"High-severity YARA match ({yara_hits[0]['rule']})")
            else:
                score += 20
                reasons.append(f"YARA match ({len(yara_hits)} rule(s))")

        if pe_info["is_packed_or_vm"]:
            score += 25
            reasons.append(f"Packed/VM protection ({pe_info['detected_protector']})")

        if entropy >= 7.2 or pe_info["max_section_entropy"] >= 7.4:
            score += 12
            reasons.append(f"High entropy ({max(entropy, pe_info['max_section_entropy']):.2f})")

        if pe_info["high_risk_imports"]:
            score += min(20, 8 + 4 * len(pe_info["high_risk_imports"]))
            reasons.append(f"Sensitive APIs ({', '.join(pe_info['high_risk_imports'][:4])})")

        if pe_info["uac_level"] == "requireAdministrator":
            score += 10
            reasons.append("UAC requireAdministrator")

        if kind in (TargetKind.NATIVE_PE, TargetKind.DOTNET) and not pe_info["signed"]:
            if score >= 15:
                score += 10
                reasons.append("Unsigned PE executable")
            elif path.suffix.lower() in _EXECUTABLE_OR_SCRIPT_EXTS:
                score += 3
                reasons.append("Unsigned PE")
        elif pe_info["signed"] and not yara_hits and not pe_info["is_packed_or_vm"]:
            score = max(0, score - 10)

        score = max(0, min(100, score))

        yara_family: str | None = None
        if yara_hits:
            # Prefer case/custom rule name as family label, else first highest-severity builtin rule
            prio = sorted(
                yara_hits,
                key=lambda h: (0 if h["source"] != "builtin" else 1, 0 if h["severity"] in ("critical", "high") else 1, h["rule"]),
            )
            yara_family = prio[0]["rule"]

        return {
            "path": str(path),
            "filename": path.name,
            "sha256": sha256,
            "size_bytes": size_bytes,
            "target_kind": kind.value,
            "signed": bool(pe_info["signed"]),
            "entropy": entropy,
            "imphash": pe_info["imphash"],
            "is_packed_or_vm": bool(pe_info["is_packed_or_vm"]),
            "detected_protector": pe_info["detected_protector"],
            "uac_level": pe_info["uac_level"],
            "yara_family": yara_family,
            "yara_matches": [h["rule"] for h in yara_hits],
            "risk_score": score,
            "risk_reasons": reasons,
        }
