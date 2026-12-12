"""Rich terminal renderers and exact `--json` output helpers for the ReAtlas CLI."""

from __future__ import annotations

import json
import sys
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from reatlas.core.schemas import ToolEnvelope

console = Console()


def emit_json(envelope: ToolEnvelope) -> None:
    """Write the exact ToolEnvelope JSON to stdout without ANSI decoration."""
    sys.stdout.write(envelope.model_dump_json(indent=2) + "\n")
    sys.stdout.flush()


def render_error(envelope: ToolEnvelope) -> None:
    err = envelope.error
    if err is None:
        console.print("[bold red]Unknown error[/bold red]")
        return
    hint = f"\n[dim]Hint: {err.recovery_hint}[/dim]" if err.recovery_hint else ""
    console.print(
        Panel(
            f"[bold red]{err.code}[/bold red]: {err.message}{hint}",
            title=f"ReAtlas Error ({envelope.tool})",
            border_style="red",
        )
    )


def render_capabilities(envelope: ToolEnvelope) -> None:
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    console.print(
        Panel(
            f"[bold]Platform:[/bold] {data.get('platform')}\n"
            f"[bold]Python:[/bold] {data.get('python_version')}\n"
            f"[bold]Tools dir:[/bold] {data.get('tools_dir')}\n"
            f"[bold]Ready:[/bold] [bold green]{data.get('ready_count')}/{data.get('total_count')}[/bold green]",
            title="ReAtlas Doctor — Capabilities Inventory",
            border_style="cyan",
        )
    )

    eng_table = Table(title="Engines & Libraries", show_lines=False)
    eng_table.add_column("Name", style="bold")
    eng_table.add_column("Kind", style="dim")
    eng_table.add_column("Status")
    eng_table.add_column("Functional")
    eng_table.add_column("Version")
    eng_table.add_column("Source")
    eng_table.add_column("Path / Error", overflow="fold")

    for name, info in (data.get("engines") or {}).items():
        status = "[green]OK[/green]" if info.get("available") else "[red]MISSING[/red]"
        func_val = info.get("functional", "unknown")
        if func_val is True:
            func_str = "[green]PASS[/green]"
        elif func_val is False:
            func_str = "[red]FAIL[/red]"
        else:
            func_str = "[dim]UNKNOWN[/dim]"
        loc = info.get("functional_error") or info.get("error") or info.get("path") or "-"
        eng_table.add_row(
            name,
            str(info.get("kind", "")),
            status,
            func_str,
            str(info.get("version") or "-"),
            str(info.get("source") or "-"),
            str(loc),
        )
    console.print(eng_table)

    chain_table = Table(title="Domain Fallback Chains", show_lines=False)
    chain_table.add_column("Domain", style="bold")
    chain_table.add_column("Active Engine")
    chain_table.add_column("Mode")
    chain_table.add_column("Fallback Ladder", overflow="fold")

    for row in data.get("fallback_chains") or []:
        mode = "[yellow]DEGRADED[/yellow]" if row.get("degraded") else "[green]PRIMARY[/green]"
        chain_table.add_row(
            str(row.get("domain")),
            str(row.get("active_engine")),
            mode,
            " -> ".join(row.get("chain") or []),
        )
    console.print(chain_table)


def render_case(envelope: ToolEnvelope) -> None:
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    action = data.get("action")
    if action == "list":
        table = Table(title=f"Stored Cases ({data.get('total_cases', 0)})")
        table.add_column("Case ID", style="bold cyan")
        table.add_column("Name")
        table.add_column("Kind")
        table.add_column("Phase")
        table.add_column("Evidence")
        table.add_column("Findings")
        table.add_column("Updated")
        for row in data.get("cases") or []:
            table.add_row(
                str(row.get("case_id")),
                str(row.get("name")),
                str(row.get("target_kind")),
                str(row.get("phase")),
                str(row.get("evidence_count", 0)),
                str(row.get("finding_count", 0)),
                str(row.get("updated_at", ""))[:19],
            )
        console.print(table)
        return

    if action == "export":
        kpis = data.get("kpis") or {}
        kpi_line = (
            f"\nKPIs: Observations={kpis.get('observations', 0)} | Inferences={kpis.get('inferences', 0)} | "
            f"Unknowns={kpis.get('unknowns', 0)} | IOCs={kpis.get('iocs', 0)} | MITRE={kpis.get('mitre_attack', 0)}"
            if kpis
            else ""
        )
        size_part = f" | Size: {data.get('size_bytes')} bytes" if data.get("size_bytes") is not None else ""
        console.print(
            Panel(
                f"Exported case [bold cyan]{envelope.case_id}[/bold cyan] ({data.get('format')})\n"
                f"Path: [green]{data.get('export_path')}[/green]\n"
                f"Findings: {data.get('findings_count')} | Evidence: {data.get('evidence_count')}{size_part}{kpi_line}",
                title="Case Exported",
                border_style="green",
            )
        )
        return

    case_obj: dict[str, Any] = data.get("case") or {}
    target = case_obj.get("target") or {}
    console.print(
        Panel(
            f"[bold]Case ID:[/bold] {case_obj.get('case_id')}\n"
            f"[bold]Name:[/bold] {case_obj.get('name')}\n"
            f"[bold]Target:[/bold] {target.get('filename')} ({target.get('size_bytes')} bytes, {target.get('target_kind')})\n"
            f"[bold]SHA-256:[/bold] {target.get('sha256')}\n"
            f"[bold]Phase:[/bold] {case_obj.get('phase')} | [bold]Playbook:[/bold] {case_obj.get('recommended_playbook')}\n"
            f"[bold]Evidence:[/bold] {len(case_obj.get('evidence_ids') or [])} | "
            f"[bold]Findings:[/bold] {len(case_obj.get('finding_ids') or [])}",
            title=f"Case ({action})",
            border_style="cyan",
        )
    )


def render_playbook(envelope: ToolEnvelope) -> None:
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return
    data = envelope.summary
    if "playbooks" in data:
        table = Table(title="Available ReAtlas Playbooks")
        table.add_column("Playbook ID", style="bold cyan")
        table.add_column("MCP Prompt", style="green")
        table.add_column("Title")
        for row in data["playbooks"]:
            table.add_row(str(row["playbook_id"]), f"/{row['prompt_name']}", str(row["title"]))
        console.print(table)
        return

    console.print(
        Panel(
            f"[bold]Playbook:[/bold] {data.get('playbook_id')} (`/{data.get('prompt_name')}`)\n"
            f"[bold]Routing:[/bold] {data.get('routing_reason')}\n"
            f"[bold]Phases:[/bold] {data.get('available_phases')} (selected: {data.get('selected_phase') or 'all'})",
            border_style="magenta",
        )
    )
    md = data.get("content_markdown") or ""
    if md:
        console.print(Markdown(md))


def render_evidence(envelope: ToolEnvelope) -> None:
    if not envelope.ok:
        render_error(envelope)
        return

    if envelope.page is None and envelope.summary and "records" in envelope.summary:
        records = envelope.summary["records"]
        table = Table(title=f"Retained Evidence ({len(records)})")
        table.add_column("Evidence ID", style="bold cyan")
        table.add_column("Case ID")
        table.add_column("Tool")
        table.add_column("Engine")
        table.add_column("Completeness")
        table.add_column("Facets")
        for r in records:
            facets = ", ".join(f"{f['name']}({f['total_items']})" for f in r.get("facets") or [])
            table.add_row(
                str(r.get("evidence_id")),
                str(r.get("case_id")),
                str(r.get("tool_name")),
                str(r.get("engine")),
                str(r.get("completeness")),
                facets,
            )
        console.print(table)
        return

    page = envelope.page
    if page is None:
        console.print_json(envelope.model_dump_json())
        return

    console.print(
        Panel(
            f"[bold]Evidence:[/bold] {page.evidence_id} | [bold]Facet:[/bold] {page.facet}\n"
            f"[bold]Slice:[/bold] offset={page.offset}, returned={page.returned_items}/"
            f"{page.filtered_items} (total={page.total_items}) | [bold]has_more:[/bold] {page.has_more}",
            title="Evidence Page",
            border_style="cyan",
        )
    )
    console.print_json(json.dumps(page.items, ensure_ascii=False, default=str))
    if page.note:
        console.print(f"[dim]{page.note}[/dim]")


def render_notebook(envelope: ToolEnvelope) -> None:
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    action = data.get("action")
    if action == "render_report":
        if data.get("format") == "html":
            kpis = data.get("kpis") or {}
            console.print(
                Panel(
                    f"[bold]Case ID:[/bold] {envelope.case_id} | [bold]Format:[/bold] HTML (Offline Dark Mode)\n"
                    f"[bold]Saved path:[/bold] [green]{data.get('report_path')}[/green]\n"
                    f"[bold]Size:[/bold] {data.get('size_bytes', 0):,} bytes\n"
                    f"[bold]KPIs:[/bold] Observations={kpis.get('observations', 0)} | "
                    f"Inferences={kpis.get('inferences', 0)} | Unknowns={kpis.get('unknowns', 0)} | "
                    f"Evidences={kpis.get('evidences', 0)} | IOCs={kpis.get('iocs', 0)} | "
                    f"MITRE={kpis.get('mitre_attack', 0)}",
                    title="HTML Forensic Report Generated",
                    border_style="green",
                )
            )
            return
        report = data.get("report")
        if isinstance(report, str):
            console.print(Markdown(report))
        else:
            console.print_json(json.dumps(report, ensure_ascii=False, default=str))
        return

    if action == "list_findings":
        findings = data.get("findings") or []
        table = Table(title=f"Investigation Findings ({len(findings)})")
        table.add_column("ID", style="bold cyan")
        table.add_column("Epistemic")
        table.add_column("Severity")
        table.add_column("Conf")
        table.add_column("Status")
        table.add_column("Title")
        table.add_column("Evidence IDs")
        for f in findings:
            table.add_row(
                str(f.get("finding_id")),
                str(f.get("epistemic_kind")),
                str(f.get("severity")),
                f"{float(f.get('confidence', 0)):.2f}",
                str(f.get("status")),
                str(f.get("title")),
                ", ".join(f.get("evidence_ids") or []),
            )
        console.print(table)
        return

    if action == "generate_yara":
        render_yara_gen(envelope)
        return

    console.print_json(json.dumps(data, ensure_ascii=False, default=str))


def render_analysis(envelope: ToolEnvelope) -> None:
    """Rich summary renderer for analyzer tools (triage, protections, yara, capa, strings)."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    prov = data.get("provenance") or {}
    comp = envelope.completeness.value if envelope.completeness else "unknown"
    header_lines = [
        f"[bold]Case ID:[/bold] {envelope.case_id} | [bold]Evidence ID:[/bold] [cyan]{envelope.evidence_id}[/cyan]",
        f"[bold]Engine:[/bold] {prov.get('engine', '-')} ({prov.get('engine_version') or '-'}) | "
        f"[bold]Completeness:[/bold] {comp} | [bold]Duration:[/bold] {prov.get('duration_ms', 0)} ms",
    ]
    if prov.get("fallback_used"):
        header_lines.append(f"[yellow]Fallback:[/yellow] {prov.get('fallback_reason')}")

    console.print(Panel("\n".join(header_lines), title=f"ReAtlas — {envelope.tool}", border_style="cyan"))

    summary_clean = {k: v for k, v in data.items() if k != "provenance"}
    console.print_json(json.dumps(summary_clean, ensure_ascii=False, default=str))

    if envelope.page is not None:
        page = envelope.page
        console.print(
            Panel(
                f"[bold]Facet:[/bold] {page.facet} | [bold]Slice:[/bold] offset={page.offset}, "
                f"returned={page.returned_items}/{page.filtered_items} (total={page.total_items}) | "
                f"[bold]has_more:[/bold] {page.has_more}",
                title="Page Output",
                border_style="green",
            )
        )
        if page.items and all(isinstance(x, str) for x in page.items):
            console.print("\n".join(page.items))
        else:
            console.print_json(json.dumps(page.items, ensure_ascii=False, default=str))

    if envelope.facets_available:
        ftable = Table(title="Retained Facets (use `reatlas evidence <evidence_id> --facet <name>`)")
        ftable.add_column("Facet", style="bold cyan")
        ftable.add_column("Kind")
        ftable.add_column("Items", justify="right")
        for f in envelope.facets_available:
            ftable.add_row(f.name, f.item_kind, str(f.total_items))
        console.print(ftable)

    for lim in envelope.limitations:
        console.print(f"[yellow]Limitation:[/yellow] {lim}")


def render_install_mcp(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas install-mcp` (dry-run preview or applied merge summary)."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    applied = bool(data.get("applied"))
    mode_badge = "[bold green]APPLIED[/bold green]" if applied else "[bold yellow]DRY-RUN (no files modified)[/bold yellow]"
    lines = [
        f"[bold]Client:[/bold] {data.get('client')} | [bold]Mode:[/bold] {mode_badge}",
        f"[bold]Target config:[/bold] {data.get('target_path')}",
        f"[bold]Launch mode:[/bold] {data.get('launch_mode')} | [bold]Tools dir:[/bold] {data.get('tools_dir') or '(auto)'}",
    ]
    if data.get("backup_path"):
        lines.append(f"[bold]Backup created:[/bold] [green]{data.get('backup_path')}[/green]")
    preserved = data.get("preserved_servers") or []
    if preserved:
        lines.append(f"[bold]Preserved MCP servers:[/bold] {', '.join(preserved)}")
    if not applied:
        lines.append(
            f"[dim]Run `reatlas install-mcp --client {data.get('client')} --apply` to merge automatically.[/dim]"
        )

    console.print(Panel("\n".join(lines), title="ReAtlas MCP Installer", border_style="green" if applied else "cyan"))
    console.print_json(json.dumps(data.get("snippet") or {}, indent=2, ensure_ascii=False))


def render_install_skill(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas install-skill` (dry-run preview or applied install)."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    applied = bool(data.get("applied"))
    mode_badge = "[bold green]APPLIED[/bold green]" if applied else "[bold yellow]DRY-RUN (no files modified)[/bold yellow]"
    lines = [
        f"[bold]Target:[/bold] {data.get('target')} | [bold]Skill:[/bold] [cyan]{data.get('skill_name')}[/cyan] | [bold]Mode:[/bold] {mode_badge}",
        f"[bold]Source:[/bold] {data.get('source_path')} ({int(data.get('size_bytes') or 0):,} bytes)",
        f"[bold]Destination:[/bold] [green]{data.get('destination_path')}[/green]",
    ]
    if data.get("backup_path"):
        lines.append(f"[bold]Backup created:[/bold] [green]{data.get('backup_path')}[/green]")
    if data.get("skill_description"):
        lines.append(f"[dim]{data.get('skill_description')}[/dim]")
    if not applied:
        lines.append(
            f"[dim]Run `reatlas install-skill --target {data.get('target')} --apply` to install.[/dim]"
        )
    console.print(Panel("\n".join(lines), title="ReAtlas Agent Skill Installer", border_style="green" if applied else "cyan"))


def render_yara_gen(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas yara-gen` / `notebook_record(action='generate_yara')`."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    val = data.get("validation") or {}
    ind = data.get("indicators_selected") or {}
    target = data.get("target") or {}

    compiled_txt = "[green]PASS[/green]" if val.get("compiled") else "[red]FAIL[/red]"
    match_txt = "[green]MATCH (100%)[/green]" if val.get("matched_target") else "[red]NO MATCH[/red]"
    fp_cnt = int(val.get("benign_fp_count", 0))
    fp_txt = f"[green]0 FP[/green]" if fp_cnt == 0 else f"[red]{fp_cnt} FP[/red]"

    lines = [
        f"[bold]Rules:[/bold] [cyan]{data.get('rule_name')}[/cyan] + [cyan]{data.get('family_rule_name') or 'n/a'}[/cyan] | [bold]Case ID:[/bold] {data.get('case_id')}",
        f"[bold]Target:[/bold] {target.get('filename')} ({target.get('target_kind')}) | [bold]SHA-256:[/bold] {str(target.get('sha256') or '')[:16]}...",
        f"[bold]Saved Path:[/bold] [green]{data.get('rule_path')}[/green] ({data.get('size_bytes', 0)} bytes)",
        f"[bold]Validation:[/bold] Compile={compiled_txt} | Target={match_txt} | "
        f"Benign Corpus ({val.get('benign_tested_count', 0)} files)={fp_txt} | "
        f"Tightening Rounds={val.get('tightening_rounds', 0)}",
        f"[bold]Indicators:[/bold] exact(strings={ind.get('strings_count', 0)}, hex={ind.get('hex_anchors_count', 0)}, imphash={ind.get('uses_pe_imphash', False)}) | "
        f"family(struct={ind.get('family_structural_predicates', 0)}, imports={ind.get('family_key_imports_count', 0)}, ep_stub={bool(ind.get('family_ep_stub'))}) | bound={ind.get('filesize_bound')}",
    ]
    border = "green" if (val.get("compiled") and val.get("matched_target") and fp_cnt == 0) else "yellow"
    console.print(Panel("\n".join(lines), title="ReAtlas YARA Rule Generator", border_style=border))

    preview = data.get("rule_preview") or ""
    if preview:
        console.print(Panel(preview, title="Generated YARA Rule Preview", border_style="cyan"))


def render_diff(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas diff` (table, markdown, json, or offline HTML)."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return

    data = envelope.summary
    fmt = str(data.get("format") or "table").lower()
    diff = data.get("diff") or {}
    meta = diff.get("metadata") or {}
    ta = meta.get("target_a") or {}
    tb = meta.get("target_b") or {}
    sim = diff.get("similarity") or {}
    kpis = diff.get("kpis") or {}

    if fmt == "json":
        sys.stdout.write(json.dumps(diff, indent=2, ensure_ascii=False, default=str) + "\n")
        sys.stdout.flush()
        return

    if fmt == "markdown":
        md = str(data.get("markdown") or "")
        if data.get("output_path"):
            console.print(
                Panel(
                    f"Saved Markdown diff to [green]{data.get('output_path')}[/green] ({data.get('output_size_bytes', 0):,} bytes)",
                    title="ReAtlas Diff (Markdown)",
                    border_style="green",
                )
            )
        else:
            console.print(Markdown(md))
        return

    if fmt == "html":
        console.print(
            Panel(
                f"[bold]Targets:[/bold] {ta.get('filename')} vs {tb.get('filename')}\n"
                f"[bold]Similarity:[/bold] [bold cyan]{float(sim.get('overall_pct', 0)):.2f}%[/bold cyan] ({sim.get('verdict')})\n"
                f"[bold]Saved HTML:[/bold] [green]{data.get('output_path')}[/green] ({int(data.get('output_size_bytes') or 0):,} bytes)\n"
                f"[bold]Deltas:[/bold] Imports +{kpis.get('imports_added', 0)}/-{kpis.get('imports_removed', 0)} "
                f"(High-Risk +{kpis.get('high_risk_apis_added', 0)}) | "
                f"IOCs Only-B={kpis.get('iocs_only_b', 0)} | Units +{kpis.get('units_added', 0)}/-{kpis.get('units_removed', 0)}/~{kpis.get('units_size_changed', 0)}",
                title="ReAtlas HTML Diff Report (Offline Dark Mode)",
                border_style="green",
            )
        )
        return

    # Default: rich tables
    sim_pct = float(sim.get("overall_pct", 0.0))
    console.print(
        Panel(
            f"[bold]Target A:[/bold] {ta.get('filename')} ({ta.get('target_kind')}, {int(ta.get('size_bytes', 0)):,} B, ent={float(ta.get('overall_entropy', 0)):.3f})\n"
            f"[bold]Target B:[/bold] {tb.get('filename')} ({tb.get('target_kind')}, {int(tb.get('size_bytes', 0)):,} B, ent={float(tb.get('overall_entropy', 0)):.3f})\n"
            f"[bold]Similarity:[/bold] [bold cyan]{sim_pct:.2f}%[/bold cyan] ({sim.get('verdict')}) | "
            f"[bold]Size Delta:[/bold] {int(meta.get('size_delta_bytes', 0)):+,} B ({float(meta.get('size_delta_pct', 0)):+.2f}%) | "
            f"[bold]Duration:[/bold] {diff.get('duration_ms', 0)} ms",
            title="ReAtlas Binary Diff",
            border_style="cyan",
        )
    )

    bd_table = Table(title="Similarity Breakdown (Weighted Jaccard)")
    bd_table.add_column("Dimension", style="bold")
    bd_table.add_column("Score", justify="right")
    for dim, score in (sim.get("breakdown_pct") or {}).items():
        bd_table.add_row(dim, f"{score:.2f}%" if score is not None else "n/a")
    console.print(bd_table)

    kpi_table = Table(title="Delta Summary")
    kpi_table.add_column("Metric", style="bold")
    kpi_table.add_column("Value", justify="right")
    for k, v in kpis.items():
        kpi_table.add_row(k, str(v))
    console.print(kpi_table)


def render_hunt(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas hunt`."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return
    data = envelope.summary
    console.print(
        Panel(
            f"[bold]Root:[/bold] {data.get('root_path')}\n"
            f"[bold]Scanned:[/bold] {data.get('files_scanned', 0)} | "
            f"[bold]YARA Hits:[/bold] {data.get('yara_matched_files', 0)} | "
            f"[bold]High Risk (>=50):[/bold] {data.get('high_risk_files', 0)} | "
            f"[bold]Errors:[/bold] {data.get('errors_count', 0)} | [bold]Skipped:[/bold] {data.get('skipped_count', 0)}\n"
            f"[bold]Evidence ID:[/bold] [cyan]{envelope.evidence_id}[/cyan]",
            title="ReAtlas Directory Hunt",
            border_style="cyan",
        )
    )
    items = envelope.page.items if envelope.page else (data.get("top_hits") or [])
    if items:
        tbl = Table(title=f"Ranked Artifacts ({len(items)} shown)")
        tbl.add_column("Risk", justify="right", style="bold")
        tbl.add_column("Filename")
        tbl.add_column("Kind")
        tbl.add_column("YARA Family")
        tbl.add_column("Reasons", overflow="fold")
        for r in items:
            if not isinstance(r, dict):
                continue
            sc = int(r.get("risk_score", 0))
            sc_fmt = f"[red]{sc}[/red]" if sc >= 50 else (f"[yellow]{sc}[/yellow]" if sc >= 20 else f"[green]{sc}[/green]")
            reasons = r.get("risk_reasons") or r.get("reasons") or []
            tbl.add_row(
                sc_fmt,
                str(r.get("filename") or ""),
                str(r.get("target_kind") or ""),
                str(r.get("yara_family") or "-"),
                "; ".join(str(x) for x in reasons[:4]),
            )
        console.print(tbl)


def render_extract(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas extract`."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return
    data = envelope.summary
    console.print(
        Panel(
            f"[bold]Case ID:[/bold] {envelope.case_id} | [bold]Evidence ID:[/bold] [cyan]{envelope.evidence_id}[/cyan]\n"
            f"[bold]Extracted:[/bold] {data.get('extracted_count', 0)} item(s) ({data.get('total_extracted_bytes', 0):,} B)\n"
            f"[bold]Directory:[/bold] [green]{data.get('extracted_dir')}[/green]\n"
            f"[bold]Extractors:[/bold] {', '.join(data.get('extractors_attempted') or []) or 'none'}",
            title="ReAtlas Static Embedded Extractor",
            border_style="green",
        )
    )
    items = envelope.page.items if envelope.page else (data.get("top_items") or [])
    if items:
        tbl = Table(title="Extracted Artifacts")
        tbl.add_column("Filename", style="bold")
        tbl.add_column("Extractor")
        tbl.add_column("Type")
        tbl.add_column("Size", justify="right")
        tbl.add_column("Child Case ID", style="cyan")
        for r in items:
            if isinstance(r, dict):
                tbl.add_row(
                    str(r.get("filename") or ""),
                    str(r.get("extractor") or ""),
                    str(r.get("type") or ""),
                    f"{int(r.get('size_bytes', 0)):,}",
                    str(r.get("child_case_id") or "-"),
                )
        console.print(tbl)


def render_reputation(envelope: ToolEnvelope) -> None:
    """Rich renderer for `reatlas reputation`."""
    if not envelope.ok or not envelope.summary:
        render_error(envelope)
        return
    data = envelope.summary
    verdict = str(data.get("verdict") or "UNKNOWN")
    border = "red" if verdict == "KNOWN_THREAT_HIT" else ("green" if verdict == "TRUSTED_OS_SIGNED" else "cyan")
    console.print(
        Panel(
            f"[bold]SHA-256:[/bold] {data.get('sha256')}\n"
            f"[bold]Verdict:[/bold] [bold]{verdict}[/bold] (cached={data.get('cached')})\n"
            f"[bold]Defender Hits:[/bold] {data.get('defender_hits', 0)} | "
            f"[bold]Authenticode:[/bold] {data.get('authenticode_status')} (OS={data.get('is_os_binary')})\n"
            f"[bold]Online Queried:[/bold] {', '.join(data.get('online_queried') or []) or 'none (offline/no API keys)'}\n"
            f"[bold]Families:[/bold] {', '.join(data.get('families') or []) or '-'} | "
            f"[bold]Tags:[/bold] {', '.join(data.get('tags') or []) or '-'}\n"
            f"[bold]Evidence ID:[/bold] [cyan]{envelope.evidence_id}[/cyan]",
            title="ReAtlas Reputation Lookup (Local-First)",
            border_style=border,
        )
    )




