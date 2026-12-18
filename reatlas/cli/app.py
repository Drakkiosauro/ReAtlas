"""ReAtlas Typer CLI with 1:1 parity to the MCP Server tools and `--json` mode."""

from __future__ import annotations

import json
from pathlib import Path

from typing import Optional
import webbrowser

from rich.panel import Panel
import typer

from reatlas import __version__
from reatlas.cli.install_mcp import install_mcp_config
from reatlas.cli.install_skill import install_skill_package
from reatlas.cli.renderers import (
    console,
    emit_json,
    render_analysis,
    render_capabilities,
    render_case,
    render_diff,
    render_evidence,
    render_extract,
    render_hunt,
    render_install_mcp,
    render_install_skill,
    render_notebook,
    render_playbook,
    render_reputation,
    render_yara_gen,
)
from reatlas.cli.ui_server import create_ui_server
from reatlas.core.schemas import CompletenessStatus, ToolEnvelope
from reatlas.core.security import PathSecurityError, sanitize_identifier
from reatlas.mcp_server.middleware import run_with_error_envelope
from reatlas.mcp_server.server import run_server
from reatlas.mcp_server.tools import ReAtlasServices

app = typer.Typer(
    name="reatlas",
    help="ReAtlas — Unified MCP Server & CLI for Defensive Reverse Engineering and Malware Triage.",
    no_args_is_help=True,
)

case_app = typer.Typer(help="Manage persistent ReAtlas investigation Cases.", no_args_is_help=True)
notebook_app = typer.Typer(help="Record epistemic Findings, notes, and reports in the Investigation Notebook.", no_args_is_help=True)

kb_app = typer.Typer(help="Local cross-case knowledge base (~/.reatlas/kb): stats, rebuild, export.", no_args_is_help=True)

app.add_typer(case_app, name="case")
app.add_typer(notebook_app, name="notebook")
app.add_typer(kb_app, name="kb")


def _services() -> ReAtlasServices:
    return ReAtlasServices()


def _finish(envelope: ToolEnvelope, *, as_json: bool, renderer) -> None:
    if as_json:
        emit_json(envelope)
    else:
        renderer(envelope)
    if not envelope.ok:
        raise typer.Exit(code=1)


# ----------------------------------------------------------------------
# Root commands: version, doctor, playbook, evidence, serve
# ----------------------------------------------------------------------
@app.command("version")
def cmd_version() -> None:
    """Print the installed ReAtlas version."""
    typer.echo(f"reatlas {__version__}")


@app.command("doctor")
def cmd_doctor(
    refresh: bool = typer.Option(False, "--refresh", help="Force re-probing all engines and running fresh smoke tests."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Verify installed Python RE libraries, external engines, real smoke tests, and fallback chains."""
    env = _services().capabilities_status(refresh=refresh, run_smoke_tests=True)
    _finish(env, as_json=as_json, renderer=render_capabilities)


@app.command("playbook")
def cmd_playbook(
    target_type: str = typer.Argument(
        "auto",
        help="Playbook ID (auto, native_pe_elf, packed_or_vm_protected, dotnet_assembly, android_apk, obfuscated_script, archive_or_extension, malware_triage_rapid).",
    ),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Case ID for automatic routing."),
    phase: Optional[str] = typer.Option(None, "--phase", help="Optional phase filter (e.g. '1' or 'Fase 2')."),
    list_all: bool = typer.Option(False, "--list", help="List all available playbooks and MCP prompt names."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Display a phased defensive Playbook or list available Playbooks."""
    svc = _services()
    if list_all:
        env = ToolEnvelope(
            ok=True,
            tool="get_playbook",
            completeness=CompletenessStatus.COMPLETE,
            summary={"playbooks": svc.playbooks.list_playbooks()},
        )
    else:
        env = svc.get_playbook(target_type=target_type, case_id=case_id, phase=phase)
    _finish(env, as_json=as_json, renderer=render_playbook)


@app.command("evidence")
def cmd_evidence(
    evidence_id: str = typer.Argument(..., help="Retained evidence_id or 'list'."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Optional Case ID scope."),
    facet: Optional[str] = typer.Option(None, "--facet", help="Facet name to inspect."),
    offset: int = typer.Option(0, "--offset", help="Zero-based pagination offset."),
    limit: int = typer.Option(50, "--limit", help="Maximum items per page."),
    filter_query: Optional[str] = typer.Option(None, "--filter", help="Substring or regex filter."),
    regex: bool = typer.Option(False, "--regex", help="Treat --filter as a ReDoS-safe regular expression."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Inspect, paginate, and filter retained Evidence by `evidence_id`."""
    env = _services().inspect_evidence(
        evidence_id=evidence_id,
        case_id=case_id,
        facet=facet,
        offset=offset,
        limit=limit,
        filter_query=filter_query,
        regex=regex,
    )
    _finish(env, as_json=as_json, renderer=render_evidence)


@app.command("serve")
def cmd_serve(
    stdio: bool = typer.Option(False, "--stdio", help="Serve MCP over stdio (default)."),
    transport: str = typer.Option("stdio", "--transport", help="MCP transport: stdio, streamable-http, or sse."),
) -> None:
    """Launch the ReAtlas MCP Server."""
    selected = "stdio" if stdio else transport
    run_server(transport=selected)


@app.command("ui")
def cmd_ui(
    port: int = typer.Option(
        8765,
        "--port",
        help="Local TCP port bound strictly on 127.0.0.1 (use 0 for an ephemeral port).",
    ),
    no_open: bool = typer.Option(
        False,
        "--no-open",
        help="Start the dashboard without automatically launching the default web browser.",
    ),
    case_id: Optional[str] = typer.Option(
        None,
        "--case-id",
        help="Open directly on a specific Case's live HTML Forensic Report.",
    ),
) -> None:
    """Launch the local, strictly read-only Dark Mode Web Dashboard (127.0.0.1 only)."""
    svc = _services()

    target_path = "/"
    if case_id is not None and case_id.strip():
        try:
            safe_cid = sanitize_identifier(case_id.strip(), field_name="case_id")
        except PathSecurityError as exc:
            console.print(
                Panel(
                    f"[bold red]INVALID_CASE_ID[/bold red]: {exc}",
                    title="ReAtlas UI Error",
                    border_style="red",
                )
            )
            raise typer.Exit(code=1)
        if svc.case_store.get_case(safe_cid) is None:
            console.print(
                Panel(
                    f"[bold red]CASE_NOT_FOUND[/bold red]: Case '{safe_cid}' does not exist in {svc.config.cases_dir}.",
                    title="ReAtlas UI Error",
                    border_style="red",
                )
            )
            raise typer.Exit(code=1)
        target_path = f"/cases/{safe_cid}/report"

    try:
        server = create_ui_server(svc, port=port)
    except OSError as exc:
        console.print(
            Panel(
                f"[bold red]BIND_FAILED[/bold red]: Could not bind 127.0.0.1:{port} ({exc}).\n"
                "[dim]Hint: Try another port with `reatlas ui --port 8766` or `--port 0`.[/dim]",
                title="ReAtlas UI Error",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)

    launch_url = f"{server.base_url}{target_path}"
    cases_count = len(svc.case_store.list_cases(limit=500))
    cap_rep = svc.capabilities.probe(refresh=False)

    console.print(
        Panel(
            f"[bold green]URL:[/bold green]      [bold underline]{launch_url}[/bold underline]\n"
            f"[bold]Bind:[/bold]     127.0.0.1:{server.bound_port} [dim](localhost-only, strictly read-only, 100% offline)[/dim]\n"
            f"[bold]Cases:[/bold]    {cases_count} persisted in {svc.config.cases_dir}\n"
            f"[bold]Engines:[/bold]  [bold green]{cap_rep.ready_count}/{cap_rep.total_count}[/bold green] active\n"
            f"[bold]Tabs:[/bold]     /  |  /engines  |  /catalog  |  /artifacts\n\n"
            "[dim]Press Ctrl+C to stop the dashboard server.[/dim]",
            title=f"ReAtlas Local Forensic Dashboard v{__version__}",
            border_style="green",
        )
    )

    if not no_open:
        try:
            webbrowser.open(launch_url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[dim]ReAtlas UI stopped cleanly.[/dim]")
    finally:
        server.server_close()


@app.command("install-mcp")
def cmd_install_mcp(
    client: str = typer.Option(
        "generic",
        "--client",
        help="Target MCP client: claude, cursor, vscode, antigravity, generic.",
    ),
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Backup existing config (.bak) and safely merge the 'reatlas' entry on disk.",
    ),
    dry_run: Optional[bool] = typer.Option(
        None,
        "--dry-run/--no-dry-run",
        help="Preview generated JSON snippet without modifying files (default unless --apply or --output).",
    ),
    output: Optional[str] = typer.Option(
        None,
        "--output",
        help="Custom config JSON file path (writes safely with .bak backup unless --dry-run is set).",
    ),
    server_name: str = typer.Option(
        "reatlas",
        "--name",
        help="Server entry key in client JSON config (default: reatlas).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Generate or safely merge the plug-and-play MCP client configuration for ReAtlas."""
    should_apply = False if dry_run is True else bool(apply or output is not None or dry_run is False)

    def _op() -> ToolEnvelope:
        result = install_mcp_config(
            client=client,
            apply=should_apply,
            output_override=output,
            server_name=server_name,
        )
        return ToolEnvelope(
            ok=True,
            tool="install_mcp",
            completeness=CompletenessStatus.COMPLETE,
            summary=result,
        )

    env = run_with_error_envelope("install_mcp", _op)
    _finish(env, as_json=as_json, renderer=render_install_mcp)


@app.command("install-skill")
def cmd_install_skill(
    target: str = typer.Option(
        "agents",
        "--target",
        help="Destination Agent Skills host: antigravity, claude, cursor, agents, custom.",
    ),
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Copy the official `skills/reatlas/SKILL.md` into the target directory (backs up existing file to `.bak`).",
    ),
    dry_run: Optional[bool] = typer.Option(
        None,
        "--dry-run/--no-dry-run",
        help="Preview destination path without modifying files (default unless --apply is set).",
    ),
    output: Optional[str] = typer.Option(
        None,
        "--output",
        help="Custom destination directory or SKILL.md path (required for --target custom).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Preview or install the official ReAtlas Agent Skill (`skills/reatlas/SKILL.md`)."""
    should_apply = False if dry_run is True else bool(apply or dry_run is False)

    def _op() -> ToolEnvelope:
        result = install_skill_package(
            target=target,
            apply=should_apply,
            output_override=output,
        )
        return ToolEnvelope(
            ok=True,
            tool="install_skill",
            completeness=CompletenessStatus.COMPLETE,
            summary=result,
        )

    env = run_with_error_envelope("install_skill", _op)
    _finish(env, as_json=as_json, renderer=render_install_skill)


def _split_csv(values: list[str]) -> list[str]:
    return [p.strip().lower() for v in values for p in v.split(",") if p.strip()]


def _render_setup_tools(envelope: ToolEnvelope) -> None:
    from rich.table import Table

    if not envelope.ok:
        err = envelope.error
        console.print(Panel(f"[bold red]{err.code if err else 'ERROR'}[/bold red]: {err.message if err else ''}",
                            title="ReAtlas setup-tools", border_style="red"))
        return
    sm = envelope.summary or {}
    colors = {"installed": "green", "already_present": "cyan", "planned": "yellow", "skipped": "dim", "failed": "red"}
    plat = f"  ({sm['platform']})" if sm.get("platform") else ""
    table = Table(title=f"setup-tools → {sm.get('tools_dir')}{plat}", show_lines=False)
    for col in ("Componente", "Status", "Versão", "Tamanho", "Verificação", "Detalhe"):
        table.add_column(col, overflow="fold")
    for r in sm.get("results", []):
        size = r.get("size_bytes")
        st = r["status"]
        table.add_row(r["title"], f"[{colors.get(st, 'white')}]{st}[/]", r.get("version") or "",
                      f"{size / 2**20:.0f} MB" if size else "", r.get("verified") or "",
                      r.get("note") or r.get("path") or "")
    console.print(table)
    if sm.get("status") == "dry_run":
        console.print(f"[yellow]Dry-run:[/yellow] ~{sm.get('download_bytes_planned', 0) / 2**20:.0f} MB seriam baixados. "
                      "Rode sem --dry-run para instalar.")
    elif sm.get("status") == "cancelled":
        console.print("[yellow]Cancelado.[/yellow]")
    for h in sm.get("hints", []):
        console.print(f"[dim]• {h}[/dim]")


@app.command("setup-tools")
def cmd_setup_tools(
    only: list[str] = typer.Option([], "--only", help="Install only these components (comma-separated or repeated): "
                                   "jdk25, ghidra, radare2, die, capa-rules, capa-sigs, jadx, ilspycmd, upx, 7zip."),
    skip: list[str] = typer.Option([], "--skip", help="Components to skip (e.g. --skip ghidra)."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would be downloaded (sizes, versions) without installing."),
    force: bool = typer.Option(False, "--force", help="Reinstall even if the component is already detected."),
    tools_dir: Optional[str] = typer.Option(None, "--tools-dir", help="Destination (default: the tools/ folder ReAtlas already scans, or REATLAS_TOOLS_DIR)."),
    keep_downloads: bool = typer.Option(False, "--keep-downloads", help="Keep the downloaded archives in tools/_downloads."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON (implies no progress bars)."),
) -> None:
    """Download and lay out every optional external engine (Ghidra, JDK 25, radare2, DIE, capa-rules/sigs, JADX...)."""
    from contextlib import nullcontext

    from rich.progress import BarColumn, DownloadColumn, Progress, TextColumn, TransferSpeedColumn

    from reatlas.cli.setup_tools import run_setup

    progress_ui = None if as_json else Progress(
        TextColumn("[cyan]{task.description}"), BarColumn(), DownloadColumn(), TransferSpeedColumn(),
        console=console, transient=True,
    )
    tasks: dict[str, int] = {}

    def _progress(label: str, done: int, total: int | None) -> None:
        if progress_ui is None:
            return
        if label not in tasks:
            tasks[label] = progress_ui.add_task(label, total=total)
        progress_ui.update(tasks[label], completed=done, total=total)

    def _confirm(preview: list, total: int) -> bool:
        if yes or as_json:
            return True
        names = ", ".join(r.title.split(" (")[0] for r in preview if r.status == "planned")
        return typer.confirm(f"Baixar e instalar {names} (~{total / 2**20:.0f} MB)?", default=True)

    def _op() -> ToolEnvelope:
        ctx = progress_ui if progress_ui is not None else nullcontext()
        with ctx:
            result = run_setup(
                tools_dir=tools_dir, only=_split_csv(only) or None, skip=_split_csv(skip) or None, dry_run=dry_run,
                force=force, keep_downloads=keep_downloads, progress=_progress,
                confirm=None if dry_run else _confirm_outside(progress_ui, _confirm),
            )
        failed = result["counts"].get("failed", 0)
        return ToolEnvelope(ok=True, tool="setup_tools",
                            completeness=CompletenessStatus.PARTIAL if failed else CompletenessStatus.COMPLETE,
                            summary=result)

    env = run_with_error_envelope("setup_tools", _op, soft_limit_chars=64000, hard_limit_bytes=256000)
    _finish(env, as_json=as_json, renderer=_render_setup_tools)
    if env.ok and (env.summary or {}).get("counts", {}).get("failed"):
        raise typer.Exit(code=1)


def _confirm_outside(progress_ui, fn):  # noqa: ANN001, ANN202
    """Pause the live progress display while asking the yes/no question."""
    def _wrapped(preview, total):  # noqa: ANN001, ANN202
        if progress_ui is not None:
            progress_ui.stop()
            _render_setup_tools(ToolEnvelope(ok=True, tool="setup_tools", completeness=CompletenessStatus.PARTIAL,
                                             summary={"results": [r.as_dict() for r in preview], "hints": [],
                                                      "tools_dir": "plano de instalação", "platform": ""}))
        ok = fn(preview, total)
        if progress_ui is not None:
            progress_ui.start()
        return ok
    return _wrapped


@app.command("yara-gen")
def cmd_yara_gen(
    case_id_or_file: str = typer.Argument(
        ...,
        help="Existing Case ID (e.g. case_...) OR path to a target file.",
    ),
    name: Optional[str] = typer.Option(None, "--name", help="Custom YARA rule identifier."),
    output: Optional[str] = typer.Option(None, "--output", help="Optional custom output `.yar` file path."),
    benign_dir: Optional[str] = typer.Option(
        None,
        "--benign-dir",
        help="Optional benign file or directory for additional 0% FP verification.",
    ),
    include_default_benign: bool = typer.Option(
        True,
        "--default-benign/--no-default-benign",
        help="Test against default Windows benign controls (hostname.exe, whoami.exe) when present.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Synthesize and dual-validate (target match + 0% benign FP) a defensive YARA rule from Case evidence."""
    env = _services().generate_yara_rule(
        case_id_or_file,
        rule_name=name,
        output_path=output,
        benign_dir=benign_dir,
        include_default_benign=include_default_benign,
    )
    _finish(env, as_json=as_json, renderer=render_yara_gen)


@app.command("diff")
def cmd_diff(
    file_a: str = typer.Argument(..., help="Baseline artifact path (Target A)."),
    file_b: str = typer.Argument(..., help="Variant artifact path (Target B)."),
    fmt: str = typer.Option("table", "--format", help="Output format: table, markdown, json, or html."),
    output: Optional[str] = typer.Option(None, "--output", help="Optional output file path for html/markdown/json."),
    skip_capa: bool = typer.Option(False, "--skip-capa", help="Skip Mandiant capa for faster structural diff."),
    floss: bool = typer.Option(False, "--floss/--no-floss", help="Use FLOSS string extraction (slower)."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Compare two binaries, APKs, .NET assemblies, or scripts structurally and behaviorally."""
    env = _services().diff_binaries(
        file_a,
        file_b,
        output_format=fmt,
        output_path=output,
        skip_capa=skip_capa,
        use_floss=floss,
    )
    _finish(env, as_json=as_json, renderer=render_diff)


@app.command("hunt")
def cmd_hunt(
    root_path: str = typer.Argument(..., help="Directory path to scan defensively (static, zero execution)."),
    recursive: bool = typer.Option(True, "--recursive/--no-recursive", help="Recurse into subdirectories."),
    max_files: int = typer.Option(2000, "--max-files", help="Maximum files to scan."),
    max_file_mb: float = typer.Option(200.0, "--max-file-mb", help="Skip files larger than this size in MB."),
    include: list[str] = typer.Option([], "--include", help="Include glob pattern (repeatable, e.g. '*.exe')."),
    exclude: list[str] = typer.Option([], "--exclude", help="Exclude glob pattern (repeatable)."),
    rules: str = typer.Option("builtin", "--rules", help="YARA rules: 'builtin', 'case:<case_id>', or '<path.yar>'."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Optional Case ID to include generated case YARA rules."),
    include_recycle_bin: bool = typer.Option(False, "--include-recycle-bin", help="Include $Recycle.Bin folders."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset for ranked results."),
    limit: int = typer.Option(50, "--limit", help="Maximum ranked results per page."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Defensively sweep a folder, score suspicious artifacts 0-100, and group by imphash & YARA family."""
    env = _services().hunt_directory(
        root_path=root_path,
        recursive=recursive,
        max_files=max_files,
        max_file_mb=max_file_mb,
        include_globs=include or None,
        exclude_globs=exclude or None,
        rules=rules,
        case_id=case_id,
        include_recycle_bin=include_recycle_bin,
        offset=offset,
        limit=limit,
    )
    _finish(env, as_json=as_json, renderer=render_hunt)


@app.command("extract")
def cmd_extract(
    target_path: Optional[str] = typer.Argument(None, help="Path to target artifact (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    extractor: list[str] = typer.Option([], "--extractor", help="Specific extractor(s): auto, upx, pyinstaller, electron, autoit, dotnet, nsis, carve."),
    max_items: int = typer.Option(64, "--max-items", help="Maximum extracted items."),
    max_total_mb: float = typer.Option(128.0, "--max-total-mb", help="Maximum total extracted MB."),
    attach_children: bool = typer.Option(True, "--attach-children/--no-attach-children", help="Attach extracted files as child Cases."),
    offset: int = typer.Option(0, "--offset", help="Pagination offset."),
    limit: int = typer.Option(50, "--limit", help="Maximum items per page."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Statically extract embedded payloads/archives into `<case_dir>/extracted/` and link child Cases."""
    env = _services().extract_embedded(
        target_path=target_path,
        case_id=case_id,
        extractors=extractor or None,
        max_items=max_items,
        max_total_mb=max_total_mb,
        attach_children=attach_children,
        offset=offset,
        limit=limit,
    )
    _finish(env, as_json=as_json, renderer=render_extract)


@app.command("reputation")
def cmd_reputation(
    target_path: Optional[str] = typer.Argument(None, help="Optional target file path."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Optional Case ID."),
    sha256: Optional[str] = typer.Option(None, "--sha256", help="Optional 64-hex SHA-256 digest."),
    online: bool = typer.Option(True, "--online/--offline", help="Allow opt-in hash-only online queries when API keys are set."),
    refresh: bool = typer.Option(False, "--refresh", help="Bypass TTL cache."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Local-first hash reputation lookup (Defender + Authenticode; opt-in hash-only MB/VT via env keys)."""
    env = _services().reputation_lookup(
        case_id=case_id,
        target_path=target_path,
        sha256=sha256,
        online=online,
        refresh=refresh,
    )
    _finish(env, as_json=as_json, renderer=render_reputation)


# ----------------------------------------------------------------------
# Analysis commands (Tools #4 - #8)
# ----------------------------------------------------------------------
@app.command("wb")
def cmd_workbench(
    action: str = typer.Argument(..., help="xrefs_to|xrefs_from|callgraph|call_path|find_bytes|find_instructions|read_bytes|resolve|string_refs|rename|comment|bookmark|tag|list_annotations|export_annotations|emulate (opt-in: REATLAS_ENABLE_EMULATION=1)"),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Existing Case ID."),
    target_path: Optional[str] = typer.Option(None, "--target-path", help="Path to the target (opens/reuses a case)."),
    target: Optional[str] = typer.Option(None, "--target", help="Address, function, DLL!Import or string text."),
    source: Optional[str] = typer.Option(None, "--source", help="call_path source (default: entry point)."),
    pattern: Optional[str] = typer.Option(None, "--pattern", help="find_bytes hex pattern or find_instructions mnemonic pattern."),
    address: Optional[str] = typer.Option(None, "--address", help="VA for read_bytes/rename/comment/bookmark/tag."),
    offset: Optional[str] = typer.Option(None, "--offset", help="File offset for read_bytes/resolve."),
    size: Optional[int] = typer.Option(None, "--size", help="read_bytes size (<=4096)."),
    depth: Optional[int] = typer.Option(None, "--depth", help="callgraph depth (<=4)."),
    direction: Optional[str] = typer.Option(None, "--direction", help="callgraph direction callers|callees|both."),
    name: Optional[str] = typer.Option(None, "--name", help="New name for rename."),
    text: Optional[str] = typer.Option(None, "--text", help="Comment/bookmark text."),
    tag: list[str] = typer.Option([], "--tag", help="Tag(s) for action=tag."),
    fmt: Optional[str] = typer.Option(None, "--format", help="export_annotations format r2|ghidra_script|x64dbg|json."),
    filter_: Optional[str] = typer.Option(None, "--filter", help="Filter for string_refs/list_annotations."),
    in_loop: bool = typer.Option(False, "--in-loop", help="find_instructions: only matches followed by a backward branch."),
    evidence_id: Optional[str] = typer.Option(None, "--evidence-id", help="Evidence that motivated an annotation."),
    force: bool = typer.Option(False, "--force", help="Build the model even on packed/VM targets."),
    arg: list[str] = typer.Option([], "--arg", help="emulate: function argument (int, 0x.., str:text, wstr:text, hex:.., buf:N); repeatable."),
    convention: Optional[str] = typer.Option(None, "--convention", help="emulate: ms64 (x64) or cdecl|stdcall|fastcall|thiscall (x86)."),
    max_instructions: Optional[int] = typer.Option(None, "--max-instructions", help="emulate: instruction cap (default 50000, max 1000000)."),
    timeout_ms: Optional[int] = typer.Option(None, "--timeout-ms", help="emulate: wall-clock cap (default 5000, max 30000)."),
    limit: int = typer.Option(50, "--limit", help="Items per page."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Interactive RE workbench (1:1 with MCP tool `code_workbench`)."""
    env = _services().code_workbench(
        action=action, case_id=case_id, target_path=target_path, target=target, source=source, pattern=pattern,
        address=address, offset=offset, size=size, depth=depth, direction=direction, name=name, text=text,
        tags=tag or None, format=fmt, filter=filter_, in_loop=in_loop, evidence_id=evidence_id, force=force,
        args=arg or None, convention=convention, max_instructions=max_instructions, timeout_ms=timeout_ms, limit=limit,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("triage")
def cmd_triage(
    target_path: Optional[str] = typer.Argument(None, help="Path to target file (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    detail: str = typer.Option("summary", "--detail", help="Detail level: summary or full."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Run structural binary/script triage (LIEF -> pefile -> struct fallback)."""
    env = _services().triage_binary(target_path=target_path, case_id=case_id, detail=detail)
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("protections")
def cmd_protections(
    target_path: Optional[str] = typer.Argument(None, help="Path to target file (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    deep: bool = typer.Option(True, "--deep/--no-deep", help="Enable DIE deep & heuristic scan."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Detect compilers, packers, obfuscators, and commercial VM protectors (DIE + heuristics + YARA)."""
    env = _services().detect_protections(target_path=target_path, case_id=case_id, deep=deep)
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("yara")
def cmd_yara(
    target_path: Optional[str] = typer.Argument(None, help="Path to target file (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    category: str = typer.Option(
        "all",
        "--category",
        help="Rule category: all, packers, crypto, anti_analysis, capabilities, scripts.",
    ),
    rules: Optional[str] = typer.Option(None, "--rules", help="Optional custom YARA rule file path."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Scan target using ReAtlas's 55 authorial YARA rules or a custom rule file."""
    env = _services().scan_yara(
        target_path=target_path,
        case_id=case_id,
        category=category,
        custom_rule_path=rules,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("capa")
def cmd_capa(
    target_path: Optional[str] = typer.Argument(None, help="Path to target file (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    rules: Optional[str] = typer.Option(None, "--rules", help="Optional custom capa-rules directory."),
    timeout: int = typer.Option(120, "--timeout", help="Timeout in seconds."),
    force: bool = typer.Option(
        False,
        "--force",
        help="Force full Mandiant capa run even on >16 MB or packed/VM-protected binaries.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Map capabilities to MITRE ATT&CK / MBC using Mandiant capa (with adaptive fast-path / YARA fallback)."""
    env = _services().analyze_capabilities(
        target_path=target_path,
        case_id=case_id,
        rules_path=rules,
        timeout_sec=timeout,
        force=force,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("strings")
def cmd_strings(
    target_path: Optional[str] = typer.Argument(None, help="Path to target file (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    floss: bool = typer.Option(True, "--floss/--no-floss", help="Use Mandiant FLOSS (disable for fast static mode)."),
    min_length: int = typer.Option(4, "--min-length", help="Minimum string length."),
    timeout: int = typer.Option(120, "--timeout", help="Timeout in seconds."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Extract static/stack/decoded strings (FLOSS -> native fallback) and classify IOCs."""
    env = _services().extract_strings_iocs(
        target_path=target_path,
        case_id=case_id,
        use_floss=floss,
        min_length=min_length,
        timeout_sec=timeout,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


# ----------------------------------------------------------------------
# Code & platform commands (Tools #9 - #12)
# ----------------------------------------------------------------------
@app.command("units")
def cmd_units(
    target_path: Optional[str] = typer.Argument(None, help="Path to target file (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    filter_query: Optional[str] = typer.Option(None, "--filter", help="Substring filter for unit names/signals."),
    sort_by: str = typer.Option("relevance", "--sort-by", help="Sort order: relevance, size, address, name."),
    offset: int = typer.Option(0, "--offset", help="Zero-based pagination offset."),
    limit: int = typer.Option(50, "--limit", help="Maximum units per page."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """List and rank code units (native functions, APK classes, .NET types, or script layers)."""
    env = _services().list_code_units(
        target_path=target_path,
        case_id=case_id,
        filter_query=filter_query,
        sort_by=sort_by,
        offset=offset,
        limit=limit,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("inspect")
def cmd_inspect(
    target_or_unit: str = typer.Argument(
        ...,
        help="Target file path (followed by unit_id), OR unit_id directly when --case-id is given.",
    ),
    unit_id: Optional[str] = typer.Argument(
        None,
        help="Unit identifier (hex address, function name, Java class, .NET type/token, or script layer).",
    ),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    mode: str = typer.Option("both", "--mode", help="Inspection mode: decompile, disasm, both, xrefs."),
    engine: str = typer.Option(
        "auto",
        "--engine",
        help="Engine override: auto, ghidra, radare2, capstone, jadx, ilspy.",
    ),
    offset: int = typer.Option(0, "--offset", help="Zero-based line pagination offset."),
    limit: int = typer.Option(120, "--limit", help="Maximum lines per page."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Decompile or disassemble a single code unit on demand (Ghidra/R2/Capstone/JADX/ILSpy/Script)."""
    if unit_id is None:
        resolved_target = None
        resolved_unit = target_or_unit
    else:
        resolved_target = target_or_unit
        resolved_unit = unit_id

    env = _services().inspect_code(
        target_path=resolved_target,
        case_id=case_id,
        unit_id=resolved_unit,
        mode=mode,
        engine=engine,
        offset=offset,
        limit=limit,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("apk")
def cmd_apk(
    target_path: Optional[str] = typer.Argument(None, help="Path to target APK/DEX (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    include_resources: bool = typer.Option(False, "--include-resources", help="Include resource file listing facet."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Analyze an Android APK/DEX package (JADX -> pure-Python zipfile/AXML/DEX fallback)."""
    env = _services().analyze_apk(
        target_path=target_path,
        case_id=case_id,
        include_resources=include_resources,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


@app.command("dotnet")
def cmd_dotnet(
    target_path: Optional[str] = typer.Argument(None, help="Path to target .NET assembly (optional if --case-id given)."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Reuse an existing Case ID."),
    extract_resources: bool = typer.Option(False, "--extract-resources", help="Include resource detail metadata."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Analyze a .NET/CLR assembly (ilspycmd + dnfile -> dnfile/dncil fallback)."""
    env = _services().analyze_dotnet(
        target_path=target_path,
        case_id=case_id,
        extract_resources=extract_resources,
    )
    _finish(env, as_json=as_json, renderer=render_analysis)


# ----------------------------------------------------------------------
# `reatlas case ...`
# ----------------------------------------------------------------------
@case_app.command("open")
def cmd_case_open(
    target_path: Optional[str] = typer.Argument(None, help="Path to target artifact."),
    case_id: Optional[str] = typer.Option(None, "--case-id", help="Open an existing Case ID directly."),
    name: Optional[str] = typer.Option(None, "--name", help="Optional human-readable Case name."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Open an existing Case (by SHA-256 or case_id) or create one automatically."""
    env = _services().case_manage(action="open", target_path=target_path, case_id=case_id, name=name)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("create")
def cmd_case_create(
    target_path: str = typer.Argument(..., help="Path to target artifact."),
    name: Optional[str] = typer.Option(None, "--name", help="Optional human-readable Case name."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Force-create a fresh Case for a target artifact."""
    env = _services().case_manage(action="create", target_path=target_path, name=name)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("rebind")
def cmd_case_rebind(
    case_id: str = typer.Argument(..., help="Existing Case ID to rebind."),
    target_path: str = typer.Argument(..., help="New path to the moved target artifact (SHA-256 verified)."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Rebind an existing Case to a moved file path after verifying SHA-256 identity."""
    env = _services().case_manage(action="rebind", case_id=case_id, target_path=target_path)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("attach-child")
def cmd_case_attach_child(
    parent_case_id: str = typer.Argument(..., help="Parent Case ID."),
    target_path: str = typer.Argument(..., help="Path to the derived child artifact (unpacked dump, embedded payload, etc.)."),
    relation: str = typer.Option(
        "embedded",
        "--relation",
        help="Lineage relation: unpacked_dump, embedded, or dropped_static.",
    ),
    name: Optional[str] = typer.Option(None, "--name", help="Optional human-readable Case name for the child."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Attach a derived child artifact to a parent Case (with note inheritance)."""
    env = _services().case_manage(
        action="attach_child",
        case_id=parent_case_id,
        target_path=target_path,
        relation=relation,
        name=name,
    )
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("cancel-job")
def cmd_case_cancel_job(
    case_id: str = typer.Argument(..., help="Case ID owning the background job."),
    job_id: str = typer.Argument(..., help="Background job ID to cancel (e.g. job_...)."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Cancel a running background analysis job and terminate its child process tree."""
    env = _services().case_manage(action="cancel_job", case_id=case_id, job_id=job_id)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("list")
def cmd_case_list(
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """List persisted Cases."""
    env = _services().case_manage(action="list")
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("summary")
def cmd_case_summary(
    case_id: str = typer.Argument(..., help="Case ID to summarize."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Show the current state, evidence index, and finding counts for a Case."""
    env = _services().case_manage(action="summary", case_id=case_id)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("export")
def cmd_case_export(
    case_id: str = typer.Argument(..., help="Case ID to export."),
    fmt: str = typer.Option("json", "--format", help="Export format: json, markdown, html, or stix."),
    output: Optional[str] = typer.Option(None, "--output", help="Optional custom output file path (e.g. report.html or bundle.json)."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Export a Case bundle (JSON, Markdown, offline Dark Mode HTML, or STIX 2.1) into `<case_dir>/exports/`."""
    env = _services().case_manage(action="export", case_id=case_id, export_format=fmt, output_path=output)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("leads")
def cmd_case_leads(
    case_id: str = typer.Argument(..., help="Case ID."),
    sub_action: str = typer.Option("list", "--sub-action", help="list | dismiss | reopen | explored"),
    lead_id: Optional[str] = typer.Option(None, "--lead-id", help="Lead ID for dismiss/reopen/explored."),
    limit: int = typer.Option(20, "--limit"),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Ranked exploration leads (deterministic rules) with ready-to-run suggested calls."""
    env = _services().case_manage(action="leads", case_id=case_id, sub_action=sub_action, lead_id=lead_id, limit=limit)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("graph")
def cmd_case_graph(
    case_id: str = typer.Argument(..., help="Case ID."),
    sub_action: str = typer.Option("stats", "--sub-action", help="stats | neighbors | path"),
    node: Optional[str] = typer.Option(None, "--node", help="Node id or label (function name, import, string)."),
    node_b: Optional[str] = typer.Option(None, "--node-b", help="Second node for `path`."),
    limit: int = typer.Option(50, "--limit"),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Query the case knowledge graph (graph.json)."""
    env = _services().case_manage(action="graph", case_id=case_id, sub_action=sub_action, node=node, node_b=node_b, limit=limit)
    _finish(env, as_json=as_json, renderer=render_case)


@case_app.command("similar")
def cmd_case_similar(
    case_id: str = typer.Argument(..., help="Case ID."),
    limit: int = typer.Option(5, "--limit"),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Similar local cases from the offline KB (TLSH, ssdeep, imphash, function hashes) — inferences."""
    env = _services().case_manage(action="similar", case_id=case_id, limit=limit)
    _finish(env, as_json=as_json, renderer=render_case)


@kb_app.command("stats")
def cmd_kb_stats() -> None:
    """Show KB counters."""
    typer.echo(json.dumps(_services().kb.stats(), ensure_ascii=False, indent=2))


@kb_app.command("rebuild")
def cmd_kb_rebuild() -> None:
    """Re-index every local case (hashes, function hashes, IOCs, annotations, generated YARA)."""
    typer.echo(json.dumps(_services().kb.rebuild(), ensure_ascii=False, indent=2))


@kb_app.command("export")
def cmd_kb_export(output: str = typer.Argument(..., help="Destination JSON file.")) -> None:
    """Export the KB index as JSON (offline sharing between analysts)."""
    typer.echo(str(_services().kb.export(Path(output).expanduser())))


# ----------------------------------------------------------------------
# `reatlas notebook ...`
# ----------------------------------------------------------------------
@notebook_app.command("add-finding")
def cmd_notebook_add_finding(
    case_id: str = typer.Argument(..., help="Case ID."),
    kind: str = typer.Option(..., "--kind", help="Epistemic kind: observation, inference, or unknown."),
    category: str = typer.Option("general", "--category", help="Finding category (e.g. packer, persistence, ioc)."),
    title: str = typer.Option(..., "--title", help="Concise finding title."),
    detail: str = typer.Option(..., "--detail", help="Detailed technical description."),
    confidence: float = typer.Option(0.7, "--confidence", help="Confidence score between 0.0 and 1.0."),
    severity: str = typer.Option("info", "--severity", help="Severity: info, low, medium, high, critical."),
    status: str = typer.Option("open", "--status", help="Status: open, confirmed, refuted, superseded."),
    evidence_id: list[str] = typer.Option([], "--evidence-id", help="Retained evidence_id anchor (repeatable)."),
    location: list[str] = typer.Option([], "--location", help="Address, symbol, or section location (repeatable)."),
    mitre: list[str] = typer.Option([], "--mitre", help="MITRE ATT&CK technique ID (repeatable)."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Record a validated epistemic Finding in the Case notebook."""
    env = _services().notebook_record(
        case_id=case_id,
        action="add_finding",
        finding={
            "epistemic_kind": kind,
            "category": category,
            "title": title,
            "detail": detail,
            "confidence": confidence,
            "severity": severity,
            "status": status,
            "evidence_ids": evidence_id,
            "locations": location,
            "mitre_attack": mitre,
        },
    )
    _finish(env, as_json=as_json, renderer=render_notebook)


@notebook_app.command("list")
def cmd_notebook_list(
    case_id: str = typer.Argument(..., help="Case ID."),
    kind: Optional[str] = typer.Option(None, "--kind", help="Filter by epistemic kind."),
    category: Optional[str] = typer.Option(None, "--category", help="Filter by category."),
    status: Optional[str] = typer.Option(None, "--status", help="Filter by status."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """List recorded Findings for a Case."""
    env = _services().notebook_record(
        case_id=case_id,
        action="list_findings",
        finding={"epistemic_kind": kind, "category": category, "status": status},
    )
    _finish(env, as_json=as_json, renderer=render_notebook)


@notebook_app.command("add-note")
def cmd_notebook_add_note(
    case_id: str = typer.Argument(..., help="Case ID."),
    text: str = typer.Argument(..., help="Note text."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Append an analyst note to the Case."""
    env = _services().notebook_record(case_id=case_id, action="add_note", note=text)
    _finish(env, as_json=as_json, renderer=render_notebook)


@notebook_app.command("add-question")
def cmd_notebook_add_question(
    case_id: str = typer.Argument(..., help="Case ID."),
    question: str = typer.Argument(..., help="Open analytical question."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Record an open question / residual gap in the Case."""
    env = _services().notebook_record(case_id=case_id, action="add_question", note=question)
    _finish(env, as_json=as_json, renderer=render_notebook)


@notebook_app.command("report")
def cmd_notebook_report(
    case_id: str = typer.Argument(..., help="Case ID."),
    fmt: str = typer.Option("markdown", "--format", help="Report format: markdown, json, or html."),
    output: Optional[str] = typer.Option(None, "--output", help="Optional custom output file path (e.g. report.html)."),
    as_json: bool = typer.Option(False, "--json", help="Emit canonical ToolEnvelope JSON."),
) -> None:
    """Render and persist the Case Investigation Notebook report (Markdown, JSON, or offline Dark Mode HTML)."""
    env = _services().notebook_record(
        case_id=case_id,
        action="render_report",
        report_format=fmt,
        output_path=output,
    )
    _finish(env, as_json=as_json, renderer=render_notebook)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
