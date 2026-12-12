"""Tests for pagination/ReDoS safety, 8KB/32KB budget middleware, Playbooks, MCP Server & CLI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.core.config import ReAtlasConfig
from reatlas.core.pagination import (
    NO_PROOF_OF_ABSENCE_NOTE,
    RegexValidationError,
    paginate_facet,
    validate_regex_safe,
)
from reatlas.core.schemas import (
    CompletenessStatus,
    Evidence,
    Provenance,
    ToolEnvelope,
    build_facet_index,
)
from reatlas.mcp_server.middleware import enforce_budget
from reatlas.mcp_server.server import MCP_SDK_MAJOR, create_mcp_server
from reatlas.mcp_server.tools import ReAtlasServices
from reatlas.playbooks.registry import PLAYBOOK_SPECS, PlaybookRegistry


def test_redos_validation_blocks_dangerous_and_oversized_regexes() -> None:
    assert validate_regex_safe(r"https?://[a-z0-9.\-]+").search("https://example.org")
    with pytest.raises(RegexValidationError):
        validate_regex_safe("a" * 201)
    with pytest.raises(RegexValidationError):
        validate_regex_safe(r"(a+)+$")
    with pytest.raises(RegexValidationError):
        validate_regex_safe(r"(.*)*foo")
    with pytest.raises(RegexValidationError):
        validate_regex_safe(r"(a)\1+")


def test_pagination_slicing_filtering_and_next_call() -> None:
    items = [f"item_{i:03d}_{'http://c2.example' if i % 10 == 0 else 'benign'}" for i in range(60)]
    ev = Evidence(
        evidence_id="ev_strings_1122334455",
        case_id="case_20261208_abcd1234",
        target_sha256="c" * 64,
        completeness=CompletenessStatus.COMPLETE,
        provenance=Provenance(tool_name="extract_strings_iocs", engine="floss"),
        facets={"strings": items},
        facet_index=build_facet_index({"strings": items}),
    )

    page1 = paginate_facet(ev, facet="strings", offset=0, limit=20)
    assert page1.returned_items == 20
    assert page1.total_items == 60
    assert page1.has_more is True
    assert page1.next_offset == 20
    assert page1.next_call is not None
    assert page1.next_call.tool == "inspect_evidence"
    assert page1.next_call.arguments["offset"] == 20

    # Filtered page carries no-proof-of-absence note
    filtered = paginate_facet(ev, facet="strings", filter_query="c2.example", offset=0, limit=10)
    assert filtered.filtered_items == 6
    assert filtered.has_more is False
    assert filtered.note == NO_PROOF_OF_ABSENCE_NOTE

    # Empty match carries no-proof-of-absence note
    empty = paginate_facet(ev, facet="strings", filter_query="nonexistent_token")
    assert empty.returned_items == 0
    assert empty.note == NO_PROOF_OF_ABSENCE_NOTE


def test_enforce_budget_never_corrupts_json_and_preserves_evidence_anchor() -> None:
    huge_items = [{"idx": i, "blob": "X" * 600} for i in range(40)]
    ev = Evidence(
        evidence_id="ev_big_abcdef0123",
        case_id="case_20261208_abcd1234",
        target_sha256="d" * 64,
        completeness=CompletenessStatus.COMPLETE,
        provenance=Provenance(tool_name="extract_strings_iocs", engine="floss"),
        facets={"strings": huge_items},
        facet_index=build_facet_index({"strings": huge_items}),
    )
    page = paginate_facet(ev, facet="strings", offset=0, limit=40)
    env = ToolEnvelope(
        ok=True,
        tool="inspect_evidence",
        case_id=ev.case_id,
        evidence_id=ev.evidence_id,
        completeness=ev.completeness,
        summary={"selected_facet": "strings"},
        page=page,
        facets_available=ev.facet_index,
    )

    bounded = enforce_budget(env, soft_limit_chars=8000, hard_limit_bytes=32768)
    raw_json = bounded.model_dump_json()
    parsed = json.loads(raw_json)
    assert len(raw_json) <= 8000
    assert len(raw_json.encode("utf-8")) <= 32768
    assert parsed["evidence_id"] == ev.evidence_id
    assert parsed["page"]["has_more"] is True
    assert parsed["next_call"]["tool"] == "inspect_evidence"

    # Also test huge summary payload triggering Stage 2/3 compaction
    huge_summary_env = ToolEnvelope(
        ok=True,
        tool="notebook_record",
        case_id=ev.case_id,
        evidence_id=ev.evidence_id,
        completeness=CompletenessStatus.COMPLETE,
        summary={"report": "Z" * 50_000},
        facets_available=ev.facet_index,
    )
    bounded2 = enforce_budget(huge_summary_env, soft_limit_chars=8000, hard_limit_bytes=32768)
    raw2 = bounded2.model_dump_json()
    parsed2 = json.loads(raw2)
    assert len(raw2) <= 8000
    assert parsed2["evidence_id"] == ev.evidence_id
    assert parsed2["next_call"] is not None


def test_playbooks_registry_loads_all_five_and_filters_phases(
    services: ReAtlasServices, sample_binary: Path, sample_script: Path
) -> None:
    registry = PlaybookRegistry()
    listed = registry.list_playbooks()
    assert len(listed) == 7
    assert all(row["available"] for row in listed)

    for pid in PLAYBOOK_SPECS:
        data = registry.get_playbook(pid)
        assert data["playbook_id"] == pid
        assert len(data["available_phases"]) == 5
        assert "Regras Anti-Alucina" in data["content_markdown"]

    # Phase filtering keeps requested phase + anti-hallucination rules
    phase2 = registry.get_playbook("packed_or_vm_protected", phase="2")
    assert phase2["selected_phase"] == "Fase 2"
    assert "Fase 2" in phase2["content_markdown"]
    assert "Regras Anti-Alucina" in phase2["content_markdown"]

    # Auto routing via Case
    pe_case, _ = services.case_store.open_or_create_case(sample_binary)
    assert registry.route_for_case(pe_case)[0] == "native_pe_elf"

    pe_case.target.is_packed_or_vm = True
    pe_case.target.detected_protector = "VMProtect 3.x"
    assert registry.route_for_case(pe_case)[0] == "packed_or_vm_protected"

    script_case, _ = services.case_store.open_or_create_case(sample_script)
    assert registry.route_for_case(script_case)[0] == "obfuscated_script"


def test_mcp_server_registers_tools_and_five_native_prompts(
    tmp_config: ReAtlasConfig, sample_binary: Path
) -> None:
    assert MCP_SDK_MAJOR in (1, 2)
    server, _services = create_mcp_server(tmp_config)

    async def _verify() -> None:
        tools = await server.list_tools()
        tool_names = {t.name for t in tools}
        assert len(tool_names) == 19
        assert tool_names == {
            "capabilities_status",
            "case_manage",
            "get_playbook",
            "triage_binary",
            "detect_protections",
            "scan_yara",
            "analyze_capabilities",
            "extract_strings_iocs",
            "list_code_units",
            "inspect_code",
            "analyze_apk",
            "analyze_dotnet",
            "inspect_evidence",
            "notebook_record",
            "hunt_directory",
            "extract_embedded",
            "reputation_lookup",
            "diff_binaries",
            "code_workbench",
        }

        prompts = await server.list_prompts()
        prompt_names = {p.name for p in prompts}
        assert prompt_names == {
            "playbook_native_pe_elf",
            "playbook_packed_or_vm_protected",
            "playbook_dotnet_assembly",
            "playbook_android_apk",
            "playbook_obfuscated_script",
            "playbook_archive_or_extension",
            "playbook_malware_triage_rapid",
        }

        prompt_res = await server.get_prompt(
            "playbook_packed_or_vm_protected",
            {"target_path": str(sample_binary)},
        )
        assert prompt_res.messages
        content = prompt_res.messages[0].content
        text = getattr(content, "text", str(content))
        assert "VMProtect" in text
        assert str(sample_binary) in text

        # Invoke case_manage via MCP tool interface
        raw_res = await server.call_tool(
            "case_manage",
            {"action": "open", "target_path": str(sample_binary)},
        )
        # SDK v2 returns (content_blocks, structured_dict) or CallToolResult
        serialized = str(raw_res)
        assert "case_" in serialized
        assert "native_pe_elf" in serialized

    asyncio.run(_verify())


def test_cli_playbook_and_case_end_to_end(tmp_path: Path, sample_binary: Path, monkeypatch) -> None:
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "cli_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    runner = CliRunner()

    res_pb = runner.invoke(cli_app, ["playbook", "--list", "--json"])
    assert res_pb.exit_code == 0, res_pb.output
    data_pb = json.loads(res_pb.output)
    assert data_pb["ok"] is True
    assert len(data_pb["summary"]["playbooks"]) == 7

    res_case = runner.invoke(cli_app, ["case", "open", str(sample_binary), "--json"])
    assert res_case.exit_code == 0, res_case.output
    data_case = json.loads(res_case.output)
    assert data_case["ok"] is True
    cid = data_case["case_id"]
    assert cid.startswith("case_")

    # Adding an observation without evidence_id must exit non-zero with VALIDATION_ERROR
    res_bad = runner.invoke(
        cli_app,
        [
            "notebook",
            "add-finding",
            cid,
            "--kind",
            "observation",
            "--title",
            "No anchor",
            "--detail",
            "Should fail",
            "--json",
        ],
    )
    assert res_bad.exit_code == 1
    data_bad = json.loads(res_bad.output)
    assert data_bad["ok"] is False
    assert data_bad["error"]["code"] == "VALIDATION_ERROR"
