"""Real end-to-end MCP protocol test over `stdio` using the official `mcp` SDK client.

Spawns the real `reatlas-mcp --stdio` console script (or `python -m reatlas.mcp_server.server --stdio`)
as a subprocess and validates over live JSON-RPC stdio frames:
1. `initialize` succeeds with zero stdout pollution (all logs strictly on stderr).
2. `list_tools()` returns the exact 14 closed tools with valid JSON schemas.
3. `list_prompts()` returns the exact 5 native `/playbook_*` prompts and `get_prompt()` works.
4. `call_tool()` works end-to-end across core/analyzer/evidence/notebook tools with intact JSON
   strictly within the 8KB soft / 32KB hard context budget.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")
EXPECTED_18_TOOLS = {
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
EXPECTED_7_PROMPTS = {
    "playbook_native_pe_elf",
    "playbook_packed_or_vm_protected",
    "playbook_dotnet_assembly",
    "playbook_android_apk",
    "playbook_obfuscated_script",
    "playbook_archive_or_extension",
    "playbook_malware_triage_rapid",
}


def _resolve_mcp_command() -> tuple[str, list[str]]:
    scripts_dir = Path(sys.executable).resolve().parent
    for name in ("reatlas-mcp.exe", "reatlas-mcp"):
        cand = scripts_dir / name
        if cand.is_file():
            return str(cand), ["--stdio"]
    return str(Path(sys.executable).resolve()), ["-m", "reatlas.mcp_server.server", "--stdio"]


def _parse_and_assert_budget(call_result: Any, *, soft_limit: int = 8000, hard_bytes: int = 32768) -> dict[str, Any]:
    """Validate intact JSON envelope and context-budget compliance on live MCP stdio responses."""
    is_err = getattr(call_result, "is_error", getattr(call_result, "isError", False))
    assert is_err is False, f"MCP tool call returned protocol error: {call_result}"

    # Verify raw text content block is intact JSON within budget
    raw_text: str | None = None
    for block in getattr(call_result, "content", None) or []:
        txt = getattr(block, "text", None)
        if isinstance(txt, str) and txt.strip():
            raw_text = txt
            break

    assert raw_text is not None, f"Expected JSON text content block in call_result: {call_result}"
    parsed = json.loads(raw_text)
    assert isinstance(parsed, dict)
    compact = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
    assert len(compact) <= soft_limit, (
        f"MCP compact payload exceeded soft limit ({len(compact)} > {soft_limit} chars)"
    )
    assert len(raw_text.encode("utf-8")) <= hard_bytes, (
        f"MCP wire payload exceeded hard limit ({len(raw_text.encode('utf-8'))} > {hard_bytes} bytes)"
    )

    # If SDK v2 also attached structured_content, confirm consistency
    structured = getattr(call_result, "structured_content", getattr(call_result, "structuredContent", None))
    if structured is not None:
        assert isinstance(structured, dict)
        assert structured.get("tool") == parsed.get("tool")
        assert structured.get("ok") == parsed.get("ok")

    return parsed


@pytest.mark.skipif(not HOSTNAME_EXE.is_file(), reason="Windows hostname.exe not present")
def test_mcp_stdio_real_subprocess_protocol_end_to_end(tmp_path: Path) -> None:
    """Spawn real `reatlas-mcp --stdio` subprocess and verify full MCP stdio protocol end-to-end."""
    cmd, args = _resolve_mcp_command()
    mcp_home = tmp_path / "stdio_reatlas_home"
    err_log_path = tmp_path / "mcp_server_stderr.log"

    env = os.environ.copy()
    env["REATLAS_HOME"] = str(mcp_home)
    env["PYTHONIOENCODING"] = "utf-8"

    server_params = StdioServerParameters(
        command=cmd,
        args=args,
        env=env,
    )

    async def _run_session() -> None:
        with err_log_path.open("w+", encoding="utf-8") as err_fh:
            async with stdio_client(server_params, errlog=err_fh) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    # 1. Initialize handshake (fails immediately if stdout has non-JSON-RPC noise)
                    init_res = await session.initialize()
                    srv_info = getattr(init_res, "server_info", None) or getattr(init_res, "serverInfo", None)
                    assert srv_info is not None and srv_info.name == "reatlas"
                    assert init_res.capabilities is not None

                    # 2. list_tools() == exact 19 closed tools with valid object schemas
                    tools_res = await session.list_tools()
                    tool_names = {t.name for t in tools_res.tools}
                    assert len(tool_names) == 19
                    assert tool_names == EXPECTED_18_TOOLS
                    for tool in tools_res.tools:
                        assert tool.description and len(tool.description.strip()) > 10
                        schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None)
                        assert isinstance(schema, dict)
                        assert schema.get("type") == "object"
                        assert "properties" in schema

                    # 3. list_prompts() == exact 7 native prompts & get_prompt() returns complete guide
                    prompts_res = await session.list_prompts()
                    prompt_names = {p.name for p in prompts_res.prompts}
                    assert len(prompt_names) == 7
                    assert prompt_names == EXPECTED_7_PROMPTS

                    got_prompt = await session.get_prompt(
                        "playbook_native_pe_elf",
                        {"target_path": str(HOSTNAME_EXE)},
                    )
                    assert got_prompt.messages
                    prompt_text = getattr(got_prompt.messages[0].content, "text", str(got_prompt.messages[0].content))
                    assert "Fase 1" in prompt_text
                    assert "Regras Anti-Alucina" in prompt_text
                    assert str(HOSTNAME_EXE) in prompt_text

                    # Also verify the 2 new Block 8 prompts work over live stdio
                    got_arch_prompt = await session.get_prompt("playbook_archive_or_extension", {})
                    assert got_arch_prompt.messages
                    arch_text = getattr(got_arch_prompt.messages[0].content, "text", "")
                    assert "Zip Slip" in arch_text

                    got_rapid_prompt = await session.get_prompt("playbook_malware_triage_rapid", {})
                    assert got_rapid_prompt.messages
                    rapid_text = getattr(got_rapid_prompt.messages[0].content, "text", "")
                    assert "generate_yara" in rapid_text

                    # 4. call_tool() end-to-end across core, analyzers, pagination, and notebook
                    cap_data = _parse_and_assert_budget(
                        await session.call_tool("capabilities_status", {"refresh": False})
                    )
                    assert cap_data["ok"] is True
                    assert cap_data["tool"] == "capabilities_status"

                    open_data = _parse_and_assert_budget(
                        await session.call_tool(
                            "case_manage",
                            {"action": "open", "target_path": str(HOSTNAME_EXE)},
                        )
                    )
                    assert open_data["ok"] is True
                    case_id = open_data["case_id"]
                    assert case_id.startswith("case_")

                    triage_data = _parse_and_assert_budget(
                        await session.call_tool("triage_binary", {"case_id": case_id})
                    )
                    assert triage_data["ok"] is True
                    ev_triage = triage_data["evidence_id"]
                    assert ev_triage and ev_triage.startswith("ev_")

                    prot_data = _parse_and_assert_budget(
                        await session.call_tool("detect_protections", {"case_id": case_id})
                    )
                    assert prot_data["ok"] is True
                    ev_prot = prot_data["evidence_id"]
                    assert ev_prot and ev_prot.startswith("ev_")

                    yara_data = _parse_and_assert_budget(
                        await session.call_tool("scan_yara", {"case_id": case_id, "category": "all"})
                    )
                    assert yara_data["ok"] is True
                    assert yara_data["summary"]["match_count"] == 0

                    strings_data = _parse_and_assert_budget(
                        await session.call_tool(
                            "extract_strings_iocs",
                            {"case_id": case_id, "use_floss": False},
                        )
                    )
                    assert strings_data["ok"] is True
                    ev_strings = strings_data["evidence_id"]
                    assert strings_data["summary"]["static_count"] > 20

                    ev_page = _parse_and_assert_budget(
                        await session.call_tool(
                            "inspect_evidence",
                            {
                                "evidence_id": ev_strings,
                                "case_id": case_id,
                                "facet": "static_strings",
                                "offset": 0,
                                "limit": 15,
                            },
                        )
                    )
                    assert ev_page["ok"] is True
                    assert ev_page["page"]["returned_items"] == 15
                    assert ev_page["page"]["has_more"] is True
                    assert ev_page["next_call"]["tool"] == "inspect_evidence"

                    add_fnd = _parse_and_assert_budget(
                        await session.call_tool(
                            "notebook_record",
                            {
                                "case_id": case_id,
                                "action": "add_finding",
                                "finding": {
                                    "epistemic_kind": "observation",
                                    "category": "triage",
                                    "title": "Unpacked PE64 Windows system utility",
                                    "detail": "Verified PE64 headers and DIE detections over live MCP stdio.",
                                    "confidence": 0.98,
                                    "severity": "info",
                                    "status": "confirmed",
                                    "evidence_ids": [ev_triage, ev_prot],
                                    "locations": [".text"],
                                },
                            },
                        )
                    )
                    assert add_fnd["ok"] is True
                    assert add_fnd["summary"]["finding"]["finding_id"] == "fnd_001"

                    rep_data = _parse_and_assert_budget(
                        await session.call_tool(
                            "notebook_record",
                            {
                                "case_id": case_id,
                                "action": "render_report",
                                "report_format": "markdown",
                            },
                        )
                    )
                    assert rep_data["ok"] is True
                    assert ev_triage in rep_data["summary"]["report"]
                    assert "fnd_001" in rep_data["summary"]["report"]

    asyncio.run(_run_session())
    assert err_log_path.is_file()
