"""Bloco 13 — Parte B: code_workbench navigation, persistent annotations, exports, library recognition, catalog."""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.mcp_server.tools import ReAtlasServices

CHOICE = Path(r"C:\Windows\System32\choice.exe")
MSPAINT = Path(r"C:\Windows\System32\mspaint.exe")
FINDSTR = Path(r"C:\Windows\System32\findstr.exe")
pytestmark = pytest.mark.skipif(not CHOICE.is_file(), reason="Windows System32 binaries required")


@pytest.fixture()
def choice_case(services: ReAtlasServices, tmp_path: Path) -> tuple[ReAtlasServices, str]:
    d = tmp_path / "pasta çã (1)"
    d.mkdir()
    dst = d / "arquivo ç (2).exe"
    shutil.copyfile(CHOICE, dst)
    env = services.triage_binary(target_path=str(dst)).model_dump(mode="json")
    return services, env["case_id"]


def _wb(s: ReAtlasServices, cid: str, **kw) -> dict:
    env = s.code_workbench(case_id=cid, **kw).model_dump(mode="json")
    assert env["ok"], env.get("error")
    return env


def test_b1_all_navigation_actions_on_choice(choice_case) -> None:
    s, cid = choice_case
    x = _wb(s, cid, action="xrefs_to", target="KERNEL32.dll!GetStdHandle")
    assert x["summary"]["results_count"] >= 1
    callers = [r.get("function") or r.get("caller") for r in x["page"]["items"]]
    assert callers
    fr = _wb(s, cid, action="xrefs_from", target="0x140003be8")
    assert fr["summary"]["results_count"] >= 5
    cg = _wb(s, cid, action="callgraph", target="entry0", depth=2, direction="callees")
    assert cg["summary"]["nodes_count"] >= 5
    cp = _wb(s, cid, action="call_path", source="entry0", target="KERNEL32.dll!GetStdHandle")
    assert cp["summary"]["paths_found"] >= 1
    fb = _wb(s, cid, action="find_bytes", pattern="48 89 5C 24 ?? 57")
    assert fb["summary"]["results_count"] >= 1
    fi = _wb(s, cid, action="find_instructions", pattern="xor reg, reg")
    assert fi["summary"]["results_count"] >= 1
    rb = _wb(s, cid, action="read_bytes", address="0x140003be8", size=64)
    assert rb["summary"]["size"] == 64
    rs = _wb(s, cid, action="resolve", address="0x140003c58")
    res = rs["summary"]["resolution"] if "resolution" in rs["summary"] else rs["page"]["items"][0]
    assert ".text" in str(res) and "0x3058" in str(res)
    sr = _wb(s, cid, action="string_refs")
    assert sr["summary"]["results_count"] >= 1


def test_b1_read_bytes_cap_and_bad_pattern(choice_case) -> None:
    s, cid = choice_case
    env = s.code_workbench(case_id=cid, action="read_bytes", address="0x140001000", size=100000).model_dump(mode="json")
    assert env["ok"] and env["summary"]["size"] <= 4096
    bad = s.code_workbench(case_id=cid, action="find_bytes", pattern="ZZ 4").model_dump(mode="json")
    assert not bad["ok"]


def test_b2_rename_comment_persist_and_show_everywhere(choice_case) -> None:
    s, cid = choice_case
    _wb(s, cid, action="rename", address="0x140003be8", name="parse_choice_args")
    _wb(s, cid, action="comment", address="0x140003be8", text="parses /C /N /T options")
    _wb(s, cid, action="tag", address="0x140003be8", tags=["cli"])
    case_dir = s.case_store.case_dir(cid)
    assert (case_dir / "annotations.json").is_file()
    # a fresh service instance (new process state) still sees the annotations
    s2 = ReAtlasServices(s.config)
    ic = s2.inspect_code(case_id=cid, unit_id="0x140003be8", mode="disasm", limit=5).model_dump(mode="json")
    assert ic["summary"]["display_name"].startswith("parse_choice_args @0x140003be8")
    lu = s2.list_code_units(case_id=cid, limit=200).model_dump(mode="json")
    assert any(u.get("name") == "parse_choice_args" for u in lu["page"]["items"])
    cp = _wb(s2, cid, action="call_path", source="entry0", target="KERNEL32.dll!GetStdHandle")
    assert "parse_choice_args" in str(cp["page"]["items"]) or "parse_choice_args" in str(cp["summary"])
    lst = _wb(s2, cid, action="list_annotations")
    assert lst["summary"]["total"] >= 1


@pytest.mark.parametrize("fmt,needle", [("r2", "afn parse_choice_args"), ("ghidra_script", "SourceType.USER_DEFINED"),
                                        ("x64dbg", '"labels"'), ("json", "parse_choice_args")])
def test_b2_export_formats(choice_case, fmt: str, needle: str) -> None:
    s, cid = choice_case
    _wb(s, cid, action="rename", address="0x140003be8", name="parse_choice_args")
    env = _wb(s, cid, action="export_annotations", format=fmt)
    text = Path(env["summary"]["path"]).read_text(encoding="utf-8")
    assert needle in text


def test_b2_r2_export_applies_in_radare2(choice_case) -> None:
    s, cid = choice_case
    r2 = shutil.which("radare2") or next(iter((Path(__file__).resolve().parents[2] / "tools" / "radare2").rglob("radare2.exe")), None)
    if not r2:
        pytest.skip("radare2 not installed")
    import subprocess

    _wb(s, cid, action="rename", address="0x140003be8", name="parse_choice_args")
    script = _wb(s, cid, action="export_annotations", format="r2")["summary"]["path"]
    case = s.case_store.get_case(cid)
    cmds = f"aa; . {script}; afl~parse_choice_args"
    out = subprocess.run([str(r2), "-q", "-e", "bin.relocs.apply=true", "-c", cmds, case.canonical_target_path],
                         capture_output=True, text=True, timeout=120)
    assert "parse_choice_args" in out.stdout


def test_b3_library_split_on_choice(choice_case) -> None:
    s, cid = choice_case
    env = s.list_code_units(case_id=cid).model_dump(mode="json")
    sm = env["summary"]
    assert "funções reconhecidas como biblioteca" in sm["library_recognition"]
    assert sm["library_units_count"] + sm["user_code_units_count"] == sm["total_units"]
    names = {f["name"] for f in env["facets_available"]}
    assert {"library_units", "user_code_units"} <= names


@pytest.mark.skipif(not MSPAINT.is_file(), reason="mspaint.exe not present")
def test_b3_rtti_on_benign_system32_cpp_binary() -> None:
    import lief

    from reatlas.analyzers.library_id import PELayout, parse_msvc_rtti

    raw = MSPAINT.read_bytes()
    res = parse_msvc_rtti(PELayout(raw, lief.PE.parse(list(raw))))
    assert len(res["classes"]) >= 50  # measured: 298 classes on Windows 10 LTSC 2021 mspaint.exe
    assert any("::vfunc_" in n for n in res["vfuncs"].values())


@pytest.mark.skipif(not FINDSTR.is_file(), reason="findstr.exe not present")
def test_b3_flirt_matches_msvc_benign(services: ReAtlasServices, tmp_path: Path) -> None:
    dst = tmp_path / "findstr.exe"
    shutil.copyfile(FINDSTR, dst)
    env = services.list_code_units(target_path=str(dst)).model_dump(mode="json")
    sm = env["summary"]
    assert sm["library_units_count"] >= 1  # measured 7/50 on this host (dynamic CRT: few static CRT bodies)


def test_b3_library_fingerprints_no_fp_on_benign() -> None:
    from reatlas.analyzers.library_id import fingerprint_libraries

    for p in (CHOICE, FINDSTR):
        if p.is_file():
            assert fingerprint_libraries(p.read_bytes()) == [], p


def test_cli_parity_wb_and_case_leads(choice_case, monkeypatch: pytest.MonkeyPatch) -> None:
    s, cid = choice_case
    from reatlas.core import config as cfg_mod

    monkeypatch.setenv("REATLAS_HOME", str(s.config.home_dir))
    monkeypatch.setattr(cfg_mod, "_DEFAULT_CONFIG", None)  # the CLI resolves get_config() lazily
    env = {**os.environ, "REATLAS_HOME": str(s.config.home_dir)}
    runner = CliRunner(env=env)
    r = runner.invoke(cli_app, ["wb", "resolve", "--case-id", cid, "--address", "0x140003c58", "--json"])
    assert r.exit_code == 0, r.output
    assert '"code_workbench"' in r.output
    r = runner.invoke(cli_app, ["case", "leads", cid, "--json"])
    assert r.exit_code == 0, r.output


def test_catalog_19_tools_7_prompts_and_stdio_code_workbench(tmp_path: Path) -> None:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    d = tmp_path / "pasta çã"
    d.mkdir()
    target = d / "choice ç.exe"
    shutil.copyfile(CHOICE, target)
    env = {**os.environ, "REATLAS_HOME": str(tmp_path / "home stdio")}
    params = StdioServerParameters(command=sys.executable, args=["-m", "reatlas.mcp_server.server"], env=env)

    async def _run() -> None:
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = {t.name for t in tools.tools}
                assert len(names) == 19 and "code_workbench" in names
                prompts = await session.list_prompts()
                assert len(prompts.prompts) == 7
                res = await session.call_tool("code_workbench", {"action": "resolve", "target_path": str(target), "address": "0x140003c58"})
                assert not res.is_error
                assert "code_workbench" in res.content[0].text

    asyncio.run(asyncio.wait_for(_run(), timeout=300))
