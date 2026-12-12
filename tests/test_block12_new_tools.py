"""Block 12 tests for the 4 new MCP tools (C1-C4): contracts, aliases, unknown-key rejection, budget, CLI parity, E2E stdio."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import stat
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from typer.testing import CliRunner

from reatlas.cli.app import app as cli_app
from reatlas.core.config import ReAtlasConfig
from reatlas.core.synthetic_pe import build_synthetic_pe64
from reatlas.mcp_server.tools import ReAtlasServices


def _build_fake_pyinstaller_pe(dest: Path) -> Path:
    """Create a static-only PE carrying a valid PyInstaller CArchive with a compressed script entry."""
    build_synthetic_pe64(dest, extra_section_data=b"PyInstallerStub\x00" * 8)
    pe_base = dest.read_bytes()
    script_payload = b"# fake pyinstaller bytecode\nprint('hello from pyi')\n"
    cmpr = zlib.compress(script_payload)

    entry_name = b"../../evil_stage\x00"  # intentionally includes Zip Slip path to prove neutralization!
    entry_len = 18 + len(entry_name)
    toc_entry = struct.pack("!IIIIBB", entry_len, 0, len(cmpr), len(script_payload), 1, ord("s")) + entry_name

    # CArchive overlay layout: [data][toc][88B cookie]
    toc_off = len(cmpr)
    toc_len = len(toc_entry)
    pkg_len = len(cmpr) + toc_len + 88
    cookie = b"MEI\x0c\x0b\x0a\x0b\x0e" + struct.pack("!IIII", pkg_len, toc_off, toc_len, 312) + b"python312.dll".ljust(64, b"\x00")
    dest.write_bytes(pe_base + cmpr + toc_entry + cookie)
    return dest


def _build_fake_asar(dest: Path) -> Path:
    """Create a valid minimal Electron ASAR archive with nested JS + traversal-named entry."""
    js_body = b"console.log('electron-payload');\n"
    pkg_body = b'{"name":"demo","main":"index.js"}'
    header_obj = {
        "files": {
            "package.json": {"size": len(pkg_body), "offset": "0"},
            "src": {
                "files": {
                    "../index.js": {"size": len(js_body), "offset": str(len(pkg_body))},
                }
            },
        }
    }
    header_json = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    hdr_padded = header_json + (b"\x00" * pad)
    pickle = struct.pack("<IIII", 4, len(hdr_padded) + 8, len(hdr_padded) + 4, len(header_json))
    dest.write_bytes(pickle + hdr_padded + pkg_body + js_body)
    return dest


# ======================================================================
# C1. hunt_directory — defensive sweep, vanished files, aliases, CLI parity
# ======================================================================
def test_c1_hunt_directory_vanished_file_ranking_aliases_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "c1_home")
    svc = ReAtlasServices(cfg)

    scan_dir = tmp_path / "downloads_mix"
    scan_dir.mkdir()

    # 1. Suspicious unsigned PE with CryptUnprotectData + high-entropy RX section
    sus_pe = scan_dir / "suspicious_loader.exe"
    rx_noise = hashlib.sha512(b"hunt_noise").digest() * 1024
    build_synthetic_pe64(
        sus_pe,
        manifest_xml=b'<assembly><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></assembly>',
        custom_imports={"CRYPT32.dll": ["CryptUnprotectData"], "WINHTTP.dll": ["WinHttpSendRequest"]},
        extra_sections=[(".vmp0", rx_noise, 0xE0000020, None)],
    )
    # 2. Benign text note + empty file + $Recycle.Bin folder (must be skipped)
    (scan_dir / "readme.txt").write_text("harmless readme document\n", encoding="utf-8")
    (scan_dir / "empty.bin").write_bytes(b"")
    recycle = scan_dir / "$Recycle.Bin"
    recycle.mkdir()
    build_synthetic_pe64(recycle / "trashed.exe")

    # 3. File that "vanishes" mid-scan (simulating Defender quarantine between scandir and read)
    vanishing = build_synthetic_pe64(scan_dir / "av_quarantined.exe")
    orig_scan_single = svc.directory_hunter._scan_single_file

    def _vanish_hook(p: Path, size_bytes: int, compiled_yara: Any) -> dict[str, Any]:
        if p.name == "av_quarantined.exe":
            p.unlink(missing_ok=True)
            raise FileNotFoundError(f"File vanished: {p}")
        return orig_scan_single(p, size_bytes, compiled_yara)

    monkeypatch.setattr(svc.directory_hunter, "_scan_single_file", _vanish_hook)

    # Call using tolerant alias (`path` instead of `root_path`)
    env = svc.hunt_directory(path=str(scan_dir), limit=10)
    assert env.ok is True, env.error
    assert env.evidence_id is not None
    s = env.summary or {}
    assert s.get("normalized_fields", {}).get("root_path") == "aliased from 'path'"
    assert s["files_scanned"] == 2
    assert s["errors_count"] == 1
    assert s["skipped_count"] >= 2
    assert len(env.model_dump_json()) <= 32768

    assert env.page is not None and env.page.items
    assert env.page.items[0]["filename"] == "suspicious_loader.exe"
    assert env.page.items[0]["risk_score"] >= 40
    assert env.next_call is not None and env.next_call.tool == "triage_binary"

    # Inspect `errors` facet via `inspect_evidence` (standalone evidence works!)
    err_page = svc.inspect_evidence(evidence_id=env.evidence_id, facet="errors")
    assert err_page.ok is True
    assert err_page.page is not None and len(err_page.page.items) == 1
    assert err_page.page.items[0]["error_type"] == "TARGET_VANISHED"

    # Unknown field rejection (strict Pydantic extra="forbid")
    bad = svc.hunt_directory(root_path=str(scan_dir), options={"bogus_param": 123})
    assert bad.ok is False
    assert bad.error is not None and bad.error.code == "VALIDATION_ERROR"

    # CLI parity: `reatlas hunt --json`
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "c1_cli_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    res = CliRunner().invoke(cli_app, ["hunt", str(scan_dir), "--limit", "5", "--json"])
    assert res.exit_code == 0, res.output
    cli_data = json.loads(res.output)
    assert cli_data["ok"] is True
    assert cli_data["tool"] == "hunt_directory"


# ======================================================================
# C2. extract_embedded — PyInstaller, ASAR, overlay carving, Zip Slip, CLI
# ======================================================================
def test_c2_extract_embedded_pyinstaller_asar_carve_zip_slip_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "c2_home")
    svc = ReAtlasServices(cfg)

    # 1. PyInstaller CArchive with traversal filename -> safely flattened inside extracted/ + child Case
    pyi_file = _build_fake_pyinstaller_pe(tmp_path / "bundle_pyi.exe")
    ext_env = svc.extract_embedded(path=str(pyi_file))
    assert ext_env.ok is True, ext_env.error
    s = ext_env.summary or {}
    assert s.get("normalized_fields", {}).get("target_path") == "aliased from 'path'"
    assert s["extracted_count"] >= 1
    extracted_dir = Path(s["extracted_dir"]).resolve()
    assert ext_env.page is not None and ext_env.page.items
    first = ext_env.page.items[0]
    saved = Path(first["saved_path"]).resolve()
    assert saved.is_file()
    assert saved.parent == extracted_dir
    assert not (saved.stat().st_mode & stat.S_IWRITE)
    assert first["child_case_id"] is not None
    assert ext_env.next_call is not None and ext_env.next_call.tool == "triage_binary"

    # 2. Electron app.asar extraction
    asar_file = _build_fake_asar(tmp_path / "app.asar")
    asar_env = svc.extract_embedded(target_path=str(asar_file), extractors="electron")
    assert asar_env.ok is True, asar_env.error
    assert (asar_env.summary or {})["extracted_count"] == 2

    # 3. PE overlay carving (embedded PE + ZIP)
    inner_pe_path = build_synthetic_pe64(tmp_path / "inner_tmp.exe", extra_section_data=b"CarvedInnerPE\x00" * 16)
    inner_pe = inner_pe_path.read_bytes()
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("config.txt", "c2=https://carved.example.invalid")
    carrier = build_synthetic_pe64(tmp_path / "carrier_overlay.exe", extra_section_data=b"OuterCarrier\x00" * 16)
    carrier.write_bytes(carrier.read_bytes() + b"\x00" * 16 + inner_pe + zip_buf.getvalue())
    carve_env = svc.extract_embedded(target_path=str(carrier), extractors=["carve"])
    assert carve_env.ok is True, carve_env.error
    carved_types = {i["type"] for i in (carve_env.page.items if carve_env.page else [])}
    assert "carved_pe" in carved_types
    assert "carved_zip" in carved_types

    # 4. Unknown field rejection
    bad = svc.extract_embedded(target_path=str(pyi_file), options={"unknown_flag": True})
    assert bad.ok is False and bad.error is not None and bad.error.code == "VALIDATION_ERROR"

    # 5. CLI parity
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "c2_cli_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    res = CliRunner().invoke(cli_app, ["extract", str(asar_file), "--extractor", "electron", "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["summary"]["extracted_count"] == 2


# ======================================================================
# C3. reputation_lookup — local-first, opt-in hash-only, TTL cache, CLI
# ======================================================================
def test_c3_reputation_lookup_local_first_opt_in_hash_only_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("REATLAS_MB_API_KEY", raising=False)
    monkeypatch.delenv("REATLAS_VT_API_KEY", raising=False)
    cfg = ReAtlasConfig(home_dir=tmp_path / "c3_home")
    svc = ReAtlasServices(cfg)

    sample = build_synthetic_pe64(tmp_path / "rep_sample.exe", extra_section_data=b"ReputationProbe\x00" * 8)
    sha = hashlib.sha256(sample.read_bytes()).hexdigest()

    # 1. Default offline mode (no API keys): online sources skipped & declared in limitations
    env1 = svc.reputation_lookup(path=str(sample))
    assert env1.ok is True, env1.error
    assert env1.evidence_id is not None
    assert (env1.summary or {}).get("online_queried") == []
    assert any("REATLAS_MB_API_KEY" in l for l in env1.limitations)
    assert any("REATLAS_VT_API_KEY" in l for l in env1.limitations)
    assert (env1.summary or {}).get("normalized_fields", {}).get("target_path") == "aliased from 'path'"

    # Ready suggested_observation must be accepted directly by notebook_record!
    obs = (env1.summary or {}).get("suggested_observation")
    assert isinstance(obs, dict) and obs["evidence_ids"] == [env1.evidence_id]
    nb_env = svc.notebook_record(case_id=str(env1.case_id), action="add_finding", finding=obs)
    assert nb_env.ok is True, nb_env.error

    # 2. Second lookup hits TTL cache
    env_cached = svc.reputation_lookup(case_id=str(env1.case_id))
    assert env_cached.ok is True
    assert (env_cached.summary or {}).get("cached") is True

    # 3. Opt-in online hash-only queries (mocked HTTP verifying ONLY SHA-256 hash is sent)
    sent_payloads: list[str] = []

    def _mock_mb(h: str, key: str, timeout_sec: int = 10) -> dict[str, Any]:
        assert h == sha and key == "mb-secret-test"
        sent_payloads.append(f"mb:{h}")
        return {"source": "malwarebazaar", "queried": True, "found": True, "family": "LummaStealer", "tags": ["stealer"], "first_seen": "2026-12-01"}

    def _mock_vt(h: str, key: str, timeout_sec: int = 10) -> dict[str, Any]:
        assert h == sha and key == "vt-secret-test"
        sent_payloads.append(f"vt:{h}")
        return {"source": "virustotal", "queried": True, "found": True, "malicious": 42, "suspicious": 1, "family": "trojan.lumma", "tags": ["peexe"], "first_submission_date": 1733000000}

    monkeypatch.setenv("REATLAS_MB_API_KEY", "mb-secret-test")
    monkeypatch.setenv("REATLAS_VT_API_KEY", "vt-secret-test")
    monkeypatch.setattr("reatlas.analyzers.reputation._query_malwarebazaar_hash", _mock_mb)
    monkeypatch.setattr("reatlas.analyzers.reputation._query_virustotal_hash", _mock_vt)

    env_online = svc.reputation_lookup(file_hash=sha, refresh=True)
    assert env_online.ok is True, env_online.error
    assert sent_payloads == [f"mb:{sha}", f"vt:{sha}"]
    assert (env_online.summary or {})["verdict"] == "KNOWN_THREAT_HIT"
    assert "LummaStealer" in (env_online.summary or {})["families"]
    assert (env_online.summary or {})["normalized_fields"]["sha256"] == "aliased from 'file_hash'"

    # Unknown field rejection
    bad = svc.reputation_lookup(sha256=sha, options={"upload_file": True})
    assert bad.ok is False and bad.error is not None and bad.error.code == "VALIDATION_ERROR"

    # CLI parity (offline hash-only)
    monkeypatch.delenv("REATLAS_MB_API_KEY", raising=False)
    monkeypatch.delenv("REATLAS_VT_API_KEY", raising=False)
    monkeypatch.setenv("REATLAS_HOME", str(tmp_path / "c3_cli_home"))
    from reatlas.core import config as cfg_mod

    cfg_mod.get_config(reload=True)
    res = CliRunner().invoke(cli_app, ["reputation", "--sha256", sha, "--offline", "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["summary"]["sha256"] == sha


# ======================================================================
# C4. diff_binaries — MCP promotion, facets added/removed/changed, aliases
# ======================================================================
def test_c4_diff_binaries_mcp_facets_aliases_and_function_hashes(tmp_path: Path) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "c4_home")
    svc = ReAtlasServices(cfg)

    pe_a = build_synthetic_pe64(
        tmp_path / "variant_v1.exe",
        extra_section_data=b"https://v1.example.invalid/ping\x00SharedBeaconString\x00",
        custom_imports={"WINHTTP.dll": ["WinHttpOpen"]},
    )
    pe_b = build_synthetic_pe64(
        tmp_path / "variant_v2.exe",
        extra_section_data=b"https://v2.example.invalid/exfil\x00SharedBeaconString\x00",
        custom_imports={"WINHTTP.dll": ["WinHttpOpen"], "CRYPT32.dll": ["CryptUnprotectData"]},
    )

    # Call in compact MCP mode using aliases `file_a`/`file_b`
    env = svc.diff_binaries(
        file_a=str(pe_a),
        file_b=str(pe_b),
        skip_capa=True,
        include_full_diff=False,
    )
    assert env.ok is True, env.error
    assert env.evidence_id is not None
    assert len(env.model_dump_json()) <= 8000
    s = env.summary or {}
    assert s["normalized_fields"]["target_a"] == "aliased from 'file_a'"
    assert s["normalized_fields"]["target_b"] == "aliased from 'file_b'"
    assert 0.0 < float(s["similarity_score"]) < 100.0
    facet_names = {f.name for f in env.facets_available}
    assert {"added", "removed", "changed"} <= facet_names

    added_page = svc.inspect_evidence(evidence_id=env.evidence_id, case_id=env.case_id, facet="added")
    assert added_page.ok is True
    assert added_page.page is not None and len(added_page.page.items) > 0

    # Unknown field rejection
    bad = svc.diff_binaries(str(pe_a), str(pe_b), include_full_diff=False, options={"not_a_param": 1})
    assert bad.ok is False and bad.error is not None and bad.error.code == "VALIDATION_ERROR"


# ======================================================================
# D1. Catalog regression (19 tools + 7 prompts) & E2E stdio for new tools
# ======================================================================
def test_d1_catalog_19_tools_and_e2e_stdio_new_tools(tmp_path: Path) -> None:
    scripts_dir = Path(sys.executable).resolve().parent
    cmd = str(scripts_dir / "reatlas-mcp.exe") if (scripts_dir / "reatlas-mcp.exe").is_file() else str(Path(sys.executable).resolve())
    args = ["--stdio"] if cmd.endswith("reatlas-mcp.exe") else ["-m", "reatlas.mcp_server.server", "--stdio"]

    hunt_dir = tmp_path / "stdio_hunt"
    hunt_dir.mkdir()
    pe_a = build_synthetic_pe64(hunt_dir / "sample_a.exe", extra_section_data=b"https://a.example.invalid/c2\x00")
    pe_b = build_synthetic_pe64(hunt_dir / "sample_b.exe", extra_section_data=b"https://b.example.invalid/c2\x00")
    asar = _build_fake_asar(tmp_path / "stdio.asar")

    env = os.environ.copy()
    env["REATLAS_HOME"] = str(tmp_path / "stdio_b12_home")
    env["PYTHONIOENCODING"] = "utf-8"
    env.pop("REATLAS_MB_API_KEY", None)
    env.pop("REATLAS_VT_API_KEY", None)

    params = StdioServerParameters(command=cmd, args=args, env=env)
    err_log = tmp_path / "stdio_err.log"

    async def _run() -> None:
        with err_log.open("w+", encoding="utf-8") as efh:
            async with stdio_client(params, errlog=efh) as (rs, ws):
                async with ClientSession(rs, ws) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    prompts_res = await session.list_prompts()
                    assert len(tools_res.tools) == 19
                    assert len(prompts_res.prompts) == 7

                    tmap = {t.name: t for t in tools_res.tools}
                    for new_name in ("hunt_directory", "extract_embedded", "reputation_lookup", "diff_binaries"):
                        assert new_name in tmap
                        assert len((tmap[new_name].description or "").strip()) > 80

                    def _parse(res: Any) -> dict[str, Any]:
                        txt = next(b.text for b in res.content if getattr(b, "text", None))
                        assert len(txt.encode("utf-8")) <= 32768
                        data = json.loads(txt)
                        compact = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
                        assert len(compact) <= 8000, f"Exceeded 8000 char soft budget: {len(compact)}"
                        return data

                    h_data = _parse(await session.call_tool("hunt_directory", {"root_path": str(hunt_dir), "limit": 10}))
                    assert h_data["ok"] is True and h_data["summary"]["files_scanned"] == 2

                    e_data = _parse(await session.call_tool("extract_embedded", {"target_path": str(asar), "extractors": ["electron"]}))
                    assert e_data["ok"] is True and e_data["summary"]["extracted_count"] == 2

                    r_data = _parse(await session.call_tool("reputation_lookup", {"target_path": str(pe_a), "online": False}))
                    assert r_data["ok"] is True and r_data["evidence_id"]

                    d_data = _parse(await session.call_tool("diff_binaries", {"target_a": str(pe_a), "target_b": str(pe_b), "skip_capa": True}))
                    assert d_data["ok"] is True and d_data["evidence_id"]

    asyncio.run(_run())
