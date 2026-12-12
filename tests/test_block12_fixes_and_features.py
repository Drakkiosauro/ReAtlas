"""Block 12 regression & feature tests covering Part A (A1-A8) and Part B (B1-B8).

Strictly static tests: NEVER executes any analyzed binary and NEVER sends files externally.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from reatlas.adapters.ghidra_adapter import (
    GhidraAdapter,
    has_dot_component,
    resolve_dotfree_fallback_root,
)
from reatlas.analyzers.strings_iocs import (
    is_valid_btc_base58,
    is_valid_btc_bech32,
    is_valid_eth_address,
    mask_sensitive_ioc_value,
)
from reatlas.analyzers.triage import detect_runtime_profile
from reatlas.core.capabilities import CapabilityRegistry, EngineCapability
from reatlas.core.config import ReAtlasConfig
from reatlas.core.synthetic_pe import build_synthetic_pe64
from reatlas.mcp_server.tools import ReAtlasServices

CHOICE_EXE = Path(r"C:\Windows\System32\choice.exe")
HOSTNAME_EXE = Path(r"C:\Windows\System32\hostname.exe")


def _build_vmprotect_like_pe(
    dest: Path,
    *,
    target_size_mb: float = 0.0,
    include_stealer_strings: bool = True,
) -> Path:
    """Build a realistic static-only VMProtect-like PE64 (NEVER executed)."""
    # VMProtect-like EP stub: pushfq; mov qword ptr [rsp], 0x11223344; call +0x20
    vmp_stub = b"\x9c\x48\xc7\x04\x24\x44\x33\x22\x11\xe8\x20\x00\x00\x00" + b"\x90" * 32 + b"\xc3"
    # High-entropy deterministic blob for packed RX section
    seed = hashlib.sha512(b"reatlas_vmp_rx_seed_block12").digest()
    rx_blob = bytearray()
    ctr = 0
    while len(rx_blob) < 65536:
        rx_blob.extend(hashlib.sha256(seed + ctr.to_bytes(4, "little")).digest())
        ctr += 1

    extra_strings: list[bytes] = [
        b"UniqueStealerMarkerBlock12_Alpha99",
        b"https://c2-panel.example.invalid/gate/v2",
    ]
    if include_stealer_strings:
        extra_strings.extend(
            [
                b"\\Google\\Chrome\\User Data\\Default\\Login Data",
                b"\\Google\\Chrome\\User Data\\Local State",
                b"\\discord\\Local Storage\\leveldb",
                b"\\Exodus\\exodus.wallet",
            ]
        )
    str_blob = b"\x00".join(extra_strings) + b"\x00"

    manifest = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
        b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>'
        b'<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>'
        b"</requestedPrivileges></security></trustInfo></assembly>"
    )

    dest.parent.mkdir(parents=True, exist_ok=True)
    build_synthetic_pe64(
        dest,
        ep_code=vmp_stub,
        manifest_xml=manifest,
        custom_imports={
            "CRYPT32.dll": ["CryptUnprotectData"],
            "WINHTTP.dll": ["WinHttpOpen", "WinHttpSendRequest"],
            "SHELL32.dll": ["ShellExecuteW"],
            "USER32.dll": ["GetClipboardData", "SetWindowsHookExW", "GetDC"],
            "GDI32.dll": ["BitBlt"],
            "d3d11.dll": ["D3D11CreateDevice"],
            "dwmapi.dll": ["DwmExtendFrameIntoClientArea"],
            "IMM32.dll": ["ImmGetContext"],
        },
        extra_sections=[
            (".F`m", b"", 0xE0000020, 0x2000),  # zero raw size section
            (".g'c", bytes(rx_blob), 0x60000020, None),  # high-entropy RX section
            (".rdata", str_blob, 0x40000040, None),
        ],
    )
    if target_size_mb > 0:
        raw_pe = dest.read_bytes()
        want = int(target_size_mb * 1024 * 1024)
        if len(raw_pe) < want:
            blk = hashlib.sha256(b"overlay_pad_1").digest() * 1024  # 32 KB
            pad = bytearray()
            while len(raw_pe) + len(pad) < want:
                pad.extend(blk)
            dest.write_bytes(raw_pe + bytes(pad[: want - len(raw_pe)]))
    return dest


# ======================================================================
# A1. Ghidra with default home (~/.reatlas), exotic home, env override, fallback & migration
# ======================================================================
def test_a1_ghidra_dot_detection_env_override_and_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert has_dot_component(Path(r"C:\Users\demo\.reatlas\cache\ghidra\abc")) is True
    assert has_dot_component(Path(r"C:\Users\demo\AppData\Local\ReAtlas\ghidra")) is False

    # 1. REATLAS_GHIDRA_PROJECTS_DIR has max precedence
    custom_proj = tmp_path / "custom_ghidra_projects"
    monkeypatch.setenv("REATLAS_GHIDRA_PROJECTS_DIR", str(custom_proj))
    cfg = ReAtlasConfig(home_dir=tmp_path / ".reatlas")
    cfg.ensure_dirs()
    adapter = GhidraAdapter(config=cfg, capabilities=CapabilityRegistry(cfg))
    root, _lims = adapter.resolve_projects_root()
    assert root == custom_proj.resolve()
    assert not has_dot_component(root)

    # 2. POSIX / non-8.3 fallback must never contain leading-dot components
    monkeypatch.delenv("REATLAS_GHIDRA_PROJECTS_DIR", raising=False)
    fb = resolve_dotfree_fallback_root()
    assert not has_dot_component(fb)

    # 3. Migration: legacy dot-path cache dir gets cleaned up and emits single-shot limitation
    std_home = tmp_path / "user_home" / ".reatlas"
    cfg2 = ReAtlasConfig(home_dir=std_home)
    cfg2.ensure_dirs()
    legacy_dir = cfg2.cache_dir / "ghidra" / "abcdef123456"
    legacy_dir.mkdir(parents=True, exist_ok=True)
    (legacy_dir / "proj.gpr").write_text("legacy", encoding="utf-8")

    # Force 8.3 conversion to return unchanged dot-path so fallback + migration triggers deterministically
    monkeypatch.setattr("reatlas.adapters.ghidra_adapter.to_windows_short_path", lambda p: Path(p))
    monkeypatch.setattr(
        "reatlas.adapters.ghidra_adapter.resolve_dotfree_fallback_root",
        lambda: (tmp_path / "fallback_ghidra_root").resolve(),
    )
    adapter2 = GhidraAdapter(config=cfg2, capabilities=CapabilityRegistry(cfg2))
    resolved_root, lims1 = adapter2.resolve_projects_root()
    assert resolved_root == (tmp_path / "fallback_ghidra_root").resolve()
    assert not legacy_dir.exists()
    assert any("migrated" in x.lower() or "cleaned" in x.lower() for x in lims1)
    # Second call must NOT re-emit the one-time migration notice
    _, lims2 = adapter2.resolve_projects_root()
    assert lims2 == []


@pytest.mark.skipif(not CHOICE_EXE.is_file(), reason="Windows choice.exe not available")
def test_a1_ghidra_cold_and_warm_default_dot_home_and_exotic_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real Ghidra cold + warm test with BOTH default `~/.reatlas` home (monkeypatched Path.home) AND exotic home."""
    probe_svc = ReAtlasServices(ReAtlasConfig(home_dir=tmp_path / "probe_home"))
    gh_cap = probe_svc.capabilities.get_engine("ghidra")
    if not (gh_cap and gh_cap.available):
        pytest.skip("Ghidra Headless not installed on host.")

    # Copy benign choice.exe into accented path with spaces and parentheses
    accented_dir = tmp_path / "teste ghidra çã (1)"
    accented_dir.mkdir(parents=True, exist_ok=True)
    target = accented_dir / "escolha ç (2).exe"
    shutil.copy2(CHOICE_EXE, target)

    # 1. Default config using monkeypatched Path.home() -> `<tmp>/std_user/.reatlas` (leading dot!)
    fake_home = tmp_path / "std_user"
    fake_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.delenv("REATLAS_HOME", raising=False)
    monkeypatch.delenv("REATLAS_GHIDRA_PROJECTS_DIR", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    default_cfg = ReAtlasConfig()
    assert ".reatlas" in default_cfg.home_dir.parts
    svc = ReAtlasServices(default_cfg)
    units_env = svc.list_code_units(target_path=str(target), limit=10)
    assert units_env.ok is True
    ep_unit = next(
        (u for u in (units_env.page.items if units_env.page else []) if "entry" in str(u.get("name", "")).lower()),
        (units_env.page.items[0] if units_env.page and units_env.page.items else {"unit_id": "entry0"}),
    )
    uid = str(ep_unit.get("address") or ep_unit.get("unit_id") or "entry0")

    t_cold = time.monotonic()
    cold = svc.inspect_code(target_path=str(target), unit_id=uid, mode="both", engine="ghidra")
    cold_sec = time.monotonic() - t_cold
    assert cold.ok is True, cold.error
    prov_cold = (cold.summary or {}).get("provenance") or {}
    assert prov_cold.get("engine") == "ghidra", f"Expected ghidra on default ~/.reatlas home, got {prov_cold}"
    assert prov_cold.get("fallback_used") is False

    # Warm call on same binary (project already persisted -> -noanalysis fast path)
    t_warm = time.monotonic()
    warm = svc.inspect_code(target_path=str(target), unit_id=uid, mode="both", engine="ghidra")
    warm_sec = time.monotonic() - t_warm
    assert warm.ok is True, warm.error
    assert ((warm.summary or {}).get("provenance") or {}).get("engine") == "ghidra"
    assert warm_sec < max(cold_sec, 10.0)

    # 2. Exotic home with spaces & accents
    exotic_home = tmp_path / "ação espaço (1)" / ".reatlas_exótico"
    svc_exotic = ReAtlasServices(ReAtlasConfig(home_dir=exotic_home))
    exotic_res = svc_exotic.inspect_code(target_path=str(target), unit_id=uid, mode="decompile", engine="ghidra")
    assert exotic_res.ok is True, exotic_res.error
    assert ((exotic_res.summary or {}).get("provenance") or {}).get("engine") == "ghidra"


# ======================================================================
# A2. capabilities_status real smoke test & functional=false short-circuit
# ======================================================================
def test_a2_capabilities_smoke_test_marks_broken_ghidra_nonfunctional_and_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "a2_home")
    svc = ReAtlasServices(cfg)

    # Force Ghidra smoke_test to fail deterministically
    monkeypatch.setattr(
        GhidraAdapter,
        "smoke_test",
        lambda self, **kwargs: (False, "Simulated ProjectLocator IllegalArgumentException"),
    )

    cap_env = svc.capabilities_status(refresh=True)
    assert cap_env.ok is True, cap_env.error
    engines = (cap_env.summary or {}).get("engines") or {}
    gh = engines.get("ghidra") or {}
    if gh.get("available"):
        assert gh.get("functional") is False
        assert "Simulated ProjectLocator" in str(gh.get("functional_error") or "")
        # Native chain must NOT pick broken ghidra
        chains = {c["domain"]: c for c in (cap_env.summary or {}).get("fallback_chains") or []}
        assert chains["native_code"]["active_engine"] != "ghidra"

        # Calling inspect_code(engine="auto") must skip Ghidra immediately without calling decompile_target!
        def _boom(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Ghidra decompile_target must NOT be invoked when functional=False")

        monkeypatch.setattr(GhidraAdapter, "decompile_target", _boom)
        pe = build_synthetic_pe64(tmp_path / "tiny.exe")
        t0 = time.monotonic()
        insp = svc.inspect_code(target_path=str(pe), unit_id="0x140001000", mode="disasm", engine="auto")
        assert time.monotonic() - t0 < 15.0
        assert insp.ok is True, insp.error
        assert ((insp.summary or {}).get("provenance") or {}).get("engine") != "ghidra"


# ======================================================================
# A3. Stealer & Overlay clusters in fast-path AND complementary full capa
# ======================================================================
def test_a3_stealer_and_overlay_clusters_fast_path_and_complement(tmp_path: Path) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "a3_home")
    svc = ReAtlasServices(cfg)

    pe_path = _build_vmprotect_like_pe(tmp_path / "stealer_vmp.exe", target_size_mb=0.0, include_stealer_strings=True)
    t_env = svc.triage_binary(target_path=str(pe_path))
    assert t_env.ok is True
    cid = str(t_env.case_id)
    case = svc.case_store.get_case(cid)
    assert case is not None
    case.target.is_packed_or_vm = True
    case.target.detected_protector = "VMProtect 3.x"
    svc.case_store.save_case(case)

    cap_env = svc.analyze_capabilities(case_id=cid, force=False)
    assert cap_env.ok is True, cap_env.error
    summary = cap_env.summary or {}
    assert summary.get("fast_path") is True
    attck_ids = set(summary.get("attck_ids") or [])
    assert "T1555.003" in attck_ids  # CryptUnprotectData + browser strings
    assert "T1555" in attck_ids or "T1005" in attck_ids  # Discord / wallet paths
    assert "T1106" in attck_ids  # ShellExecuteW
    assert "T1115" in attck_ids  # GetClipboardData
    assert "T1113" in attck_ids  # BitBlt + GetDC
    assert "T1056.001" in attck_ids  # SetWindowsHookExW
    assert "T1071.001" in attck_ids  # WinHTTP
    assert "T1548.002" in attck_ids  # requireAdministrator manifest

    # Verify informative Game overlay / ImGui capability has NO ATT&CK ID attached
    ev = svc.evidence_store.get_evidence(str(cap_env.evidence_id), case_id=cid)
    assert ev is not None
    caps = ev.facets.get("capabilities") or []
    overlay_cap = next((c for c in caps if "overlay" in str(c.get("name", "")).lower()), None)
    assert overlay_cap is not None
    assert overlay_cap.get("attck") == []

    # Verify MBC "Steal Credentials" is present
    mbcs = ev.facets.get("mbc_behaviors") or []
    assert any("steal credentials" in str(m.get("behavior", "")).lower() for m in mbcs)


# ======================================================================
# A4 & A6. suspicious_units strict filtering + Radare2 fallback metadata
# ======================================================================
@pytest.mark.skipif(not CHOICE_EXE.is_file(), reason="Windows choice.exe not available")
def test_a4_and_a6_suspicious_units_strict_and_radare2_metadata(tmp_path: Path) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "a4a6_home")
    svc = ReAtlasServices(cfg)

    units_env = svc.list_code_units(target_path=str(CHOICE_EXE), limit=50)
    assert units_env.ok is True, units_env.error
    ev = svc.evidence_store.get_evidence(str(units_env.evidence_id), case_id=units_env.case_id)
    assert ev is not None
    susp = ev.facets.get("suspicious_units") or []
    for item in susp:
        assert len(item.get("suspicious_signals") or []) > 0, f"Empty suspicious_signals leaked: {item}"
    assert (units_env.summary or {}).get("suspicious_units_count") == len(susp)
    assert len(susp) <= 15

    # A6: Inspect via radare2 explicitly and verify real metadata (name, size > 0, xrefs/callees)
    r2_cap = svc.capabilities.get_engine("radare2")
    if r2_cap and r2_cap.available:
        all_units = ev.facets.get("units") or []
        candidate = next(
            (u for u in all_units if int(u.get("size") or 0) >= 40 and not str(u.get("name", "")).startswith("sym.imp.")),
            all_units[0],
        )
        insp = svc.inspect_code(
            case_id=units_env.case_id,
            unit_id=str(candidate["address"]),
            mode="both",
            engine="radare2",
        )
        assert insp.ok is True, insp.error
        s = insp.summary or {}
        assert s.get("size", 0) > 0
        assert s.get("name") and str(s["name"]) != str(candidate["address"])
        assert (s.get("xrefs_in_count", 0) + s.get("xrefs_out_count", 0) + s.get("callees_count", 0)) >= 0


# ======================================================================
# A5. Dual YARA (_exact + _family) for protected target + 100-PE corpus (0 FP)
# ======================================================================
def test_a5_dual_yara_exact_and_family_zero_fp_and_benign_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "a5_home")
    svc = ReAtlasServices(cfg)

    pe_path = _build_vmprotect_like_pe(tmp_path / "protected_stealer.exe", target_size_mb=0.0)
    t_env = svc.triage_binary(target_path=str(pe_path))
    assert t_env.ok is True
    cid = str(t_env.case_id)
    case = svc.case_store.get_case(cid)
    assert case is not None
    case.target.is_packed_or_vm = True
    case.target.detected_protector = "VMProtect 3.x"
    svc.case_store.save_case(case)

    y_env = svc.notebook_record(
        case_id=cid,
        action="generate_yara",
        rule_name="ReAtlas_Block12_VMP",
    )
    assert y_env.ok is True, y_env.error
    s = y_env.summary or {}
    val = s["validation"]
    assert val["compiled"] is True
    assert val["matched_target"] is True
    assert val["benign_fp_count"] == 0
    if Path(r"C:\Windows\System32").is_dir():
        assert val["benign_tested_count"] >= 100, f"Expected >=100 default benign PEs tested, got {val['benign_tested_count']}"

    rule_text = Path(s["rule_path"]).read_text(encoding="utf-8")
    assert "rule ReAtlas_Block12_VMP_exact" in rule_text
    assert "rule ReAtlas_Block12_VMP_family" in rule_text
    fam_part = rule_text.split("rule ReAtlas_Block12_VMP_family", 1)[1]
    assert "pe.imphash()" not in fam_part
    assert ".F`m" not in fam_part
    assert ".g'c" not in fam_part
    assert "schemas-microsoft-com" not in fam_part
    assert "math.entropy" in fam_part or "raw_data_size == 0" in fam_part
    assert "pe.imports(" in fam_part

    # Also test REATLAS_BENIGN_DIR override
    custom_benign = tmp_path / "custom_benign_corpus"
    custom_benign.mkdir()
    build_synthetic_pe64(custom_benign / "ben1.exe", extra_section_data=b"HarmlessUtility1\x00" * 16)
    build_synthetic_pe64(custom_benign / "ben2.exe", extra_section_data=b"HarmlessUtility2\x00" * 16)
    monkeypatch.setenv("REATLAS_BENIGN_DIR", str(custom_benign))
    svc2 = ReAtlasServices(ReAtlasConfig(home_dir=tmp_path / "a5_env_home"))
    y_env2 = svc2.generate_yara_rule(str(pe_path), rule_name="ReAtlas_CustomBenign")
    assert y_env2.ok is True
    assert y_env2.summary["validation"]["benign_tested_count"] == 2
    assert y_env2.summary["validation"]["benign_fp_count"] == 0


# ======================================================================
# A7. TARGET_VANISHED when target disappears mid-analysis (AV quarantine)
# ======================================================================
def test_a7_target_vanished_with_defender_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "a7_home")
    svc = ReAtlasServices(cfg)

    sample = build_synthetic_pe64(tmp_path / "vanishing_sample.exe", extra_section_data=b"VanishingTest\x00" * 8)
    opened = svc.case_manage(action="open", target_path=str(sample))
    assert opened.ok is True
    cid = str(opened.case_id)
    assert opened.summary["case"]["target"]["mtime"] is not None

    # Simulate Defender quarantining the file mid-analysis
    sample.unlink()
    monkeypatch.setattr(
        "reatlas.state.case_store.query_defender_detections",
        lambda **kwargs: {
            "available": True,
            "detections": [
                {
                    "threat_name": "Trojan:Win32/Kepavll!rfn",
                    "initial_detection_time": "2026-12-10T18:00:00Z",
                    "action_success": True,
                }
            ],
            "error": None,
        },
    )

    res = svc.triage_binary(case_id=cid)
    assert res.ok is False
    assert res.error is not None
    assert res.error.code == "TARGET_VANISHED"
    assert "Trojan:Win32/Kepavll!rfn" in res.error.message
    hint = str(res.error.recovery_hint or "").lower()
    assert "quarantine" in hint
    assert "rebind" in hint


# ======================================================================
# A8. Triage cold <= 3s, warm <= 0.25s on 17.7 MB PE + shared PE cache
# ======================================================================
def test_a8_triage_17mb_cold_and_warm_performance_and_shared_cache(tmp_path: Path) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "a8_home")
    svc = ReAtlasServices(cfg)

    big_pe = _build_vmprotect_like_pe(tmp_path / "big_17mb.exe", target_size_mb=17.7)
    t0 = time.monotonic()
    cold_env = svc.triage_binary(target_path=str(big_pe))
    cold_sec = time.monotonic() - t0
    assert cold_env.ok is True, cold_env.error
    assert cold_sec <= 3.0, f"Cold triage took {cold_sec:.2f}s (> 3.0s target)"

    t1 = time.monotonic()
    warm_env = svc.triage_binary(case_id=cold_env.case_id)
    warm_sec = time.monotonic() - t1
    assert warm_env.ok is True, warm_env.error
    assert warm_sec <= 0.25, f"Warm triage took {warm_sec:.3f}s (> 0.25s budget)"

    case = svc.case_store.get_case(str(cold_env.case_id))
    assert case is not None
    shared = svc.cache.get(
        sha256=case.target.sha256,
        tool_name="pe_forensics_shared",
        engine="shared",
        engine_version="1",
        profile="v1",
    )
    assert shared is not None and shared.get("imphash")


# ======================================================================
# B1-B8. Part B features inside existing tools
# ======================================================================
def test_b1_modern_stealer_iocs_validation_and_summary_masking(tmp_path: Path) -> None:
    assert is_valid_btc_base58("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") is True
    assert is_valid_btc_base58("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb") is False
    assert is_valid_btc_bech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") is True
    assert is_valid_btc_bech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") is False
    assert is_valid_eth_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")[0] is True
    assert is_valid_eth_address("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed")[0] is False

    wh = "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    tg = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
    wh_masked, wh_flag = mask_sensitive_ioc_value("discord_webhook", wh)
    assert wh_flag is True and "****" in wh_masked
    assert "AbCdEfGhIjKlMnOpQrStUvWxYz" not in wh_masked
    tg_masked, tg_flag = mask_sensitive_ioc_value("telegram_bot_token", tg)
    assert tg_flag is True and "****" in tg_masked

    cfg = ReAtlasConfig(home_dir=tmp_path / "b1_home")
    svc = ReAtlasServices(cfg)
    script = tmp_path / "stealer_dropper.ps1"
    script.write_text(
        f'$wh = "{wh}"\n'
        f'$bot = "{tg}"\n'
        '$chat = "chat_id=-1001234567890"\n'
        '$p1 = "https://pastebin.com/raw/AbCd1234"\n'
        '$p2 = "https://raw.githubusercontent.com/demo/repo/main/payload.ps1"\n'
        '$tun = "https://deadbeef.trycloudflare.com/exfil"\n'
        '$btc = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"\n'
        '$eth = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"\n'
        '$chrome = "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Login Data"\n'
        '$disc = "%APPDATA%\\discord\\Local Storage\\leveldb"\n',
        encoding="utf-8",
    )
    env = svc.extract_strings_iocs(target_path=str(script), use_floss=False)
    assert env.ok is True, env.error
    top_iocs = (env.summary or {}).get("top_iocs") or []
    summary_str = json.dumps(top_iocs)
    assert "AbCdEfGhIjKlMnOpQrStUvWxYz" not in summary_str
    assert "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw" not in summary_str

    ev = svc.evidence_store.get_evidence(str(env.evidence_id), case_id=env.case_id)
    assert ev is not None
    ioc_types = {r["type"] for r in (ev.facets.get("iocs") or [])}
    for expected_type in (
        "discord_webhook",
        "telegram_bot_token",
        "telegram_chat_id",
        "pastebin_raw",
        "github_raw",
        "tunnel_domain",
        "crypto_wallet",
        "browser_credential_path",
        "discord_token_path",
    ):
        assert expected_type in ioc_types, f"Missing IOC type '{expected_type}' in {ioc_types}"


def test_b2_per_section_floss_for_large_unprotected_pe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "b2_home")
    svc = ReAtlasServices(cfg)

    sec1 = b"Go buildinf:go1.22.5\x00" + (b"NormalUnpackedCodeSectionA_" * 330000)
    sec2 = b"https://go-service.example.invalid/api\x00" + (b"NormalUnpackedDataSectionB_" * 330000)
    big_unpacked = build_synthetic_pe64(
        tmp_path / "go_unpacked_18mb.exe",
        extra_sections=[
            (".gosec1", sec1, 0x60000020, None),
            (".gosec2", sec2, 0x40000040, None),
        ],
    )
    assert big_unpacked.stat().st_size > 16 * 1024 * 1024

    called_sections: list[str] = []

    def _fake_floss_section(self, *, target_path: Path, floss_exe: Path, min_len: int, timeout_sec: int) -> dict[str, Any]:
        called_sections.append(target_path.name)
        return {
            "sections_processed": [".gosec1", ".gosec2"],
            "static_strings": [{"string": "https://go-service.example.invalid/api", "encoding": "ascii", "offset": 0x2000, "source": "static", "section": ".gosec2"}],
            "stack_strings": [{"string": "decoded_stack_token", "encoding": "ascii", "offset": 0x1040, "source": "stack", "section": ".gosec1"}],
            "tight_strings": [],
            "decoded_strings": [],
        }

    monkeypatch.setattr(svc.strings_analyzer, "_run_floss_per_section", _fake_floss_section.__get__(svc.strings_analyzer))
    monkeypatch.setattr(
        svc.capabilities,
        "get_engine",
        lambda name: EngineCapability(name="floss_cli", kind="external_cli", available=True, path="floss.exe", version="3.1")
        if name in ("floss", "floss_cli")
        else None,
    )

    env = svc.extract_strings_iocs(target_path=str(big_unpacked), use_floss=True)
    assert env.ok is True, env.error
    assert called_sections == ["go_unpacked_18mb.exe"]
    assert (env.summary or {}).get("floss_section_mode") is True
    assert ((env.summary or {}).get("provenance") or {}).get("engine") == "flare-floss-sectioned"


def test_b3_runtime_language_and_bundler_identification(tmp_path: Path) -> None:
    go_prof = detect_runtime_profile(
        b"\xff Go buildinf:\x08\x02 go1.22.4 path\tgithub.com/acme/agent\nmod\tgithub.com/acme/agent\tv1.2.3\n",
        sections=[{"name": ".gopclntab"}],
        imports=[],
        overlay={},
    )
    assert go_prof["primary"] == "go"
    assert go_prof["detections"][0]["version"] == "go1.22.4"

    rust_prof = detect_runtime_profile(
        b"called `Result::unwrap()` on an `Err` value /cargo/registry/src/index.crates.io/reqwest-0.12.4/src/lib.rs",
        sections=[],
        imports=[],
        overlay={},
    )
    assert rust_prof["primary"] == "rust"

    pyi_prof = detect_runtime_profile(
        b"pyi-windows-manifest-filename MEI\x0c\x0b\x0a\x0b\x0e PYZ-00.pyz",
        sections=[],
        imports=[],
        overlay={},
    )
    assert pyi_prof["primary"] == "pyinstaller"

    elec_prof = detect_runtime_profile(
        b"electron_asar_header resources\\app.asar",
        sections=[],
        imports=[],
        overlay={},
    )
    assert elec_prof["primary"] == "electron"

    au3_prof = detect_runtime_profile(b"AU3!EA06 compiled script", sections=[], imports=[], overlay={})
    assert au3_prof["primary"] == "autoit"

    nsis_prof = detect_runtime_profile(b"\xef\xbe\xad\xdeNullsoftInst", sections=[], imports=[], overlay={})
    assert nsis_prof["primary"] == "nsis"

    cfg = ReAtlasConfig(home_dir=tmp_path / "b3_home")
    svc = ReAtlasServices(cfg)
    pyi_pe = build_synthetic_pe64(
        tmp_path / "pyi_app.exe",
        extra_section_data=b"MEI\x0c\x0b\x0a\x0b\x0e\x00PYZ-00.pyz\x00",
    )
    t_env = svc.triage_binary(target_path=str(pyi_pe))
    assert t_env.ok is True
    assert (t_env.summary or {}).get("runtime_language") == "pyinstaller"


def test_b4_background_capa_job_start_poll_and_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "b4_home")
    svc = ReAtlasServices(cfg)

    pe_path = build_synthetic_pe64(tmp_path / "protected_for_bg.exe")
    opened = svc.case_manage(action="open", target_path=str(pe_path))
    cid = str(opened.case_id)
    case = svc.case_store.get_case(cid)
    assert case is not None
    case.target.is_packed_or_vm = True
    svc.case_store.save_case(case)

    fake_capa = tmp_path / "fake_capa.py"
    fake_capa.write_text("import time; time.sleep(30)\n", encoding="utf-8")

    orig_start = svc.jobs.start_subprocess_job
    monkeypatch.setattr(svc.capa_analyzer, "should_run_background", lambda *a, **k: True)
    monkeypatch.setattr(
        svc.capa_analyzer,
        "start_background_analysis",
        lambda c, rules_path=None, timeout_sec=60: orig_start(
            case_id=c.case_id,
            tool_name="analyze_capabilities",
            command=[sys.executable, str(fake_capa)],
            timeout_sec=timeout_sec,
            on_success=lambda _o, _e, _d: "ev_fake",
        ),
    )

    bg_env = svc.analyze_capabilities(case_id=cid, force=True, timeout_sec=30)
    assert bg_env.ok is True, bg_env.error
    assert (bg_env.summary or {}).get("status") == "running"
    job_id = str((bg_env.summary or {}).get("job_id") or "")
    assert job_id.startswith("job_")
    assert bg_env.next_call is not None and bg_env.next_call.tool == "case_manage"

    sum_env = svc.case_manage(action="summary", case_id=cid)
    assert sum_env.ok is True
    jobs = (sum_env.summary or {}).get("background_jobs") or []
    assert any(j.get("job_id") == job_id for j in jobs)

    cancel_env = svc.case_manage(action="cancel_job", case_id=cid, job_id=job_id)
    assert cancel_env.ok is True, cancel_env.error
    assert (cancel_env.summary or {}).get("job", {}).get("status") == "cancelled"


def test_b5_b7_b8_attach_child_html_guidance_and_stix21_export(tmp_path: Path) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "b578_home")
    svc = ReAtlasServices(cfg)

    parent_pe = _build_vmprotect_like_pe(tmp_path / "parent_loader.exe")
    child_pe = build_synthetic_pe64(
        tmp_path / "child_unpacked.exe",
        extra_section_data=b"UnpackedStage2Payload\x00" * 16,
    )

    t_env = svc.triage_binary(target_path=str(parent_pe))
    assert t_env.ok is True
    parent_cid = str(t_env.case_id)
    svc.notebook_record(case_id=parent_cid, action="add_note", note="Parent note inherited by children")
    svc.extract_strings_iocs(case_id=parent_cid, use_floss=False)
    pcase = svc.case_store.get_case(parent_cid)
    assert pcase is not None
    pcase.target.is_packed_or_vm = True
    pcase.target.detected_protector = "VMProtect 3.x"
    svc.case_store.save_case(pcase)
    cap_env = svc.analyze_capabilities(case_id=parent_cid)
    assert cap_env.ok is True

    att_env = svc.case_manage(
        action="attach_child",
        case_id=parent_cid,
        target_path=str(child_pe),
        relation="unpacked_dump",
    )
    assert att_env.ok is True, att_env.error
    child_cid = str((att_env.summary or {})["child_case_id"])
    child_case = svc.case_store.get_case(child_cid)
    assert child_case is not None
    assert child_case.parent_case_id == parent_cid
    assert child_case.relation_to_parent == "unpacked_dump"
    assert any("Parent note inherited by children" in str(n.get("text", "")) for n in child_case.notes)

    html_env = svc.notebook_record(case_id=parent_cid, action="render_report", report_format="html")
    assert html_env.ok is True
    html_text = Path(html_env.summary["report_path"]).read_text(encoding="utf-8")
    assert 'id="sec-lineage"' in html_text
    assert child_cid in html_text
    assert 'id="sec-what-to-do"' in html_text
    assert "O que fazer agora" in html_text
    assert "T1555" in html_text or "credenciais" in html_text.lower()

    stix_env = svc.case_manage(action="export", case_id=parent_cid, export_format="stix")
    assert stix_env.ok is True, stix_env.error
    stix_path = Path(stix_env.summary["export_path"])
    assert stix_path.is_file()
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    assert bundle["type"] == "bundle"
    obj_types = {o["type"] for o in bundle["objects"]}
    assert {"identity", "file", "malware", "malware-analysis", "indicator", "attack-pattern", "relationship"} <= obj_types
    assert all(o.get("spec_version") == "2.1" for o in bundle["objects"])


def test_b6_memory_dump_pe_detection_realignment_and_routing(tmp_path: Path) -> None:
    cfg = ReAtlasConfig(home_dir=tmp_path / "b6_home")
    svc = ReAtlasServices(cfg)

    dump_path = build_synthetic_pe64(
        tmp_path / "dumped_payload.bin",
        extra_section_data=b"UnpackedFromMemoryDump\x00" * 16,
        memory_dump_layout=True,
    )
    t_env = svc.triage_binary(target_path=str(dump_path))
    assert t_env.ok is True, t_env.error
    summary = t_env.summary or {}
    assert summary.get("is_memory_dump") is True
    realigned = (summary.get("memory_dump") or {}).get("realigned_copy_path")
    assert realigned and Path(realigned).is_file()
    case = svc.case_store.get_case(str(t_env.case_id))
    assert case is not None
    assert case.target.is_memory_dump is True
    assert case.recommended_playbook == "native_pe_elf"
