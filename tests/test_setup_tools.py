"""`reatlas setup-tools`: offline tests (no network; downloads are faked)."""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import pytest

from reatlas.cli import setup_tools as st_mod
from reatlas.cli.setup_tools import (
    Asset,
    SetupError,
    SetupTools,
    check_url,
    flatten_single_dir,
    git_blob_sha1,
    run_setup,
    safe_extract,
)
from reatlas.core.config import ReAtlasConfig


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def test_url_allowlist() -> None:
    check_url("https://github.com/x/y/releases/download/v1/a.zip")
    check_url("https://release-assets.githubusercontent.com/abc")
    check_url("https://api.adoptium.net/v3/assets")
    for bad in ("http://github.com/a.zip", "https://evil.example/a.zip", "https://github.com.evil.example/a",
                "file:///C:/Windows/notepad.exe"):
        with pytest.raises(SetupError):
            check_url(bad)


def test_safe_extract_blocks_traversal_and_absolute(tmp_path: Path) -> None:
    for name in ("../evil.txt", "a/../../evil.txt", "/abs.txt", "C:/win.txt", "..\\evil.txt"):
        z = _zip(tmp_path / "bad.zip", {name: b"x"})
        with pytest.raises(SetupError):
            safe_extract(z, tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_safe_extract_and_flatten(tmp_path: Path) -> None:
    z = _zip(tmp_path / "ok.zip", {"die_win64/diec.exe": b"MZ", "die_win64/db/x.sg": b"1"})
    out = tmp_path / "die"
    safe_extract(z, out)
    flatten_single_dir(out)
    assert (out / "diec.exe").read_bytes() == b"MZ"
    assert (out / "db" / "x.sg").is_file()


def test_safe_extract_size_cap(tmp_path: Path) -> None:
    z = _zip(tmp_path / "big.zip", {"a.bin": b"\0" * 5000})
    with pytest.raises(SetupError):
        safe_extract(z, tmp_path / "out", max_bytes=1000)


def test_git_blob_sha1() -> None:
    assert git_blob_sha1(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"


class _FakeResp(io.BytesIO):
    def __init__(self, data: bytes, url: str) -> None:
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}
        self._url = url

    def geturl(self) -> str:
        return self._url

    def __enter__(self):  # noqa: ANN204
        return self

    def __exit__(self, *a) -> None:  # noqa: ANN002
        self.close()


def test_download_verifies_sha256(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = b"payload"
    url = "https://github.com/x/y/releases/download/v1/p.bin"
    monkeypatch.setattr(st_mod._OPENER, "open", lambda req, timeout=0: _FakeResp(data, url))
    ok = st_mod.download(url, tmp_path / "p.bin", sha256=hashlib.sha256(data).hexdigest())
    assert ok.read_bytes() == data
    with pytest.raises(SetupError, match="SHA-256 mismatch"):
        st_mod.download(url, tmp_path / "q.bin", sha256="0" * 64)
    assert not (tmp_path / "q.bin").exists() and not (tmp_path / "q.bin.part").exists()


def test_download_retries_after_dropped_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import http.client

    calls = {"n": 0}
    url = "https://github.com/x/y/releases/download/v1/p.bin"

    def _open(req, timeout=0):  # noqa: ANN001, ANN202
        calls["n"] += 1
        if calls["n"] == 1:
            raise http.client.RemoteDisconnected("Remote end closed connection without response")
        return _FakeResp(b"data", url)

    monkeypatch.setattr(st_mod._OPENER, "open", _open)
    monkeypatch.setattr(st_mod.time, "sleep", lambda s: None)
    out = st_mod.download(url, tmp_path / "p.bin", sha256=hashlib.sha256(b"data").hexdigest())
    assert out.read_bytes() == b"data" and calls["n"] == 2


def test_download_rejects_redirect_to_other_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(st_mod._OPENER, "open", lambda req, timeout=0: _FakeResp(b"x", "https://evil.example/x"))
    with pytest.raises(SetupError):
        st_mod.download("https://github.com/a", tmp_path / "a.bin")


def test_select_pulls_dependencies_and_rejects_unknown(tmp_path: Path) -> None:
    s = SetupTools(config=ReAtlasConfig(home_dir=tmp_path / "h", tools_dir=tmp_path / "tools"))
    assert s.select(["ghidra"], None) == ["jdk25", "ghidra"]
    assert "ghidra" not in s.select(None, ["ghidra"])
    with pytest.raises(SetupError):
        s.select(["nope"], None)


@pytest.fixture()
def fake_net(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    src = _zip(tmp_path / "die_win64_9.9.zip", {"die_win64_9.9/diec.exe": b"MZdiec", "die_win64_9.9/db/a": b"1"})
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    monkeypatch.setattr(SetupTools, "present", lambda self, comp: None)
    monkeypatch.setattr(SetupTools, "resolve", lambda self, key: [Asset("https://github.com/x", src.name, src.stat().st_size, sha, "9.9")])
    monkeypatch.setattr(st_mod, "_os_arch", lambda: ("windows", "x64"))

    def _fake_download(url, dest, *, sha256=None, **kw):  # noqa: ANN001, ANN003, ANN202
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(src.read_bytes())
        if sha256 and hashlib.sha256(dest.read_bytes()).hexdigest() != sha256:
            raise SetupError("SHA-256 mismatch")
        return dest

    monkeypatch.setattr(st_mod, "download", _fake_download)
    return tmp_path


def test_dry_run_downloads_nothing(fake_net: Path) -> None:
    cfg = ReAtlasConfig(home_dir=fake_net / "h", tools_dir=fake_net / "tools")
    res = run_setup(config=cfg, only=["die"], dry_run=True)
    assert res["status"] == "dry_run"
    assert res["results"][0]["status"] == "planned" and res["results"][0]["verified"] == "sha256"
    assert not (fake_net / "tools" / "die").exists()


def test_install_lays_out_where_doctor_looks(fake_net: Path) -> None:
    tools = fake_net / "tools"
    cfg = ReAtlasConfig(home_dir=fake_net / "h", tools_dir=tools)
    res = run_setup(config=cfg, only=["die"], confirm=lambda preview, total: True)
    assert res["status"] == "done", res
    item = res["results"][0]
    assert item["status"] == "installed" and item["verified"] == "sha256"
    assert (tools / "die" / "diec.exe").read_bytes() == b"MZdiec"  # same path CapabilityRegistry probes
    assert not any(p.name.startswith("_staging_") for p in tools.iterdir())
    assert not (tools / "_downloads").exists()


def test_cancel_and_non_windows_skip(fake_net: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = ReAtlasConfig(home_dir=fake_net / "h", tools_dir=fake_net / "tools")
    res = run_setup(config=cfg, only=["die"], confirm=lambda preview, total: False)
    assert res["status"] == "cancelled" and not (fake_net / "tools" / "die").exists()
    monkeypatch.setattr(st_mod, "_os_arch", lambda: ("linux", "x64"))
    res = run_setup(config=cfg, only=["die", "upx"], dry_run=True)
    assert {r["status"] for r in res["results"]} == {"skipped"}
