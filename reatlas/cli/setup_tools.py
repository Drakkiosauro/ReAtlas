"""`reatlas setup-tools` — download and lay out every optional external engine under `tools/`.

Each component goes exactly where `CapabilityRegistry` already looks for it, so `reatlas doctor` finds it without
extra environment variables:

    tools/jdk25/<jdk>/bin/java(.exe)               Temurin JDK 25 (Ghidra 12 needs Java >= 25; also used by JADX)
    tools/ghidra/<ghidra_x_PUBLIC>/support/...      Ghidra (NSA GitHub release)
    tools/radare2/<radare2-x-w64>/bin/radare2.exe   radare2 (Windows build)
    tools/die/diec.exe                              Detect It Easy (Windows build)
    tools/capa-rules/**.yml                         mandiant/capa-rules at the tag matching the installed flare-capa
    tools/capa-sigs/*.sig                           FLIRT signatures from mandiant/capa at the same tag
    tools/jadx/bin/jadx(.bat)                       JADX
    tools/upx/**/upx.exe, tools/7zip/7z.exe         optional extractors used by extract_embedded (Windows)
    ilspycmd                                        `dotnet tool install --global ilspycmd` (needs the .NET SDK)

Safety: HTTPS only, host allowlist on every redirect, SHA-256 verified against the publisher's metadata when it exists
(GitHub release `digest`, Adoptium `checksum`, git blob SHA-1 for capa-sigs), Zip Slip / tar traversal / symlink
rejection, size caps, staging directory + atomic rename. Nothing downloaded is executed except the official 7-Zip
`7zr.exe` (to unpack the 7-Zip installer archive) and `dotnet tool install`.
"""

from __future__ import annotations

import hashlib
import http.client
import importlib.metadata
import json
import os
import platform
import re
import shutil
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from reatlas.core.config import ReAtlasConfig, get_config

ProgressCb = Callable[[str, int, int | None], None]  # (label, downloaded, total)

_ALLOWED_HOSTS = {"api.github.com", "github.com", "codeload.github.com", "api.adoptium.net"}
_ALLOWED_SUFFIXES = (".githubusercontent.com",)
_MAX_DOWNLOAD = 2 * 1024**3
_MAX_EXTRACT = 6 * 1024**3
_UA = "ReAtlas-setup-tools"


class SetupError(RuntimeError):
    pass


# --------------------------------------------------------------------------- platform
def _os_arch() -> tuple[str, str]:
    sysname = platform.system().lower()
    os_name = {"windows": "windows", "linux": "linux", "darwin": "mac"}.get(sysname, sysname)
    mach = platform.machine().lower()
    arch = "aarch64" if mach in ("arm64", "aarch64") else "x64" if mach in ("amd64", "x86_64") else mach
    return os_name, arch


# --------------------------------------------------------------------------- HTTP
def check_url(url: str) -> None:
    p = urllib.parse.urlparse(url)
    host = (p.hostname or "").lower()
    if p.scheme != "https":
        raise SetupError(f"Refusing non-HTTPS URL: {url}")
    if host not in _ALLOWED_HOSTS and not host.endswith(_ALLOWED_SUFFIXES):
        raise SetupError(f"Refusing download host '{host}' (not in the setup-tools allowlist).")


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SafeRedirect)


def _request(url: str, *, accept: str | None = None) -> urllib.request.Request:
    check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    if accept:
        req.add_header("Accept", accept)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and urllib.parse.urlparse(url).hostname == "api.github.com":
        req.add_unredirected_header("Authorization", f"Bearer {token}")  # never forwarded on redirects
    return req


def http_json(url: str, *, timeout: int = 60, retries: int = 3) -> Any:
    last: BaseException | None = None
    for attempt in range(retries + 1):
        try:
            accept = "application/vnd.github+json" if urllib.parse.urlparse(url).hostname == "api.github.com" else "application/json"
            with _OPENER.open(_request(url, accept=accept), timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                raise SetupError(f"HTTP {exc.code} for {url} (GitHub API rate limit? set GITHUB_TOKEN)") from exc
            if exc.code < 500:
                raise SetupError(f"HTTP {exc.code} for {url}") from exc
            last = exc
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError, OSError) as exc:
            last = exc
        if attempt < retries:
            time.sleep(min(2 ** attempt, 10))
    raise SetupError(f"Network error for {url}: {type(last).__name__}: {last}") from last


def download(url: str, dest: Path, *, sha256: str | None = None, label: str = "", size_hint: int | None = None,
             progress: ProgressCb | None = None, timeout: int = 120, retries: int = 4) -> Path:
    """Stream `url` to `dest` (via .part) with retry + HTTP Range resume, size cap and SHA-256 verification."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    part.unlink(missing_ok=True)
    last: BaseException | None = None
    for attempt in range(retries + 1):
        try:
            _download_once(url, part, label=label or dest.name, size_hint=size_hint, progress=progress,
                           timeout=timeout)
            last = None
            break
        except SetupError:
            part.unlink(missing_ok=True)
            raise
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code not in (408, 429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError, OSError) as exc:
            last = exc
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        if attempt < retries:
            time.sleep(min(2 ** attempt, 15))
    if last is not None:
        part.unlink(missing_ok=True)
        raise SetupError(f"Download failed after {retries + 1} attempts ({type(last).__name__}: {last}): {url}") from last
    if sha256:
        h = hashlib.sha256()
        with open(part, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        if h.hexdigest().lower() != sha256.lower():
            part.unlink(missing_ok=True)
            raise SetupError(f"SHA-256 mismatch for {dest.name}: expected {sha256}, got {h.hexdigest()}")
    part.replace(dest)
    return dest


def _download_once(url: str, part: Path, *, label: str, size_hint: int | None, progress: ProgressCb | None,
                   timeout: int) -> None:
    have = part.stat().st_size if part.exists() else 0
    req = _request(url)
    if have:
        req.add_header("Range", f"bytes={have}-")
    with _OPENER.open(req, timeout=timeout) as resp:
        check_url(resp.geturl())
        status = getattr(resp, "status", 200)
        if have and status != 206:
            have = 0  # server ignored Range: start over
        length = int(resp.headers.get("Content-Length") or 0)
        total = (have + length) if length else size_hint
        got = have
        with open(part, "ab" if have else "wb") as fh:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                got += len(chunk)
                if got > _MAX_DOWNLOAD:
                    raise SetupError(f"Download exceeds {_MAX_DOWNLOAD} bytes: {url}")
                fh.write(chunk)
                if progress:
                    progress(label, got, total)
        if length and got - have < length:
            raise ConnectionError(f"connection closed early ({got}/{have + length} bytes)")


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


# --------------------------------------------------------------------------- archives
def _safe_member_path(dest: Path, name: str) -> Path | None:
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        raise SetupError(f"Archive member with absolute path rejected: {name!r}")
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise SetupError(f"Archive member with path traversal rejected: {name!r}")
    if not parts:
        return None
    out = dest.joinpath(*parts)
    if not str(out.resolve()).startswith(str(dest.resolve())):
        raise SetupError(f"Archive member escapes destination: {name!r}")
    return out


def safe_extract(archive: Path, dest: Path, *, max_bytes: int = _MAX_EXTRACT) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    name = archive.name.lower()
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
            if sum(i.file_size for i in infos) > max_bytes:
                raise SetupError(f"{archive.name}: uncompressed size above {max_bytes} bytes.")
            for info in infos:
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue  # symlink entry: skip
                out = _safe_member_path(dest, info.filename)
                if out is None:
                    continue
                if info.is_dir():
                    out.mkdir(parents=True, exist_ok=True)
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                mode = (info.external_attr >> 16) & 0o777
                if mode & 0o111 and os.name != "nt":
                    out.chmod(0o755)
    elif name.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(archive) as tf:
            members = tf.getmembers()
            if sum(m.size for m in members if m.isfile()) > max_bytes:
                raise SetupError(f"{archive.name}: uncompressed size above {max_bytes} bytes.")
            for m in members:
                if not (m.isfile() or m.isdir()):
                    continue  # links, devices, fifos: skip
                out = _safe_member_path(dest, m.name)
                if out is None:
                    continue
                if m.isdir():
                    out.mkdir(parents=True, exist_ok=True)
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src is None:
                    continue
                with src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                if m.mode & 0o111 and os.name != "nt":
                    out.chmod(0o755)
    else:
        raise SetupError(f"Unsupported archive type: {archive.name}")


def flatten_single_dir(dest: Path) -> None:
    """If `dest` holds exactly one directory (and nothing else), move its contents up one level."""
    entries = list(dest.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        tmp = dest / f"_flatten_{int(time.time() * 1000)}"
        inner.rename(tmp)
        for child in tmp.iterdir():
            child.rename(dest / child.name)
        tmp.rmdir()


# --------------------------------------------------------------------------- release resolution
@dataclass
class Asset:
    url: str
    name: str
    size: int | None = None
    sha256: str | None = None
    version: str | None = None
    gitsha1: str | None = None


def github_asset(repo: str, pattern: str, *, tag: str | None = None) -> Asset:
    api = f"https://api.github.com/repos/{repo}/releases/" + (f"tags/{tag}" if tag else "latest")
    rel = http_json(api)
    rx = re.compile(pattern, re.I)
    for a in rel.get("assets") or []:
        if rx.match(a.get("name", "")):
            digest = str(a.get("digest") or "")
            return Asset(url=a["browser_download_url"], name=a["name"], size=a.get("size"),
                         sha256=digest.split(":", 1)[1] if digest.startswith("sha256:") else None,
                         version=rel.get("tag_name"))
    raise SetupError(f"No asset matching /{pattern}/ in {repo} release {rel.get('tag_name')}.")


def capa_tag() -> str:
    try:
        return "v" + importlib.metadata.version("flare-capa")
    except importlib.metadata.PackageNotFoundError:
        return str(http_json("https://api.github.com/repos/mandiant/capa/releases/latest")["tag_name"])


# --------------------------------------------------------------------------- components
@dataclass
class Component:
    key: str
    title: str
    engines: tuple[str, ...]
    platforms: tuple[str, ...] = ("windows", "linux", "mac")
    requires: tuple[str, ...] = ()
    hint: str = ""


COMPONENTS: dict[str, Component] = {c.key: c for c in (
    Component("jdk25", "Temurin JDK 25 (Ghidra/JADX)", ("jdk25",)),
    Component("ghidra", "Ghidra (descompilação)", ("ghidra",), requires=("jdk25",)),
    Component("radare2", "radare2 (funções, xrefs, bancada)", ("radare2", "rabin2"), ("windows",),
              hint="Linux/macOS: instale pelo gerenciador de pacotes (ex.: `apt install radare2`, `brew install radare2`)."),
    Component("die", "Detect It Easy / diec (packers)", ("diec",), ("windows",),
              hint="Linux/macOS: baixe em https://github.com/horsicq/DIE-engine/releases e aponte REATLAS_DIEC_PATH."),
    Component("capa-rules", "capa-rules (regras do capa)", ("capa_rules",)),
    Component("capa-sigs", "capa-sigs (assinaturas FLIRT)", ("capa_sigs",)),
    Component("jadx", "JADX (APK)", ("jadx",), requires=("jdk25",)),
    Component("ilspycmd", "ilspycmd (.NET)", ("ilspycmd",),
              hint="Precisa do .NET SDK: https://dotnet.microsoft.com/download (no Windows: `winget install Microsoft.DotNet.SDK.9`)."),
    Component("upx", "UPX (extract_embedded)", (), ("windows",), hint="Linux/macOS: `apt install upx` / `brew install upx`."),
    Component("7zip", "7-Zip (NSIS/Inno no extract_embedded)", (), ("windows",),
              hint="Linux/macOS: `apt install 7zip` / `brew install sevenzip`."),
)}


@dataclass
class ItemResult:
    component: str
    title: str
    status: str  # planned | installed | already_present | skipped | failed
    version: str | None = None
    path: str | None = None
    size_bytes: int | None = None
    verified: str | None = None
    note: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass
class SetupTools:
    config: ReAtlasConfig = field(default_factory=get_config)
    tools_dir: Path | None = None
    force: bool = False
    keep_downloads: bool = False
    progress: ProgressCb | None = None

    def __post_init__(self) -> None:
        self.tools_dir = Path(self.tools_dir or self.config.tools_dir).expanduser().resolve()
        self.os_name, self.arch = _os_arch()
        self.downloads = self.tools_dir / "_downloads"

    # ------------------------------------------------------------------ detection
    def _registry(self):  # noqa: ANN202
        from reatlas.core.capabilities import CapabilityRegistry

        cfg = ReAtlasConfig(home_dir=self.config.home_dir, tools_dir=self.tools_dir)
        for attr in ("diec_path", "r2_path", "rabin2_path", "ghidra_home", "ghidra_java_home", "jadx_path",
                     "ilspy_path", "capa_rules_dir", "capa_sigs_dir"):
            setattr(cfg, attr, getattr(self.config, attr))
        return CapabilityRegistry(cfg)

    def present(self, comp: Component) -> str | None:
        """Return where the component already is, or None."""
        if comp.key == "upx":
            hit = shutil.which("upx")
            if not hit and self.tools_dir.is_dir():
                hit = next(iter(self.tools_dir.glob("upx/**/upx.exe")), None)
            return str(hit) if hit else None
        if comp.key == "7zip":
            hit = shutil.which("7z") or shutil.which("7zz")
            if not hit and (self.tools_dir / "7zip" / "7z.exe").is_file():
                hit = self.tools_dir / "7zip" / "7z.exe"
            return str(hit) if hit else None
        reg = self._registry()
        paths = []
        for eng in comp.engines:
            cap = reg._probe_single_engine(eng, run_smoke_tests=False)
            if cap is None or not cap.available:
                return None
            paths.append(cap.path or eng)
        return ", ".join(str(p) for p in paths) if paths else None

    # ------------------------------------------------------------------ resolution (no download)
    def resolve(self, key: str) -> list[Asset]:
        if key == "jdk25":
            os_q = {"windows": "windows", "linux": "linux", "mac": "mac"}[self.os_name]
            url = ("https://api.adoptium.net/v3/assets/latest/25/hotspot?"
                   f"architecture={self.arch}&image_type=jdk&os={os_q}&vendor=eclipse")
            data = http_json(url)
            if not data:
                raise SetupError(f"Adoptium has no JDK 25 build for {self.os_name}/{self.arch}.")
            pkg = data[0]["binary"]["package"]
            return [Asset(pkg["link"], pkg["name"], pkg.get("size"), pkg.get("checksum"), data[0]["version"]["semver"])]
        if key == "ghidra":
            return [github_asset("NationalSecurityAgency/ghidra", r"^ghidra_.*_PUBLIC_\d+\.zip$")]
        if key == "radare2":
            return [github_asset("radareorg/radare2", r"^radare2-[\d.]+-w64\.zip$")]
        if key == "die":
            return [github_asset("horsicq/DIE-engine", r"^die_win64_[\d.]+\.zip$")]
        if key == "capa-rules":
            tag = capa_tag()
            return [Asset(f"https://github.com/mandiant/capa-rules/archive/refs/tags/{tag}.zip",
                          f"capa-rules-{tag}.zip", None, None, tag)]
        if key == "capa-sigs":
            tag = capa_tag()
            items = http_json(f"https://api.github.com/repos/mandiant/capa/contents/sigs?ref={tag}")
            sigs = [i for i in items if str(i.get("name", "")).endswith(".sig")]
            out = [Asset(i["download_url"], i["name"], i.get("size"), None, tag, gitsha1=i["sha"]) for i in sigs]
            if not out:
                raise SetupError(f"No .sig files in mandiant/capa sigs/ at {tag}.")
            return out
        if key == "jadx":
            return [github_asset("skylot/jadx", r"^jadx-[\d.]+\.zip$")]
        if key == "upx":
            return [github_asset("upx/upx", r"^upx-[\d.]+-win64\.zip$")]
        if key == "7zip":
            return [github_asset("ip7z/7zip", r"^7zr\.exe$"), github_asset("ip7z/7zip", r"^7z\d+-x64\.exe$")]
        if key == "ilspycmd":
            return []
        raise SetupError(f"Unknown component '{key}'.")

    # ------------------------------------------------------------------ install
    def _fetch(self, asset: Asset) -> tuple[Path, str]:
        dest = self.downloads / asset.name
        if asset.gitsha1:
            download(asset.url, dest, label=asset.name, size_hint=asset.size, progress=self.progress)
            if git_blob_sha1(dest.read_bytes()) != asset.gitsha1:
                dest.unlink(missing_ok=True)
                raise SetupError(f"git blob SHA-1 mismatch for {asset.name}.")
            return dest, "git-sha1"
        download(asset.url, dest, sha256=asset.sha256, label=asset.name, size_hint=asset.size, progress=self.progress)
        return dest, ("sha256" if asset.sha256 else "https-only")

    def _commit(self, staging: Path, final: Path) -> None:
        if final.exists():
            old = final.with_name(f"{final.name}_old_{int(time.time())}")
            final.rename(old)
            shutil.rmtree(old, ignore_errors=True)
        staging.rename(final)

    def install(self, key: str, assets: list[Asset]) -> ItemResult:
        comp = COMPONENTS[key]
        assert self.tools_dir is not None
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        if key == "ilspycmd":
            return self._install_ilspycmd(comp)
        final = self.tools_dir / key
        staging = self.tools_dir / f"_staging_{key}"
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        fetched: list[Path] = []
        verified: set[str] = set()
        try:
            for a in assets:
                p, how = self._fetch(a)
                fetched.append(p)
                verified.add(how)
            if key == "capa-sigs":
                for p in fetched:
                    shutil.copyfile(p, staging / p.name)
            elif key == "7zip":
                self._unpack_7zip(fetched[0], fetched[1], staging)
            else:
                safe_extract(fetched[0], staging)
                if key in ("die", "capa-rules", "jadx", "jdk25"):
                    flatten_single_dir(staging)
            self._commit(staging, final)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        finally:
            if not self.keep_downloads:
                for p in fetched:
                    p.unlink(missing_ok=True)
        if not self.keep_downloads and self.downloads.is_dir() and not any(self.downloads.iterdir()):
            self.downloads.rmdir()
        note = "checksum not published by the source; integrity relies on HTTPS" if "https-only" in verified else None
        return ItemResult(key, comp.title, "installed", version=assets[0].version if assets else None, path=str(final),
                          size_bytes=sum(a.size or 0 for a in assets) or None,
                          verified="+".join(sorted(verified)), note=note)

    def _unpack_7zip(self, sevenzr: Path, installer: Path, staging: Path) -> None:
        from reatlas.core.runner import SafeSubprocessRunner

        tool = staging / "_7zr.exe"
        shutil.copyfile(sevenzr, tool)
        res = SafeSubprocessRunner(default_timeout_sec=120).run(
            [tool, "x", "-y", f"-o{staging}", installer], timeout_sec=120)
        tool.unlink(missing_ok=True)
        if res.returncode != 0 or not (staging / "7z.exe").is_file():
            raise SetupError(f"7zr failed to unpack the 7-Zip installer: {(res.stderr or res.stdout)[:300]}")
        for junk in ("Uninstall.exe", "7zFM.exe", "7zG.exe"):
            (staging / junk).unlink(missing_ok=True)

    def _install_ilspycmd(self, comp: Component) -> ItemResult:
        from reatlas.core.runner import SafeSubprocessRunner

        dotnet = shutil.which("dotnet")
        if not dotnet:
            return ItemResult(comp.key, comp.title, "skipped", note=".NET SDK not found. " + comp.hint)
        runner = SafeSubprocessRunner(default_timeout_sec=600)
        sdks = runner.run([dotnet, "--list-sdks"], timeout_sec=30)
        if sdks.returncode != 0 or not (sdks.stdout or "").strip():
            return ItemResult(comp.key, comp.title, "skipped",
                              note="`dotnet` found but only the runtime (no .NET SDK). " + comp.hint)
        res = runner.run([dotnet, "tool", "install", "--global", "ilspycmd"], timeout_sec=600)
        out = (res.stdout or "") + (res.stderr or "")
        if res.returncode != 0 and "already installed" in out.lower():
            res = runner.run([dotnet, "tool", "update", "--global", "ilspycmd"], timeout_sec=600)
            out = (res.stdout or "") + (res.stderr or "")
        if res.returncode != 0:
            return ItemResult(comp.key, comp.title, "failed", note=f"dotnet tool install failed: {out.strip()[:300]}")
        m = re.search(r"version '([^']+)'", out)
        return ItemResult(comp.key, comp.title, "installed", version=m.group(1) if m else None,
                          path=str(Path.home() / ".dotnet" / "tools"), verified="nuget")

    # ------------------------------------------------------------------ orchestration
    def select(self, only: list[str] | None, skip: list[str] | None) -> list[str]:
        unknown = [k for k in (only or []) + (skip or []) if k not in COMPONENTS]
        if unknown:
            raise SetupError(f"Unknown component(s): {', '.join(unknown)}. Valid: {', '.join(COMPONENTS)}.")
        keys = list(only) if only else list(COMPONENTS)
        if only:  # pull dependencies in (e.g. ghidra -> jdk25)
            for k in list(keys):
                for dep in COMPONENTS[k].requires:
                    if dep not in keys:
                        keys.insert(0, dep)
        keys = [k for k in COMPONENTS if k in keys and k not in (skip or [])]
        return keys

    def plan(self, keys: list[str]) -> list[tuple[str, list[Asset] | None, ItemResult | None]]:
        out: list[tuple[str, list[Asset] | None, ItemResult | None]] = []
        for k in keys:
            comp = COMPONENTS[k]
            if self.os_name not in comp.platforms:
                out.append((k, None, ItemResult(k, comp.title, "skipped",
                                                note=f"not packaged for {self.os_name}. {comp.hint}".strip())))
                continue
            try:
                where = None if self.force else self.present(comp)
            except Exception:
                where = None
            if where:
                out.append((k, None, ItemResult(k, comp.title, "already_present", path=where)))
                continue
            try:
                assets = self.resolve(k)
            except Exception as exc:
                out.append((k, None, ItemResult(k, comp.title, "failed", note=str(exc)[:400])))
                continue
            out.append((k, assets, None))
        return out


def _has_dotnet_sdk() -> bool:
    dotnet = shutil.which("dotnet")
    if not dotnet:
        return False
    from reatlas.core.runner import SafeSubprocessRunner

    res = SafeSubprocessRunner(default_timeout_sec=30).run([dotnet, "--list-sdks"], timeout_sec=30)
    return res.returncode == 0 and bool((res.stdout or "").strip())


def planned_item(key: str, assets: list[Asset]) -> ItemResult:
    comp = COMPONENTS[key]
    if key == "ilspycmd":
        ok = _has_dotnet_sdk()
        note = "via `dotnet tool install --global ilspycmd`" if ok else ".NET SDK not found. " + comp.hint
        return ItemResult(key, comp.title, "planned" if ok else "skipped", note=note)
    return ItemResult(key, comp.title, "planned", version=assets[0].version if assets else None,
                      size_bytes=sum(a.size or 0 for a in assets) or None,
                      verified=("git-sha1" if all(a.gitsha1 for a in assets) else
                                "sha256" if all(a.sha256 for a in assets) else "https-only"),
                      note=", ".join(a.name for a in assets)[:200])


def run_setup(
    *,
    config: ReAtlasConfig | None = None,
    tools_dir: str | Path | None = None,
    only: list[str] | None = None,
    skip: list[str] | None = None,
    dry_run: bool = False,
    force: bool = False,
    keep_downloads: bool = False,
    progress: ProgressCb | None = None,
    confirm: Callable[[list[ItemResult], int], bool] | None = None,
) -> dict[str, Any]:
    cfg = config or get_config()
    st = SetupTools(config=cfg, tools_dir=Path(tools_dir) if tools_dir else None, force=force,
                    keep_downloads=keep_downloads, progress=progress)
    keys = st.select(only, skip)
    planned = st.plan(keys)
    to_install = [(k, a) for k, a, r in planned if r is None and a is not None]
    total = sum(sum(x.size or 0 for x in a) for _, a in to_install)
    preview = [r if r is not None else planned_item(k, a or []) for k, a, r in planned]
    hints: list[str] = []
    assert st.tools_dir is not None
    if st.tools_dir != Path(cfg.tools_dir).expanduser().resolve():
        hints.append(f"Defina REATLAS_TOOLS_DIR={st.tools_dir} no ambiente do ReAtlas para ele achar essa pasta.")
    free = shutil.disk_usage(st.tools_dir if st.tools_dir.exists() else st.tools_dir.anchor).free
    need = int(total * 2.5)
    if not dry_run and to_install and free < need:
        raise SetupError(f"Pouco espaço em disco: {free // 2**20} MB livres, ~{need // 2**20} MB necessários.")

    results: list[ItemResult]
    if dry_run or not to_install or (confirm is not None and not confirm(preview, total)):
        results = preview
        status = "dry_run" if dry_run else ("nothing_to_do" if not to_install else "cancelled")
    else:
        results = []
        for k, assets, res in planned:
            if res is not None:
                results.append(res)
                continue
            try:
                results.append(st.install(k, assets or []))
            except Exception as exc:  # one component must never abort the others
                msg = f"{type(exc).__name__}: {exc}" if not isinstance(exc, SetupError) else str(exc)
                if isinstance(exc, OSError) and getattr(exc, "errno", None) == 22:
                    msg += " (possível bloqueio do antivírus/Defender; veja o histórico de proteção)"
                results.append(ItemResult(k, COMPONENTS[k].title, "failed", note=msg[:400]))
        status = "done"
    hints.append("Rode `reatlas doctor --refresh` para conferir os motores.")
    if any(r.component == "ilspycmd" and r.status == "installed" for r in results):
        hints.append("Se o ilspycmd não for achado, adicione ~/.dotnet/tools ao PATH (ou abra um terminal novo).")
    return {
        "status": status,
        "tools_dir": str(st.tools_dir),
        "platform": f"{st.os_name}/{st.arch}",
        "download_bytes_planned": total,
        "results": [r.as_dict() for r in results],
        "counts": {s: sum(1 for r in results if r.status == s)
                   for s in ("installed", "already_present", "planned", "skipped", "failed")},
        "hints": hints,
    }
