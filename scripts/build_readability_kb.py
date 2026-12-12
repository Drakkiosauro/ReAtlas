"""Build `reatlas/kb/readability.json` — the offline, versioned readability table used by `extract_strings_iocs` (A5).

Sources (all local, read at build time only; the runtime never touches them):
  * English prose: Markdown files under `../refs/**` (fenced code blocks removed).
  * Portuguese prose: `ARCHITECTURE.md`, `reatlas/playbooks/*.md` and the workspace notes (`../*.md`).
  * Windows/Linux API vocabulary: every `- api: X` name in `../tools/capa-rules/**/*.yml`, split on CamelCase / `_`.
  * A small hand-curated list of very common English/Portuguese words and DLL names (below).

Usage:  .venv/Scripts/python.exe scripts/build_readability_kb.py
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WS = ROOT.parent
OUT = ROOT / "reatlas" / "kb" / "readability.json"

_CODE_FENCE_RE = re.compile(r"```.*?```", re.S)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_WORD_RE = re.compile(r"[A-Za-zÀ-ÿ]{3,}")
_CAMEL_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")

CURATED_WORDS = """
the and for that with this from have not are was were will would can could should which their there about
into more other some time only also than then them these when where what while after before over under
file files path name value error string data system program windows user users process thread memory module
open close read write create delete query set get load library version software microsoft corporation
copyright reserved rights all input output buffer server client request response http https url host port
config settings password token key secret account login session browser cookie chrome firefox edge discord
steam game overlay window message display device driver service kernel network internet socket address
que para com uma por mais como mas foi ser são está esse essa isso pelo pela entre sobre quando onde
arquivo caminho nome valor erro usuário sistema programa memória processo dados senha chave conta
""".split()

CURATED_DLLS = """
kernel32 kernelbase ntdll user32 gdi32 advapi32 shell32 shlwapi ole32 oleaut32 comctl32 comdlg32 ws2_32
wininet winhttp crypt32 bcrypt ncrypt secur32 iphlpapi netapi32 dnsapi urlmon msvcrt ucrtbase vcruntime140
msvcp140 d3d9 d3d11 d3d12 dxgi d3dcompiler_47 d3dcompiler_43 d3dx11_43 dwmapi imm32 version winmm psapi
dbghelp wtsapi32 userenv setupapi cfgmgr32 winspool rpcrt4 mpr wsock32 sspicli powrprof uxtheme opengl32
""".split()

CURATED_CRT = """
memset memcpy memmove memcmp memchr strlen wcslen strcpy strncpy strcat strncat strcmp strncmp stricmp strchr strrchr
strstr strtok strdup wcscpy wcsncpy wcscat wcscmp wcsncmp wcsicmp wcschr wcsrchr wcsstr wcstok wcsdup strtol strtoul
strtod wcstol wcstoul wcstod atoi atol atof itoa sprintf snprintf vsprintf vsnprintf swprintf vswprintf printf fprintf
wprintf fwprintf sscanf swscanf fopen fclose fread fwrite fseek ftell fflush fgets fputs fgetc fputc getc putc puts
malloc calloc realloc free exit abort atexit qsort bsearch rand srand time clock localtime gmtime strftime mktime
isalpha isdigit isalnum isspace isupper islower toupper tolower iswalpha iswdigit iswspace towupper towlower setlocale
strupr strlwr wcsupr wcslwr lstrlen lstrlena lstrlenw lstrcpy lstrcpya lstrcpyw lstrcmp lstrcmpi lstrcat beep
vsnwprintf snwprintf wcsftime getenv putenv system signal raise setjmp longjmp errno terminate purecall
amsg_exit iob_func get_osfhandle open_osfhandle cexit initterm initterm_e set_app_type controlfp setusermatherr
""".split()


def _strip_accents(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def _words_from_markdown(paths: list[Path]) -> Counter[str]:
    cnt: Counter[str] = Counter()
    for p in paths:
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        txt = _INLINE_CODE_RE.sub(" ", _CODE_FENCE_RE.sub(" ", txt))
        for w in _WORD_RE.findall(txt):
            cnt[_strip_accents(w.lower())] += 1
    return cnt


def _api_names() -> list[str]:
    names: set[str] = set()
    for y in (WS / "tools" / "capa-rules").rglob("*.yml"):
        for line in y.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"\s*- api: ([A-Za-z0-9_.:]+)", line)
            if m:
                api = m.group(1).split("::")[-1].split(".")[-1]
                if api and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{2,}", api):
                    names.add(api)
    return sorted(names)


def _trigrams(word: str) -> list[str]:
    return [word[i : i + 3] for i in range(len(word) - 2)]


def main() -> None:
    en_paths = [p for p in (WS / "refs").rglob("*.md") if p.stat().st_size < 2_000_000]
    pt_paths = [ROOT / "ARCHITECTURE.md", *sorted((ROOT / "reatlas" / "playbooks").glob("*.md"))]
    pt_paths = [p for p in pt_paths if p.is_file()]
    pt_paths += sorted(WS.glob("*.md"))

    en_words = _words_from_markdown(en_paths)
    pt_words = _words_from_markdown(pt_paths)
    apis = _api_names()

    api_words: Counter[str] = Counter()
    for api in apis:
        for tok in _CAMEL_RE.findall(api.replace("_", " ")):
            if tok.isalpha() and len(tok) >= 3:
                api_words[tok.lower()] += 1

    words: set[str] = set(CURATED_WORDS) | set(CURATED_DLLS)
    words |= {w for w, c in en_words.most_common(6000) if c >= 3}
    words |= {w for w, c in pt_words.most_common(4000) if c >= 3}
    words |= {w for w, c in api_words.items() if c >= 1}
    words |= set(CURATED_CRT)
    words = {w for w in words if w.isascii() and w.isalpha() and 3 <= len(w) <= 24}

    def _tri_counter(counter: Counter[str]) -> Counter[str]:
        tc: Counter[str] = Counter()
        for w, c in counter.items():
            if w.isascii() and w.isalpha():
                for t in _trigrams(w):
                    tc[t] += c
        return tc

    tri_en = _tri_counter(en_words)
    tri_pt = _tri_counter(pt_words)
    tri_api = _tri_counter(api_words)

    payload = {
        "schema_version": "1.0",
        "description": "Offline readability table for ReAtlas string classification (Block 13, A5).",
        "sources": {
            "english_corpus_files": len(en_paths),
            "portuguese_corpus_files": len(pt_paths),
            "capa_api_names": len(apis),
            "curated_words": len(CURATED_WORDS),
            "curated_dlls": len(CURATED_DLLS),
            "curated_crt": len(CURATED_CRT),
            "builder": "scripts/build_readability_kb.py",
        },
        "trigrams_en": [t for t, _ in tri_en.most_common(900)],
        "trigrams_pt": [t for t, _ in tri_pt.most_common(700)],
        "trigrams_api": [t for t, _ in tri_api.most_common(700)],
        "words": sorted(words),
        "dll_names": sorted(set(CURATED_DLLS)),
        "api_names": apis,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=True, indent=0) + "\n", encoding="utf-8")
    print(f"wrote {OUT} words={len(words)} apis={len(apis)} tri_en={len(payload['trigrams_en'])}")


if __name__ == "__main__":
    main()
