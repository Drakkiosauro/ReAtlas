"""Mandiant FLOSS + anti-noise native ASCII/UTF-16LE string extractor and structured IOC classifier."""

from __future__ import annotations

from collections import Counter
import hashlib
import ipaddress
import json
import math
import re
import tempfile
import time
from pathlib import Path
from typing import Any

from reatlas.analyzers.readability import readability_score, split_by_readability
from reatlas.core.lief_io import lief_parse_quiet
from reatlas.core.capabilities import CapabilityRegistry
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.core.runner import SafeSubprocessRunner
from reatlas.core.schemas import (
    Case,
    CompletenessStatus,
    Evidence,
    Provenance,
    TargetKind,
    build_facet_index,
)
from reatlas.state.cache import ArtifactCache
from reatlas.state.case_store import CaseStore
from reatlas.state.evidence_store import EvidenceStore

_FLOSS_SUPPORTED_KINDS = {TargetKind.NATIVE_PE, TargetKind.DOTNET, TargetKind.NATIVE_ELF}
# Native FLOSS limit (16 MB) — larger or packed/VM binaries bypass FLOSS immediately
_FLOSS_MAX_FILE_BYTES = 16 * 1024 * 1024
_HIGH_ENTROPY_BLOCK_BITS = 7.2
_ENTROPY_BLOCK_SIZE = 1024

_URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>|]{4,240}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co|gov|edu|ru|cn|de|uk|fr|br|jp|info|biz|xyz|top|tk|cc|pw|su|onion|me|app|dev|cloud|site|online|live|pro|vip)\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]{2,64}@[A-Za-z0-9.\-]{2,128}\.[A-Za-z]{2,16}\b")
_REGISTRY_RE = re.compile(
    r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM|HKCU|HKCR)\\[^\s\"'<>]{3,200}"
    r"|(?:Software\\Microsoft\\Windows\\CurrentVersion\\[^\s\"'<>]{2,160})"
    r"|(?:System\\CurrentControlSet\\Services\\[^\s\"'<>]{2,160})",
    re.IGNORECASE,
)
_WIN_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|Windows|ProgramData|Temp|Program Files)[^\s\"'<>|]{2,180})"
    r"|(?:%(?:APPDATA|LOCALAPPDATA|TEMP|TMP|USERPROFILE|WINDIR|SYSTEMROOT)%\\[^\s\"'<>|]{2,180})",
    re.IGNORECASE,
)
_UNIX_PATH_RE = re.compile(r"(?:/(?:etc|tmp|var/tmp|dev/shm|usr/local/bin|root)/[A-Za-z0-9._\-/]{2,120})")
_COMMAND_RE = re.compile(
    r"(?:powershell(?:\.exe)?|cmd(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|"
    r"certutil(?:\.exe)?|bitsadmin(?:\.exe)?|schtasks(?:\.exe)?|vssadmin(?:\.exe)?|reg(?:\.exe)?)\s+[^\r\n]{4,200}",
    re.IGNORECASE,
)

# B1: Modern stealer / C2 IOC patterns (strict regexes + cryptographic/structural validators)
_DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/(\d{17,20})/([A-Za-z0-9_\-]{32,128})",
    re.IGNORECASE,
)
_TELEGRAM_BOT_TOKEN_RE = re.compile(r"\b(\d{8,12}):([A-Za-z0-9_\-]{30,50})\b")
_TELEGRAM_CHAT_ID_RE = re.compile(
    r"(?:chat_id|telegram_chat_id|tg_chat_id)\s*(?:[=:]|\"?\s*:\s*)\s*[\"']?(-?\d{5,15})[\"']?",
    re.IGNORECASE,
)
_PASTEBIN_RAW_RE = re.compile(
    r"https?://(?:www\.)?(?:pastebin\.com/raw/[A-Za-z0-9]{6,16}|rentry\.(?:co|org)/[A-Za-z0-9_\-]{2,64}/raw|hastebin\.com/raw/[A-Za-z0-9]{6,20})",
    re.IGNORECASE,
)
_GITHUB_RAW_RE = re.compile(
    r"https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com)/[^\s\"'<>|]{6,200}",
    re.IGNORECASE,
)
_TUNNEL_DOMAIN_RE = re.compile(
    r"\b[a-zA-Z0-9](?:[a-zA-Z0-9\-]{1,61}[a-zA-Z0-9])?\.(?:ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|serveo\.net|loca\.lt|localtunnel\.me|pagekite\.me|bore\.pub)\b",
    re.IGNORECASE,
)
_BTC_BECH32_RE = re.compile(r"\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,62}\b", re.IGNORECASE)
_BTC_BASE58_RE = re.compile(r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b")
_ETH_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_ETH_CONTEXT_HINTS = ("eth", "ether", "wallet", "erc20", "usdt", "usdc", "bnb", "polygon", "crypto", "address", "metamask")
_BROWSER_CRED_PATH_RE = re.compile(
    r"(?:(?:[A-Za-z]:\\|%(?:LOCAL)?APPDATA%\\|/)[^\r\n\"'<>|]{0,140})?"
    r"(?:Google\\Chrome\\User Data|Microsoft\\Edge\\User Data|BraveSoftware\\Brave-Browser\\User Data|"
    r"Opera Software\\Opera[^\r\n\"'<>|]{0,40}|Mozilla\\Firefox\\Profiles|"
    r"(?:User Data\\(?:Default|Profile \d+)\\)?(?:Login Data|Local State|Web Data|Network\\Cookies|logins\.json|key4\.db))",
    re.IGNORECASE,
)
_DISCORD_TOKEN_PATH_RE = re.compile(
    r"(?:(?:[A-Za-z]:\\|%(?:LOCAL)?APPDATA%\\|/)[^\r\n\"'<>|]{0,120})?"
    r"(?:discord(?:canary|ptb)?|lightcord)[\\/]Local Storage[\\/]leveldb(?:[\\/][^\s\"'<>|]{0,60})?",
    re.IGNORECASE,
)

_SENSITIVE_IOC_TYPES = frozenset({"discord_webhook", "telegram_bot_token"})
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}


def _keccak256(data: bytes) -> bytes:
    """Pure-Python Keccak-256 (Ethereum EIP-55; domain separator 0x01, NOT FIPS-202 SHA3-256)."""
    rc = (
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    )
    rot = (
        (0, 36, 3, 41, 18),
        (1, 44, 10, 45, 2),
        (62, 6, 43, 15, 61),
        (28, 55, 25, 21, 56),
        (27, 20, 39, 8, 14),
    )
    mask64 = (1 << 64) - 1

    def _rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (64 - n))) & mask64

    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        for r in range(24):
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], rot[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
            state[0] ^= rc[r]

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def is_valid_btc_base58(addr: str) -> bool:
    """Validate a Bitcoin Base58Check P2PKH/P2SH address using double-SHA256 checksum."""
    if not addr or len(addr) < 26 or len(addr) > 35:
        return False
    num = 0
    for ch in addr:
        val = _BASE58_MAP.get(ch)
        if val is None:
            return False
        num = num * 58 + val
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    if raw[0] not in (0x00, 0x05):
        return False
    chk = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return chk == raw[21:25]


def is_valid_btc_bech32(addr: str) -> bool:
    """Validate a Bitcoin Bech32 / Bech32m (`bc1...`) address per BIP-173 & BIP-350."""
    if not addr or (addr != addr.lower() and addr != addr.upper()):
        return False
    low = addr.lower()
    if not low.startswith("bc1") or len(low) < 14 or len(low) > 90:
        return False
    data_part = low[3:]
    vals: list[int] = []
    for ch in data_part:
        pos = _BECH32_CHARSET.find(ch)
        if pos == -1:
            return False
        vals.append(pos)
    if len(vals) < 7:
        return False

    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    hrp = "bc"
    expanded = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + vals
    chk = 1
    for v in expanded:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    wit_ver = vals[0]
    if wit_ver == 0:
        return chk == 1
    return chk == 0x2BC830A3


def is_valid_eth_address(addr: str, *, full_text: str = "") -> tuple[bool, bool]:
    """Validate Ethereum address; returns `(is_valid, eip55_verified)`."""
    if not addr or len(addr) != 42 or not addr.lower().startswith("0x"):
        return False, False
    hex_body = addr[2:]
    if len(set(hex_body.lower())) < 6:
        return False, False
    is_mixed = any(c.islower() for c in hex_body if c.isalpha()) and any(c.isupper() for c in hex_body if c.isalpha())
    if is_mixed:
        digest_hex = _keccak256(hex_body.lower().encode("ascii")).hex()
        for ch, d_ch in zip(hex_body, digest_hex):
            if ch.isalpha():
                want_upper = int(d_ch, 16) >= 8
                if ch.isupper() != want_upper:
                    return False, False
        return True, True
    # All-lowercase or all-uppercase 40-hex: require wallet/ETH context to prevent SHA-1 hash FPs
    low_ctx = (full_text or "").lower()
    if any(h in low_ctx for h in _ETH_CONTEXT_HINTS):
        return True, False
    return False, False


def mask_sensitive_ioc_value(ioc_type: str, value: str) -> tuple[str, bool]:
    """Mask tokens/webhooks for safe display in `summary` while preserving full values inside retained `Evidence`."""
    if ioc_type == "discord_webhook":
        m = _DISCORD_WEBHOOK_RE.search(value)
        if m:
            wid = m.group(1)
            prefix = value[: m.start(1)]
            return f"{prefix}{wid[:4]}…/****", True
        return value[:36] + "…/****", True
    if ioc_type == "telegram_bot_token":
        if ":" in value:
            bot_id, _tok = value.split(":", 1)
            return f"{bot_id[:4]}…:****", True
        return "****", True
    if ioc_type == "url":
        if _DISCORD_WEBHOOK_RE.search(value):
            return mask_sensitive_ioc_value("discord_webhook", value)
        m_bot = re.search(r"(/bot)(\d{8,12}:[A-Za-z0-9_\-]{20,})", value, re.IGNORECASE)
        if m_bot:
            bot_id = m_bot.group(2).split(":", 1)[0]
            return value[: m_bot.start(2)] + f"{bot_id[:4]}…:****" + value[m_bot.end(2) :], True
    return value, False

_IGNORED_DOMAIN_EXTS = (".dll", ".exe", ".sys", ".pdb", ".xml", ".txt", ".lib", ".ocx", ".mui", ".cpl", ".drv")
_IGNORED_DOMAINS = frozenset(
    {
        "schemas.microsoft.com",
        "www.w3.org",
        "www.microsoft.com",
        "crl.microsoft.com",
        "go.microsoft.com",
        "system.io",
        "system.net",
        "asp.net",
        "ado.net",
        "vb.net",
        "json.net",
        "window.top",
        "console.info",
    }
)
_MULTI_PART_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})
_DOMAIN_NOISE_ADJACENT = frozenset("!@#$%^&*~`|\\+?_")
_VOWELS = frozenset("aeiouyAEIOUY")
_WEIRD_PUNCT = frozenset("~`^{}|[]$#@%&*?;<>")
_SHORT_KNOWN_TOKENS = frozenset(
    {
        "ntdll",
        "upx0",
        "upx1",
        "upx2",
        "vmp0",
        "vmp1",
        "vmp2",
        "http",
        "https",
        "ws2_32",
        "win32",
        "win64",
        "hwnd",
        "hklm",
        "hkcu",
        "hkcr",
    }
)
_STRUCTURED_STRING_MARKERS = (
    "://",
    "hklm\\",
    "hkcu\\",
    "hkey_",
    "software\\",
    "currentversion",
    "currentcontrolset",
    "c:\\",
    "%appdata%",
    "%localappdata%",
    "%temp%",
    "/etc/",
    "/tmp/",
    "/var/",
    "powershell",
    "cmd.exe",
    "<assembly",
    "requestedexecutionlevel",
    "rsds",
)
_INTERESTING_KEYWORDS = (
    "http://",
    "https://",
    "powershell",
    "cmd.exe",
    "currentversion\\run",
    "virtualalloc",
    "createremotethread",
    "writeprocessmemory",
    "isdebuggerpresent",
    "vmware",
    "vbox",
    "sandboxie",
    "amsiscanbuffer",
    "etweventwrite",
    "vssadmin",
    "lsass",
    "wallet",
    "bitcoin",
    "password",
    "token",
    "bearer ",
    "authorization:",
    "mutex",
    "pipe\\",
)


def _block_shannon_entropy(chunk: bytes) -> float:
    n = len(chunk)
    if n == 0:
        return 0.0
    if n >= 512:
        uniq = set(chunk)
        u_cnt = len(uniq)
        # < 140 distinct byte values in 1024 B cannot exceed 7.2 bits/byte
        if u_cnt < 140:
            return 5.5
        # >= 195 distinct byte values in 1024 B is guaranteed high-entropy (>= 7.25 bits/byte)
        if n >= 1024 and u_cnt >= 195:
            return 7.8
        inv_n = 1.0 / n
        log2 = math.log2
        count_fn = chunk.count
        ent = 0.0
        for b in uniq:
            c = count_fn(b)
            p = c * inv_n
            ent -= p * log2(p)
        return ent
    counts = Counter(chunk)
    ent = 0.0
    for count in counts.values():
        p = count / n
        ent -= p * math.log2(p)
    return ent


def is_readable_extracted_string(
    text: str,
    *,
    min_length: int = 4,
    local_entropy: float = 0.0,
) -> bool:
    """Score readability to discard high-entropy random binary garbage while keeping real artifacts."""
    stripped = text.strip()
    n = len(stripped)
    if n < min_length:
        return False

    low = stripped.lower()
    if low.lstrip(".") in _SHORT_KNOWN_TOKENS:
        return True

    alnum = sum(1 for c in stripped if c.isalnum())
    alpha = sum(1 for c in stripped if c.isalpha())
    digits = alnum - alpha
    vowels = sum(1 for c in stripped if c in _VOWELS)
    spaces = stripped.count(" ")
    weird = sum(1 for c in stripped if c in _WEIRD_PUNCT)

    if any(marker in low for marker in _STRUCTURED_STRING_MARKERS):
        return (alnum + spaces) / n >= 0.45

    if low.endswith(_IGNORED_DOMAIN_EXTS) and n >= 6 and weird == 0 and alnum >= 4:
        return True

    # Pure IPv4 candidate
    if digits >= 4 and alpha == 0 and _IPV4_RE.fullmatch(stripped):
        return True

    # Require reasonable alphanumeric + space density unless path-like
    has_path_sep = "\\" in stripped or "/" in stripped
    min_density = 0.55 if has_path_sep else 0.68
    if (alnum + spaces) / n < min_density:
        return False

    if alpha < 2 and digits < 4:
        return False

    # Count mid-string case flips (hallmark of uniform random ASCII bytes)
    case_flips = sum(
        1
        for a, b in zip(stripped, stripped[1:])
        if a.isalpha() and b.isalpha() and a.islower() != b.islower()
    )

    # Strict anti-noise gate for high-entropy regions (encrypted payloads, VM bytecode, compressed data)
    if local_entropy >= _HIGH_ENTROPY_BLOCK_BITS:
        if n < 8 or weird > 0:
            return False
        if (alnum + spaces) / n < 0.86:
            return False
        if alpha < 5 or vowels < 2:
            return False
        vowel_ratio = vowels / max(1, alpha)
        if vowel_ratio < 0.14 or vowel_ratio > 0.78:
            return False
        if case_flips > max(2, alpha // 3):
            return False
        return True

    # Normal-entropy readability checks
    if n <= 5:
        if weird > 0 or alnum < n - 1:
            return False
        if alpha >= 3 and vowels == 0 and not stripped.isupper():
            return False
        if case_flips >= 3:
            return False
        return True

    if weird >= 3 and (weird / n) > 0.24:
        return False
    if weird >= 1 and alpha >= 4 and case_flips > max(2, alpha // 2):
        return False
    if alpha >= 6 and vowels == 0 and n < 16 and not stripped.isupper():
        return False

    return True


def is_plausible_domain_ioc(
    candidate: str,
    full_text: str | None = None,
    match_start: int = 0,
    match_end: int | None = None,
) -> bool:
    """Validate domain IOC candidates to eliminate short/random high-entropy false positives like `si.uk`."""
    clean = (candidate or "").strip().strip(".")
    low = clean.lower()

    # 1. Total domain length >= 6 (eliminates `si.uk`, `a.com`, `ab.io`, etc.)
    if len(low) < 6 or len(low) > 253:
        return False
    if low.endswith(_IGNORED_DOMAIN_EXTS) or low in _IGNORED_DOMAINS:
        return False

    # 2. Adjacent character sanity check inside the host string
    in_url = False
    if full_text is not None:
        end_idx = len(clean) if match_end is None else match_end
        if match_start >= 3 and full_text[match_start - 3 : match_start] == "://":
            in_url = True
        else:
            if match_start > 0:
                prev_ch = full_text[match_start - 1]
                # Reject when attached to binary symbols, email `@`, or bare `/` path segment
                if prev_ch in _DOMAIN_NOISE_ADJACENT or prev_ch in ("/", ".") or ord(prev_ch) < 32:
                    return False
            if end_idx < len(full_text):
                next_ch = full_text[end_idx]
                if next_ch in _DOMAIN_NOISE_ADJACENT or ord(next_ch) < 32:
                    return False

    raw_labels = clean.split(".")
    labels = low.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        return False

    tld = labels[-1]
    raw_tld = raw_labels[-1]

    # 3. TLD must be clean lowercase (or entire domain uppercase) — random bytes produce mixed-case TLDs like `.Uk` / `.cOm`
    if not (raw_tld.islower() or clean.isupper()):
        return False

    # 4. Identify main registrable label (handling two-part ccTLDs like `.co.uk`, `.com.br`)
    if len(labels) >= 3 and len(tld) == 2 and labels[-2] in _MULTI_PART_SECOND_LEVEL:
        main_label = labels[-3]
        raw_main = raw_labels[-3]
    else:
        main_label = labels[-2]
        raw_main = raw_labels[-2]

    # Require main label >= 3 alphanumeric/hyphen chars, >= 2 letters, and at least 1 vowel (unless >= 5 chars lowercase)
    if len(main_label) < 3:
        return False
    main_alpha = sum(1 for c in main_label if c.isalpha())
    main_vowels = sum(1 for c in main_label if c in _VOWELS)
    if main_alpha < 2:
        return False
    if main_vowels == 0 and len(main_label) < 5:
        return False

    # 5. Reject random mid-label lower->UPPER flips outside explicit URLs (e.g. `aB9x.uk`)
    if not in_url and not clean.isupper():
        if any(a.islower() and b.isupper() for a, b in zip(raw_main, raw_main[1:])):
            return False

    # 6. Check overall host string quality when available
    if full_text is not None and not in_url and len(full_text) <= 64:
        alnum_space = sum(1 for c in full_text if c.isalnum() or c in " .-_:/='\"(),;[]<>")
        if alnum_space / max(1, len(full_text)) < 0.80:
            return False

    return True


def extract_native_strings(
    data: bytes,
    *,
    min_length: int = 4,
    max_strings: int = 25000,
    filter_noise: bool = True,
) -> list[dict[str, Any]]:
    """Fast pure-Python ASCII + UTF-16LE string extractor with block-entropy anti-noise filtering."""
    min_len = max(3, int(min_length))
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    block_entropy_cache: dict[int, float] = {}
    data_len = len(data)

    def _local_entropy(offset: int) -> float:
        if not filter_noise or data_len < _ENTROPY_BLOCK_SIZE:
            return 0.0
        blk = offset // _ENTROPY_BLOCK_SIZE
        ent = block_entropy_cache.get(blk)
        if ent is None:
            start = blk * _ENTROPY_BLOCK_SIZE
            ent = _block_shannon_entropy(data[start : start + _ENTROPY_BLOCK_SIZE])
            block_entropy_cache[blk] = ent
        return ent

    rejected_ascii: set[bytes] = set()
    for m in ascii_re.finditer(data):
        raw_match = m.group(0)
        if len(raw_match) > 2048:
            raw_match = raw_match[:2048]
        if raw_match in rejected_ascii:
            continue
        loc_ent = _local_entropy(m.start())
        # Fast pre-reject: 4..7 byte ASCII runs inside >=7.2 entropy blocks are statistical random noise
        if filter_noise and loc_ent >= _HIGH_ENTROPY_BLOCK_BITS and len(raw_match) < 8:
            continue
        text = raw_match.decode("ascii", errors="ignore")
        key = ("ASCII", text)
        if key in seen:
            continue
        if filter_noise and not is_readable_extracted_string(
            text,
            min_length=min_len,
            local_entropy=loc_ent,
        ):
            if len(rejected_ascii) < 8192:
                rejected_ascii.add(raw_match)
            continue
        seen.add(key)
        results.append({"encoding": "ASCII", "offset": hex(m.start()), "string": text})
        if len(results) >= max_strings:
            return results

    for m in utf16_re.finditer(data):
        raw_match = m.group(0)
        loc_ent = _local_entropy(m.start())
        if filter_noise and loc_ent >= _HIGH_ENTROPY_BLOCK_BITS and len(raw_match) < 16:
            continue
        if len(raw_match) > 4096:
            raw_match = raw_match[:4096]
        text = raw_match.decode("utf-16le", errors="ignore")
        if filter_noise and not is_readable_extracted_string(
            text,
            min_length=min_len,
            local_entropy=loc_ent,
        ):
            continue
        key = ("UTF-16LE", text)
        if key not in seen:
            seen.add(key)
            results.append({"encoding": "UTF-16LE", "offset": hex(m.start()), "string": text})
            if len(results) >= max_strings:
                return results

    return results


_BOILERPLATE_RE = re.compile(
    r"(?i)^(?:!?this program cannot be run in dos mode|\s*<\?xml\b|\s*</?(?:assembly|trustinfo|security|"
    r"requestedprivileges|requestedexecutionlevel|compatibility|application|supportedos|dependency|"
    r"dependentassembly|assemblyidentity|windowssettings|dpiaware|dpiawareness|longpathaware)\b)"
)


def _is_structural_or_boilerplate(text: str, vocab: set[str]) -> bool:
    """True for import/DLL/section names and PE/manifest boilerplate (not evidence of program content)."""
    t = text.strip()
    low = t.lower()
    if not t or low in vocab or _BOILERPLATE_RE.match(t):
        return True
    reason = readability_score(t, extra_vocab=vocab)[1]
    return reason in {"known_import_or_section", "module_name", "section_name", "known_api"}


def classify_iocs_and_interesting(strings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract structured IOCs and rank interesting strings across all string pools."""
    iocs: list[dict[str, Any]] = []
    seen_iocs: set[tuple[str, str]] = set()
    interesting: list[dict[str, Any]] = []
    seen_interesting: set[str] = set()

    def add_ioc(kind: str, value: str, source: str, extra: dict[str, Any] | None = None) -> None:
        val = value.strip().rstrip(".,;)\"'")
        if not val:
            return
        k = (kind, val.lower())
        if k in seen_iocs:
            return
        seen_iocs.add(k)
        row: dict[str, Any] = {"type": kind, "value": val, "source": source}
        if extra:
            row.update(extra)
        iocs.append(row)

    for entry in strings:
        text = str(entry.get("string") or "")
        source = str(entry.get("source") or entry.get("encoding") or "static")
        if len(text) < 4:
            continue

        matched_ioc = False
        for m in _URL_RE.findall(text):
            add_ioc("url", m, source)
            matched_ioc = True

        for m in _EMAIL_RE.findall(text):
            email_dom = m.split("@", 1)[-1]
            if is_plausible_domain_ioc(email_dom):
                add_ioc("email", m, source)
                matched_ioc = True

        for m in _IPV4_RE.findall(text):
            try:
                ip_obj = ipaddress.ip_address(m)
                if m in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
                    scope = "loopback_or_special"
                elif ip_obj.is_private:
                    scope = "private"
                elif ip_obj.is_global:
                    scope = "public"
                else:
                    scope = "other"
                # Ignore obvious version-like low octets 0.x.x.x or 1.0.x.x unless public IP
                if m.startswith(("0.", "1.0.", "2.0.", "3.0.", "4.0.", "5.0.", "6.0.", "10.0.0.0")):
                    continue
                add_ioc("ipv4", m, source, {"scope": scope})
                matched_ioc = True
            except ValueError:
                pass

        for dom_match in _DOMAIN_RE.finditer(text):
            dom_val = dom_match.group(0)
            if not is_plausible_domain_ioc(
                dom_val,
                full_text=text,
                match_start=dom_match.start(),
                match_end=dom_match.end(),
            ):
                continue
            add_ioc("domain", dom_val, source)
            matched_ioc = True

        for m in _REGISTRY_RE.findall(text):
            add_ioc("registry_key", m, source)
            matched_ioc = True

        for m in _WIN_PATH_RE.findall(text):
            add_ioc("file_path", m, source)
            matched_ioc = True

        for m in _UNIX_PATH_RE.findall(text):
            add_ioc("file_path", m, source)
            matched_ioc = True

        for m in _COMMAND_RE.findall(text):
            add_ioc("command", m, source)
            matched_ioc = True

        # B1: Modern stealer / C2 IOCs
        for m_wh in _DISCORD_WEBHOOK_RE.finditer(text):
            wh_val = m_wh.group(0)
            masked, _ = mask_sensitive_ioc_value("discord_webhook", wh_val)
            add_ioc("discord_webhook", wh_val, source, {"masked_value": masked, "sensitive": True})
            matched_ioc = True

        for m_tg in _TELEGRAM_BOT_TOKEN_RE.finditer(text):
            tok_suffix = m_tg.group(2)
            # Require upper+lower+digit mix or underscore/dash to avoid random numeric:hex FPs
            has_u = any(c.isupper() for c in tok_suffix)
            has_l = any(c.islower() for c in tok_suffix)
            if has_u and has_l:
                tok_val = m_tg.group(0)
                masked, _ = mask_sensitive_ioc_value("telegram_bot_token", tok_val)
                add_ioc("telegram_bot_token", tok_val, source, {"masked_value": masked, "sensitive": True})
                matched_ioc = True

        for m_cid in _TELEGRAM_CHAT_ID_RE.finditer(text):
            add_ioc("telegram_chat_id", m_cid.group(1), source)
            matched_ioc = True

        for m_pb in _PASTEBIN_RAW_RE.findall(text):
            add_ioc("pastebin_raw", m_pb, source)
            matched_ioc = True

        for m_gh in _GITHUB_RAW_RE.findall(text):
            add_ioc("github_raw", m_gh, source)
            matched_ioc = True

        for m_tun in _TUNNEL_DOMAIN_RE.findall(text):
            add_ioc("tunnel_domain", m_tun, source)
            matched_ioc = True

        for m_bc1 in _BTC_BECH32_RE.findall(text):
            if is_valid_btc_bech32(m_bc1):
                add_ioc("crypto_wallet", m_bc1, source, {"coin": "BTC", "format": "bech32"})
                matched_ioc = True

        for m_b58 in _BTC_BASE58_RE.findall(text):
            if is_valid_btc_base58(m_b58):
                add_ioc("crypto_wallet", m_b58, source, {"coin": "BTC", "format": "base58check"})
                matched_ioc = True

        for m_eth in _ETH_ADDR_RE.findall(text):
            ok_eth, eip55_ok = is_valid_eth_address(m_eth, full_text=text)
            if ok_eth:
                add_ioc("crypto_wallet", m_eth, source, {"coin": "ETH", "eip55_verified": eip55_ok})
                matched_ioc = True

        for m_bpath in _BROWSER_CRED_PATH_RE.findall(text):
            if len(m_bpath.strip()) >= 8:
                add_ioc("browser_credential_path", m_bpath.strip(), source)
                matched_ioc = True

        for m_dpath in _DISCORD_TOKEN_PATH_RE.findall(text):
            if len(m_dpath.strip()) >= 12:
                add_ioc("discord_token_path", m_dpath.strip(), source)
                matched_ioc = True

        lower_text = text.lower()
        kw_hits = [kw for kw in _INTERESTING_KEYWORDS if kw in lower_text]
        if matched_ioc or kw_hits or source in ("decoded", "stack", "tight"):
            if text not in seen_interesting and len(interesting) < 2000:
                seen_interesting.add(text)
                interesting.append(
                    {
                        "string": text[:400],
                        "source": source,
                        "offset": entry.get("offset"),
                        "signals": kw_hits[:5] + (["ioc"] if matched_ioc else []),
                    }
                )

    return iocs, interesting


class StringsIocAnalyzer:
    """Extracts static, stack, tight, and decoded strings (FLOSS -> anti-noise native fallback) + IOCs."""

    def __init__(
        self,
        *,
        case_store: CaseStore,
        evidence_store: EvidenceStore,
        cache: ArtifactCache,
        capabilities: CapabilityRegistry,
        config: ReAtlasConfig | None = None,
    ) -> None:
        self.case_store = case_store
        self.evidence_store = evidence_store
        self.cache = cache
        self.capabilities = capabilities
        self.config = config or get_config()
        self.runner = SafeSubprocessRunner(
            default_timeout_sec=self.config.default_timeout_sec,
            max_output_bytes=self.config.max_subprocess_output_bytes,
        )

    def analyze(
        self,
        case: Case,
        *,
        use_floss: bool = True,
        min_length: int = 4,
        timeout_sec: int = 120,
    ) -> Evidence:
        """Run FLOSS (when supported and neither >16 MB nor packed/VM) or anti-noise native extractor + IOCs."""
        target_path = Path(case.target.path)
        t0 = time.monotonic()
        min_len = max(3, min(int(min_length), 64))

        floss_cap = self.capabilities.get_engine("floss_cli")
        is_oversized = case.target.size_bytes > _FLOSS_MAX_FILE_BYTES
        is_protected = bool(case.target.is_packed_or_vm)
        skip_floss_adaptive = is_oversized or is_protected

        can_use_floss = bool(
            use_floss
            and not skip_floss_adaptive
            and case.target.target_kind in _FLOSS_SUPPORTED_KINDS
            and floss_cap
            and floss_cap.available
            and floss_cap.path
        )

        engine_name = "native_utf8_utf16_extractor"
        engine_version: str | None = "pure-python-v2"
        fallback_used = False
        fallback_reason: str | None = None
        completeness = CompletenessStatus.COMPLETE
        limitations: list[str] = []
        cached_hit = False

        static_strings: list[dict[str, Any]] = []
        stack_strings: list[dict[str, Any]] = []
        tight_strings: list[dict[str, Any]] = []
        decoded_strings: list[dict[str, Any]] = []
        decoding_function_scores: list[dict[str, Any]] = []

        can_use_floss_sections = bool(
            use_floss
            and is_oversized
            and not is_protected
            and case.target.target_kind in _FLOSS_SUPPORTED_KINDS
            and floss_cap
            and floss_cap.available
            and floss_cap.path
            and self._has_unprotected_floss_sections(target_path)
        )
        floss_section_mode = False
        floss_sections_processed: list[str] = []

        if can_use_floss and floss_cap and floss_cap.path:
            profile = f"min_len={min_len}"
            cached = self.cache.get(
                sha256=case.target.sha256,
                tool_name="extract_strings_iocs",
                engine="flare-floss",
                engine_version=floss_cap.version,
                profile=profile,
            )
            if cached is not None:
                cached_hit = True
                engine_name = "flare-floss"
                engine_version = floss_cap.version
                static_strings = list(cached.get("static_strings") or [])
                stack_strings = list(cached.get("stack_strings") or [])
                tight_strings = list(cached.get("tight_strings") or [])
                decoded_strings = list(cached.get("decoded_strings") or [])
                decoding_function_scores = list(cached.get("decoding_function_scores") or [])
            else:
                try:
                    res = self.runner.run(
                        [
                            Path(floss_cap.path),
                            "-q",
                            "--color",
                            "never",
                            "-n",
                            str(min_len),
                            "-j",
                            target_path,
                        ],
                        timeout_sec=timeout_sec,
                    )
                    if res.timed_out:
                        raise TimeoutError(f"floss timed out after {timeout_sec}s")
                    if res.returncode != 0 or not res.stdout.strip():
                        raise RuntimeError(f"floss exited {res.returncode}: {res.stderr.strip()[:250]}")

                    raw = json.loads(res.stdout)
                    parsed = self._normalize_floss_json(raw)
                    engine_name = "flare-floss"
                    engine_version = floss_cap.version
                    static_strings = parsed["static_strings"]
                    stack_strings = parsed["stack_strings"]
                    tight_strings = parsed["tight_strings"]
                    decoded_strings = parsed["decoded_strings"]
                    decoding_function_scores = parsed["decoding_function_scores"]
                    self.cache.set(
                        parsed,
                        sha256=case.target.sha256,
                        tool_name="extract_strings_iocs",
                        engine="flare-floss",
                        engine_version=floss_cap.version,
                        profile=profile,
                    )
                except Exception as exc:
                    fallback_used = True
                    fallback_reason = f"FLOSS failed ({exc}); degraded to fast anti-noise native ASCII/UTF-16LE extractor."
                    completeness = CompletenessStatus.DEGRADED
                    limitations.append(fallback_reason)
                    static_strings = [
                        {**row, "source": "static"}
                        for row in extract_native_strings(target_path.read_bytes(), min_length=min_len)
                    ]
        elif can_use_floss_sections and floss_cap and floss_cap.path:
            # B2: Per-section FLOSS for large (>16 MB) UNPROTECTED binaries (e.g., Go/Rust)
            floss_section_mode = True
            sec_res = self._run_floss_per_section(
                target_path=target_path,
                floss_exe=Path(floss_cap.path),
                min_len=min_len,
                timeout_sec=timeout_sec,
            )
            floss_sections_processed = sec_res["sections_processed"]
            if floss_sections_processed:
                engine_name = "flare-floss-sectioned"
                engine_version = floss_cap.version
                static_strings = sec_res["static_strings"]
                stack_strings = sec_res["stack_strings"]
                tight_strings = sec_res["tight_strings"]
                decoded_strings = sec_res["decoded_strings"]
                limitations.append(
                    f"Per-section FLOSS mode activated for >16 MB unprotected binary; "
                    f"scanned {len(floss_sections_processed)} section(s) < 16 MB ({', '.join(floss_sections_processed[:8])}) "
                    "and merged with native static strings using original file offsets."
                )
            else:
                fallback_used = True
                completeness = CompletenessStatus.DEGRADED
                fallback_reason = (
                    "Target >16 MB had no sections < 16 MB eligible for per-section FLOSS; "
                    "used enhanced anti-noise native static string extractor."
                )
                limitations.append(fallback_reason)

            # Supplement with native static strings across full binary (deduplicated by string+encoding)
            seen_stat = {(s.get("encoding", ""), s.get("string", "")) for s in static_strings}
            for row in extract_native_strings(target_path.read_bytes(), min_length=min_len):
                k = (row.get("encoding", ""), row.get("string", ""))
                if k not in seen_stat:
                    seen_stat.add(k)
                    static_strings.append({**row, "source": "static"})
        else:
            if use_floss and case.target.target_kind in _FLOSS_SUPPORTED_KINDS:
                fallback_used = True
                if is_oversized and is_protected:
                    size_mb = case.target.size_bytes / (1024 * 1024)
                    fallback_reason = (
                        f"Adaptive fast-path: skipped FLOSS because file size ({size_mb:.2f} MB) exceeds FLOSS 16 MB "
                        f"limit AND target is packed/VM-protected ({case.target.detected_protector or 'heuristic'}); "
                        "used enhanced anti-noise native string extractor."
                    )
                elif is_oversized:
                    size_mb = case.target.size_bytes / (1024 * 1024)
                    fallback_reason = (
                        f"Adaptive fast-path: file size ({size_mb:.2f} MB) exceeds 16 MB native FLOSS limit; "
                        "used enhanced anti-noise native static string extractor."
                    )
                elif is_protected:
                    fallback_reason = (
                        f"Adaptive fast-path: target is packed/VM-protected ({case.target.detected_protector or 'heuristic'}); "
                        "skipped FLOSS emulation to avoid timeout and used enhanced anti-noise native string extractor."
                    )
                else:
                    fallback_reason = "FLOSS CLI unavailable; used enhanced anti-noise native static string extractor."
                completeness = CompletenessStatus.DEGRADED
                limitations.append(fallback_reason)
            elif use_floss and case.target.target_kind not in _FLOSS_SUPPORTED_KINDS:
                limitations.append(
                    f"FLOSS applies to PE/.NET/ELF binaries; used native UTF-8/UTF-16LE extractor for '{case.target.target_kind.value}'."
                )

            static_strings = [
                {**row, "source": "static"}
                for row in extract_native_strings(target_path.read_bytes(), min_length=min_len)
            ]

            # For archives/extensions (.vsix, .zip, .whl, .crx), also safely scan internal members in memory
            if case.target.target_kind == TargetKind.ARCHIVE:
                try:
                    from reatlas.analyzers.archive_analyzer import (
                        MAX_TEXT_INSPECT_BYTES,
                        is_zip_slip_path,
                        open_safe_zip,
                        read_zip_member_bounded,
                    )

                    engine_name = "safe_archive_strings_extractor"
                    with open_safe_zip(target_path) as (zf, _fmt):
                        scanned_members = 0
                        for info in zf.infolist()[:500]:
                            if info.is_dir() or info.filename.endswith("/"):
                                continue
                            if is_zip_slip_path(info.filename):
                                continue
                            raw_member, err = read_zip_member_bounded(zf, info, max_bytes=MAX_TEXT_INSPECT_BYTES)
                            if err or not raw_member:
                                continue
                            scanned_members += 1
                            for row in extract_native_strings(raw_member, min_length=min_len, max_strings=400):
                                static_strings.append({**row, "source": f"archive:{info.filename}"})
                            if scanned_members >= 80 or len(static_strings) >= 20000:
                                break
                except Exception as exc:
                    limitations.append(f"Archive member string extraction partial ({type(exc).__name__}: {exc}).")

        all_strings = decoded_strings + stack_strings + tight_strings + static_strings
        # IOC classification keeps running over EVERY string (strict validators), so readability never hides an IOC.
        iocs, interesting_strings = classify_iocs_and_interesting(all_strings)

        # Block 13 (A5): offline readability split. Random-looking tokens leave `static_strings`.
        structural_vocab = self._structural_vocab(target_path) if case.target.target_kind in _FLOSS_SUPPORTED_KINDS else set()
        static_strings, low_confidence_strings = split_by_readability(static_strings, extra_vocab=structural_vocab)
        content_strings = [
            r for r in static_strings if not _is_structural_or_boilerplate(str(r.get("string") or ""), structural_vocab)
        ]
        readable_content_count = len(content_strings) + len(decoded_strings) + len(stack_strings) + len(tight_strings)

        ioc_counts: dict[str, int] = {}
        for ioc in iocs:
            t = str(ioc["type"])
            ioc_counts[t] = ioc_counts.get(t, 0) + 1

        facets = {
            "iocs": iocs,
            "decoded_strings": decoded_strings,
            "stack_strings": stack_strings + tight_strings,
            "static_strings": static_strings,
            "low_confidence_strings": low_confidence_strings,
            "interesting_strings": interesting_strings,
        }
        # B1: Mask tokens/webhooks in `summary["sample_iocs"]` while keeping full values in `facets["iocs"]`
        masked_sample_iocs: list[dict[str, Any]] = []
        redacted_count = 0
        for row in iocs[:15]:
            item = dict(row)
            masked_val, was_masked = mask_sensitive_ioc_value(str(item.get("type") or ""), str(item.get("value") or ""))
            if was_masked:
                item["value"] = masked_val
                item["redacted_in_summary"] = True
                redacted_count += 1
            masked_sample_iocs.append(item)

        summary = {
            "engine": engine_name,
            "static_count": len(static_strings),
            "low_confidence_count": len(low_confidence_strings),
            "readable_content_count": readable_content_count,
            "sample_readable_content": [str(r.get("string"))[:80] for r in content_strings[:10]],
            "stack_count": len(stack_strings) + len(tight_strings),
            "decoded_count": len(decoded_strings),
            "interesting_count": len(interesting_strings),
            "ioc_total": len(iocs),
            "ioc_counts_by_type": ioc_counts,
            "sample_iocs": masked_sample_iocs,
            "sensitive_iocs_masked_in_summary": redacted_count,
            "top_decoding_functions": decoding_function_scores[:8],
            "fast_path": skip_floss_adaptive and not floss_section_mode,
            "floss_section_mode": floss_section_mode,
            "floss_sections_processed": floss_sections_processed,
            "cached": cached_hit,
        }

        if case.target.is_packed_or_vm and readable_content_count == 0:
            summary["content_verdict"] = (
                "0 strings legíveis fora dos nomes de import/seção (e boilerplate PE/manifest); conteúdo cifrado/"
                "virtualizado. As strings reais só aparecerão num dump de memória (ver playbook packed_or_vm_protected)."
            )
            limitations.append(summary["content_verdict"])
        elif low_confidence_strings:
            summary["content_verdict"] = (
                f"{len(low_confidence_strings)} string(s) de baixa legibilidade movidas para `low_confidence_strings` "
                "(provável ruído de código/dados cifrados); IOCs continuam sendo extraídos de todas as strings."
            )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        ev_id = self.evidence_store.generate_evidence_id(
            "extract_strings_iocs",
            case.target.sha256,
            seed=f"{engine_name}:{min_len}",
        )
        evidence = Evidence(
            evidence_id=ev_id,
            case_id=case.case_id,
            target_sha256=case.target.sha256,
            completeness=completeness,
            provenance=Provenance(
                tool_name="extract_strings_iocs",
                engine=engine_name,
                engine_version=engine_version,
                fallback_used=fallback_used,
                fallback_reason=fallback_reason,
                duration_ms=elapsed_ms,
            ),
            summary=summary,
            facets=facets,
            facet_index=build_facet_index(facets),
            limitations=limitations,
        )
        return self.evidence_store.save_evidence(evidence)

    @staticmethod
    def _structural_vocab(target_path: Path) -> set[str]:
        """Import names, DLL names and section names of the target (lowercase) for the readability model."""
        vocab: set[str] = set()
        binary = lief_parse_quiet(target_path)
        if binary is None:
            return vocab
        try:
            for imp in getattr(binary, "imports", []) or []:
                name = str(getattr(imp, "name", "") or "")
                if name:
                    vocab.add(name.lower())
                for ent in getattr(imp, "entries", []) or []:
                    en = str(getattr(ent, "name", "") or "")
                    if en:
                        vocab.add(en.lower())
            for sec in getattr(binary, "sections", []) or []:
                sn = str(getattr(sec, "name", "") or "").rstrip("\x00")
                if sn:
                    vocab.add(sn.lower())
            for exp in getattr(getattr(binary, "get_export", lambda: None)(), "entries", []) or []:
                xn = str(getattr(exp, "name", "") or "")
                if xn:
                    vocab.add(xn.lower())
        except Exception:
            pass
        return vocab

    @staticmethod
    def _has_unprotected_floss_sections(target_path: Path) -> bool:
        """Return True if a >16 MB PE/ELF has substantial normal-entropy sections (< 16 MB) rather than a giant packed overlay."""
        try:
            import lief

            lief.logging.disable()
            binary = lief_parse_quiet(target_path)
            if binary is None:
                return False
            total_sec_raw = 0
            eligible_normal = 0
            file_sz = target_path.stat().st_size
            for sec in getattr(binary, "sections", []) or []:
                rsz = int(getattr(sec, "size", getattr(sec, "sizeof_raw_data", 0)))
                total_sec_raw += rsz
                if 16 * 1024 <= rsz < _FLOSS_MAX_FILE_BYTES:
                    try:
                        ent = float(sec.entropy)
                    except Exception:
                        ent = 0.0
                    if ent < 7.2:
                        eligible_normal += 1
            # Reject stub PEs with giant high-entropy overlays (> 75% overlay)
            if file_sz > 0 and (total_sec_raw / file_sz) < 0.25:
                return False
            return eligible_normal >= 1
        except Exception:
            return False

    def _run_floss_per_section(
        self,
        *,
        target_path: Path,
        floss_exe: Path,
        min_len: int,
        timeout_sec: int,
    ) -> dict[str, Any]:
        """Extract PE/ELF sections < 16 MB into isolated temp files, run FLOSS on each, and remap offsets."""
        sections_to_scan: list[tuple[str, int, int]] = []
        is_64 = True
        try:
            import lief

            lief.logging.disable()
            binary = lief_parse_quiet(target_path)
            if binary is not None:
                if isinstance(binary, lief.PE.Binary):
                    is_64 = "64" in str(binary.header.machine).upper() or str(binary.optional_header.magic).endswith("PE32_PLUS")
                    for sec in binary.sections:
                        roff = int(getattr(sec, "offset", getattr(sec, "pointerto_raw_data", 0)))
                        rsz = int(getattr(sec, "size", getattr(sec, "sizeof_raw_data", 0)))
                        sname = str(sec.name).rstrip("\x00")
                        if 512 <= rsz < _FLOSS_MAX_FILE_BYTES and roff >= 0:
                            sections_to_scan.append((sname, roff, rsz))
                elif isinstance(binary, lief.ELF.Binary):
                    is_64 = "64" in str(getattr(binary.header, "identity_class", ""))
                    for sec in binary.sections:
                        roff = int(getattr(sec, "file_offset", 0))
                        rsz = int(getattr(sec, "size", 0))
                        sname = str(sec.name)
                        if 512 <= rsz < _FLOSS_MAX_FILE_BYTES and roff >= 0:
                            sections_to_scan.append((sname, roff, rsz))
        except Exception:
            pass

        # Prioritize code & data sections, cap at 6 sections and share timeout budget
        priority_names = {".text", ".rdata", ".data", ".rodata", ".code", ".pdata"}
        sections_to_scan.sort(key=lambda t: (0 if t[0].lower() in priority_names else 1, -t[2]))
        chosen = sections_to_scan[:6]

        static_all: list[dict[str, Any]] = []
        stack_all: list[dict[str, Any]] = []
        tight_all: list[dict[str, Any]] = []
        decoded_all: list[dict[str, Any]] = []
        processed: list[str] = []

        if not chosen:
            return {
                "sections_processed": [],
                "static_strings": [],
                "stack_strings": [],
                "tight_strings": [],
                "decoded_strings": [],
            }

        sc_fmt = "sc64" if is_64 else "sc32"
        deadline = time.monotonic() + max(15, int(timeout_sec))

        def _remap_offset(raw_off: Any, base_off: int) -> str:
            if isinstance(raw_off, int):
                return hex(base_off + raw_off)
            if isinstance(raw_off, str):
                s = raw_off.strip().lower()
                try:
                    val = int(s, 16) if s.startswith("0x") else int(s, 10)
                    return hex(base_off + val)
                except ValueError:
                    return hex(base_off)
            return hex(base_off)

        with tempfile.TemporaryDirectory(prefix="reatlas_floss_sec_") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            with target_path.open("rb") as src_fh:
                for idx, (sname, roff, rsz) in enumerate(chosen):
                    remaining = int(deadline - time.monotonic())
                    if remaining < 5:
                        break
                    src_fh.seek(roff)
                    sec_bytes = src_fh.read(rsz)
                    if not sec_bytes:
                        continue
                    sec_file = tmp_dir / f"sec_{idx}.bin"
                    sec_file.write_bytes(sec_bytes)
                    per_sec_timeout = max(5, min(remaining, max(15, int(timeout_sec) // max(1, len(chosen)))))
                    try:
                        res = self.runner.run(
                            [
                                floss_exe,
                                "-q",
                                "--color",
                                "never",
                                "-f",
                                sc_fmt,
                                "-n",
                                str(min_len),
                                "-j",
                                sec_file,
                            ],
                            timeout_sec=per_sec_timeout,
                        )
                        if res.timed_out or res.returncode != 0 or not res.stdout.strip():
                            continue
                        raw = json.loads(res.stdout)
                        parsed = self._normalize_floss_json(raw)
                        processed.append(sname or f"sec_{idx}")
                        for bucket_src, bucket_dst in (
                            (parsed["static_strings"], static_all),
                            (parsed["stack_strings"], stack_all),
                            (parsed["tight_strings"], tight_all),
                            (parsed["decoded_strings"], decoded_all),
                        ):
                            for item in bucket_src:
                                row = dict(item)
                                row["section"] = sname
                                row["section_offset"] = row.get("offset")
                                row["offset"] = _remap_offset(row.get("offset"), roff)
                                bucket_dst.append(row)
                    except Exception:
                        continue

        return {
            "sections_processed": processed,
            "static_strings": static_all,
            "stack_strings": stack_all,
            "tight_strings": tight_all,
            "decoded_strings": decoded_all,
        }

    @staticmethod
    def _normalize_floss_json(raw: dict[str, Any]) -> dict[str, Any]:
        """Parse verified `floss 3.2.0` JSON schema from `ENGINE_OUTPUTS.md` §4."""
        strings_obj = raw.get("strings") or {}

        def _norm_list(key: str, source_tag: str) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            for item in strings_obj.get(key) or []:
                if not isinstance(item, dict):
                    continue
                off = item.get("offset", item.get("address", item.get("function")))
                off_str = hex(off) if isinstance(off, int) else (str(off) if off is not None else None)
                out.append(
                    {
                        "string": str(item.get("string") or ""),
                        "encoding": str(item.get("encoding") or ""),
                        "offset": off_str,
                        "source": source_tag,
                    }
                )
            return out

        static_strings = _norm_list("static_strings", "static") + _norm_list("language_strings", "language")
        stack_strings = _norm_list("stack_strings", "stack")
        tight_strings = _norm_list("tight_strings", "tight")
        decoded_strings = _norm_list("decoded_strings", "decoded")

        scores_raw = ((raw.get("analysis") or {}).get("functions") or {}).get("decoding_function_scores") or {}
        scores: list[dict[str, Any]] = []
        for addr_str, meta in scores_raw.items():
            if not isinstance(meta, dict):
                continue
            try:
                addr_hex = hex(int(addr_str, 10))
            except ValueError:
                addr_hex = str(addr_str)
            scores.append(
                {
                    "address": addr_hex,
                    "score": round(float(meta.get("score", 0.0)), 4),
                    "xrefs_to": int(meta.get("xrefs_to", 0)),
                }
            )
        scores.sort(key=lambda x: x["score"], reverse=True)

        return {
            "static_strings": static_strings,
            "stack_strings": stack_strings,
            "tight_strings": tight_strings,
            "decoded_strings": decoded_strings,
            "decoding_function_scores": scores,
        }
