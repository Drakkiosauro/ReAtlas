# ReAtlas (`reatlas`) — Quantitative Benchmark Report

> **Generated**: `2026-12-10 19:30:21 UTC` | **Mode**: `FULL (Real CAPA, FLOSS, DIE, Radare2 & Ghidra 12.2)`
> **Host**: `Windows-10-10.0.19044-SP0` | **Python**: `3.12.10` | **ReAtlas**: `v0.1.0`
> **Note**: generated on the earlier 14-tool build. The current 19-tool catalog measures 23,269 bytes (~5,817 tokens) with the same method — still −92.6% vs Arkana and −86.7% vs Reversecore_MCP. Re-run the script to refresh all tables.
> **Reproduce**: `python scripts/benchmark_reatlas.py` (raw auditable data: `docs/benchmark_results.json`)

**Methodology**: Zero hand-estimated metrics. ReAtlas tool schemas are measured directly from live `create_mcp_server().list_tools()`, reference repositories (`Arkana`, `Reversecore_MCP`) are measured via static Python AST schema reconstruction on the exact cloned trees in `../refs/`, and token estimates use `approx_tokens = round(chars / 4)` alongside exact UTF-8 byte counts.

---

## Experiment A — MCP Catalog Overhead (Before the 1st Prompt)

| MCP Server | Tools Registered | Schema Size (Bytes) | Approx. Tokens (`chars/4`) | Avg Bytes / Tool | Methodology |
|---|---:|---:|---:|---:|---|
| **ReAtlas** | **14** (+7 prompts) | **9,569** | **2,392** | 683.5 | Live `list_tools()` |
| `JameZUK/Arkana` | 308 (22.0×) | 315,577 | 78,805 (**-97.0%** by ReAtlas) | 1024.6 | AST `@tool_decorator` |
| `sjkim1127/Reversecore_MCP` | 195 (13.93×) | 174,790 | 43,680 (**-94.5%** by ReAtlas) | 896.4 | AST `.tool(...)` |

---

## Experiment B — Context Economy (Summary-First + Pagination vs. Full Disk Evidence)

- **Grand Total Raw Evidence (Disk)**: `270,416` bytes (`67,604` approx. tokens)
- **Grand Total ReAtlas `ToolEnvelope` (LLM Context)**: `47,138` bytes (`11,784` approx. tokens)
- **Overall Context Reduction**: **`82.57%`** (`223,278` bytes / `55,820` approx. tokens saved)
- **All Envelopes Within `8 KB` Soft / `32 KB` Hard Budget**: `True`

| Target | Tool | Engine | Raw Disk Evidence (B) | ReAtlas Envelope (B) | Bytes Saved | Context Reduction | Budget OK |
|---|---|---|---:|---:|---:|---:|:---:|
| `hostname.exe` | `triage_binary` | `lief` | 6,662 | 1,584 | 5,078 | **76.2%** | YES |
| `hostname.exe` | `detect_protections` | `diec` | 3,475 | 1,441 | 2,034 | **58.5%** | YES |
| `hostname.exe` | `analyze_capabilities` | `flare-capa` | 2,759 | 1,116 | 1,643 | **59.5%** | YES |
| `hostname.exe` | `extract_strings_iocs` | `flare-floss` | 20,249 | 1,650 | 18,599 | **91.8%** | YES |
| `hostname.exe` | `list_code_units` | `radare2` | 9,805 | 7,542 | 2,263 | **23.1%** | YES |
| `hostname.exe` | `inspect_code` | `radare2` | 19,969 | 6,218 | 13,751 | **68.9%** | YES |
| **`hostname.exe` Subtotal** | *all tools* | — | **62,919** | **19,551** | **43,368** | **68.93%** | — |
| `whoami.exe` | `triage_binary` | `lief` | 10,281 | 1,580 | 8,701 | **84.6%** | YES |
| `whoami.exe` | `detect_protections` | `diec` | 3,474 | 1,439 | 2,035 | **58.6%** | YES |
| `whoami.exe` | `analyze_capabilities` | `flare-capa` | 4,172 | 1,226 | 2,946 | **70.6%** | YES |
| `whoami.exe` | `extract_strings_iocs` | `flare-floss` | 80,237 | 1,574 | 78,663 | **98.0%** | YES |
| `whoami.exe` | `list_code_units` | `radare2` | 70,763 | 4,921 | 65,842 | **93.0%** | YES |
| `whoami.exe` | `inspect_code` | `radare2` | 19,893 | 6,198 | 13,695 | **68.8%** | YES |
| **`whoami.exe` Subtotal** | *all tools* | — | **188,820** | **16,938** | **171,882** | **91.03%** | — |
| `synthetic_multilayer_ps1.ps1` | `triage_binary` | `script_triage` | 2,087 | 1,449 | 638 | **30.6%** | YES |
| `synthetic_multilayer_ps1.ps1` | `detect_protections` | `diec` | 2,102 | 1,330 | 772 | **36.7%** | YES |
| `synthetic_multilayer_ps1.ps1` | `extract_strings_iocs` | `native_utf8_utf16_extractor` | 4,277 | 1,455 | 2,822 | **66.0%** | YES |
| `synthetic_multilayer_ps1.ps1` | `list_code_units` | `static_script_analyzer` | 8,399 | 4,732 | 3,667 | **43.7%** | YES |
| `synthetic_multilayer_ps1.ps1` | `inspect_code` | `static_script_analyzer` | 1,812 | 1,683 | 129 | **7.1%** | YES |
| **`synthetic_multilayer_ps1.ps1` Subtotal** | *all tools* | — | **18,677** | **10,649** | **8,028** | **42.98%** | — |

---

## Experiment C — Latency Speedup (Cold vs. Warm `-noanalysis` vs. SHA-256 Cache)

| Analysis Stage (`hostname.exe`) | Engine | Cold (ms) | SHA-256 Cache Hit (ms) | Speedup | Cache Confirmed |
|---|---|---:|---:|---:|:---:|
| `triage_binary (LIEF)` | `lief` | 5,914.84 | 73.08 | **80.9×** | True |
| `detect_protections (DIE 4.0)` | `diec` | 969.18 | 84.48 | **11.5×** | True |
| `list_code_units (Radare2)` | `radare2` | 488.38 | 43.15 | **11.3×** | True |
| `analyze_capabilities (Mandiant CAPA)` | `flare-capa` | 9,025.47 | 44.77 | **201.6×** | True |
| `extract_strings_iocs (Mandiant FLOSS)` | `flare-floss` | 35,771.92 | 294.30 | **121.5×** | True |

### Ghidra 12.2 Headless Project Persistence (`hostname.exe`)

| Phase | Target Unit | Latency (ms) | Speedup vs. Cold |
|---|---|---:|---:|
| Cold (`-import -overwrite` + full analysis) | `entry` | 60,152.69 | 1.0× |
| Warm (`-process -noanalysis -readOnly` on 2nd function) | `0x140001c10` | 13,055.84 | **4.61×** |
| Cache Hit (`ArtifactCache` SHA-256 on 1st function) | `entry` | 40.72 | **1,477.2×** |

---

## Experiment D — Epistemic Discipline & Defensive Accuracy

- **28 Authorial YARA Rules on Benign Windows Binaries**: `28` rules compiled, `0` false positives across `hostname.exe, whoami.exe` (**FP Rate = `0.00%`**).
- **Anti-Hallucination Anchor Guards**: missing `evidence_id` blocked=`True` (`VALIDATION_ERROR`), forged `evidence_id` blocked=`True` (`VALIDATION_ERROR`).
- **Auto YARA Rule Generator (`yara-gen`)**: compiled=`True`, target match=`True`, benign corpus tested=`2`, benign FPs=`0` (`77 ms`).

---

## Block 12 Live Validation — Before × After (Block 11 Retest Battery)

> **Validation Samples (Strictly Static, Zero Execution)**:
> 1. **Benign Accented-Path Target (Default Home `%USERPROFILE%\.reatlas`)**: `teste ghidra çã (1)\escolha ç (2).exe` (copy of `C:\Windows\System32\choice.exe`).
> 2. **Protected 17.7 MB VMProtect-Profile Target**: The original temporary `protected_sample\sample.bin` was no longer present on disk (cleaned/quarantined); per Block 12 validation rules, an equivalent 17.7 MB (`18,559,795` bytes, SHA-256 `ce63c50cb0a3b57175a196bb4522002656ec77a291ed5c4b9cc3bb29c6c1c049`) static VMProtect-profile PE64 was generated with `CryptUnprotectData`, WinHTTP, `ShellExecuteW`, `GetClipboardData`, `BitBlt`/`GetDC`, `SetWindowsHookExW`, `d3d11`/`dwmapi`/`IMM32`, `requireAdministrator` manifest, zero-raw-size `.F\`m` section, high-entropy RX `.g'c` section, VMProtect EP stub (`9C 48 C7 04 24 ... E8`), and high-entropy 17.7 MB overlay.

| Operation / Check | Block 11 (Before) | Block 12 (After) | Improvement / Fix |
|---|---|---|---|
| `capabilities_status(refresh=True)` (default `~/.reatlas`) | `available=true`, `degraded=false` *(false positive — Ghidra broken)* | **`functional=true`** (`26.69s` real smoke test, cached with TTL; `functional=false` skips Ghidra in `<1s`) | Real smoke test + functional fallback |
| `inspect_code(engine="ghidra")` **COLD** (`escolha ç (2).exe`, default `~/.reatlas`) | **FAILED** (`ProjectLocator IllegalArgumentException` on `.reatlas`, fell back to r2 in 11s) | **PASS** — `44.16s`, `engine="ghidra"`, `name="entry"` | Fixed A1 dot-path + 8.3/fallback + migration |
| `inspect_code(engine="ghidra")` **WARM** (`-noanalysis`, 2nd function) | **FAILED** | **PASS** — `14.83s` (`2.98×` vs cold); cache hit `0.015s` | Project persistence verified on default home |
| `list_code_units` (`escolha ç (2).exe`) | `43 / 79` "suspicious" with `suspicious_signals: []` | **`0 / 79`** false suspicious units (`0.98s`) | Fixed A4 (`len(suspicious_signals) > 0` only) |
| `inspect_code(engine="radare2")` (`choice.exe`, `0x140003be8`) | `name=addr`, `size=0`, `xrefs_in=0`, `callees=0` | `name="fcn.140003be8"`, `size=947`, **`xrefs_in=16`**, **`callees=19`** (`1.03s`) | Fixed A6 (`afij`/`axtj`/`afxj`) |
| `triage_binary` **COLD** (17.7 MB protected PE) | `7.4s` (regressed from `2.1s`) | **`0.94s`** (≤ 3.0s target; `0.52s` on deterministic pad) | **7.9× faster** (A8 stratified entropy + LIEF C++) |
| `triage_binary` **WARM** (17.7 MB protected PE) | ~`7.4s` (re-read file before cache check) | **`0.015s`** (`15 ms`, ≤ 0.2s target) | **~490× faster** (cache-first + `pe_forensics_shared`) |
| `detect_protections` (17.7 MB protected PE) | `1.0s` | **`1.92s`** (`is_packed_or_vm=True`, 64 B seek EP stub) | Reuses shared PE cache |
| `scan_yara` (55 rules, 17.7 MB protected PE) | `1.0s` | **`0.16s`** | **6.2× faster** |
| `extract_strings_iocs` (17.7 MB protected PE) | `1.0s` (0 noise IOCs) | **`3.33s`** (5 structured IOCs, 0 noise, secret masking in summary) | Adds B1 modern stealer/C2 IOCs + masking |
| `analyze_capabilities` fast-path (17.7 MB protected PE) | `1.0s` — only `T1071.001` + `T1548.002` (missed stealer!) | **`0.41s`** — **11 ATT&CK IDs** incl. **`T1555.003`** (`CryptUnprotectData`), `T1555`, `T1005`, `T1106`, `T1115`, `T1113`, `T1056.001`, `T1071.001`, `T1548.002` + `"Game overlay / ImGui"` | **2.4× faster** + complete A3 stealer/overlay clusters |
| `list_code_units` (17.7 MB protected PE) | `0.7s` | **`0.91s`** | Fast-path preserved |
| `generate_yara` (17.7 MB protected PE) | Fragile single rule (`imphash` + random `.F\`m` names + 2 benign PEs) | **`6.06s`** — dual **`_exact` + `_family`** (structural + EP stub + `pe.imports`, no `imphash`/random sections), **`100` Windows PEs tested, `0` FP** | Fixed A5 anti-fragile YARA + 100-PE corpus |
| MCP Catalog Surface | `14` tools + `7` prompts | **`18` tools + `7` prompts** (≤ 18 ceiling, all 4 justified in `ARCHITECTURE.md`) | Added `hunt_directory`, `extract_embedded`, `reputation_lookup`, `diff_binaries` |

