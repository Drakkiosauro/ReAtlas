# ReAtlas (`reatlas`) — Arquitetura e Contrato Técnico

> **Status: APROVADO (Dia 1 — 2026-12-08)**
> **Documento vivo e contrato anti-alucinação do projeto.**
> Toda implementação dos Dias 2 a 7 deve seguir estritamente os caminhos, nomes de módulos/classes, schemas Pydantic, lista fechada de tools MCP, MCP Prompts nativos e políticas de degradação definidos neste documento. Alterações estruturais exigem atualização prévia deste arquivo.

---

## 1. Visão Geral e Princípios de Design

O **ReAtlas (`reatlas`)** é um **MCP Server + CLI Unificado de Engenharia Reversa e Triagem Forense/Malware** em Python 3.12, projetado para análise defensiva e estruturada de artefatos binários (`.exe`, `.dll`, `.elf`, `.apk`/`.dex`, assemblies `.NET`, scripts ofuscados e extensões/pacotes `.vsix`/`.zip`/`.whl`/`.crx`).

Diferente de servidores inchados (200–300+ tools que estouram o prompt inicial da IA) ou wrappers frágeis de um único motor, o ReAtlas combina os padrões mais sólidos destilados dos projetos de referência (`Arkana`, `Reversecore_MCP`, `agentic-malware-analysis`, `REA` e `Zword`):

1. **Superfície Enxuta e Fechada (19 Tools MCP)** — Catálogo fechado de 19 tools (14 originais + 4 justificadas no Bloco 12 + `code_workbench` no Bloco 13) contra explosão de catálogo no prompt; paridade 1:1 com a CLI `reatlas`.
2. **Summary-First + Paginação por `evidence_id`** — Toda análise pesada persiste o resultado completo em disco no Caso e devolve um resumo enxuto (limite macio de `8.000` chars / teto rígido de `32 KB`), lista de `facets` disponíveis, `evidence_id` estável e `next_call` explícito.
3. **Caderno de Investigação Persistente (Anti-Perda)** — Estado externalizado em disco (`~/.reatlas/cases/<case_id>/` ou `REATLAS_HOME`), imune à compactação de contexto ou reinício do servidor, com cache por `SHA-256` e escritas atômicas.
4. **Disciplina Epistêmica (Anti-Alucinação)** — Separação obrigatória entre `observation` (fato direto de bytes/ferramenta), `inference` (hipótese analítica ancorada em evidência) e `unknown` (lacunas/caminhos indiretos/código virtualizado), com invariante explícito de **"ausência na página ≠ prova de ausência no binário"**.
5. **Degradação Elegante por Capacidade** — Descoberta automática de motores Python e externos na inicialização com **fallback chains** determinísticas: se Ghidra, JADX, ILSpy, Radare2 ou DIE faltarem, o sistema continua útil e declara exatamente o modo degradado em `limitations`.
6. **Análise Estática Segura por Padrão** — O ReAtlas **nunca executa** o artefato sob análise na configuração padrão. Scripts ofuscados passam apenas por decodificação estática passiva e limitada contra bombs de descompressão; binários com VM/packer são caracterizados estaticamente com orientação segura para triagem em sandbox isolada. A única exceção é a emulação de **uma** função dentro do Unicorn (`code_workbench(action="emulate")`), que vem desligada e só o operador liga com `REATLAS_ENABLE_EMULATION=1` (§8).

```mermaid
flowchart TD
    Client["Cliente MCP (Claude / Cursor / Codex / Antigravity) ou Terminal (CLI)"]
    subgraph Layer1["Camada de Interface"]
        MCP["mcp_server/ (18 Tools MCP + 7 MCP Prompts Nativos - SDK v2/v1)"]
        CLI["cli/ (Typer + Rich - Paridade 1:1)"]
    end
    subgraph Layer2["Orquestração, Estado e Guias"]
        Playbooks["playbooks/ (7 Playbooks Faseados)"]
        State["state/ (CaseStore, EvidenceStore, Notebook, Cache SHA-256)"]
        Cap["core/capabilities.py (CapabilityRegistry + Fallbacks)"]
    end
    subgraph Layer3["Analisadores de Domínio (analyzers/)"]
        A1["triage & protections"]
        A2["yara & capa & floss/iocs"]
        A3["native_code (disasm/decomp)"]
        A4["apk & dotnet & script & archive"]
    end
    subgraph Layer4["Adaptadores Isolados (adapters/) + Bibliotecas Python"]
        E1["DIE (diec) | YARA | LIEF | pefile"]
        E2["Mandiant capa | Mandiant FLOSS"]
        E3["Ghidra 12.2 (JDK 25) | Radare2 | Capstone"]
        E4["JADX | ILSpy (ilspycmd) | dnfile"]
    end

    Client --> MCP
    Client --> CLI
    MCP --> Playbooks
    MCP --> State
    MCP --> Cap
    CLI --> State
    CLI --> Cap
    MCP --> Layer3
    CLI --> Layer3
    Layer3 --> State
    Layer3 --> Layer4
```

---

## 2. Estrutura Oficial de Pastas

### 2.1 Workspace Raiz (`reatlas-workspace/`)

```text
reatlas-workspace/
├── reatlas/                  # Projeto oficial (código autoral limpo)
├── refs/                     # Repositórios de referência (somente leitura/estudo)
└── tools/                    # Motores portáteis e rulepacks externos (Windows x64)
    ├── die/                  # Detect It Easy 4.0.0 (diec.exe)
    ├── radare2/              # Radare2 6.2.6 (radare2.exe, rabin2.exe)
    ├── ghidra/               # Ghidra 12.2 (support/analyzeHeadless.bat)
    ├── jdk25/                # Temurin OpenJDK 25.0.5.1 LTS (exclusivo para Ghidra 12.2)
    ├── capa-rules/           # Mandiant capa-rules (1.059 regras YAML oficiais)
    └── capa-sigs/            # Mandiant capa FLIRT signatures (3 arquivos .sig oficiais)
```

### 2.2 Projeto Oficial (`reatlas-workspace/reatlas/`)

```text
reatlas/
├── ARCHITECTURE.md                   # Contrato arquitetural fixo (APROVADO)
├── docs/                             # Documentação técnica de preparação e referência interna
│   ├── ENGINE_OUTPUTS.md             # Formatos reais (JSON/CLI) e pegadinhas Windows dos motores
│   ├── sample_report.html            # Amostra visual real do relatório HTML5 Dark Mode 100% offline (`hostname.exe`)
│   ├── sample_diff.html              # Amostra visual real do diff HTML5 Dark Mode 100% offline (`HOSTNAME.EXE` vs `whoami.exe`)
│   ├── benchmark_results.json        # Dados brutos auditáveis do benchmark quantitativo real (Experimentos A–D)
│   ├── BENCHMARK.md                  # Relatório Markdown reproduzível com economia de tokens e speedup Cold/Warm/Cache
│   └── benchmark_report.html         # Relatório visual HTML5 Dark Mode 100% offline com gráficos SVG inline
├── scripts/                          # Scripts operacionais e benchmarks reproduzíveis
│   └── benchmark_reatlas.py          # Suíte reproduzível de benchmark (Experimentos A–D + modo `--fast` para CI)
├── skills/                           # Pacote oficial no padrão Agent Skills da comunidade
│   └── reatlas/
│       └── SKILL.md                  # Skill oficial instalável via `reatlas install-skill` (Antigravity/Claude/Cursor/Codex)
├── pyproject.toml                    # Metadados uv/hatchling, deps e scripts `reatlas`, `reatlas-mcp`
├── .venv/                            # Ambiente virtual Python 3.12 gerenciado por uv
├── reatlas/                          # Pacote Python principal
│   ├── __init__.py                   # Versão (__version__) e exports públicos
│   ├── __main__.py                   # Suporte a `python -m reatlas`
│   ├── core/                         # Contratos, configuração, capacidades e utilitários seguros
│   │   ├── __init__.py
│   │   ├── config.py                 # ReAtlasConfig (paths, limites, timeouts, env vars Block 12)
│   │   ├── defender.py               # Consulta read-only ao Windows Defender (Get-MpThreatDetection/Get-MpThreat)
│   │   ├── synthetic_pe.py           # Construtor determinístico de PE32+ mínimo para smoke tests e regressão
│   │   ├── schemas.py                # Schemas Pydantic fixos: Case (+lineage), TargetArtifact (+mtime/runtime/dump), Evidence, Finding, PaginatedResult, ToolEnvelope
│   │   ├── capabilities.py           # CapabilityRegistry: detecção de motores/versões, smoke test real (`functional`) com TTL cache e fallback chains
│   │   ├── pagination.py             # Motor de fatiamento, filtro ReDoS-safe, soft/hard budget e next_call
│   │   ├── runner.py                 # SafeSubprocessRunner (timeout, env isolado, sem shell=True, cap de stdout)
│   │   └── security.py               # Validação de caminhos, limites de tamanho/descompressão, SHA-256
│   ├── adapters/                     # Wrappers finos de subprocess/IPC (sem lógica de negócio)
│   │   ├── __init__.py
│   │   ├── base.py                   # BaseAdapter (probe, version, is_available, run)
│   │   ├── die_adapter.py            # Detect It Easy (`diec -j -d -u`)
│   │   ├── radare2_adapter.py        # Radare2 (`r2pipe` + `radare2`/`rabin2` CLI, modos `aaa` e leve `aa`)
│   │   ├── ghidra_adapter.py         # Ghidra Headless (`analyzeHeadless.bat`, JAVA_HOME=jdk25, staging ASCII + 8.3 `GetShortPathNameW`, cache por SHA-256 + `-noanalysis`)
│   │   ├── jadx_adapter.py           # JADX CLI (`jadx.bat` para exportação seletiva e listagem de classes)
│   │   ├── ilspy_adapter.py          # ILSpy CLI (`ilspycmd.cmd` para listagem de tipos e decompilação C#)
│   │   └── ghidra_scripts/           # Scripts Java nativos (`GhidraScript`) para estabilidade máxima no Ghidra 12.2 + JDK 25
│   │       ├── ReAtlasListFunctions.java  # Exporta JSON de funções, xrefs e relevância (evita colisão com `FunctionID/ListFunctions.java` embutido no Ghidra 12.2)
│   │       └── DecompileTarget.java       # Decompila função/endereço específico sob demanda em JSON
│   ├── analyzers/                    # Lógica de domínio + orquestração de fallback chains
│   │   ├── __init__.py
│   │   ├── triage.py                 # TriageAnalyzer (LIEF -> pefile -> struct; entropia Shannon, overlay, mitigações, Timestamp UTC, RT_MANIFEST/UAC, VS_VERSION_INFO, Authenticode, TLS Callbacks, PDB, Rich Header, Imphash, Recursos)
│   │   ├── protections.py            # ProtectionAnalyzer (DIE `-d -u` + Capstone 64B Entry-Point VM Stub + TLS Callbacks + entropia + anomalias W^X + YARA packers)
│   │   ├── yara_scanner.py           # YaraAnalyzer (55 regras autorais 0% FP compiladas por namespace/categoria + cache)
│   │   ├── capa_analyzer.py          # CapaAnalyzer (flare-capa + capa-rules -> fast-path adaptativo >16MB/VM com `force=False` + YARA/imports/manifest/TLS)
│   │   ├── strings_iocs.py           # StringsIocAnalyzer (FLOSS -> bypass adaptativo >16MB/VM + extrator nativo anti-ruído por entropia de bloco + classificador estrito de IOCs)
│   │   ├── native_code.py            # NativeCodeAnalyzer (Ghidra -> Radare2 -> fast-path >16MB/VM LIEF entry+TLS+exports / Capstone sob demanda)
│   │   ├── apk_analyzer.py           # ApkAnalyzer (JADX -> fallback zipfile/AXML/DEX parser puro Python)
│   │   ├── dotnet_analyzer.py        # DotNetAnalyzer (ilspycmd -> fallback dnfile/dncil)
│   │   ├── script_analyzer.py        # ScriptAnalyzer (análise estática passiva de PS1/JS/VBS/BAT/PY ofuscados)
│   │   ├── archive_analyzer.py       # ArchiveAnalyzer (inspeção 100% em memória de .vsix/.zip/.whl/.crx: Zip Slip, Zip Bomb, manifestos, scripts e Prompt Injection)
│   │   ├── yara_generator.py         # YaraRuleGenerator (síntese dupla `_exact` + `_family` anti-fragilidade, validação contra 100 PEs benignos + `REATLAS_BENIGN_DIR`)
│   │   ├── binary_diff.py            # BinaryDiffAnalyzer (deltas estruturais/comportamentais, recursos, imphash, hashes normalizados de funções + MD/HTML)
│   │   ├── directory_hunter.py       # DirectoryHunter (`hunt_directory`: varredura defensiva de pastas, score 0-100, agrupamento imphash/YARA)
│   │   ├── extractor.py              # EmbeddedExtractor (`extract_embedded`: extração estática UPX/PyInstaller/ASAR/AutoIt/.NET/NSIS/carving + Zip Slip & anti-bomb)
│   │   ├── reputation.py             # ReputationLookupAnalyzer (`reputation_lookup`: local-first Defender/Authenticode + opt-in hash-only MB/VT)
│   │   ├── program_model.py          # (Bloco 13) Modelo de programa (funções/xrefs/imports/strings/seções) r2 → Capstone+LIEF, BFS de caminhos
│   │   ├── workbench.py              # (Bloco 13) CodeWorkbench (`code_workbench`): navegação, bytes, anotações e exports r2/Ghidra/x64dbg/JSON
│   │   ├── emulator.py               # (Bloco 13, E1) emulação opt-in de UMA função no Unicorn (desligada; REATLAS_ENABLE_EMULATION=1)
│   │   ├── library_id.py             # (Bloco 13) Reconhecimento de biblioteca: FLIRT (capa-sigs), RTTI MSVC, Go pclntab, Rust, fingerprints kb/libraries.yaml
│   │   ├── readability.py            # (Bloco 13) Classificador offline de legibilidade de strings (kb/readability.json)
│   │   ├── dump_ingest.py            # (Bloco 13) Ingestão estática de minidump / pasta pe-sieve / PE dumpado (nunca gera dumps)
│   │   ├── protection_map.py         # (Bloco 13) `protection_state` por função: intact / mutated / virtualized / unknown
│   │   └── winapi_kb.py              # (Bloco 13) Consulta à base embutida kb/winapi.yaml e anotação de chamadas
│   ├── state/                        # Sistema Anti-Perda (Caderno de Investigação persistente)
│   │   ├── __init__.py
│   │   ├── case_store.py             # CaseStore (CRUD de casos, atomic JSON, auto-rebind SHA-256, `TARGET_VANISHED`, `attach_child`)
│   │   ├── evidence_store.py         # EvidenceStore (persistência em disco por evidence_id por Caso e standalone, facetas e consulta)
│   │   ├── jobs.py                   # BackgroundJobManager (jobs persistentes em `<case_dir>/jobs/` + cancelamento com kill de árvore)
│   │   ├── stix_export.py            # Exportador determinístico STIX 2.1 (`case_manage(action="export", export_format="stix")`)
│   │   ├── notebook.py               # InvestigationNotebook (Findings, notas, hipóteses, renderização Markdown/JSON/HTML)
│   │   ├── html_report.py            # Renderizador HTML5 Dark Mode 100% offline, anti-XSS, árvore pai->filhos e seção "O que fazer agora"
│   │   ├── cache.py                  # ArtifactCache (cache content-addressed por SHA-256 + cache compartilhado `pe_forensics_shared`)
│   │   ├── annotations.py            # (Bloco 13) AnnotationStore: `<case_dir>/annotations.json` (nomes, comentários, tags, bookmarks, histórico)
│   │   ├── attack_agg.py             # (Bloco 13) Agregação ATT&CK de evidências + findings (`from_evidence` / `from_finding`)
│   │   ├── knowledge_graph.py        # (Bloco 13) Grafo do caso `<case_dir>/graph.json` (nós/arestas com evidence_ids)
│   │   ├── leads.py                  # (Bloco 13) Motor determinístico de pistas `<case_dir>/leads.json` (21 regras)
│   │   └── kb_index.py               # (Bloco 13) KB local entre casos `~/.reatlas/kb/` (TLSH, ssdeep, imphash, Rich, hashes de função, anotações, YARA)
│   ├── playbooks/                    # Skills/Playbooks faseados por arquétipo de alvo
│   │   ├── __init__.py
│   │   ├── registry.py               # PlaybookRegistry (roteamento automático por triagem/DIE + leitura por fase)
│   │   ├── native_pe_elf.md          # Playbook: binário nativo PE/ELF não-empacotado
│   │   ├── packed_or_vm_protected.md # Playbook: executável empacotado ou protegido por VM (UPX/VMProtect/Themida)
│   │   ├── dotnet_assembly.md        # Playbook: assembly .NET / C# (com ou sem ofuscação CLR)
│   │   ├── android_apk.md            # Playbook: pacote Android APK / DEX
│   │   ├── obfuscated_script.md      # Playbook: scripts ofuscados (PS1/JS/VBS/BAT/PY)
│   │   ├── archive_or_extension.md   # Playbook: extensões e pacotes (.vsix, .zip, .whl, .crx, .jar)
│   │   └── malware_triage_rapid.md   # Playbook: triagem rápida SOC/IR em 5 passos (até YARA Anti-FP + HTML)
│   ├── mcp_server/                   # Camada MCP
│   │   ├── __init__.py
│   │   ├── server.py                 # Bootstrap MCPServer (SDK v2) com fallback FastMCP (SDK v1), stdio/HTTP
│   │   ├── middleware.py             # Budget enforcement (8KB soft / 32KB hard), tratamento de erro estruturado
│   │   ├── prompts.py                # Registro dos 7 MCP Prompts nativos espelhando `playbooks/*.md`
│   │   ├── tool_schemas.py           # Schemas Pydantic estritos (`extra="forbid"`) e aliases tolerantes com `normalized_fields` para as 4 novas tools
│   │   └── tools.py                  # Registro fechado das 19 tools MCP (delega para analyzers + state)
│   ├── cli/                          # Camada CLI (Typer + Rich)
│   │   ├── __init__.py
│   │   ├── app.py                    # App Typer principal com paridade 1:1 às 19 tools MCP (`wb`, `case leads|graph|similar`, `kb stats|rebuild|export`) (`hunt`, `extract`, `reputation`, `diff`, `case attach-child/cancel-job`, etc.)
│   │   ├── install_mcp.py            # Gerador/mesclador plug-and-play de configuração MCP com backup `.bak` (`claude|cursor|vscode|antigravity|generic`)
│   │   ├── install_skill.py          # Instalador seguro do pacote oficial `skills/reatlas/SKILL.md` (`antigravity|claude|cursor|agents|custom`)
│   │   ├── setup_tools.py            # `reatlas setup-tools`: baixa e organiza todos os motores externos em `tools/` (SHA-256, allowlist HTTPS, anti Zip Slip)
│   │   ├── ui_server.py              # Dashboard Web Local Read-Only (`reatlas ui`, stdlib `ThreadingHTTPServer`, `127.0.0.1`, Dark Mode offline, CSP + Anti-XSS)
│   │   └── renderers.py              # Renderização Rich (tabelas, painéis, modo `--json` para automação)
│   ├── kb/                           # (Bloco 13) Bases embutidas e versionadas (nunca baixadas em runtime)
│   │   ├── readability.json          # Vocabulário EN/PT, n-gramas e dicionário de APIs/DLLs (gerado por scripts/build_readability_kb.py)
│   │   ├── libraries.yaml            # Assinaturas de bibliotecas (ImGui, nlohmann, libcurl, OpenSSL/BoringSSL, zlib, mbedTLS, cpr, Boost, spdlog, Lua, MinHook)
│   │   └── winapi.yaml               # 355 APIs (112 curadas) com categoria, ATT&CK/MBC, parâmetros e "o que observar" (scripts/build_winapi_kb.py)
│   └── rules/                        # 55 Regras YARA autorais embutidas (curadas, categorizadas e 0,00% FP)
│       ├── index.yar                 # Índice mestre (55 regras)
│       ├── packers/                  # Assinaturas de packers/protetores/VMs (16 regras)
│       ├── crypto/                   # Constantes criptográficas (AES, ChaCha20, RC4, Blowfish, SHA-256, MD5/TEA, CRC32, PEM) (8 regras)
│       ├── anti_analysis/            # Anti-debug, anti-VM/anti-sandbox, unhooking ntdll, AMSI/ETW (10 regras)
│       ├── capabilities/             # Injeção, reflective DLL, hollowing, stealers, BYOVD/IOCTL, named pipes, persistência (12 regras)
│       └── scripts/                  # Padrões de ofuscação em PS1/JS/VBS/HTA/BAT/LOLBins/PY (9 regras)
└── tests/                            # Suíte pytest (unit, contratos de schema, stdio E2E, lifecycle, degradação, fixtures benignas)
    ├── conftest.py
    ├── fixtures/                     # Amostras sintéticas benignas (PE/ELF/.NET/APK/script sintéticos)
    ├── test_schemas.py
    ├── test_capabilities.py
    ├── test_state_notebook.py
    ├── test_analyzers.py
    ├── test_block4_code_and_platforms.py
    ├── test_mcp_contracts.py
    ├── test_mcp_stdio_e2e.py
    ├── test_investigation_lifecycle.py
    ├── test_install_mcp.py
    ├── test_html_report.py
    ├── test_yara_gen_and_diff.py
    ├── test_archive_and_skills.py
    ├── test_benchmark.py
    ├── test_ui_server.py
    └── test_block11_realworld_fixes.py
```

---

## 3. Schemas de Dados Fixos (`reatlas/core/schemas.py`)

Todos os contratos são modelos **Pydantic v2** (`extra="forbid"` nos modelos persistidos) com serialização JSON determinística.

### 3.1 `TargetArtifact` e `Case`

```python
class TargetKind(str, Enum):
    NATIVE_PE = "native_pe"
    NATIVE_ELF = "native_elf"
    NATIVE_MACHO = "native_macho"
    DOTNET = "dotnet"
    ANDROID_APK = "android_apk"
    SCRIPT = "script"
    ARCHIVE = "archive"
    UNKNOWN = "unknown"

class TargetArtifact(BaseModel):
    path: str                                # Caminho absoluto canônico do artefato (auto-rebind por SHA-256 se movido)
    filename: str
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    target_kind: TargetKind = TargetKind.UNKNOWN
    arch: str | None = None                  # ex.: "x86_64", "x86", "arm64", "msil", "dalvik"
    is_packed_or_vm: bool = False
    detected_protector: str | None = None    # ex.: "UPX 4.2", "VMProtect (heuristic: entry-point VM stub...)"
    previous_paths: list[dict[str, Any]] = Field(default_factory=list)

class CasePhase(str, Enum):
    INTAKE = "intake"
    TRIAGE = "triage"
    DETECTION = "detection"
    DEEP_ANALYSIS = "deep_analysis"
    REPORTING = "reporting"
    CLOSED = "closed"

class Case(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    case_id: str                             # ex.: "case_20261208_a1b2c3d4"
    name: str
    created_at: datetime
    updated_at: datetime
    phase: CasePhase = CasePhase.INTAKE
    recommended_playbook: str | None = None  # ex.: "native_pe_elf", "packed_or_vm_protected"
    target: TargetArtifact
    evidence_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    notes: list[dict[str, Any]] = Field(default_factory=list)  # {id, created_at, phase, text}
    open_questions: list[str] = Field(default_factory=list)
    degraded_engines: list[str] = Field(default_factory=list)  # motores indisponíveis/degradados no caso
```

### 3.2 `Evidence` (Evidência Retida e Navegável)

```python
class CompletenessStatus(str, Enum):
    COMPLETE = "complete"                    # Análise concluída dentro do escopo declarado
    PARTIAL = "partial"                      # Limite de tempo/tamanho ou código incompleto/virtualizado
    TRUNCATED = "truncated"                  # Fonte excedeu teto rígido e foi truncada na coleta
    DEGRADED = "degraded"                    # Executada via motor de fallback por ausência do motor primário

class Provenance(BaseModel):
    tool_name: str                           # Nome da tool MCP/CLI produtora
    engine: str                              # ex.: "diec", "ghidra", "radare2", "lief", "flare-capa"
    engine_version: str | None = None
    fallback_used: bool = False
    fallback_reason: str | None = None
    duration_ms: int = 0

class FacetDescriptor(BaseModel):
    name: str                                # ex.: "strings", "iocs", "functions", "pseudocode", "matches"
    item_kind: Literal["list", "text_lines", "object"]
    total_items: int

class Evidence(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    evidence_id: str                         # ex.: "ev_triage_9f3a12c8"
    case_id: str
    target_sha256: str
    created_at: datetime
    completeness: CompletenessStatus
    provenance: Provenance
    summary: dict[str, Any]                  # Visão compacta sempre retornada na 1ª chamada
    facets: dict[str, Any]                   # Dados completos por faceta (persistidos em disco; não enviados inline por padrão)
    facet_index: list[FacetDescriptor]       # Índice leve das facetas e contagens
    limitations: list[str] = Field(default_factory=list)  # Restrições explícitas (ex.: "binário virtualizado por VMProtect")
```

### 3.3 `Finding` (Registro Epistêmico no Caderno de Investigação)

```python
class EpistemicKind(str, Enum):
    OBSERVATION = "observation"              # Fato diretamente observado em bytes/saída de motor
    INFERENCE = "inference"                  # Hipótese analítica derivada de observações
    UNKNOWN = "unknown"                      # Lacuna explícita / item não resolvido

class FindingSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class FindingStatus(str, Enum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    SUPERSEDED = "superseded"

class Finding(BaseModel):
    finding_id: str                          # ex.: "fnd_001"
    case_id: str
    created_at: datetime
    updated_at: datetime
    epistemic_kind: EpistemicKind
    category: str                            # ex.: "packer", "persistence", "network_ioc", "crypto", "anti_analysis", "capability"
    title: str
    detail: str
    severity: FindingSeverity = FindingSeverity.INFO
    confidence: float = Field(ge=0.0, le=1.0)
    status: FindingStatus = FindingStatus.OPEN
    evidence_ids: list[str] = Field(default_factory=list)  # OBRIGATÓRIO (>=1) quando epistemic_kind != UNKNOWN
    locations: list[str] = Field(default_factory=list)     # ex.: ["0x140001a20", "com.example.Main.onCreate", ".vmp0"]
    mitre_attack: list[str] = Field(default_factory=list)  # ex.: ["T1027.002", "T1547.001"]
    superseded_by: str | None = None
```

> **Invariante de Validação Pydantic**: Se `epistemic_kind in {OBSERVATION, INFERENCE}` e `len(evidence_ids) == 0`, o `Finding` é rejeitado com erro `VALIDATION_ERROR`, obrigando a IA a ancorar toda afirmação em uma evidência real coletada pelo ReAtlas.

### 3.4 `PaginatedResult` e `ToolEnvelope`

```python
class NextCallHint(BaseModel):
    tool: str = "inspect_evidence"
    arguments: dict[str, Any]                # Argumentos exatos para a próxima página

class PaginatedResult(BaseModel):
    evidence_id: str
    facet: str
    offset: int
    limit: int
    returned_items: int
    total_items: int
    filtered_items: int                      # Total após filter_query (igual a total_items sem filtro)
    has_more: bool
    next_offset: int | None = None
    next_call: NextCallHint | None = None
    items: list[Any]
    note: str | None = None                  # Aviso de "no proof of absence" quando vazio/parcial

class ToolError(BaseModel):
    code: str                                # FILE_NOT_FOUND, ENGINE_UNAVAILABLE, VALIDATION_ERROR, TIMEOUT, PATH_DENIED
    message: str
    retryable: bool = False
    recovery_hint: str | None = None

class ToolEnvelope(BaseModel):
    ok: bool
    tool: str
    case_id: str | None = None
    evidence_id: str | None = None
    completeness: CompletenessStatus | None = None
    summary: dict[str, Any] | None = None
    page: PaginatedResult | None = None
    facets_available: list[FacetDescriptor] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    next_call: NextCallHint | None = None
    error: ToolError | None = None
```

---

## 4. Lista Fechada das 19 Tools MCP Unificadas

A superfície MCP é **estritamente fechada em 19 tools** (14 originais + 4 do Bloco 12 + `code_workbench` do Bloco 13, teto do Bloco 13 = 20; justificativas na §4.1). Todas retornam `ToolEnvelope` (em `structuredContent` e JSON compacto no bloco de texto) respeitando o orçamento de contexto (`soft_limit_chars=8000`, `hard_limit_bytes=32768`) e mantêm paridade 1:1 com a CLI `reatlas`.

| # | Tool MCP | Categoria | Entradas Principais | Motor Primário → Fallback Chain | Facetas Persistidas (`evidence_id`) |
|---|---|---|---|---|---|
| 1 | `capabilities_status` | Ambiente | `refresh: bool = False` | `CapabilityRegistry` + smoke test funcional real (`functional: true\|false\|"unknown"`, cache TTL) | *(retorno leve direto com estado funcional real)* |
| 2 | `case_manage` | Caso / Estado | `action: "open"\|"create"\|"rebind"\|"attach_child"\|"list"\|"summary"\|"cancel_job"\|"export"\|"leads"\|"graph"\|"similar"` (Bloco 13: `sub_action`, `node`, `node_b`, `lead_id`), `target_path?`, `case_id?`, `name?`, `relation?`, `job_id?`, `export_format: "json"\|"markdown"\|"html"\|"stix"?` | `CaseStore` + `BackgroundJobManager` + `stix_export` (auto-rebind SHA-256, linhagem pai→filhos, STIX 2.1) | *(metadados de caso, jobs em background, árvore de filhos ou export)* |
| 3 | `get_playbook` | Orquestração | `target_type`, `case_id?`, `phase?` | `PlaybookRegistry` (7 playbooks Markdown versionados) | *(guia faseado e critérios de saída)* |
| 4 | `triage_binary` | Triagem Forense | `target_path?`, `case_id?`, `detail: "summary"\|"full" = "summary"` | `LIEF` → `pefile` → `struct` + detector de linguagem/empacotador (`Go`/`Rust`/`PyInstaller`/`Nuitka`/`Electron`/`AutoIt`/`.NET bundle`/`NSIS`/`Inno`) + detecção/realinhamento de PE memory dump + cache `pe_forensics_shared` | `headers`, `sections`, `imports`, `exports`, `mitigations`, `overlay`, `hashes` (+`imphash`), `pe_forensics?`, `runtime_profile?`, `memory_dump?` |
| 5 | `detect_protections` | Packers / VMs | `target_path?`, `case_id?`, `deep: bool = True` | `DIE (diec -j -d -u)` + `Capstone 64B EP Stub` (via `seek`) + `pe_forensics_shared` + `YARA packers` | `die_detections`, `entropy_map`, `section_anomalies`, `vm_heuristics`, `recommendations` |
| 6 | `scan_yara` | Assinaturas | `target_path?`, `case_id?`, `category` (inclui `"kb"`: regras geradas em casos anteriores), `custom_rule_path?` | `yara-python` sobre **bytes** (`core/yara_io.py`, imune a caminhos Unicode) (55 regras autorais `rules/` com 0% FP, KB ou custom) | `matches`, `categories`, `scan_diagnostics` |
| 7 | `analyze_capabilities` | Comportamento | `target_path?`, `case_id?`, `rules_path?`, `timeout_sec: int = 120`, `force: bool = False` | `flare-capa` (background job em `force=True` para >16 MB/VM) + complemento de clusters stealer/overlay (`T1555.003`, `T1555`/`T1005`, `T1106`, `T1115`, `T1113`, `T1056.001`, `"Game overlay / ImGui"`) → fast-path `<1s` | `capabilities`, `attck_techniques`, `mbc_behaviors`, `rule_matches` |
| 8 | `extract_strings_iocs` | Strings & IOCs | `target_path?`, `case_id?`, `use_floss: bool = True`, `min_length: int = 4`, `timeout_sec: int = 120` | `flare-floss` (`<=16 MB` não-VM) / FLOSS por seção (`>16 MB` não protegido) → extrator nativo anti-ruído + IOCs modernos de stealer/C2 com validação estrita (Base58/Bech32/EIP-55) e mascaramento de segredos no `summary` | `iocs` (completos), `decoded_strings`, `stack_strings`, `static_strings` (só legíveis), `low_confidence_strings` (ruído/tokens aleatórios), `interesting_strings` |
| 9 | `list_code_units` | Mapa de Código | `target_path?`, `case_id?`, `filter_query?`, `sort_by`, `offset`, `limit` | Nativo: `Radare2` (`aflj`+`agCj`) → `Ghidra` → fast-path `LIEF`; APK/DOTNET/Script/Archive. `suspicious_units` lista **somente** unidades com `len(suspicious_signals) > 0` | `units`, `suspicious_units`, `entry_points`, `library_units`, `user_code_units`, `library_recognition`, `virtualized_units?`, `mutated_units?`, `security_alerts?` (Bloco 13: `protection_state` por unidade em dumps) |
| 10 | `inspect_code` | Disasm / Decomp | `target_path?`, `case_id?`, `unit_id`, `mode`, `engine`, `offset`, `limit` | Nativo: `Ghidra` (pula se `functional=false`, dot-free projects dir) → `Radare2` (`afij`/`axtj`/`afxj` preservando nome/tamanho/xrefs/callees) → `Capstone`; APK/DOTNET/Script/Archive | `pseudocode_lines`, `disasm_lines`, `xrefs_in`, `xrefs_out`, `callees`, `strings_referenced` |
| 11 | `analyze_apk` | Android / DEX | `target_path?`, `case_id?`, `include_resources: bool = False` | `JADX` → fallback `zipfile` + parser AXML/DEX puro Python | `manifest`, `permissions`, `components`, `native_libs`, `certificates`, `classes`, `suspicious_apis` |
| 12 | `analyze_dotnet` | .NET / CLR | `target_path?`, `case_id?`, `extract_resources: bool = False` | `ilspycmd` + `dnfile` → fallback `dnfile`/`dncil` puro Python | `clr_metadata`, `references`, `types`, `methods`, `resources`, `obfuscator_signals` |
| 13 | `inspect_evidence` | Anti-Estouro | `evidence_id` (ou `"list"`), `case_id?`, `facet?`, `offset`, `limit`, `filter_query?`, `regex` | `EvidenceStore` (casos + standalone) + motor `pagination.py` (ReDoS-safe) | *(retorna `PaginatedResult` da faceta selecionada)* |
| 14 | `notebook_record` | Caderno / Relatório | `case_id`, `action: "add_finding"\|"update_finding"\|"list_findings"\|"add_note"\|"add_question"\|"render_report"\|"generate_yara"`, `finding?`, `note?`, `report_format` | `InvestigationNotebook` + `html_report.py` (`O que fazer agora` + árvore pai→filhos) + `YaraRuleGenerator` (`_exact` + `_family`, corpus ≥100 PEs benignos) | *(estado atualizado, relatório MD/JSON/HTML ou regra YARA dupla)* |
| 15 | `hunt_directory` | Varredura de Pasta | `root_path`, `recursive=True`, `max_files=2000`, `max_file_mb=200`, `include_globs?`, `exclude_globs?`, `rules="builtin"\|"kb"\|"all"\|"case:<id>"\|"<path.yar>"`, `case_id?`, `include_recycle_bin=False`, `offset`, `limit` | `DirectoryHunter` (YARA compilada 1x + LIEF/pefile/Capstone rápido sem DIE + score 0-100; ignora symlinks/junctions/`$Recycle.Bin`; tolera arquivos que somem) | `ranked`, `matches`, `errors`, `skipped`, `by_imphash`, `by_family` |
| 16 | `extract_embedded` | Extração Estática | `target_path?`, `case_id?`, `extractors?` (Bloco 13: `minidump`\|`pe_sieve`\|`pe_dump`\|`dump`), `source_path?` (alias `dump_path`/`dump_dir`), `max_items=64`, `max_total_mb=128`, `attach_children=True`, `offset`, `limit` | `EmbeddedExtractor` + `dump_ingest.py` (minidump via `minidump`, pasta pe-sieve tolerante, PE dumpado realinhado + delta de IAT → filhos `unpacked_dump`) (estático: UPX `upx -d` em cópia, PyInstaller CArchive/PYZ + `pycdc` opcional, Electron ASAR, AutoIt, .NET/Costura.Fody, NSIS/Inno `7z` opcional, carving PE/ZIP/7z/CAB; read-only + `attach_child` + Zip Slip/anti-bomb) | `extracted_items` |
| 17 | `reputation_lookup` | Reputação por Hash | `case_id?`, `target_path?`, `sha256?`, `online=True`, `refresh=False` | `ReputationLookupAnalyzer`: local-first (`Get-MpThreatDetection`/`Get-MpThreat` + `Get-AuthenticodeSignature` read-only) + opt-in hash-only (`REATLAS_MB_API_KEY`, `REATLAS_VT_API_KEY`); cache TTL + `suggested_observation` | `sources`, `families`, `tags` |
| 18 | `diff_binaries` | Comparação de Variantes | `target_a`, `target_b` (aceita `case:<id>`), `skip_capa=False`, `use_floss=False`, `output_format`, `output_path?`, `mode="full"\|"unpack_delta"` | `BinaryDiffAnalyzer` (imphash, seções/entropia, imports, recursos, strings/IOCs, protetor, YARA, hashes normalizados de funções não protegidas + `similarity_score`) | `added`, `removed`, `changed`, `function_hash_matches`, `sections_delta`, `imports_delta`, `strings_iocs_delta`, `code_units_delta`; em `unpack_delta`: `revealed_functions`, `revealed_strings`, `revealed_iocs`, `revealed_imports`, `revealed_sections` |
| 19 | `code_workbench` | Bancada de RE (Bloco 13) | `action`, `case_id?`, `target_path?`, `target?`, `source?`, `pattern?`, `address?`, `offset?`, `size?`, `depth≤4`, `direction`, `name?`, `text?`, `tags?`, `format?`, `filter?`, `in_loop`, `force`, `page_offset`, `limit` | `ProgramModel` (radare2 `aaa`/`aa` em 1 sessão: `aflj`,`axlj`,`izj`,`iij`,`iEj`,`iSj`,`iej`,`ij`, cache por SHA-256) → Capstone + LIEF (varredura linear, só PE); `AnnotationStore`; KB `winapi.yaml` | `results`, `paths`, `edges`, `nodes`, `hexdump`, `resolution` (ações: `xrefs_to`, `xrefs_from`, `callgraph`, `call_path`, `find_bytes`, `find_instructions`, `read_bytes`, `resolve`, `string_refs`, `rename`, `comment`, `bookmark`, `tag`, `list_annotations`, `export_annotations`) |

### 4.1 Justificativa Arquitetural das 4 Novas Tools do Bloco 12 (Regra 3 — Teto ≤ 18)

Cada tool adicionada no Bloco 12 possui unidade de entrada, ciclo de vida e contrato de saída fundamentalmente distintos das 14 tools originais:

1. **`hunt_directory`**: opera sobre um **diretório heterogêneo** (centenas/milhares de arquivos, sem abrir Caso para cada arquivo) com agrupamento cross-file (`by_imphash`, `by_family`), tolerância a arquivos desaparecidos por antivírus e ranking 0–100. Encaixá-la como parâmetro de `scan_yara` ou `triage_binary` quebraria o invariante de que essas tools operam sobre um único `Case`/`TargetArtifact`.
2. **`extract_embedded`**: realiza **produção controlada de novos artefatos em disco** (em `<case_dir>/extracted/`, somente leitura, com proteção Zip Slip/anti-bomb) e cria linhagem pai→filhos via `attach_child` usando múltiplos extratores estáticos heterogêneos (UPX, PyInstaller, ASAR, AutoIt, Costura.Fody, NSIS/Inno, carving). Não cabe em `triage_binary` (que é estritamente de leitura/metadados) nem em `analyze_dotnet`/`list_code_units` (escopo restrito a um único formato).
3. **`reputation_lookup`**: é a única tool com **telemetria de reputação local (Defender/Catálogo OS) e acesso opcional opt-in por hash a serviços externos** (MalwareBazaar/VirusTotal via chaves de ambiente), com cache TTL independente por `SHA-256` e política estrita de privacidade (zero upload de arquivo/caminho/usuário). Misturá-la em `triage_binary` violaria a garantia de que a triagem estrutural é 100% offline/determinística.
4. **`diff_binaries`**: opera sobre um **par de artefatos (`target_a`, `target_b`)** produzindo `similarity_score` ponderado, comparação de hashes normalizados de funções e facetas `added`/`removed`/`changed`. Nenhuma das 14 tools originais aceita dois alvos simultaneamente; promovê-la da CLI existente (`reatlas diff`) ao MCP permite responder diretamente "esta é uma nova variante da mesma família?" sem hacks de parâmetros em `triage_binary` ou `case_manage`.

5. **`code_workbench`** (Bloco 13, tool nº 19): `inspect_code` devolve **uma** unidade isolada (pseudocódigo/disasm de uma função). Navegar exige **consultas relacionais A→B** (quem chama X, caminho entry→API, subgrafo de chamadas), **buscas por padrão** sobre o binário inteiro (bytes com curingas, mnemônicos), **tradução de endereços** (VA↔offset↔seção↔função) e **estado de anotação mutável** (renomear, comentar, tags, export para r2/Ghidra/x64dbg). A unidade de entrada (endereço/símbolo/import/padrão), o ciclo de vida (modelo de programa cacheado por SHA-256 e reaproveitado entre chamadas) e o contrato de saída (arestas/caminhos/resultados de busca) não cabem como parâmetro de `inspect_code` (cuja saída é uma listagem linear paginada) nem de `list_code_units` (inventário). Anotações e grafo ficaram como `action` desta tool e de `case_manage` para não criar tools adicionais.

> **Regra de identidade do caso (Bloco 13, A4)**: `case_id` + `target_path` do **mesmo SHA-256** usa o caminho só naquela chamada (registrado em `case.target.alternate_paths`); o caminho canônico e o nome original nunca são reescritos. Rebind só com `action="rebind"` ou quando o original sumiu.

> **Regra de Resolução de `case_id` / `target_path`**: As tools #4 a #12 e #16 aceitam `case_id` ou `target_path` e verificam existência do alvo (`TARGET_VANISHED` com dica de quarentena/Defender + `rebind` quando o arquivo some após abertura do caso).

### 4.2 Sinais Concretos de `suspicious_units` (`list_code_units`, A4)

A faceta `suspicious_units` e o contador `suspicious_units_count` incluem **exclusivamente** unidades com `len(suspicious_signals) > 0`:
- `calls_sensitive_api:<api>` — funções internas (nunca stubs `sym.imp.*`) cujo grafo de chamadas (`agCj` / Ghidra callees) invoca APIs de clusters sensíveis (injeção, DPAPI/credenciais, hooks/keylogging, rede C2, execução de processos, anti-debug).
- `xor_loop_detected` — presença de loop de decodificação XOR sobre buffer/constante.
- `high_entropy_constants` — referência a constantes/blocos de entropia elevada típicos de tabelas criptográficas ou payloads embutidos.
- `pre_entry_tls_callback` — callback registrado em `IMAGE_DIRECTORY_ENTRY_TLS` (execução antes do Entry Point).
- `ioc_reference` — função referenciando IOCs estruturados retidos no caso.

#### `protection_state` por função (Bloco 13, C3 — `analyzers/protection_map.py`)

Calculado em `list_code_units` quando o alvo é dump (`is_memory_dump`), filho `unpacked_dump` ou alvo protegido analisado com `force` (heurísticas Capstone estáticas, sem emulação):
- **seção de protetor**: seção executável com nome fora do conjunto padrão de compiladores e entropia ≥ 7,0, nome com prefixo conhecido (`.vmp`, `.themida`, `.winlice`, `.enigma`, `.boot`…), ou qualquer seção executável com entropia ≥ 7,6.
- **`virtualized`**: nas 6 primeiras instruções, (a) `jmp` direto para seção de protetor (thunk) ou (b) stub de entrada de VM `push imm32` (ou `pushfq`) seguido de `call`/`jmp` para seção de protetor — o mesmo padrão que `detect_protections` usa no entry point.
- **`mutated`**: função dentro de seção de protetor, ou ≥ 30 % das primeiras 64 instruções (mínimo 12) são idiomas de ofuscação (`xchg`/`mov` reg,reg iguais, `lea r,[r]`, pares `push r`/`pop r`, `pushf`/`popf`, `cmc`/`clc`/`stc`, `bswap`, `jmp` para a próxima instrução, pares `not`).
- **`intact`**: nenhum dos casos acima com ≥ 1 instrução decodificada. **`unknown`**: bytes ausentes no arquivo (raw 0) ou falha do Capstone.
- `summary.protection_map.sentence`: "N funções legíveis, M virtualizadas, K mutadas…"; facetas `virtualized_units` e `mutated_units`.

### 4.3 Motor Determinístico de Pistas (`leads`, Bloco 13, D2)

`state/leads.py` reavalia regras puras (sem LLM) a cada evidência salva (listener do `EvidenceStore`) e grava `<case_dir>/leads.json`. Cada pista tem `lead_id` estável (`sha1(regra|chave)`), `title`, `why`, `evidence_ids`, `suggested_call` pronta, `estimated_cost`, `priority` 0–100 e `status` (`open|explored|dismissed`). Uma evidência que casa com o `match` da pista a marca `explored`; pistas cuja condição deixou de valer viram `explored` com `condition_resolved`. Toda tool devolve `summary.lead_hints = {new_leads_count, open_leads_count, top[3]}`.

| Regra | Dispara quando | `suggested_call` |
|---|---|---|
| R01–R04 | Falta triagem / proteções / strings / capacidades | `triage_binary`, `detect_protections`, `extract_strings_iocs`, `analyze_capabilities` |
| R05 | Alvo protegido sem filho `unpacked_dump` | `get_playbook(packed_or_vm_protected)` (seção "Como gerar o dump na VM") |
| R06 | Import sensível (DPAPI, injeção, hooks, WinHTTP/WinINet, serviços…) sem `xrefs_to` | `code_workbench(xrefs_to)` |
| R07 | IOC (URL, webhook, caminho de credencial…) sem `string_refs` | `code_workbench(string_refs)` |
| R08 | Função do autor com `calls_sensitive_api` sem nome | `inspect_code(mode="both")` |
| R09 | `xor_loop_detected` | `code_workbench(read_bytes)` |
| R10 | Callback TLS não inspecionado | `inspect_code(disasm)` |
| R11 / R12 | Overlay / `RT_RCDATA` ≥ 4 KB com entropia alta | `extract_embedded` |
| R13 | Técnica ATT&CK em evidência sem finding | `notebook_record(add_finding)` |
| R14 | Manifesto `requireAdministrator` não registrado | `notebook_record(add_finding)` |
| R15 / R16 | Filho não triado / dump sem `unpack_delta` | `triage_binary` / `diff_binaries(mode="unpack_delta")` |
| R17 | Caso semelhante no KB local | `diff_binaries` |
| R18 | Mapa de código sem callgraph do entry | `code_workbench(callgraph, depth=2)` |
| R19 | Nomes herdados (`inference`) não revisados | `code_workbench(list_annotations, filter="inference")` |
| R20 | APIs/bibliotecas de rede sem `string_refs("http")` | `code_workbench(string_refs)` |
| R21 | YARA de severidade alta fora do caderno | `inspect_evidence(matches)` |

`case_manage(action="summary")` traz `coverage` (% de funções do autor inspecionadas e anotadas, imports sensíveis explorados/pendentes, pistas abertas) — a "fronteira de exploração".

### 4.4 Grafo do Caso e KB Local entre Casos (Bloco 13, D1/D3)

- **Grafo** (`<case_dir>/graph.json`): nós `artifact`, `function`, `string`, `import`, `ioc`, `section`, `finding`, `annotation`, `child_case`, `library`; arestas `calls`, `references_string`, `imports`, `contains`, `derived_from`, `annotated_as`, `supports_finding`, cada uma com `evidence_ids`. Alimentado incrementalmente (idempotente) por `triage_binary`, `extract_strings_iocs`, `list_code_units` e cada consulta do `code_workbench`; `case_manage(action="graph", sub_action="stats|neighbors|path")`.
- **KB local** (`~/.reatlas/kb/index.json` + `kb/yara/`): por caso, SHA-256, imphash, fingerprint Rich (SHA-1 das entradas decodificadas), TLSH (`py-tlsh` nativo se instalado; senão porta puro-Python `core/tlsh_py.py`, verificada dígito a dígito contra o nativo), ssdeep (`ppdeep`), hashes normalizados de função (mesmo algoritmo do `diff_binaries`), IOCs, famílias, nomes do analista por hash de função e regras YARA geradas. `triage_binary` devolve `similar_cases` (top 5); `list_code_units` propaga nomes de funções com hash idêntico (≥ 48 bytes, único no binário) como **`inference`** com `source_case_id` e `confidence=0.7` — nunca sobrescreve nome do analista. CLI: `reatlas kb stats|rebuild|export`.

---

## 5. Detecção Automática de Capacidades e Degradação Elegante

O módulo `reatlas/core/capabilities.py` (`CapabilityRegistry`) descobre automaticamente todos os motores na ordem de precedência:

1. **Variáveis de ambiente explícitas**:
   - Motores: `REATLAS_DIEC_PATH`, `REATLAS_R2_PATH`, `REATLAS_GHIDRA_HOME`, `REATLAS_GHIDRA_JAVA_HOME`, `REATLAS_GHIDRA_PROJECTS_DIR` (precedência máxima para projetos do Ghidra sem componente `.`), `REATLAS_JADX_PATH`, `REATLAS_ILSPY_PATH`, `REATLAS_CAPA_RULES_DIR`, `REATLAS_CAPA_SIGS_DIR`.
   - Qualidade, Corpus & Reputação (Bloco 12): `REATLAS_BENIGN_DIR` (corpus benigno anti-FP para `generate_yara`; padrão: 100 PEs amostrados de `System32` + `SysWOW64`), `REATLAS_HEALTH_CACHE_TTL_SEC` (TTL do smoke test funcional e cache de reputação), `REATLAS_MB_API_KEY` (MalwareBazaar opt-in, hash-only), `REATLAS_VT_API_KEY` (VirusTotal opt-in, hash-only).
2. **Descoberta automática na pasta `tools/` do workspace** (`../tools/die/diec.exe`, `../tools/radare2/.../radare2.exe`, `../tools/ghidra/.../analyzeHeadless.bat`, `../tools/jdk25/...`, `../tools/capa-rules`, `../tools/capa-sigs`).
3. **`PATH` do sistema** (`shutil.which` considerando `.exe`, `.bat`, `.cmd` no Windows) e diretórios padrão (`~/.dotnet/tools`, `C:\tools\jadx\bin`).

### Matriz de Degradação Elegante

| Capacidade | Motor Primário | Fallback Nível 1 | Fallback Nível 2 | Comportamento se tudo faltar |
|---|---|---|---|---|
| Triagem de cabeçalhos/seções | `LIEF` (`1.0.0`) | `pefile` (`2024.8.26`) | Parser `struct` + entropia puro Python | Nunca quebra; `completeness="degraded"` |
| Detecção de packers/VMs | `diec` (`4.0.0`) | Heurísticas `LIEF`/`pefile` (entropia + $W \oplus X$ + nomes de seção + import obfuscation) + `YARA packers` | Entropia por blocos + magic bytes | Sempre classifica risco de empacotamento e sugere playbook |
| Regras YARA | `yara-python` (`4.5.4`) | — | Busca de assinaturas estáticas básicas | Retorna `ENGINE_UNAVAILABLE` com `recovery_hint` |
| Capacidades ATT&CK/MBC | `flare-capa` (`10.0.0`) + `capa-rules` | `YARA capabilities` + tabela de clusters de APIs suspeitas | Triagem de imports/strings | `completeness="degraded"`, `fallback_used=True` |
| Strings ofuscadas & IOCs | `flare-floss` (`3.2.0`) | Extrator rápido ASCII/UTF-16LE + regex IOCs | — | Mantém 100% da extração estática e de IOCs |
| Disassembly / Decompilação nativa | `Ghidra 12.2` Headless (pulado automaticamente sem gastar timeout se `functional=false`) | `Radare2` (`6.2.6`, `afij`/`axtj`/`afxj`/`pdfj`/`pdc` preservando nome/tamanho/xrefs/callees) | `Capstone` (`5.0.9`, disasm linear no offset/VA) | Reporta motivo exato e devolve bytes/seção |
| Varredura de pastas | `DirectoryHunter` (YARA 55 + regras do caso + LIEF/pefile/Capstone) | YARA + entropia + SHA-256 | — | Tolerante a arquivos que somem (AV) em `errors` |
| Extração estática de payloads | `UPX` (`upx -d`) / `PyInstaller` / `Electron ASAR` / `AutoIt` / `.NET Costura` / `7z` (NSIS/Inno) / Carving PE/ZIP/7z/CAB | Extratores puro Python (PyInstaller, ASAR, AutoIt, Costura, Carving) | Declara CLIs opcionais ausentes (`upx`, `7z`, `pycdc`) em `limitations` | Nunca executa nada extraído; proteção Zip Slip + read-only |
| Reputação por hash | Local Defender (`Get-MpThreatDetection`/`Get-MpThreat`) + Authenticode/OS Catalog + opt-in MB/VT por SHA-256 | Fontes locais somente (off-line por padrão) | Declara chaves ausentes em `limitations` | Nunca envia arquivo, caminho, usuário ou hostname |
| Android APK / DEX | `JADX` (`1.5.6`) | `zipfile` + parser AXML/DEX/strings puro Python | Triagem genérica ZIP | Sempre lista arquivos, libs `.so`, strings e permissões |
| Assemblies .NET / C# | `ilspycmd` (`11.2.0`) | `dnfile` (`0.18.0`) + `dncil` (`1.0.2`) | `LIEF`/`pefile` diretório CLR | Sempre lista tabelas CLR, tipos, métodos e recursos |
| Scripts ofuscados | `ScriptAnalyzer` (puro Python, passivo) | `extract_strings_iocs` + `scan_yara(category="scripts")` | — | Zero dependência externa; nunca executa o script |
| Navegação de código (`code_workbench`) | `radare2` (1 sessão `aaa`; `aa` > 16 MB) | `Capstone` + `LIEF` (varredura linear, PE) | — (Ghidra **não** está na cadeia: exigiria scripts Java de xrefs ainda não escritos) | Alvo protegido sem dump: recusa navegação e aponta para a Parte C (`force=true` ignora) |
| Reconhecimento de biblioteca | FLIRT (`python-flirt` + `tools/capa-sigs`, ATL/MFC só com marcadores) + RTTI MSVC + Go pclntab + Rust | Fingerprints `kb/libraries.yaml` | — | Declara em `limitations`; sem demangle de funções MSVC/Itanium completo |
| Dumps (minidump / pe-sieve / PE) | `minidump` (puro Python) / leitura de pasta / realinhador B6 | Varredura de `MZ` por página quando falta `MemoryInfoList` | — | Esquema do relatório pe-sieve não verificado offline: arquivos da pasta são a fonte |
| Similaridade (KB) | `py-tlsh` nativo | `core/tlsh_py.py` (≤ 8 MB) + `ppdeep` (≤ 8 MB) + imphash/Rich/hashes de função | — | Declara hash pulado por tamanho |

---

## 6. Sistema de Playbooks / Skills por Tipo de Alvo (Tool + MCP Prompts Nativos)

Os Playbooks vivem em `reatlas/playbooks/*.md` (fonte única de verdade) e são expostos de **duas formas complementares** no servidor MCP:

1. **Via Tool `get_playbook(target_type="auto", case_id=..., phase=...)`** — Permite roteamento automático pela IA após `triage_binary` + `detect_protections` e leitura filtrada por fase.
2. **Como MCP Prompts nativos (`reatlas/mcp_server/prompts.py`)** — Registrados diretamente no protocolo MCP (`prompts/list` e `prompts/get`) para que qualquer cliente MCP (Claude Code, Cursor, Codex, Antigravity) possa invocar o playbook diretamente como slash prompt (`/playbook_native_pe_elf`, `/playbook_packed_or_vm_protected`, `/playbook_dotnet_assembly`, `/playbook_android_apk`, `/playbook_obfuscated_script`, `/playbook_archive_or_extension`, `/playbook_malware_triage_rapid`), aceitando `target_path` e `case_id` opcionais como argumentos.

O `PlaybookRegistry` roteia automaticamente o alvo com base na triagem + `detect_protections`, fornecendo fases ordenadas, ferramentas obrigatórias por fase, critérios de saída e regras anti-alucinação.

| Playbook ID | Critério de Roteamento Automático | Fases Principais | Regras Anti-Alucinação / Limites |
|---|---|---|---|
| `native_pe_elf` | PE/ELF/Mach-O nativo, não-empacotado (`is_packed_or_vm=False`, entropia normal) | 1. Intake & Triagem (`triage_binary`) → 2. Proteções & YARA (`detect_protections`, `scan_yara`) → 3. Capacidades & IOCs (`analyze_capabilities`, `extract_strings_iocs`) → 4. Mapa de Funções & Decompilação Sob Demanda (`list_code_units`, `inspect_code` nos pontos quentes) → 5. Caderno & Relatório (`notebook_record`) | Decompilar apenas funções priorizadas (entry point, callers de APIs críticas, referências a IOCs); nunca despejar todas as funções de uma vez. |
| `packed_or_vm_protected` | `diec` detecta packer/VM (UPX, VMProtect, Themida/WinLicense, Enigma, ASPack) ou entropia $> 7.2$ + anomalias $W \oplus X$ / imports mínimos | 1. Triagem Estrutural (`triage_binary`) → 2. Caracterização Profunda do Protetor (`detect_protections(deep=True)`, `scan_yara(category="packers")`, `scan_yara(category="anti_analysis")`) → 3. Extração de Artefatos Remanescentes (`extract_strings_iocs`, overlay, recursos, certificados) → 4. Registro Explícito de Limitações Estáticas (`notebook_record` como `unknown`) + Plano de Triagem Comportamental em Sandbox Isolada | **Regra crítica**: NÃO desperdiçar contexto tentando decompilar stubs virtualizados ou interpretadores de bytecode VM; registrar `completeness="partial"` e separar claramente o que é stub do protetor vs. comportamento observável. |
| `dotnet_assembly` | PE com diretório CLR (`COM Descriptor`) detectado em `triage_binary` ou `diec` | 1. Triagem & Proteções .NET (`triage_binary`, `detect_protections` para ConfuserEx/Reactor/Dotfuscator) → 2. Estrutura CLR (`analyze_dotnet`) → 3. YARA, CAPA & IOCs (`scan_yara`, `analyze_capabilities`, `extract_strings_iocs`) → 4. Inspeção C# Sob Demanda (`list_code_units`, `inspect_code` via `ilspycmd` nas classes de entrada/rede/cripto) → 5. Relatório (`notebook_record`) | Se houver sinais de ofuscação de nomes/fluxo CLR, focar em referências P/Invoke, recursos embutidos, strings decodificadas e pontos de entrada (`Main`, `ctor`). |
| `android_apk` | Arquivo ZIP contendo `AndroidManifest.xml` e `classes*.dex` | 1. Triagem & Estrutura APK (`triage_binary`, `analyze_apk`) → 2. Permissões, Componentes Exportados & Libs Nativas `.so` → 3. YARA & Strings/IOCs (`scan_yara`, `extract_strings_iocs`) → 4. Código Java/Smali Sob Demanda (`list_code_units`, `inspect_code` via `jadx` a partir dos componentes do Manifest) → 5. Relatório (`notebook_record`) | Sempre iniciar a navegação de código pelos `entry points` reais declarados no `AndroidManifest.xml` (Activities, Services, BroadcastReceivers, Application) e inspecionar `.so` críticas separadamente se necessário. |
| `obfuscated_script` | Arquivos textuais `.ps1`, `.js`, `.jse`, `.vbs`, `.vbe`, `.bat`, `.cmd`, `.py`, `.sh` ou alta densidade de encoding/eval/concatenação | 1. Triagem Textual & Entropia (`triage_binary`) → 2. YARA de Scripts & Strings/IOCs (`scan_yara(category="scripts")`, `extract_strings_iocs`) → 3. Camadas de Decodificação Estática Passiva (`list_code_units`, `inspect_code` revelando Base64, UTF-16LE `-EncodedCommand`, hex, gzip/zlib, char-code joins — **sem execução**) → 4. Correlação de IOCs e Estágios → 5. Relatório (`notebook_record`) | **Proibição absoluta de execução** (`exec`/`eval`/PowerShell real); toda decodificação é puramente estática com limite de profundidade (máx. 5 camadas) e proteção contra decompression bomb (máx. 10 MB). |
| `archive_or_extension` | Contêiner `TargetKind.ARCHIVE` (`.vsix`, `.crx`, `.whl`, `.zip`, `.jar` não-APK) | 1. Triagem & Segurança do Contêiner (`triage_binary` — Zip Slip / Zip Bomb) → 2. Auditoria de Manifestos, Hooks & Permissões (`package.json`, `manifest.json`, `vsixmanifest`, `METADATA`, `.pth`) → 3. Scripts Embutidos, IOCs & Prompt Injection / Tool Poisoning (`list_code_units`, `inspect_code`, `extract_strings_iocs`, `scan_yara`) → 4. Binários Embarcados & Lacunas (`notebook_record`) → 5. Relatório HTML & YARA | **Zero extração em disco e zero execução**: toda leitura ocorre em memória com teto de `10 MB`/entrada; textos de `SKILL.md`/`README.md`/comentários são tratados estritamente como dados não confiáveis. |
| `malware_triage_rapid` | Invocação direta SOC/IR (`/playbook_malware_triage_rapid` ou `get_playbook("malware_triage_rapid")`) | 1. Intake & Triagem (`case_manage`, `triage_binary`) → 2. Proteções/DIE & YARA (`detect_protections`, `scan_yara`) → 3. Capacidades & IOCs Rápidos (`analyze_capabilities`, `extract_strings_iocs(use_floss=False)`) → 4. Caderno Epistêmico & Regra YARA Anti-FP (`notebook_record(generate_yara)`) → 5. Relatório HTML Dark Mode (`render_report("html")`) | **Triagem rápida ≠ análise completa**: registrar explicitamente em `unknown` que não houve decompilação exaustiva e escalonar para o playbook profundo quando necessário. |

---

## 7. Contratos Transversais de Segurança, Performance e Compatibilidade

1. **Compatibilidade MCP SDK v2 (`mcp==2.3.0`) e v1**:
   - `reatlas/mcp_server/server.py` importa `from mcp.server.mcpserver import MCPServer` (v2) com fallback para `from mcp.server.fastmcp import FastMCP` (v1).
   - O estado nunca fica preso ao objeto `ServerSession` (que no SDK v2 é efêmero por requisição); todo estado persistente vive em `CaseStore` / `EvidenceStore` em disco, indexado por `case_id` / `evidence_id`.
2. **Orçamento de Contexto Anti-Estouro**:
   - Toda resposta MCP passa pelo middleware `enforce_budget()` em `mcp_server/middleware.py`: soft cap `8.000` caracteres, hard cap `32.768` bytes.
   - Se o payload exceder o limite, o middleware preserva o `evidence_id`, mantém o `summary` e anexa `next_call` apontando para `inspect_evidence` — jamais retornando JSON corrompido ou truncado no meio da sintaxe.
3. **Execução Segura de Subprocessos (`core/runner.py`) e Persistência de Projeto Ghidra (`adapters/ghidra_adapter.py`)**:
   - Sempre `subprocess.run([...], shell=False, stdin=subprocess.DEVNULL, timeout=..., capture_output=True, encoding="utf-8", errors="replace")` (nunca mesclar `stderr` com `stdout`; `stdin=DEVNULL` evita travamentos de `pause` em scripts `.bat` no Windows).
   - Para **Ghidra 12.2**:
     - Injeta `JAVA_HOME=<tools/jdk25>` e prepende `<tools/jdk25>\bin` ao `PATH` apenas no ambiente do subprocesso filho, sem alterar variáveis do sistema do usuário, além de kill de árvore de processos (`taskkill /F /T`) em caso de timeout.
     - **Proteção Dot-Path (`ProjectLocator`), Staging ASCII & 8.3 no Windows/POSIX**: Detecta qualquer componente iniciado por `.` (ex.: `~/.reatlas`) em **todos** os caminhos passados ao Ghidra (`proj_dir`, `scripts_dir`, `out_json`, `-import`, `java_home`). Respeita `REATLAS_GHIDRA_PROJECTS_DIR` com precedência máxima; no Windows converte via `GetShortPathNameW` (8.3) se eliminar o ponto e, caso contrário, usa fallback sem ponto (`%LOCALAPPDATA%\ReAtlas\ghidra` no Windows; `$XDG_CACHE_HOME/reatlas/ghidra` ou `~/reatlas_ghidra` no POSIX). Projetos legados inválidos são limpos automaticamente com registro único em `limitations`.
     - **Persistência e Reuso por `SHA-256`**: Na primeira análise de um binário, o `GhidraAdapter` limpa qualquer estado parcial anterior e importa/analisa o artefato uma única vez no diretório dot-free de projetos, utilizando scripts Java nativos (`ReAtlasListFunctions.java`, `DecompileTarget.java`).
     - Nas chamadas subsequentes de `list_code_units` ou `inspect_code` para o mesmo `SHA-256`, o `GhidraAdapter` reutiliza o projeto existente com `-process <program_name> -noanalysis -readOnly -postScript DecompileTarget.java ...`, eliminando re-importação e re-análise completa.
   - Para `filter_query` com `regex=True`, valida comprimento máximo (`200` chars) e padrões com quantificadores aninhados (proteção contra ReDoS).
4. **CLI com Paridade Total (`reatlas`) + Utilitários Operacionais**:
   - Todas as 19 tools do servidor MCP possuem subcomandos 1:1 na CLI (`reatlas wb <action>` para `code_workbench`, `reatlas case leads|graph|similar`, `reatlas kb stats|rebuild|export`, `reatlas doctor`, `reatlas case open/create/rebind/attach-child/list/summary/cancel-job/export`, `reatlas triage`, `reatlas protections`, `reatlas yara`, `reatlas capa`, `reatlas strings`, `reatlas units`, `reatlas inspect`, `reatlas apk`, `reatlas dotnet`, `reatlas evidence`, `reatlas notebook`, `reatlas playbook`, `reatlas hunt`, `reatlas extract`, `reatlas reputation`, `reatlas diff`, `reatlas yara-gen`, `reatlas ui`, `reatlas serve --stdio`).
   - Utilitários operacionais de onboarding: `reatlas install-mcp --client claude|cursor|vscode|antigravity|generic [--dry-run|--apply|--output <path>] [--json]` e `reatlas install-skill --target antigravity|claude|cursor|agents|custom [--output <path>] [--dry-run|--apply] [--json]`, ambos operando em `--dry-run` por padrão e criando backup `.bak` + escrita atômica com `--apply`.
   - `reatlas setup-tools [--only a,b] [--skip a,b] [--dry-run] [--force] [--tools-dir <dir>] [--keep-downloads] [--yes] [--json]`: resolve a versão atual de cada motor (releases do GitHub, API Adoptium para o JDK 25, `capa-rules`/`capa-sigs` na tag igual ao `flare-capa` instalado), mostra o plano e instala exatamente nos caminhos que o `CapabilityRegistry` sonda (`tools/jdk25`, `tools/ghidra`, `tools/radare2`, `tools/die/diec.exe`, `tools/capa-rules`, `tools/capa-sigs`, `tools/jadx`, `tools/upx`, `tools/7zip`; `ilspycmd` via `dotnet tool install`). Segurança: só HTTPS, allowlist de host em cada redirect, token `GITHUB_TOKEN` opcional nunca repassado em redirect, SHA-256 do `digest` do GitHub / `checksum` da Adoptium / SHA-1 de blob git, rejeição de traversal/caminho absoluto/symlink, teto de tamanho, retry com retomada por `Range`, staging + rename atômico. Um componente com falha não interrompe os outros. JADX passa a usar `tools/jdk25` como `JAVA_HOME` quando o sistema não tem Java.
   - Comandos operacionais defensivos na CLI (zero-bloat no catálogo MCP): `reatlas yara-gen <case_id|file> [--name <rule>] [--output <rule.yar>] [--benign-dir <dir>] [--json]`, `reatlas diff <file_a> <file_b> [--format table|markdown|json|html] [--output <path>] [--skip-capa] [--json]` e `reatlas ui [--port 8765] [--no-open] [--case-id <id>]` (portal web local estritamente `127.0.0.1`, read-only `GET`/`HEAD`, stdlib `ThreadingHTTPServer`, CSP `default-src 'none'`, 100% offline e anti-XSS).
   - Flag global `--json` emite exatamente o mesmo `ToolEnvelope` JSON usado no MCP, facilitando testes automatizados e pipelines.

---

## 8. Decisões Arquiteturais Travadas (Dia 1)

| Decisão | Escolha Oficial | Justificativa |
|---|---|---|
| Gerenciador Python | `uv 0.13.13` + Python `3.12.10` em `reatlas/.venv` | Resolução em 1,5s, 89 pacotes unificados sem conflito (`flare-capa 10.0.0` + `flare-floss 3.2.0` + `lief 1.0.0` + `mcp 2.3.0`). |
| Java para Ghidra 12.2 | Temurin JDK `25.0.5.1 LTS` portátil em `tools/jdk25/` + scripts `.java` nativos (`GhidraScript`) + cache de projeto por `SHA-256` (`-noanalysis`) | Ghidra 12.2 exige `application.java.min=25` e abandonou Jython legado; `.java` nativo oferece estabilidade máxima sem bridge Python externa, e o reuso com `-noanalysis` evita re-análise cara a cada `inspect_code`. |
| Exposição de Playbooks | Dupla: Tool `get_playbook` + **7 MCP Prompts nativos** (`prompts/list`, `prompts/get`) + pacote oficial `skills/reatlas/SKILL.md` | Permite roteamento autônomo pela IA via tool, invocação direta via slash prompt e instalação comunitária via `reatlas install-skill`. |
| Regras CAPA | `mandiant/capa-rules` clonado em `tools/capa-rules/` (1.059 regras) | O wheel `flare-capa 10.0.0` não embute as regras YAML; o adapter passa `-r <capa-rules>` explicitamente. |
| Motor .NET | `ilspycmd 11.2.0.10050` (`.cmd` global) + `dnfile`/`dncil` | Cobertura completa de decompilação C# + metadados CLR sem precisar de Mono ou Docker no Windows. |
| Número de Tools MCP | **19 tools fechadas** (14 originais + 4 do Bloco 12 + `code_workbench` do Bloco 13; teto 20) | Mantém teto rigoroso contra explosão de contexto (Arkana: 308, Reversecore_MCP: 196); anotações, grafo, pistas e KB entraram como `action`s de tools existentes. |
| Execução do artefato | **Nunca** por padrão (análise 100 % estática). Dumps são produzidos pelo analista numa VM isolada; o ReAtlas só os lê. Única exceção: emulação opt-in de função (linha abaixo) | Segurança do host do analista. |
| Emulação de função (Bloco 13, E1) | **Implementada como opt-in, DESLIGADA por padrão**: `code_workbench(action="emulate")` só funciona com `REATLAS_ENABLE_EMULATION=1` no ambiente do servidor/CLI **e** o extra `[emu]` (`unicorn>=2.0`) instalado. Argumento de tool não liga a função; sem a flag a resposta é `FEATURE_DISABLED` | É a **única** exceção à regra "nunca executar": roda **uma** função PE x86/x64 dentro do Unicorn (CPU emulada, nada roda na CPU do host), imports viram stubs que só registram a chamada (alocadores devolvem ponteiro de um heap privado, o resto devolve 0), `syscall`/`sysenter`/`int` e acesso fora da memória mapeada param a emulação, com teto de instruções (padrão 50 mil, máx. 1 milhão), de tempo (padrão 5 s, máx. 30 s) e de imagem (256 MB). O resultado (retorno, chamadas de API, memória escrita, strings decodificadas, trace) vira evidência e deve ir ao caderno como `inference`. |
| TLSH | `py-tlsh` nativo opcional (`[tlsh]` extra; não há wheel win_amd64, exige compilador C++) + porta puro-Python verificada | Mantém o projeto instalável sem compilador e 100 % offline. |
