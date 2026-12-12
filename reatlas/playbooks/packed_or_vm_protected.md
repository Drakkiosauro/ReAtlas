# Playbook: Executável Empacotado ou Protegido por VM Comercial (`packed_or_vm_protected`)

> **MCP Prompt**: `/playbook_packed_or_vm_protected`
> **Escopo**: Binários protegidos por packers/compressores (`UPX`, `ASPack`, `PECompact`, `MPRESS`), empacotadores de runtime (`PyInstaller`, `NSIS`, SFX) ou **protetores comerciais com virtualização de código / VM** (`VMProtect`, `Themida`, `WinLicense`, `Enigma`).
> **Postura**: Caracterização estática defensiva honesta, delimitação epistêmica rigorosa e proteção do contexto da IA contra loops de interpretador VM. Nunca execute o binário no host do analista.

---

## Princípios Obrigatórios de Execução
1. **Não lute contra interpretadores de VM estaticamente**: Decompilar handlers de bytecode do VMProtect/Themida gera milhares de linhas irrelevantes, estoura o contexto e induz alucinação.
2. **Proteção ≠ Veredito Malicioso**: Softwares comerciais legítimos também usam VMProtect, Themida e UPX. Registre a proteção como **fator de opacidade/risco analítico**, nunca como prova isolada de malware.
3. **Cobertura Explícita (`partial`)**: Declare claramente o que é artefato do stub/protetor versus a lógica original ainda não observada.

---

## Fase 1 — Triagem Estrutural & Anomalias de Layout
- **Tools obrigatórias**:
  1. `case_manage(action="open", target_path="<arquivo>")`
  2. `triage_binary(case_id="<case_id>", detail="summary")`
- **O que observar**:
  - Nomes de seções características (`.vmp0`/`.vmp1`, `.themida`, `.winlice`, `.enigma1`, `UPX0`/`UPX1`, `.aspack`).
  - Anomalias estruturais: seções $W \oplus X$ (gravável + executável), `raw_size == 0` com `virtual_size > 0`, entry point fora de `.text`, tabela de imports mínima (`< 10` APIs ou apenas `LoadLibrary`/`GetProcAddress`/`VirtualProtect`).
  - Presença de `overlay`, recursos embutidos e assinatura digital (Authenticode).
- **Critério de saída**: Anomalias estruturais registradas como `observation` com `evidence_id` da triagem.

---

## Fase 2 — Caracterização Profunda do Protetor / VM
- **Tools obrigatórias**:
  1. `detect_protections(case_id="<case_id>", deep=True)`
  2. `scan_yara(case_id="<case_id>", category="packers")`
  3. `scan_yara(case_id="<case_id>", category="anti_analysis")`
- **Classificação obrigatória em um dos 3 perfis**:
  - **Perfil A — Packer de Compressão Padrão** (`UPX`, `ASPack`, `PECompact`, `MPRESS`): camada de compressão conhecida; código original reconstruível em ambiente controlado.
  - **Perfil B — Empacotador de Runtime / Container** (`PyInstaller`, `NSIS`, `AutoIt`, `InnoSetup`): o bootloader nativo é apenas invólucro; o payload de interesse reside no overlay ou recursos.
  - **Perfil C — Protetor Comercial / Virtualização de Código (VM)** (`VMProtect`, `Themida/WinLicense`, `Enigma`): bytecode proprietário, import wrapping, anti-debug e anti-VM combinados.
- **Critério de saída**: Perfil (A/B/C), identidade do protetor, mapa de entropia e opções observadas (anti-debug, anti-VM, import obfuscation) registrados como `observation` no Caderno.

---

## Fase 3 — Colheita de Evidências Estáticas Remanescentes, Extração & Reputação
- **Tools obrigatórias**:
  1. `extract_strings_iocs(case_id="<case_id>", use_floss=False)` *(evite Vivisect/FLOSS profundo em Perfil C para evitar timeouts inúteis; use `use_floss=True` apenas se Perfil A pequeno)*
  2. `scan_yara(case_id="<case_id>", category="crypto")`
  3. `analyze_capabilities(case_id="<case_id>")` *(no fast-path `<1s`, captura clusters de stealer/DPAPI/overlay/UAC mesmo em alvos protegidos; se usar `force=True`, executa em background sem travar a sessão)*
  4. `reputation_lookup(case_id="<case_id>")` *(consulta local-first ao histórico do Windows Defender + Authenticode/catálogo do sistema; consultas online por hash são estritamente opt-in via chaves de ambiente)*
  5. `extract_embedded(case_id="<case_id>")` *(para Perfil A/B ou payloads em overlay/`RT_RCDATA`: realiza extração estática segura — UPX em cópia, PyInstaller, Electron ASAR, AutoIt, .NET/Costura, NSIS/Inno ou carving — salvando somente leitura e vinculando automaticamente via `case_manage(action="attach_child")`)*
- **O que observar**:
  - Metadados sobreviventes: recursos de versão, certificados, strings de overlay, URLs/caminhos não ofuscados, imports preservados (`CryptUnprotectData`, WinHTTP, hooks), e quaisquer payloads filhos extraídos estaticamente.
  - Se o analista já produziu um **dump de memória desempacotado** fora do ReAtlas (em sandbox isolada), vincule-o ao caso pai com `case_manage(action="attach_child", case_id="<parent>", target_path="<dump>", relation="unpacked_dump")` e rode `triage_binary` no filho (que detecta `is_memory_dump=True`, realinha os headers numa cópia e roteia para `native_pe_elf`).
- **Critério de saída**: Todos os artefatos sobreviventes, reputação local e filhos vinculados registrados no Caderno com distinção explícita entre "artefato do protetor" e "artefato potencial do payload".

---

## Fase 4 — Delimitação Epistêmica & Plano de Triagem Comportamental Segura
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="add_finding", epistemic_kind="unknown", ...)` declarando exatamente o que está oculto (lógica de negócio/C2/cripto atrás da camada de packing/VM).
  2. `notebook_record(case_id="<case_id>", action="add_question", ...)` com as perguntas abertas que dependem de observação dinâmica.
- **Recomendações seguras a documentar conforme o Perfil**:
  - **Perfil A**: triagem após desempacotamento em ambiente isolado (reexecutando o Playbook `native_pe_elf` sobre o artefato desempacotado).
  - **Perfil B**: inspeção dedicada do container/overlay (ex.: módulos embarcados) sem executar o instalador.
  - **Perfil C**: triagem comportamental em **VM/sandbox isolada com snapshots**, monitorando chamadas de API de sistema, rede, registro e arquivos para coleta defensiva de IOCs — sem desperdiçar esforço decompilando handlers de VM estaticamente.
- **Critério de saída**: Lacunas e plano de próximos passos salvos no Caderno.

---

## Fase 5 — Relatório de Caracterização
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="generate_yara")` *(gera par `_exact` + `_family` sem nomes de seção aleatórios, validado contra corpus benigno ≥100 PEs)*
  2. `notebook_record(case_id="<case_id>", action="render_report", report_format="html")` *(inclui árvore pai→filhos e seção "O que fazer agora" ancorada nas evidências)*
  3. Opcional: `case_manage(action="export", case_id="<case_id>", export_format="stix")` para compartilhar IOCs e ATT&CK em STIX 2.1.
- **Critério de saída**: Relatório claro distinguindo proteções observadas, artefatos remanescentes e tudo o que permanece `unknown` devido à opacidade estática.

---

## Como gerar o dump na VM (feito pelo ANALISTA, nunca pelo ReAtlas)

> ⚠️ **O ReAtlas nunca executa a amostra e nunca gera dumps.** Os passos abaixo são feitos manualmente pelo analista,
> numa **VM isolada, sem rede (ou com rede simulada), com snapshot limpo**, revertida após o uso. O ReAtlas apenas
> **lê** o resultado, de forma estática e offline.

1. **pe-sieve** (dump das imagens modificadas/injetadas de um processo em execução na VM):
   `pe-sieve64.exe /pid <PID> /dir C:\dumps\pesieve` — use também a opção de reconstrução de imports (`/imp`) se
   quiser IAT reconstruída; confira os valores aceitos com `pe-sieve64.exe /help` na versão que você usa
   (o ReAtlas não valida flags de ferramentas externas). Copie a **pasta de saída inteira** para fora da VM.
   - Ingestão: `extract_embedded(case_id="<caso do original>", extractors=["pe_sieve"], source_path="<pasta>")`.
     Cada PE presente na pasta vira um caso filho `unpacked_dump`; entradas dos relatórios JSON que citam o arquivo
     são anexadas como metadados (o esquema do relatório não é assumido).
2. **x64dbg + Scylla** (dump manual após o OEP): no x64dbg, pare no OEP → *Plugins → Scylla* → **IAT Autosearch** →
   **Get Imports** → **Dump** → **Fix Dump** (gera o `*_SCY.exe` com a IAT reconstruída).
   - Ingestão: `extract_embedded(case_id=..., extractors=["pe_dump"], source_path="<dump.exe>")`. Dumps em layout de
     memória (raw == virtual) são realinhados; a resposta compara a IAT do dump com a do original
     (`imports_reconstructed`, `new_dlls`, `import_directory_in_new_section`).
3. **procdump** (minidump completo do processo): `procdump64.exe -ma <PID> C:\dumps\proc.dmp`.
   - Ingestão: `extract_embedded(case_id=..., extractors=["minidump"], source_path="<proc.dmp>")`. O ReAtlas lista
     módulos e regiões executáveis privadas, e carva imagens PE do módulo principal, de regiões privadas `RX/RWX`
     com cabeçalho `MZ/PE` e de `MEM_IMAGE` fora da lista de módulos (mapeamento manual/hollowing).
4. Depois da ingestão: `triage_binary(case_id="<filho>")` → `diff_binaries(target_a="<original>",
   target_b="case:<filho>", options={"mode": "unpack_delta"})` → `list_code_units(case_id="<filho>")`
   (mostra `protection_state` por função: `intact` / `mutated` / `virtualized`) → siga `case_manage(action="leads")`.

---

## Regras Anti-Alucinação
- **PROIBIDO** iterar `inspect_code` em múltiplas funções dentro de seções virtualizadas (`.vmp*`, `.themida`, `.winlice`, `.enigma*`). Limite-se a no máximo 1 inspeção pontual do entry point se precisar confirmar um padrão de stub.
- **Nunca conclua que o binário é "limpo"** apenas porque `capa`, `FLOSS` ou `YARA` retornaram poucos resultados em um arquivo empacotado/virtualizado (`No Proof of Absence`).
- **Sempre marque `completeness="partial"`** ao reportar conclusões comportamentais de um artefato empacotado.
