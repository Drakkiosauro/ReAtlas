# Playbook: Binário Nativo PE / ELF / Mach-O (`native_pe_elf`)

> **MCP Prompt**: `/playbook_native_pe_elf`
> **Escopo**: Executáveis e bibliotecas nativas (`.exe`, `.dll`, `.sys`, `.elf`, `.so`, Mach-O) **não-empacotados** (`is_packed_or_vm=False`, entropia global `< 7.2`).
> **Postura**: Análise estática defensiva e forense. Nunca execute o artefato sob análise.

---

## Princípios Obrigatórios de Execução
1. **Disciplina Epistêmica**: Separe rigorosamente `observation` (fato direto de bytes/motor), `inference` (hipótese analítica) e `unknown` (lacunas/chamadas indiretas). Toda `observation` ou `inference` exige `evidence_ids` reais retornados pelo ReAtlas.
2. **Summary-First & Paginação**: Nunca despeje listas brutas gigantes. Use `inspect_evidence(evidence_id=..., facet=..., filter_query=...)` para filtrar antes de paginar.
3. **Checkpoint Anti-Perda**: Ao concluir cada fase, grave os achados relevantes no Caderno via `notebook_record` para imunidade contra compactação de contexto.
4. **No Proof of Absence**: Página vazia, filtro sem resultado ou cobertura parcial nunca provam ausência de comportamento no binário.

---

## Fase 1 — Intake & Triagem Estrutural
- **Tools obrigatórias**:
  1. `case_manage(action="open", target_path="<arquivo>")`
  2. `triage_binary(case_id="<case_id>", detail="summary")`
  3. `detect_protections(case_id="<case_id>", deep=False)`
- **O que observar**:
  - Hashes (MD5/SHA-1/SHA-256), arquitetura (`x86`/`x86_64`/`arm64`), compilador/linker (MSVC, GCC, Clang, Go, Rust), tabela de seções, entropia por seção, overlay, imports/exports e mitigações (ASLR, DEP/NX, CFG, PIE, Canary).
- **Desvio obrigatório (Gate)**:
  - Se `detect_protections` indicar `is_packed_or_vm=True` (UPX, VMProtect, Themida, WinLicense, Enigma, entropia `>= 7.2` com anomalias $W \oplus X$ ou `< 10` imports), **interrompa este playbook imediatamente** e carregue `get_playbook(target_type="packed_or_vm_protected", case_id=...)`.
  - Se houver diretório CLR (`.NET`), troque para `get_playbook(target_type="dotnet_assembly", case_id=...)`.
- **Critério de saída**: Perfil estrutural salvo com `evidence_id` e nota inicial no Caderno.

---

## Fase 2 — Assinaturas YARA, Capacidades ATT&CK/MBC & Strings/IOCs
- **Tools obrigatórias**:
  1. `scan_yara(case_id="<case_id>", category="all")`
  2. `analyze_capabilities(case_id="<case_id>")`
  3. `extract_strings_iocs(case_id="<case_id>", use_floss=True)`
- **O que observar**:
  - Regras YARA casadas (`crypto`, `anti_analysis`, `capabilities`), técnicas MITRE ATT&CK / MBC retornadas pelo `capa` (ou fallback por APIs), strings decodificadas/stack do `FLOSS`, `decoding_function_scores` e IOCs estruturados (URLs, domínios, IPs, caminhos, chaves de registro, mutexes).
- **Critério de saída**:
  - Registrar pelo menos uma hipótese preliminar via `notebook_record(action="add_finding", epistemic_kind="inference", evidence_ids=[...])`.

---

## Fase 3 — Mapeamento e Priorização de Funções
- **Tools obrigatórias**:
  1. `list_code_units(case_id="<case_id>", sort_by="relevance", limit=30)`
  2. `inspect_evidence(evidence_id="<ev_units>", facet="units", filter_query="...")` (se necessário filtrar por nome/endereço)
- **Critérios de priorização**:
  - Entry point (`entry0`/`main`/`DllMain`) e cadeia de inicialização.
  - Funções com alto `decoding_function_scores` no FLOSS ou que referenciam IOCs/chaves de persistência.
  - Funções associadas a matches de `capa` (rede/C2, criptografia, persistência, injeção, anti-análise).
- **Critério de saída**: Lista enxuta de **3 a 8 funções prioritárias** registrada em nota no Caderno.
- **Bloco 13 — use o código do autor e as pistas**: `list_code_units` separa `library_units` (CRT/STL/Go runtime/RTTI
  reconhecidos) de `user_code_units`; priorize só estes. Em seguida `case_manage(action="leads", case_id="<case_id>")`
  e siga as pistas de maior prioridade (cada resposta também traz `lead_hints`).

### Fluxo pistas → bancada → anotar (Bloco 13)
1. `case_manage(action="leads")` → pista R06 "See who calls X" → `code_workbench(action="xrefs_to", target="DLL!API")`.
2. `code_workbench(action="call_path", source="entry0", target="DLL!API")` para entender como o programa chega lá.
3. `inspect_code(unit_id="<caller>", mode="both")` (o pseudocódigo vem com comentários `// [KB] Txxxx` da base `winapi.yaml`).
4. `code_workbench(action="rename", address="<caller>", name="<nome_descritivo>")` + `comment`/`tag` — o nome passa a
   aparecer em todas as saídas seguintes e entra no KB local para casos futuros (como `inference`).
5. `case_manage(action="summary")` → `coverage` mostra o que falta (funções do autor sem nome, imports sensíveis pendentes).

---

## Fase 4 — Inspeção Sob Demanda (Decompilação + Disassembly)
- **Tools obrigatórias**:
  1. `inspect_code(case_id="<case_id>", unit_id="<0xADDR ou nome>", mode="both", engine="auto")`
  2. `inspect_code(case_id="<case_id>", unit_id="<0xADDR ou nome>", mode="xrefs", engine="auto")`
- **Validação cruzada obrigatória**:
  - Para **funções criptográficas**, **chamadas Windows x64** (`rcx, rdx, r8, r9`) ou trechos com muitos parâmetros (`5+`), confira sempre o pseudocódigo contra o disassembly (`mode="both"`) e os call sites no caller — decompiladores podem inverter ordem de argumentos ou convenção de chamada.
- **Critério de saída**:
  - Cada comportamento confirmado nas funções prioritárias registrado como `epistemic_kind="observation"`, `status="confirmed"`, com endereço exato em `locations` e âncora em `evidence_ids`.

---

## Fase 5 — Síntese, Lacunas & Relatório Defensivo
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="add_finding", epistemic_kind="unknown", ...)` para cada chamada indireta (`call rax`), tabela dinâmica ou caminho não alcançado estaticamente.
  2. `notebook_record(case_id="<case_id>", action="render_report", report_format="markdown")`
- **Critério de saída**: Relatório final salvo em `notebook.md`, contendo perfil do alvo, IOCs, técnicas MITRE ATT&CK, observações ancoradas em `evidence_id` e seção explícita de `Residual Unknowns`.

---

## Regras Anti-Alucinação
- **Imports, YARA e CAPA são pistas (`inference`), não prova definitiva**: só promova a `confirmed` após inspecionar o código ou call site que usa a API.
- **Contexto de Runtime**: Binários Go, Rust e MSVC modernos importam dezenas de APIs do sistema por padrão — avalie o contexto antes de rotular como suspeito.
- **Nunca invente `evidence_id`**: o Caderno rejeita qualquer `observation`/`inference` sem `evidence_id` real salvo no Caso.
- **Nunca afirme ausência global** com base em amostra parcial de funções ou páginas filtradas.
