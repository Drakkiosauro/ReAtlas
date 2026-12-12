# Playbook: Assembly `.NET` / C# (`dotnet_assembly`)

> **MCP Prompt**: `/playbook_dotnet_assembly`
> **Escopo**: Executáveis e bibliotecas gerenciadas `.NET` (`.exe`, `.dll` com cabeçalho CLR / `COM Descriptor`), limpos ou ofuscados (`ConfuserEx`, `.NET Reactor`, `Dotfuscator`, `SmartAssembly`, `Babel`, `Costura.Fody`).
> **Postura**: Análise estática defensiva via `ilspycmd` + `dnfile`/`dncil` + `capa` (.NET-aware). Nunca execute o assembly nem desserialize objetos binários de recursos.

---

## Princípios Obrigatórios de Execução
1. **Estrutura CLR antes do código**: Sempre mapeie referências, namespaces, tipos, recursos embutidos e sinais de ofuscador antes de decompilar classes inteiras.
2. **Fallback C# → IL**: Se a ofuscação de fluxo causar erro no `ilspycmd` em C#, inspecione o código IL (`mode="disasm"`) e os metadados `dnfile`.
3. **Checkpoints no Caderno**: Salve cada achado ancorado a `evidence_id` via `notebook_record` ao fim de cada fase.

---

## Fase 1 — Triagem PE + Proteções .NET
- **Tools obrigatórias**:
  1. `case_manage(action="open", target_path="<arquivo>")`
  2. `triage_binary(case_id="<case_id>", detail="summary")`
  3. `detect_protections(case_id="<case_id>", deep=True)`
- **O que observar**:
  - Confirmação do cabeçalho CLR, arquitetura (`AnyCPU`/x86/x64), assinatura Authenticode e presença de ofuscadores `.NET` (`ConfuserEx`, `.NET Reactor`, `Dotfuscator`, `SmartAssembly`, `Costura.Fody`).
- **Critério de saída**: Metadados base e eventuais protetores CLR documentados.

---

## Fase 2 — Inventário Estrutural CLR & YARA
- **Tools obrigatórias**:
  1. `analyze_dotnet(case_id="<case_id>", extract_resources=False)`
  2. `scan_yara(case_id="<case_id>", category="all")`
- **O que observar**:
  - Versão do runtime CLR, referências externas (`System.Net`, `System.Security.Cryptography`, `System.Management`, `System.Reflection`), árvore de tipos/métodos, recursos embutidos (atenção a payloads comprimidos ou `costura.*.compressed`) e indicadores de ofuscação (nomes não-imprimíveis/curtos, atributos `ConfusedByAttribute`).
- **Critério de saída**: Inventário de tipos e recursos salvo com `evidence_id`; hipótese inicial registrada no Caderno.

---

## Fase 3 — Capacidades (.NET) & Strings/IOCs
- **Tools obrigatórias**:
  1. `analyze_capabilities(case_id="<case_id>")` *(o Mandiant `capa` suporta `.NET` nativamente via `dnfile`/`dncil`)*
  2. `extract_strings_iocs(case_id="<case_id>", use_floss=False)`
- **O que observar**:
  - Capacidades MITRE ATT&CK/MBC, URLs/IPs/chaves em `UserStrings` (`#US` heap) e referências a P/Invoke (`DllImport` para `kernel32.dll`, `ntdll.dll`, `advapi32.dll`).
- **Critério de saída**: Capacidades e IOCs revisados via `inspect_evidence` e registrados no Caderno.

---

## Fase 4 — Inspeção C# / IL Sob Demanda
- **Tools obrigatórias**:
  1. `list_code_units(case_id="<case_id>", sort_by="relevance", limit=40)`
  2. `inspect_code(case_id="<case_id>", unit_id="<Namespace.Type>", mode="decompile", engine="ilspy")`
- **Alvos prioritários de inspeção**:
  - Ponto de entrada (`Main`, construtores estáticos `.cctor`).
  - Tipos com `DllImport` / P/Invoke, `Assembly.Load` / reflexão, acesso a recursos embutidos, criptografia (`Aes`, `Rijndael`, `Rfc2898DeriveBytes`, XOR) ou rede (`HttpClient`, `WebClient`, `TcpClient`, `SslStream`).
  - Se `ilspycmd` reportar falhas de decompilação C# em um tipo específico, repita com `mode="disasm"` para ler o IL bruto.
- **Critério de saída**: Comportamento principal, configurações ou mecanismos de carregamento secundário ancorados como `observation` com tipo/método e `evidence_id`.

---

## Fase 5 — Relatório & Lacunas
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="add_finding", epistemic_kind="unknown", ...)` para módulos carregados via `Assembly.Load`, payloads criptografados em recursos ou código ofuscado não resolvido.
  2. `notebook_record(case_id="<case_id>", action="render_report", report_format="markdown")`
- **Critério de saída**: Relatório consolidado salvo em `notebook.md`.

---

## Regras Anti-Alucinação
- **Nunca desserialize** streams binários (`BinaryFormatter`/`.resources`) encontrados no assembly — apenas inventarie nomes, tamanhos e entropia.
- **Não assuma comportamento apenas pelo nome de namespace ofuscado**; confirme sempre no código C# ou IL decompilado.
- **Carregamento dinâmico (`Assembly.Load`)** significa que parte do comportamento pode viver fora do assembly principal — documente explicitamente em `unknown`.
