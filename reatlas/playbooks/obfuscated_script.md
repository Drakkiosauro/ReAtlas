# Playbook: Scripts Ofuscados (`obfuscated_script`)

> **MCP Prompt**: `/playbook_obfuscated_script`
> **Escopo**: Scripts textuais ofuscados (`.ps1`, `.psm1`, `.js`, `.jse`, `.vbs`, `.vbe`, `.bat`, `.cmd`, `.py`, `.sh`, `.hta`, `.wsf`) contendo múltiplas camadas de encoding, compressão, concatenação ou invocação de LOLBins.
> **Postura**: **PROIBIÇÃO ABSOLUTA DE EXECUÇÃO**. Toda decodificação é estática, passiva, determinística e protegida contra decompression bombs (máx. 5 camadas / 10 MB).

---

## Princípios Obrigatórios de Execução
1. **Jamais executar o script**: Nunca invoque PowerShell, `wscript`, `cscript`, `cmd`, `node` ou `python exec/eval` sobre o artefato analisado.
2. **Descamamento auditável**: Cada camada decodificada estaticamente gera evidência rastreável; nunca pule etapas nem invente conteúdo de camadas criptografadas.
3. **Honestidade sobre limites estáticos**: Se uma camada depender de chave obtida em rede, variável de ambiente do alvo ou avaliação Turing-completa não resolvida estaticamente, registre-a imediatamente como `unknown`.

---

## Fase 1 — Triagem Textual & Perfil de Ofuscação
- **Tools obrigatórias**:
  1. `case_manage(action="open", target_path="<script>")`
  2. `triage_binary(case_id="<case_id>", detail="summary")`
- **O que observar**:
  - Linguagem provável, tamanho, entropia textual, contagem de linhas, comprimento máximo de linha (linhas muito longas indicam blobs Base64/hex/minificados) e marcadores de ofuscação (`-EncodedCommand`, `FromBase64String`, `GzipStream`, `IEX`, `eval`, `^` caret escaping, arrays `[char]`/`String.fromCharCode`).
- **Critério de saída**: Perfil de ofuscação da camada 0 salvo com `evidence_id`.

---

## Fase 2 — YARA de Scripts & Extração Inicial de IOCs
- **Tools obrigatórias**:
  1. `scan_yara(case_id="<case_id>", category="scripts")`
  2. `scan_yara(case_id="<case_id>", category="capabilities")`
  3. `extract_strings_iocs(case_id="<case_id>", use_floss=False)`
- **O que observar**:
  - Padrões de download cradle, evasão de AMSI/ETW, objetos COM (`WScript.Shell`, `MSXML2.XMLHTTP`, `ADODB.Stream`), LOLBins (`certutil`, `mshta`, `bitsadmin`, `rundll32`, `regsvr32`) e IOCs visíveis na camada 0.
- **Critério de saída**: Matches YARA e IOCs iniciais registrados no Caderno.

---

## Fase 3 — Descamamento Estático Passivo (Camada a Camada)
- **Tools obrigatórias**:
  1. `list_code_units(case_id="<case_id>", limit=30)` *(enumera blocos/camadas decodificáveis passivamente: Base64, UTF-16LE `-enc`, hex, gzip/zlib, reversão de strings, char-code joins)*
  2. `inspect_code(case_id="<case_id>", unit_id="layer_1", mode="decompile")` *(repetir até `layer_5` se houver camadas aninhadas legíveis)*
- **O que observar**:
  - Texto decodificado em cada camada, novas URLs/IPs/domínios, payloads binários embutidos (ex.: cabeçalho `MZ` após Base64), comandos de persistência (Scheduled Task, Registry Run, Startup) e parâmetros de execução.
- **Critério de saída**: Cadeia de camadas preservada com `evidence_id` por camada; novos IOCs extraídos e anotados.

---

## Fase 4 — Correlação de Estágios & Comportamento
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="add_finding", epistemic_kind="observation", ...)` documentando cada estágio concreto (`Camada 0 -> Camada 1 -> ... -> Ação/IOC`).
  2. `notebook_record(case_id="<case_id>", action="add_finding", epistemic_kind="unknown", ...)` para qualquer estágio externo (ex.: payload remoto baixado via URL que não está presente localmente) ou rotina criptográfica com chave desconhecida.
- **Critério de saída**: Fluxo completo de estágios correlacionado e ancorado em linhas/camadas reais.

---

## Fase 5 — Relatório Defensivo & Recomendações de Detecção
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="render_report", report_format="markdown")`
- **Critério de saída**: Relatório contendo IOCs estruturados, técnicas MITRE ATT&CK (`T1059.*`, `T1027`, `T1140`, `T1105`, `T1218`) e oportunidades de detecção defensiva (PowerShell Script Block Logging Event ID 4104, Sysmon Event ID 1/3/11, EDR/AMSI).

---

## Regras Anti-Alucinação
- **NUNCA tente adivinhar** o conteúdo de um payload remoto (URL externa) ou de um blob criptografado sem chave verificada — classifique explicitamente como `unknown`.
- **NUNCA execute o script** para "ver o que ele imprime".
- **Verifique falsos positivos administrativos**: scripts de automação corporativa legítimos também usam Base64, `Invoke-WebRequest` ou `WScript.Shell`; avalie destino, contexto e combinação de técnicas.
