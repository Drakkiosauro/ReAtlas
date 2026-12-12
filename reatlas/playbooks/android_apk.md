# Playbook: Pacote Android APK / DEX (`android_apk`)

> **MCP Prompt**: `/playbook_android_apk`
> **Escopo**: Aplicativos Android (`.apk`, `.dex`) analisados estaticamente via `JADX` (com fallback puro Python para ZIP/AXML/DEX).
> **Postura**: Análise estática defensiva — o APK nunca é instalado nem executado em emulador.

---

## Princípios Obrigatórios de Execução
1. **Navegação guiada pelo `AndroidManifest.xml`**: Comece sempre pelos pontos de entrada reais declarados no Manifest (`Application`, `Activities`, `Services`, `BroadcastReceivers`, `ContentProviders`, `AccessibilityService`, `DeviceAdminReceiver`) em vez de folhear classes aleatórias de bibliotecas (`androidx.*`, `com.google.*`).
2. **Permissão declarada ≠ abuso comprovado**: Permissões no Manifest são declarações estáticas; confirme no código decompilado se e como são efetivamente usadas.
3. **Separe código próprio de SDKs de terceiros**: Filtre `list_code_units` pelo `package_name` do app (e pacotes relacionados) antes de inspecionar código.

---

## Fase 1 — Triagem de Container & Estrutura APK
- **Tools obrigatórias**:
  1. `case_manage(action="open", target_path="<arquivo.apk>")`
  2. `triage_binary(case_id="<case_id>", detail="summary")`
  3. `analyze_apk(case_id="<case_id>", include_resources=False)`
- **O que observar**:
  - `package_name`, `minSdk`/`targetSdk`, certificados de assinatura (identidade, não confiança), permissões sensíveis (SMS, Accessibility, Overlay `SYSTEM_ALERT_WINDOW`, DeviceAdmin, `REQUEST_INSTALL_PACKAGES`, contatos/arquivos/localização).
  - Componentes `exported="true"`, `intent-filters` (ex.: `BOOT_COMPLETED`, `SMS_RECEIVED`), múltiplos arquivos `classes*.dex`, assets incomuns e bibliotecas nativas (`lib/<abi>/*.so`).
- **Critério de saída**: Estrutura do Manifest, permissões críticas e lista de entry points registradas como `observation` com `evidence_id`.

---

## Fase 2 — Assinaturas YARA & Strings/IOCs
- **Tools obrigatórias**:
  1. `scan_yara(case_id="<case_id>", category="all")`
  2. `extract_strings_iocs(case_id="<case_id>", use_floss=False)`
- **O que observar**:
  - Endpoints HTTP/HTTPS/WebSocket, domínios/IPs de C2 ou backend, chaves embutidas, comandos shell (`su`, `pm install`, `am start`) e caminhos suspeitos.
- **Critério de saída**: IOCs relevantes filtrados via `inspect_evidence` e registrados no Caderno.

---

## Fase 3 — Mapeamento de Classes Próprias
- **Tools obrigatórias**:
  1. `list_code_units(case_id="<case_id>", filter_query="<package_prefix>", limit=50)`
  2. `inspect_evidence(evidence_id="<ev_units>", facet="units", filter_query="...")` para localizar handlers de rede, cripto, `DexClassLoader`, `AccessibilityService` ou `BroadcastReceiver`.
- **Critério de saída**: Lista priorizada de **3 a 8 classes** do aplicativo (excluindo ruído de SDKs) salva no Caderno.

---

## Fase 4 — Decompilação Seletiva via JADX
- **Tools obrigatórias**:
  1. `inspect_code(case_id="<case_id>", unit_id="<pkg.ClassName>", mode="decompile", engine="jadx")`
- **O que observar**:
  - Ciclo de vida dos entry points (`Application.onCreate`, `onReceive`, `onAccessibilityEvent`, `MainActivity`).
  - Carregamento dinâmico de código (`DexClassLoader`, `InMemoryDexClassLoader`, payloads em `assets/`).
  - Declarações `native` (JNI) vinculadas a bibliotecas `.so` em `lib/`.
  - Se houver lógica sensível delegada a uma `.so` nativa, registre um `unknown` nomeando o caminho exato da `.so` dentro do APK para análise secundária pelo playbook `native_pe_elf`.
- **Critério de saída**: Comportamentos verificados registrados como `observation` com `ClassName.method` e `evidence_id`.

---

## Fase 5 — Relatório Mobile & Lacunas
- **Tools obrigatórias**:
  1. `notebook_record(case_id="<case_id>", action="add_finding", epistemic_kind="unknown", ...)` documentando reflexão Java, DEXs carregados dinamicamente ou código nativo JNI não analisado.
  2. `notebook_record(case_id="<case_id>", action="render_report", report_format="markdown")`
- **Critério de saída**: Relatório mobile completo salvo em `notebook.md`.

---

## Regras Anti-Alucinação
- **ProGuard / R8**: Em classes renomeadas (`a.b.c`), cite sempre o nome exato observado no DEX e fundamente a função da classe pelas APIs Android SDK efetivamente invocadas.
- **Reflexão e carregamento dinâmico**: Ausência de chamada direta no código estático não descarta uso via `Class.forName`/`Method.invoke` ou DEX externo (`No Proof of Absence`).
- **Assinatura APK**: Metadados de certificado identificam o assinante, não estabelecem legitimidade ou segurança do app.
