# ReAtlas — Formatos Reais de Saída dos Motores e Pegadinhas Windows (`ENGINE_OUTPUTS.md`)

> Capturado em modo **somente leitura** em 2026-12-08 contra o binário benigno padrão do Windows `C:\Windows\System32\hostname.exe` (`14.848` bytes, `PE64`, `SHA-256: 0f9b50aec847361a330f8447708080d1bda6c07f132aa602e5e10dc9711fde34`) usando exatamente os executáveis e versões instalados em `reatlas-workspace/`.
> Serve como referência direta para implementar os parsers em `reatlas/adapters/` e `reatlas/analyzers/` sem suposições nem bugs de integração.

---

## 0. Regras Universais de Subprocesso no Windows (`core/runner.py`)

Todos os 7 motores externos/CLI foram testados via Python `3.12.10` (`subprocess.run(..., shell=False)`). As 5 regras abaixo são **obrigatórias** no `SafeSubprocessRunner`:

1. **`stdin=subprocess.DEVNULL` sempre** — Essencial no Windows: scripts `.bat` (como `analyzeHeadless.bat` -> `launch.bat`) detectam `/c` em `%cmdcmdline%` como se o usuário tivesse dado duplo clique e chamam `pause` em caso de erro. Com `stdin=DEVNULL`, `pause` retorna imediatamente em vez de travar o servidor MCP até o timeout.
2. **Nunca mesclar `stderr` com `stdout`** (`capture_output=True`, jamais `stderr=subprocess.STDOUT`) — `rabin2`, `radare2`, `capa` e `floss` emitem logs/warnings/spinners em `stderr` enquanto escrevem JSON limpo em `stdout`.
3. **Passar o caminho completo com extensão `.exe` / `.bat` / `.cmd`** — Com `shell=False` no Windows, `jadx.bat`, `ilspycmd.cmd` e `analyzeHeadless.bat` executam corretamente (`rc=0`) **desde que** o caminho absoluto inclua a extensão exata (`.bat` ou `.cmd`).
4. **Decodificação segura UTF-8 com `errors="replace"`** — Forçar `encoding="utf-8", errors="replace"` e `PYTHONIOENCODING=utf-8` no ambiente filho para evitar `UnicodeDecodeError` com `cp1252` do console Windows.
5. **Caminhos com espaços e caracteres especiais** — Nunca montar strings de comando concatenadas; sempre passar `list[str]`. Atenção especial no `analyzeHeadless.bat`: `launch.bat` rejeita caminhos contendo `!` no diretório do Ghidra e faz expansão de curingas apenas no argumento imediatamente após `-import`.

---

## 1. Detect It Easy (`diec.exe` 4.0.0)

- **Binário**: `reatlas-workspace/tools/die/diec.exe`
- **Invocação verificada**:
  - Detecções: `["diec.exe", "-j", "-d", "--nocolor", "<target>"]` (`rc=0`, `stderr_len=0`)
  - Entropia: `["diec.exe", "-j", "-e", "--nocolor", "<target>"]` (`rc=0`, `stderr_len=0`)
- **Flags extras úteis (`--help` verificado)**:
  - `-d` (`--deepscan`), `-u` (`--heuristicscan`), `-O` (`--overlayscan`), `-R` (`--resourcesscan`), `-A` (`--archivesscan`), `-U` (`--hideunknown`), `-i` (`--info`), `--nocolor`.

### Schema Real — `diec.exe -j -d`
```json
{
  "detects": [
    {
      "filetype": "PE64",
      "info": "",
      "offset": "0",
      "parentfilepart": "Header",
      "size": "14848",
      "values": [
        {
          "info": "",
          "name": "Microsoft Linker",
          "string": "Linker: Microsoft Linker (14.16.27412)",
          "type": "linker",
          "version": "14.16.27412"
        },
        {
          "info": "LTCG/C",
          "name": "Microsoft Visual C/C++",
          "string": "Compiler: Microsoft Visual C/C++ (19.16.27412) [LTCG/C]",
          "type": "compiler",
          "version": "19.16.27412"
        },
        {
          "info": "CodeView, POGO, REPRO",
          "name": "Records",
          "string": "Debug data: Records [CodeView, POGO, REPRO]",
          "type": "debug data",
          "version": ""
        }
      ]
    }
  ]
}
```

### Schema Real — `diec.exe -j -e`
```json
{
  "records": [
    {
      "entropy": 2.601197625619833,
      "name": "Header",
      "offset": 0,
      "size": 1024,
      "status": "not packed"
    },
    {
      "entropy": 5.520742604231471,
      "name": "Section (1) [\".text\"]",
      "offset": 1024,
      "size": 5120,
      "status": "not packed"
    }
  ],
  "status": "not packed",
  "total": 4.692743688048303
}
```

### Pegadinhas do `diec` 4.0.0
- **Tipos inconsistentes de `offset`/`size`**: Em `-j -d`, `offset` e `size` vêm como **strings** (`"0"`, `"14848"`); em `-j -e`, vêm como **inteiros** (`0`, `1024`). O `DieAdapter` deve fazer `int(val)` defensivamente.
- **Campo `type` em `values[]`**: Valores comuns incluem `"compiler"`, `"linker"`, `"tool"`, `"packer"`, `"protector"`, `"cryptor"`, `"installer"`, `"sign tool"`, `"debug data"`, `"library"`, `"overlay"`. Usar `.lower()` na classificação.
- **Não combinar `-d` e `-e` na mesma chamada JSON** — fazer duas chamadas rápidas (<200ms cada) para garantir dois documentos JSON bem formados e independentes.

---

## 2. Radare2 (`rabin2.exe` e `radare2.exe` 6.2.6)

- **Binários**:
  - `reatlas-workspace/tools/radare2/radare2-6.2.6-w64/bin/rabin2.exe`
  - `reatlas-workspace/tools/radare2/radare2-6.2.6-w64/bin/radare2.exe`
- **Invocações verificadas**:
  - Metadados: `["rabin2.exe", "-Ij", "<target>"]` (`rc=0`, `stdout` JSON limpo, `stderr` emite `WARN: check (VS_VERSIONINFO wType)`)
  - Seções: `["rabin2.exe", "-Sj", "<target>"]` (`rc=0`)
  - Lista de funções: `["radare2.exe", "-q", "-e", "scr.color=0", "-e", "log.quiet=true", "-c", "aaa; aflj", "<target>"]` (`rc=0`, `stderr_len=0`)
  - Disassembly de função: `["radare2.exe", "-q", "-e", "scr.color=0", "-e", "log.quiet=true", "-c", "aaa; pdfj @ entry0", "<target>"]` (`rc=0`, `stderr_len=0`)
  - Pseudo-decompilação fallback: `["radare2.exe", "-q", "-e", "scr.color=0", "-e", "log.quiet=true", "-c", "aaa; pdc @ entry0", "<target>"]` (`rc=0`, `stderr_len=0`)

### Schema Real — `rabin2 -Ij`
```json
{
  "info": {
    "arch": "x86",
    "baddr": 5368709120,
    "binsz": 14848,
    "bintype": "pe",
    "bits": 64,
    "canary": false,
    "class": "PE32+",
    "dbg_file": "hostname.pdb",
    "endian": "little",
    "lang": "msvc",
    "machine": "AMD 64",
    "nx": true,
    "os": "windows",
    "overlay": false,
    "pic": true,
    "signed": false,
    "stripped": false,
    "subsys": "Windows CUI"
  }
}
```

### Schema Real — `rabin2 -Sj`
```json
{
  "sections": [
    {
      "name": ".text",
      "size": 5120,
      "vsize": 8192,
      "perm": "-r-x",
      "flags": 1610612768,
      "paddr": 1024,
      "vaddr": 5368713216
    }
  ]
}
```

### Schema Real — `radare2` (`aflj` e `pdfj`)
- **`aflj`** retorna uma **lista JSON** de objetos de função:
  ```json
  {
    "addr": 5368716304,
    "name": "entry0",
    "size": 482,
    "realsz": 419,
    "bits": 64,
    "calltype": "ms",
    "cc": 15,
    "nbbs": 32,
    "ninstrs": 99,
    "indegree": 0,
    "outdegree": 8,
    "nlocals": 5,
    "nargs": 0,
    "signature": "entry0 ();"
  }
  ```
- **`pdfj @ <addr>`** retorna objeto `{"name", "size", "addr", "ops": [...]}` onde cada instrução em `ops` contém:
  ```json
  {
    "addr": 5368715840,
    "size": 5,
    "opcode": "mov qword [rsp + 8], rbx",
    "disasm": "mov qword [rsp + 8], rbx",
    "bytes": "48895c2408",
    "esil": "rbx,0x8,rsp,+,=[8]",
    "type": "mov",
    "xrefs": [{"addr": 5368716317, "type": "CODE", "perm": "--x"}]
  }
  ```
- **`pdc @ <addr>`** retorna texto C-like (ex.: `// callconv: rax ms (rcx, rdx, r8, r9, stack);\nvoid entry0 (void) { ... }`).

### Pegadinhas do Radare2 6.2.6 no Windows
- **Sempre passar `-e scr.color=0 -e log.quiet=true`** no `radare2.exe` — sem `log.quiet=true`, o comando `aaa` despeja ~15 linhas `INFO:` no `stderr` e `rabin2` emite `WARN: check (VS_VERSIONINFO wType)`.
- **Endereços vêm como inteiros decimais** (`5368716304` = `0x140001c10`): normalizar sempre para string hex (`hex(addr)`) nas facetas do ReAtlas.
- **Não usar `r2pipe` se `radare2.exe` não estiver no `PATH`** sem antes injetar o diretório `tools/radare2/.../bin` no `PATH` do processo; alternativamente, chamadas CLI pontuais (`radare2.exe -q ...`) com timeout explícito são mais previsíveis no Windows contra processos zumbis.

---

## 3. Mandiant `capa` (`capa.exe` 10.0.0)

- **Binário**: `reatlas-workspace/reatlas/.venv/Scripts/capa.exe`
- **Dependências obrigatórias em disco** (descobertas no teste real!):
  - Regras: `-r reatlas-workspace/tools/capa-rules` (1.059 arquivos `.yml`)
  - Assinaturas FLIRT: **`-s reatlas-workspace/tools/capa-sigs`** (`1_flare_msvc_rtf_32_64.sig`, `2_flare_msvc_atlmfc_32_64.sig`, `3_flare_common_libs.sig`)
- **Invocação verificada**:
  ```text
  capa.exe -q --color never -r <capa-rules> -s <capa-sigs> -j <target>
  ```
  - Resultado em `hostname.exe`: `rc=0`, `elapsed_ms=14487` (~14,5s), `6` regras casadas.

### Schema Real — `capa -j`
```json
{
  "meta": {
    "timestamp": "...",
    "version": "10.0.0",
    "argv": [...],
    "sample": {
      "md5": "337db41f329ca04f05a5335bd5625297",
      "sha1": "4b9515d374f0cefd2525f7fe0fd22d63063248b5",
      "sha256": "0f9b50aec847361a330f8447708080d1bda6c07f132aa602e5e10dc9711fde34",
      "path": "C:/Windows/System32/HOSTNAME.EXE"
    },
    "flavor": "static",
    "analysis": {
      "format": "pe",
      "arch": "amd64",
      "os": "windows",
      "extractor": "VivisectFeatureExtractor",
      "rules": [...],
      "base_address": {"type": "absolute", "value": 5368709120},
      "layout": {...},
      "feature_counts": {...},
      "library_functions": [...]
    }
  },
  "rules": {
    "initialize Winsock library": {
      "meta": {
        "name": "initialize Winsock library",
        "namespace": "communication/socket",
        "scopes": {"static": "function", "dynamic": "call"},
        "attack": [],
        "mbc": [
          {
            "parts": ["Communication", "Socket Communication", "Initialize Winsock Library"],
            "objective": "Communication",
            "behavior": "Socket Communication",
            "method": "Initialize Winsock Library",
            "id": "C0001.009"
          }
        ]
      },
      "matches": [
        [{"type": "absolute", "value": 5368713224}, {"success": true, "...": "..."}]
      ]
    }
  }
}
```

### Pegadinhas do `capa` 10.0.0
- **Sem `-s <capa-sigs>`, `capa` falha com `OSError` (`exit=1`)** quando instalado via pip (`flare-capa` wheel não embute nem `rules/` nem `sigs/`). O `CapabilityRegistry` DEVE verificar **ambos** (`capa-rules` e `capa-sigs`) para marcar `capa` como `available`.
- **`matches` é uma lista de pares `[location_obj, node_tree]`**: O endereço está em `match[0]["value"]` quando `match[0]["type"] == "absolute"` (pode ser `"file"` ou `"no address"` para regras de escopo `file`).
- **`meta.namespace` pode ser `None`** (ex.: regra `"delay execution"` retornou `namespace=None`) — usar `meta.get("namespace") or "uncategorized"`.
- **Formatos suportados**: `pe`, `dotnet`, `elf`, `sc32`, `sc64`. Para `.apk` ou scripts textuais, pular `capa` direto para o fallback (YARA + heurísticas) sem gastar subprocesso.

---

## 4. Mandiant `FLOSS` (`floss.exe` 3.2.0)

- **Binário**: `reatlas-workspace/reatlas/.venv/Scripts/floss.exe`
- **Invocação verificada**:
  - Completo: `["floss.exe", "-q", "--color", "never", "-n", "4", "-j", "<target>"]` (`rc=0`, `elapsed_ms=13665` em `hostname.exe`, `stdout_len=16579`)
  - Rápido (somente estáticas): `["floss.exe", "-q", "--color", "never", "--only", "static", "-j", "<target>"]` (<0,5s)

### Schema Real — `floss -j`
```json
{
  "analysis": {
    "enable_decoded_strings": true,
    "enable_stack_strings": true,
    "enable_static_strings": true,
    "enable_tight_strings": true,
    "functions": {
      "analyzed_decoded_strings": 18,
      "analyzed_stack_strings": 18,
      "analyzed_tight_strings": 0,
      "decoding_function_scores": {
        "5368717656": {"score": 0.812, "xrefs_to": 9}
      },
      "discovered": 35,
      "library": 13
    }
  },
  "metadata": {
    "file_path": "C:\\Windows\\System32\\hostname.exe",
    "imagebase": 5368709120,
    "language": "unknown",
    "min_length": 4,
    "runtime": {"total": 13.665, "vivisect": 8.0419, "decoded_strings": 4.0287},
    "version": "3.2.0"
  },
  "strings": {
    "static_strings": [
      {"encoding": "ASCII", "offset": 77, "string": "!This program cannot be run in DOS mode."}
    ],
    "stack_strings": [],
    "tight_strings": [],
    "decoded_strings": [],
    "language_strings": [],
    "language_strings_missed": []
  }
}
```

### Pegadinhas do `floss` 3.2.0
- **Spinner no `stderr`**: Sem `-q`, `floss` imprime animações `\ analyzing program` e linhas `INFO:` no `stderr`. Sempre passar `-q --color never` e ler apenas `stdout`.
- **Custo de Vivisect em binários grandes/empacotados**: Em `hostname.exe` (14 KB), levou 13,6s (8s no Vivisect). Em binários empacotados/VM-protegidos ou >10 MB, usar timeout controlado (`timeout_sec=120`) e, se expirar ou se o alvo não for PE/ELF, cair automaticamente para o extrator nativo UTF-8/UTF-16LE + `--only static`.
- **Sinal bônus**: `analysis.functions.decoding_function_scores` fornece um mapa `{decimal_addr_str: {"score", "xrefs_to"}}` extremamente útil para priorizar funções de decodificação de strings em `list_code_units`.

---

## 5. Ghidra Headless (`analyzeHeadless.bat` 12.2 + JDK 25)

- **Binário**: `reatlas-workspace/tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat`
- **JDK obrigatório**: `reatlas-workspace/tools/jdk25/jdk-25.0.5.1+2` (`application.java.min=25` em `Ghidra/application.properties`)
- **Ambiente filho obrigatório**:
  ```python
  env["JAVA_HOME"] = str(jdk25_home)
  env["PATH"] = f"{jdk25_home / 'bin'}{os.pathsep}{env.get('PATH', '')}"
  env["GHIDRA_HEADLESS_MAXMEM"] = "2G"
  ```

### Padrão de Invocação Persistida por `SHA-256`
1. **Primeira chamada (import + análise uma única vez)**:
   ```text
   analyzeHeadless.bat <project_dir> proj_<sha16> ^
     -import <target_path> -overwrite ^
     -analysisTimeoutPerFile 120 -max-cpu 4 ^
     -scriptPath <reatlas/adapters/ghidra_scripts> ^
     -postScript ReAtlasListFunctions.java <output_json_path>
   ```
2. **Chamadas subsequentes (`inspect_code` sob demanda — sem reanalisar!)**:
   ```text
   analyzeHeadless.bat <project_dir> proj_<sha16> ^
     -process <program_name> -noanalysis -readOnly ^
     -scriptPath <reatlas/adapters/ghidra_scripts> ^
     -postScript DecompileTarget.java <output_json_path> <unit_id>
   ```

### Pegadinhas Críticas do Ghidra 12.2 no Windows (Descobertas no Dia 1!)
1. **BUG DO `pause` EM `support/launch.bat` (linhas 45–46 e 250–254)**:
   - Quando chamado via `subprocess.run` ou PowerShell, o Windows invoca `cmd.exe /c analyzeHeadless.bat`. O `launch.bat` checa se o 2º token de `%cmdcmdline%` é `/c`, marca `DOUBLE_CLICKED=y` e executa **`pause` em qualquer erro (`ERRORLEVEL != 0`)**, imprimindo `"Pressione qualquer tecla para continuar. . . "` e travando indefinidamente!
   - **Solução validada**: `stdin=subprocess.DEVNULL` faz o comando retornar em `3,45s` sem travar.
2. **Ordem de busca do Java em `launch.bat` (linhas 134–160)**:
   - O `launch.bat` testa `java.exe` no `PATH` **antes** de ler `JAVA_HOME`. Por isso é obrigatório prepender `<tools/jdk25>\bin` ao `PATH` do subprocesso filho (não basta definir apenas `JAVA_HOME`), evitando que o `LaunchSupport` caia em `-ask` (interativo).
3. **Nunca parsear `stdout` do Ghidra**:
   - Sempre passar um caminho temporário `<output_json_path>` como argumento para `ReAtlasListFunctions.java` / `DecompileTarget.java` e ler o JSON diretamente do arquivo gerado, ficando 100% imune a logs Log4j, banners JVM e texto de `pause`.
4. **Scripts `.java` nativos (`GhidraScript`) e colisão de nomes**:
   - Ghidra 12.2 + JDK 25 compila e executa subclasses `.java` de `ghidra.app.script.GhidraScript` nativamente sem depender de Jython ou PyGhidra.
   - **Atenção**: o Ghidra 12.2 já embute um script `FunctionID/ghidra_scripts/ListFunctions.java` que tem precedência sobre `-scriptPath`; por isso nosso script usa nome exclusivo `ReAtlasListFunctions.java`.

---

## 6. JADX (`jadx.bat` 1.5.6)

- **Binário**: `C:\tools\jadx\bin\jadx.bat` (`rc=0`, `stderr_len=0` via `subprocess.run(..., shell=False, stdin=DEVNULL)`)
- **Java utilizado**: Usa o OpenJDK 21 LTS já no sistema (compatível com JADX 1.5.6).

### Flags Essenciais Verificadas (`jadx.bat --help`)
| Uso no ReAtlas | Flags Exatas |
|---|---|
| Triagem rápida de Manifest + Recursos (`analyze_apk`, sem decompilar Java) | `jadx.bat -s -d <out_dir> --log-level quiet -Pdex-input.verify-checksum=no <apk>` |
| Decompilação de classe única sob demanda (`inspect_code`) | `jadx.bat --single-class <pkg.ClassName> --single-class-output <out_file.java> --no-res --log-level quiet -Pdex-input.verify-checksum=no <apk>` |
| Exportação JSON / Call Graph (quando necessário) | `--output-format json`, `--call-graph json`, `-j 4`, `--show-bad-code` |

### Pegadinhas do `jadx.bat` no Windows
- **Checksum adulterado em APKs maliciosos**: Sempre passar `-Pdex-input.verify-checksum=no`, pois APKs ofuscados frequentemente alteram o cabeçalho DEX.
- **Proteção contra Zip Bomb**: O JADX respeita `JADX_ZIP_MAX_ENTRIES_COUNT` (padrão `100000`) — nunca ativar `JADX_DISABLE_ZIP_SECURITY` nem `JADX_DISABLE_XML_SECURITY`.
- **Cache por caso**: Armazenar a extração leve (`-s`, só recursos/manifest) em `<case_dir>/apk_cache/` para não re-extrair a cada chamada.

---

## 7. ILSpy CLI (`ilspycmd.cmd` 11.2.0.10050)

- **Binário**: `%USERPROFILE%\.dotnet\tools\ilspycmd.cmd` (`rc=0`, `stderr_len=0` via `subprocess.run(..., shell=False, stdin=DEVNULL)`)
- **Runtime**: .NET SDK `10.0.400` já instalado.

### Flags Essenciais Verificadas (`ilspycmd.cmd --help`)
| Uso no ReAtlas | Flags Exatas |
|---|---|
| Listar todos os tipos (`analyze_dotnet`, `list_code_units`) | `ilspycmd.cmd --disable-updatecheck -l cisde <assembly>` *(nota Windows `.cmd`: não usar vírgulas `c,i,s,d,e` pois o shim `.cmd` `%*` separa vírgulas e retorna vazio)* |
| Listar recursos embutidos (incl. `.g.resources`/BAML) | `ilspycmd.cmd --disable-updatecheck --list-resources <assembly>` |
| Dump JSON de tabelas ECMA-335 (`TypeDef`, `MethodDef`, `AssemblyRef`) | `ilspycmd.cmd --disable-updatecheck --dump-table TypeDef --json <assembly>` |
| Decompilar tipo específico em C# para `stdout` (`inspect_code`) | `ilspycmd.cmd --disable-updatecheck --ignore-decompilation-errors -t <Namespace.TypeName> <assembly>` |
| Decompilar membro/token único (`0x0600xxxx` ou DocID) | `ilspycmd.cmd --disable-updatecheck --ignore-decompilation-errors -m <token_or_docid> <assembly>` |
| Disassembly IL (`mode="disasm"`) | `ilspycmd.cmd --disable-updatecheck -il -t <Namespace.TypeName> <assembly>` |

### Pegadinhas do `ilspycmd.cmd` no Windows
- **Extensão `.cmd` (não `.exe`)**: No .NET 10 Windows, o shim global criado pelo `dotnet tool install -g` é `ilspycmd.cmd`. O `CapabilityRegistry` deve resolver via `shutil.which("ilspycmd")` ou testar tanto `.cmd` quanto `.exe` em `%USERPROFILE%\.dotnet\tools`.
- **Sempre passar `--disable-updatecheck`**: Evita tentativas de conexão de rede ou atrasos em chamadas repetidas.
- **Sempre passar `--ignore-decompilation-errors` em decompilação**: Assemblies ofuscados (ConfuserEx/Reactor) frequentemente têm métodos corrompidos; essa flag garante saída parcial utilizável em `stdout` e lista erros no `stderr` sem abortar o tipo inteiro.
- **`--json` funciona APENAS com `--dump-table` ou `--dump-pdb`**: Não passar `--json` junto com `-l` ou `-t`.
