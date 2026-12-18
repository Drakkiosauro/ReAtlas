<div align="center">

# ReAtlas

**Engenharia reversa defensiva e triagem de malware para agentes de IA, via MCP e CLI.**

[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/MCP-19%20ferramentas%20%2B%207%20prompts-00E676)](#ferramentas-mcp)
[![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)](LICENSE)
[![Testes](https://img.shields.io/badge/testes-143%20passando-brightgreen)](#testes)
[![YARA](https://img.shields.io/badge/regras%20YARA-55-orange)](#o-que-ele-faz)
[![Plataforma](https://img.shields.io/badge/testado%20em-Windows%2010%2F11-0078D6?logo=windows&logoColor=white)](#como-começar)
[![Codenexus](https://img.shields.io/badge/feito%20para-Codenexus-8A2BE2)](#por-que-esse-projeto-existe)

[O que ele faz](#o-que-ele-faz) ·
[Como começar](#como-começar) ·
[Ferramentas](#ferramentas-mcp) ·
[Benchmarks](#benchmarks) ·
[Arquitetura](ARCHITECTURE.md)

</div>

---

O ReAtlas é um servidor MCP com CLI para engenharia reversa defensiva e triagem de malware. Eu fiz ele para que um agente de IA consiga investigar um binário suspeito sem gastar a janela de contexto inteira com saída bruta de ferramenta, e sem inventar endereço ou string no meio do caminho.

Por baixo, ele usa as ferramentas de análise estática de sempre: LIEF, pefile, capa e FLOSS da Mandiant, Detect It Easy, radare2, Ghidra headless, JADX, ILSpy e YARA. O agente só enxerga 19 ferramentas. Cada resultado vai para o disco como evidência, o modelo recebe um resumo curto e, se precisar de mais, pagina os dados completos. Nada do que está sendo analisado é executado.

> [!IMPORTANT]
> É uma ferramenta defensiva. Faz análise estática para triagem, criação de detecções e estudo de engenharia reversa. Não roda amostra e não foi feita para isso. A única exceção é a emulação de função (veja abaixo), que vem desligada e só liga se você quiser.

## Por que esse projeto existe

Fiz o ReAtlas para ajudar a comunidade **Codenexus**. Ele não está perfeito. Tem arestas para aparar e alguns motores só foram testados de verdade no Windows. Pretendo atualizar sempre. Se algo quebrar ou parecer estranho, [abre uma issue](https://github.com/Drakkiosauro/ReAtlas/issues), que é justamente esse retorno que eu quero.

## O problema que eu queria resolver

Muito servidor MCP de engenharia reversa expõe centenas de ferramentas pequenas e devolve tudo o que o motor imprimiu. Antes do agente fazer a primeira pergunta, só a lista de ferramentas já consome dezenas de milhares de tokens. Aí uma execução do capa joga 80 KB de JSON na conversa e o modelo começa a chutar.

O ReAtlas vai pelo caminho contrário. O catálogo inteiro de ferramentas dá uns 5,8 mil tokens. Para comparar, o Arkana (308 ferramentas) fica em torno de 78,8 mil e o Reversecore_MCP (195 ferramentas) em torno de 43,7 mil, medidos do mesmo jeito. Toda resposta fica abaixo de 8 KB (limite flexível) e de 32 KB (limite rígido). Os dados brutos ficam no disco com um `evidence_id`, e o `inspect_evidence` pagina quando for preciso.

```mermaid
flowchart LR
    A[Agente de IA] -- chamada MCP --> B[Ferramenta ReAtlas]
    B --> C[Motores<br/>LIEF, capa, FLOSS,<br/>radare2, Ghidra...]
    C -- saída completa --> D[(Caso em disco<br/>evidências por SHA-256)]
    B -- resumo curto<br/>+ evidence_id --> A
    A -- inspect_evidence<br/>quando precisar --> D
    A -- conclusões com<br/>evidência citada --> E[Caderno de investigação]
```

Daí saem algumas outras decisões:

- As conclusões vão para um caderno de investigação e precisam citar IDs de evidência reais. Elas são separadas em observações, inferências e dúvidas em aberto, então o agente não consegue transformar um palpite em fato sem ninguém perceber.
- Cada investigação é uma pasta de caso identificada pelo SHA-256. Ela sobrevive à compactação de contexto e a reinícios, então dá para continuar amanhã de onde parou.
- Cada recurso tem uma cadeia de alternativas, tipo Ghidra, depois radare2, depois Capstone com LIEF. Se faltar um motor, você recebe uma resposta mais limitada que avisa que está limitada, e não um stack trace.
- Arquivos compactados são lidos em memória, com proteção contra Zip Slip e zip bomb. Subprocessos rodam com `shell=False`, sem stdin e com timeout.

## O que ele faz

- Triagem de PE, ELF e Mach-O: hashes, imphash, Rich header, seções e entropia, imports, assinaturas, overlay, TLSH e ssdeep.
- Detecção de packers e protetores (VMProtect, Themida/WinLicense, Enigma, UPX, PyInstaller, ConfuserEx), com um mapa por função do que está intacto, mutado ou virtualizado.
- Capacidades do capa mapeadas para MITRE ATT&CK e MBC, com um caminho mais rápido via YARA para arquivos grandes.
- Strings e IOCs com o FLOSS. Tem um classificador offline de legibilidade que separa texto de verdade de lixo cifrado, o que faz muita diferença em amostra protegida.
- Uma bancada de código: listar e ranquear funções, descompilar sob demanda, xrefs, grafo de chamadas, caminho entre funções, busca de bytes e de instruções. Ele também reconhece bibliotecas (FLIRT, RTTI do MSVC, pclntab do Go, Rust) para você não perder tempo lendo a CRT. Dá para renomear e comentar, e depois exportar as anotações para o radare2 ou o Ghidra.
- Emulação opcional de uma função no Unicorn, para ver na prática o que uma rotina faz (decifrar string, montar config). Vem desligada, e só você liga.
- APK/DEX de Android, assemblies .NET, scripts ofuscados (PowerShell, JS, VBS, Python, batch) e pacotes ou extensões (`.vsix`, `.crx`, `.whl`, `.jar`, `.zip`).
- 55 regras YARA escritas à mão. Ele também gera uma regra nova a partir das evidências de um caso e testa essa regra contra o alvo e contra um conjunto de arquivos benignos antes de te mostrar.
- Diff entre variantes de binário, inclusive empacotado contra dump desempacotado.
- Varredura de pasta: dá uma nota de 0 a 100 para cada arquivo suspeito e agrupa por imphash e por família YARA.
- Uma base de conhecimento local que acha casos parecidos que você já analisou e reaproveita nomes de função, sempre marcados como inferência.
- Relatórios em Markdown, HTML offline e STIX 2, além de um painel web simples, só de leitura (`reatlas ui`), que escuta apenas em 127.0.0.1.
- Instalação dos motores externos com um comando só (`reatlas setup-tools`), com checksum conferido.

<table>
  <tr>
    <td align="center" width="50%">
      <a href="docs/sample_report.html"><img src="docs/images/sample_report.png" alt="Relatório de caso"></a>
      <br><sub>Relatório de caso em HTML offline (<a href="docs/sample_report.html">abrir</a>)</sub>
    </td>
    <td align="center" width="50%">
      <a href="docs/sample_diff.html"><img src="docs/images/sample_diff.png" alt="Diff entre binários"></a>
      <br><sub>Diff estrutural entre dois binários (<a href="docs/sample_diff.html">abrir</a>)</sub>
    </td>
  </tr>
</table>

## Ferramentas MCP

| Área | Ferramentas |
|---|---|
| Caso e fluxo | `case_manage`, `get_playbook`, `notebook_record`, `inspect_evidence`, `capabilities_status` |
| Triagem | `triage_binary`, `detect_protections`, `scan_yara`, `analyze_capabilities`, `extract_strings_iocs`, `reputation_lookup` |
| Código | `list_code_units`, `inspect_code`, `code_workbench` |
| Plataformas | `analyze_apk`, `analyze_dotnet` |
| Vários artefatos | `hunt_directory`, `extract_embedded`, `diff_binaries` |

Também tem sete prompts de playbook que guiam o agente por uma análise em fases: `playbook_native_pe_elf`, `playbook_packed_or_vm_protected`, `playbook_dotnet_assembly`, `playbook_android_apk`, `playbook_obfuscated_script`, `playbook_archive_or_extension` e `playbook_malware_triage_rapid`.

## Novidades

- **`reatlas setup-tools`**: baixa e organiza todos os motores externos (JDK 25, Ghidra, radare2, DIE, capa-rules/sigs, JADX, UPX, 7-Zip, ilspycmd) na pasta que o ReAtlas já procura. Mostra o plano antes, pula o que você já tem, confere o SHA-256 e retoma downloads que caíram.
- **Emulação de função (opt-in)**: `code_workbench(action="emulate")` roda uma função PE x86/x64 no Unicorn, isolada e sem syscalls reais, e devolve o retorno, as APIs chamadas e as strings decifradas. Vem desligada, e só liga com `REATLAS_ENABLE_EMULATION=1`.
- **JADX sem Java no sistema**: usa o JDK 25 baixado pelo `setup-tools`.
- **README** com os requisitos completos e a tabela de motores.

## Como começar

Você precisa de Python 3.11 ou mais novo e do [`uv`](https://docs.astral.sh/uv/). Eu desenvolvo no Windows 10/11. O núcleo em Python deve funcionar em outros sistemas, mas foi no Windows que ele foi bem testado.

> [!NOTE]
> O `flare-floss` depende do `binary2strings`, que pode precisar do [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) para compilar no Windows. Se o `uv sync` falhar nesse pacote, instale o Build Tools e rode de novo.

Só com isso todas as ferramentas já respondem. O que faltar cai numa alternativa mais limitada, e a resposta avisa. Para ter tudo completo (descompilação, xrefs, regras do capa etc.), rode o `setup-tools`, que baixa todos os motores externos de uma vez.

```bash
git clone https://github.com/Drakkiosauro/ReAtlas.git
cd ReAtlas
uv sync --extra dev          # cria o .venv com o ReAtlas e os motores em Python (capa, FLOSS, LIEF, YARA...)
uv run reatlas setup-tools   # baixa Ghidra, JDK 25, radare2, DIE, capa-rules/sigs, JADX, ilspycmd, UPX e 7-Zip
uv run reatlas doctor        # mostra quais motores ele achou e quais alternativas estão em uso
uv run reatlas triage C:\Windows\System32\hostname.exe
```

O `setup-tools` mostra o plano (versão e tamanho de cada coisa, uns 800 MB no total, quase tudo Ghidra) e pede confirmação antes de baixar. Ele pula o que você já tem, confere o SHA-256 publicado por cada projeto e coloca tudo na pasta `tools/` que o ReAtlas já procura, então não precisa configurar variável nenhuma. Opções úteis: `--dry-run` (só mostra o plano), `--only ghidra,jadx`, `--skip ghidra`, `--force` (reinstala) e `--tools-dir <pasta>`.

Para ligar num cliente MCP (ele faz backup da sua configuração em `.bak` antes):

```bash
uv run reatlas install-mcp --client claude --dry-run    # mostra o que seria escrito
uv run reatlas install-mcp --client claude --apply      # também: cursor, vscode, antigravity, generic
uv run reatlas install-skill --apply                    # skill opcional para o agente
```

<details>
<summary><b>Motores externos (opcionais)</b></summary>

<br>

Os motores em Python funcionam de cara. O jeito fácil de ter o resto é `uv run reatlas setup-tools`. Se preferir instalar na mão, coloque estes numa pasta `tools/` ao lado do projeto, ou aponte a variável de ambiente para onde eles estiverem:

| Motor | Para que serve | Variável |
|---|---|---|
| Detect It Easy (`diec`) | detectar compilador e packer | `REATLAS_DIEC_PATH` |
| radare2 | funções, xrefs, bancada | `REATLAS_R2_PATH` ou `REATLAS_TOOLS_DIR` |
| Ghidra 12.x + JDK 25 | descompilação | `REATLAS_GHIDRA_HOME`, `REATLAS_GHIDRA_JAVA_HOME` |
| capa-rules / capa-sigs | regras do capa e assinaturas FLIRT | `REATLAS_CAPA_RULES_DIR`, `REATLAS_CAPA_SIGS_DIR` |
| JADX | descompilar APK | `REATLAS_JADX_PATH` |
| ilspycmd | descompilar .NET | `REATLAS_ILSPY_PATH` |
| `upx`, `7z`, `pycdc` | mais extratores no `extract_embedded` | `PATH` |
| `unicorn` (extra `emu`) | emulação de função, opt-in | `REATLAS_ENABLE_EMULATION=1` |

Rode `uv run reatlas doctor` para ver o que ele achou e o que ainda falta. O `pycdc` não tem binário oficial, então o `setup-tools` não baixa ele. O `ilspycmd` precisa do [.NET SDK](https://dotnet.microsoft.com/download) instalado. No Linux e no macOS, o `setup-tools` baixa JDK, Ghidra, capa-rules/sigs e JADX, e avisa como instalar o resto pelo gerenciador de pacotes.

Os casos e a base de conhecimento ficam em `~/.reatlas` (dá para mudar com `REATLAS_HOME`). A consulta de reputação online fica desligada até você definir `REATLAS_VT_API_KEY` ou `REATLAS_MB_API_KEY`, e mesmo assim só o hash é enviado, nunca o arquivo.

</details>

<details>
<summary><b>Emulação de função (desligada por padrão)</b></summary>

<br>

Para quando você quer ir fundo num `.exe` e ver o que uma função faz de verdade, tipo a rotina que decifra a config. O `code_workbench(action="emulate")` roda **uma** função PE x86/x64 dentro do emulador Unicorn. Nada roda na CPU da sua máquina, as APIs do Windows viram stubs que só anotam a chamada, `syscall`/`int` param tudo e tem teto de instruções e de tempo. Você recebe o valor de retorno, as APIs chamadas, a memória escrita e as strings que apareceram decifradas.

Ela vem **desligada**. O agente não consegue ligar sozinho, só você:

```bash
uv sync --extra dev --extra emu          # instala o unicorn
# defina REATLAS_ENABLE_EMULATION=1 no ambiente do servidor MCP / da CLI e reinicie
uv run reatlas wb emulate --case-id <id> --address 0x140001000 --arg buf:64 --arg hex:1f2e3d --arg 3
```

Argumentos aceitos: inteiro, `0x..`, `str:texto`, `wstr:texto`, `hex:..` ou `buf:N` (buffer zerado de saída). O resultado é emulação, não execução real, então entra no caderno como inferência.

</details>

<details>
<summary><b>Comandos da CLI</b></summary>

<br>

Toda ferramenta MCP também tem um comando na CLI:

```bash
reatlas case open amostra.exe                  # abre ou reaproveita um caso pelo SHA-256
reatlas protections amostra.exe
reatlas capa amostra.exe
reatlas units amostra.exe
reatlas inspect amostra.exe <funcao>
reatlas wb ...                                 # bancada: xrefs, caminhos de chamada, busca
reatlas diff a.exe b.exe
reatlas hunt ./pasta_suspeita
reatlas yara-gen <case_id>
reatlas case export <case_id> --format html    # json, markdown, html ou stix
reatlas ui                                     # painel em 127.0.0.1
```

O resto está em `reatlas --help` e `reatlas <comando> --help`.

</details>

## Benchmarks

Todo número do benchmark vem de medição, nenhum é estimativa. Para reproduzir, rode `python scripts/benchmark_reatlas.py` (ele espera os repositórios de referência clonados em `../refs/`).

Tamanho do catálogo de ferramentas, contando nomes, descrições e esquemas de entrada em JSON compacto, com tokens ≈ caracteres / 4:

| Servidor | Ferramentas | Bytes | ≈ Tokens | |
|---|---:|---:|---:|---|
| **ReAtlas** (atual) | 19 | 23.269 | **5.817** | `██` |
| Reversecore_MCP | 195 | 174.790 | 43.680 | `███████████████` |
| Arkana | 308 | 315.577 | 78.805 | `███████████████████████████` |

No conjunto de teste do benchmark, os resumos enviados ao modelo ficaram 82,6% menores que as evidências brutas guardadas no disco, e nenhuma resposta passou do limite. As regras YARA não tiveram nenhum falso positivo no conjunto benigno.

As tabelas completas estão em [`docs/BENCHMARK.md`](docs/BENCHMARK.md) e no [relatório visual](docs/benchmark_report.html). Eles foram gerados numa versão anterior, com 14 ferramentas, então rode o script de novo se quiser números atualizados.

## Estrutura do projeto

```
reatlas/
├── adapters/      # integração com os motores externos (Ghidra, radare2, DIE, JADX, ILSpy...)
├── analyzers/     # triagem, proteções, capa, strings, código, APK, .NET, scripts, pacotes, diff, geração de YARA
├── core/          # configuração, registro de motores, execução segura de subprocessos, esquemas, E/S
├── state/         # casos, evidências, caderno, grafo de conhecimento, pistas, índice da base, relatórios
├── mcp_server/    # registro das ferramentas e prompts MCP
├── cli/           # CLI em Typer, instaladores, painel web local
├── playbooks/     # playbooks em fases (também servidos como prompts MCP)
├── rules/         # as regras YARA escritas à mão
└── kb/            # bases de conhecimento offline (notas de WinAPI, bibliotecas, legibilidade)
```

O desenho detalhado (esquemas, limites, cadeias de alternativas, regras de segurança) está no [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Testes

```bash
uv run pytest
```

Os testes usam arquivos sintéticos e alguns binários do próprio Windows. O que depende de motor externo é pulado se o motor não estiver instalado. A suíte completa leva uns 9 minutos na minha máquina, a maior parte por causa do Ghidra iniciando do zero.

## Licença

[MIT](LICENSE) © Drakkiosauro. Os motores externos e pacotes de regras (capa-rules, Ghidra, radare2 e os outros) não vêm junto e seguem as licenças deles.

<div align="center">
<sub>Feito para a comunidade Codenexus. Está longe de pronto, e é por isso que continua sendo atualizado.</sub>
</div>
