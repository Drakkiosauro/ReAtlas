"""Build `reatlas/kb/winapi.yaml` (Bloco 13, D4) from the local capa-rules checkout + hand curation.

Run at development time only (offline):  .venv/Scripts/python.exe scripts/build_winapi_kb.py

For every Win32/NT API referenced by an `api:` feature in `tools/capa-rules/**.yml` we aggregate the capa rule names,
namespaces, ATT&CK and MBC tags. The ~300 most-referenced APIs (plus every API in CURATED) are written out.
Descriptions are our own words: CURATED entries carry `description_source: curated`; the rest get a short generated
sentence built from the category and the capa rule names (`description_source: generated_from_capa_rule_names`).
No Microsoft documentation text is copied.
"""

from __future__ import annotations

import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT.parent / "tools" / "capa-rules"
OUT = ROOT / "reatlas" / "kb" / "winapi.yaml"
TOP_N = 300

CATEGORY_BY_NAMESPACE = [
    ("anti-analysis", "anti_analysis"),
    ("collection", "collection"),
    ("communication", "network"),
    ("data-manipulation/encryption", "crypto"),
    ("data-manipulation/hashing", "crypto"),
    ("data-manipulation/encoding", "encoding"),
    ("data-manipulation", "data_manipulation"),
    ("executable", "executable_format"),
    ("host-interaction/process/inject", "process_injection"),
    ("host-interaction/process", "process"),
    ("host-interaction/thread", "thread"),
    ("host-interaction/registry", "registry"),
    ("host-interaction/service", "service"),
    ("host-interaction/file-system", "filesystem"),
    ("host-interaction/driver", "driver"),
    ("host-interaction/gui", "gui"),
    ("host-interaction/hardware", "hardware"),
    ("host-interaction/session", "session"),
    ("host-interaction/os", "system_info"),
    ("host-interaction", "host"),
    ("impact", "impact"),
    ("linking/runtime-linking", "dynamic_linking"),
    ("linking", "dynamic_linking"),
    ("load-code", "code_loading"),
    ("persistence", "persistence"),
    ("lib", "library"),
    ("runtime", "runtime"),
    ("exploitation", "exploitation"),
    ("internal", "internal"),
    ("nursery", "nursery"),
]

WATCH_BY_CATEGORY = {
    "anti_analysis": "Verifique o que acontece quando a checagem dispara (saída precoce, caminho alternativo, sleep).",
    "collection": "Siga o buffer coletado até o ponto de gravação ou envio (arquivo, rede, pipe).",
    "network": "Recupere host/URL/porta e o buffer enviado; procure a rotina que monta o protocolo.",
    "crypto": "Ache chave/IV e a origem do blob; decifre a configuração estaticamente se a chave for constante.",
    "encoding": "Identifique o alfabeto/tabela e decodifique as constantes referenciadas.",
    "process_injection": "Correlacione alocação, escrita e execução remota no mesmo processo alvo (handle).",
    "process": "Recupere a linha de comando/caminho executado e o processo alvo.",
    "thread": "Veja a rotina de início da thread e quem a cria.",
    "registry": "Recupere chave/valor e os dados gravados; chaves Run/Services indicam persistência.",
    "service": "Recupere nome, binário e tipo de início do serviço.",
    "filesystem": "Recupere caminhos (constantes ou montados) e o conteúdo lido/gravado.",
    "driver": "Recupere o nome do dispositivo e os códigos IOCTL usados.",
    "gui": "Hooks/janelas ocultas podem indicar keylogging ou overlay.",
    "hardware": "Coleta de identificadores de hardware (fingerprinting/HWID).",
    "session": "Enumeração de usuários/sessões e troca de contexto de segurança.",
    "system_info": "Fingerprinting do host; veja para onde as informações vão.",
    "host": "Interação genérica com o sistema; avalie o contexto do chamador.",
    "impact": "Ações destrutivas ou de interrupção; confirme alvos e condições.",
    "dynamic_linking": "Recupere os nomes passados (strings/hashes) para mapear imports ocultos.",
    "code_loading": "Siga o buffer carregado/executado: pode ser payload desempacotado.",
    "persistence": "Recupere o mecanismo e o caminho persistido.",
    "executable_format": "Parsing/geração de PE; possível loader ou infector.",
    "exploitation": "Primitivas de exploração; confirme o alvo e as condições.",
}

# Own-words curation: (category, description, important params, what to watch, extra ATT&CK)
CURATED: dict[str, tuple[str, str, list[str], str, list[str]]] = {
    "CryptUnprotectData": ("crypto", "Decifra um blob protegido por DPAPI no contexto do usuário atual.", ["pDataIn", "pOptionalEntropy", "pDataOut"], "Origem do blob (Login Data/Cookies de navegadores, credenciais salvas) e destino do texto claro.", ["T1555.003"]),
    "CryptProtectData": ("crypto", "Cifra dados com DPAPI vinculados ao usuário/máquina.", ["pDataIn", "pOptionalEntropy"], "O que é protegido e onde é guardado.", []),
    "BCryptDecrypt": ("crypto", "Decifra um buffer com uma chave CNG (BCrypt).", ["hKey", "pbInput", "pbIV", "pbOutput"], "Chave importada (BCryptImportKey/GenerateSymmetricKey) e IV; configuração cifrada.", ["T1140"]),
    "BCryptEncrypt": ("crypto", "Cifra um buffer com uma chave CNG.", ["hKey", "pbInput", "pbIV"], "Dados cifrados antes de exfiltrar ou sobrescrever arquivos.", []),
    "CryptDecrypt": ("crypto", "Decifra dados com a CryptoAPI legada.", ["hKey", "pbData"], "Origem da chave (CryptImportKey/CryptDeriveKey).", ["T1140"]),
    "CryptEncrypt": ("crypto", "Cifra dados com a CryptoAPI legada.", ["hKey", "pbData"], "Uso em ransomware ou em canal C2 cifrado.", []),
    "CryptAcquireContext": ("crypto", "Abre um provedor criptográfico da CryptoAPI.", ["szProvider", "dwProvType"], "Tipo do provedor indica algoritmo (RSA/AES).", []),
    "CryptStringToBinary": ("encoding", "Converte texto (Base64/hex) em binário.", ["pszString", "dwFlags"], "Strings Base64 decodificadas em runtime (config, payload).", ["T1140"]),
    "VirtualAlloc": ("code_loading", "Reserva/compromete memória no processo atual.", ["lpAddress", "dwSize", "flProtect"], "Proteção RWX/RX e se o buffer recebe código depois (unpacking/shellcode).", []),
    "VirtualAllocEx": ("process_injection", "Aloca memória em outro processo.", ["hProcess", "dwSize", "flProtect"], "Sequência com WriteProcessMemory + CreateRemoteThread/QueueUserAPC no mesmo handle.", ["T1055"]),
    "VirtualProtect": ("code_loading", "Muda a proteção de páginas do processo atual.", ["lpAddress", "flNewProtect"], "Transição para executável após escrita: desempacotamento ou patch em memória.", []),
    "VirtualProtectEx": ("process_injection", "Muda a proteção de páginas em outro processo.", ["hProcess", "flNewProtect"], "Patching remoto ou preparação de injeção.", ["T1055"]),
    "WriteProcessMemory": ("process_injection", "Escreve bytes na memória de outro processo.", ["hProcess", "lpBaseAddress", "lpBuffer"], "Conteúdo escrito (PE/shellcode) e processo alvo.", ["T1055"]),
    "ReadProcessMemory": ("process", "Lê memória de outro processo.", ["hProcess", "lpBaseAddress"], "Leitura de LSASS/navegadores ou de jogos (cheats externos).", []),
    "CreateRemoteThread": ("process_injection", "Inicia uma thread em outro processo.", ["hProcess", "lpStartAddress"], "Endereço inicial apontando para memória escrita antes (injeção clássica).", ["T1055"]),
    "NtCreateThreadEx": ("process_injection", "Variante nativa de criação de thread (local ou remota).", ["ProcessHandle", "StartRoutine"], "Uso direto da API nativa para evitar hooks.", ["T1055"]),
    "QueueUserAPC": ("process_injection", "Enfileira uma APC numa thread.", ["pfnAPC", "hThread"], "APC injection/early bird em processo suspenso.", ["T1055.004"]),
    "NtUnmapViewOfSection": ("process_injection", "Desmapeia uma seção da memória de um processo.", ["ProcessHandle", "BaseAddress"], "Process hollowing: seguido de alocação e escrita da nova imagem.", ["T1055.012"]),
    "SetThreadContext": ("process_injection", "Altera registradores de uma thread.", ["hThread", "lpContext"], "Redireciona RIP/EIP para código injetado (hollowing/thread hijack).", ["T1055.003"]),
    "OpenProcess": ("process", "Obtém handle para outro processo.", ["dwDesiredAccess", "dwProcessId"], "Direitos pedidos (PROCESS_ALL_ACCESS/VM_WRITE) e como o PID foi encontrado.", []),
    "CreateProcess": ("process", "Cria um processo.", ["lpApplicationName", "lpCommandLine", "dwCreationFlags"], "CREATE_SUSPENDED (hollowing) e a linha de comando.", ["T1106"]),
    "ShellExecute": ("process", "Abre arquivo/URL/comando pelo shell.", ["lpVerb", "lpFile", "lpParameters"], "Verbo 'runas' (elevação), URLs abertas e comandos.", ["T1106"]),
    "ShellExecuteEx": ("process", "Versão estendida do ShellExecute.", ["lpVerb", "lpFile"], "Verbo 'runas' e ocultação da janela.", ["T1106"]),
    "WinExec": ("process", "Executa um comando (API legada).", ["lpCmdLine"], "Comando executado.", ["T1106"]),
    "CreateToolhelp32Snapshot": ("process", "Tira um snapshot de processos/threads/módulos.", ["dwFlags", "th32ProcessID"], "Enumeração para achar alvo de injeção ou ferramentas de análise.", ["T1057"]),
    "Process32First": ("process", "Inicia a enumeração de processos.", ["hSnapshot"], "Nomes de processo comparados (alvo ou anti-análise).", ["T1057"]),
    "Process32Next": ("process", "Continua a enumeração de processos.", ["hSnapshot"], "Nomes de processo comparados.", ["T1057"]),
    "TerminateProcess": ("process", "Encerra um processo.", ["hProcess"], "Encerramento de AV/ferramentas ou de si mesmo.", []),
    "LoadLibrary": ("dynamic_linking", "Carrega uma DLL em runtime.", ["lpLibFileName"], "DLLs carregadas por nome montado/cifrado.", []),
    "LoadLibraryEx": ("dynamic_linking", "Carrega DLL com flags.", ["lpLibFileName", "dwFlags"], "Carregamento como dado (resource) ou de caminho incomum.", []),
    "GetProcAddress": ("dynamic_linking", "Resolve o endereço de uma função exportada.", ["hModule", "lpProcName"], "Lista de nomes resolvidos (imports ocultos).", ["T1106"]),
    "LdrLoadDll": ("dynamic_linking", "Carregamento de DLL pela API nativa.", ["DllName"], "Contorno de hooks em LoadLibrary.", []),
    "GetModuleHandle": ("dynamic_linking", "Obtém handle de módulo já carregado.", ["lpModuleName"], "Checagem de DLLs de sandbox/AV.", []),
    "IsDebuggerPresent": ("anti_analysis", "Indica se há depurador anexado ao processo.", [], "Desvio de fluxo quando retorna verdadeiro.", ["T1622"]),
    "CheckRemoteDebuggerPresent": ("anti_analysis", "Verifica depurador em um processo.", ["hProcess"], "Desvio de fluxo/saída.", ["T1622"]),
    "NtQueryInformationProcess": ("anti_analysis", "Consulta informações internas de processo.", ["ProcessInformationClass"], "Classes 7/0x1E/0x1F (debug port/object/flags): anti-debug.", ["T1622"]),
    "OutputDebugString": ("anti_analysis", "Envia texto ao depurador.", ["lpOutputString"], "Truques anti-debug baseados em erro/tempo.", []),
    "GetTickCount": ("anti_analysis", "Contador de milissegundos desde o boot.", [], "Medições de tempo para detectar depuração/sandbox.", ["T1497.003"]),
    "QueryPerformanceCounter": ("anti_analysis", "Contador de alta resolução.", ["lpPerformanceCount"], "Timing anti-debug.", ["T1497.003"]),
    "Sleep": ("anti_analysis", "Suspende a thread por um intervalo.", ["dwMilliseconds"], "Esperas longas para driblar sandbox.", ["T1497.003"]),
    "SetWindowsHookEx": ("collection", "Instala um hook de mensagens/teclado/mouse.", ["idHook", "lpfn", "dwThreadId"], "idHook=13 (WH_KEYBOARD_LL) indica keylogger; dwThreadId=0 = global.", ["T1056.001"]),
    "GetAsyncKeyState": ("collection", "Lê o estado de uma tecla.", ["vKey"], "Polling em laço: keylogging (ou hotkeys de cheat).", ["T1056.001"]),
    "GetKeyState": ("collection", "Lê o estado de uma tecla na fila da thread.", ["nVirtKey"], "Keylogging.", ["T1056.001"]),
    "GetClipboardData": ("collection", "Lê dados da área de transferência.", ["uFormat"], "Clipper de carteiras cripto.", ["T1115"]),
    "SetClipboardData": ("collection", "Grava dados na área de transferência.", ["uFormat", "hMem"], "Substituição de endereços (clipper).", ["T1115"]),
    "BitBlt": ("collection", "Copia bits de um DC para outro.", ["hdcDest", "hdcSrc"], "Captura de tela quando a origem é o DC da tela.", ["T1113"]),
    "GetDC": ("collection", "Obtém o device context de janela/tela.", ["hWnd"], "hWnd NULL = tela inteira (screenshot).", ["T1113"]),
    "InternetOpen": ("network", "Inicializa o WinINet.", ["lpszAgent"], "User-Agent usado (IOC).", ["T1071.001"]),
    "InternetOpenUrl": ("network", "Abre uma URL HTTP/FTP.", ["lpszUrl", "lpszHeaders"], "URL e cabeçalhos (C2/download).", ["T1071.001", "T1105"]),
    "InternetConnect": ("network", "Conecta a um servidor HTTP/FTP.", ["lpszServerName", "nServerPort"], "Host/porta do C2.", ["T1071.001"]),
    "HttpOpenRequest": ("network", "Cria uma requisição HTTP (WinINet).", ["lpszVerb", "lpszObjectName"], "Verbo e caminho.", ["T1071.001"]),
    "HttpSendRequest": ("network", "Envia a requisição HTTP (WinINet).", ["hRequest", "lpOptional"], "Corpo enviado (exfiltração).", ["T1071.001", "T1041"]),
    "InternetReadFile": ("network", "Lê a resposta de uma requisição WinINet.", ["hFile", "lpBuffer"], "Destino do conteúdo baixado (payload/config).", ["T1105"]),
    "WinHttpOpen": ("network", "Inicializa uma sessão WinHTTP.", ["pszAgentW"], "User-Agent.", ["T1071.001"]),
    "WinHttpConnect": ("network", "Define o servidor alvo WinHTTP.", ["pswzServerName", "nServerPort"], "Host/porta.", ["T1071.001"]),
    "WinHttpOpenRequest": ("network", "Cria requisição WinHTTP.", ["pwszVerb", "pwszObjectName"], "Verbo e caminho.", ["T1071.001"]),
    "WinHttpSendRequest": ("network", "Envia requisição WinHTTP.", ["hRequest", "lpOptional"], "Corpo/cabeçalhos enviados.", ["T1071.001", "T1041"]),
    "WinHttpReadData": ("network", "Lê a resposta WinHTTP.", ["hRequest", "lpBuffer"], "O que é feito com a resposta.", ["T1105"]),
    "URLDownloadToFile": ("network", "Baixa uma URL para arquivo.", ["szURL", "szFileName"], "URL e caminho gravado (dropper).", ["T1105"]),
    "WSAStartup": ("network", "Inicializa Winsock.", ["wVersionRequested"], "Indica socket bruto; procure connect/send.", []),
    "connect": ("network", "Conecta um socket a um endereço remoto.", ["s", "name"], "Endereço/porta (sockaddr) do servidor.", ["T1095"]),
    "send": ("network", "Envia dados por socket.", ["s", "buf", "len"], "Conteúdo enviado.", ["T1041"]),
    "recv": ("network", "Recebe dados por socket.", ["s", "buf"], "Comandos recebidos (parser de C2).", []),
    "gethostbyname": ("network", "Resolve nome DNS (API legada).", ["name"], "Domínio resolvido.", []),
    "getaddrinfo": ("network", "Resolve nome DNS.", ["pNodeName", "pServiceName"], "Domínio/porta.", []),
    "DnsQuery": ("network", "Consulta DNS direta.", ["pszName", "wType"], "Tipo TXT pode indicar C2 via DNS.", ["T1071.004"]),
    "RegSetValueEx": ("registry", "Grava um valor no registro.", ["hKey", "lpValueName", "lpData"], "Chaves Run/RunOnce/Services e dados gravados.", ["T1112", "T1547.001"]),
    "RegCreateKeyEx": ("registry", "Cria/abre chave do registro.", ["hKey", "lpSubKey"], "Subchave criada.", ["T1112"]),
    "RegOpenKeyEx": ("registry", "Abre chave do registro.", ["hKey", "lpSubKey"], "Leitura de configuração/fingerprinting.", ["T1012"]),
    "RegQueryValueEx": ("registry", "Lê valor do registro.", ["lpValueName"], "Valores lidos (MachineGuid, ProductName...).", ["T1012"]),
    "RegDeleteValue": ("registry", "Apaga valor do registro.", ["lpValueName"], "Limpeza de rastros.", ["T1112"]),
    "CreateService": ("service", "Cria um serviço do Windows.", ["lpServiceName", "lpBinaryPathName", "dwStartType"], "Binário e tipo de início (persistência/driver).", ["T1543.003"]),
    "OpenSCManager": ("service", "Abre o gerenciador de serviços.", ["dwDesiredAccess"], "Precede criação/alteração de serviços.", []),
    "StartService": ("service", "Inicia um serviço.", ["hService"], "Carga de driver/serviço recém-criado.", ["T1569.002"]),
    "DeviceIoControl": ("driver", "Envia um IOCTL a um driver.", ["hDevice", "dwIoControlCode", "lpInBuffer"], "Driver alvo e códigos IOCTL (BYOVD, leitura de memória de kernel).", ["T1068"]),
    "CreateFile": ("filesystem", "Abre/cria arquivo, pipe ou dispositivo.", ["lpFileName", "dwDesiredAccess", "dwCreationDisposition"], "Caminhos de credenciais, \\\\.\\ (dispositivos) e pipes.", []),
    "WriteFile": ("filesystem", "Grava em arquivo/pipe/dispositivo.", ["hFile", "lpBuffer"], "Payload gravado (dropper) ou dados coletados.", []),
    "ReadFile": ("filesystem", "Lê de arquivo/pipe/dispositivo.", ["hFile", "lpBuffer"], "Arquivos sensíveis lidos.", []),
    "DeleteFile": ("filesystem", "Apaga um arquivo.", ["lpFileName"], "Autoexclusão/limpeza.", ["T1070.004"]),
    "MoveFileEx": ("filesystem", "Move/renomeia arquivo, inclusive no reboot.", ["lpExistingFileName", "dwFlags"], "MOVEFILE_DELAY_UNTIL_REBOOT (persistência/limpeza).", []),
    "CopyFile": ("filesystem", "Copia um arquivo.", ["lpExistingFileName", "lpNewFileName"], "Cópia de si mesmo para pastas de persistência.", []),
    "FindFirstFile": ("filesystem", "Inicia enumeração de arquivos.", ["lpFileName"], "Máscaras buscadas (documentos, carteiras).", ["T1083"]),
    "FindNextFile": ("filesystem", "Continua enumeração de arquivos.", ["hFindFile"], "Varredura de diretórios.", ["T1083"]),
    "GetTempPath": ("filesystem", "Obtém a pasta temporária.", [], "Local de drop.", []),
    "SHGetFolderPath": ("filesystem", "Obtém pasta especial (AppData, Startup...).", ["csidl"], "CSIDL de AppData/Startup (credenciais, persistência).", []),
    "SHGetKnownFolderPath": ("filesystem", "Obtém pasta conhecida por GUID.", ["rfid"], "FOLDERID de AppData/Startup.", []),
    "GetComputerName": ("system_info", "Obtém o nome do computador.", [], "Fingerprint enviado ao C2.", ["T1082"]),
    "GetUserName": ("system_info", "Obtém o nome do usuário.", [], "Fingerprint enviado ao C2.", ["T1033"]),
    "GetVolumeInformation": ("system_info", "Obtém dados do volume (serial).", ["lpRootPathName"], "Serial usado como HWID.", ["T1082"]),
    "GetSystemInfo": ("system_info", "Obtém informações de CPU/memória.", [], "Checagem de VM (poucos núcleos).", ["T1082"]),
    "GlobalMemoryStatusEx": ("system_info", "Obtém memória física.", [], "Checagem de VM (pouca RAM).", ["T1497.001"]),
    "AdjustTokenPrivileges": ("session", "Habilita/desabilita privilégios do token.", ["TokenHandle", "NewState"], "SeDebugPrivilege (acesso a outros processos).", ["T1134"]),
    "OpenProcessToken": ("session", "Abre o token de um processo.", ["ProcessHandle", "DesiredAccess"], "Precede ajuste de privilégios ou roubo de token.", ["T1134"]),
    "LookupPrivilegeValue": ("session", "Converte nome de privilégio em LUID.", ["lpName"], "Nome do privilégio pedido.", ["T1134"]),
    "ImpersonateLoggedOnUser": ("session", "Assume o contexto de segurança de outro usuário.", ["hToken"], "Roubo de token.", ["T1134.001"]),
    "CreateMutex": ("host", "Cria/abre um mutex nomeado.", ["lpName"], "Nome do mutex é bom IOC (instância única).", []),
    "OpenMutex": ("host", "Abre mutex existente.", ["lpName"], "Checagem de infecção prévia.", []),
    "FindWindow": ("gui", "Procura janela por classe/título.", ["lpClassName", "lpWindowName"], "Títulos de ferramentas de análise ou do jogo alvo.", []),
    "ShowWindow": ("gui", "Muda a visibilidade de uma janela.", ["nCmdShow"], "SW_HIDE em console/janela própria.", ["T1564.003"]),
    "D3D11CreateDeviceAndSwapChain": ("gui", "Cria dispositivo Direct3D 11 e swap chain.", ["pSwapChainDesc"], "Overlay gráfico (ImGui) — comum em cheats externos.", []),
    "NtQuerySystemInformation": ("system_info", "Consulta informações do sistema (API nativa).", ["SystemInformationClass"], "Enumeração de processos/módulos/handles sem APIs documentadas.", ["T1057"]),
    "RtlDecompressBuffer": ("code_loading", "Descomprime buffer (LZNT1/Xpress).", ["CompressionFormat", "CompressedBuffer"], "Payload comprimido embutido.", ["T1140"]),
    "FindResource": ("code_loading", "Localiza um recurso no módulo.", ["lpName", "lpType"], "Recurso RCDATA com payload/config.", []),
    "LoadResource": ("code_loading", "Carrega um recurso.", ["hResInfo"], "Buffer do recurso decifrado/descomprimido depois.", []),
    "CreateFileMapping": ("code_loading", "Cria seção de memória compartilhada.", ["flProtect"], "Mapeamento executável (injeção via seção).", []),
    "MapViewOfFile": ("code_loading", "Mapeia uma seção na memória.", ["hFileMappingObject"], "Visão executável (injeção/loader).", []),
    "NtMapViewOfSection": ("process_injection", "Mapeia seção em um processo (API nativa).", ["ProcessHandle", "Win32Protect"], "Injeção via seção compartilhada.", ["T1055"]),
    "WTSEnumerateSessions": ("session", "Enumera sessões de terminal.", [], "Alvo de injeção em sessão interativa.", []),
    "NetUserAdd": ("session", "Cria conta de usuário.", ["buf"], "Contas criadas (persistência).", ["T1136.001"]),
    "CoCreateInstance": ("host", "Instancia objeto COM.", ["rclsid", "riid"], "CLSIDs de Task Scheduler/WMI/BITS (persistência/execução).", []),
    "GetForegroundWindow": ("collection", "Obtém a janela em primeiro plano.", [], "Registro do título ativo junto com teclas (keylogger).", ["T1010"]),
    "MessageBox": ("gui", "Exibe caixa de mensagem.", ["lpText", "lpCaption"], "Textos de isca/erro falso.", []),
}

_API_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,63}$")


def _walk_apis(node, out: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "api" and isinstance(v, str):
                out.append(v)
            else:
                _walk_apis(v, out)
    elif isinstance(node, list):
        for x in node:
            _walk_apis(x, out)


def _base(api: str) -> tuple[str, str | None]:
    dll = None
    if "::" in api or api.startswith("System."):
        return "", None
    if "." in api:
        dll, api = api.rsplit(".", 1)
    if not _API_RE.match(api):
        return "", None
    return api, (dll.lower() if dll else None)


def _category(namespaces: Counter) -> str:
    votes: Counter = Counter()
    for ns, n in namespaces.items():
        for prefix, cat in CATEGORY_BY_NAMESPACE:
            if ns.startswith(prefix):
                votes[cat] += n
                break
    for cat, _ in votes.most_common():
        if cat not in ("internal", "nursery", "library", "runtime"):
            return cat
    return votes.most_common(1)[0][0] if votes else "host"


def main() -> int:
    if not RULES.is_dir():
        print(f"capa-rules not found at {RULES}", file=sys.stderr)
        return 1
    agg: dict[str, dict] = defaultdict(lambda: {"rules": set(), "ns": Counter(), "attack": set(), "mbc": set(), "dlls": set()})
    for yml in RULES.rglob("*.yml"):
        try:
            doc = yaml.safe_load(yml.read_text(encoding="utf-8"))
        except Exception:
            continue
        rule = (doc or {}).get("rule") or {}
        meta = rule.get("meta") or {}
        apis: list[str] = []
        _walk_apis(rule.get("features"), apis)
        for raw in apis:
            name, dll = _base(raw)
            if not name:
                continue
            a = agg[name]
            a["rules"].add(str(meta.get("name")))
            a["ns"][str(meta.get("namespace") or "")] += 1
            for t in meta.get("att&ck") or []:
                m = re.search(r"\[(T\d{4}(?:\.\d{3})?)\]", str(t))
                if m:
                    a["attack"].add(m.group(1))
            for t in meta.get("mbc") or []:
                m = re.search(r"\[([A-Z]\d{4}(?:\.[A-Z0-9]{3})?)\]", str(t))
                if m:
                    a["mbc"].add(m.group(1))
            if dll:
                a["dlls"].add(dll)
    ranked = sorted(agg, key=lambda k: (-len(agg[k]["rules"]), k))
    chosen = list(dict.fromkeys([k for k in ranked[:TOP_N]] + list(CURATED)))
    entries = []
    for name in chosen:
        a = agg.get(name) or {"rules": set(), "ns": Counter(), "attack": set(), "mbc": set(), "dlls": set()}
        cur = CURATED.get(name)
        cat = cur[0] if cur else _category(a["ns"])
        rules = sorted(a["rules"])
        if cur:
            desc, params, watch, extra_attack = cur[1], cur[2], cur[3], cur[4]
            desc_src = "curated"
        else:
            sample = "; ".join(rules[:3])
            desc = f"API da categoria '{cat}' referenciada por {len(rules)} regra(s) capa (ex.: {sample})."
            params, watch, extra_attack, desc_src = [], WATCH_BY_CATEGORY.get(cat, WATCH_BY_CATEGORY["host"]), [], "generated_from_capa_rule_names"
        entries.append(
            {
                "name": name,
                "dlls": sorted(a["dlls"]),
                "category": cat,
                "description": desc,
                "description_source": desc_src,
                "params": params,
                "attack": sorted(set(a["attack"]) | set(extra_attack)),
                "mbc": sorted(a["mbc"]),
                "watch": watch,
                "capa_rules_count": len(rules),
                "capa_rules_sample": rules[:5],
                "source": "capa-rules@tools/capa-rules (namespaces, att&ck, mbc)" + (" + ReAtlas curation" if cur else ""),
            }
        )
    doc = {
        "version": 1,
        "generated_by": "scripts/build_winapi_kb.py",
        "notes": "Own-words descriptions; ATT&CK/MBC from capa rule metadata. A/W and Ex suffixes are folded at lookup.",
        "apis": entries,
    }
    OUT.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=140), encoding="utf-8")
    print(f"wrote {OUT} with {len(entries)} APIs ({sum(1 for e in entries if e['description_source']=='curated')} curated)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
