/* ReAtlas YARA — Capability Fallback: Network & Named-Pipe C2 (2 rules) */

rule Cap_HTTP_Download_And_Exec {
    meta:
        description = "Detects HTTP download APIs paired with process launch APIs"
        category = "capabilities"
        severity = "medium"
        mitre_attack = "T1105"
        author = "ReAtlas"
    strings:
        $dl1 = "URLDownloadToFileA" ascii wide
        $dl2 = "URLDownloadToFileW" ascii wide
        $dl3 = "WinHttpSendRequest" ascii wide
        $dl4 = "HttpSendRequestA" ascii wide
        $dl5 = "HttpSendRequestW" ascii wide
        $dl6 = "InternetReadFile" ascii wide
        $ex1 = "CreateProcessA" ascii wide
        $ex2 = "CreateProcessW" ascii wide
        $ex3 = "ShellExecuteA" ascii wide
        $ex4 = "ShellExecuteW" ascii wide
        $ex5 = "WinExec" ascii wide
    condition:
        any of ($dl*) and any of ($ex*)
}

rule Cap_NamedPipe_SMB_Beacon_Channel {
    meta:
        description = "Detects Named Pipe server/client creation paired with dynamic memory allocation (SMB/IPC beacon pattern)"
        category = "capabilities"
        severity = "medium"
        mitre_attack = "T1090.001"
        author = "ReAtlas"
    strings:
        $p1 = "CreateNamedPipeA" ascii wide
        $p2 = "CreateNamedPipeW" ascii wide
        $p3 = "ConnectNamedPipe" ascii wide
        $p4 = "PeekNamedPipe" ascii wide
        $pipe_prefix = "\\\\.\\pipe\\" ascii wide nocase
        $m1 = "VirtualAlloc" ascii wide
        $m2 = "VirtualProtect" ascii wide
    condition:
        any of ($p1, $p2) and $p3 and $p4 and $pipe_prefix and any of ($m*)
}
