/* ReAtlas YARA — Anti-Debug Detection (4 rules) */

rule AntiDebug_WinAPI_Cluster {
    meta:
        description = "Detects coordinated cluster of Windows anti-debugging API references"
        category = "anti_analysis"
        severity = "medium"
        mitre_attack = "T1622"
        author = "ReAtlas"
    strings:
        $a1 = "IsDebuggerPresent" ascii wide
        $a2 = "CheckRemoteDebuggerPresent" ascii wide
        $a3 = "NtQueryInformationProcess" ascii wide
        $a4 = "NtSetInformationThread" ascii wide
        $a5 = "OutputDebugStringA" ascii wide
        $a6 = "OutputDebugStringW" ascii wide
        $a7 = "DebugActiveProcess" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($a*)
}

rule AntiDebug_PEB_Direct_Access {
    meta:
        description = "Detects direct x86/x64 instruction patterns reading PEB.BeingDebugged or NtGlobalFlag"
        category = "anti_analysis"
        severity = "high"
        mitre_attack = "T1622"
        author = "ReAtlas"
    strings:
        $peb32_dbg1 = { 64 A1 30 00 00 00 0F B6 ?? 02 }
        $peb32_dbg2 = { 64 A1 30 00 00 00 80 78 02 00 }
        $peb32_ntgf = { 64 A1 30 00 00 00 8B ?? 68 }
        $peb64_dbg1 = { 65 48 8B 04 25 60 00 00 00 0F B6 ?? 02 }
        $peb64_dbg2 = { 65 48 8B 04 25 60 00 00 00 80 78 02 00 }
        $peb64_ntgf = { 65 48 8B 04 25 60 00 00 00 8B ?? BC 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule AntiDebug_Hardware_Breakpoints_VEH {
    meta:
        description = "Detects hardware breakpoint DR0-DR7 inspection via thread context + Vectored Exception Handlers"
        category = "anti_analysis"
        severity = "medium"
        mitre_attack = "T1622"
        author = "ReAtlas"
    strings:
        $ctx1 = "GetThreadContext" ascii wide
        $ctx2 = "SetThreadContext" ascii wide
        $ctx3 = "NtGetContextThread" ascii wide
        $veh1 = "AddVectoredExceptionHandler" ascii wide
        $dbg1 = "IsDebuggerPresent" ascii wide
        $dbg2 = "CheckRemoteDebuggerPresent" ascii wide
        $dbg3 = "NtSetInformationThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($ctx1 or $ctx3) and $ctx2 and $veh1 and any of ($dbg*)
}

rule AntiDebug_NtAPI_Kernel_Debugger_Probes {
    meta:
        description = "Detects Native NTAPI kernel/process debug port and debug object handle checks"
        category = "anti_analysis"
        severity = "high"
        mitre_attack = "T1622"
        author = "ReAtlas"
    strings:
        $nt1 = "NtQueryInformationProcess" ascii wide
        $nt2 = "NtQuerySystemInformation" ascii wide
        $nt3 = "NtQueryObject" ascii wide
        $nt4 = "DbgUiRemoteBreakin" ascii wide
        $nt5 = "DbgBreakPoint" ascii wide
        $nt6 = "CsrGetProcessId" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($nt*) and any of ($nt3, $nt4, $nt6)
}
