/* ReAtlas YARA — Capability Fallback: Process Injection & Reflective Loading (4 rules) */

rule Cap_Process_Injection_Cluster {
    meta:
        description = "Detects coordinated Windows API cluster associated with remote process injection"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1055"
        author = "ReAtlas"
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtUnmapViewOfSection" ascii wide
        $a5 = "QueueUserAPC" ascii wide
        $a6 = "SetThreadContext" ascii wide
        $a7 = "ResumeThread" ascii wide
    condition:
        3 of ($a*)
}

rule Cap_Reflective_DLL_Loader {
    meta:
        description = "Detects Reflective DLL Injection export symbols or MZ shellcode bootstrap prologues"
        category = "capabilities"
        severity = "critical"
        mitre_attack = "T1620"
        author = "ReAtlas"
    strings:
        $exp1 = "ReflectiveLoader" ascii
        $exp2 = "_ReflectiveLoader@" ascii
        $exp3 = "?ReflectiveLoader@@" ascii
        $mz_stub64 = { 4D 5A 41 52 55 48 89 E5 }
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Cap_Process_Hollowing_Pattern {
    meta:
        description = "Detects section unmapping + remote memory write + thread context hijack typical of Process Hollowing"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1055.012"
        author = "ReAtlas"
    strings:
        $u1 = "NtUnmapViewOfSection" ascii wide
        $u2 = "ZwUnmapViewOfSection" ascii wide
        $w1 = "WriteProcessMemory" ascii wide
        $w2 = "NtWriteVirtualMemory" ascii wide
        $c1 = "SetThreadContext" ascii wide
        $c2 = "NtSetContextThread" ascii wide
        $r1 = "ResumeThread" ascii wide
        $r2 = "NtResumeThread" ascii wide
    condition:
        any of ($u*) and any of ($w*) and any of ($c*) and any of ($r*)
}

rule Cap_APC_Queue_Injection {
    meta:
        description = "Detects Asynchronous Procedure Call (APC / Early-Bird) code injection API combination"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1055.004"
        author = "ReAtlas"
    strings:
        $apc1 = "QueueUserAPC" ascii wide
        $apc2 = "NtQueueApcThread" ascii wide
        $mem1 = "VirtualAllocEx" ascii wide
        $mem2 = "NtAllocateVirtualMemory" ascii wide
        $wrt1 = "WriteProcessMemory" ascii wide
        $wrt2 = "NtWriteVirtualMemory" ascii wide
    condition:
        any of ($apc*) and any of ($mem*) and any of ($wrt*)
}
