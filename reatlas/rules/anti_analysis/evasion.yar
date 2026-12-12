/* ReAtlas YARA — AMSI / ETW & Ntdll Unhooking Evasion Detection (2 rules) */

rule Evasion_AMSI_ETW_Tampering {
    meta:
        description = "Detects references to AmsiScanBuffer or EtwEventWrite combined with memory protection APIs"
        category = "anti_analysis"
        severity = "high"
        mitre_attack = "T1562.001"
        author = "ReAtlas"
    strings:
        $t1 = "AmsiScanBuffer" ascii wide
        $t2 = "AmsiOpenSession" ascii wide
        $t3 = "EtwEventWrite" ascii wide
        $t4 = "NtTraceEvent" ascii wide
        $m1 = "VirtualProtect" ascii wide
        $m2 = "NtProtectVirtualMemory" ascii wide
    condition:
        any of ($t*) and any of ($m*)
}

rule Evasion_Ntdll_FreshCopy_Unhooking {
    meta:
        description = "Detects fresh ntdll.dll mapping from KnownDlls or System32 paired with memory permission remapping"
        category = "anti_analysis"
        severity = "high"
        mitre_attack = "T1562.001"
        author = "ReAtlas"
    strings:
        $kd1 = "\\KnownDlls\\ntdll.dll" ascii wide nocase
        $sys_nt = "\\System32\\ntdll.dll" ascii wide nocase
        $map1 = "NtOpenSection" ascii wide
        $map2 = "CreateFileMappingA" ascii wide
        $map3 = "CreateFileMappingW" ascii wide
        $view1 = "MapViewOfFile" ascii wide
        $view2 = "NtMapViewOfSection" ascii wide
        $prot1 = "VirtualProtect" ascii wide
        $prot2 = "NtProtectVirtualMemory" ascii wide
    condition:
        uint16(0) == 0x5A4D and (
            ($kd1 and any of ($map1, $view1, $view2) and any of ($prot*)) or
            ($sys_nt and any of ($map2, $map3) and $view1 and any of ($prot*))
        )
}
