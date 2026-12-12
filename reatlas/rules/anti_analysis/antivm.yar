/* ReAtlas YARA — Anti-VM, Anti-Sandbox & Hardware Timing Evasion (4 rules) */

rule AntiVM_Artifacts_Cluster {
    meta:
        description = "Detects multiple distinct hypervisor or sandbox artifact strings in one sample"
        category = "anti_analysis"
        severity = "medium"
        mitre_attack = "T1497.001"
        author = "ReAtlas"
    strings:
        $v1 = "VMware" ascii wide nocase
        $v2 = "VBoxService" ascii wide nocase
        $v3 = "VBOX" ascii wide
        $v4 = "QEMU" ascii wide nocase
        $v5 = "Sandboxie" ascii wide nocase
        $v6 = "SbieDll.dll" ascii wide nocase
        $v7 = "VirtualBox" ascii wide nocase
        $v8 = "vmtoolsd" ascii wide nocase
    condition:
        3 of ($v*)
}

rule AntiVM_Hardware_Timing {
    meta:
        description = "Detects combined RDTSC + CPUID + timing/hypervisor checks typical of anti-VM probes"
        category = "anti_analysis"
        severity = "medium"
        mitre_attack = "T1497.003"
        author = "ReAtlas"
    strings:
        $rdtsc = { 0F 31 }
        $cpuid = { 0F A2 }
        $hv_leaf = { B8 00 00 00 40 0F A2 }
        $api1 = "QueryPerformanceCounter" ascii wide
        $api2 = "GetTickCount64" ascii wide
        $vm_str1 = "VMwareVMware" ascii
        $vm_str2 = "VBoxVBoxVBox" ascii
        $vm_str3 = "KVMKVMKVM" ascii
        $vm_str4 = "Microsoft Hv" ascii
    condition:
        uint16(0) == 0x5A4D and (
            ($hv_leaf and $rdtsc) or
            ($rdtsc and $cpuid and any of ($api*) and any of ($vm_str*))
        )
}

rule AntiSandbox_Modern_Hook_DLL_Probes {
    meta:
        description = "Detects explicit probing for sandbox/AV user-mode monitoring DLLs or Wine exports"
        category = "anti_analysis"
        severity = "high"
        mitre_attack = "T1497.001"
        author = "ReAtlas"
    strings:
        $d1 = "SbieDll.dll" ascii wide nocase
        $d2 = "cuckoomon.dll" ascii wide nocase
        $d3 = "cmdvrt32.dll" ascii wide nocase
        $d4 = "cmdvrt64.dll" ascii wide nocase
        $d5 = "SxIn.dll" ascii wide nocase
        $d6 = "pstorec.dll" ascii wide nocase
        $w1 = "wine_get_unix_file_name" ascii
    condition:
        2 of ($d1, $d2, $d3, $d4, $d5) or ($w1 and any of ($d*))
}

rule AntiVM_BIOS_MAC_Registry_Fingerprinting {
    meta:
        description = "Detects BIOS/SCSI registry queries combined with hypervisor vendor OUI MAC prefixes or model tags"
        category = "anti_analysis"
        severity = "medium"
        mitre_attack = "T1497.001"
        author = "ReAtlas"
    strings:
        $reg1 = "HARDWARE\\DESCRIPTION\\System" ascii wide nocase
        $reg2 = "SystemBiosVersion" ascii wide nocase
        $reg3 = "VideoBiosVersion" ascii wide nocase
        $reg4 = "HARDWARE\\DEVICEMAP\\Scsi" ascii wide nocase
        $mac1 = "00:05:69" ascii wide nocase
        $mac2 = "00:0C:29" ascii wide nocase
        $mac3 = "08:00:27" ascii wide nocase
        $hv1 = "VBOX" ascii wide
        $hv2 = "VMWARE" ascii wide
        $hv3 = "QEMU" ascii wide
    condition:
        any of ($reg*) and (any of ($mac*) or 2 of ($hv*))
}
