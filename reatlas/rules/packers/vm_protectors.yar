/* ReAtlas YARA — Commercial VM Protectors (6 rules) */

rule Packer_VMProtect_Indicators {
    meta:
        description = "Detects VMProtect section names or protector metadata markers in PE binaries"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sec0 = ".vmp0" ascii
        $sec1 = ".vmp1" ascii
        $sec2 = ".vmp2" ascii
        $sec3 = ".vmp3" ascii
        $sig1 = "VMProtect" ascii wide
        $sig2 = "VMProtectSDK" ascii wide
    condition:
        uint16(0) == 0x5A4D and (
            any of ($sec*) in (0..4096) or
            ($sig1 and ($sig2 or any of ($sec*)))
        )
}

rule Packer_VMProtect_SDK_Markers {
    meta:
        description = "Detects VMProtect SDK marker APIs and virtualization boundary imports even when sections are renamed"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sdk1 = "VMProtectBegin" ascii wide
        $sdk2 = "VMProtectBeginVirtualization" ascii wide
        $sdk3 = "VMProtectBeginUltra" ascii wide
        $sdk4 = "VMProtectEnd" ascii wide
        $sdk5 = "VMProtectIsDebuggerPresent" ascii wide
        $sdk6 = "VMProtectIsVirtualMachinePresent" ascii wide
        $sdk7 = "VMProtectDecryptStringA" ascii wide
        $sdk8 = "VMProtectDecryptStringW" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($sdk*)
}

rule Packer_Themida_WinLicense {
    meta:
        description = "Detects Themida / WinLicense / Oreans protector section markers or strings in PE binaries"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sec1 = ".themida" ascii nocase
        $sec2 = ".winlice" ascii nocase
        $sec3 = ".oreans" ascii nocase
        $str1 = "Themida" ascii wide
        $str2 = "WinLicense" ascii wide
        $str3 = "Oreans Technologies" ascii wide
    condition:
        uint16(0) == 0x5A4D and (
            any of ($sec*) in (0..4096) or
            2 of ($str*) or
            $str3
        )
}

rule Packer_Enigma_Protector {
    meta:
        description = "Detects Enigma Protector section headers or characteristic metadata in PE binaries"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sec1 = ".enigma1" ascii nocase
        $sec2 = ".enigma2" ascii nocase
        $str1 = "Enigma protector" ascii wide nocase
        $str2 = "The Enigma Protector" ascii wide nocase
        $evb = "Enigma Virtual Box" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (
            any of ($sec*) in (0..4096) or
            any of ($str1, $str2, $evb)
        )
}

rule Packer_Obsidium_Protector {
    meta:
        description = "Detects Obsidium commercial protector/VM section names or SDK imports in PE binaries"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sec1 = ".obsidiu" ascii nocase
        $sdk1 = "obsidium.dll" ascii wide nocase
        $sdk2 = "obsidium64.dll" ascii wide nocase
        $sdk3 = "obsGetLicenseStatus" ascii
        $sdk4 = "obsIsProtected" ascii
    condition:
        uint16(0) == 0x5A4D and (
            $sec1 in (0..4096) or
            any of ($sdk*)
        )
}

rule Packer_Safengine_CodeVirtualizer {
    meta:
        description = "Detects Safengine Shielden / Licensor or Oreans Code Virtualizer markers in PE binaries"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sec1 = ".sedata" ascii
        $sec2 = ".vlizer" ascii
        $api1 = "VirtualizerStart" ascii
        $api2 = "VirtualizerEnd" ascii
        $str1 = "Safengine Shielden" ascii wide
        $str2 = "Safengine Licensor" ascii wide
    condition:
        uint16(0) == 0x5A4D and (
            any of ($sec*) in (0..4096) or
            ($api1 and $api2) or
            any of ($str*)
        )
}
