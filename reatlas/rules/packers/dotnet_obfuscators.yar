/* ReAtlas YARA — .NET Obfuscators & Bundlers (3 rules) */

rule Obfuscator_DotNet_ConfuserEx {
    meta:
        description = "Detects ConfuserEx obfuscation markers in .NET CLR assemblies"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $clr = "BSJB" ascii
        $c1 = "ConfusedByAttribute" ascii wide
        $c2 = "ConfuserEx" ascii wide
        $c3 = "Confuser.Core" ascii wide
    condition:
        uint16(0) == 0x5A4D and $clr and any of ($c*)
}

rule Obfuscator_DotNet_Commercial {
    meta:
        description = "Detects commercial .NET obfuscators (.NET Reactor, Dotfuscator, SmartAssembly, Babel)"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $clr = "BSJB" ascii
        $r1 = "Eziriz" ascii wide
        $r2 = ".NET Reactor" ascii wide
        $d1 = "DotfuscatorAttribute" ascii wide
        $s1 = "SmartAssembly.Attributes" ascii wide
        $s2 = "Powered by SmartAssembly" ascii wide
        $b1 = "BabelObfuscator" ascii wide
    condition:
        uint16(0) == 0x5A4D and $clr and any of ($r1, $r2, $d1, $s1, $s2, $b1)
}

rule Obfuscator_DotNet_Costura_KoiVM {
    meta:
        description = "Detects Costura.Fody embedded compressed assemblies or KoiVM / Eazfuscator .NET virtualization"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $clr = "BSJB" ascii
        $cos1 = "Costura.AssemblyLoader" ascii wide
        $cos2 = ".dll.compressed" ascii wide
        $koi1 = "KoiVM.Runtime" ascii wide
        $koi2 = "VMEntry" ascii
        $eaz1 = "Eazfuscator.NET" ascii wide
        $agl1 = "AgileDotNetRT" ascii wide
    condition:
        uint16(0) == 0x5A4D and $clr and (
            ($cos1 and $cos2) or
            $koi1 or ($koi2 and $cos2) or
            $eaz1 or $agl1
        )
}
