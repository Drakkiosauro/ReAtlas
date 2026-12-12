/* ReAtlas YARA — Common Packers & Runtime Bundlers (7 rules) */

rule Packer_UPX {
    meta:
        description = "Detects UPX compressed PE or ELF executables via section names and UPX! magic"
        category = "packers"
        severity = "low"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $sec0 = "UPX0" ascii
        $sec1 = "UPX1" ascii
        $sec2 = "UPX2" ascii
        $magic = "UPX!" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        $magic and any of ($sec*)
}

rule Packer_ASPack_PECompact {
    meta:
        description = "Detects ASPack or PECompact packer section markers in PE headers"
        category = "packers"
        severity = "low"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $asp1 = ".aspack" ascii nocase
        $asp2 = ".adata" ascii nocase
        $pec1 = "PEC2" ascii
        $pec2 = ".pec1" ascii nocase
        $pec3 = "PECompact2" ascii
    condition:
        uint16(0) == 0x5A4D and (
            ($asp1 in (0..4096)) or
            ($asp2 in (0..4096) and $asp1) or
            any of ($pec1, $pec2) in (0..4096) or
            $pec3
        )
}

rule Packer_MPRESS_Petite_FSG {
    meta:
        description = "Detects MPRESS, Petite, or FSG executable compressor markers in PE headers"
        category = "packers"
        severity = "low"
        mitre_attack = "T1027.002"
        author = "ReAtlas"
    strings:
        $mp1 = ".MPRESS1" ascii nocase
        $mp2 = ".MPRESS2" ascii nocase
        $pet = ".petite" ascii nocase
        $fsg = "FSG!" ascii
    condition:
        uint16(0) == 0x5A4D and (
            any of ($mp1, $mp2, $pet) in (0..4096) or
            $fsg in (0..1024)
        )
}

rule Packer_PyInstaller_Bundle {
    meta:
        description = "Detects PyInstaller CArchive bundle magic and runtime markers"
        category = "packers"
        severity = "low"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $mei = { 4D 45 49 0C 0B 0A 0B 0E }
        $m1 = "pyi-runtime-tmpdir" ascii
        $m2 = "PYZ-00.pyz" ascii
        $m3 = "_MEIPASS" ascii
    condition:
        $mei and any of ($m*)
}

rule Packer_Nuitka_Compiled_Python {
    meta:
        description = "Detects Nuitka ahead-of-time compiled Python binaries and onefile bootstrap loaders"
        category = "packers"
        severity = "low"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $n1 = "__nuitka_version__" ascii wide
        $n2 = "NUITKA_ONEFILE_PARENT" ascii wide
        $n3 = "NUITKA_ONEFILE_BINARY" ascii wide
        $n4 = "__compiled__" ascii
        $py = "Nuitka" ascii wide
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and (
            any of ($n1, $n2, $n3) or
            ($n4 and $py)
        )
}

rule Packer_AutoIt_Compiled_Script {
    meta:
        description = "Detects compiled AutoIt v3 script archives embedded inside PE loaders"
        category = "packers"
        severity = "medium"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $au3_6 = "AU3!EA06" ascii
        $au3_5 = "AU3!EA05" ascii
        $guard = ">>>AUTOIT NO CMDEXECUTE<<<" ascii wide
        $scr = ">>>AUTOIT SCRIPT<<<" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Packer_NSIS_InnoSetup_Installer {
    meta:
        description = "Detects NSIS Nullsoft or Inno Setup self-extracting installer containers"
        category = "packers"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $nsis_magic = { EF BE AD DE 4E 75 6C 6C 73 6F 66 74 49 6E 73 74 }
        $inno1 = "Inno Setup Setup Data (" ascii
        $inno2 = "Inno Setup Messages (" ascii
    condition:
        uint16(0) == 0x5A4D and ($nsis_magic or ($inno1 and $inno2))
}
