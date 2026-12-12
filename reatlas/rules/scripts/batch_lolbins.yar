/* ReAtlas YARA — Obfuscated Batch & LOLBin Scripts (2 rules) */

rule Script_Batch_LOLBin_Obfuscation {
    meta:
        description = "Detects Batch caret-escaping or substring slicing obfuscation paired with Windows LOLBins"
        category = "scripts"
        severity = "medium"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $caret = /\^[a-zA-Z0-9]/
        $slice = /%[A-Za-z0-9_]+:~[0-9]+,[0-9]+%/
        $l1 = "powershell" ascii nocase
        $l2 = "certutil" ascii nocase
        $l3 = "mshta" ascii nocase
        $l4 = "bitsadmin" ascii nocase
        $l5 = "rundll32" ascii nocase
        $l6 = "regsvr32" ascii nocase
    condition:
        (#caret >= 8 or #slice >= 3) and any of ($l*)
}

rule Script_LOLBin_Proxy_Download_Exec {
    meta:
        description = "Detects Windows LOLBin proxy execution or download flags (certutil -urlcache/-decode, regsvr32 scrobj, mshta)"
        category = "scripts"
        severity = "high"
        mitre_attack = "T1218"
        author = "ReAtlas"
    strings:
        $cu1 = "certutil" ascii wide nocase
        $cu_f1 = "-urlcache" ascii wide nocase
        $cu_f2 = "-decode" ascii wide nocase
        $rg1 = "regsvr32" ascii wide nocase
        $rg_f1 = "scrobj.dll" ascii wide nocase
        $mh1 = "mshta" ascii wide nocase
        $mh_f1 = "javascript:" ascii wide nocase
        $mh_f2 = "vbscript:" ascii wide nocase
    condition:
        ($cu1 and any of ($cu_f*)) or
        ($rg1 and $rg_f1) or
        ($mh1 and any of ($mh_f*))
}
