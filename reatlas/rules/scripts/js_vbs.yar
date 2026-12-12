/* ReAtlas YARA — Obfuscated JavaScript / VBScript / HTA Scripts (3 rules) */

rule Script_JS_VBS_ActiveX_Dropper {
    meta:
        description = "Detects JScript/VBScript scripts combining multiple COM objects with execution or disk write"
        category = "scripts"
        severity = "high"
        mitre_attack = "T1059.007"
        author = "ReAtlas"
    strings:
        $com1 = "WScript.Shell" ascii wide nocase
        $com2 = "Scripting.FileSystemObject" ascii wide nocase
        $com3 = "MSXML2.XMLHTTP" ascii wide nocase
        $com4 = "MSXML2.ServerXMLHTTP" ascii wide nocase
        $com5 = "ADODB.Stream" ascii wide nocase
        $act1 = ".Run" ascii wide nocase
        $act2 = ".Exec" ascii wide nocase
        $act3 = ".SaveToFile" ascii wide nocase
    condition:
        2 of ($com*) and any of ($act*)
}

rule Script_JS_CharCode_HexArray_Eval {
    meta:
        description = "Detects heavily obfuscated JavaScript combining _0x identifier tables or String.fromCharCode with eval/Function"
        category = "scripts"
        severity = "medium"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $obf1 = /_0x[0-9a-fA-F]{4,6}/
        $obf2 = "String.fromCharCode" ascii
        $obf3 = "atob(" ascii
        $ev1 = "eval(" ascii
        $ev2 = "new Function(" ascii
        $ev3 = "Function(\"return" ascii
    condition:
        (#obf1 >= 5 or $obf2 or $obf3) and any of ($ev*)
}

rule Script_VBS_HTA_WMI_Execution {
    meta:
        description = "Detects HTA or VBScript payloads spawning processes via WMI Win32_Process.Create"
        category = "scripts"
        severity = "high"
        mitre_attack = "T1047"
        author = "ReAtlas"
    strings:
        $wmi1 = "winmgmts:" ascii wide nocase
        $wmi2 = "Win32_Process" ascii wide nocase
        $wmi3 = ".Create" ascii wide nocase
        $hta1 = "<hta:application" ascii wide nocase
        $hta2 = "WScript.Shell" ascii wide nocase
    condition:
        ($wmi1 and $wmi2 and $wmi3) or ($hta1 and $hta2)
}
