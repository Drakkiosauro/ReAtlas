/* ReAtlas YARA — Obfuscated PowerShell Scripts (3 rules) */

rule Script_PowerShell_Encoded_Exec {
    meta:
        description = "Detects PowerShell encoded or compressed payloads paired with dynamic evaluation"
        category = "scripts"
        severity = "high"
        mitre_attack = "T1059.001"
        author = "ReAtlas"
    strings:
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = " -enc " ascii wide nocase
        $enc3 = "FromBase64String" ascii wide nocase
        $enc4 = "IO.Compression.GzipStream" ascii wide nocase
        $enc5 = "IO.Compression.DeflateStream" ascii wide nocase
        $run1 = "Invoke-Expression" ascii wide nocase
        $run2 = "IEX" ascii wide nocase
        $run3 = "Invoke-Command" ascii wide nocase
        $run4 = "[ScriptBlock]::Create" ascii wide nocase
    condition:
        any of ($enc*) and any of ($run*)
}

rule Script_PowerShell_Download_Cradle {
    meta:
        description = "Detects PowerShell web download cradles combined with execution or in-memory loading"
        category = "scripts"
        severity = "high"
        mitre_attack = "T1105"
        author = "ReAtlas"
    strings:
        $dl1 = "Net.WebClient" ascii wide nocase
        $dl2 = "DownloadString" ascii wide nocase
        $dl3 = "DownloadFile" ascii wide nocase
        $dl4 = "Invoke-WebRequest" ascii wide nocase
        $dl5 = "Invoke-RestMethod" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = "IEX" ascii wide nocase
        $ex3 = "Start-Process" ascii wide nocase
        $ex4 = "Reflection.Assembly" ascii wide nocase
    condition:
        any of ($dl*) and any of ($ex*)
}

rule Script_PowerShell_AMSI_Reflection_Bypass {
    meta:
        description = "Detects PowerShell reflection tampering against AmsiUtils / amsiInitFailed or ScriptBlockLogging"
        category = "scripts"
        severity = "critical"
        mitre_attack = "T1562.001"
        author = "ReAtlas"
    strings:
        $a1 = "System.Management.Automation.AmsiUtils" ascii wide nocase
        $a2 = "amsiInitFailed" ascii wide nocase
        $a3 = "AmsiContext" ascii wide nocase
        $r1 = "NonPublic,Static" ascii wide nocase
        $r2 = ".GetField(" ascii wide nocase
        $r3 = ".SetValue(" ascii wide nocase
    condition:
        any of ($a*) or ($r1 and $r2 and $r3)
}
