/* ReAtlas YARA — Capability Fallback: Windows Persistence (1 rule) */

rule Cap_Windows_Persistence_ASEP {
    meta:
        description = "Detects registry/service/task APIs combined with Windows auto-start execution point paths"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1547.001"
        author = "ReAtlas"
    strings:
        $api1 = "RegSetValueExA" ascii wide
        $api2 = "RegSetValueExW" ascii wide
        $api3 = "CreateServiceA" ascii wide
        $api4 = "CreateServiceW" ascii wide
        $api5 = "schtasks" ascii wide nocase
        $loc1 = "CurrentVersion\\Run" ascii wide nocase
        $loc2 = "CurrentVersion\\RunOnce" ascii wide nocase
        $loc3 = "CurrentControlSet\\Services" ascii wide nocase
        $loc4 = "\\Start Menu\\Programs\\Startup" ascii wide nocase
    condition:
        any of ($api*) and any of ($loc*)
}
