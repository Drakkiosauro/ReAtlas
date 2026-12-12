/* ReAtlas YARA — Capability Fallback: Recovery Inhibition (1 rule) */

rule Cap_ShadowCopy_Recovery_Inhibit {
    meta:
        description = "Detects multiple Windows volume shadow copy or boot recovery inhibition commands"
        category = "capabilities"
        severity = "critical"
        mitre_attack = "T1490"
        author = "ReAtlas"
    strings:
        $c1 = "vssadmin delete shadows" ascii wide nocase
        $c2 = "wbadmin delete catalog" ascii wide nocase
        $c3 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $c4 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" ascii wide nocase
        $c5 = "wmic shadowcopy delete" ascii wide nocase
        $c6 = "DeleteShadows" ascii wide nocase
    condition:
        2 of ($c*)
}
