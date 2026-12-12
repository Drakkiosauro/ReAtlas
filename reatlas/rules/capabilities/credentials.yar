/* ReAtlas YARA — Capability Fallback: Credential & Browser Stealer Access (3 rules) */

rule Cap_Credential_Access_Indicators {
    meta:
        description = "Detects coordinated LSASS dump indicators or browser credential store access markers"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1003"
        author = "ReAtlas"
    strings:
        $lsass = "lsass.exe" ascii wide nocase
        $l1 = "MiniDumpWriteDump" ascii wide
        $l2 = "SeDebugPrivilege" ascii wide
        $l3 = "OpenProcess" ascii wide
        $b1 = "Login Data" ascii wide
        $b2 = "Local State" ascii wide
        $b3 = "CryptUnprotectData" ascii wide
        $b4 = "logins.json" ascii wide
    condition:
        ($lsass and ($l1 or ($l2 and $l3))) or
        ($b3 and any of ($b1, $b2, $b4))
}

rule Cap_Browser_Stealer_Profile_Targets {
    meta:
        description = "Detects multi-browser profile credential, cookie, and master-key extraction targets"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1555.003"
        author = "ReAtlas"
    strings:
        $p1 = "\\Google\\Chrome\\User Data" ascii wide nocase
        $p2 = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $p3 = "\\BraveSoftware\\Brave-Browser\\User Data" ascii wide nocase
        $p4 = "\\Mozilla\\Firefox\\Profiles" ascii wide nocase
        $f1 = "encrypted_key" ascii wide
        $f2 = "Network\\Cookies" ascii wide nocase
        $f3 = "Login Data" ascii wide
        $f4 = "Web Data" ascii wide
    condition:
        2 of ($p*) and 2 of ($f*)
}

rule Cap_Messaging_Token_Wallet_Stealer {
    meta:
        description = "Detects Discord/Telegram session token stores or crypto browser extension wallet paths"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1528"
        author = "ReAtlas"
    strings:
        $t1 = "\\Discord\\Local Storage\\leveldb" ascii wide nocase
        $t2 = "\\discordptb\\Local Storage\\leveldb" ascii wide nocase
        $t3 = "\\Telegram Desktop\\tdata" ascii wide nocase
        $t4 = "dQw4w9WgXcQ:" ascii wide
        $w1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w2 = "fhbohimaelbohpjbbldcngcnapndodjp" ascii wide
    condition:
        2 of ($t*) or (any of ($t*) and any of ($w*)) or ($w1 and $w2)
}
