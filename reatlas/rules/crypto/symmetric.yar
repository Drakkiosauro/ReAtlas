/* ReAtlas YARA — Symmetric Cryptography Constants (4 rules) */

rule Crypto_AES_SBox {
    meta:
        description = "Detects embedded AES Rijndael forward or inverse S-Box lookup table"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $sbox_fwd = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $sbox_inv = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB }
    condition:
        any of them
}

rule Crypto_ChaCha20_Salsa20 {
    meta:
        description = "Detects ChaCha20 or Salsa20 sigma/tau expansion constants"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $sigma = "expand 32-byte k" ascii
        $tau = "expand 16-byte k" ascii
    condition:
        any of them
}

rule Crypto_RC4_Patterns {
    meta:
        description = "Detects characteristic RC4 KSA/PRGA byte-swap loops or explicit RC4 state markers"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $ksa_x64 = { 48 83 ?? 01 48 81 ?? 00 01 00 00 75 }
        $ksa_x86 = { 88 ?? ?? 4? 81 ?? 00 01 00 00 75 }
        $rc4_str1 = "RC4_set_key" ascii
        $rc4_str2 = "rc4_crypt" ascii nocase
        $rc4_str3 = "SystemFunction032" ascii
        $rc4_str4 = "SystemFunction033" ascii
    condition:
        any of ($rc4_str*) or ($ksa_x64 and $ksa_x86)
}

rule Crypto_Blowfish_PArray {
    meta:
        description = "Detects Blowfish Pi-derived initial P-array constants (little-endian or big-endian)"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $bf_le = { 88 6A 3F 24 D3 08 A3 85 2E 8A 19 13 44 73 70 03 }
        $bf_be = { 24 3F 6A 88 85 A3 08 D3 13 19 8A 2E 03 70 73 44 }
    condition:
        any of them
}
