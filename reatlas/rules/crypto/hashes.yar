/* ReAtlas YARA — Hash, Checksum & Asymmetric Constants (4 rules) */

rule Crypto_SHA256_Constants {
    meta:
        description = "Detects SHA-256 round constants K[0..3] (little-endian or big-endian)"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $le_k0 = { 98 2F 8A 42 }
        $le_k1 = { 91 44 37 71 }
        $le_k2 = { CF FB C0 B5 }
        $le_k3 = { A5 DB B5 E9 }
        $be_k0 = { 42 8A 2F 98 }
        $be_k1 = { 71 37 44 91 }
        $be_k2 = { B5 C0 FB CF }
        $be_k3 = { E9 B5 DB A5 }
    condition:
        all of ($le_k*) or all of ($be_k*)
}

rule Crypto_MD5_TEA_Constants {
    meta:
        description = "Detects MD5 initial vector constants or repeated TEA/XTEA golden-ratio delta"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $md5_a = { 01 23 45 67 }
        $md5_b = { 89 AB CD EF }
        $md5_c = { FE DC BA 98 }
        $md5_d = { 76 54 32 10 }
        $tea_le = { B9 79 37 9E }
        $tea_be = { 9E 37 79 B9 }
    condition:
        all of ($md5_*) or #tea_le >= 2 or #tea_be >= 2
}

rule Crypto_CRC32_Lookup_Table {
    meta:
        description = "Detects precomputed IEEE 802.3 CRC32 lookup table (entries 1..4 for API hashing or integrity)"
        category = "crypto"
        severity = "info"
        mitre_attack = "T1027"
        author = "ReAtlas"
    strings:
        $crc_le = { 96 30 07 77 2C 61 0E EE BA 51 09 99 19 C4 6D 07 }
    condition:
        $crc_le
}

rule Crypto_RSA_PEM_Or_KeyBlob_Embedded {
    meta:
        description = "Detects embedded PEM public/private key blocks paired with Windows CryptoAPI/CNG key import"
        category = "crypto"
        severity = "medium"
        mitre_attack = "T1486"
        author = "ReAtlas"
    strings:
        $pem1 = "-----BEGIN PUBLIC KEY-----" ascii
        $pem2 = "-----BEGIN RSA PUBLIC KEY-----" ascii
        $pem3 = "-----BEGIN PRIVATE KEY-----" ascii
        $api1 = "CryptImportKey" ascii wide
        $api2 = "BCryptImportKeyPair" ascii wide
        $api3 = "CryptStringToBinaryA" ascii wide
        $api4 = "CryptStringToBinaryW" ascii wide
    condition:
        any of ($pem*) and any of ($api*)
}
