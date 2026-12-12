/* ReAtlas YARA — Obfuscated Multi-Layer Python Scripts (1 rule) */

rule Script_Python_MultiLayer_Obfuscation {
    meta:
        description = "Detects Python scripts chaining decode/decompress/marshal layers into dynamic exec/eval"
        category = "scripts"
        severity = "high"
        mitre_attack = "T1059.006"
        author = "ReAtlas"
    strings:
        $d1 = "base64.b64decode" ascii
        $d2 = "zlib.decompress" ascii
        $d3 = "marshal.loads" ascii
        $d4 = "codecs.decode" ascii
        $d5 = "lzma.decompress" ascii
        $e1 = "exec(" ascii
        $e2 = "eval(" ascii
    condition:
        any of ($d*) and any of ($e*)
}
