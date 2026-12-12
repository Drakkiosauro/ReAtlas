/* ReAtlas YARA — Capability Fallback: Kernel Driver / BYOVD / IOCTL Abuse (1 rule) */

rule Cap_Kernel_Driver_IOCTL_BYOVD_Abuse {
    meta:
        description = "Detects driver loading privileges or raw DeviceIoControl interaction with physical memory / known BYOVD devices"
        category = "capabilities"
        severity = "high"
        mitre_attack = "T1068"
        author = "ReAtlas"
    strings:
        $io1 = "DeviceIoControl" ascii wide
        $io2 = "NtDeviceIoControlFile" ascii wide
        $ld1 = "NtLoadDriver" ascii wide
        $ld2 = "ZwLoadDriver" ascii wide
        $priv = "SeLoadDriverPrivilege" ascii wide
        $dev1 = "\\\\.\\PhysicalMemory" ascii wide nocase
        $dev2 = "\\\\.\\RTCore64" ascii wide nocase
        $dev3 = "\\\\.\\GIO" ascii wide
        $dev4 = "\\\\.\\DBUtil_2_3" ascii wide nocase
        $kapi1 = "MmMapIoSpace" ascii wide
        $kapi2 = "ZwMapViewOfSection" ascii wide
    condition:
        uint16(0) == 0x5A4D and (
            (any of ($ld*) and $priv) or
            (any of ($io*) and any of ($dev*)) or
            ($kapi1 and $kapi2 and $dev1)
        )
}
