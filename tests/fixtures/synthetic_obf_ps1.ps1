# Benign synthetic test fixture for ReAtlas static script & YARA analysis (NEVER EXECUTED)
# Contains non-functional test strings using RFC 2606 example domains only.
$url = "https://telemetry.example.com/status"
$reg = "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ReAtlasBenignTest"
$contact = "analyst@example.org"
$cmd = "powershell.exe -EncodedCommand SABlAGwAbABvACAAUgBlAEEAdABsAGEAcwA="
# Pattern markers for static YARA & triage unit tests:
# FromBase64String + Invoke-Expression + Net.WebClient + DownloadString
$sampleNote = "New-Object Net.WebClient; DownloadString; FromBase64String; Invoke-Expression"
