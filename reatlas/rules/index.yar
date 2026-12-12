/* ReAtlas Master YARA Index — 55 authorial rules across 5 categories */

include "./packers/vm_protectors.yar"
include "./packers/common_packers.yar"
include "./packers/dotnet_obfuscators.yar"

include "./crypto/symmetric.yar"
include "./crypto/hashes.yar"

include "./anti_analysis/antidebug.yar"
include "./anti_analysis/antivm.yar"
include "./anti_analysis/evasion.yar"

include "./capabilities/injection.yar"
include "./capabilities/persistence.yar"
include "./capabilities/network.yar"
include "./capabilities/ransomware.yar"
include "./capabilities/credentials.yar"
include "./capabilities/driver_abuse.yar"

include "./scripts/powershell.yar"
include "./scripts/js_vbs.yar"
include "./scripts/batch_lolbins.yar"
include "./scripts/python_obf.yar"
