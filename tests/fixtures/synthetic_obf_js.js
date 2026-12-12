// Benign synthetic test fixture for ReAtlas static JS/VBS YARA & IOC unit tests (NEVER EXECUTED)
// Uses RFC 2606 example.org domain only.
var endpoint = "http://staging.example.org/benign_fixture.bin";
var markers = ["WScript.Shell", "ADODB.Stream", "MSXML2.XMLHTTP", ".SaveToFile", ".Run"];
