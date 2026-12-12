"""Domain analyzers implementing fallback chains, SHA-256 caching, and Evidence persistence."""

from reatlas.analyzers.apk_analyzer import ApkAnalyzer
from reatlas.analyzers.archive_analyzer import ArchiveAnalyzer
from reatlas.analyzers.binary_diff import BinaryDiffAnalyzer, render_diff_html, render_diff_markdown
from reatlas.analyzers.capa_analyzer import CapaAnalyzer
from reatlas.analyzers.dotnet_analyzer import DotNetAnalyzer
from reatlas.analyzers.native_code import NativeCodeAnalyzer
from reatlas.analyzers.protections import ProtectionAnalyzer
from reatlas.analyzers.script_analyzer import ScriptAnalyzer
from reatlas.analyzers.strings_iocs import StringsIocAnalyzer
from reatlas.analyzers.triage import TriageAnalyzer
from reatlas.analyzers.yara_generator import YaraRuleGenerator
from reatlas.analyzers.yara_scanner import YaraAnalyzer

__all__ = [
    "ApkAnalyzer",
    "ArchiveAnalyzer",
    "BinaryDiffAnalyzer",
    "CapaAnalyzer",
    "DotNetAnalyzer",
    "NativeCodeAnalyzer",
    "ProtectionAnalyzer",
    "ScriptAnalyzer",
    "StringsIocAnalyzer",
    "TriageAnalyzer",
    "YaraAnalyzer",
    "YaraRuleGenerator",
    "render_diff_html",
    "render_diff_markdown",
]
