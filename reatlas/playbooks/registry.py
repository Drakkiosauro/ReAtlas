"""Playbook registry, automatic target routing, phase slicing, and MCP prompt rendering."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from reatlas.core.schemas import Case, TargetKind

_PHASE_HEADER_RE = re.compile(r"^##\s+Fase\s+(\d+)\b.*$", re.MULTILINE | re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class PlaybookSpec:
    playbook_id: str
    prompt_name: str
    title: str
    description: str
    filename: str
    target_kinds: tuple[TargetKind, ...]


PLAYBOOK_SPECS: dict[str, PlaybookSpec] = {
    "native_pe_elf": PlaybookSpec(
        playbook_id="native_pe_elf",
        prompt_name="playbook_native_pe_elf",
        title="Binário Nativo PE / ELF / Mach-O (Não-Empacotado)",
        description=(
            "Playbook defensivo em 5 fases para triagem, capacidades ATT&CK/MBC, "
            "IOCs e decompilação sob demanda de binários nativos não-empacotados."
        ),
        filename="native_pe_elf.md",
        target_kinds=(TargetKind.NATIVE_PE, TargetKind.NATIVE_ELF, TargetKind.NATIVE_MACHO),
    ),
    "packed_or_vm_protected": PlaybookSpec(
        playbook_id="packed_or_vm_protected",
        prompt_name="playbook_packed_or_vm_protected",
        title="Executável Empacotado ou Protegido por VM Comercial",
        description=(
            "Playbook defensivo para caracterização estática de packers e protetores VM "
            "(UPX, VMProtect, Themida/WinLicense, Enigma, PyInstaller), delimitação epistêmica "
            "e plano seguro de triagem comportamental sem estourar contexto em stubs de VM."
        ),
        filename="packed_or_vm_protected.md",
        target_kinds=(TargetKind.NATIVE_PE, TargetKind.NATIVE_ELF, TargetKind.UNKNOWN),
    ),
    "dotnet_assembly": PlaybookSpec(
        playbook_id="dotnet_assembly",
        prompt_name="playbook_dotnet_assembly",
        title="Assembly .NET / C# (CLR / CIL)",
        description=(
            "Playbook defensivo para análise de assemblies .NET com ilspycmd/dnfile, "
            "detecção de ofuscadores CLR (ConfuserEx/Reactor/Dotfuscator), CAPA e inspeção C#/IL sob demanda."
        ),
        filename="dotnet_assembly.md",
        target_kinds=(TargetKind.DOTNET,),
    ),
    "android_apk": PlaybookSpec(
        playbook_id="android_apk",
        prompt_name="playbook_android_apk",
        title="Pacote Android APK / DEX",
        description=(
            "Playbook defensivo para análise de APKs via JADX/fallback ZIP+AXML, "
            "permissões, componentes do AndroidManifest, libs nativas .so e decompilação seletiva."
        ),
        filename="android_apk.md",
        target_kinds=(TargetKind.ANDROID_APK,),
    ),
    "obfuscated_script": PlaybookSpec(
        playbook_id="obfuscated_script",
        prompt_name="playbook_obfuscated_script",
        title="Scripts Ofuscados (PowerShell, JS, VBS, Batch, Python)",
        description=(
            "Playbook defensivo 100% estático (proibida execução) para descamamento passivo, "
            "YARA de scripts, extração de IOCs e mapeamento de estágios."
        ),
        filename="obfuscated_script.md",
        target_kinds=(TargetKind.SCRIPT,),
    ),
    "archive_or_extension": PlaybookSpec(
        playbook_id="archive_or_extension",
        prompt_name="playbook_archive_or_extension",
        title="Extensões, Pacotes & Arquivos Compactados (.vsix, .zip, .whl, .crx)",
        description=(
            "Playbook defensivo 100% em memória (zero extração em disco) para auditoria de extensões "
            "VS Code/browser e pacotes: Zip Slip, Zip Bomb, manifestos/hooks/permissões, scripts, IOCs "
            "e Prompt Injection / Tool Poisoning."
        ),
        filename="archive_or_extension.md",
        target_kinds=(TargetKind.ARCHIVE,),
    ),
    "malware_triage_rapid": PlaybookSpec(
        playbook_id="malware_triage_rapid",
        prompt_name="playbook_malware_triage_rapid",
        title="Triagem Rápida de Malware para SOC / Incident Response",
        description=(
            "Playbook relâmpago em 5 passos para SOC/IR: Triagem → Proteções/DIE → YARA+CAPA+IOCs "
            "→ Regra YARA Anti-FP Automática → Relatório HTML5 Dark Mode offline."
        ),
        filename="malware_triage_rapid.md",
        target_kinds=(
            TargetKind.NATIVE_PE,
            TargetKind.NATIVE_ELF,
            TargetKind.NATIVE_MACHO,
            TargetKind.DOTNET,
            TargetKind.ANDROID_APK,
            TargetKind.SCRIPT,
            TargetKind.ARCHIVE,
            TargetKind.UNKNOWN,
        ),
    ),
}


class PlaybookRegistry:
    """Loads, routes, filters by phase, and renders ReAtlas defensive Playbooks."""

    def __init__(self, playbooks_dir: Path | None = None) -> None:
        self.playbooks_dir = playbooks_dir or Path(__file__).resolve().parent

    def list_playbooks(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for spec in PLAYBOOK_SPECS.values():
            path = self.playbooks_dir / spec.filename
            rows.append(
                {
                    "playbook_id": spec.playbook_id,
                    "prompt_name": spec.prompt_name,
                    "title": spec.title,
                    "description": spec.description,
                    "available": path.is_file(),
                    "target_kinds": [k.value for k in spec.target_kinds],
                }
            )
        return rows

    def route_for_case(self, case: Case) -> tuple[str, str]:
        """Select the best Playbook ID for a Case and explain the routing reason."""
        if case.recommended_playbook and case.recommended_playbook in PLAYBOOK_SPECS:
            return case.recommended_playbook, "Explicitly assigned on Case.recommended_playbook."

        target = case.target
        if target.is_memory_dump:
            return (
                "native_pe_elf",
                "Detected unpacked PE memory dump (headers realigned statically); routed to native_pe_elf.",
            )
        if target.target_kind == TargetKind.DOTNET:
            return "dotnet_assembly", "Detected .NET CLR assembly."
        if target.target_kind == TargetKind.ANDROID_APK:
            return "android_apk", "Detected Android APK/DEX container."
        if target.target_kind == TargetKind.SCRIPT:
            return "obfuscated_script", "Detected text/script artifact."
        if target.target_kind == TargetKind.ARCHIVE:
            return "archive_or_extension", "Detected archive/extension package (.vsix/.zip/.whl/.crx/.jar)."

        if target.runtime_language in ("pyinstaller", "nuitka", "electron", "autoit", "nsis", "inno_setup"):
            return (
                "packed_or_vm_protected",
                f"Detected runtime bundler/installer '{target.runtime_language}'; use `extract_embedded` to unpack payloads statically.",
            )

        if target.is_packed_or_vm or (target.detected_protector and target.detected_protector.strip()):
            return (
                "packed_or_vm_protected",
                f"Target flagged as packed/VM-protected ({target.detected_protector or 'entropy/anomaly heuristic'}).",
            )

        if target.target_kind in (TargetKind.NATIVE_PE, TargetKind.NATIVE_ELF, TargetKind.NATIVE_MACHO):
            return "native_pe_elf", f"Detected unpacked native binary ({target.target_kind.value})."

        return (
            "native_pe_elf",
            "Default fallback playbook; run `triage_binary` and `detect_protections` to confirm target archetype.",
        )

    def get_playbook(
        self,
        target_type: str = "auto",
        *,
        case: Case | None = None,
        phase: str | None = None,
    ) -> dict[str, Any]:
        """Return the full or phase-filtered Playbook Markdown plus structured metadata."""
        req = (target_type or "auto").strip().lower()
        routing_reason = "Explicitly requested by caller."

        if req == "auto":
            if case is not None:
                playbook_id, routing_reason = self.route_for_case(case)
            else:
                playbook_id = "native_pe_elf"
                routing_reason = (
                    "No case_id supplied for auto-routing; defaulted to 'native_pe_elf'. "
                    "Pass case_id after `case_manage(action='open')` or `triage_binary` for automatic routing."
                )
        elif req in PLAYBOOK_SPECS:
            playbook_id = req
        else:
            valid = ", ".join(PLAYBOOK_SPECS.keys())
            raise ValueError(f"Unknown playbook target_type '{target_type}'. Valid values: auto, {valid}.")

        spec = PLAYBOOK_SPECS[playbook_id]
        md_path = self.playbooks_dir / spec.filename
        if not md_path.is_file():
            raise FileNotFoundError(f"Playbook file not found: {md_path}")

        full_text = md_path.read_text(encoding="utf-8")
        phases_found = [int(m.group(1)) for m in _PHASE_HEADER_RE.finditer(full_text)]

        content = full_text
        selected_phase: str | None = None
        if phase is not None and str(phase).strip():
            content, selected_phase = self._extract_phase_section(full_text, str(phase).strip())

        return {
            "playbook_id": spec.playbook_id,
            "prompt_name": spec.prompt_name,
            "title": spec.title,
            "description": spec.description,
            "routing_reason": routing_reason,
            "available_phases": phases_found,
            "selected_phase": selected_phase,
            "content_markdown": content,
        }

    def render_prompt_text(
        self,
        playbook_id: str,
        *,
        target_path: str | None = None,
        case_id: str | None = None,
    ) -> str:
        """Render the playbook text wrapped with session context for native MCP Prompts."""
        data = self.get_playbook(playbook_id)
        header_lines = [
            f"# Missão ReAtlas — {data['title']} (`{playbook_id}`)",
            "",
            "Siga rigorosamente as fases, critérios de saída e regras anti-alucinação abaixo usando exclusivamente as tools MCP do ReAtlas.",
        ]
        if target_path:
            header_lines.append(f"- **Alvo informado**: `{target_path}`")
        if case_id:
            header_lines.append(f"- **Case ID informado**: `{case_id}`")
        if not target_path and not case_id:
            header_lines.append(
                "- **Primeiro passo**: peça ou confirme o caminho do artefato e abra/reúse o caso com `case_manage(action='open', target_path=...)`."
            )
        header_lines.extend(["", "---", "", data["content_markdown"]])
        return "\n".join(header_lines)

    @staticmethod
    def _extract_phase_section(markdown: str, phase_query: str) -> tuple[str, str]:
        """Extract one requested `## Fase N` section plus the anti-hallucination footer."""
        matches = list(_PHASE_HEADER_RE.finditer(markdown))
        if not matches:
            return markdown, phase_query

        digits = re.search(r"\d+", phase_query)
        target_num = int(digits.group(0)) if digits else None
        q_lower = phase_query.lower()

        chosen_idx: int | None = None
        for idx, match in enumerate(matches):
            num = int(match.group(1))
            header_line = match.group(0).lower()
            if (target_num is not None and num == target_num) or (q_lower in header_line):
                chosen_idx = idx
                break

        if chosen_idx is None:
            available = ", ".join(f"Fase {m.group(1)}" for m in matches)
            raise ValueError(f"Phase '{phase_query}' not found in playbook. Available: {available}.")

        start = matches[chosen_idx].start()
        if chosen_idx + 1 < len(matches):
            end = matches[chosen_idx + 1].start()
        else:
            # Stop before trailing global rules section if present
            rules_match = re.search(r"^##\s+Regras\s+Anti-Alucina", markdown[start:], re.MULTILINE | re.IGNORECASE)
            end = start + rules_match.start() if rules_match else len(markdown)

        section = markdown[start:end].strip()
        rules_global = re.search(r"^##\s+Regras\s+Anti-Alucina.*$", markdown, re.MULTILINE | re.IGNORECASE | re.DOTALL)
        if rules_global and rules_global.start() >= end:
            section = f"{section}\n\n{rules_global.group(0).strip()}"

        return section, f"Fase {matches[chosen_idx].group(1)}"
