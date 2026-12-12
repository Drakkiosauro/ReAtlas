"""Native MCP Prompts registration for all 7 ReAtlas defensive Playbooks."""

from __future__ import annotations

from typing import Any

from reatlas.mcp_server.tools import ReAtlasServices
from reatlas.playbooks.registry import PLAYBOOK_SPECS


def register_prompts(server: Any, services: ReAtlasServices) -> list[str]:
    """Register the 7 Playbooks as native MCP Prompts (`prompts/list`, `prompts/get`)."""
    registered: list[str] = []

    for playbook_id, spec in PLAYBOOK_SPECS.items():
        def _make_handler(pid: str):
            def _prompt_handler(target_path: str = "", case_id: str = "") -> str:
                return services.playbooks.render_prompt_text(
                    pid,
                    target_path=target_path.strip() or None,
                    case_id=case_id.strip() or None,
                )

            _prompt_handler.__name__ = spec.prompt_name
            _prompt_handler.__doc__ = spec.description
            return _prompt_handler

        handler = _make_handler(playbook_id)
        server.prompt(
            name=spec.prompt_name,
            description=spec.description,
        )(handler)
        registered.append(spec.prompt_name)

    return registered
