"""MCP Server bootstrap compatible with MCP SDK v2 (`MCPServer`) and v1 (`FastMCP`)."""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Any

from reatlas import __version__
from reatlas.core.config import ReAtlasConfig, get_config
from reatlas.mcp_server.prompts import register_prompts
from reatlas.mcp_server.tools import ReAtlasServices, register_tools

MCP_SDK_MAJOR: int = 0
MCP_IMPORT_ERROR: str | None = None
_MCPServerClass: Any = None

try:
    from mcp.server.mcpserver import MCPServer as _SDKServer  # type: ignore[import-not-found]

    _MCPServerClass = _SDKServer
    MCP_SDK_MAJOR = 2
except ImportError as exc_v2:
    try:
        from mcp.server.fastmcp import FastMCP as _SDKServer  # type: ignore[import-not-found]

        _MCPServerClass = _SDKServer
        MCP_SDK_MAJOR = 1
    except ImportError as exc_v1:
        MCP_IMPORT_ERROR = f"MCP SDK v2 ({exc_v2}) and v1 ({exc_v1}) unavailable."

SERVER_INSTRUCTIONS = (
    "ReAtlas is a defensive reverse engineering and malware triage MCP server. "
    "Always work summary-first: open a persistent Case with `case_manage(action='open')`, "
    "consult `get_playbook(target_type='auto', case_id=...)` (or a native `/playbook_*` prompt), "
    "paginate retained evidence via `inspect_evidence`, and anchor every Observation/Inference "
    "finding in `notebook_record` to real `evidence_ids`. Never execute untrusted artifacts."
)


def create_mcp_server(config: ReAtlasConfig | None = None) -> tuple[Any, ReAtlasServices]:
    """Build and configure a ReAtlas MCP server with tools and native prompts registered."""
    if _MCPServerClass is None:
        raise RuntimeError(f"Cannot start ReAtlas MCP server: {MCP_IMPORT_ERROR}")

    cfg = config or get_config()
    services = ReAtlasServices(cfg)

    if MCP_SDK_MAJOR >= 2:
        server = _MCPServerClass(
            name="reatlas",
            title="ReAtlas Reverse Engineering MCP",
            instructions=SERVER_INSTRUCTIONS,
            version=__version__,
        )
    else:
        server = _MCPServerClass(
            name="reatlas",
            instructions=SERVER_INSTRUCTIONS,
        )

    register_tools(server, services)
    register_prompts(server, services)
    return server, services


def _configure_stdio_hygiene() -> None:
    """Keep stdout strictly reserved for JSON-RPC frames by routing all logging to stderr."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        stream = getattr(handler, "stream", None)
        if stream is sys.stdout:
            root.removeHandler(handler)
    if not root.handlers:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setLevel(logging.WARNING)
        root.addHandler(stderr_handler)
    root.setLevel(logging.WARNING)
    try:
        import lief

        lief.logging.disable()
    except Exception:
        pass


def run_server(
    *,
    transport: str = "stdio",
    config: ReAtlasConfig | None = None,
) -> None:
    """Start the ReAtlas MCP server on the requested transport."""
    if transport == "stdio":
        _configure_stdio_hygiene()
    server, _ = create_mcp_server(config)
    server.run(transport=transport)  # type: ignore[arg-type]


def main(argv: list[str] | None = None) -> None:
    """Entrypoint for the `reatlas-mcp` console script."""
    parser = argparse.ArgumentParser(
        prog="reatlas-mcp",
        description="Run the ReAtlas Reverse Engineering MCP Server.",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Serve over stdio transport (default).",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport to use (default: stdio).",
    )
    args = parser.parse_args(argv)
    transport = "stdio" if args.stdio else args.transport
    try:
        run_server(transport=transport)
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
