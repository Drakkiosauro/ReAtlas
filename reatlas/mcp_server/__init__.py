"""ReAtlas MCP Server (SDK v2/v1 compatible), budget middleware, tools, and prompts."""

from __future__ import annotations

from reatlas.mcp_server.middleware import enforce_budget, make_error_envelope
from reatlas.mcp_server.server import MCP_SDK_MAJOR, create_mcp_server, run_server
from reatlas.mcp_server.tools import ReAtlasServices

__all__ = [
    "MCP_SDK_MAJOR",
    "ReAtlasServices",
    "create_mcp_server",
    "enforce_budget",
    "make_error_envelope",
    "run_server",
]
