"""SoroFence MCP server — stdio JSON-RPC 2.0 tools for the SoroFence policy vault.

The public product name is SoroFence; the Python package keeps the
``orbitguard_mcp`` name and the tool namespace keeps the ``orbitguard_``
prefix, matching the repository's internal identifiers (contract type
``OrbitGuardPolicy``, evidence schema, console entry points).
"""

from __future__ import annotations

SERVER_NAME = "sorofence"
SERVER_TITLE = "SoroFence MCP server"
__version__ = "1.0.0"

__all__ = ["SERVER_NAME", "SERVER_TITLE", "__version__"]
