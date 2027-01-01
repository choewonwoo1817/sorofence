"""Runtime settings for the SoroFence MCP server."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sorofence_core.resources import DATA_ROOT
from sorofence_core.settings import setting

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RPC_URL = "https://soroban-testnet.stellar.org"


@dataclass(frozen=True)
class McpSettings:
    """Paths and endpoints the MCP tools read from (no secrets are held here)."""

    root: Path = DATA_ROOT
    rpc_url: str | None = None
    contract_id: str | None = None

    @classmethod
    def from_env(
        cls,
        *,
        root: Path | str | None = None,
        rpc_url: str | None = None,
        contract_id: str | None = None,
    ) -> McpSettings:
        env_root = setting("ROOT")
        resolved_root = Path(root) if root is not None else (Path(env_root) if env_root else DATA_ROOT)
        return cls(
            root=resolved_root.resolve(),
            rpc_url=rpc_url or setting("RPC_URL") or None,
            contract_id=contract_id or setting("CONTRACT_ID") or None,
        )
