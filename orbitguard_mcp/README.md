# SoroFence MCP server

The [integration guide](../docs/MCP_INTEGRATION.md) covers the stdio JSON-RPC interface, tools and operating modes. Install the [console requirements](../console/requirements.txt) and run from the repository root. On Windows, substitute `python` for `python3`. The final command starts the server and waits for input.

```bash
python3 -m pytest -q orbitguard_mcp/tests
python3 -m orbitguard_mcp
```

The server exposes ten tools.

- `orbitguard_check_policy`
- `orbitguard_pay_x402`
- `orbitguard_capability`
- `orbitguard_capability_redteam`
- `orbitguard_scan_contract`
- `orbitguard_get_audit_log`
- `orbitguard_delegate_capability`
- `orbitguard_active_defense`
- `orbitguard_zk_budget_prove`
- `orbitguard_immune_check`

By default, `orbitguard_pay_x402` runs a read-only preflight (`dry_run`). The `rehearsal` mode checks a recorded Stellar Testnet payment. Neither submits a payment.

**New Testnet purchase.** [Live mode](../docs/MCP_INTEGRATION.md#live-testnet-opt-in) requires a built policy WASM, `SOROFENCE_ALLOW_LIVE_TESTNET=1` in the server environment and `mode="live_testnet"` in the tool call. It creates temporary Friendbot accounts and submits real Testnet transactions. Omit `agent` in this mode. Deny-scenario resources and prices above `max_amount_xlm` are refused before any network work.

`orbitguard_check_policy` resolves agent and merchant IDs and snapshot allowlists against the accounts table of the deployment named by `contract_id`.

The [registry lookup](../docs/MCP_INTEGRATION.md#read-a-recorded-registry-trial) reads the Testnet receipts. Its `blocked_now` field is always `null`. The public catalog reports the default mode in `safety` and describes the opt-in exception in `safety_scope`.

## Client configuration

Run this command in the environment that runs SoroFence on the client machine.

```bash
python3 -m orbitguard_mcp --print-config
```

Merge the generated entry into Claude Desktop's `claude_desktop_config.json`
or Cursor's `mcp.json`. The command uses the active Python interpreter and bundled
evidence. Pass `--root PATH` to select a directory containing `deploy/`.
Add `--contract-id ADDRESS` to pin the default policy check to a specific vault.
The generator omits RPC URLs and live payment opt-ins.

Templates: [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json),
[`examples/cursor_mcp.json`](examples/cursor_mcp.json).

The installed command is `sorofence-mcp` and `serverInfo.name` is `sorofence`. The module and tool names retain the `orbitguard` prefix for compatibility.
