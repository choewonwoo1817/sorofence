# SoroFence MCP server — integration guide

`orbitguard_mcp/` is a Model Context Protocol (MCP) server that exposes the
SoroFence policy vault, the x402 merchant preflight, GuardLint and the audit
log as MCP tools. It speaks JSON-RPC 2.0 over stdio (one JSON message per line,
UTF-8, no embedded newlines) and implements the MCP lifecycle
(`initialize` → `notifications/initialized` → `tools/list` → `tools/call`),
negotiating protocol versions `2025-06-18`, `2025-03-26` or `2024-11-05`.

The default `orbitguard_pay_x402` mode is `dry_run`. It uses a read-only RPC simulation and returns a local 402 example. The `rehearsal` mode checks an existing receipt. Neither submits a transaction.

Only [`mode="live_testnet"`](#live-testnet-opt-in) creates accounts, deploys a vault and submits a new purchase. It also requires `SOROFENCE_ALLOW_LIVE_TESTNET=1` in the server environment.

## Run

Install the [console requirements](../console/requirements.txt) and run these commands from the repository root. On Windows, substitute `python` for `python3`. The last command starts a server that waits for client messages.

```bash
python3 -m orbitguard_mcp --version
python3 -m orbitguard_mcp --print-config
python3 -m orbitguard_mcp
```

The installed command is `sorofence-mcp`. The module name and tool identifiers retain the `orbitguard` prefix for compatibility.

Flags / environment variables:

| Flag | Env | Default |
| --- | --- | --- |
| `--root` | `SOROFENCE_ROOT` | checkout or bundled wheel data |
| `--rpc-url` | `SOROFENCE_RPC_URL` | `https://soroban-testnet.stellar.org` |
| `--contract-id` | `SOROFENCE_CONTRACT_ID` | active deployment evidence (`deploy/x402-session-evidence.json`) |

Diagnostics go to **stderr** only; stdout carries nothing but protocol
messages.

## Client configuration

The console and `/api/mcp/info` show a template with placeholder paths. Keep
the locally generated configuration private because it includes local paths.

Run `python3 -m orbitguard_mcp --print-config` on the client computer using the
Python environment that runs SoroFence. Merge the generated server entry into
the client’s existing configuration. It includes the interpreter and import path,
so starting from another working directory also works. To use a separate
evidence directory, add `--root PATH`. The policy snapshot, account aliases
and audit log then read from that directory.

To pin the default policy check to the submitted vault, run:

```bash
python3 -m orbitguard_mcp --print-config --contract-id CAY3NGCDVHNE5CS76ZJ5WW5AHGRTD6LN27J36QYKLMG6MJOFELQBYPP7
```

The generator includes a contract ID only when explicitly supplied. RPC URLs
and live payment opt-ins stay out of the file. Configure a custom endpoint
through the client process environment. The examples below assume a source checkout.

Claude Desktop — `claude_desktop_config.json` (macOS:
`~/Library/Application Support/Claude/claude_desktop_config.json`, Windows:
`%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "sorofence": {
      "command": "python3",
      "args": ["-m", "orbitguard_mcp"],
      "cwd": "/absolute/path/to/sorofence",
      "env": {
        "PYTHONPATH": "/absolute/path/to/sorofence",
        "SOROFENCE_ROOT": "/absolute/path/to/sorofence"
      }
    }
  }
}
```

Cursor — `~/.cursor/mcp.json` or `.cursor/mcp.json` in the project:

```json
{
  "mcpServers": {
    "sorofence": {
      "command": "python3",
      "args": ["-m", "orbitguard_mcp"],
      "cwd": "/absolute/path/to/sorofence",
      "env": {
        "PYTHONPATH": "/absolute/path/to/sorofence",
        "SOROFENCE_ROOT": "/absolute/path/to/sorofence"
      }
    }
  }
}
```

Source checkout templates are in `orbitguard_mcp/examples/claude_desktop_config.json`
and `orbitguard_mcp/examples/cursor_mcp.json`. The console's **MCP server**
screen shows placeholder paths. Generate the configuration on the computer
that runs the MCP client.

## Tools

| Tool | Arguments | What it does | Network |
| --- | --- | --- | --- |
| `orbitguard_check_policy` | `agent`\*, `merchant`\*, `amount_xlm`\*, `mode` (`onchain`\|`snapshot`), `contract_id` | Runs the deployed contract's `preview_spend` simulation over Soroban RPC (read-only) or, with `mode=snapshot`, the off-chain rule mirror against the recorded deployment snapshot. Returns `approved`, `reason`, `spent_today`, `daily_remaining`, `day`. | `onchain`: Soroban RPC; `snapshot`: none |
| `orbitguard_pay_x402` | `resource`\*, `max_amount_xlm`, `mode` (`dry_run`\|`rehearsal`\|`live_testnet`), `agent` | Resolves a catalog resource (e.g. `market-intel`), applies an optional client ceiling, runs `preview_spend`, and returns a local 402 example (nonce, `expires_at`, `payTo`, asset, amount). `mode=rehearsal` replays the recorded testnet settlement proof through the merchant verifier; `mode=live_testnet` (opt-in via `SOROFENCE_ALLOW_LIVE_TESTNET=1`) runs a real testnet settlement with ephemeral Friendbot keys. | `dry_run`/`rehearsal`: Soroban RPC; `live_testnet`: Soroban RPC + Friendbot |
| `orbitguard_capability` | `action`\* (`mint`\|`inspect`\|`revoke`\|`redeem`), `agent`, `merchant`, `resource`, `task_id`, `max_amount_xlm`, `expiry_offset_ledgers`, `cap_id`, `amount_xlm`, `attempt_resource`, `attempt_max_unit_price_xlm`, `intent_hash` | Single-use intent-bound capability lifecycle on the deterministic reference ledger (`sorofence_core`). `mint` builds the canonical `intent.v1` commitment (`intent_hash`) and registers a capability; `redeem` tests swap/override probes and returns `receipt.approved`, `receipt.reason`, `intent_diff`, and nullifier state. | none |
| `orbitguard_capability_redteam` | `scenario` (`all`\|`RT-12`..`RT-16`) | Runs deterministic capability red-team scenarios (`RT-12` intent swap, `RT-13` double-spend replay, `RT-14` expiry, `RT-15` cross-agent hijack, `RT-16` amount tamper). | none |
| `orbitguard_delegate_capability` | `action`\* (`enable`\|`delegate`\|`revoke_root`\|`inspect`), `parent_cap_id`, `sub_agent`, `expiry_offset_ledgers`, `child_max_amount_xlm`, `max_depth`, `resource`, `task_id` | Budget-conserving A2A sub-delegation (`parent.max_amount -= child_max_amount`) and cascading root revocation. Child expiry is capped at parent expiry. `cascaded_children` lists only descendants newly marked `parent_revoked` by this call. | none |
| `orbitguard_active_defense` | `action`\* (`status`\|`configure_breaker`\|`clear_quarantine`\|`register_canary`\|`probe_canary`\|`verify_audit_chain`), `agent`, `merchant`, `max_consecutive_denials`, `cap_id`, `amount_xlm` | Simulates circuit breakers and canary traps on the local ledger and verifies its audit chain. | none |
| `orbitguard_zk_budget_prove` | `limit_units`, `spent_before_units`, `spend_amount_units` | Generates and locally verifies a 16-bit BN254 Pedersen + CDS Sigma OR-Proof for up to 65,535 units with `SoroFenceZKBudget` (0 B plaintext daily limit on-chain). | none |
| `orbitguard_immune_check` | `target`, `registry_id` | Reads a recorded registry trial and computes a deterministic target hash. Current block status is unknown. | none |
| `orbitguard_scan_contract` | `target`\*, `min_severity` (`low`\|`medium`\|`high`\|`critical`) | Runs GuardLint (**20 rules `OG001–OG020`**). `target` accepts `orbitguard-policy`, `smart-account`, `zk-budget`, `immune-registry`, `vulnerable-fixture`, or a repository-relative `.rs` path (≤ 512 KiB). | none |
| `orbitguard_get_audit_log` | `outcome` (`all`\|`settled`\|`denied`), `limit` (1–100) | Returns recorded x402 decisions. The text reports verified purchases on the selected page. Structured `counts` cover the full session. The `verified` flag checks recorded settlement consistency offline. | none |

The local nonce is illustrative. Ask the merchant for a fresh quote before paying.
Use `dry_run` to preview another agent. Rehearsal requires the recorded buyer.
An amount above the client ceiling skips both the policy RPC and rehearsal.
Check `approved` for the current policy decision and `rehearsal.matches_expected`
for the recorded scenario, including its receipt and step checks.

### Read a recorded registry trial

`orbitguard_immune_check` works offline. With no `registry_id`, it selects the [single-report recovery trial](../deploy/registry-immune-onchain-proof.json). To inspect the [two-vote trial](../deploy/registry-quorum-onchain-proof.json), use these arguments.

```json
{
  "target": "merchant-data-api",
  "registry_id": "CAPRC6AHC2MMACOKPH4EVF22FK57ZNGXFHX6K6VAWUM6HQHR44NSOJAU"
}
```

Expect `quorum: 2` and four recorded steps from ledger 6475886 through 6475889. The merchant match is `null` because the two-vote recording omits the merchant identity. In the recovery trial, a match means the merchant was reported and later cleared. A mismatch means the recording concerns another merchant.

- `blocked_now` is always `null`. A current decision requires a separate registry read.
- `live_cross_contract_steps` counts transactions in the selected recording. The two verification flags report whether the recovery and voting timelines passed their consistency checks.
- `no_registry_evidence` means no unique, consistent recording matches the requested registry. The server does not substitute a different deployment.

### Live testnet opt-in

Build the vault with `stellar contract build` from a source checkout. The server looks for `target/wasm32v1-none/release/orbitguard_policy.wasm` under its configured root. The [recorded run](LIVE_DEMO.md) can be inspected without enabling payments.

Omit `agent` because the live demo creates a temporary buyer. If a later check
fails after confirmed settlement, `ok` is false and `funds_moved` still reports
the confirmed amount.

`orbitguard_pay_x402` with `mode="live_testnet"` requires `SOROFENCE_ALLOW_LIVE_TESTNET=1`
in the MCP server environment. Without it the tool returns an `isError` result with
`error: live_testnet_disabled` before any RPC call or key generation. With it, the tool:

1. refuses deny-scenario resources (`unsupported_resource`) and prices above
   `max_amount_xlm` (`client_ceiling_exceeded`) before any network work;
2. generates ephemeral owner/agent/merchant keypairs in memory, funded by Friendbot;
3. uploads `orbitguard_policy.wasm`, creates a fresh policy vault, deposits
   20 test XLM and registers the agent policy for the resource price;
4. runs `402 PAYMENT-REQUIRED` → `preview_spend` → real `spend(agent, merchant, amount)`
   transaction → `PAYMENT-SIGNATURE` → merchant verification → `200 OK` → replay
   `402 nonce_already_used` / `402 tx_already_redeemed`;
5. returns public data only (`contract_id`, `settlement_tx`, `http`, `steps`,
   `verification_checks`, `secret_scan.hits == 0`); keys are discarded and never returned.

Offline tests cover the refusal without the env var, the exact-string check (`"1"` only), the
schema enum, ceiling/deny refusal, and error mapping.

`*` = required. Agent and merchant accept a Stellar account address (`G...`) or
a catalog id (`agent-research`, `agent-outreach`, `agent-unknown`;
`merchant-data-api`, `merchant-compute`, `merchant-email-api`,
`merchant-unlisted`).

### Result shape

Every `tools/call` result follows the MCP 2025-06-18 shape:

```json
{
  "content": [{ "type": "text", "text": "APPROVED · 1.5 XLM …" }],
  "structuredContent": { "ok": true, "approved": true, "reason": "None" },
  "isError": false
}
```

Domain failures (unknown resource, RPC outage) return `isError: true` with
`structuredContent.ok=false` and `error`/`detail`; protocol failures (unknown
tool, arguments violating the tool's input schema) return JSON-RPC errors
`-32602` with `data.code`. Standard codes: `-32700` parse error, `-32600`
invalid request, `-32601` method not found, `-32602` invalid params, `-32603`
internal error.

### Reading a local budget decision

For `orbitguard_zk_budget_prove`, use `approved` for the decision. The tool never
submits a payment. With the defaults of 100 units per day and 40 already spent,
a request for 60 leaves zero. A request for 61 returns `approved=false`,
`reason=AmountExceedsDailyLimit`, `proof_status=not_generated` and
`remaining_units=-1`. The negative value is the projected shortfall.
Both decisions return `ok=true` and `isError=false`. A local verification failure
returns `isError=true` and `approved=false`. Inputs outside the published
integer ranges return JSON-RPC `-32602`.

## Example stdio session

Why can a recorded purchase settle while a new request is denied? Start
`python3 -m orbitguard_mcp` from the repository root with the default evidence
and no contract override. Send these lines in order. This example needs no
wallet or RPC connection and leaves the recorded state unchanged.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"1.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"orbitguard_check_policy","arguments":{"agent":"agent-research","merchant":"merchant-unlisted","amount_xlm":"1","mode":"snapshot"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"orbitguard_check_policy","arguments":{"agent":"agent-research","merchant":"merchant-data-api","amount_xlm":"0.0000001","mode":"snapshot"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"orbitguard_get_audit_log","arguments":{"outcome":"settled","limit":1}}}
```

Read each response by its ID. The initialization notification has no response.

| ID | What to look for |
| --- | --- |
| 1 | Server `sorofence`, protocol `2025-06-18` |
| 2 | Ten tools with input schemas |
| 3 | The merchant is outside the list. Expect `MerchantNotAllowed`. |
| 4 | The merchant is eligible, but the agent has spent all 10 XLM. Even one stroop returns `AmountExceedsDailyLimit`. |
| 5 | One earlier `market-intel` settlement for 1.5 XLM at ledger 6385229. The local receipt has `verified: true`. |

Both policy calls return `isError: false` and `structuredContent.approved: false`.
Use `approved` for the decision. In response 4 the amounts in
`structuredContent` are decimal strings in stroops. The request has `amount: "1"`,
`spent_today: "100000000"` and `daily_remaining: "0"`. The human-readable
text uses XLM. A past settlement does not authorize another purchase.

## Tests

```bash
python3 -m pytest -q orbitguard_mcp/tests
```

The suite contains 48 tests. The 44 tool and protocol cases cover policy previews, grant handling, x402 settlement, GuardLint, audit filters and JSON-RPC messages. Four client launch tests check configuration, UTF-8 input and stdio execution. Run `python3 -m pytest --collect-only -q orbitguard_mcp/tests` to list the cases.
