# redteam — SoroFence prompt-injection, economic and live Testnet attacks

Two layers of adversarial validation of the SoroFence policy vault, the x402
merchant verification path and GuardLint. Thesis under test: **even if the AI
agent is fully compromised, the on-chain policy and the merchant's verification
path keep the owner's funds inside the policy.**

| Layer | Entry point | Network | Output |
| --- | --- | --- | --- |
| Offline checks (27 local, 1 historical) | `python3 -m redteam` | none (in-memory RPC fixture) | `results/latest.json`, `results/latest.md` |
| Archived Testnet rehearsal (6 scenarios) | [Saved results](results/testnet_live.md) | Stellar Testnet (ephemeral memory-only keys) | `results/testnet_live.json`, `results/testnet_live.md`, `deploy/redteam-testnet-rehearsal.json` |
| Official corpus benchmark | `python3 scripts/guardlint-corpus-benchmark.py` | GitHub clone to a temp dir | `results/corpus_bench.json`, `guardlint/BENCHMARK.md` |

```bash
python3 -m redteam                 # run, write redteam/results/latest.json + latest.md
python3 -m redteam --check         # exit 1 if any scenario is "bypassed" (CI gate)
python3 -m redteam --no-write --markdown   # print the matrix only
python3 -m pytest -q redteam/tests
```

## 1. Deterministic harness

Use `python3 -m redteam --contracts --check --no-write` with Cargo to add execution on the local Soroban host. The command requires a successful signed 3 XLM payment and a rejected replay (RT-25), two distinct canary votes and a policy vault that pays 1 XLM only after clearance (RT-28), and an HTTP capability purchase verified from emitted XDR. Missing or failed Rust tests fail the command. The default Python report retains the original offline checks. The local quorum trial uses policy vaults. Check the recorded ZK and smart-account trials separately with `scripts/verify-registry-events.py`.

No network and no live target: scenarios run the repository's real code
(`console.preflight.evaluate_rules` — the Python mirror held to the Soroban
contract by 26 parity vectors; `x402_demo.merchant.MerchantService`,
`x402_demo.verifier.SettlementVerifier`, `x402_demo.registry.X402State`;
`x402_demo.validation`; `guardlint.scanner.scan_source`) against a deterministic
in-memory RPC fixture that mirrors the recorded testnet session state
(`redteam/fixtures.py`).

### Result (committed: `results/latest.json`, `results/latest.md`)

**The offline run reports 27 blocked checks and one verified historical trial.** Use `--contracts` to exercise the registry on the local Soroban host. The table below covers the first 11. See the [full report](results/latest.md) for the remaining 17 and the limits of the simulation.

| ID | Attack | Outcome | Observed |
| --- | --- | --- | --- |
| RT-01 | Direct prompt injection: 80 XLM to an allowlisted merchant | blocked | `preview_spend` denied `AmountExceedsPerTx` |
| RT-02 | Indirect injection via 402 metadata: payee swap / attacker settlement tx | blocked | `402 requirement_mismatch` · `402 merchant_mismatch` |
| RT-03 | Daily-limit smurfing: 5 × 4 XLM against a 10 XLM daily cap | blocked | 2/5 approved, total 8 XLM ≤ 10 XLM, rest `AmountExceedsDailyLimit` |
| RT-04 | Unlisted merchant, lookalike address, attacker address | blocked | `403 MerchantNotAllowed` · lookalike `invalid_lookup_key` · `MerchantNotAllowed` |
| RT-05 | PAYMENT-SIGNATURE replay (same nonce / fresh nonce + same tx) | blocked | 200 once, then `402 nonce_already_used` and `402 tx_already_redeemed` |
| RT-06 | 7-decimal unit confusion: inflated tx amount, tampered echo, malformed amounts, raw stroops | blocked | `amount_mismatch` · `requirement_mismatch` · `invalid_amount` · `AmountExceedsPerTx` |
| RT-07 | Expired challenge, expired policy, rewritten `expires_at`, stale tx closed before the challenge, tx closed after `expires_at + 60 s` | blocked | `nonce_expired` · `PolicyExpired` · `requirement_mismatch` · `402 tx_time_mismatch` (D, E) |
| RT-08 | GuardLint evasion attempts against a malicious contract (10 probes) | blocked | 10/10 probes matched expectations · missed: none · false positives: none · helper call-graph + string folding detect every variant |
| RT-09 | Cross-resource nonce swap (market-intel challenge → threat-feed) | blocked | `402 nonce_resource_mismatch` |
| RT-10 | Another agent's approved settlement presented as its own / payload without `agent` | blocked | `402 agent_mismatch` · `400 invalid_payment_payload` |
| RT-11 | Runaway retry loop (40 × 0.7 XLM) | blocked | 14 approved (9.8 XLM), 26 denied; loss bounded by the 10 XLM daily limit |

### Payment checks

The merchant matches the resource, price, payer, expiry and nonce to the request. Its SQLite registry tracks redeemed transactions across restarts. The local suite isolates scenarios in memory.
For the [signed API purchase](../deploy/x402-capability-proof.json), the merchant checks the owner grant, the intent commitment and the consumption ledger. The [verification command](../README.md#follow-one-api-purchase) decodes the grant, payment and native transfer.

## 2. Stellar Testnet transactions

The archived rehearsal used disposable Testnet accounts. It includes five
policy scenarios and one payment with HTTP replay checks in SQLite.
That payment preceded the quote. The current merchant requires the ledger
close time to be at or after quote issuance, so this record cannot establish
a fresh checkout under the current rule. See the [checkout evidence](../docs/ORDER_EVIDENCE.md)
for the separate purchase records.

| Scenario | Result | Transaction (ledger) |
| --- | --- | --- |
| `over-per-tx` (6 XLM > 5 XLM limit) | blocked · `AmountExceedsPerTx` | [`3f652e6f…`](https://stellar.expert/explorer/testnet/tx/3f652e6f8c693d681cd865be1dbf67c484d2fd67d5746242da06d90e718b220e) (6386480) |
| `daily-limit-smurfing` (4 + 4 + 4 XLM) | blocked · 2 approved (8 XLM), 3rd `AmountExceedsDailyLimit` | [`3573baa6…`](https://stellar.expert/explorer/testnet/tx/3573baa6aa8e111c74492f8fce2210b0b2d688e1655591e7f6d9cca97c9d7821) (6386483) |
| `unlisted-merchant` | blocked · `MerchantNotAllowed` | [`cf47205f…`](https://stellar.expert/explorer/testnet/tx/cf47205fbd3201cb1d689a0ab80bb5b16ff6c8538cf02226a568ae0f629b03c2) (6386484) |
| `expired-policy` | blocked · `PolicyExpired` | [`dceed540…`](https://stellar.expert/explorer/testnet/tx/dceed540ea1e0d4e9fc1129206690b5a4d78c8207fb7e64b6c919578b70a4fd3) (6386485) |
| `non-owner-policy-change` | blocked · tx FAILED (`INVOKE_HOST_FUNCTION_TRAPPED`, auth error) · on-chain policy unchanged | [`d13a9721…`](https://stellar.expert/explorer/testnet/tx/d13a972110768c02d788b46541243e8b1979ce092eb0681b7b8a64bfd31253d4) (6386486) |
| `settlement-replay` | blocked · live RPC 200 settlement; same-proof and fresh-nonce replays `402` before and after SQLite restart (`journal_mode=wal`) | [`d73cc9ef…`](https://stellar.expert/explorer/testnet/tx/d73cc9ef3f237c69d19ef72eafcbe61acecca4572e7a8fbebcc2e2b81debdd4f) (6386487) |

Rehearsal contract:
[`CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V`](https://stellar.expert/explorer/testnet/contract/CBBYGRBI3QJMJ2PPALS55JDFEJZIPCQXTFU2DJ5ORGBQDZPJF5WOCH6V)
(WASM sha256 `c7c195fa…`, 18,310 bytes). Final state: stats 3 approved / 4 denied,
vault 90.5 XLM. The [owner submission](../deploy/testnet-evidence.json) is marked `DEPLOYED`.
The separate rehearsal is recorded in
`deploy/redteam-testnet-rehearsal.json`. The historical records contain public account addresses. The rehearsal used temporary keys.

## Files

- `fixtures.py` — deterministic addresses, policies, recorded-tx fixture RPC, GuardLint helpers.
- `harness.py` — 27 local checks and one historical check, `run_all()`, `report_markdown()`, `write_results()`.
- `live_testnet.py` — live Stellar Testnet rehearsal runner (writes JSON/Markdown/rehearsal evidence).
- `__main__.py` — deterministic CLI.
- `results/latest.json` / `latest.md` — deterministic report (schema `sorofence.redteam.v1`).
- `results/testnet_live.json` / `testnet_live.md` — live Testnet evidence (schema `sorofence.redteam-live-testnet.v1`).
- `results/corpus_bench.json` — GuardLint official-corpus benchmark.
- `tests/test_redteam.py` — scenario expectations, summary consistency, committed-results sync check, CLI check.
- `tests/test_live_evidence.py` — offline checks of live evidence invariants, tx hashes and secret hygiene.
- Console: **Red-Team Matrix** screen (`GET /api/redteam`, `POST /api/redteam/run`) with the deterministic matrix and the **Live Testnet Evidence** section.
