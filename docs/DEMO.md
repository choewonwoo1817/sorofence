# SoroFence on Stellar Testnet

[Receipt recovery](https://choewonwoo1817.github.io/sorofence/#race) · [Live order](https://choewonwoo1817.github.io/sorofence/live.html) · [60-second film](assets/order-demo.mp4)

## Two workers, one order

Two workers signed separate transactions against one approval. Both calls succeeded in ledger 6540102. The first paid the seller 1.5 test XLM. The second paid the seller zero and cost the caller 21,020 stroops in fees.

[Recover from grant](HANDOFF.md#recover-from-the-grant) simulates losing both responses. The browser starts without either payment hash, matches the signed calls on Horizon and checks the seller’s balance changes. **View saved receipts** checks the archive digest and labels those records separately.

The [three-worker trial](https://choewonwoo1817.github.io/sorofence/#handoff) uses a different approach. Each worker sends the same signed transaction. A fourth worker recovers the receipt after the others exit. The network fee matched a shared SQLite claim at 62,021 stroops.

## One-minute film

The [film](https://choewonwoo1817.github.io/sorofence/pair.html#film) follows two workers with different signing keys. Their [ten signed transactions](../trials/agent-pair/README.md) use a separate Testnet vault and a single grant.

| Time | Scene |
| --- | --- |
| 0:00 | Two workers can sign for one API order. |
| 0:06 | The buyer approves a market report for 1.5 test XLM. |
| 0:14 | Key A requests another report at the same price. The grant stays open. |
| 0:21 | Both keys request the approved report in ledger 6,554,093. The seller receives 1.5 test XLM once. |
| 0:30 | The [receipt check](https://choewonwoo1817.github.io/sorofence/pair.html#receipts) matches all ten transactions against Horizon. |
| 0:40 | Local replays test different paths from 84 pairs of public purchases. |
| 0:48 | The cost model compares two refund assumptions. |
| 0:55 | [Choose a report](https://choewonwoo1817.github.io/sorofence/live.html) in a fresh single-agent trial. |

## Three payment policies

The policy comparison includes an owner grant and eight calls. Six moved funds and two returned denials. A payment-ID cache handled a ninth request locally. The browser checks both order hashes, call arguments and payouts against Horizon.

## External checkout and costs

[Rail402](https://choewonwoo1817.github.io/sorofence/#weather) quoted the same price for Seoul and Istanbul. The signed test order funded Seoul once for 0.001 test USDC. The buyer saved the weather response locally.

The [cost comparison](https://choewonwoo1817.github.io/sorofence/#costs) separates payment fees, refunds and approval time. In the [three-order example](FIELD_TRIAL.md#approval-work), three additional owner signatures add 90 seconds at an assumed 30 seconds per review. The [refund model](NET_COST.md) compares a payment ID, a shared database and the vault.

## Registry and account

The [buyer desk](https://choewonwoo1817.github.io/sorofence/#desk) replays 27 Testnet transactions with a virtual authenticator. It connects a private budget, a direct Mooring purchase and a report seller blocked by two test voters.

The [live simulation](https://choewonwoo1817.github.io/sorofence/live.html#desk) reads the registry, private budget, smart account and payment policy. It checks the proof count, quorum and seller status, then simulates a 1.5 XLM spend. Reason 25 indicates an active registry block. The reads may span several ledgers.

A [new spending session](https://choewonwoo1817.github.io/sorofence/live.html#session) uses a device passkey and disposable Testnet accounts.

## Console recording

[52-second console tour](assets/sorofence.mp4) · [Local console](../README.md#start-without-a-wallet) · [Test results](TEST_RESULTS.md)

| Time | View | Result |
| --- | --- | --- |
| 0:00 | [Two-vote block](../deploy/registry-quorum-onchain-proof.json) | Two reports from A count as one vote. B confirms in ledger 6475888. C’s ZK vault denies payment in 6475889. |
| 0:10 | [Recovery](../deploy/registry-immune-onchain-proof.json) | In a separate one-vote registry, both calls succeed. Only the call after clearance transfers 1 XLM. |
| 0:20 | Daily limit of 10 XLM | After 8.5 XLM in purchases, 1.5 XLM remains. |
| 0:28 | One extra stroop | The purchase exceeds the limit until midnight UTC. |
| 0:37 | Daily limit of 10.5 XLM | The same purchase fits on both sides of midnight. |
| 0:45 | Local console | The Overview screen calculates both decisions locally. |

## Local playback

The [local page](http://127.0.0.1:8472/#race) serves the saved receipts and cost comparison. The offline verifier checks the archived decisions and signatures with the [console dependencies](../console/requirements.txt).

```sh
python scripts/verify-handoff.py
python -m http.server 8472 --bind 127.0.0.1 --directory docs
```

## Single-use permission

The [2 XLM recording](assets/payment-demo.mp4) shows three consecutive decisions for one worker. The [transaction records](../deploy/capability-onchain-benchmark.json) identify the order and the outcome.

| Ledger | Request | Result |
| --- | --- | --- |
| 6455684 | Substitute a different purchase | `IntentMismatch` |
| 6455685 | Redeem the authorized purchase | 2 XLM approved |
| 6455686 | Reuse that permission | `CapabilityReplayed` |

For the merchant's side, the [separate x402 session](../deploy/x402-session-evidence.json) records five settlements and six denials across eleven purchase attempts. Two additional checks cover reuse of a payment proof and reuse of a transaction with a fresh challenge.

## Daily limit comparison

The [budget calculator](https://choewonwoo1817.github.io/sorofence/#budget) uses the same recorded purchases as the Python 3.10+ command.

```sh
python3 -m console.budget --agent agent-research --per-tx 5 --daily 8 10 --details
```

The first three purchases total 5 XLM. An 8 XLM cap leaves 3 XLM, so the last 5 XLM archive request waits. At 10 XLM, all four fit. This replay uses one agent's settled purchases and sends no payments.

The [later-period comparison](BUDGET_TRIAL.md#freeze-a-cap-and-test-it-on-later-purchases) measures reviews per 100 purchases and delays to essential jobs.
