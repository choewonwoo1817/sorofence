# SoroFence payment demo

[Compare payments](https://choewonwoo1817.github.io/sorofence/) · [Try a fresh order](https://choewonwoo1817.github.io/sorofence/live.html) · [Watch 60 seconds](https://choewonwoo1817.github.io/sorofence/#film)

## Buyer walkthrough in one minute

To use a downloaded copy, run `python -m http.server 8472 --bind 127.0.0.1 --directory docs` from the repository root. Open [local receipt recovery](http://127.0.0.1:8472/#race) and use the navigation on that page. The saved receipts and cost comparison work without Horizon.

1. **0–15 seconds.** Open [receipt recovery](https://choewonwoo1817.github.io/sorofence/#race). Two workers each had a signed transaction for one grant. Imagine both responses were lost. Click **Recover from grant**. The browser starts with neither payment hash.
2. **15–30 seconds.** Read the two rows. Both calls succeeded in the same ledger. The seller received 1.5 test XLM once. Open the zero row and check its balance changes. The caller paid 21,020 stroops even though the vault refused a second payment.
3. **30–45 seconds.** Select **Check the item**. This separate trial starts with an unapproved report at the same price. A payment ID catches the repeat. Only the order grant also stops the wrong item. Follow [the two-city checkout](https://choewonwoo1817.github.io/sorofence/#weather) to see a purchase from an external Testnet seller.
4. **45–60 seconds.** Open [the cost comparison](https://choewonwoo1817.github.io/sorofence/#costs). Keep a stable payment ID if it covers retries. Change the ID and try 12 repeats per 1,000. The grant beats the ID check in that model. A shared order database still costs less if every worker can reach it.

If live history is unavailable, select **View saved receipts**. The browser checks the archive digest and labels the rows as saved. Use `python scripts/verify-handoff.py` to inspect the archived decision and signatures. The [one-minute film](assets/order-demo.mp4) shows the separate wrong-item test.

## Check the current decision

Open the [live simulation](https://choewonwoo1817.github.io/sorofence/live.html#desk) and choose **Simulate on Testnet**. The browser checks that the private budget, smart account and payment policy still reference the same registry. It reads the proof count, quorum and seller status, then simulates an ordinary 1.5 XLM spend with the recorded agent and seller. A refusal with reason 25 means the registry still blocks the seller. The block may expire. These reads can span several ledgers and do not submit a payment.

The [buyer desk](https://choewonwoo1817.github.io/sorofence/#desk) is a separate 27-transaction replay with a virtual authenticator. It connects a private budget, a direct Mooring purchase and a report seller stopped by two test voters. For a separate [fresh XLM run](https://choewonwoo1817.github.io/sorofence/live.html#session), allow about three minutes and choose **Use a passkey for a spending session**.

## Recover a receipt and check costs

Open [the three-worker comparison](https://choewonwoo1817.github.io/sorofence/#handoff) and select **Verify 3 seller transfers**. Each column is a separate order. The two ordinary payments cost the same despite different submission counts. The third adds a one-use on-chain grant. [Recover the original receipt from one file](HANDOFF.md).

To inspect the economics, open [the refund control](https://choewonwoo1817.github.io/sorofence/#refund-model). Move the slider from zero to full recovery. With full recovery the payment ID wins on fees. Enter `-0.015321` in the overhead box to see the vault tie the [shared database estimate](NET_COST.md). The [local comparison](BUYER_CHECK.md#compare-two-checkouts) includes labor and keeps missing refunds unknown.

## One-minute film

Play the [recording](assets/order-demo.mp4) for the timed presentation. The Archive purchase at 0:46 is a completed Testnet run. For a live follow-up, [choose a report](https://choewonwoo1817.github.io/sorofence/live.html), keep the tab open and allow about two minutes. If Testnet is slow, use the recorded receipts below.

The first seven seconds cover a published Base incident. At 0:07 compare the two reports, then read the three seller totals at 0:13. At 0:22 the recorded SoroFence merchant trial follows a lost response. At 0:38 a separate Testnet USDC checkout uses the buyer’s local copy. At 0:46 the browser run selects Archive. At 0:54 the fee example shows when an order grant can pay for itself.

**Buyer walkthrough.** Choose **Approve this order**, then **Pay and drop the reply**. The seller has 1.5 XLM and the buyer has no report. Choose **Recover the report**. The browser checks the recorded bytes and shows the sample without moving any funds.

**Compare three policies.** Select **Verify grant and 8 calls**. The browser rebuilds both order hashes and checks the owner grant, call arguments and seller payouts on Horizon. Six calls moved funds and two returned denials. The ID cache handled a ninth request locally. Open [External checkout](https://choewonwoo1817.github.io/sorofence/#shop). Pick Nirium and follow 0.05 test USDC from the vault to the payer and from that payer to the seller. The buyer checks the quote between these transfers. [Raw records and verifier](ORDER_EVIDENCE.md).

**Show the cost of asking twice.** Open [approval costs](https://choewonwoo1817.github.io/sorofence/#field). Three purchases required three extra owner signatures. The demo signs with a temporary key. With the example inputs, asking a person to review every order adds 90 seconds. Set seconds per review to zero and the two break-even rates converge. No company approval system is connected.

**Optional 2 XLM example.** The [separate vault recording](assets/payment-demo.mp4) shows the three decisions below the fee study.

Compare three recorded decisions on a single-use permission. Change the daily limit from 8 to 10 XLM to see which request would wait. In the separate x402 trial, select **Check the payment on Horizon** to read its hash, status and ledger. Run the Python verifier for the full signed receipt and transfer check.

## Console walkthrough in 52 seconds

A research agent can buy a report and retry the request before anyone checks the invoice. Its team needs to know which purchase was authorized, whether the retry moved funds, and which jobs a tighter limit would delay.

**[Watch the console and registry tour](assets/sorofence.mp4)** · [Start the console](../README.md#start-without-a-wallet) · [Check the receipts](TEST_RESULTS.md)

## Follow the recording

Open **Overview**. The first two scenes show recorded Stellar Testnet transactions from separate registries. The remaining scenes run locally. No wallet or signature is needed.

| Video | Console action | What to look for |
| --- | --- | --- |
| 0–10 s | Open **Two-vote block**. | A reports twice. The count stays at one. B confirms the report in ledger 6475888. C's ZK vault checks the registry and denies payment in 6475889. [Four transactions](../deploy/registry-quorum-onchain-proof.json) |
| 10–20 s | Select **Recovery**. | This registry needs one vote. D's two transactions both succeeded, but only the one after clearance transferred 1 XLM. [Five transactions](../deploy/registry-immune-onchain-proof.json) |
| 20–28 s | In the midnight calculator, set the daily limit to 10 XLM and choose **Max today**. | The agent has spent 8.5 XLM. Exactly 1.5 XLM fits. |
| 28–37 s | Select **Max + 1 stroop**. | The extra 0.0000001 XLM changes today's decision. At midnight UTC the allowance resets. |
| 37–45 s | Raise the daily limit to 10.5 XLM. | The same request now fits on both sides of midnight. This preview leaves the vault unchanged. |
| 45–52 s | Start the console with `python scripts/run-demo.py`. | Open [Overview](http://127.0.0.1:8787) to repeat the comparison. |

## Check a purchase and its retry

The [delegation trial](../deploy/capability-onchain-benchmark.json) records three consecutive decisions for one worker. The merchant and amount alone cannot distinguish them.

| Ledger | Request | Result |
| --- | --- | --- |
| 6455684 | Substitute a different purchase | `IntentMismatch` |
| 6455685 | Redeem the authorized purchase | 2 XLM approved |
| 6455686 | Reuse that permission | `CapabilityReplayed` |

For the merchant's side, the [separate x402 session](../deploy/x402-session-evidence.json) records five settlements and six denials across eleven purchase attempts. Two additional checks cover reuse of a payment proof and reuse of a transaction with a fresh challenge.

## Decide whether to change a limit

Open the [budget calculator](https://choewonwoo1817.github.io/sorofence/#budget) or run this from the repository root with Python 3.10+.

```sh
python3 -m console.budget --agent agent-research --per-tx 5 --daily 8 10 --details
```

The first three purchases total 5 XLM. An 8 XLM cap leaves 3 XLM, so the last 5 XLM archive request waits. At 10 XLM, all four fit. This replay uses one agent's settled purchases and sends no payments.

A platform lead can [test a proposed limit on a later week](BUDGET_TRIAL.md#freeze-a-cap-and-test-it-on-later-purchases) before enabling it. Mark essential jobs in advance. Compare reviews per 100 purchases and count essential jobs delayed. If a policy saves reviews by holding a time-critical report, keep the existing approval process.
