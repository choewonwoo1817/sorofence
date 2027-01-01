# What does one more payment cost?

[Change the refund and staff cost](https://choewonwoo1817.github.io/sorofence/#refund-model) · [Check your order logs](BUYER_CHECK.md#compare-two-checkouts)

**Keep an existing shared order check when it already covers every worker.** An atomic database claim that checks both seller and order matched the grant in our replay. A payment ID alone covered retries at the same seller. Workers with separate stores can submit [two claims against one grant](FIELD_TRIAL.md#two-workers-one-grant). The vault enforces a single release. The [external Rail402 checkout](BUYER_CHECK.md#one-approval-two-cities) still needs a shared journal for retries and delivery recovery. Include that storage cost in the vault budget.

**If the buyer can sign once before dispatch**, [compare three workers on Testnet](HANDOFF.md). An actual shared SQLite claim and three copies of a single signed transaction both cost 0.0062021 test XLM in payment fees. That trial measures recovery of one approved payment. The model below includes a wrong-item request and uses a proxy for the database payment.

## Who bears a second payout?

A [Stellar SDK payment workflow issue](https://github.com/stellar/js-stellar-sdk/issues/1624) identifies concurrent submissions and uncertain transaction status as integration problems for wallets, exchanges and treasury software. A useful first buyer is a team that already approves a purchase, needs separate signatures after dispatch and cannot require all runners to share a writable order database.

| Public record | What changed hands | Who carries the cost |
|---|---|---|
| [Two Stellar API payments](BUYER_CHECK.md#what-two-stellar-debits-tell-us) | The buyer sent 0.02 USDC twice. The publisher reports that the first request delivered no data and the payment was left unrefunded by agreement. | The [signed fee-bump transactions](stellar-fees.json) charge another account 23,579 stroops each. The sponsor paid 0.0047158 XLM in total. |
| [Chainflip Proposal 008](https://chainflip.io/blog/proposal-008-passed-making-tron-usdt-lps-whole) | The operator reports that six withdrawals were paid twice on Tron, removing 736,442.17 USDT. | The approved compensation plan shows a vault surplus moving from about $1,334,083 to $585,147.84 after covering a $748,935.16 shortfall. |

The second row is an operator disclosure. The reported withdrawal loss and the compensation provision measure different things. Do not add them or treat the difference as a fee. The incident involved another network and a different payout path. It establishes the operator's exposure and gives no basis for assigning that loss to a SoroFence deployment. No customer savings are attributed to either case.

The [Stellar receipt check](../scripts/retry-evidence.py) verifies the same sponsor’s signature on both mainnet transactions, each inner signature, successful results and their net fees. Run `python scripts/retry-evidence.py --live` to check the public records. No exchange rate is needed. A policy that holds the second request still leaves the buyer without data if the first reply never arrived.

**What can the buyer control?** Keep the original order key across workers. A separately approved withdrawal or refund with a new order key is outside this protection. [Compare payment IDs, a shared claim, signed copies and one grant](HANDOFF.md#compare-the-four-routes) before changing the payment path.

## A real bill can be paid twice and still be recovered

The [US Department of Homeland Security, FY2012 Q3](https://www.dhs.gov/sites/default/files/publications/FY12%20Q3%20High%20Dollar%20Overpayments%20Report_0.pdf#page=2) lists five entity overpayments and three individual payments. We included all five entity rows in the current quarter table. These are selected high-dollar errors. There is no denominator of successful orders.

| Office and payment date | Issue in the report | Excess USD | Initially recovered | Recovered by follow-up |
|---|---|---:|---:|---:|
| CBP Chicago, Apr 5 | Duplicate with incorrect invoice number | 28,474.71 | 28,474.71 | 28,474.71 |
| FO Cherry Hill, Apr 10 | Incorrect reference from supporting documentation | 266,400.87 | 266,400.87 | 266,400.87 |
| FO McLean, Apr 16 | Duplicate invoices | 40,606.79 | 0.00 | 40,606.79 |
| ICE Montgomery City, Apr 3 | Wrong vendor selected | 38,111.40 | 38,111.40 | 38,111.40 |
| ICE Montgomery City, Feb 21 | Wrong vendor selected | 43,005.50 | 43,005.50 | 43,005.50 |
| **Total** | | **416,599.27** | **375,992.48** | **416,599.27** |

The [next quarterly report, PDF page 7](https://www.dhs.gov/sites/default/files/publications/quarterly-high-dollar-overpayments-report-july-to-september2012_0.pdf#page=7) matches McLean by office, payment and identification dates and amount. An invoice offset settled the outstanding $40,606.79. Each recovery column is cumulative. **Avoiding every extra payment would have saved $0 in final principal.** The reports do not itemize collection labor, transaction fees or the cost of delayed access to cash.

### What the controls could distinguish

We mapped one excess cent to one local token unit. We reconstructed the approvals because the reports do not contain approval IDs. In the two vendor cases we allowed both sellers, issued the approval for the right seller, attempted payment to the other one and then corrected it. We modeled the invoice cases as one approved payment followed by another attempt. **Cherry Hill is a sensitivity case.** The source identifies an invoice entry error but does not establish a single reusable approval.

| Local rule for five modeled purchases | Extra payments | Correct payments |
|---|---:|---:|
| A fresh payment ID per attempt | 5 | 5 |
| Same payment ID within each seller | 2 | 5 |
| Shared SQLite order and seller check | 0 | 5 |
| One Soroban grant per order | 0 | 5 |

The stable seller-scoped ID would let **$81,116.90** of wrong-recipient payments through in this model. Both were recovered. A system that already binds the recipient and enforces a single order can match the last two rows. A seller’s payment ID cache need not know the buyer’s approved seller.

The [SQLite comparison](../scripts/vendor_costs.py) uses a unique seller and payment ID, or an atomic conditional update against a shared approval. It counts authorizations to pay. The [Soroban test](../contracts/orbitguard-policy/tests/settlement.rs) runs contract calls with mocked signatures, checks seller balances, and shows that a newly issued second grant pays again. Neither experiment recreates the original accounting systems. The public records are research material. Our [Stellar Testnet transactions](FIELD_TRIAL.md#compare-seller-limits-a-payment-id-and-a-grant) are separate.

## Where money stayed outstanding

- [United Learning Trust, accounts for 2021–22, printed pages 29 and 37](https://find-and-update.company-information.service.gov.uk/company/04439859/filing-history/MzM2NTY2MjkzOWFkaXF6a2N4/document#page=31) reported an authorized £133,637 duplicate in 2017. The supplier entered liquidation. The trust reported no repayment and sought permission to write off the debt. The filing does not establish final recovery or a common approval ID.
- [New Jersey State Comptroller, sections III.B.1 and IV](https://www.nj.gov/comptroller/reports/2024/approved/20240416.shtml) documented one $110,514.41 invoice paid under two purchase orders. The interest-free repayment schedule of 60 × $1,000 plus $50,000 falls $514.41 short even if fully performed. A schedule is not collected cash. If each purchase order generates a valid grant, both can pay.

We credit neither amount as prevented. Preserve the purchase approval upstream. A wrong seller already present in the approved record is another case the grant cannot fix.

## Compare costs in one unit

The same Stellar Testnet trial requested wrong report A, correct B and a retry of B. Every request quoted 1.5 test XLM. A positive difference means the vault costs less. Setup and operating costs are equal in this table.

| Method | Paid to seller | Network fees | Cost with no refund | Cost with A fully refunded |
|---|---:|---:|---:|---:|
| Payment ID | 3.0 | 0.0065023 | 3.0065023 | 1.5065023 |
| Shared DB, modeled | 1.5 | 0.0051291 | 1.5051291 | 1.5051291 |
| SoroFence | 1.5 | 0.0204501 | 1.5204501 | 1.5204501 |

The [19 signed records](payment-identifier-xdr.json.gz) cover the ID and vault runs. The shared DB model rejects A and the retry locally. It uses the first ordinary ID-arm spend as a proxy for B's only network fee. The actual second spend occurred after state had already been written. There is no third DB settlement run.

- **Against payment ID**, the vault saves 1.4860522 test XLM without a refund and costs 0.0139478 more at full recovery. The crossover is about 99.07% refunded.
- **Against shared DB**, the vault costs 0.0153210 more in this model. It breaks even if it avoids that much in other costs across the three requests.

Subtract the vault’s additional costs from each difference. Include setup allocated to the period, staff, infrastructure, refund handling and financing. Test XLM has no cash exchange rate. These fees stay separate from historical USD and GBP amounts.

## Reproduce or change assumptions

Install the [console requirements](../AGENTS.md). Run from the repository root.

```sh
python3 scripts/vendor_costs.py
python3 scripts/vendor_costs.py --refund-percent 0 --overhead-stroops 0
python3 scripts/vendor_costs.py --expenses docs/vendor-expenses.example.json
cargo test --locked -p orbitguard-policy --test settlement vendor_recovery_one_approval_per_order
```

The CLI defaults to full recovery for the Testnet sensitivity check. The browser starts with the original payment totals. The verifier checks our [pinned transcription](vendor-recovery.json) and the signed Testnet archive offline. It does not download the historical reports. The customer savings field stays null.

For the five-case USD model, copy the [example](vendor-expenses.example.json) outside this repository. Enter one nonnegative total for each category per method across all five modeled orders. Use cents for payment fees, recovery fees and other allocated cost. Enter staff time in seconds. Subtract common costs from all three arms or include them in all three. Omit the entire expenses option if actual inputs are unknown.

**Net difference = alternative cost − vault cost.** Cost includes excess paid less cumulative recoveries, payment fees, recovery fees, staff time and allocated overhead. The correct orders cancel, as does recovered principal in this series. Staff costs round once per method to the nearest cent.

The [BLS December 2025 private office and administrative support estimate, Table 4](https://www.bls.gov/news.release/archives/ecec_03202026.htm) gives $24.79 wages plus $11.17 benefits per hour worked. Override the $35.96 benchmark with `--hourly-cents`. The benchmark illustrates a possible labor cost. Historical DHS payroll rates are unknown.

In the **illustrative** file the ID method needs a minute to resolve each of two misdirected payments, the DB requires no additional review, and the vault adds 30 seconds per order. Other costs are equal. That costs the vault $0.30 more than the ID and $1.50 more than the DB. With an existing approval and no additional review, the same example saves $1.20 against the ID and ties the DB. Neither time assumption was observed.

Recovery itself can carry a fee. The [Virginia Comptroller, FY2005–06 review](https://rga.lis.virginia.gov/Published/2008/RD454/PDF#page=6) reported $304,750 in mixed recoveries with a 20% fee. That implies $60,950 in fees and $243,800 retained. We have no evidence of a comparable contract for these five cases and did not apply that rate.
