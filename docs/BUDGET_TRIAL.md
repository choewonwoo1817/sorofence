# Test a spending cap against past API purchases

Before changing a policy, a team can check which completed purchases would have needed review. Use a complete period, ideally several UTC days. Each run models one agent in one vault. The command only reads local data and prints results.

## Use your own data

Save this example as `orders.csv` in UTF-8. Use pseudonyms and omit keys, account details and customer content.

```csv
agent_id,created_at,amount_xlm
research,1797983998,4
research,1797983999,2
research,1797984000,5
```

```bash
python -m console.budget --csv orders.csv --agent research --per-tx 5 --daily 5 6 --details --json
```

The two earlier purchases total 6 XLM. Under the 5 XLM daily cap, the 2 XLM purchase is held. The next day starts at zero, so the final 5 XLM payment fits under both limits. A higher daily cap cannot make an individual purchase above the per-payment limit fit.

- Each CSV record must have the same number of fields as the header, even for an agent excluded from the report. Use an empty cell for a missing optional value.
- Use UTC Unix **seconds** for `created_at` and plain decimal XLM with at most seven fractional digits for `amount_xlm`. Records are sorted by timestamp. Equal timestamps retain file order.
- A minimal CSV represents completed, eligible purchases by assumption. For an audit export, use **Approvals & audit → CSV**. If present, `outcome` must be `settled` and `verified` must be `true` for inclusion. Counts under `excluded` classify each omitted row once, starting with the agent filter. The tool does not independently verify a supplied file.
- Use one contract per selected agent. If supplied, a transaction hash must be 64 hexadecimal digits with an optional 0x prefix. A repeated hash (including a case variant), inconsistent XLM and stroop amounts, or a mixture of eligible vaults stops the comparison. Avoid overlapping exports. The report includes the selected agent alias, counts and amounts.
- The model assumes all merchants are eligible, the vault is funded, and the agent is active. It applies the base policy to whole purchases in order. It does not model pauses, revocations, retries, partial payments, fees, balance changes or other controls. A partial day omits earlier spending and may understate holds.

In **Approvals & audit**, select **verified** to download purchases eligible for budget comparison. Choose **All** to preserve the full history and count excluded records. JSON and CSV downloads include every matching row across pages. The receipts API accepts `status=all|settled|denied|verified` with a zero-based `offset` and a `limit` from 1 to 500. The panel displays 25 rows per page. Response `counts` cover the session and `matched` counts the selected rows before pagination.

For console exports, `settled` records an HTTP 200 response. The separate `verified` column reflects checks against the recorded transaction, settlement, receipt, asset, account mapping and UTC spending day. Each transaction can contribute at most one verified purchase. All scenarios remain visible for review. This is a local comparison with the recorded session and does not refresh ledger data.

## Read the report

With `--details` each held purchase includes its original record number, Unix timestamp, amount, remaining daily budget and reason. Numbers start at 1 for the first data record after the CSV header, before filtering or sorting. Omit the flag for a summary.

`peak_day_xlm` is the largest UTC daily total in the input. `largest_purchase_xlm` is the largest single payment. Both describe historical demand. `held_xlm` is the full value of purchases that would wait for review. A hold does not debit the simulated budget, so the next smaller request can still fit.

### When raising the cap reduces the approval count

Consider four payments in order on the same UTC day with a per-payment limit of 4 XLM. Save the following as `tradeoff.csv`.

```csv
agent_id,created_at,amount_xlm
team,1797984001,4
team,1797984002,3
team,1797984003,1
team,1797984004,1
```

```bash
python -m console.budget --csv tradeoff.csv --agent team --per-tx 4 --daily 6 7 9 --details
```

| Daily cap | Approved records | Approved XLM | Held records |
| --- | --- | --- | --- |
| 6 | 1, 3, 4 | 6 | 2 |
| 7 | 1, 2 | 7 | 3, 4 |
| 9 | 1, 2, 3, 4 | 9 | None |

At 7 XLM the second purchase fits and uses the remaining budget. The two smaller purchases then have to wait. Check **which requests changed** before choosing a cap. A higher approved value can come with fewer completed jobs.

The report sorts unique caps in ascending order. Each `change` compares the current cap with the preceding one. With `--details`, `newly_approved_records` and `newly_held_records` identify affected rows in original file order. `approved_xlm` plus `held_xlm` equals the total selected demand for every cap.

`daily_coverage_floor_xlm` is the smallest valid daily cap covering all observed payments within the per-payment limit. Compute each UTC day's total after excluding purchases above that limit. Take the larger of the peak eligible total and the per-payment limit, since the policy requires the daily limit to cover one full payment. This example needs 9 XLM. If every purchase exceeds the per-payment limit, the floor equals that limit and all purchases remain held. The floor describes the supplied history only.

For an adoption trial, record the number of days covered, excluded rows, which held requests were essential, and the time an operator spent reviewing them. Repeat with an unseen week before drawing conclusions. Sample purchases are illustrative and cannot establish customer demand.

## Compare operator workload

For a team buying paid API calls, the decision is whether a cap saves review work while keeping essential jobs moving. Mark essential jobs **before** trying caps. Add either or both optional columns to your local CSV. Use true or false for every eligible purchase. Omit a column when its value is unknown.

- `manual_review` records whether a person reviewed that purchase in your existing workflow.
- `essential` marks purchases where waiting would delay a critical job.

Save this **synthetic** example as `pilot.csv`.

```csv
agent_id,created_at,amount_xlm,manual_review,essential
team,1797983996,4,true,false
team,1797983997,3,true,false
team,1797983998,1,false,true
team,1797983999,1,false,true
```

```bash
python -m console.budget --csv pilot.csv --agent team --per-tx 4 --daily 6 7 9 --details
```

| Daily XLM | Reviews in input | Modeled reviews | Essential holds |
| --- | ---: | ---: | ---: |
| 6 | 2 | 1 | 0 of 2 |
| 7 | 2 | 2 | 2 of 2 |
| 9 | 2 | 0 | 0 of 2 |

At 7 XLM, both previously reviewed purchases pass, but both essential calls now wait. The review count alone hides this swap. Each hold models one review and each approval zero. Negative net reduction means more work. A review can cover several payments in practice. This estimate cannot establish time savings or user adoption.

With both labels, the local report compares each cap to the original manual reviews. At 7 XLM, the two new essential reviews are records 3 and 4. If a team cannot delay either call, it can rule out that cap even though the overall queue size is unchanged. The 6 XLM cap lets both through in this sample.

In local JSON, `essential_review.observed` counts essential purchases reviewed in the original workflow. Add `new_reviews` and subtract `no_longer_reviewed` to recover the modeled number held. With `--details`, `added_records` and `removed_records` identify which essential purchases changed review status. The separate `change` field compares adjacent caps across all purchases. The shareable `--pilot-summary` omits the `essential_review` breakdown.

Read the counts alongside the rates. At 6 XLM, one of four purchases needs review in the model, compared with two of four in the input. That is 25 versus 50 reviews per 100 purchases. Both essential purchases pass. At 7 XLM, the modeled workload returns to 50 per 100 and the essential hold rate reaches 100% (2 of 2). The sample still contains just four purchases.

In JSON, each comparison with labels includes `rates`. The fields `observed_reviews_per_100` and `modeled_reviews_per_100` use all selected purchases in the UTC window. The denominator for `essential_held_pct` is only the selected essential purchases. With none, the rate is `null` and the CLI reports it as unavailable. Omitting a label column omits its metrics. Rates are rounded to two decimal places. Use the underlying counts for decisions, especially with rare holds.

For a real pilot, choose a cap using an earlier period, freeze it, then run the same command on a separate later period. Record the dates, sample size, exclusions, baseline and modeled reviews, essential holds, and whether the operator would keep the cap. Disclose how many teams participated and report actual review time separately if measured. Share aggregates with permission and keep raw exports local.

## Check a later period

Keep the purchases in one file. Pick a UTC cutoff before comparing caps. Use the three synthetic purchases in `orders.csv` above to practice the split.

```bash
python -m console.budget --csv orders.csv --agent research --per-tx 5 --daily 5 6 --before-date 2026-12-23
python -m console.budget --csv orders.csv --agent research --per-tx 5 --daily 6 --from-date 2026-12-23 --before-date 2026-12-24
```

On December 22 the 6 XLM cap covers both purchases. Freeze that cap for the second command. The 5 XLM payment at exactly midnight on December 23 appears only in the second report. Neither period is long enough to estimate real demand.

Dates use YYYY-MM-DD. The start includes midnight UTC and the end excludes it. An omitted bound leaves that side open. The tool checks the entire export for consistent data before filtering by date. It counts otherwise eligible purchases outside the window under `excluded.outside_period` when present. Each report retains the original row numbers. The first and last purchase dates and number of active days describe selected purchases only. Missing dates could indicate days without purchases or incomplete data.

For a pilot, save both commands and results. Choose the per-payment limit and daily cap using only the earlier period. On the later period, compare reviews per 100 eligible purchases and the fraction of essential jobs held. If a denominator is zero, report the rate as unavailable. Record any changes to the policy after looking at later results and use a fresh period to test them.

## Export a pilot summary

Choose one daily cap before looking at the later period. For a practice run, use the synthetic `pilot.csv` above.

```bash
python -m console.budget --csv pilot.csv --agent team --per-tx 4 --daily 7 --pilot-summary
```

The four purchases show why the total alone can mislead. Two purchases were reviewed originally. The model would send two for review, but **both would be different purchases**. Both essential jobs would wait. The unchanged workload hides the change in who waits.

This option prints aggregate JSON to standard output. It requires both label columns and one daily cap. Use `--from-date` and `--before-date` to select the evaluation period. The summary omits aliases, paths, identifiers, dates, policy amounts, prices and individual rows. Keep the exact policy, dates and input file locally so the team can reproduce the result. Use a separate local run with `--details` to investigate individual holds.

`excluded_rows` counts all CSV records outside the selection, including other agents and dates. A missing essential sample produces a null rate. Small groups may still be identifiable from counts. Review the output with the team and obtain permission before sharing. A replay estimates workload under the stated assumptions. Actual review time and continued use require a separate observation.

## Freeze a cap and test it on later purchases

An API team wants fewer manual reviews and cannot delay essential jobs. Save these **synthetic** purchases as `trial.csv`. The second day has the same prices, but the 3 XLM job has become essential.

```csv
agent_id,created_at,amount_xlm,manual_review,essential
team,1797983996,4,true,false
team,1797983997,3,true,false
team,1797983998,1,false,true
team,1797983999,1,false,true
team,1797984000,4,true,false
team,1797984001,3,true,true
team,1797984002,1,false,false
team,1797984003,1,false,false
```

```bash
python -m console.budget --csv trial.csv --agent team --per-tx 4 --daily 6 7 9 --validate-from 2026-12-23
```

| Period (UTC) | Daily XLM | Reviews recorded → modeled | Essential purchases held | Result |
| --- | ---: | ---: | ---: | --- |
| Dec 22 | 6 | 2 → 1 | 0 of 2 | Lowest qualifying cap |
| Dec 22 | 7 | 2 → 2 | 2 of 2 | Essential jobs delayed |
| Dec 22 | 9 | 2 → 0 | 0 of 2 | Qualifies at a higher cap |
| Dec 23 | 6 | 2 → 1 | 1 of 1 | Essential job delayed |

**For this example, keep the current workflow.** A lower review count on both days conceals a critical delay on the second day. No policy is applied.

The command selects the lowest **tested** daily limit with fewer modeled reviews than recorded, at least one essential purchase and zero essential holds before the cutoff. It tests that single limit starting at midnight UTC on the cutoff date. If none qualifies, selection and the later report are both `null` in JSON. A later period with no essential purchases is inconclusive. A period with no eligible purchases when evaluated raises an error. The full CSV is validated for consistency before selection.

Use `--from-date` and `--before-date` to bound the two periods. Each period counts the other period's purchases as outside its window. Do not add the exclusion counts together. The optional `--json` report contains local details including the agent alias, dates and amounts. For sharing, run the [aggregate export](#export-a-pilot-summary) separately with the frozen cap and later dates.

For a real trial, choose candidate caps and the cutoff in advance. Record the team's decision, actual review minutes and whether they used the policy again. If the later results prompt a change, reserve another unseen period for it. This example provides no evidence of customer adoption.
