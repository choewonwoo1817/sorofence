# GuardLint corpus benchmark — real open-source Soroban contracts

Measured 2026-12-24 (Asia/Seoul) with GuardLint (17 rules incl. semantic
capability/intent-binding rules OG015–OG017, cross-file call graph, baseline diff mode,
string constant folding, **tree-sitter AST backend**). Machine: the
project's Linux sandbox, Python 3.12, single process, tree-sitter 0.27.0 +
tree-sitter-rust 0.24.2 installed.

| Item | Value |
| --- | --- |
| Upstream repositories | <https://github.com/stellar/soroban-examples> (Apache-2.0) · <https://github.com/OpenZeppelin/stellar-contracts> (MIT) |
| Commits | soroban-examples `2c482d3eafba836731fcde04569bf07aeac0aeaa` (2026-12-17) · stellar-contracts `239b89c85c515e72a8c9f9c29d59a48381e583f3` (2026-12-22) |
| How it was scanned | shallow clones into a temporary directory outside the repository; scanned there with `guardlint.scanner.scan_paths` (the same entry point as `guardlint scan`); **no upstream source is copied into this repository** |
| Contracts selected | **21** — 14 official examples + 7 OpenZeppelin contract modules (multi-file: `token` 7 files, `increment_with_pause` 3 files, `cross_contract` 2 crates, OpenZeppelin `fungible` 23 files, `governor` 8 files) |
| Total scanned | **64 files · 17,639 lines** |
| Total findings | **82** (high 6 · medium 43 · low 33) — identical to the 14-rule run; **0** findings from OG015–OG017 on the corpus |
| Parser backend | **tree-sitter** (default when `tree-sitter` + `tree-sitter-rust` are installed; the regex parser is the zero-dependency fallback and produces the identical parse on all 64 files) |
| Median scan time (sum of per-contract medians, 5 runs each) | **430.8 ms** → ~40,900 lines/s (re-measured; timing varies run to run on the test host) |
| Same-machine regex-fallback comparison | **391.2 ms** → ~45,100 lines/s (82 findings on the same machine) |
| Clear false positives after manual review | **0** |
| Reproduce | `python3 scripts/guardlint-corpus-benchmark.py` (clones both repos to a temp dir) |
| Raw data | [`redteam/results/corpus_bench.json`](../redteam/results/corpus_bench.json) |

Summary by repository:

| Repository | Contracts | Files | Lines | Findings | Median time | Lines/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `stellar/soroban-examples` | 14 | 23 | 1,820 | 71 | 59.8 ms | 30,431 |
| `OpenZeppelin/stellar-contracts` | 7 | 41 | 15,819 | 11 | 371.0 ms | 42,641 |
| **Total** | **21** | **64** | **17,639** | **82** | **430.8 ms** | **40,946** |

## Per-contract results

| Contract | Files | Lines | Findings | Grade (score) | Median time | Rules triggered |
| --- | ---: | ---: | ---: | --- | ---: | --- |
| `soroban-examples:hello_world` | 1 | 14 | 1 | B (3) | 0.61 ms | OG014 |
| `soroban-examples:increment` | 1 | 34 | 2 | C (23) | 1.26 ms | OG001, OG014 |
| `soroban-examples:token` | 7 | 377 | 4 | C (22) | 13.31 ms | OG002 ×2, OG008, OG014 |
| `soroban-examples:atomic_swap` | 1 | 77 | 3 | B (9) | 2.40 ms | OG008 ×2, OG014 |
| `soroban-examples:timelock` | 1 | 127 | 7 | C (31) | 3.54 ms | OG002, OG005, OG008 ×4, OG014 |
| `soroban-examples:single_offer` | 1 | 166 | 6 | C (23) | 5.09 ms | OG002, OG008 ×4, OG014 |
| `soroban-examples:liquidity_pool` | 1 | 334 | 27 | F (100) | 11.87 ms | OG002 ×5, OG007 ×14, OG008 ×8 |
| `soroban-examples:upgradeable_contract/new_contract` | 1 | 49 | 4 | C (27) | 1.80 ms | OG002 ×2, OG005, OG014 |
| `soroban-examples:auth` | 1 | 65 | 2 | B (11) | 1.49 ms | OG005, OG014 |
| `soroban-examples:cross_contract` | 2 | 35 | 3 | B (14) | 1.18 ms | OG002, OG014 ×2 |
| `soroban-examples:deep_contract_auth` | 1 | 86 | 1 | B (3) | 3.13 ms | OG014 |
| `soroban-examples:increment_with_pause` | 3 | 146 | 3 | C (31) | 4.19 ms | OG001, OG002, OG014 |
| `soroban-examples:merkle_distribution` | 1 | 137 | 5 | D (47) | 4.17 ms | OG001, OG002 ×2, OG005, OG014 |
| `soroban-examples:mint-lock` | 1 | 173 | 3 | C (19) | 5.77 ms | OG002, OG007, OG014 |
| `openzeppelin-stellar-contracts:packages/tokens/src/fungible` | 23 | 4,811 | 0 | A (0) | 106.92 ms | — |
| `openzeppelin-stellar-contracts:packages/tokens/src/vault` | 2 | 2,035 | 0 | A (0) | 51.35 ms | — |
| `openzeppelin-stellar-contracts:packages/finance/src/vesting` | 2 | 803 | 0 | A (0) | 13.40 ms | — |
| `openzeppelin-stellar-contracts:packages/access/src/access_control` | 2 | 1,333 | 1 | B (8) | 28.86 ms | OG002 |
| `openzeppelin-stellar-contracts:packages/governance/src/timelock` | 2 | 925 | 1 | C (20) | 16.09 ms | OG003 |
| `openzeppelin-stellar-contracts:packages/governance/src/governor` | 8 | 3,323 | 1 | C (20) | 82.92 ms | OG003 |
| `openzeppelin-stellar-contracts:packages/accounts/src/smart_account` | 2 | 2,589 | 8 | F (76) | 71.44 ms | OG002 ×7, OG003 |
| **Total** | **64** | **17,639** | **82** | — | **430.79 ms** | — |

Findings by rule across the corpus:

| Rule | Meaning | Examples | OpenZeppelin | Total |
| --- | --- | ---: | ---: | ---: |
| OG001 | State-mutating entrypoint missing authorization | 3 | 0 | 3 |
| OG002 | Panicking `unwrap`/`expect` in contract code | 16 | 8 | 24 |
| OG003 | Arbitrary dynamic contract call (`invoke_contract`) | 0 | 3 | 3 |
| OG005 | Storage written without TTL extension | 4 | 0 | 4 |
| OG007 | Unchecked arithmetic on an amount-like value | 15 | 0 | 15 |
| OG008 | Bare `panic!`/`assert!` instead of `panic_with_error!` | 19 | 0 | 19 |
| OG014 | Missing `contractmeta!` version metadata | 14 | 0 | 14 |
| OG015 | Delegated spend entrypoint missing replay nullifier | 0 | 0 | 0 |
| OG016 | Delegated spend entrypoint missing expiry check | 0 | 0 | 0 |
| OG017 | Delegated spend entrypoint missing intent/parameter binding | 0 | 0 | 0 |

OG004, OG006, OG009, OG010, OG011, OG012, OG013 and OG015–OG017 produced no findings on this
selection (for example the OpenZeppelin library uses typed storage keys, checked math,
and owner checks through its own `#[contractimpl]` trait macros).

## False-positive review (manual, every finding)

Every one of the 82 findings was checked against the flagged source line. Verdict:
**0 clear false positives**; each finding matches the rule's stated condition. Most are
intentional in teaching/minimal contracts or deliberate in the OpenZeppelin architecture:

- **OG001 (3)** — `soroban:increment` (open counter), `soroban:increment_with_pause`
  (open counter with pause hook) and `soroban:merkle_distribution` `claim` all write
  storage / transfer tokens without `require_auth()` on the receiver. The Merkle proof
  authorizes the *leaf*, not the receiver address — a real observation, not a false
  positive by this rule's definition.
- **OG002 (24)** — `token/src/admin.rs`, `token/src/allowance.rs`, `timelock` `claim`,
  `single_offer` `load_offer`, `liquidity_pool` getters (5), `upgradeable` admin loads
  (2), `increment_with_pause` pause address, `merkle_distribution` `claim` (2 — now
  reported at lines 113 and 123), `mint-lock` `admin`, OpenZeppelin
  `access_control/storage.rs:744` `expect("we ensured count to be 1 …")` and 7
  `smart_account/storage.rs` `.expect(...)` calls. All use panicking unwrap/expect;
  typed `Error` or `unwrap_or_else` alternatives exist.
- **OG003 (3)** — `governance/timelock/storage.rs:295`, `governance/governor/storage.rs:422`
  and `accounts/smart_account/mod.rs:583` call `e.invoke_contract` with a target chosen
  from proposal/operation/account-call input. This is the intended design of a governor,
  timelock and smart account (they must call arbitrary targets), but it is exactly the
  pattern OG003 is meant to surface for review: the allowlist/authorization must be
  audited around those entry points. Still a true positive by rule definition.
- **OG005 (4)** — `timelock` deposit, `upgradeable` constructor, `auth` increment,
  `merkle_distribution` constructor: these files write storage and never call
  `extend_ttl`. Matches the rule.
- **OG007 (15)** — `liquidity_pool` AMM math (14) and `mint-lock` `mint` (1) use bare
  `+ - * /` on amount-like values. Every flagged line is a real bare arithmetic operation.
- **OG008 (19)** — `panic!("…")` in `atomic_swap` (2), `timelock` (4), `single_offer` (4),
  `liquidity_pool` (8) and `token` constructor (1). These abort without a typed
  `#[contracterror]` variant.
- **OG014 (14)** — every selected contract except `liquidity_pool` (which declares
  `contractmeta!`) lacks `contractmeta!`: 13 examples plus both crates in `cross_contract`.

### How findings are counted

The scan excludes test-only files, reports each match at its own source line and follows calls across files in the same crate. The raw results include the source locations and per-rule counts.

### Capability and intent checks (OG015–OG017)

Three new HIGH rules check the invariants a delegated spend/execute entrypoint needs:
a storage-backed single-use nullifier (OG015), an expiry/deadline comparison (OG016) and
an intent/parameter binding (`intent_hash`/`params_hash` comparison or
`require_auth_for_args`, OG017). Detection is scoped to public `#[contractimpl]`
entrypoints whose name is a spend/pay/execute/claim/redeem/settle action and that carry
capability parameters (`cap_id`, `capability`, `nonce`, `intent_hash`, `grant`, `permit`,
`session…`) or a `*_for`/`delegated`/`session` naming pattern with an `agent`/`delegate`
principal; the check follows the crate helper call graph, so helper-based invariant
checks (like the reference contract's `evaluate_capability` → `evaluate_capability_rules`)
are accepted.

- On this 21-contract corpus the three rules produce **0 findings** (no false positives;
  the 82 legacy findings are unchanged) — the corpus is mostly token/example contracts
  without delegated capability entrypoints.
- Positive controls: `tests/fixtures/vulnerable_vault` (`spend_for`) triggers all three
  rules; isolating each missing check in `tests/fixtures/capability_clean` triggers
  exactly one rule (OG015 / OG016 / OG017 respectively); `transfer_from` / allowance-style
  functions are excluded by design.
- Parameter names are extracted by both parsers (tree-sitter `parameter` nodes and the
  regex signature scanner) and the test suite asserts parity.

### Rust syntax tree backend

GuardLint parses the real Rust grammar with `tree-sitter` + `tree-sitter-rust` when
those optional packages are installed (`pip install -e ".[ast]"`; CI and `action.yml`
install them) and extracts functions, bodies, attributes, `#[contractimpl]` regions and
`cfg(test)` regions from syntax nodes (`guardlint/ast_backend.py`). The regex parser in
`parsing.py` stays as the zero-dependency fallback; `ParsedFile.backend` records which
one ran.

- **Parity**: on all 64 files of this corpus both backends produce identical function
  tables, file facts and findings (82 findings, 0 differences).
- **Recall gain**: a function whose signature contains an array-length const generic
  (`pub fn drain(..) -> [u8; { 2 + 2 }]`) was skipped entirely by the regex body finder
  (the `;` inside the array length looked like a body-less trait declaration). The
  syntax tree parses it correctly and GuardLint now reports OG001 on a missing-auth
  variant (`test_tree_sitter_parses_const_generic_signature_that_regex_skips`).
- The two parser backends produced the same findings. The summary above reports the sum of per-contract median times.

## Reproduction

The corpus contains 21 contracts. Timings are single-process measurements. The linked data includes five runs for each contract.
- The corpus is cloned at a pinned commit into a temporary directory and is not committed;
  re-running later will clone the upstream default branch unless pinned commits are checked out.
