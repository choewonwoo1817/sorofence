# GuardLint

Zero-dependency static security analyzer for Stellar Soroban smart contracts (Rust) with a
GitHub Action. It ships with SoroFence and can be installed on its own. GuardLint runs
with the Python standard library only; installing the optional `tree-sitter` +
`tree-sitter-rust` packages (`pip install -e ".[ast]"`) switches its parser to the real
Rust syntax tree (regex parser stays as fallback):

```bash
cd guardlint                  # from the repository root
pip install -e .              # or: pip install .
guardlint --version
guardlint scan ../contracts/orbitguard-policy/src --fail-on low --no-color
guardlint scan tests/fixtures/vulnerable_vault/src/lib.rs --format sarif --exit-zero > report.sarif
guardlint scan ../contracts --format markdown --fail-on high
guardlint scan ../contracts --write-baseline guardlint-baseline.json
guardlint scan ../contracts --baseline guardlint-baseline.json --fail-on high   # only new regressions fail
```

## Rules

GuardLint uses heuristics. A clean report cannot establish contract safety. Context comparisons must appear in rejecting guards. Merkle checks recognize rejecting depth guards and distinct literal string/one-byte prefixes on extended, hashed preimages; more complex equivalent constructions can require manual review. Unused prefix names do not count. Constant folding stops at its documented implementation limit and reports an analysis-limit finding instead of claiming a clean scan. Contract-reachable private helpers are included in the runtime rules.

GuardLint checks 20 rules (`OG001`–`OG020`). The corpus benchmark covered the first 17. Topics include missing authorization, arbitrary dynamic invocation,
reinitialization, unchecked arithmetic, missing TTL extension, untyped storage
keys, panicking `unwrap`, hardcoded secrets, and more.

**Semantic nullifier & intent-binding rules** for delegated spend/execute
entrypoints (scoped to public `#[contractimpl]` functions whose name is spend-like and
that take a capability/nonce/intent parameter or use `*_for`/delegated naming; the crate
helper call graph is followed). An allowance-related name does not exempt a capability entrypoint:

- **OG015 (high)** — no storage-backed replay nullifier/nonce/consumed marker.
- **OG016 (high)** — no expiry/deadline comparison in the entrypoint or its helpers.
- **OG017 (high)** — no `intent_hash`/params-hash comparison and no `require_auth_for_args`.
- Positive controls: `tests/fixtures/vulnerable_vault` (`spend_for`) triggers all three;
  `tests/fixtures/capability_clean` (checks in a helper) scans grade A; removing each check
  individually triggers exactly one rule. On the 21-contract corpus: **0 OG015–OG017 findings
  (0 clear false positives)**.

List or explain them with:

```bash
guardlint rules
guardlint explain OG001
```

## Rust syntax tree backend

- **tree-sitter Rust grammar.** `guardlint/ast_backend.py` parses each file with
  `tree-sitter-rust` when the optional packages are importable and extracts every
  `function_item` (name, visibility, line, body span, enclosing `#[contractimpl]` impl
  block, contiguous attributes/doc comments), test-only regions (`#[cfg(test)]` items,
  `#![cfg(test)]` files/modules) and file facts from syntax nodes.
- **Regex fallback unchanged.** Without the optional packages the original
  comment/string-masking regex parser runs; `ParsedFile.backend` records `tree-sitter`
  or `regex`. The test suite asserts both backends produce identical parses on the
  vault contract, the fixtures and (in the benchmark) all 64 corpus files.
- **Recall gain.** A function whose signature contains an array-length const generic
  (`pub fn drain(..) -> [u8; { 2 + 2 }]`) was skipped by the regex body finder; the
  syntax tree parses it and GuardLint now reports OG001 on a missing-auth variant
  (`test_tree_sitter_parses_const_generic_signature_that_regex_skips`).

## Analysis

- **Cross-file call graph (same crate).** `scan` parses every file it discovers as one
  crate index keyed by the `src/` tree: module paths come from file locations
  (`lib.rs`/`main.rs` → `crate`, `guard.rs` / `guard/mod.rs` → `crate::guard`,
  `foo/bar.rs` → `crate::foo::bar`). OG001/OG013 now resolve helpers in sibling files
  through `use crate::guard::x;`, grouped/aliased imports, glob imports
  (`use crate::guard::*;`), qualified calls (`guard::x(..)`, `crate::guard::x(..)`,
  `self::`/`super::`) — so a helper that calls `require_auth()` in another file is
  accepted, and a storage-write helper without authorization in another file is flagged
  with the cross-file chain (`entry -> guard::write_balance`). Resolution is
  intentionally conservative: unqualified calls are resolved only through explicit
  imports (never by guessing a unique name elsewhere in the crate).
- **Baseline diff mode.** `--baseline FILE` ignores findings recorded in the baseline
  and gates only on **new** findings (`--fail-on` applies to new findings only; JSON
  reports `baseline: {path, suppressed, new}`). Fingerprints hash rule id, normalised
  path, function and normalised snippet — line numbers are excluded so moving code does
  not create false "new" findings. Create/update the baseline with
  `--write-baseline FILE` (writes and exits 0). JSON without
  `schema: guardlint-baseline.v1` is rejected with exit 2.
- **Markdown report.** `--format markdown` emits a dry GitHub-flavoured table (summary
  metrics plus `Severity | Rule | Location | Function | Finding | Fix`) for PR comments
  and `$GITHUB_STEP_SUMMARY` (used by the root `action.yml`).
- **Helper calls and string constants.** OG001/OG013 helper call graph within a file (inline `mod`
  blocks parsed), and OG010 string constant folding (`concat!`, `format!`, `+`,
  `push_str`, `String::from`/`new`, adjacent literals, split constants returned
  together). Comments and string contents are masked before code rules run.
- **Test code.** GuardLint skips test directories and files marked with the test configuration. Each finding points to its own source line.

## GitHub Action

The [composite action](../action.yml) writes local reports and a job summary by default. Use a read-only workflow token with `contents: read`. Set `persist-credentials: false` on checkout. For external use, pin both checkout and the composite action to the full 40-character commit IDs reviewed in their respective upstream repositories. Verify those IDs again when upgrading.

Publishing is optional. SARIF upload requires `upload-sarif` and `security-events: write`. PR comments require `pr-comment` and `pull-requests: write`. Keep both off for jobs that run untrusted contributions. The [repository workflow](../.github/workflows/ci.yml) publishes reports in a separate job on pushes to main.

## Corpus benchmark

GuardLint was run on **21 real open-source contracts** from two repositories, cloned to a
temporary directory and not committed: 14 contracts from
[`stellar/soroban-examples`](https://github.com/stellar/soroban-examples) (Apache-2.0)
and 7 contract-library modules from
[`OpenZeppelin/stellar-contracts`](https://github.com/OpenZeppelin/stellar-contracts)
(MIT). The benchmark covered **64 files and 17,639 lines** with 17 rules.
Of 82 findings, 6 were high, 43 medium and 33 low. None came from OG015–OG017.
The per-contract medians totalled 430.8 ms. See the [benchmark](BENCHMARK.md)
for the separate comparison of parser backends.

[Per-contract results and review notes](BENCHMARK.md).
Raw JSON:
[`../redteam/results/corpus_bench.json`](../redteam/results/corpus_bench.json).
Reproduce with `python3 scripts/guardlint-corpus-benchmark.py` (clones both upstream
repos to a temp dir; `--repo` / `--oz-repo` scan existing checkouts).

## Output and exit codes

- `--format text | json | sarif | markdown` — SARIF 2.1.0 for GitHub code scanning,
  Markdown for PR comments / Step Summaries
- `--min-severity low|medium|high|critical` — filter displayed findings
- `--fail-on high` — exit `1` when any (non-baselined) finding is at or above the threshold
- `--baseline FILE` — ignore findings recorded in the baseline; only new regressions gate
- `--write-baseline FILE` — write the current findings as a baseline and exit 0
- `--exit-zero` — never fail on findings
- Exit codes: `0` clean/below threshold, `1` findings at/above `--fail-on`, `2` usage or input error

Source: `guardlint/guardlint/` (`rules.py`, `parsing.py`, `ast_backend.py`, `callgraph.py`,
`baseline.py`, `scanner.py`, `report.py`, `cli.py`, `models.py`).
Tests: `cd guardlint && python3 -m pytest -q` (tree-sitter tests skip when the optional packages are absent).
