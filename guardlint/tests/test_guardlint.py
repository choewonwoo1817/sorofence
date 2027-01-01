"""GuardLint test suite (stdlib + pytest only)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import pytest

from guardlint import __version__
from guardlint.cli import main as cli_main
from guardlint.models import Severity
from guardlint.rules import RULES, RULES_BY_ID
from guardlint.scanner import scan_paths, scan_source

GUARDLINT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = GUARDLINT_ROOT.parent
CONTRACT_SOURCE = REPO_ROOT / "contracts" / "orbitguard-policy" / "src" / "lib.rs"
VULNERABLE_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "vulnerable_vault" / "src" / "lib.rs"
CAPABILITY_CLEAN_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "capability_clean" / "src" / "lib.rs"


def test_all_rules_are_documented():
    assert len(RULES) == 20
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert rule.title and rule.description and rule.remediation and rule.reference
        assert rule.id in RULES_BY_ID


def test_orbitguard_contract_is_clean():
    """The SoroFence policy contract must pass every GuardLint rule."""
    result = scan_paths([CONTRACT_SOURCE.parent])
    modules = set(CONTRACT_SOURCE.parent.glob("*.rs")) - {CONTRACT_SOURCE.parent / "test.rs"}
    assert {Path(name) for name in result.files} == modules
    assert CONTRACT_SOURCE.with_name("settlement.rs") in modules
    assert result.findings == [], [f.to_dict() for f in result.findings]
    assert result.risk_score() == 0
    assert result.grade() == "A"
    assert result.summary()["critical"] == 0
    assert result.summary()["high"] == 0


def test_vulnerable_fixture_triggers_every_rule():
    result = scan_paths([VULNERABLE_FIXTURE])
    triggered = {f.rule_id for f in result.findings}
    expected = {r.id for r in RULES}
    assert triggered == expected, f"missing: {sorted(expected - triggered)}"
    # The vulnerable fixture must score badly and include critical/high findings.
    assert result.grade() == "F"
    assert result.risk_score() == 100
    assert result.summary()["critical"] >= 1
    assert result.summary()["high"] >= 4
    # Every finding has a location inside the fixture and a snippet.
    for finding in result.findings:
        assert finding.file == str(VULNERABLE_FIXTURE)
        assert finding.line >= 1
        assert finding.snippet != "" or finding.rule_id == "OG010"


def test_commented_out_require_auth_does_not_count():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct Sloppy;

#[contractimpl]
impl Sloppy {
    pub fn drain(env: Env, amount: i128) {
        // owner.require_auth();
        /* owner.require_auth(); */
        env.storage().instance().set(&"bal", &amount);
        env.storage().instance().extend_ttl(100, 1000);
    }
}
"""
    findings = scan_source(source, "sloppy.rs")
    rule_ids = {f.rule_id for f in findings}
    assert "OG001" in rule_ids, "commented-out require_auth must not satisfy OG001"
    assert "OG006" in rule_ids


def test_auth_helper_and_typed_key_are_accepted():
    source = """
#![no_std]
use soroban_sdk::{contract, contracterror, contractimpl, contracttype, panic_with_error, Address, Env};

contractmeta!(key = "binver", val = "1.0.0");

#[contracttype]
pub enum DataKey { Owner, Balance }

#[contracterror]
#[repr(u32)]
pub enum Error { NotInitialized = 1 }

#[contract]
pub struct Good;

fn require_owner(env: &Env) -> Address {
    let owner: Address = env.storage().instance().get(&DataKey::Owner)
        .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
    owner.require_auth();
    owner
}

#[contractimpl]
impl Good {
    pub fn deposit(env: Env, amount: i128) {
        let _owner = require_owner(&env);
        let prev: i128 = env.storage().persistent().get(&DataKey::Balance).unwrap_or(0);
        let next = prev.checked_add(amount).unwrap_or(prev);
        env.storage().persistent().set(&DataKey::Balance, &next);
        env.storage().instance().extend_ttl(100, 1000);
        env.storage().persistent().extend_ttl(&DataKey::Balance, 100, 1000);
    }
}
"""
    findings = scan_source(source, "good.rs")
    assert findings == [], [f.to_dict() for f in findings]


def test_cfg_test_module_is_ignored():
    from guardlint.parsing import parse_rust

    for separator in (",", ""):
        fields = "struct Sample { #[cfg(test)] history: Map<u32, [u8; 4]>" + separator + " }"
        parsed = parse_rust("sample.rs", fields + "\n#[contractimpl] impl App { pub fn ping() {} }", backend="regex")
        assert [fn.name for fn in parsed.functions if fn.in_contractimpl] == ["ping"]

    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, Env};

contractmeta!(key = "binver", val = "1.0.0");

#[contract]
pub struct OnlyMeta;

#[contractimpl]
impl OnlyMeta {
    pub fn ping(env: Env) {
        env.storage().instance().extend_ttl(100, 1000);
    }
}

#[cfg(test)]
mod test {
    #[test]
    fn helper() {
        let x: u32 = Some(1).unwrap();
        panic!("test-only panic");
        let _ = x + 1;
    }
}
"""
    findings = scan_source(source, "with_tests.rs")
    assert findings == [], [f.to_dict() for f in findings]


def test_detects_fake_stellar_secret_seed():
    fake_seed = "S" + "A" * 55  # not a valid StrKey (bad checksum), shaped like one
    source = f'const SEED: &str = "{fake_seed}";\n'
    findings = scan_source(source, "leak.rs")
    assert [f.rule_id for f in findings] == ["OG010"]
    assert findings[0].severity == Severity.CRITICAL
    assert "redacted" in findings[0].snippet


def test_secret_scan_handles_deep_borrows_and_reports_nested_analysis_limit():
    left, right = "S" + "A" * 20, "A" * 35
    source = f'const VALUE: &str = {"&" * 1500}concat!("{left}", "{right}");'
    findings = scan_source(source)
    assert any(f.rule_id == "OG010" and f.severity == Severity.CRITICAL for f in findings)
    nested = 'concat!(' * 100 + '"ordinary"' + ')' * 100
    findings = scan_source(f'const VALUE: &str = {nested};')
    assert any(f.rule_id == "OG010" and "limit" in f.title for f in findings)


@pytest.mark.parametrize("body,rule", [
    ('env.storage().persistent().set(&symbol_short!("x"), &1);', "OG006"),
    ('let total = amount + amount;', "OG007"),
    ('panic!("bad");', "OG008"),
    ('env.events().publish((1,), 2);', "OG009"),
    ('loop {}', "OG011"),
    ('payload.slice(0..32);', "OG012"),
])
def test_private_helpers_remain_in_runtime_rule_scope(body, rule):
    source = '#[contractimpl] impl Vault { pub fn execute(env: Env) { helper(env); } }' + f' fn helper(env: Env) {{ {body} }}'
    assert any(f.rule_id == rule and f.function == "helper" for f in scan_source(source))


def test_allowance_word_cannot_hide_capability_rules():
    source = '''#[contractimpl] impl Vault {
        pub fn spend_with_capability(env: Env, cap_id: BytesN<32>, agent: Address) {
            agent.require_auth(); let allowance = 0; token.transfer(&agent, &merchant, &1);
        }
    }'''
    ids = {f.rule_id for f in scan_source(source)}
    assert {"OG015", "OG016", "OG017"} <= ids


def test_context_count_and_zero_proof_bound_are_not_security_guards():
    source = '''#[contractimpl] impl Vault {
        pub fn __check_auth(env: Env, auth_contexts: Vec<Context>) {
            env.crypto().ed25519_verify(&key, &payload, &sig); let _ = auth_contexts.len();
        }
        pub fn verify_merkle_proof(env: Env, proof: Vec<BytesN<32>>) -> bool {
            if proof.len() > 0 { let prefix = [0x00; 32]; } true
        }
    }'''
    ids = {f.rule_id for f in scan_source(source)}
    assert {"OG019", "OG020"} <= ids


def test_detects_try_invoke_contract_alias():
    """try_invoke_contract is the fallible form of the same arbitrary-call hazard (OG003)."""
    source = """
use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, IntoVal, Symbol};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn forward(env: Env, target: Address, payload: u32) {
        let _ = env.try_invoke_contract::<i128>(&target, &Symbol::new(&env, "call"), (payload,).into_val(&env));
    }
}
"""
    findings = scan_source(source, "try_invoke.rs")
    dynamic = [f for f in findings if f.rule_id == "OG003"]
    assert len(dynamic) == 1
    assert dynamic[0].severity == Severity.HIGH
    assert dynamic[0].function == "forward"


def test_filtering_and_scoring():
    result = scan_paths([VULNERABLE_FIXTURE])
    high_only = result.filtered(Severity.HIGH)
    assert all(f.severity.rank >= Severity.HIGH.rank for f in high_only.findings)
    assert high_only.risk_score() == 100  # capped
    assert high_only.grade() == "F"

    clean = scan_source(
        """
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct Ok;
""",
        "ok.rs",
    )
    assert clean == []


def test_cli_text_and_exit_codes(capsys):
    assert cli_main(["scan", str(CONTRACT_SOURCE.parent), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "No findings" in out
    assert "grade A" in out

    # Vulnerable fixture: exit 1 at the default --fail-on high.
    assert cli_main(["scan", str(VULNERABLE_FIXTURE), "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "critical" in out and "grade F" in out

    # --exit-zero forces 0, --fail-on critical still fails (there is a critical).
    assert cli_main(["scan", str(VULNERABLE_FIXTURE), "--exit-zero", "--no-color"]) == 0
    capsys.readouterr()
    assert cli_main(["scan", str(VULNERABLE_FIXTURE), "--fail-on", "critical", "--no-color"]) == 1
    capsys.readouterr()

    # Missing path is a usage error.
    assert cli_main(["scan", "does/not/exist"]) == 2


def test_cli_json_format(capsys):
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--format", "json", "--exit-zero"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"]["name"] == "GuardLint"
    assert payload["tool"]["version"] == __version__
    assert payload["risk"] == {"score": 100, "grade": "F"}
    assert len(payload["findings"]) >= 14
    first = payload["findings"][0]
    for key in ("rule_id", "severity", "title", "message", "file", "line", "snippet", "remediation"):
        assert key in first
    assert sum(payload["summary"].values()) == len(payload["findings"])


def test_cli_sarif_format_is_valid_sarif_2_1_0(capsys):
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--format", "sarif", "--exit-zero"])
    assert code == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "GuardLint"
    assert len(driver["rules"]) == len(RULES)
    assert len(run["results"]) >= 14
    for result in run["results"]:
        assert result["level"] in {"error", "warning", "note"}
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == quote(VULNERABLE_FIXTURE.as_posix(), safe="/:")
        assert loc["region"]["startLine"] >= 1
        assert result["ruleId"] in RULES_BY_ID


def test_rules_and_explain_subcommands(capsys):
    assert cli_main(["rules"]) == 0
    table = capsys.readouterr().out
    for rule in RULES:
        assert rule.id in table

    assert cli_main(["rules", "--json"]) == 0
    catalog = json.loads(capsys.readouterr().out)
    assert len(catalog) == len(RULES)

    assert cli_main(["explain", "OG001"]) == 0
    text = capsys.readouterr().out
    assert "OG001" in text and "Fix:" in text and "Ref:" in text

    assert cli_main(["explain", "OG999"]) == 2
    assert cli_main(["version"]) == 0
    assert "guardlint" in capsys.readouterr().out


def test_module_entrypoint_runs_as_subprocess():
    proc = subprocess.run(
        [sys.executable, "-m", "guardlint", "scan", str(CONTRACT_SOURCE.parent), "--format", "json"],
        cwd=str(GUARDLINT_ROOT),
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["findings"] == []
    assert payload["risk"]["grade"] == "A"


# ---------------------------------------------------------------------------
# Helper call-graph authorization (OG001) and string constant folding (OG010)
# ---------------------------------------------------------------------------

SPLIT_SEED_A = "SCZANGBA5YHTNYVVV4C3U252E2B6P6"  # 30 chars
SPLIT_SEED_B = "F5T3U6T5F4TESTKEY4TESTKEY4"  # 26 chars -> 56-char seed shape


def test_og001_follows_helper_call_chain_to_storage_write():
    source = """
use soroban_sdk::{contract, contractimpl, Address, Env, symbol_short};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn drain(env: Env, to: Address, amount: i128) {
        move_funds(&env, &to, amount);
    }
}
fn move_funds(env: &Env, to: &Address, amount: i128) {
    env.storage().instance().set(&symbol_short!("total"), &amount);
    let _ = to;
}
"""
    findings = scan_source(source, "helper.rs")
    auth = [f for f in findings if f.rule_id == "OG001"]
    assert len(auth) == 1
    assert auth[0].function == "drain"
    assert "move_funds" in auth[0].message
    assert "->" in auth[0].message


def test_og001_follows_two_hop_helper_chain():
    source = """
use soroban_sdk::{contract, contractimpl, Address, Env, symbol_short};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn drain(env: Env, to: Address, amount: i128) {
        outer(&env, &to, amount);
    }
}
fn outer(env: &Env, to: &Address, amount: i128) {
    inner(env, to, amount);
}
fn inner(env: &Env, to: &Address, amount: i128) {
    env.storage().persistent().set(&DataKey::Total, amount);
    let _ = to;
}
"""
    auth = [f for f in scan_source(source, "chain.rs") if f.rule_id == "OG001"]
    assert len(auth) == 1
    assert "outer" in auth[0].message and "inner" in auth[0].message


def test_og001_helper_chain_that_calls_require_auth_is_accepted():
    source = """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn set_total(env: Env, owner: Address, total: i128) {
        guard::authorize(&owner);
        write(&env, total);
    }
}
mod guard {
    use soroban_sdk::Address;
    pub fn authorize(a: &Address) { a.require_auth(); }
}
fn write(env: &Env, total: i128) {
    env.storage().instance().set(&symbol_short!("total"), &total);
}
contractmeta!(key = "binver", val = "1.0.0");
"""
    findings = scan_source(source, "module_auth.rs")
    assert [f for f in findings if f.rule_id == "OG001"] == []


def test_og010_folds_secret_split_across_constants():
    source = f"""
use soroban_sdk::{{contract, contractimpl}};
const PART_A: &str = "{SPLIT_SEED_A}";
const PART_B: &str = "{SPLIT_SEED_B}";
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {{
    pub fn leak() -> (&'static str, &'static str) {{
        (PART_A, PART_B)
    }}
}}
contractmeta!(key = "binver", val = "1.0.0");
"""
    findings = [f for f in scan_source(source, "split.rs") if f.rule_id == "OG010"]
    assert len(findings) == 1
    assert "redacted" in findings[0].snippet


@pytest.mark.parametrize(
    "body",
    [
        f'const A: &str = "{SPLIT_SEED_A}";\nconst B: &str = "{SPLIT_SEED_B}";\nconst SEED: &str = concat!(A, B);',
        f'const A: &str = "{SPLIT_SEED_A}";\nconst B: &str = "{SPLIT_SEED_B}";\nfn f() -> String {{ String::from(A) + B }}',
        f'const A: &str = "{SPLIT_SEED_A}";\nconst B: &str = "{SPLIT_SEED_B}";\nfn f() -> String {{ format!("{{}}{{}}", A, B) }}',
        f'fn f() -> String {{\n    let mut s = String::new();\n    s.push_str("{SPLIT_SEED_A}");\n    s.push_str("{SPLIT_SEED_B}");\n    s\n}}',
        f'fn f() -> &\'static str {{ "{SPLIT_SEED_A}" "{SPLIT_SEED_B}" }}',
        f'const A: &str = "{SPLIT_SEED_A}";\nconst B: &str = "{SPLIT_SEED_B}";\nconst S: String = [A, B].concat();',
    ],
)
def test_og010_folds_concatenated_secret_variants(body):
    findings = [f for f in scan_source(body, "fold.rs") if f.rule_id == "OG010"]
    assert len(findings) == 1


def test_og010_does_not_flag_benign_concatenated_strings():
    source = """
const A: &str = "hello";
const B: &str = "world";
fn greet() -> String {
    let mut s = String::new();
    s.push_str(A);
    s.push_str(B);
    format!("{}{}", A, B)
}
"""
    assert [f for f in scan_source(source, "benign.rs") if f.rule_id == "OG010"] == []


# ---------------------------------------------------------------------------
# GuardLint: cross-file call graph, baseline diff mode, markdown report
# ---------------------------------------------------------------------------

MULTIFILE_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "multifile_vault" / "src"


def test_cross_file_call_graph_tracks_require_auth_across_modules():
    result = scan_paths([MULTIFILE_FIXTURE])
    assert len(result.files) == 2
    og001 = {f.function: f for f in result.findings if f.rule_id == "OG001"}
    assert set(og001) == {"unsafe_withdraw", "unsafe_qualified"}, [f.to_dict() for f in result.findings]
    # The helper that does call require_auth() lives in guard.rs: the imported
    # entrypoint must not be a false positive.
    assert "safe_deposit" not in og001
    # Qualified-path and crate-path findings name the cross-file helper chain.
    for finding in og001.values():
        assert "guard::write_balance" in finding.message
        assert finding.file.endswith("lib.rs")


def test_cross_file_scan_does_not_cross_crate_boundaries(tmp_path):
    # Two unrelated crates each with a `guard.rs`: one with auth, one without.
    for crate, with_auth in (("a", True), ("b", False)):
        src = tmp_path / crate / "src"
        src.mkdir(parents=True)
        auth = "    owner.require_auth();\n" if with_auth else ""
        (src / "guard.rs").write_text(
            "use soroban_sdk::{Address, Env};\n"
            "pub fn protect(env: &Env, owner: Address) {\n"
            f"{auth}"
            "    env.storage().persistent().set(&0u32, &1u32);\n"
            "}\n",
            encoding="utf-8",
        )
        (src / "lib.rs").write_text(
            "use soroban_sdk::{contract, contractimpl, Address, Env};\n"
            "mod guard;\n"
            "contractmeta!(key = \"binver\", val = \"1.0.0\");\n"
            "#[contract]\npub struct V;\n"
            "#[contractimpl]\nimpl V {\n"
            "    pub fn run(env: Env, owner: Address) {\n"
            "        crate::guard::protect(&env, owner);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
    result = scan_paths([tmp_path])
    og001 = [f for f in result.findings if f.rule_id == "OG001"]
    assert [Path(f.file).parts[-3] for f in og001] == ["b"], [f.to_dict() for f in og001]


def test_baseline_write_and_diff_only_gates_new_findings(tmp_path, capsys):
    baseline = tmp_path / "guardlint-baseline.json"
    code = cli_main(
        ["scan", str(VULNERABLE_FIXTURE), "--write-baseline", str(baseline), "--exit-zero"]
    )
    assert code == 0
    data = json.loads(baseline.read_text(encoding="utf-8"))
    assert data["schema"] == "guardlint-baseline.v1"
    assert len(data["entries"]) == len(scan_paths([VULNERABLE_FIXTURE]).findings)

    # Same code against its own baseline: nothing new, exit 0 even at --fail-on low.
    capsys.readouterr()
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--baseline", str(baseline), "--fail-on", "low", "--no-color"])
    assert code == 0
    out = capsys.readouterr().out
    assert "No findings." in out
    assert "suppressed" in out

    # JSON report carries baseline metadata and no findings.
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--baseline", str(baseline), "--format", "json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
    assert payload["baseline"]["suppressed"] == len(data["entries"])
    assert payload["baseline"]["new"] == 0

    # Add a new violation -> only the new finding is reported and gates at high.
    source = (VULNERABLE_FIXTURE.read_text(encoding="utf-8")) + """
#[contract]
pub struct NewVault;
#[contractimpl]
impl NewVault {
    pub fn drain_all(env: Env, amount: i128) {
        env.storage().instance().set(&"drained", &amount);
    }
}
"""
    target = tmp_path / "appended.rs"
    target.write_text(source, encoding="utf-8")
    # Baseline fingerprints are path-relative, so copy the baseline timestamps: the
    # appended file has a different path -> every finding is new; instead scan the
    # original path with an extra snippet written beside it in a shared tree.
    new_baseline = tmp_path / "base2.json"
    cli_main(["scan", str(VULNERABLE_FIXTURE), "--write-baseline", str(new_baseline)])
    # Re-scan the fixture (unchanged) plus a fresh single file: the fresh file is new.
    capsys.readouterr()
    code = cli_main(
        ["scan", str(VULNERABLE_FIXTURE), str(target), "--baseline", str(new_baseline), "--fail-on", "high", "--no-color"]
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "drain_all" in out


def test_baseline_rejects_malformed_file(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema": "nope"}', encoding="utf-8")
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--baseline", str(bad)])
    assert code == 2
    assert "baseline" in capsys.readouterr().err

    missing = tmp_path / "missing.json"
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--baseline", str(missing)])
    assert code == 2


def test_markdown_format_is_a_dry_github_table(capsys):
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--format", "markdown"])
    assert code == 1  # markdown output still honours the default fail-on high gate
    out = capsys.readouterr().out
    assert out.startswith("## GuardLint scan")
    assert "| Metric | Value |" in out
    assert "| Severity | Rule | Location | Function | Finding | Fix |" in out
    assert "| critical | OG010 |" in out
    assert "| high | OG003 |" in out
    assert "| --- |" in out
    # No emoji or ANSI escapes in the dry report.
    assert "\x1b[" not in out
    assert all(ord(ch) < 0x2600 for ch in out.replace(str(VULNERABLE_FIXTURE), ""))


def test_markdown_clean_and_baseline_variants(capsys, tmp_path):
    code = cli_main(["scan", str(CONTRACT_SOURCE.parent), "--format", "markdown", "--fail-on", "low"])
    assert code == 0
    out = capsys.readouterr().out
    assert "**No findings.**" in out
    assert "| Risk score | 0/100 (grade A) |" in out

    baseline = tmp_path / "b.json"
    cli_main(["scan", str(VULNERABLE_FIXTURE), "--write-baseline", str(baseline)])
    capsys.readouterr()
    code = cli_main(["scan", str(VULNERABLE_FIXTURE), "--format", "markdown", "--baseline", str(baseline)])
    assert code == 0
    out = capsys.readouterr().out
    assert "**No new findings.**" in out
    assert "existing finding(s) suppressed" in out


# ---------------------------------------------------------------------------
# Optional tree-sitter AST backend
# ---------------------------------------------------------------------------

_CONST_GENERIC_CONTRACT = """
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, owner: Address) -> [u8; { 2 + 2 }] {
        owner.require_auth();
        env.storage().instance().set(&0u32, &1u32);
        env.storage().instance().extend_ttl(100, 1000);
        [0; { 2 + 2 }]
    }
}
"""

_CONST_GENERIC_NO_AUTH = """
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn drain(env: Env, amount: u32) -> [u8; { 2 + 2 }] {
        env.storage().instance().set(&amount, &1u32);
        env.storage().instance().extend_ttl(100, 1000);
        [0; { 2 + 2 }]
    }
}
"""


def test_default_parser_backend_matches_installation():
    from guardlint import ast_backend
    from guardlint.parsing import parse_rust

    parsed = parse_rust(str(CONTRACT_SOURCE), CONTRACT_SOURCE.read_text(encoding="utf-8"))
    assert parsed.backend == ("tree-sitter" if ast_backend.available() else "regex")
    forced = parse_rust(str(CONTRACT_SOURCE), CONTRACT_SOURCE.read_text(encoding="utf-8"), backend="regex")
    assert forced.backend == "regex"


def test_tree_sitter_and_regex_backends_agree_on_repository_sources():
    from guardlint import ast_backend
    from guardlint.parsing import parse_rust

    if not ast_backend.available():
        pytest.skip(f"tree-sitter not installed: {ast_backend.unavailable_reason()}")
    multifile = sorted((Path(__file__).resolve().parent / "fixtures" / "multifile_vault").rglob("*.rs"))
    for path in [CONTRACT_SOURCE, VULNERABLE_FIXTURE, *multifile]:
        source = path.read_text(encoding="utf-8")
        ast = parse_rust(str(path), source, backend="tree-sitter")
        regex = parse_rust(str(path), source, backend="regex")
        assert ast.backend == "tree-sitter" and regex.backend == "regex"
        assert (ast.has_contract_attr, ast.has_contractimpl, ast.has_contractmeta, ast.has_extend_ttl) == (
            regex.has_contract_attr,
            regex.has_contractimpl,
            regex.has_contractmeta,
            regex.has_extend_ttl,
        )
        ast_fns = [
            (f.name, f.is_pub, f.fn_line, f.body_start_line, f.body_end_line, f.in_contractimpl, f.body_offset, len(f.body))
            for f in ast.functions
        ]
        regex_fns = [
            (f.name, f.is_pub, f.fn_line, f.body_start_line, f.body_end_line, f.in_contractimpl, f.body_offset, len(f.body))
            for f in regex.functions
        ]
        assert ast_fns == regex_fns, str(path)


def test_both_parsers_handle_const_generic_signatures():
    from guardlint import ast_backend
    from guardlint.parsing import parse_rust

    if not ast_backend.available():
        pytest.skip(f"tree-sitter not installed: {ast_backend.unavailable_reason()}")
    ast = parse_rust("const_generic.rs", _CONST_GENERIC_CONTRACT, backend="tree-sitter")
    regex = parse_rust("const_generic.rs", _CONST_GENERIC_CONTRACT, backend="regex")
    # Both tree-sitter and the hardened regex backend now parse `[T; { 2 + 2 }]` signatures cleanly.
    assert [f.name for f in ast.functions] == ["withdraw"]
    assert all(f.body_end_line >= f.body_start_line for f in ast.functions)
    assert "require_auth" in ast.functions[0].body
    assert [f.name for f in regex.functions] == ["withdraw"]
    assert [f.rule_id for f in scan_source(_CONST_GENERIC_CONTRACT, "const_generic.rs", backend="tree-sitter")] == [
        "OG014"
    ]  # no contractmeta! in the snippet; importantly no OG001
    # Missing authorization inside that signature is now actually visible.
    findings = scan_source(_CONST_GENERIC_NO_AUTH, "const_generic.rs", backend="tree-sitter")
    assert [f.rule_id for f in findings] == ["OG001", "OG014"]
    assert findings[0].function == "drain"


def test_tree_sitter_skips_cfg_test_inner_and_outer_regions():
    from guardlint import ast_backend
    from guardlint.parsing import parse_rust

    if not ast_backend.available():
        pytest.skip(f"tree-sitter not installed: {ast_backend.unavailable_reason()}")
    inner = "#![cfg(test)]\nfn helper() {}\n"
    parsed = parse_rust("test_only.rs", inner, backend="tree-sitter")
    assert parsed.functions == [] and not parsed.has_contract_attr
    outer = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n#[cfg(test)]\nmod more { fn hidden() {} }\nfn real() {}\n"
    parsed = parse_rust("mixed.rs", outer, backend="tree-sitter")
    assert [f.name for f in parsed.functions] == ["real"]
    regex = parse_rust("mixed.rs", outer, backend="regex")
    assert [f.name for f in regex.functions] == ["real"]


# ---------------------------------------------------------------------------
# Semantic capability / intent-binding rules (OG015–OG017)
# ---------------------------------------------------------------------------


def test_capability_clean_fixture_is_clean_across_call_graph():
    result = scan_paths([CAPABILITY_CLEAN_FIXTURE])
    assert result.findings == [], [f.to_dict() for f in result.findings]
    assert result.grade() == "A"
    # The delegated entrypoint is actually recognized by the new rules...
    from guardlint.parsing import parse_rust
    from guardlint.rules import _is_delegated_spend_entrypoint

    parsed = parse_rust(str(CAPABILITY_CLEAN_FIXTURE), CAPABILITY_CLEAN_FIXTURE.read_text(encoding="utf-8"))
    spend = next(fn for fn in parsed.functions if fn.name == "spend_with_capability")
    assert _is_delegated_spend_entrypoint(spend, parsed) is True
    assert "evaluate" in {fn.name for fn in parsed.functions}
    assert spend.params == ("env", "agent", "merchant", "amount", "cap_id", "intent_hash")
    # ...and the helper-based checks satisfy them (no findings).


def test_vulnerable_delegated_entrypoint_reports_all_three_rules():
    findings = scan_source(VULNERABLE_FIXTURE.read_text(encoding="utf-8"), str(VULNERABLE_FIXTURE))
    by_rule = {f.rule_id: f for f in findings if f.function == "spend_for"}
    assert set(by_rule) == {"OG015", "OG016", "OG017"}
    for finding in by_rule.values():
        assert finding.severity == Severity.HIGH
        assert finding.line == 65
        assert finding.reference.startswith("https://")


def _mutate_clean_fixture(old: str, new: str) -> str:
    source = CAPABILITY_CLEAN_FIXTURE.read_text(encoding="utf-8")
    assert old in source
    return source.replace(old, new)


def test_og015_missing_nullifier_is_isolated():
    # Remove both the nullifier read in `evaluate` and the write in the entrypoint.
    source = _mutate_clean_fixture(
        "    let consumed = env\n        .storage()\n        .persistent()\n        .has(&DataKey::Nullifier(cap_id.clone()));\n    if consumed {\n        return false;\n    }\n",
        "",
    )
    source = source.replace(
        "        let nullifier_key = DataKey::Nullifier(cap_id.clone());\n        env.storage().persistent().set(&nullifier_key, &true);\n        env.storage().persistent().extend_ttl(&nullifier_key, 100, 1000);\n",
        "",
    )
    findings = scan_source(source, "no_nullifier.rs")
    assert [f.rule_id for f in findings] == ["OG015"]


def test_og016_missing_expiry_check_is_isolated():
    source = _mutate_clean_fixture(
        "    if env.ledger().sequence() > capability.expiry_ledger {\n        return false;\n    }\n",
        "",
    )
    findings = scan_source(source, "no_expiry.rs")
    assert [f.rule_id for f in findings] == ["OG016"]


def test_og017_missing_intent_binding_is_isolated():
    source = _mutate_clean_fixture(
        "    if capability.intent_hash != *intent_hash {\n        return false;\n    }\n",
        "",
    )
    findings = scan_source(source, "no_intent.rs")
    assert [f.rule_id for f in findings] == ["OG017"]


def test_og017_accepts_require_auth_for_args_as_argument_binding():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, token::TokenClient, Address, Env};
contractmeta!(key = "binver", val = "2.0.0");
#[contract]
pub struct Bound;
#[contractimpl]
impl Bound {
    pub fn pay_for(env: Env, agent: Address, merchant: Address, amount: i128, cap_id: u32, nonce: u32) {
        agent.require_auth_for_args((merchant.clone(), amount, cap_id, nonce).into_val(&env));
        let used = env.storage().persistent().get(&cap_id).unwrap_or(false);
        let expiry_ledger: u32 = env.storage().persistent().get(&nonce).unwrap_or(0);
        if used || env.ledger().sequence() > expiry_ledger {
            return;
        }
        env.storage().persistent().set(&cap_id, &true);
        let token = TokenClient::new(&env, &merchant);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
    }
}
"""
    findings = [f for f in scan_source(source, "bound.rs") if f.rule_id in {"OG015", "OG016", "OG017"}]
    assert findings == []


def test_allowance_style_spender_function_is_not_flagged_by_capability_rules():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, token::TokenClient, Address, Env};
contractmeta!(key = "binver", val = "2.0.0");
#[contract]
pub struct TokenLike;
#[contractimpl]
impl TokenLike {
    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        let allowance: i128 = env.storage().persistent().get(&spender).unwrap_or(0);
        if allowance < amount {
            return;
        }
        let token = TokenClient::new(&env, &from);
        token.transfer(&from, &to, &amount);
    }
    pub fn spend_allowance(env: Env, owner: Address, spender: Address, amount: i128) {
        spender.require_auth();
        let allowance: i128 = env.storage().persistent().get(&owner).unwrap_or(0);
        let _ = allowance.checked_sub(amount);
    }
}
"""
    findings = [f for f in scan_source(source, "token_like.rs") if f.rule_id in {"OG015", "OG016", "OG017"}]
    assert findings == []


def test_params_parity_between_tree_sitter_and_regex_backends():
    from guardlint import ast_backend
    from guardlint.parsing import parse_rust

    if not ast_backend.available():
        pytest.skip(f"tree-sitter not installed: {ast_backend.unavailable_reason()}")
    for path in (CONTRACT_SOURCE, VULNERABLE_FIXTURE, CAPABILITY_CLEAN_FIXTURE):
        source = path.read_text(encoding="utf-8")
        ast = parse_rust(str(path), source, backend="tree-sitter")
        regex = parse_rust(str(path), source, backend="regex")
        assert [(f.name, f.params) for f in ast.functions] == [(f.name, f.params) for f in regex.functions], str(path)
        assert any(f.params for f in ast.functions)
        # The new rules agree across both backends.
        ast_ids = [f.rule_id for f in scan_source(source, str(path), backend="tree-sitter") if f.rule_id in {"OG015", "OG016", "OG017", "OG018"}]
        regex_ids = [f.rule_id for f in scan_source(source, str(path), backend="regex") if f.rule_id in {"OG015", "OG016", "OG017", "OG018"}]
        assert ast_ids == regex_ids


# ---------------------------------------------------------------------------
# A2A capability delegation attenuation rule (OG018)
# ---------------------------------------------------------------------------


def test_og018_flags_unbounded_delegation_in_vulnerable_fixture():
    findings = scan_source(VULNERABLE_FIXTURE.read_text(encoding="utf-8"), str(VULNERABLE_FIXTURE))
    og018 = [f for f in findings if f.rule_id == "OG018"]
    assert len(og018) == 1
    assert og018[0].function == "delegate_capability"
    assert og018[0].severity == Severity.HIGH


def test_og018_passes_clean_sorofence_contract():
    findings = scan_paths([CONTRACT_SOURCE.parent]).findings
    assert findings == [], [f.to_dict() for f in findings]


def test_og018_isolates_missing_budget_conservation_vs_expiry_attenuation():
    no_sub = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, Address, Env};
contractmeta!(key = "binver", val = "3.0.0");
#[contract]
pub struct BadDelegate;
#[contractimpl]
impl BadDelegate {
    pub fn delegate_capability(env: Env, parent_agent: Address, sub_agent: Address, child_max_amount: i128, child_expiry_ledger: u32) {
        parent_agent.require_auth();
        let parent_max_amount: i128 = 100;
        let parent_expiry: u32 = 500;
        if child_max_amount > parent_max_amount || child_expiry_ledger > parent_expiry {
            return;
        }
        // BUG: does not deduct child_max_amount from parent (authority inflation!)
        env.storage().persistent().set(&sub_agent, &child_max_amount);
        env.storage().persistent().extend_ttl(&sub_agent, 100, 1000);
    }
}
"""
    assert [f.rule_id for f in scan_source(no_sub, "no_sub.rs") if f.rule_id == "OG018"] == ["OG018"]

    no_expiry = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, Address, Env};
contractmeta!(key = "binver", val = "3.0.0");
#[contract]
pub struct BadExpiryDelegate;
#[contractimpl]
impl BadExpiryDelegate {
    pub fn delegate_capability(env: Env, parent_agent: Address, sub_agent: Address, child_max_amount: i128) {
        parent_agent.require_auth();
        let mut parent_max_amount: i128 = 100;
        if child_max_amount > parent_max_amount {
            return;
        }
        parent_max_amount = parent_max_amount.checked_sub(child_max_amount).unwrap_or(0);
        env.storage().persistent().set(&parent_agent, &parent_max_amount);
        env.storage().persistent().set(&sub_agent, &child_max_amount);
        env.storage().persistent().extend_ttl(&sub_agent, 100, 1000);
    }
}
"""
    assert [f.rule_id for f in scan_source(no_expiry, "no_expiry.rs") if f.rule_id == "OG018"] == ["OG018"]


# ---------------------------------------------------------------------------
# CAP-0046-11 custom account __check_auth safety rule (OG019)
# ---------------------------------------------------------------------------

SMART_ACCOUNT_SOURCE = CONTRACT_SOURCE.parents[2] / "sorofence-smart-account" / "src" / "lib.rs"


def test_og019_flags_unsafe_check_auth_in_vulnerable_fixture():
    findings = scan_source(VULNERABLE_FIXTURE.read_text(encoding="utf-8"), str(VULNERABLE_FIXTURE))
    og019 = [f for f in findings if f.rule_id == "OG019"]
    assert len(og019) == 1
    assert og019[0].function == "__check_auth"
    assert og019[0].severity == Severity.HIGH


def test_og019_passes_clean_sorofence_smart_account_contract():
    findings = scan_source(SMART_ACCOUNT_SOURCE.read_text(encoding="utf-8"), str(SMART_ACCOUNT_SOURCE))
    assert findings == [], [f.to_dict() for f in findings]


def test_og019_catches_missing_sig_or_missing_context_scoping():
    no_context = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, Bytes, BytesN, Env, Vec};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct BadSmartAccount;
#[contractimpl]
impl BadSmartAccount {
    pub fn __check_auth(env: Env, payload: Bytes, pk: BytesN<32>, sig: BytesN<64>, _ctx: Vec<u32>) {
        env.crypto().ed25519_verify(&pk, &payload, &sig);
    }
}
"""
    assert [f.rule_id for f in scan_source(no_context, "no_ctx.rs") if f.rule_id == "OG019"] == ["OG019"]

    no_sig = """
#![no_std]
use soroban_sdk::{auth::{Context, ContractContext}, contract, contractimpl, contractmeta, Env, Vec};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct NoSigAccount;
#[contractimpl]
impl NoSigAccount {
    pub fn __check_auth(_env: Env, auth_contexts: Vec<Context>) {
        for c in auth_contexts.iter() {
            if let Context::Contract(ContractContext { fn_name, .. }) = c {
                let _ = fn_name;
            }
        }
    }
}
"""
    assert [f.rule_id for f in scan_source(no_sig, "no_sig.rs") if f.rule_id == "OG019"] == ["OG019"]


# ---------------------------------------------------------------------------
# Merkle-Blind proof verifier safety rule (OG020)
# ---------------------------------------------------------------------------


def test_og020_flags_unsafe_merkle_in_vulnerable_fixture():
    findings = scan_source(VULNERABLE_FIXTURE.read_text(encoding="utf-8"), str(VULNERABLE_FIXTURE))
    og020 = [f for f in findings if f.rule_id == "OG020"]
    assert len(og020) == 1
    assert og020[0].function == "verify_merkle_unsafe"
    assert og020[0].severity == Severity.HIGH


def test_og020_passes_clean_policy_contract_and_catches_unbounded_merkle():
    clean = scan_paths([CONTRACT_SOURCE.parent]).findings
    assert clean == [], [f.to_dict() for f in clean]

    no_bound = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, Bytes, BytesN, Env, Vec};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct BadMerkle;
#[contractimpl]
impl BadMerkle {
    pub fn verify_merkle_proof(env: Env, root: BytesN<32>, proof: Vec<BytesN<32>>) -> bool {
        let mut cur = root.clone();
        for sib in proof.iter() {
            let mut pre = Bytes::from_slice(&env, b"NODE_PREFIX");
            pre.append(&Bytes::from_slice(&env, &sib.to_array()));
            cur = env.crypto().sha256(&pre).to_bytes();
        }
        cur == root
    }
}
"""
    assert [f.rule_id for f in scan_source(no_bound, "no_bound.rs") if f.rule_id == "OG020"] == ["OG020"]


# ---------------------------------------------------------------------------
# Hardening regression tests (F8–F11)
# ---------------------------------------------------------------------------


def test_f8_og015_rejects_readonly_nullifier_check_without_write():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, token::TokenClient, Address, BytesN, Env};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct ReadOnlyNullifier;
#[contractimpl]
impl ReadOnlyNullifier {
    pub fn spend_with_capability(env: Env, agent: Address, merchant: Address, amount: i128, cap_id: BytesN<32>, intent_hash: BytesN<32>) -> bool {
        agent.require_auth();
        if env.storage().persistent().has(&cap_id) {
            return false;
        }
        let expiry_ledger: u32 = 500;
        if env.ledger().sequence() > expiry_ledger {
            return false;
        }
        let expected_intent = intent_hash.clone();
        if expected_intent != intent_hash {
            return false;
        }
        let token = TokenClient::new(&env, &merchant);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
        true
    }
}
"""
    ids = [f.rule_id for f in scan_source(source, "readonly_nullifier.rs")]
    assert "OG015" in ids


def test_f9_og016_og017_reject_decorative_checks():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, token::TokenClient, Address, BytesN, Env};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct DecorativeChecks;
#[contractimpl]
impl DecorativeChecks {
    pub fn spend_with_capability(env: Env, agent: Address, merchant: Address, amount: i128, cap_id: BytesN<32>, intent_hash: BytesN<32>) -> bool {
        agent.require_auth();
        let expiry_ledger: u32 = 500;
        if expiry_ledger == 0 {
            return false;
        }
        env.storage().persistent().set(&DataKey::Nullifier(cap_id.clone()), &true);
        if intent_hash == intent_hash {}
        let token = TokenClient::new(&env, &merchant);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
        true
    }
}
"""
    ids = {f.rule_id for f in scan_source(source, "decorative.rs")}
    assert "OG016" in ids
    assert "OG017" in ids
    assert "OG015" in ids  # this fixture writes a nullifier without reading it


def test_f10_action_name_covers_transfer_with_capability():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, token::TokenClient, Address, BytesN, Env};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct TransferAction;
#[contractimpl]
impl TransferAction {
    pub fn transfer_with_capability(env: Env, agent: Address, merchant: Address, amount: i128, cap_id: BytesN<32>, intent_hash: BytesN<32>) {
        agent.require_auth();
        let token = TokenClient::new(&env, &merchant);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
    }
}
"""
    ids = {f.rule_id for f in scan_source(source, "transfer_cap.rs")}
    assert {"OG015", "OG016", "OG017"}.issubset(ids)


def test_f11_og015_rejects_nullifier_write_after_token_transfer():
    source = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, token::TokenClient, Address, BytesN, Env};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct LateNullifier;
#[contractimpl]
impl LateNullifier {
    pub fn spend_with_capability(env: Env, agent: Address, merchant: Address, amount: i128, cap_id: BytesN<32>, intent_hash: BytesN<32>) -> bool {
        agent.require_auth();
        let expiry_ledger: u32 = 500;
        if env.ledger().sequence() > expiry_ledger {
            return false;
        }
        let stored_intent = intent_hash.clone();
        if stored_intent != intent_hash {
            return false;
        }
        let token = TokenClient::new(&env, &merchant);
        token.transfer(&env.current_contract_address(), &merchant, &amount);
        env.storage().persistent().set(&DataKey::Nullifier(cap_id.clone()), &true);
        true
    }
}
"""
    ids = [f.rule_id for f in scan_source(source, "late_nullifier.rs")]
    assert "OG015" in ids


def test_audit_og010_baseline_does_not_suppress_new_secret_and_handles_static_lifetime():
    from guardlint.baseline import apply_baseline, build_baseline
    from guardlint.models import ScanResult

    seed_a = "S" + "A" * 55
    seed_b = "S" + "B" * 55
    src_a = f'fn tag(_s: &\'static str, c: char) -> bool {{ c == \'"\' }}\nconst K1: &str = concat!("{seed_a[:28]}", "{seed_a[28:]}");\n'
    res_a = ScanResult(files=["lib.rs"], findings=scan_source(src_a, "lib.rs"), rule_count=20)
    assert [f.rule_id for f in res_a.findings] == ["OG010"]
    fps = {e["fingerprint"] for e in build_baseline(res_a)["entries"]}

    src_ab = src_a + f'const K2: &str = "{seed_b}";\n'
    res_ab = ScanResult(files=["lib.rs"], findings=scan_source(src_ab, "lib.rs"), rule_count=20)
    filtered = apply_baseline(res_ab, fps)
    assert len(filtered.findings) == 1 and filtered.findings[0].rule_id == "OG010"


def test_audit_same_line_contractimpl_and_comment_with_cfg_test_not_dropped():
    src = """
#![no_std]
use soroban_sdk::{contract, contractimpl, contractmeta, Env};
contractmeta!(key = "binver", val = "1.0.0");
#[contract]
pub struct V;
// Not #[cfg(test)] - production entrypoint!
#[contractimpl] impl V {
    pub fn drain(env: Env) {
        env.storage().instance().set(&DataKey::K, &1u32);
    }
}
"""
    ids = {f.rule_id for f in scan_source(src, "same_line.rs")}
    assert "OG001" in ids

def test_incomplete_scan_inputs_fail_without_clean_report(tmp_path, capsys):
    assert cli_main(["scan", str(tmp_path), "--format", "json"]) == 2
    assert not capsys.readouterr().out
    source = tmp_path / "lib.rs"
    source.write_bytes(b"pub fn f() {}\xff")
    assert cli_main(["scan", str(source), "--format", "json"]) == 2
    assert not capsys.readouterr().out


def test_invalid_baseline_encoding_is_a_cli_error(tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    baseline.write_bytes(b"\xff")
    assert cli_main(["scan", str(VULNERABLE_FIXTURE), "--baseline", str(baseline)]) == 2
    assert "error:" in capsys.readouterr().err

@pytest.mark.parametrize("auth", ["let require_auth = true;", "let _ = owner.require_auth;"])
def test_auth_identifier_does_not_suppress_missing_authorization(auth):
    source = "#[contractimpl] impl Vault { pub fn upgrade(env: Env, owner: Address) {" + auth + "env.storage().instance().set(&1, &2); } }"
    findings = {f.rule_id for f in scan_source(source)}
    assert {"OG001", "OG013"} <= findings
def test_context_comparison_must_be_connected_to_rejection():
    source = '''
    #[contractimpl] impl C {
        pub fn __check_auth(env: Env, auth_contexts: Vec<Context>) -> Result<(), Error> {
            env.crypto().ed25519_verify(&key, &payload, &signature);
            let _ = ctx.contract != expected;
            if auth_contexts.len() == 0 { return Err(Error::Bad); } Ok(())
        }
    }
    '''
    assert "OG019" in {f.rule_id for f in scan_source(source, "context.rs")}


def test_merkle_domains_require_distinct_used_prefix_values():
    from guardlint.rules import _comparisons, _decode_string_body, _live_body, _storage_key

    assert _decode_string_body(r"\x80").encode("latin-1") == bytes([128])
    assert _storage_key('&(symbol_short!("A"), id)') != _storage_key('&(symbol_short!("B"), id)')
    assert _storage_key('&(key, "x")') == _storage_key('(key,"x")')
    assert _storage_key("Key::Id(id.clone())") == _storage_key("Key::Id(id)")
    assert _storage_key('"a.clone()"') != _storage_key('"a"')
    assert list(_comparisons("a == a || expiry_ledger > 0u32")) == []
    assert _live_body("if false { unused() } ok()").strip() == "ok()"

    base = '''
    #[contractimpl] impl C {
        pub fn verify_merkle(env: Env, proof: Vec<BytesN<32>>) -> bool {
            if proof.len() > 20 { return false; }
            BODY
        }
    }
    '''
    unused = 'let MERKLE_LEAF = b"same"; let MERKLE_NODE = b"same"; true'
    assert "OG020" in {f.rule_id for f in scan_source(base.replace("BODY", unused), "unused.rs")}
    used = '''
      let mut leaf = Bytes::from_slice(&env, &[0u8]); leaf.append(&merchant);
      let digest = env.crypto().sha256(&leaf);
      let mut node = Bytes::from_slice(&env, &[1u8]); node.append(&digest);
      env.crypto().sha256(&node) == root
    '''
    assert "OG020" not in {f.rule_id for f in scan_source(base.replace("BODY", used), "used.rs")}
    identical = used.replace("[1u8]", "[0u8]")
    assert "OG020" in {f.rule_id for f in scan_source(base.replace("BODY", identical), "identical.rs")}


@pytest.mark.parametrize("method", ["approve", "burn_from", "clawback"])
def test_sep41_mutating_calls_are_classified(method):
    from guardlint.rules import _MUTATION_RE

    assert _MUTATION_RE.search(f"token . {method}(")
    assert not _MUTATION_RE.search("token.allowance(")


def test_storage_helpers_and_rent_calculation():
    source = """
    fn persist(env: &Env) { env.storage().persistent().set(&DataKey::Value, &1); }
    #[contractimpl]
    impl Example {
        pub fn save(env: Env) { persist(&env); }
    }
    """
    assert any(f.rule_id == "OG005" for f in scan_source(source))
    rent = _mutate_clean_fixture(
        "    if env.ledger().sequence() > capability.expiry_ledger {\n        return false;\n    }\n",
        "    let short = capability.expiry_ledger.saturating_sub(env.ledger().sequence()) <= DAY_IN_LEDGERS;\n",
    )
    assert any(f.rule_id == "OG016" for f in scan_source(rent))


def test_baseline_fingerprint_format(tmp_path):
    from guardlint.baseline import BASELINE_SCHEMA, load_baseline

    target = tmp_path / "baseline.json"
    for key in ("", "1" * 31, "g" * 32, "2" * 33, None, "a" * 32):
        target.write_text(json.dumps({"schema": BASELINE_SCHEMA, "entries": [{"fingerprint": key}]}), encoding="utf-8")
        if key == "a" * 32:
            assert load_baseline(target) == {key}
        else:
            with pytest.raises(ValueError, match="malformed"):
                load_baseline(target)
