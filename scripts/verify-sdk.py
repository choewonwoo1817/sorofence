"""Compare installed Node SDK receipts against the Python engine in a fresh project."""

from __future__ import annotations

import csv
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "packages" / "sorofence-sdk"
sys.path.insert(0, str(ROOT))

from console.budget import compare  # noqa: E402
from console.preflight import EXPECTED_PARITY_TOTAL, load_parity_vectors  # noqa: E402
from sorofence_core.capability import CAPABILITY_DENY_REASONS  # noqa: E402
from sorofence_core.intent import IntentError, canonical_intent_json, intent_hash  # noqa: E402
from sorofence_core.merkle import MerkleAllowlist, address_to_xdr_bytes, compute_cosign_digest  # noqa: E402
from sorofence_core.policy import Policy, evaluate_rules  # noqa: E402
from x402_demo.validation import amount_to_units  # noqa: E402


def verify_intents(directory: Path, readme: str, run) -> None:
    example = readme.split("## Match a Python payment intent", 1)[1].split("```js\n", 1)[1].split("```", 1)[0]
    (directory / "intent.mjs").write_text(example, encoding="utf-8")
    framework = (ROOT / "docs/FRAMEWORK.md").read_text(encoding="utf-8")
    python_example = framework.split("## Run the intent example", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
    # Execute the repository example with the same Python interpreter as this verifier.
    script = directory / "intent.py"
    script.write_text(f"import sys\nsys.path.insert(0, {str(ROOT)!r})\n" + python_example, encoding="utf-8")
    if run("node", "intent.mjs") != run(sys.executable, "-X", "utf8", str(script)):
        raise SystemExit("Documented intent examples disagree")

    base = dict(merchant="A", resource="data", action="x402.purchase", qty=1, max_unit_price=10,
                currency="XLM", task_id="001")
    cases = [
        base,
        dict(base, resource=" 결제 🧾 ", task_id='quote"\n\\'),
        dict(base, resource="e\u0301", task_id="\ufeff"),
        dict(base, resource="é", max_unit_price=0),
        dict(base, qty=2**53 + 1, max_unit_price=2**127 - 1),
    ]
    rejected = [dict(base, qty=2**127), dict(base, max_unit_price=2**127)]
    for case in rejected:
        try:
            canonical_intent_json(case)
        except IntentError:
            continue
        raise SystemExit("Python accepted an out-of-range intent")
    # Transport large integers as decimal strings only until Node converts them to bigint.
    payload = [dict(c, qty=str(c["qty"]), max_unit_price=str(c["max_unit_price"])) for c in cases + rejected]
    (directory / "intents.json").write_text(json.dumps(payload), encoding="utf-8")
    (directory / "compare-intents.mjs").write_text(
        """import { readFileSync } from "node:fs";
import { canonicalIntentJson, intentHash } from "@sorofence/sdk";
const cases = JSON.parse(readFileSync("intents.json", "utf8"));
console.log(JSON.stringify(cases.map(c => {
  const intent = { ...c, qty: BigInt(c.qty), max_unit_price: BigInt(c.max_unit_price) };
  try {
    return [canonicalIntentJson(intent), intentHash(intent)];
  } catch (error) {
    if (error instanceof RangeError) return null;
    throw error;
  }
})));
""", encoding="utf-8"
    )
    expected = [[canonical_intent_json(c), intent_hash(c)] for c in cases]
    if json.loads(run("node", "compare-intents.mjs")) != expected + [None] * len(rejected):
        raise SystemExit("Installed Node SDK intent serialization differs from Python")
    print(f"Both documented examples agree. {len(cases)} intent serializations and hashes match Python. Both reject two overflows.")


def verify_merchants(directory: Path, readme: str, run) -> None:
    doc = json.loads((ROOT / "deploy/testnet-evidence.json").read_text(encoding="utf-8"))
    accounts = doc["accounts"]
    contract = doc["contract_id"]
    agent = accounts["agent_research"]
    entries = [(accounts["merchant_data_api"], "example-salt-1"), (accounts["merchant_compute"], "example-salt-2")]
    sample = readme.split("## Optional client checks", 1)[1].split("```js\n", 1)[1].split("```", 1)[0]
    (directory / "merchants.mjs").write_text(sample, encoding="utf-8")
    if run("node", "merchants.mjs") != "true true 1 " + MerkleAllowlist(entries).root_hex:
        raise SystemExit("Installed SDK merchant example differs from the Python root")

    entries.extend([(accounts["merchant_email_api"], "영수증"), (contract, "ab" * 32), ("local", "local-salt")])
    for invalid in ("x" * 64, "0x" + "ab" * 32):
        try:
            MerkleAllowlist([("local", invalid)])
        except ValueError:
            continue
        raise SystemExit("Python accepted malformed salt text")
    addresses = [*accounts.values(), contract, doc["contract"]["token"]]
    payload = dict(entries=entries, addresses=addresses, contract=contract, agent=agent)
    (directory / "merchants.json").write_text(json.dumps(payload), encoding="utf-8")
    (directory / "compare-merchants.mjs").write_text(
        """import { readFileSync } from "node:fs";
import { addressToScValXdr, MerkleAllowlist, computeCosignDigest, createSoroFenceGuard, computeThreatHash } from "@sorofence/sdk";
const { entries, addresses, contract, agent } = JSON.parse(readFileSync("merchants.json", "utf8"));
for (const invalid of ["x".repeat(64), "0x" + "ab".repeat(32)]) {
  try { new MerkleAllowlist([["local", "local", invalid]]); }
  catch (error) { if (error instanceof TypeError) continue; throw error; }
  throw new Error("SDK accepted malformed salt text");
}
const aliases = new MerkleAllowlist(entries.map(([merchant, salt], i) => ["vendor-" + i, merchant, salt]));
const guard = createSoroFenceGuard({ contractId: contract, merkleAllowlist: aliases });
for (const [i, [merchant]] of entries.entries()) {
  const decision = await guard.evaluateSpend({ merchantId: "vendor-" + i, amountStroops: 1n });
  if (!decision.allowed || decision.targetHash !== computeThreatHash(merchant).toString("hex") ||
      decision.merkleProof.root !== aliases.rootHex) throw new Error("Merchant alias mismatch at " + i);
}
const trees = entries.map((_, index) => {
  const rows = entries.slice(0, index + 1);
  const tree = new MerkleAllowlist(rows.map(([merchant, salt]) => [merchant, merchant, salt]));
  return rows.map(([id]) => tree.proofFor(id));
});
const digest = computeCosignDigest({
  contractXdr: addressToScValXdr(contract), agentXdr: addressToScValXdr(agent),
  merchantXdr: addressToScValXdr(entries[0][0]), amount: 9007199254740993n,
  intentHash: "cd".repeat(32), expiryLedger: 4294967295,
});
console.log(JSON.stringify({
  trees, xdr: addresses.map(a => addressToScValXdr(a).toString("hex")), digest: digest.toString("hex"),
}));
""", encoding="utf-8"
    )
    actual = json.loads(run("node", "compare-merchants.mjs"))
    if actual["xdr"] != [address_to_xdr_bytes(a).hex() for a in addresses]:
        raise SystemExit("ScVal address bytes differ")
    for size, proofs in enumerate(actual["trees"], start=1):
        rows = entries[:size]
        tree = MerkleAllowlist(rows)
        for (merchant, _), bundle in zip(rows, proofs, strict=True):
            py = tree.proof_for(merchant)
            if bundle != dict(id=merchant, leafSalt=py["leaf_salt"], proof=py["proof"], root=py["root"], depth=py["depth"]):
                raise SystemExit(f"Merchant proof mismatch at size {size}")
    if len(actual["trees"]) != len(entries):
        raise SystemExit("Wrong number of merchant lists")
    digest = compute_cosign_digest(contract=contract, agent=agent, merchant=entries[0][0],
                                   amount=2**53 + 1, intent_hash="cd" * 32, expiry_ledger=2**32 - 1)
    if actual["digest"] != digest:
        raise SystemExit("Co-signing input serialization differs")
    print(f"{len(entries)} aliases, {len(addresses)} ScVal addresses, {sum(map(len, actual['trees']))} proofs and co-sign digest match.")


def verify_pilot(installed: Path, run) -> None:
    """Compare the installed example with the documented operator CSV and Python receipts."""
    doc = (ROOT / "docs/BUDGET_TRIAL.md").read_text(encoding="utf-8")
    sample = doc.split("## Compare operator workload")[1].split("```csv\n")[1].split("```")[0]
    rows = list(csv.DictReader(io.StringIO(sample)))
    script = str(installed / "examples/pilot.mjs")
    for args in ([], ["4", "6.9999999", "7", "9.0000001"]):
        actual = json.loads(run("node", script, *args, "--json"))
        expected = compare(rows, "team", "4", args or ["6", "7", "9"])
        if actual["source"] != "synthetic" or actual["baseline"] != expected["comparisons"][0]["review"]["observed"]:
            raise SystemExit("Unexpected pilot source or baseline")
        for case, result in zip(expected["comparisons"], actual["comparisons"], strict=True):
            if (case["daily_xlm"] != result["daily_xlm"] or case["approved_xlm"] != result["approved_xlm"]
                    or case["review"]["modeled"] != result["reviews"]
                    or case["essential"]["held"] != result["essential_holds"]):
                raise SystemExit(f"Pilot summary differs at {case['daily_xlm']} XLM")
            policy = Policy(True, 40_000_000, amount_to_units(case["daily_xlm"]), ("data-api",))
            day, spent, balance = 0, 0, 100_000_000
            for row, receipt in zip(rows, result["receipts"], strict=True):
                amount = amount_to_units(row["amount_xlm"])
                decision = evaluate_rules(
                    paused=False, policy=policy, spent_day=day, spent_today=spent, vault_balance=balance,
                    now=int(row["created_at"]), merchant="data-api", amount=amount,
                )
                if decision.to_dict() != receipt:
                    raise SystemExit(f"Pilot receipt differs at {row['created_at']}")
                if decision.approved:
                    day, spent = decision.day, decision.spent_today
                    balance -= amount
    print("Installed pilot matches the documented CSV and Python receipts across seven runs.")


def verify(directory: Path) -> None:
    npm = shutil.which("npm")
    if not npm or not shutil.which("node"):
        raise SystemExit("Install Node.js 22.12+ and npm to verify the SDK.")
    compiler = SDK / "node_modules/typescript/bin/tsc"
    if not compiler.is_file():
        raise SystemExit("Run npm ci --ignore-scripts --prefix packages/sorofence-sdk first.")

    def run(*args: str) -> str:
        result = subprocess.run(args, cwd=directory, text=True, encoding="utf-8", stdout=subprocess.PIPE)
        if result.returncode:
            raise SystemExit(f"{args[0]} failed ({result.returncode})\n{result.stdout}")
        return result.stdout.strip()

    packed = json.loads(run(npm, "pack", str(SDK), "--ignore-scripts", "--offline", "--json"))[0]
    archive = packed["filename"]
    # The consumer depends only on the tarball. Keep registry resolution and
    # integrity from the SDK lock, without bringing its dev tools into scope.
    lock = json.loads((SDK / "package-lock.json").read_text(encoding="utf-8"))
    packages = lock["packages"]
    sdk = packages[""]
    tarball = "file:" + archive
    project = {"type": "module", "private": True, "dependencies": {sdk["name"]: tarball}}
    consumer = {name: spec for name, spec in packages.items() if name and not spec.get("dev")}
    consumer[""] = project
    consumer["node_modules/" + sdk["name"]] = {
        "version": sdk["version"], "resolved": tarball, "integrity": packed["integrity"],
        "dependencies": sdk["dependencies"], "engines": sdk["engines"],
    }
    consumer_lock = {"lockfileVersion": lock["lockfileVersion"], "requires": True, "packages": consumer}
    (directory / "package.json").write_text(json.dumps(project), encoding="utf-8")
    (directory / "package-lock.json").write_text(json.dumps(consumer_lock), encoding="utf-8")
    run(npm, "ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund")
    shutil.copyfile(SDK / "test/consumer.ts", directory / "consumer.ts")
    run("node", str(compiler), "--strict", "--noEmit", "--target", "ES2022", "--module", "NodeNext", "consumer.ts")

    # Run the published quickstart from the installed tarball outside this checkout.
    installed = directory / "node_modules/@sorofence/sdk"
    if (installed / "LICENSE").read_text(encoding="utf-8") != (ROOT / "LICENSE").read_text(encoding="utf-8"):
        raise SystemExit("The SDK license must match the repository license")
    verify_pilot(installed, run)
    readme = (installed / "README.md").read_text(encoding="utf-8")
    sample = readme.split("## Run a local preflight", 1)[1].split("```js\n", 1)[1].split("```", 1)[0]
    (directory / "preflight.mjs").write_text(sample, encoding="utf-8")
    lines = run("node", "preflight.mjs").splitlines()
    if lines != ["true None 0 XLM", "false AmountExceedsDailyLimit 1.5 XLM"]:
        raise SystemExit(f"Unexpected preflight example output {lines}")
    print("Installed quickstart passed at the one-stroop boundary.")
    if run("node", "--input-type=commonjs", "-e",
           'console.log(typeof require("@sorofence/sdk").MerkleAllowlist)') != "function":
        raise SystemExit("CommonJS package entry did not expose MerkleAllowlist")
    verify_intents(directory, readme, run)
    verify_merchants(directory, readme, run)
    codes = run("node", "--input-type=module", "-e",
                'import { DENY_REASONS } from "@sorofence/sdk"; console.log(JSON.stringify(DENY_REASONS))')
    if json.loads(codes) != list(CAPABILITY_DENY_REASONS):
        raise SystemExit("Installed SDK reason codes differ from Python")
    print(f"All {len(CAPABILITY_DENY_REASONS)} reason codes match.")

    vectors = load_parity_vectors()["vectors"]
    if len(vectors) != EXPECTED_PARITY_TOTAL:
        raise SystemExit(f"Expected {EXPECTED_PARITY_TOTAL} shared cases, got {len(vectors)}")
    requests = []
    expected = []
    for case in vectors:
        request = {key: case[key] for key in ("paused", "now", "spent_day", "spent_today", "vault_balance")}
        request.update(
            merchant=case["request"]["merchant"],
            amount=case["request"]["amount"],
            policy=case["policy"] if case["registered"] else None,
        )
        requests.append(request)
        python_input = dict(request)
        for key in ("amount", "spent_today", "vault_balance"):
            python_input[key] = int(request[key])
        if request["policy"] is not None:
            python_input["policy"] = Policy.from_dict(request["policy"])
        expected.append(evaluate_rules(**python_input).to_dict())

    (directory / "requests.json").write_text(json.dumps(requests), encoding="utf-8")
    (directory / "compare.mjs").write_text(
        'import { readFileSync } from "node:fs";\n'
        'import { evaluatePolicy } from "@sorofence/sdk";\n'
        'const requests = JSON.parse(readFileSync("requests.json", "utf8"));\n'
        'console.log(JSON.stringify(requests.map(evaluatePolicy)));\n',
        encoding="utf-8",
    )
    actual = json.loads(run("node", "compare.mjs"))
    if len(actual) != len(expected):
        raise SystemExit(f"Expected {len(expected)} receipts, got {len(actual)}")
    for case, py, js in zip(vectors, expected, actual, strict=True):
        if py != js:
            raise SystemExit(f"{case['id']} mismatch. Python {py}, JS {js}")
    print(f"{archive} installed, TypeScript consumer compiled, {len(actual)} complete receipts match Python.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sorofence-sdk-") as project:
        verify(Path(project))
