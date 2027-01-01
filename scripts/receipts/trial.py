"""Verify the browser approval and matched ZK transactions from signed Stellar Testnet XDR."""
import argparse
import base64
import gzip
import json
import subprocess
from hashlib import sha256
from pathlib import Path

from stellar_sdk import Address, CreateAccount, Keypair, xdr

from . import payment
from .orders import verify_signature
from .payment import XLM, receipt, transfers
from .payment import require as check

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = "f61170c2e4b9dbfa9c51e45fca9e98b287e3054d3ab2d52402f960dbe727c010"
RP = "choewonwoo1817.github.io"
ORIGIN = "https://" + RP


def authorization(row, account):
    op = xdr.TransactionEnvelope.from_xdr(row["envelopeXdr"]).v1.tx.operations[0].body.invoke_host_function_op
    entry, = op.auth
    creds = entry.credentials.address_v2
    root = entry.root_invocation
    check(creds and Address.from_xdr_sc_address(creds.address).address == account
          and creds.signature_expiration_ledger.uint32 >= row["ledger"] and not root.sub_invocations
          and root.function.contract_fn == op.host_function.invoke_contract, "Authorization scope mismatch")
    auth = xdr.HashIDPreimageSorobanAuthorizationWithAddress(
        xdr.Hash(sha256(payment.NETWORK.encode()).digest()), creds.nonce,
        creds.signature_expiration_ledger, creds.address, root)
    encoded = xdr.HashIDPreimage(
        xdr.EnvelopeType.ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS,
        soroban_authorization_with_address=auth).to_xdr_bytes()
    return sha256(encoded).digest(), payment.decode(creds.signature)


def assertion(row, account, key, *, rp=RP):
    payload, (variant, fields) = authorization(row, account)
    challenge = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    client = bytes.fromhex(fields["client_data_json"])
    data = json.loads(client)
    flags = bytes.fromhex(fields["authenticator_data"])
    check(variant == "WebAuthn" and data["type"] == "webauthn.get" and data["challenge"] == challenge
          and data["origin"] == "https://" + rp and data["crossOrigin"] is False and len(flags) >= 37
          and flags[:32] == sha256(rp.encode()).digest() and flags[32] & 5 == 5, "Wrong site, challenge or UV")
    # Use the Node runtime already required by the browser tests. No npm packages needed.
    signature = bytes.fromhex(fields["signature"])
    order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    check(len(signature) == 64 and 0 < int.from_bytes(signature[32:], "big") <= order // 2,
          "Expected a compact low-S P-256 signature")
    public = bytes.fromhex(key)
    check(len(public) == 65 and public[0] == 4, "Invalid P-256 public key")
    subprocess.run(["node", "-e", """
const {verify, createPublicKey} = require('node:crypto');
const [point, message, signature] = process.argv.slice(1).map(s => Buffer.from(s, 'hex'));
const key = createPublicKey({format:'jwk', key:{kty:'EC', crv:'P-256',
  x:point.subarray(1,33).toString('base64url'), y:point.subarray(33).toString('base64url')}});
if (!verify('sha256', message, {key, dsaEncoding:'ieee-p1363'}, signature)) process.exit(1);
""", key, (flags + sha256(client).digest()).hex(), fields["signature"]], check=True, timeout=15)


def tx(row):
    return {"hash": row["txHash"], "ledger": row["ledger"]}


def source(row):
    return payment.TransactionEnvelope.from_xdr(row["envelopeXdr"], payment.NETWORK).transaction.source.account_id


def operation(row, signer):
    payment.verified_metadata(row)
    return payment.signed_operation(tx(row), row, signer)


def upload(row, signer, digest):
    _, host = operation(row, signer)
    check(sha256(host.wasm).hexdigest() == receipt(row) == digest, "WASM mismatch")


def create(row, signer, digest, args):
    env, host = operation(row, signer)
    spec = host.create_contract_v2
    check(payment.contract_id_from_create_tx(env) == receipt(row) and spec.executable.wasm_hash.hash.hex() == digest
          and [payment.decode(v) for v in spec.constructor_args] == args, "Deployment mismatch")
    return receipt(row)


def invoke(row, signer, contract, method):
    _, host = operation(row, signer)
    call = host.invoke_contract
    check(Address.from_xdr_sc_address(call.contract_address).address == contract
          and call.function_name.sc_symbol.decode() == method, "Invocation mismatch")
    return [payment.decode(v) for v in call.args]


def moves(rows):
    return [(i, topics, amount) for i, row in enumerate(rows)
            for topics, amount in transfers(row, XLM)]


def browser(rows, build, control):
    check(len(rows) == 13, "Incomplete browser trial")
    wasm = build["policy"]["wasm_sha256"]
    upload(rows[0], source(rows[0]), wasm)
    device_order(rows[1:], wasm, control["org_c_smart_account"]["wasm_sha256"], RP)


def verify_lookups(rows, owner, agent, merchant, account, setup, key, rp):
    issue, first, second = rows
    session, policy = invoke(issue, owner, account, "add_session_key")
    assertion(issue, account, key, rp=rp)
    check(session != setup and policy["allowed_token"] == XLM and policy["active"] is True
          and policy["allowed_merchants"] == [merchant] and policy["per_tx_limit"] == 100_000
          and policy["daily_limit"] == 200_000 and int(second["createdAt"]) < policy["expires_at"]
          <= int(issue["createdAt"]) + 900, "Lookup policy mismatch")
    signer = Keypair.from_raw_ed25519_public_key(bytes.fromhex(session))
    for row in (first, second):
        check(invoke(row, agent, XLM, "transfer") == [account, merchant, 100_000], "Lookup differs")
        payload, (kind, public, signature) = authorization(row, account)
        check(kind == "Ed25519" and public == session, "Unexpected session key")
        signer.verify(payload, bytes.fromhex(signature))
    check(moves(rows) == [(i, ["transfer", account, merchant, "native"], 100_000)
                          for i in (1, 2)], "Wrong lookup transfers")


def device_order(rows, wasm, account_wasm, rp, session=None):
    check(len(rows) == 12, "Incomplete device order")
    owner = source(rows[0])
    env = payment.TransactionEnvelope.from_xdr(rows[0]["envelopeXdr"], payment.NETWORK)
    verify_signature(env, owner)
    result = xdr.TransactionResult.from_xdr(rows[0]["resultXdr"]).result
    check(env.hash_hex() == rows[0]["txHash"] and result.code == xdr.TransactionResultCode.txSUCCESS
          and len(result.results) == 2, "Funding failed")
    grant = receipt(rows[8])
    agent, merchant = grant["agent"], grant["merchant"]
    check(len({owner, agent, merchant}) == 3, "Actor mismatch")
    for op, dest in zip(env.transaction.operations, [agent, merchant], strict=True):
        check(isinstance(op, CreateAccount) and op.destination == dest and op.source is None
              and op.starting_balance == "10", "Funding mismatch")
    account = receipt(rows[1])
    payload, (variant, setup, signature) = authorization(rows[2], account)
    check(variant == "Ed25519", "Unexpected setup signer")
    create(rows[1], owner, account_wasm, [setup])
    signer = Keypair.from_raw_ed25519_public_key(bytes.fromhex(setup))
    signer.verify(payload, bytes.fromhex(signature))
    payload, (variant, signer_key, signature) = authorization(rows[3], account)
    check(variant == "Ed25519" and signer_key == setup, "Unexpected site setup signer")
    signer.verify(payload, bytes.fromhex(signature))
    key, = invoke(rows[2], owner, account, "set_owner_passkey")
    policy, = invoke(rows[3], owner, account, "set_webauthn_policy")
    check(policy == {"origin": ("https://" + rp).encode().hex(), "rp_id_hash": sha256(rp.encode()).hexdigest()}, "Site mismatch")
    funding = 200_200_000 if session else 200_000_000
    check(invoke(rows[4], owner, XLM, "transfer") == [owner, account, funding], "Funding mismatch")
    if session:
        verify_lookups(session, owner, agent, merchant, account, setup, key, rp)
    vault = create(rows[5], owner, wasm, [account, XLM])
    check(invoke(rows[6], owner, vault, "deposit") == [200_000_000], "Deposit mismatch")
    amount = 15_000_000
    check(invoke(rows[7], owner, vault, "register_agent") == [
        agent, {"active": True, "allowed_merchants": [merchant], "daily_limit": amount * 10,
                "expires_at": 0, "per_tx_limit": amount}], "Policy mismatch")
    args = invoke(rows[8], owner, vault, "register_capability")
    cap, intent = args[0], grant["intent_hash"]
    check(grant["active"] and grant["expiry_ledger"] >= rows[-1]["ledger"]
          and args == [cap, agent, merchant, XLM, amount, grant["expiry_ledger"], intent], "Grant mismatch")
    assertion(rows[8], account, key, rp=rp)
    for i, row in enumerate(rows[9:]):
        params = invoke(row, agent, vault, "spend_with_capability")
        decision = receipt(row)
        check(params[:4] == [agent, merchant, amount, cap] and (params[4] == intent) == (i != 0)
              and decision["approved"] is (i == 1) and decision["reason"] == (13, 0, 12)[i]
              and decision["spent_today"] == (0 if i == 0 else amount), "Decision mismatch")
    check(moves(rows[1:]) == [(3, ["transfer", owner, account, "native"], funding),
                              (5, ["transfer", account, vault, "native"], 200_000_000),
                              (9, ["transfer", vault, merchant, "native"], amount)], "Unexpected browser transfer")
    print(f"Browser · https://{rp} · P-256 assertion verified · one payment of 1.5 test XLM · {vault}")


def session_browser(live):
    rows = payment.load_archive(ROOT / "docs/session-browser.json.gz",
                                "3b3df21c739b30a72e6216b5b550d11e58c1f7ec07ba8f5c9f285a24cb4d804e")
    check(len(rows) == 15 and [r["ledger"] for r in rows] == sorted({r["ledger"] for r in rows})
          and all(r["status"] == "SUCCESS" for r in rows), "Unexpected browser session")
    build = json.loads((ROOT / "deploy/release.json").read_bytes())
    device_order(rows[:5] + rows[8:], build["policy"]["wasm_sha256"], build["smart_account"]["wasm_sha256"],
                 "localhost", rows[5:8])
    if live:
        payment.check_network({"transactions": [tx(r) for r in rows]}, rows, rpc=False)
    print("15 session transactions. Two passkey approvals, two 0.01 XLM lookups, one 1.5 XLM report.")


def check_proof(vault, args):
    """Recheck every branch without using the contract's batch coefficients."""
    from sorofence_core.zk_budget import ZkRangeProof, verify_zk_budget_proof

    buyer, merchant, intent, day, commitment, units, proof = args
    check(verify_zk_budget_proof(
        contract=vault, agent=buyer, merchant=merchant, intent_hash=bytes.fromhex(intent),
        day=day, limit_commitment=bytes.fromhex(commitment), new_spent_units=units,
        proof=ZkRangeProof.from_hex_dict(proof),
    ), "Independent proof verification failed")


def budget(rows, build, control):
    check(len(rows) == 9, "Incomplete budget trial")
    owner, agent = source(rows[0]), source(rows[4])
    baseline, candidate = control["org_b_zk_budget"]["wasm_sha256"], build["zk_budget"]["wasm_sha256"]
    upload(rows[0], owner, baseline)
    vault = create(rows[1], owner, baseline, [owner, XLM])
    check(invoke(rows[2], owner, vault, "deposit") == [owner, 200_000_000], "ZK deposit mismatch")
    policy = invoke(rows[3], owner, vault, "register_zk_agent")
    before = invoke(rows[4], agent, vault, "verify_zk_range_proof")
    upload(rows[5], owner, candidate)
    check(invoke(rows[6], owner, vault, "upgrade") == [candidate], "Unexpected ZK build")
    after = invoke(rows[7], agent, vault, "verify_zk_range_proof")
    calls = [xdr.TransactionEnvelope.from_xdr(rows[i]["envelopeXdr"]).v1.tx for i in (4, 7)]
    check(calls[0].operations[0].to_xdr_bytes() == calls[1].operations[0].to_xdr_bytes()
          and before == after and receipt(rows[4]) is True and receipt(rows[7]) is True, "Unmatched proofs")
    buyer, merchant, intent, day, commitment, units, proof = after
    check_proof(vault, after)
    check(len(proof["bits"]) == 12 and buyer == agent and day == int(rows[8]["createdAt"]) // 86400 and units == 40
          and policy == [agent, commitment, 1_000_000, 60, [merchant], 0], "ZK terms mismatch")
    paid = receipt(rows[8])
    check(invoke(rows[8], agent, vault, "spend_with_zk_proof") == [agent, merchant, units, intent, proof]
          and paid["approved"] and paid["amount_stroops"] == 40_000_000, "ZK payment mismatch")
    check(moves(rows) == [(2, ["transfer", owner, vault, "native"], 200_000_000),
                          (8, ["transfer", vault, merchant, "native"], 40_000_000)], "Unexpected ZK transfer")
    old, new = [t.ext.soroban_data.resources.instructions.uint32 for t in calls]
    check(0 < new < old, "Expected lower instruction budget")
    print(f"ZK · {old:,} → {new:,} instructions budgeted ({1-new/old:.1%} less) · 4 test XLM · {vault}")


def wide_budget(rows, initial):
    """The second agent uses a separate commitment on the same batched vault."""
    owner, vault = source(initial[0]), receipt(initial[1])
    agent, merchant = source(rows[1]), invoke(initial[4], source(initial[4]), vault, "verify_zk_range_proof")[1]
    check(agent not in {owner, source(initial[4]), merchant}, "Expected separate budget account")
    policy = invoke(rows[0], owner, vault, "register_zk_agent")
    args = invoke(rows[1], agent, vault, "verify_zk_range_proof")
    check_proof(vault, args)
    buyer, dest, intent, day, commitment, units, proof = args
    check((buyer, dest, units) == (agent, merchant, 40) and day == int(rows[2]["createdAt"]) // 86400
          and policy == [agent, commitment, 1_000_000, 65_535, [merchant], 0]
          and len(proof["bits"]) == 16 and receipt(rows[1]) is True, "Wrong wide proof or policy")
    paid = receipt(rows[2])
    check(invoke(rows[2], agent, vault, "spend_with_zk_proof") == [agent, merchant, units, intent, proof]
          and paid["approved"] and paid["amount_stroops"] == 40_000_000 and paid["spent_today_units"] == 40,
          "Unexpected wide payment")
    check(moves(rows) == [(2, ["transfer", vault, merchant, "native"], 40_000_000)], "Unexpected wide transfer")
    verify_cpu, pay_cpu = [xdr.TransactionEnvelope.from_xdr(row["envelopeXdr"]).v1.tx.ext.soroban_data
                           .resources.instructions.uint32 for row in rows[1:]]
    print(f"16-bit · {verify_cpu:,} instructions budgeted for verification · {pay_cpu:,} for payment · 4 test XLM")


def verify(live, batch=False):
    filename, digest, manifest, count = (
        ("batch-trial.json.gz", "8a4f55eed5b14f13f0b14144bface586110a2277b992a1be8d3ca8189578696d", "build.json", 25)
        if batch else ("contract-trial.json.gz", ARCHIVE, "contract-build.json", 22)
    )
    rows = payment.load_archive(ROOT / "docs" / filename, digest)
    check(len(rows) == len({r["txHash"] for r in rows}) == count and all(r["status"] == "SUCCESS" for r in rows),
          "Transaction inventory mismatch")
    build = json.loads((ROOT / "deploy" / manifest).read_bytes())
    if batch:
        inputs = json.loads((ROOT / "deploy/release.json").read_bytes())["source_inputs_sha256"]
        for crate, archive in (("zk-budget", "budget"), ("smart-account", "account")):
            original = gzip.decompress((ROOT / f"docs/batch-{archive}.rs.gz").read_bytes())
            inputs[f"contracts/sorofence-{crate}/src/lib.rs"] = sha256(original).hexdigest()
        check(inputs == build["source_inputs_sha256"], "Batch source differs from recorded build")
    control = json.loads((ROOT / "deploy/current-onchain-proof.json").read_bytes())["contracts"]
    for part in (rows[:13], rows[13:]):
        ledgers = [row["ledger"] for row in part]
        check(ledgers == sorted(set(ledgers)), "Unexpected ledger order")
    browser(rows[:13], build, control)
    budget(rows[13:22], build, control)
    if batch:
        session_browser(live)
        wide_budget(rows[22:], rows[13:22])
    if live:
        payment.check_network({"transactions": [tx(r) for r in rows]}, rows, rpc=False)
        print(f"{count}/{count} envelopes and transaction results match Testnet Horizon.")


def main():
    import sys
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also compare the archive to Testnet Horizon")
    parser.add_argument("--batch", action="store_true", help="verify the single-MSM and 16-bit trial")
    args = parser.parse_args()
    verify(args.live, batch=args.batch)
