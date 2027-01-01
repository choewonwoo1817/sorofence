"""Read nine registry Testnet transactions and compare their registry, payment and native transfer events."""

import argparse
import gzip
import hashlib
import json
import subprocess
import sys
from itertools import pairwise
from pathlib import Path

import httpx
from stellar_sdk import Address, Asset, Keypair, Network, StrKey, scval, xdr
from stellar_sdk.exceptions import BadSignatureError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from console.spend_receipts import verified_metadata  # noqa: E402
from scripts.receipts import payment, trial  # noqa: E402

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
RPC = "https://soroban-testnet.stellar.org"
NATIVE = Asset.native().contract_id(Network.TESTNET_NETWORK_PASSPHRASE)
XLM = 10_000_000

ACCOUNT_RP = "sorofence.stellar.org"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def read_events(client, step, *, expected_call=None, signer=None):
    digest = step["tx_hash"]
    response = client.post(RPC, json={
        "jsonrpc": "2.0", "id": 1, "method": "getTransaction", "params": {"hash": digest},
    })
    response.raise_for_status()
    tx = response.json().get("result") or {}
    return decode_events(tx, step, expected_call=expected_call, signer=signer)


def decode_events(tx, step, *, expected_call=None, signer=None):
    digest = step["tx_hash"]
    require(tx.get("status") == "SUCCESS", "transaction unavailable or unsuccessful")
    require(tx["txHash"] == digest and tx["ledger"] == step["ledger"], "transaction or ledger mismatch")
    source = signer[0]["facilitator"] if signer else trial.source(tx)
    payment.signed_operation({"hash": digest, "ledger": step["ledger"]}, tx, source)
    committed_events = verified_metadata(tx)
    if expected_call is not None:
        envelope = xdr.TransactionEnvelope.from_xdr(tx["envelopeXdr"])
        require(envelope.type == xdr.EnvelopeType.ENVELOPE_TYPE_TX and len(envelope.v1.tx.operations) == 1,
                "expected one signed transaction operation")
        op = envelope.v1.tx.operations[0].body.invoke_host_function_op
        require(op is not None and op.host_function.invoke_contract is not None, "expected contract invocation")
        call = op.host_function.invoke_contract
        require((Address.from_xdr_sc_address(call.contract_address).address,
                 call.function_name.sc_symbol.decode("ascii")) == expected_call, "invocation mismatch")
        if signer is not None:
            account, variant = signer
            method = step["method"]
            session = bytes.fromhex(account["session_ed25519_pubkey_hex"])
            owner = bytes.fromhex(account["owner_ed25519_pubkey_hex"])
            require(session != owner, "session and owner must differ")
            check_account_args(call, account, method, session)
            payload, auth = trial.authorization(tx, account["contract_id"])
            require(auth and auth[0] == variant and variant in ("Ed25519", "WebAuthn"), "variant mismatch")
            if variant == "Ed25519":
                _, key, signature = auth
                expected = session if method == "transfer" else owner
                require(key == expected.hex(), "wrong account authorization key")
                Keypair.from_raw_ed25519_public_key(expected).verify(payload, bytes.fromhex(signature))
            else:
                trial.assertion(tx, account["contract_id"],
                                   account["owner_passkey_secp256r1_sec1_hex"], rp=ACCOUNT_RP)
    return contract_events(committed_events)


def check_account_args(call, account, method, session):
    args = [scval.to_native(arg) for arg in call.args]
    if method == "set_paused":
        require(call.args == [scval.to_bool(True)], "wrong pause instruction")
    elif method == "set_owner_passkey":
        require(args == [bytes.fromhex(account["owner_passkey_secp256r1_sec1_hex"])], "wrong owner passkey")
    elif method == "set_webauthn_policy":
        require(args == [{"origin": ("https://" + ACCOUNT_RP).encode(),
                          "rp_id_hash": hashlib.sha256(ACCOUNT_RP.encode()).digest()}],
                "wrong WebAuthn site policy")
    elif method == "add_session_key":
        require(len(args) == 2 and args[0] == session, "wrong registered session")
    elif method == "transfer":
        require(args == [Address(account["contract_id"]), Address(account["merchant"]), 15_000_000],
                "wrong session transfer")
    else:
        raise ValueError("unexpected account method")


def contract_events(committed_events):
    events = []
    for event in committed_events:
        if event.contract_id is None:
            continue
        source = Address.from_raw_contract(event.contract_id.contract_id.hash).address
        topics = [scval.to_native(t) for t in event.body.v0.topics]
        events.append((source, topics, scval.to_native(event.body.v0.data)))
    return events


def one(events, source, name):
    matches = [(topics, data) for emitter, topics, data in events
               if emitter == source and topics[:1] == [name]]
    require(len(matches) == 1, f"expected one {name} event from {source}")
    return matches[0]


def check_deployed_wasm(client, record):
    """Read each current contract instance and compare its executable hash."""
    contracts = list(record["contracts"].values())
    keys = [xdr.LedgerKey(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=xdr.LedgerKeyContractData(
        Address(item["contract_id"]).to_xdr_sc_address(),
        xdr.SCVal(xdr.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE),
        xdr.ContractDataDurability.PERSISTENT,
    )).to_xdr() for item in contracts]
    response = client.post(RPC, json={"jsonrpc": "2.0", "id": 1, "method": "getLedgerEntries", "params": {"keys": keys}})
    response.raise_for_status()
    entries = (response.json().get("result") or {}).get("entries") or []
    require(len(entries) == len(keys), "missing current contract instances")
    by_key = {entry["key"]: entry for entry in entries}
    require(set(by_key) == set(keys), "unexpected current contract instances")
    for key, item in zip(keys, contracts, strict=True):
        data = xdr.LedgerEntryData.from_xdr(by_key[key]["xdr"])
        require(data.type == xdr.LedgerEntryType.CONTRACT_DATA, "expected contract data")
        contract = data.contract_data
        require(Address.from_xdr_sc_address(contract.contract).address == item["contract_id"] and
                contract.key.type == xdr.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE and
                contract.val.type == xdr.SCValType.SCV_CONTRACT_INSTANCE, "contract instance mismatch")
        executable = contract.val.instance.executable
        require(executable.type == xdr.ContractExecutableType.CONTRACT_EXECUTABLE_WASM and
                executable.wasm_hash.hash.hex() == item["wasm_sha256"], "deployed WASM hash mismatch")


def check_trial(record, batches, *, quorum):
    roles = {role: item["contract_id"] for role, item in record["contracts"].items()}
    hub = roles["immune_registry"]
    steps = record["steps"]
    require(quorum in (1, 2), "unknown quorum")
    if quorum == 2:
        first, second = roles["org_a_sentinel"], roles["org_b_sentinel"]
        sources = [first, first, second, roles["org_c_zk_subscriber"]]
        votes = [(1, False), (1, False), (2, True)]
    else:
        vault = roles["org_d_policy"]
        sources = [roles["org_a_sentinel_policy"], roles["org_b_zk_budget"], vault, hub, vault]
        votes = [(1, True)]
    expected_outcomes = (
        ["REPORTED_1_OF_2", "DEDUPED_STILL_1_OF_2", "QUORUM_2_OF_2_REACHED", "DENIED:ImmuneBlocked"]
        if quorum == 2 else
        ["DENIED:CanaryTriggered", "DENIED:ImmuneBlocked", "DENIED:ImmuneBlocked", "THREAT_CLEARED", "APPROVED"]
    )
    require([step["outcome"].split()[0] for step in steps] == expected_outcomes, "wrong recorded outcomes")
    require(len(set(sources + [hub])) == 4, "expected separate registry and three vaults")
    require([step["contract_id"] for step in steps] == sources, "wrong vault sequence")
    require(len(batches) == len(steps), "missing transaction")
    require(all(a["ledger"] < b["ledger"] for a, b in pairwise(steps)), "wrong ledger order")
    for step, events in zip(steps, batches, strict=True):
        decisions = [name[0] for _, name, _ in events
                     if name and name[0] in ("spend_denied", "spend_approved", "zk_spend_denied", "zk_spend_approved")]
        expected_count = 0 if step["contract_id"] == hub else 1
        require(len(decisions) == expected_count, "unexpected number of payment decisions")
    merchant = one(batches[0], hub, "threat_reported")[0][1]
    for i, (reports, blocked) in enumerate(votes):
        topics, data = one(batches[i], hub, "threat_reported")
        require(topics[1:] == [merchant, Address(sources[i])], "different merchant or reporting vault")
        require(data["reports"] == reports and data["quorum"] == quorum and data["blocked"] is blocked,
                f"unexpected vote at ledger {steps[i]['ledger']}")
        topics, data = one(batches[i], sources[i], "spend_denied")
        require(topics[2:] == [merchant] and data["amount"] == XLM and data["reason"] == 20,
                "reporting vault decision mismatch")
    activations = [i for i, events in enumerate(batches) for source, topics, _ in events
                   if source == hub and topics[:1] == ["collective_immunity_activated"]]
    require(activations == [len(votes) - 1], "unexpected activation sequence")
    topics, data = one(batches[len(votes) - 1], hub, "collective_immunity_activated")
    require(topics[1:] == [merchant] and data["reports"] == quorum, "activation mismatch")
    idx = len(votes)
    topics, data = one(batches[idx], sources[idx], "zk_spend_denied")
    require(topics[2:] == [merchant] and data["reason"] == 10 and data["amount_units"] == 10,
            "subscriber decision mismatch")
    expected = []
    if quorum == 1:
        actors = record["actors"]
        require(merchant.address == actors["attacker_merchant"], "wrong recovery merchant")
        parties = [Address(actors["agent_d"]), merchant]
        topics, data = one(batches[2], vault, "spend_denied")
        require(topics[1:] == parties and data["amount"] == XLM and data["reason"] == 25,
                "expected D to deny 1 XLM")
        topics, data = one(batches[3], hub, "threat_cleared")
        require(topics[1:] == [merchant] and data["cleared_at_ledger"] == steps[3]["ledger"],
                "clearance mismatch")
        topics, data = one(batches[4], vault, "spend_approved")
        require(topics[1:] == parties and data["amount"] == XLM, "expected D to approve 1 XLM")
        expected.append((4, ["transfer", Address(vault), merchant, "native"], XLM))
    transfers = [(i, topics, data) for i, events in enumerate(batches)
                 for source, topics, data in events if source == NATIVE and topics[:1] == ["transfer"]]
    require(transfers == expected, "native XLM transfer events differ from recorded decisions")


def check_org_c(record, batches):
    """Check both successful native transfers and the recorded state controls."""
    controls = record["org_c_session_controls"]
    before, after = controls["allowed_before"], controls["allowed_after_clearance"]
    account = Address(record["contracts"]["org_c_smart_account"]["contract_id"])
    merchant = Address(record["actors"]["attacker_merchant"])
    require(len(batches) == 2, "expected two Org C transfer controls")
    require(before["ledger"] < record["steps"][0]["ledger"] and
            after["ledger"] > record["steps"][3]["ledger"], "Org C controls do not bracket threat and clearance")
    require(before["tx_hash"] != after["tx_hash"], "Org C controls reuse one transaction")
    for control, events in zip((before, after), batches, strict=True):
        require(control["status"] == "SUCCESS" and control["amount_stroops"] == str(XLM), "wrong Org C control")
        transfers = [(topics, data) for source, topics, data in events
                     if source == NATIVE and topics[:1] == ["transfer"]]
        require(transfers == [(["transfer", account, merchant, "native"], XLM)], "wrong Org C native transfer")
        topics, data = one(events, account.address, "session_transfer_authorized")
        session = StrKey.decode_ed25519_public_key(record["actors"]["session_c"])
        require(topics[1:] == [session] and data["batch_amount"] == XLM and
                data["spent_today"] == int(control["after"]["daily_spent_stroops"]),
                "Org C session authorization event mismatch")
        require(int(control["before"]["balance_stroops"]) - int(control["after"]["balance_stroops"]) == XLM,
                "Org C balance delta mismatch")
        require(int(control["after"]["daily_spent_stroops"]) - int(control["before"]["daily_spent_stroops"]) == XLM,
                "Org C session spending delta mismatch")
    require(before["after"] == controls["state_after_rejection"] == after["before"],
            "Org C rejected simulation or intervening steps changed recorded state")
    rejection = record["cross_contract_assertions"]["org_c_smart_account_rejected"]
    require(record["steps"][0]["ledger"] <= rejection["latest_ledger"] < record["steps"][3]["ledger"],
            "Org C rejected simulation outside blocked interval")
    require(rejection["error"] == "HostError: Error(Auth, InvalidAction)" or
            rejection["error"] == "Error(Contract, #23)", "unexpected Org C rejection")


def check_policy_steps(client, record):
    policy = record["policy_v8"]
    contract = policy["contract_id"]
    steps = policy["steps"]
    combined = steps + record["smart_account_v2"]["steps"]
    require(len(combined) == len({s["tx_hash"] for s in combined}) == 12, "expected twelve distinct transactions")
    require(all(a["ledger"] < b["ledger"] for a, b in pairwise(combined)), "wrong transaction order")
    require(all(step["status"] == "SUCCESS" for step in combined), "unexpected recorded status")
    expected = [
        ("set_merchant_merkle_root", "MERKLE_ROOT_SET", 0, None),
        ("spend_guarded", "APPROVED", XLM, None),
        ("spend_guarded", "DENIED:MerkleProofInvalid", XLM, 21),
        ("configure_cosigner", "COSIGNER_ARMED", 0, None),
        ("spend_guarded", "DENIED:CosignerRequired", 3 * XLM, 22),
        ("spend_guarded", "APPROVED", 3 * XLM, None),
        ("spend_guarded", "DENIED:CosignerReplayed", 3 * XLM, 24),
    ]
    agent = Address(policy["agent"])
    for step, (method, outcome, amount, reason) in zip(steps, expected, strict=True):
        require(step["method"] == method and step["outcome"] == outcome, "wrong policy sequence")
        events = read_events(client, step, expected_call=(contract, method))
        transfers = [(topics, data) for source, topics, data in events if source == NATIVE and topics[:1] == ["transfer"]]
        decisions = [(topics, data) for source, topics, data in events
                     if source == contract and topics[0] in ("spend_approved", "spend_denied")]
        require(len(decisions) == int(amount > 0), "unexpected number of policy decisions")
        expected_transfers = []
        if method == "set_merchant_merkle_root":
            topics, data = one(events, contract, "merchant_merkle_root_updated")
            require(topics[1] == agent and data["has_root"] is True and
                    data["root"].hex() == policy["merkle_root_hex"], "wrong merchant root")
        elif method == "configure_cosigner":
            topics, data = one(events, contract, "cosigner_configured")
            require(topics[1] == agent and data["enabled"] is True and data["fast_lane_limit"] == XLM and
                    data["pubkey"].hex() == policy["cosigner_ed25519_pubkey_hex"], "wrong co-signer policy")
        else:
            topics, data = decisions[0]
            require(topics[1] == agent and data["amount"] == amount, "wrong policy agent or amount")
            if reason is None:
                require(topics[0] == "spend_approved", "missing approval")
                expected_transfers = [(["transfer", Address(contract), topics[2], "native"], amount)]
            else:
                require(topics[0] == "spend_denied" and data["reason"] == reason, "wrong denial")
        require(transfers == expected_transfers, "policy transfer mismatch")


def check_account(account, *, client=None, records=None):
    methods = ["set_owner_passkey", "set_webauthn_policy", "add_session_key", "transfer", "set_paused"]
    variants = ["Ed25519", "Ed25519", "WebAuthn", "Ed25519", "WebAuthn"]
    require([step["method"] for step in account["steps"]] == methods, "wrong WebAuthn setup sequence")
    require(all(a["ledger"] < b["ledger"] for a, b in pairwise(account["steps"])), "wrong authorization order")
    for i, (step, method, variant) in enumerate(zip(account["steps"], methods, variants, strict=True)):
        target = NATIVE if method == "transfer" else account["contract_id"]
        kwargs = {"expected_call": (target, method), "signer": (account, variant)}
        events = (read_events(client, step, **kwargs) if records is None
                  else decode_events(records[i], step, **kwargs))
        if method == "transfer":
            topics, data = one(events, account["contract_id"], "session_transfer_authorized")
            require(topics == ["session_transfer_authorized", bytes.fromhex(account["session_ed25519_pubkey_hex"])]
                    and data["batch_amount"] == data["spent_today"] == 15_000_000, "wrong session authorization")
        elif method == "set_paused":
            _, data = one(events, account["contract_id"], "smart_account_paused_changed")
            require(data["paused"] is True, "account did not pause")
        transfers = [(topics, data) for source, topics, data in events if source == NATIVE and topics[:1] == ["transfer"]]
        expected = [(["transfer", Address(account["contract_id"]), Address(account["merchant"]), "native"], 15_000_000)] if method == "transfer" else []
        require(transfers == expected, "WebAuthn rehearsal transfer mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--current", action="store_true", help="read the current-source rehearsal and Org C transfer controls")
    modes.add_argument("--webauthn", action="store_true", help="verify the current WebAuthn software-assertion rehearsal")
    modes.add_argument("--account-archive", action="store_true", help="check the five archived account calls offline")
    args = parser.parse_args()
    if args.account_archive:
        raw = (DEPLOY.parent / "docs/account-calls.json.gz").read_bytes()
        require(hashlib.sha256(raw).hexdigest() == "a7058b4dc8b673f915587e1920d2cae0a3c30e26390d20877fb650110493ca12",
                "wrong account archive")
        records = json.loads(gzip.decompress(raw))
        require(len(records) == 5, "expected five calls")
        account = json.loads((DEPLOY / "current-webauthn-proof.json").read_bytes())["smart_account_v2"]
        check_account(account, records=records)
        print("5/5 account calls, authorizations and events matched.")
        return
    trials = [("current", 1)] if args.current else [("quorum", 2), ("immune", 1)]
    with httpx.Client(timeout=20) as client:
        if args.webauthn:
            record = json.loads((DEPLOY / "current-webauthn-proof.json").read_text(encoding="utf-8"))
            current = json.loads((DEPLOY / "current-onchain-proof.json").read_text(encoding="utf-8"))
            deployed = {}
            for name, role in [("policy_v8", "org_a_sentinel_policy"), ("smart_account_v2", "org_c_smart_account")]:
                item = record[name]
                require(item["wasm"]["sha256"] == current["contracts"][role]["wasm_sha256"], "different current WASM")
                deployed[name] = {"contract_id": item["contract_id"], "wasm_sha256": item["wasm"]["sha256"]}
            check_deployed_wasm(client, {"contracts": deployed})
            require(len(record["policy_v8"]["steps"]) == 7, "expected seven policy transactions")
            check_policy_steps(client, record)
            check_account(record["smart_account_v2"], client=client)
            print("12/12 transaction states and ledgers matched; 7/7 policy calls and events matched; 5/5 account calls and signer variants matched; 2/2 current WASM hashes matched.")
            print("Software-generated WebAuthn assertions, not a hardware/browser ceremony. Rejections are separate simulations.")
            return
        for name, quorum in trials:
            filename = "current-onchain-proof.json" if args.current else f"registry-{name}-onchain-proof.json"
            record = json.loads((DEPLOY / filename).read_text(encoding="utf-8"))
            batches = []
            for step in record["steps"]:
                try:
                    batches.append(read_events(client, step))
                except Exception as exc:
                    detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
                    raise ValueError(f"cannot read {step['tx_hash']} ({detail})") from exc
            check_trial(record, batches, quorum=quorum)
            if quorum == 2:
                print("4/4 votes and denial matched. Reports 1, 1, 2. No native transfer.")
            else:
                print("5/5 recovery steps matched. Vault D transferred 1 XLM only after clearance.")
            if args.current:
                check_deployed_wasm(client, record)
                print("5/5 deployed contract instances match the recorded current WASM hashes.")
                controls = record["org_c_session_controls"]
                batches = [read_events(client, controls[name]) for name in ("allowed_before", "allowed_after_clearance")]
                check_org_c(record, batches)
                print("2/2 Org C transfers matched on chain, before the threat and after clearance.")
                print("Rejected simulation and intermediate state are saved observations, not on-chain transactions.")


if __name__ == "__main__":
    try:
        main()
    except (BadSignatureError, subprocess.SubprocessError) as error:
        sys.exit(f"Account signature check failed ({type(error).__name__}). Check the signed receipt and Node.js.")
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, httpx.HTTPError) as error:
        sys.exit(f"Could not verify registry events ({error}). Check Testnet RPC retention and evidence.")
