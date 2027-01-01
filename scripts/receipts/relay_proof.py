"""Compare real Rail402 and classic Testnet settlement costs without a wallet."""

import base64
import json
from decimal import Decimal
from pathlib import Path

from stellar_sdk import Keypair, Payment, TransactionEnvelope, xdr

from . import merchant, payment, recovery, relay, shop
from .fulfillment import canonical
from .merchant import digest
from .shop import check

RECORDS = Path(__file__).resolve().parents[2] / "docs/relay-records.js"
PIN = "1d6a93e1f0297aa715732a850d2b7a26a27c960341de26b4a54060e979df3660"


def load():
    raw = RECORDS.read_bytes().replace(b"\r\n", b"\n")
    prefix, suffix = b'globalThis.relayRecords = "', b'";\n'
    check(raw.startswith(prefix) and raw.endswith(suffix), "Unexpected record container")
    raw = base64.b64decode(raw[len(prefix) : -len(suffix)], validate=True)
    check(digest(raw) == PIN, "Translation archive changed")
    return json.loads(raw)


def read_trial(home):
    """Reopen a completed trial without the issuer key or a connection to the seller."""
    names = (
        "account",
        "setup",
        "recipient",
        "classic-workers",
        "classic-0",
        "classic-1",
        "classic-2",
        *relay.LANGUAGES,
    )
    data = {key: json.loads((home / (key + ".json")).read_bytes()) for key in names}
    # The earlier, unfulfilled purchase is always read from its own pinned evidence.
    data["retry"] = load()["retry"]
    return data


def reopen(home, language, dest):
    """A completed response survives a later failure elsewhere in the same run."""
    check(language in relay.LANGUAGES, "Unknown product")
    identity = json.loads((home / "account.json").read_bytes())
    case = json.loads((home / (language + ".json")).read_bytes())
    report = relay.verify_order(case, identity["issuer"], identity["workers"], language, identity["batch"])
    raw = base64.b64decode(case["response"]["body"], validate=True)
    dest.mkdir(mode=0o700)
    recovery.write_once(dest / (language + ".json"), raw)
    recovery.write_once(dest / "receipt.json", canonical(report))
    return report


def direct(row, payer, target, required, sequence):
    env = TransactionEnvelope.from_xdr(row["envelope_xdr"], shop.NETWORK)
    result = xdr.TransactionResult.from_xdr(row["result_xdr"])
    tx = env.transaction
    (op,) = tx.operations
    check(
        env.hash_hex() == row["hash"]
        and tx.sequence == sequence
        and tx.source.account_id == payer
        and result.result.code == xdr.TransactionResultCode.txSUCCESS
        and result.fee_charged.int64 == int(row["fee_charged"]) > 0,
        "Invalid direct transaction",
    )
    check(
        isinstance(op, Payment)
        and op.source is None
        and op.destination.account_id == target
        and op.asset == shop.USDC
        and Decimal(op.amount) == Decimal("0.001"),
        "Wrong direct USDC transfer",
    )
    check([s.encoded_signer_key for s in tx.preconditions.extra_signers] == required, "Wrong co-signer requirement")
    for name, sig in zip([payer, *required], env.signatures, strict=True):
        key = Keypair.from_public_key(name)
        check(sig.signature_hint == key.signature_hint(), "Signer hint mismatch")
        key.verify(env.hash(), sig.signature)
    return result.fee_charged.int64


def verify(records, live=False):
    archive = merchant.load()
    original = merchant.verify(archive)
    example = relay.example(archive)
    retry = records["retry"]
    first = archive["cases"]["translation"]
    plan = first["plan"]["data"]
    check(
        retry["checked"]["tx"] == example["transaction"]
        and retry["checked"]["ledger"] > plan["expiry"]
        and retry["checked"]["header"] == plan["header"]
        and retry["checked"]["body"] == plan["content"]
        and retry["result"]["status"] == 402
        and retry["result"]["error"] == "invalid_exact_stellar_signature_expired"
        and retry["result"]["example"] == first["offer"]["extensions"]["bazaar"]["info"],
        "Different original request or seller example",
    )
    identifiers = records["account"]
    payer = identifiers["issuer"]
    workers = identifiers["workers"]
    batch = identifiers["batch"]
    setup = records["setup"]
    initial = merchant.setup(setup, payer, [], "0.009")
    sequence = TransactionEnvelope.from_xdr(setup["envelope_xdr"], shop.NETWORK).transaction.sequence
    target_tx, target_fee = merchant.envelope(records["recipient"])
    target = target_tx.transaction.source.account_id
    (trust,) = target_tx.transaction.operations
    check(target != payer and trust.source is None and trust.asset == shop.USDC, "Unrelated trustline")
    extra = records["classic-workers"]
    check(len(extra) == 2 and len({payer, target, *extra, *workers}) == 6, "Distinct signers required")
    cases = [relay.verify_order(records[lang], payer, workers, lang, batch) for lang in relay.LANGUAGES]
    purchases = [records[lang]["payment"] for lang in relay.LANGUAGES]
    direct_rows = [records[f"classic-{i}"] for i in range(3)]
    fees = [
        direct(row, payer, target, [] if i == 0 else [extra[i - 1]], sequence + i + 1)
        for i, row in enumerate(direct_rows)
    ]
    rows = [setup, *purchases, records["recipient"], *direct_rows]
    check(
        len({r["hash"] for r in rows}) == 8 and all(r["ledger"] > setup["ledger"] for r in rows[1:]),
        "Unexpected history",
    )
    if live:
        payment.check_network(
            {"transactions": [dict(hash=r["hash"], ledger=r["ledger"]) for r in rows]},
            [dict(envelopeXdr=r["envelope_xdr"], resultXdr=r["result_xdr"]) for r in rows],
            rpc=False,
        )
        for address, expected in [
            (payer, purchases + direct_rows),
            (archive["translation"]["account"]["payer"], [first["payment"]]),
        ]:
            history = recovery.read_horizon(f"/accounts/{address}/operations?include_failed=true&limit=100")[
                "_embedded"
            ]["records"]
            paid = [r for r in history if r["type"] in {"invoke_host_function", "payment"}]
            check(
                len(history) < 100
                and [r["transaction_hash"] for r in paid] == [r["hash"] for r in expected]
                and all(r["transaction_successful"] for r in paid),
                "Unexpected or incomplete payer history",
            )
    control = cases[0]["fee"]
    return dict(
        live=live,
        transactions=8,
        original=example,
        retry=retry["result"]["error"],
        previous_dual_fee=original["orders"][2]["sponsor_stroops"],
        payer_setup=initial,
        recipient_setup=target_fee,
        x402=cases,
        sponsor_delta=[c["fee"] - control for c in cases[1:]],
        classic_fees=fees,
        classic_delta=[v - fees[0] for v in fees[1:]],
    )


def export(records, report, dest):
    dest.mkdir(mode=0o700)
    recovery.write_once(dest / "tr-example.json", canonical(report["original"]))
    for case in report["x402"]:
        name = case["language"]
        raw = base64.b64decode(records[name]["response"]["body"], validate=True)
        check(digest(raw) == case["sha256"], "Saved response changed")
        recovery.write_once(dest / (name + ".json"), raw)
    recovery.write_once(dest / "report.json", canonical(report))
