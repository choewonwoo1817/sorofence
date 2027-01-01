"""Durable, single-dispatch journal for the pinned Testnet shops."""
import base64
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import httpx
from stellar_sdk import (
    Account,
    Address,
    Keypair,
    Payment,
    Server,
    StrKey,
    TransactionBuilder,
    TransactionEnvelope,
    auth,
    scval,
    xdr,
)
from stellar_sdk.exceptions import BadSignatureError

from x402_demo.checkout_store import checkout_home
from x402_demo.live_testnet import _Chain, _fund_with_friendbot

from . import orders, shop
from .shop import check


def write_once(path, raw):
    """Publish complete bytes without overwriting a concurrent writer."""
    fd, filename = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.link(filename, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(filename).unlink(missing_ok=True)


class Journal:
    def __init__(self, order):
        self.order = order
        home = checkout_home()
        self.path = home / hashlib.sha256(order.order_id.encode()).hexdigest()

    def save(self, name, value):
        write_once(self.path / name, json.dumps(value, separators=(",", ":")).encode())

    def read(self, name):
        return json.loads((self.path / name).read_bytes())

    def has(self, name):
        return (self.path / name).is_file()

    def claim(self):
        self.path.mkdir(mode=0o700, exist_ok=True)
        try:
            self.save("approval", self.order.commitment())
        except FileExistsError:
            self.validate()
            return False
        return True

    def start_issuance(self, grant_id):
        """Reserve the buyer's approval before creating or funding any new account."""
        self.validate()
        check(not any(self.has(name) for name in ("setup", "funding", "vault", "bridge", "dispatched", "paid")),
              "Checkout already started")
        self.save("issuance", {"order": self.order.commitment(), "grant": grant_id})

    def remember(self, name, value):
        try:
            self.save(name, value)
        except FileExistsError:
            check(self.read(name) == value, f"Conflicting {name} records")

    @staticmethod
    def _authorization(signed):
        packet = json.loads(base64.b64decode(signed, validate=True))
        envelope = TransactionEnvelope.from_xdr(packet["payload"]["transaction"], shop.NETWORK)
        operation, = envelope.transaction.operations
        entry, = operation.auth
        return operation, hashlib.sha256(entry.to_xdr_bytes()).hexdigest()

    def bind_authorization(self, signed):
        operation, digest = self._authorization(signed)
        self.save("authorization", digest)
        return operation

    def check_dispatch(self, signed):
        self.validate()
        if self.has("issuance") or self.has("authorization"):
            _, digest = self._authorization(signed)
            check(self.has("authorization") and digest == self.read("authorization"),
                  "Changed payment authorization before dispatch")

    def verify_payment(self, record):
        digest = orders.verify_transfer(record, self.order)
        if self.has("issuance") or self.has("authorization"):
            check(self.has("authorization") and digest == self.read("authorization"),
                  "Payment differs from the dispatched authorization")

    def route(self, choice):
        """Commit to one terminal path before either worker can move the deposit."""
        try:
            self.save("route", choice)
        except FileExistsError:
            return self.read("route")
        return choice

    def validate(self):
        check(self.has("approval"), "No order found in the configured checkout directory")
        check(self.read("approval") == self.order.commitment(), "Approval changed")

    def save_reply(self, body):
        check(bool(body), "Empty delivery")
        if self.has("digest") or self.has("response"):
            raise FileExistsError("Buyer copy already recorded")
        # Publish body and digest together. A crash while extracting the private file is recoverable.
        self.save("received", {"sha256": hashlib.sha256(body).hexdigest(),
                               "body": base64.b64encode(body).decode("ascii")})
        self.response()

    def has_reply(self):
        return self.has("received") or self.has("response")

    def response(self):
        path = self.path / "response"
        if self.has("received"):
            saved = self.read("received")
            expected = saved["sha256"]
            if not path.exists():
                raw = base64.b64decode(saved["body"], validate=True)
                check(hashlib.sha256(raw).hexdigest() == expected, "Buyer copy digest mismatch")
                try:
                    write_once(path, raw)
                except FileExistsError:
                    pass  # Another reader extracted it. Verify the winning file below.
        else:
            expected = self.read("digest")
        raw = path.read_bytes()
        check(hashlib.sha256(raw).hexdigest() == expected, "Buyer copy digest mismatch")
        return raw


def withdrawal_call(vault, owner, amount):
    return (vault, "withdraw", [scval.to_address(owner), scval.to_int128(amount)])


def vault_return(owner, vault, amount, expiry):
    """Authorize only a withdrawal to this disposable owner. No signing key is saved."""
    account = owner.public_key
    tx = (TransactionBuilder(Account(account, 0), shop.NETWORK, base_fee=100)
          .append_invoke_contract_function_op(*withdrawal_call(vault, account, amount)).set_timeout(90).build())
    root = xdr.SorobanAuthorizedInvocation(xdr.SorobanAuthorizedFunction(
        xdr.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN,
        contract_fn=tx.transaction.operations[0].host_function.invoke_contract), [])
    return auth.authorize_invocation(owner, account, expiry, root, shop.NETWORK).to_xdr()


def checked_vault_return(encoded, vault, owner, amount):
    entry = xdr.SorobanAuthorizationEntry.from_xdr(encoded)
    root = entry.root_invocation
    call = root.function.contract_fn
    creds = entry.credentials.address_v2
    check(creds and Address.from_xdr_sc_address(creds.address).address == owner
          and not root.sub_invocations and call is not None
          and Address.from_xdr_sc_address(call.contract_address).address == vault
          and call.function_name.sc_symbol == b"withdraw" and call.args == withdrawal_call(vault, owner, amount)[2],
          "Unexpected vault return terms")
    # The owner is a single disposable Stellar account, never a multisig wallet.
    key = Keypair.from_public_key(owner)
    preimage = auth.build_authorization_preimage(entry, creds.signature_expiration_ledger.uint32, shop.NETWORK)
    try:
        signer, = scval.from_vec(creds.signature)
        fields = scval.from_map(signer)
        signature = scval.from_bytes(fields[scval.to_symbol("signature")])
        expected = scval.to_map({
            scval.to_symbol("public_key"): scval.to_bytes(key.raw_public_key()),
            scval.to_symbol("signature"): scval.to_bytes(signature),
        })
        check(signer == expected and len(signature) == 64, "Invalid vault return signature")
        key.verify(auth.authorization_payload_hash(preimage), signature)
    except (BadSignatureError, ValueError, TypeError, KeyError) as exc:
        raise ValueError("Invalid vault return signature") from exc
    return entry


def confirm_transfer(txid, source, destination, order):
    """A successful transaction alone does not identify which balance moved."""
    check(re.fullmatch("[a-f0-9]{64}", txid), "Invalid vault transaction hash")
    operations = read_horizon(f"/transactions/{txid}/operations")["_embedded"]["records"]
    check(len(operations) == 1, "Expected a single vault operation")
    op = operations[0]
    changes = op.get("asset_balance_changes") or []
    check(op["transaction_hash"] == txid and op["transaction_successful"] is True
          and len(changes) == 1 and orders.matches_change(changes[0], source, replace(order, merchant=destination)),
          "Unconfirmed vault transfer")


def recover_deposit(journal, return_unspent):
    doc = journal.read("vault")
    owner, vault = doc["owner"], doc["vault"]
    check(doc["intent"] == journal.order.commitment() and owner == journal.read("setup")["owner"],
          "Unexpected vault identity")
    amount = journal.order.amount
    entry = checked_vault_return(journal.read("withdrawal"), vault, owner, amount)
    expiry = entry.credentials.address_v2.signature_expiration_ledger.uint32
    if journal.has("withdraw-tx"):
        txid = journal.read("withdraw-tx")
        confirm_transfer(txid, vault, owner, journal.order)
        return "VAULT RETURNED " + txid
    if not journal.has("tx-1"):
        return "NO DEPOSIT ATTEMPTED. No seller payment sent."
    deposit = journal.read("tx-1")
    confirm_transfer(deposit, owner, vault, journal.order)
    if not return_unspent:
        if journal.has("route") and journal.read("route") == "release":
            return "Release selected during reconciliation. Check again."
        return f"DEPOSITED {deposit}. Vault return authorization expires at ledger {expiry}."
    chain = _Chain()
    check(chain.rpc.latest_ledger()["sequence"] <= expiry, "Vault return authorization expired")
    check(journal.route("withdraw") == "withdraw", "Release already selected. Reconcile again.")
    # The fee payer has no owner rights. Soroban checks the owner's single-use authorization.
    sponsor = Keypair.random()
    _fund_with_friendbot(sponsor.public_key)
    tx = chain.build_tx(sponsor, lambda b: b.append_invoke_contract_function_op(
        *withdrawal_call(vault, owner, amount), auth=[entry]))
    row = chain.submit_tx(tx, sponsor, kind="withdraw", label="recover deposit",
                          before_send=lambda digest: journal.save("withdraw-tx", digest))
    confirm_transfer(row["hash"], vault, owner, journal.order)
    return "VAULT RETURNED " + row["hash"]


def return_funds(account, relay, owner, order, expiry):
    """Only the disposable payer can return the exact test funds, after x402 authorization expires."""
    check(account.account.account_id == relay.public_key, "Unexpected payer")
    envelope = (TransactionBuilder(account, shop.NETWORK, base_fee=1000)
                .append_payment_op(owner, shop.USDC, Decimal(order.amount) / 10_000_000)
                .set_ledger_bounds(expiry + 1, 0).add_time_bounds(0, 0).build())
    envelope.sign(relay)
    return envelope.to_xdr()


def dispatch(journal, signed):
    """Only the worker that durably creates the dispatch marker can send an authorization."""
    journal.check_dispatch(signed)
    journal.save("dispatched", True)
    response = httpx.get(journal.order.url, headers={"PAYMENT-SIGNATURE": signed},
                         timeout=90, follow_redirects=False)
    if response.status_code != 200 or not response.content:
        print(f"Seller HTTP {response.status_code} without a delivery. Checking settlement.")
        return
    # A malformed or lost receipt header must not erase a delivered response.
    journal.save_reply(response.content)
    try:
        settlement = shop.header(response, "payment-response")
        tx = settlement["transaction"]
        check(settlement["success"] is True and settlement["network"] == "stellar:testnet"
              and re.fullmatch("[a-f0-9]{64}", tx), "Unexpected shop receipt")
    except (ValueError, KeyError, TypeError):
        print("Missing or invalid seller receipt. Checking settlement independently.")
        return
    journal.save("reported", tx)


def read_horizon(path):
    for attempt in range(4):
        try:
            r = httpx.get(shop.HORIZON + path, timeout=12, follow_redirects=False)
            if r.status_code not in (404, 429, 502, 503, 504) or attempt == 3:
                return r.raise_for_status().json()
        except httpx.TransportError:
            if attempt == 3:
                raise
        time.sleep(2 ** attempt)


def matching_payments(operations, payer, order):
    return [op["transaction_hash"] for op in operations if op["transaction_successful"] is True
            and any(orders.matches_change(c, payer, order) for c in (op.get("asset_balance_changes") or []))]


def record_payment(journal, payer, tx):
    check(re.fullmatch("[a-f0-9]{64}", tx), "Invalid payment hash")
    data = read_horizon("/transactions/" + tx)
    check(data["successful"] is True and data["hash"] == tx, "Horizon mismatch")
    record = {k: data[k] for k in ("ledger", "envelope_xdr", "result_xdr")}
    record.update(transaction=tx, payer=payer)
    journal.verify_payment(record)
    journal.remember("paid", record)
    return record


def reconcile(journal, *, return_unspent=False):
    """Return a verified payment, or stop without issuing another merchant authorization."""
    journal.validate()
    if journal.has("withdrawal") and (not journal.has("route") or journal.read("route") == "withdraw"):
        return recover_deposit(journal, return_unspent)
    if not journal.has("bridge"):
        hashes = [journal.read(f"tx-{i}") for i in range(5) if journal.has(f"tx-{i}")]
        last = hashes[-1] if hashes else "none"
        if not hashes and journal.has("setup"):
            last = journal.read("setup")["hash"]
        return f"NO RELEASE ATTEMPTED. No seller payment sent. Last setup hash: {last}"
    bridge = journal.read("bridge")
    payer, order = bridge["payer"], journal.order
    check(isinstance(payer, str) and StrKey.is_valid_ed25519_public_key(payer), "Invalid payer account")
    if journal.has("setup"):
        setup = journal.read("setup")
        check(setup["payer"] == payer and setup["owner"] == bridge["owner"], "Wrong setup identities")
    if journal.has("paid"):
        record = journal.read("paid")
        check(record["payer"] == payer, "Wrong payer")
        if journal.has("reported"):
            check(record["transaction"] == journal.read("reported"), "Conflicting seller and Horizon transactions")
        journal.verify_payment(record)
        return record
    # The isolated payer only has setup, funding and one outgoing transfer.
    history = read_horizon(f"/accounts/{payer}/operations?order=desc&limit=100")["_embedded"]["records"]
    check(len(history) < 100, "Incomplete payer history")
    matches = matching_payments(history, payer, order)
    check(len(matches) <= 1, "Multiple matching payments. Manual review required.")
    if matches and journal.has("reported"):
        check(matches[0] == journal.read("reported"), "Conflicting seller and Horizon transactions")
    if matches:
        return record_payment(journal, payer, matches[0])
    if journal.has("reported"):
        return record_payment(journal, payer, journal.read("reported"))
    refund = checked_return(bridge, order)
    if any(op["transaction_hash"] == refund.hash_hex() and op["transaction_successful"] for op in history):
        return "RETURNED " + refund.hash_hex()
    if not return_unspent:
        return ("UNRESOLVED. No payment retried. Check again after ledger "
                + str(bridge["expiry"]) + ". Payer: " + payer)
    latest = read_horizon("/")
    check(latest["network_passphrase"] == shop.NETWORK
          and latest["history_latest_ledger"] > bridge["expiry"], "Payment authorization may still be valid")
    balances = read_horizon("/accounts/" + payer)["balances"]
    available = [Decimal(b["balance"]) for b in balances if b.get("asset_code") == "USDC"
                 and b.get("asset_issuer") == shop.USDC.issuer]
    check(available == [Decimal(order.amount) / 10_000_000], "No exact unspent balance. Reconcile again.")
    check(journal.has("tx-5") and any(op["transaction_hash"] == journal.read("tx-5")
          and op["transaction_successful"] for op in history), "Release not confirmed by Horizon")
    # Repeating this exact envelope cannot make a second return. Its source sequence is fixed.
    result = Server(shop.HORIZON).submit_transaction(refund)
    check(result["successful"] is True and result["hash"] == refund.hash_hex(), "Unconfirmed return")
    return "RETURNED " + refund.hash_hex()


def checked_return(bridge, order):
    envelope = TransactionEnvelope.from_xdr(bridge["return_xdr"], shop.NETWORK)
    tx = envelope.transaction
    op, = tx.operations
    check(tx.source.account_id == bridge["payer"] and isinstance(op, Payment) and op.source is None
          and op.asset == shop.USDC and Decimal(op.amount) == Decimal(order.amount) / 10_000_000
          and op.destination.account_id == bridge["owner"]
          and tx.preconditions and tx.preconditions.ledger_bounds
          and tx.preconditions.ledger_bounds.min_ledger == bridge["expiry"] + 1, "Unexpected return terms")
    orders.verify_signature(envelope, bridge["payer"])
    return envelope
