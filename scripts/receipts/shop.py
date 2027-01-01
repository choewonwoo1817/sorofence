"""Pinned public Stellar Testnet shops and buyer approvals. Never uses a personal wallet."""
import base64
import csv
import hashlib
import io
import json
from dataclasses import dataclass
from pathlib import Path

from stellar_sdk import Account, Asset, Network, StrKey, TransactionBuilder, auth, scval, xdr

from sorofence_core.intent import intent_hash

NETWORK = Network.TESTNET_NETWORK_PASSPHRASE
HORIZON = "https://horizon-testnet.stellar.org"
USDC = Asset("USDC", "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")

APPROVALS = Path(__file__).resolve().parents[2] / "docs/approved-orders.csv"
PIN = "b610f3b3a0118247961347211241d1099e8faf5b5c889e73d1ad40f0e5ea3543"


@dataclass(frozen=True)
class Order:
    order_id: str
    url: str
    merchant: str
    amount: int

    @property
    def quote(self):
        return {"scheme": "exact", "network": "stellar:testnet", "amount": str(self.amount),
                "asset": USDC.contract_id(NETWORK), "payTo": self.merchant, "maxTimeoutSeconds": 300,
                "extra": {"areFeesSponsored": True}}

    def commitment(self, resource=None):
        return intent_hash({"resource": self.url if resource is None else resource, "merchant": self.merchant,
                            "action": "GET", "qty": 1, "currency": self.quote["asset"],
                            "max_unit_price": self.amount, "task_id": self.order_id})


STELLAR = Order("stellar-demo", "https://stellar.org/x402-demo/api/protected/testnet",
                "GCHEI4PQEFJOA27MNZRPQNLGURS6KASW76X5UZCUZIXCOJLKXYCXOR2W", 100000)


def approved_orders():
    """Only these pre-approved public Testnet GETs can reach the trial runner."""
    raw = APPROVALS.read_bytes().replace(b"\r\n", b"\n")
    check(hashlib.sha256(raw).hexdigest() == PIN, "Unrecognized approval file")
    rows = csv.DictReader(io.StringIO(raw.decode("ascii")))
    return {r["order_id"]: Order(r["order_id"], r["resource"], r["pay_to"], int(r["amount_units"]))
            for r in rows}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def approve(offer, order=STELLAR):
    check(offer["x402Version"] == 2 and offer["resource"]["url"] == order.url
          and offer["accepts"] == [order.quote],
          "Unexpected URL or payment terms. No authorization.")
    return order.commitment()


def header(response, name):
    return json.loads(base64.b64decode(response.headers[name], validate=True))


def account_signer(key):
    """SoroFenceSmartAccount's Ed25519 enum, for either an owner or a scoped session."""
    def sign(preimage):
        signature = key.sign(auth.authorization_payload_hash(preimage))
        return scval.to_vec([scval.to_symbol("Ed25519"), scval.to_bytes(key.raw_public_key()),
                             scval.to_bytes(signature)])
    return sign


def request_payment(key, offer, order, expiry, *, smart_account=None):
    approve(offer, order)
    address = smart_account or key.public_key
    if smart_account is not None:
        check(isinstance(smart_account, str) and StrKey.is_valid_contract(smart_account), "Expected smart account")
    args = [scval.to_address(address), scval.to_address(order.merchant), scval.to_int128(order.amount)]
    # Only authorize the exact transfer. The facilitator rebuilds the outer envelope.
    tx = (TransactionBuilder(Account(key.public_key, 0), NETWORK, base_fee=100)
          .append_invoke_contract_function_op(order.quote["asset"], "transfer", args).set_timeout(180).build())
    op = tx.transaction.operations[0]
    root = xdr.SorobanAuthorizedInvocation(xdr.SorobanAuthorizedFunction(
        xdr.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN,
        contract_fn=op.host_function.invoke_contract), [])
    signer = account_signer(key) if smart_account else key
    op.auth = [auth.authorize_invocation(signer, address, expiry, root, NETWORK)]
    payload = {"x402Version": 2, "accepted": order.quote, "resource": offer["resource"],
               "payload": {"transaction": tx.to_xdr()}}
    return base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
