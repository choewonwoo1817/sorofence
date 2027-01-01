"""Recover one signed Testnet vault payment from its envelope and trusted terms.

The issuer authenticates the ticket and hands every worker the same bytes.
Workers can submit that transaction, but cannot change its sequence or sign.
"""
import sys
import time
from dataclasses import dataclass, field

import httpx
from stellar_sdk import Address, InvokeHostFunction, Keypair, Network, TransactionEnvelope, scval, xdr
from stellar_sdk.exceptions import BadSignatureError

from .validation import TX_HASH_PATTERN, amount_to_units, validate_account_id, validate_contract_id

HORIZON = "https://horizon-testnet.stellar.org"
RPC = "https://soroban-testnet.stellar.org"


def _duration(seconds: float) -> float:
    if type(seconds) not in (int, float) or not 0 < seconds <= sys.float_info.max:
        raise ValueError("Expected a positive, finite duration")
    return float(seconds)


def _decode_xdr(value, decoder, *args):
    if not isinstance(value, str) or not value:
        raise ValueError("Expected XDR text")
    try:
        decoded = decoder(value, *args)
    except (EOFError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError("Malformed payment XDR") from exc
    if decoded.to_xdr() != value:
        raise ValueError("Noncanonical payment XDR")
    return decoded


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Unconfirmed Testnet payment. Reconcile the same ticket.")
    return remaining


@dataclass(frozen=True)
class Ticket:
    envelope: str = field(repr=False)
    vault: str
    agent: str
    merchant: str
    amount: int  # native stroops
    cap_id: str | None = None
    intent_hash: str | None = None

    @property
    def txid(self) -> str:
        """Check the signature and typed invocation locally before any network I/O."""
        return self._checked_payment()[0]

    def _checked_payment(self):
        validate_contract_id(self.vault)
        validate_account_id(self.agent, field="agent")
        validate_account_id(self.merchant, field="merchant")
        if type(self.amount) is not int or not 0 < self.amount < 2**63:
            raise ValueError("Expected positive native stroops")
        method = b"spend"
        args = [scval.to_address(self.agent), scval.to_address(self.merchant), scval.to_int128(self.amount)]
        if self.cap_id is not None or self.intent_hash is not None:
            method = b"spend_with_capability"
            for term in (self.cap_id, self.intent_hash):
                if not isinstance(term, str) or not TX_HASH_PATTERN.fullmatch(term):
                    raise ValueError("Expected both a 32-byte capability ID and an intent hash")
                args.append(scval.to_bytes(bytes.fromhex(term)))

        env = _decode_xdr(self.envelope, TransactionEnvelope.from_xdr, Network.TESTNET_NETWORK_PASSPHRASE)
        tx = env.transaction
        if not tx.v1:
            raise ValueError("Expected a v1 Soroban transaction")
        if tx.source.account_id != self.agent or tx.source.account_muxed_id is not None or len(env.signatures) != 1:
            raise ValueError("Expected the agent's signed Testnet envelope")
        bounds = tx.preconditions.time_bounds if tx.preconditions else None
        if not bounds or not bounds.max_time or bounds.min_time >= bounds.max_time:
            raise ValueError("Expected a time-limited payment")
        op, = tx.operations
        if not isinstance(op, InvokeHostFunction) or op.source is not None:
            raise ValueError("Expected a single invocation from the agent")
        call = op.host_function.invoke_contract
        if (call is None or Address.from_xdr_sc_address(call.contract_address).address != self.vault
                or call.function_name.sc_symbol != method or call.args != args):
            raise ValueError("Vault invocation differs from ticket")
        key = Keypair.from_public_key(self.agent)
        signature, = env.signatures
        if signature.signature_hint != key.signature_hint():
            raise ValueError("Unexpected signer hint")
        digest = env.hash()
        try:
            key.verify(digest, signature.signature)
        except BadSignatureError as exc:
            raise ValueError("Invalid Testnet signature") from exc
        return digest.hex(), bounds

    def lookup(self, *, timeout: float = 10) -> dict | None:
        """Only a 404 for the transaction itself means Horizon has no record yet."""
        deadline = time.monotonic() + _duration(timeout)
        digest = self.txid
        url = f"{HORIZON}/transactions/{digest}"
        response = httpx.get(url, timeout=_remaining(deadline), follow_redirects=False)
        if response.status_code == 404:
            return None
        tx = response.raise_for_status().json()
        if (tx["hash"] != digest or tx["successful"] is not True or tx["envelope_xdr"] != self.envelope
                or type(tx["ledger"]) is not int or tx["ledger"] <= 0):
            raise ValueError("Failed or mismatched Testnet transaction")
        result = _decode_xdr(tx["result_xdr"], xdr.TransactionResult.from_xdr)
        fee = result.fee_charged.int64
        if (result.result.code != xdr.TransactionResultCode.txSUCCESS or fee < 0
                or str(fee) != str(tx["fee_charged"])):
            raise ValueError("Unexpected Testnet result or fee")

        # A denied spend can also return txSUCCESS. Require the actual balance movement.
        operations = httpx.get(url + "/operations", timeout=_remaining(deadline), follow_redirects=False)
        op, = operations.raise_for_status().json()["_embedded"]["records"]
        moves = op.get("asset_balance_changes") or []
        if (op["transaction_hash"] != digest or op["transaction_successful"] is not True
                or op["type"] != "invoke_host_function" or len(moves) != 1):
            raise ValueError("Expected one successful vault transfer")
        move, = moves
        if (move["type"] != "transfer" or move["asset_type"] != "native"
                or move.get("asset_code") or move.get("asset_issuer")
                or move["from"] != self.vault or move["to"] != self.merchant
                or not isinstance(move["amount"], str) or amount_to_units(move["amount"]) != self.amount):
            raise ValueError("Native transfer differs from ticket")
        return {"hash": digest, "ledger": tx["ledger"], "fee_stroops": fee, "seller_stroops": self.amount}

    def send(self, *, timeout: float = 10) -> str:
        """Broadcast the original bytes once. The RPC status is never proof of payment."""
        timeout = _duration(timeout)
        digest, bounds = self._checked_payment()
        if not bounds.min_time <= time.time() < bounds.max_time:
            raise ValueError("Outside payment window. Reconcile this order read-only.")
        request = {"jsonrpc": "2.0", "id": 1, "method": "sendTransaction",
                   "params": {"transaction": self.envelope}}
        reply = httpx.post(RPC, json=request, timeout=timeout, follow_redirects=False).raise_for_status().json()
        if reply.get("jsonrpc") != "2.0" or reply.get("id") != 1 or "error" in reply:
            raise ValueError("Unexpected sendTransaction reply")
        result = reply["result"]
        status = result["status"]
        if status != "ERROR" and (status not in ("PENDING", "DUPLICATE", "TRY_AGAIN_LATER")
                                  or result.get("hash") != digest):
            raise ValueError("Unexpected submission status or hash")
        return status

    def settle(self, timeout: float = 30, *, read_only: bool = False, poll_interval: float = 2) -> dict:
        """Look up first. Only an initial transaction 404 permits one identical broadcast."""
        if type(read_only) is not bool:
            raise ValueError("Expected a boolean read_only flag")
        deadline = time.monotonic() + _duration(timeout)
        poll_interval = _duration(poll_interval)
        allow_send = not read_only
        while True:
            try:
                receipt = self.lookup(timeout=min(10, _remaining(deadline)))
                if receipt is not None:
                    return receipt
                if allow_send:
                    self.send(timeout=min(10, _remaining(deadline)))
            except httpx.TransportError:
                pass  # A lost reply leaves only the same hash to reconcile.
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code not in (408, 429, 500, 502, 503, 504):
                    raise
            allow_send = False
            time.sleep(min(poll_interval, _remaining(deadline)))
