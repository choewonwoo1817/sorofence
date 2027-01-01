"""Disposable Stellar Testnet order accounts and receipt capture."""

from stellar_sdk import Asset, Network, Server, TransactionBuilder

from x402_demo.live_testnet import FRIENDBOT_URL, RPC_URL, _fund_with_friendbot

from . import recovery, shop
from .shop import check


def require_testnet():
    check(
        shop.NETWORK == Network.TESTNET_NETWORK_PASSPHRASE
        and shop.HORIZON == "https://horizon-testnet.stellar.org"
        and FRIENDBOT_URL == "https://friendbot.stellar.org"
        and RPC_URL == "https://soroban-testnet.stellar.org"
        and recovery.read_horizon("/")["network_passphrase"] == shop.NETWORK,
        "Stellar Testnet only",
    )


def row(tx):
    item = recovery.read_horizon("/transactions/" + tx)
    check(item["successful"] and item["hash"] == tx, "Settlement missing")
    return {key: item[key] for key in ("hash", "ledger", "envelope_xdr", "result_xdr", "fee_charged")}


def submit(tx):
    txid = tx.hash_hex()
    check(Server(shop.HORIZON).submit_transaction(tx)["hash"] == txid, "Hash mismatch")
    record = row(txid)
    check(record["envelope_xdr"] == tx.to_xdr(), "Submission mismatch")
    return record


def fund(chain, key, buy=False):
    payer = key.public_key
    _fund_with_friendbot(payer)
    builder = TransactionBuilder(chain.wait_account(payer), shop.NETWORK, base_fee=1000).append_change_trust_op(
        shop.USDC
    )
    if buy:
        builder.append_path_payment_strict_receive_op(payer, Asset.native(), "1", shop.USDC, "0.009", [])
    tx = builder.set_timeout(180).build()
    tx.sign(key)
    return submit(tx)
