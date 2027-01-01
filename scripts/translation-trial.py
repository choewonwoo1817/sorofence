"""Run a fresh, isolated Stellar Testnet fee comparison. No wallet or secret arguments."""

import argparse
import base64
import json
import secrets
import subprocess
import sys
from pathlib import Path

import httpx
from stellar_sdk import Asset, Keypair, Network, Server, TransactionBuilder

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.receipts import merchant, orders, recovery, relay, shop
from scripts.receipts.fulfillment import canonical
from scripts.receipts.shop import check
from x402_demo.live_testnet import FRIENDBOT_URL, RPC_URL, _Chain, _fund_with_friendbot


def save(path, obj):
    recovery.write_once(path, canonical(obj))


def read(path):
    return json.loads(path.read_bytes())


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


def classic(chain, home, payer):
    target = Keypair.random()
    save(home / "recipient.json", fund(chain, target))
    workers = [Keypair.random(), Keypair.random()]
    save(home / "classic-workers.json", [w.public_key for w in workers])
    for idx in range(3):
        builder = TransactionBuilder(chain.wait_account(payer.public_key), shop.NETWORK, base_fee=1000)
        builder.append_payment_op(target.public_key, shop.USDC, "0.001")
        if idx:
            builder.add_extra_signer(workers[idx - 1].public_key)
        tx = builder.set_timeout(120).build()
        tx.sign(payer)
        if idx:
            tx.sign(workers[idx - 1])
        record = submit(tx)
        save(home / f"classic-{idx}.json", record)
        print("direct", idx, record["hash"], record["fee_charged"], flush=True)


def worker():
    key = Keypair.random()
    print(key.public_key, flush=True)
    line = sys.stdin.readline()
    if not line:
        return
    request = json.loads(line)
    order, raw = relay.translation(request["lang"], request["batch"])
    approval = request["approval"]
    expected = relay.terms(request["issuer"], request["workers"], order, raw, request["expiry"])
    check(expected == approval["data"], "Invalid worker request")
    print(json.dumps(relay.consent(key, approval)), flush=True)


def quote(order, body):
    res = httpx.post(order.url, content=body, headers={"content-type": "application/json"}, timeout=25, trust_env=False)
    check(res.status_code == 402, "Unexpected challenge")
    offer = shop.header(res, "payment-required")
    shop.approve(offer, order)
    return offer


def receive(order, body, token):
    res = httpx.post(
        order.url,
        content=body,
        headers={"Content-Type": "application/json", "PAYMENT-SIGNATURE": token},
        timeout=65,
        trust_env=False,
        follow_redirects=False,
    )
    print("Seller", res.status_code, len(res.content), flush=True)
    check(res.status_code == 200 and len(res.content) <= 16384, "Reconcile the account before continuing")
    receipt = shop.header(res, "payment-response")
    tx = receipt["transaction"]
    check(len(tx) == 64 and bytes.fromhex(tx).hex() == tx, "Invalid tx")
    return dict(status=res.status_code, body=base64.b64encode(res.content).decode(), transaction=tx)


def purchase(chain, home, payer, workers, clients, lang, batch):
    order, raw = relay.translation(lang, batch)
    offer = quote(order, raw)
    ledger = chain.rpc.latest_ledger()["sequence"]
    expiry = ledger + 36
    issuer = payer.public_key
    index = relay.LANGUAGES.index(lang)
    if index == 0:
        slot = home / "control"
        slot.mkdir()
        token = shop.request_payment(payer, offer, order, expiry)
        response = receive(order, raw, token)
        save(slot / "response.json", response)
        source = "control"
        case = {}
    else:
        client = clients[index - 1]
        approval = relay.sign(payer, relay.terms(issuer, workers, order, raw, expiry))
        out, _ = client.communicate(
            json.dumps(dict(lang=lang, batch=batch, approval=approval, issuer=issuer, workers=workers, expiry=expiry))
            + "\n",
            timeout=35,
        )
        check(client.returncode == 0, "Caller did not exit cleanly")
        choice = json.loads(out)
        source = workers[index - 1]
        check(choice["data"]["worker"] == source, "Wrong signer")
        print(lang, "caller exited before dispatch", flush=True)
        slot = relay.dispatch(
            home, payer, workers, order, raw, offer, approval, choice, ledger, lambda token: receive(order, raw, token)
        )
        response = read(slot / "response.json")
        case = dict(claim=read(slot / "claim.json"), binding=read(slot / "binding.json"))
    tx = row(response["transaction"])
    save(slot / "payment.json", tx)
    auth = orders.verify_transfer(dict(tx, payer=issuer, transaction=tx["hash"]), order)
    receipt = relay.sign(
        payer,
        dict(
            transaction=tx["hash"],
            request=merchant.digest(raw),
            worker=source,
            response=merchant.digest(base64.b64decode(response["body"])),
            auth=auth,
        ),
    )
    case.update(response=response, payment=tx, receipt=receipt)
    save(home / (lang + ".json"), case)
    print(lang, tx["hash"], tx["fee_charged"], ascii(base64.b64decode(response["body"]))[:180], flush=True)
    relay.verify_order(case, issuer, workers, lang, batch)


def trial(home):
    check(
        shop.NETWORK == Network.TESTNET_NETWORK_PASSPHRASE
        and shop.HORIZON == "https://horizon-testnet.stellar.org"
        and FRIENDBOT_URL == "https://friendbot.stellar.org"
        and RPC_URL == "https://soroban-testnet.stellar.org"
        and recovery.read_horizon("/")["network_passphrase"] == shop.NETWORK,
        "Stellar Testnet only",
    )
    home.mkdir(mode=0o700)
    chain = _Chain()
    payer = Keypair.random()
    batch = secrets.token_hex(12)
    save(home / "setup.json", fund(chain, payer, True))
    print("Free Testnet account ready", flush=True)
    children = []
    try:
        for _ in range(2):
            children.append(
                subprocess.Popen(
                    [sys.executable, "-B", __file__, "--worker"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                )
            )
        workers = [client.stdout.readline().strip() for client in children]
        save(home / "account.json", dict(issuer=payer.public_key, workers=workers, batch=batch))
        for lang in relay.LANGUAGES:
            purchase(chain, home, payer, workers, children, lang, batch)
    finally:
        for c in children:
            if c.poll() is None:
                c.communicate(timeout=20)
    classic(chain, home, payer)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_mutually_exclusive_group(required=True)
    modes.add_argument("--run-testnet", type=Path, help="New directory. Uses only disposable Friendbot accounts.")
    modes.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = cli.parse_args()
    if args.worker:
        worker()
    else:
        trial(args.run_testnet)
