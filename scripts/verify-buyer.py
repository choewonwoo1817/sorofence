"""Replay five competing reservations locally. Optionally compare public read-only network records."""
import argparse
import hashlib
import json
import multiprocessing
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from stellar_sdk import StrKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from console.history import fetch, read_response  # noqa: E402
from scripts.receipts import recovery, shop  # noqa: E402

ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
WORKERS, ROUNDS = 5, 20


def claim_orders(directory, worker):
    results = []
    for mode in ("shared", "independent"):
        home = directory if mode == "shared" else directory / str(worker)
        os.environ["SOROFENCE_CHECKOUT_HOME"] = str(home)
        for n in range(ROUNDS):
            order = replace(shop.STELLAR, order_id=f"{mode}-{n}")
            gate.wait(timeout=60)
            results.append(recovery.Journal(order).claim())
    return results


def initialize(barrier):
    global gate
    gate = barrier


def reservations():
    ctx = multiprocessing.get_context("spawn")
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for i in range(WORKERS):
            (directory / str(i)).mkdir()
        with ProcessPoolExecutor(WORKERS, mp_context=ctx, initializer=initialize,
                                 initargs=(ctx.Barrier(WORKERS),)) as pool:
            rows = list(pool.map(claim_orders, [directory] * WORKERS, range(WORKERS)))
    outcomes = [sum(row) for row in zip(*rows, strict=True)]
    shop.check(outcomes == [1] * ROUNDS + [WORKERS] * ROUNDS, "Unexpected reservation counts")
    print(f"{ROUNDS} rounds per condition. Claims per round with shared / independent journals: 1 / {WORKERS}.")


def public_transfers(client, recipient):
    url = f"https://horizon.stellar.org/accounts/{recipient}/operations"
    params = {"order": "desc", "limit": 200}
    transfers = []
    for _ in range(50):
        page = fetch(client, str(httpx.URL(url, params=params)))["_embedded"]["records"]
        for op in page:
            if not (op["transaction_successful"] is True and "2026-10-01" <= op["created_at"] < "2026-12-31"):
                continue
            for change in op.get("asset_balance_changes") or []:
                if (change.get("type") == "transfer" and change["to"] == recipient
                        and change["from"] != recipient and change.get("asset_code") == "USDC"
                        and change.get("asset_issuer") == ISSUER and Decimal(change["amount"]) > 0):
                    transfers.append((op["id"], op["created_at"], op["transaction_hash"],
                                      change["from"], change["amount"]))
        if len(page) < 200 or page[-1]["created_at"] < "2026-10-01":
            break
        params["cursor"] = page[-1]["paging_token"]
    else:
        raise ValueError("Incomplete Horizon window")
    return sorted(transfers, key=lambda row: int(row[0]))


def summarize(recipient, rows):
    last = {}
    repeats = small = 0
    total = Decimal(0)
    for _, timestamp, tx, sender, raw in rows:
        when = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        amount = Decimal(raw)
        total += amount
        small += amount <= Decimal("0.01")
        prior = last.get((sender, amount))
        if prior and tx != prior[0] and (when - prior[1]).total_seconds() <= 300:
            repeats += 1
        last[sender, amount] = tx, when
    digest = hashlib.sha256(json.dumps(rows).encode()).hexdigest()
    return dict(recipient=recipient, transfers=len(rows), at_most_one_cent=small, total_usdc=str(total),
                same_sender_amount_300s=repeats, sha256=digest)


def session_pairs(rows, minutes=15):
    """Greedily pair distinct low-value transfers for one recipient, without reusing a call."""
    opened = {}
    pairs = Counter()
    seen = set()
    for _, timestamp, tx, sender, raw in rows:
        if Decimal(raw) > Decimal("0.01"):
            continue
        shop.check((sender, tx) not in seen, "Ambiguous multi-transfer transaction")
        seen.add((sender, tx))
        now = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        start = opened.get(sender)
        if start is not None and start.date() == now.date() and 0 <= (now - start).total_seconds() < minutes * 60:
            pairs[sender] += 1
            del opened[sender]
        else:
            opened[sender] = now
    return sum(pairs.values()), len(pairs), max(pairs.values(), default=0)


def buyer_snapshot():
    raw = (ROOT / "docs/buyer-trial.json").read_bytes()
    shop.check(hashlib.sha256(raw).hexdigest() == "01f73ce5d12b5052e5e2a3656d31c15a07664a50743e6e0a45e1bd9b5bf62574",
               "Buyer snapshot differs")
    snapshot = json.loads(raw)
    shop.check((snapshot["start_utc"], snapshot["end_utc_exclusive"]) == ("2026-10-01", "2026-12-31"),
               "Unexpected window")
    orders = [shop.STELLAR, *shop.approved_orders().values()]
    for order, saved in zip(orders, snapshot["testnet_quotes"], strict=True):
        shop.check(saved["order"] == order.order_id and saved["url"] == order.url
                   and saved["terms_match"] is True and saved["status"] == 402, "Unexpected saved quote")
    accounts = snapshot["mainnet"]
    shop.check(set(accounts) == {"Agent402", "Scopuly"}, "Unexpected recipient list")
    for row in accounts.values():
        shop.check(StrKey.is_valid_ed25519_public_key(row["recipient"]), "Invalid account")
    counts = sum(row["transfers"] for row in accounts.values())
    small = sum(row["at_most_one_cent"] for row in accounts.values())
    amount = sum(Decimal(row["total_usdc"]) for row in accounts.values())
    shop.check((counts, small, amount) == (545, 478, Decimal("3.837")), "Unexpected buyer totals")
    print(f"Saved evidence: {len(orders)} quotes. {small}/{counts} transfers at most one cent. Total {amount} USDC.")
    return snapshot, orders


def check_quote(client, order, saved):
    response = read_response(client, order.url)
    shop.check(response.status_code == saved["status"] == 402, f"Expected HTTP 402, got {response.status_code}")
    offer = shop.header(response, "payment-required")
    shop.approve(offer, order)
    extensions = sorted(offer.get("extensions") or {})
    shop.check(saved["order"] == order.order_id and saved["url"] == order.url
               and saved["terms_match"] is True and saved["extensions"] == extensions, "Quote observation differs")
    print(order.order_id, "matched quote, advertised extensions", extensions)


def check_recipient(client, name, saved):
    recipient = saved["recipient"]
    rows = public_transfers(client, recipient)
    observed = summarize(recipient, rows)
    shop.check(observed == saved, "Transfer window differs")
    windows = [session_pairs(rows, minutes) for minutes in (5, 15, 60)]
    expected = [(60, 4, 57), (63, 4, 57), (68, 4, 57)] if name == "Agent402" else [(0, 0, 0)] * 3
    shop.check(windows == expected, "Session model differs")
    print(name, observed["transfers"], "transfers,", observed["at_most_one_cent"], "at or below 0.01 USDC")
    print("Modeled pairs at 5/15/60 minutes:", [w[0] for w in windows],
          "15-minute senders:", windows[1][1], "largest sender:", windows[1][2])


def live(snapshot, orders):
    checks = [(order.order_id, check_quote, order, saved)
              for order, saved in zip(orders, snapshot["testnet_quotes"], strict=True)]
    checks.extend((name, check_recipient, name, saved) for name, saved in snapshot["mainnet"].items())
    failures = []
    with httpx.Client(timeout=25, follow_redirects=False, headers={"Cache-Control": "no-cache"}) as client:
        for name, check, target, saved in checks:
            try:
                check(client, target, saved)
            except (ValueError, KeyError, TypeError, httpx.HTTPError) as exc:
                failures.append(f"{name} ({exc})")
    if failures:
        raise ValueError("Incomplete live checks: " + ", ".join(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="recount Mainnet transfers and read Testnet quotes")
    try:
        args = parser.parse_args()
        snapshot, orders = buyer_snapshot()
        reservations()
        if args.live:
            live(snapshot, orders)
    except (ValueError, KeyError, TypeError, OSError, httpx.HTTPError) as exc:
        sys.exit(f"Buyer check stopped: {exc}")
