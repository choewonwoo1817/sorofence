"""Chronological review of the Settled scout feed. No merchant requests or payment calls."""

import csv
import gzip
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal

from .merchant import digest
from .payment import ROOT
from .shop import check

FILE = ROOT / "docs/delivery-history.json.gz"
PIN = "12140acc6b3865bc2422ef0319c7e2b13db13053de9c6a531196b46e38c0ecc9"
SOURCE = "Settled (settled.tools), scout purchases, 2027-01-01"
FEED = "https://settled.tools/data/scout-purchases.csv"
LICENSE = "https://creativecommons.org/licenses/by/4.0/"


def reduce_feed(raw):
    stream = io.StringIO(raw.decode("utf-8-sig"), newline="")
    check(stream.readline().startswith("# Settled scout purchases"), "Unexpected export")
    seen = set()
    sample = []
    for item in csv.DictReader(stream, strict=True):
        time = datetime.fromisoformat(item["checked_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
        if item["network"] != "eip155:8453" or not "2026-10-01" <= time.date().isoformat() < "2026-12-02":
            continue
        price = Decimal(item["paid_usd"]) * 1_000_000
        if price == 0 and not item["tx"]:
            continue
        check(price.is_finite() and price == int(price) and 0 < price <= 10**12, "Invalid payment price")
        tx = item["tx"].lower()
        check(tx not in seen and re.fullmatch("0x[0-9a-f]{64}", tx), "Invalid or duplicate payment")
        seen.add(tx)
        check(item["delivered"] in ("true", "false"), "Missing receipt status")
        route = (item["url"], item["method"], item["pay_to"])
        check(all(route), "Missing route")
        sample.append((time, route, int(price), item["delivered"] == "true"))
    sample.sort()
    ids = {}
    rows = []
    last = None
    for time, route, price, ok in sample:
        check(last is None or time > last, "Ambiguous decision order")
        last = time
        rows.append([time.date().isoformat()[:7], ids.setdefault(route, len(ids)), price, ok])
    return dict(source=SOURCE, url=FEED, license=LICENSE, rows=rows)


def load():
    data = gzip.decompress(FILE.read_bytes())
    check(digest(data) == PIN, "Unexpected purchase history")
    return json.loads(data)


def review(rows):
    """Score before observing the next outcome. A review is not a denial or a saving."""
    prior = {}
    months = {}
    for month, route, price, ok in rows:
        stats = months.setdefault(month, Counter())
        stats["orders"] += 1
        stats["gross"] += price
        if not ok:
            stats["unconfirmed"] += 1
            stats["unconfirmed_amount"] += price
        if route in prior:
            stats["returning"] += 1
            if not ok:
                stats["repeat_unconfirmed"] += 1
        if prior.get(route) is False:
            stats["reviews"] += 1
            if ok:
                stats["good_reviewed"] += 1
                stats["good_amount"] += price
            else:
                stats["flagged"] += 1
                stats["flagged_amount"] += price
        prior[route] = ok
    total = Counter()
    for part in months.values():
        total.update(part)
    return dict(months=months, total=total, routes=len(prior))


def report_bytes(month):
    stats = review(load()["rows"])["months"][month]
    return f"{month}|{stats['reviews']}|{stats['flagged']}|{stats['flagged_amount']}".encode("ascii")
