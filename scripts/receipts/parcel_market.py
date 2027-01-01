"""Reproduce an exception file from Settled's CC BY 4.0 scout export and Base USDC events."""

import csv
import gzip
import io
import json
import re
import subprocess

from . import delivery, delivery_history, merchant, payment
from .shop import check

SIZE_PIN = "7e86140220eb98e635ba7fc4c38ac22e4f97b07466656efaa54d8eec8d082a75"
CIPHER = payment.ROOT / "scripts/parcel-crypto.mjs"
HEADER = ["purchase", "month", "base_tx", "recipient", "micro_usdc", "same_payee", "previous_unconfirmed"]


def recorded_sizes():
    raw = gzip.decompress((payment.ROOT / "docs/parcel-sizes.json.gz").read_bytes())
    check(merchant.digest(raw) == SIZE_PIN, "Response lengths changed")
    return json.loads(raw)


def extract(raw):
    reduced = delivery_history.reduce_feed(raw)
    check(reduced == delivery_history.load(), "History differs")
    stream = io.StringIO(raw.decode("utf-8-sig"), newline="")
    next(stream)
    rows = sorted(
        (
            r
            for r in csv.DictReader(stream)
            if r["network"] == "eip155:8453" and r["tx"] and "2026-10-01" <= r["checked_at"][:10] < "2026-12-02"
        ),
        key=lambda r: r["checked_at"],
    )
    exceptions, sizes = {}, []
    for index, (r, (_, _, _, ok)) in enumerate(zip(rows, reduced["rows"], strict=True), 1):
        if ok:
            size = r["bytes"] or re.fullmatch(r"delivered (\d+) bytes.*", r["note"])[1]
            sizes.append(int(size))
        else:
            exceptions[index] = (r["tx"].lower(), r["pay_to"].lower())
    return exceptions, sizes


def write_report(exceptions, debits):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(HEADER)
    last = {}
    for i, (month, route, amount, ok) in enumerate(delivery_history.load()["rows"], 1):
        if not ok:
            tx, advertised = exceptions[i]
            _, _, payee, paid = debits[tx]
            check(paid == amount, "Wrong transfer amount")
            writer.writerow([i, month, tx, payee, paid, int(advertised == payee), int(last.get(route) is False)])
        last[route] = ok
    return buf.getvalue().encode("ascii")


def verify_report(raw, *, source=None, live=False):
    """Every unconfirmed row must appear once, in source order. Unconfirmed does not mean lost."""
    records = csv.reader(io.StringIO(raw.decode("ascii")), strict=True)
    check(next(records, []) == HEADER, "Different report type")
    prior, transfers, recipients = {}, {}, set()
    gross = repeat = matching = 0
    for i, (month, route, amount, ok) in enumerate(delivery_history.load()["rows"], 1):
        if not ok:
            row = next(records, [])
            check(len(row) == len(HEADER), "Missing payment")
            idx, stamp, tx, payee, price, same, previous = row
            check(
                (idx, stamp, price, previous) == (str(i), month, str(amount), str(int(prior.get(route) is False)))
                and tx not in transfers
                and re.fullmatch("0x[0-9a-f]{64}", tx)
                and re.fullmatch("0x[0-9a-f]{40}", payee)
                and same in ("0", "1"),
                "Unexpected payment",
            )
            transfers[tx] = [payee, amount]
            recipients.add(payee)
            gross += amount
            repeat += int(previous)
            matching += int(same)
        prior[route] = ok
    check(next(records, None) is None, "Unexpected extra records")
    if live:
        actual = delivery.read_base(list(transfers))
        check({tx: values[2:] for tx, values in actual.items()} == transfers, "Base payments differ")
    if source:
        exceptions, sizes = extract(source.read_bytes())
        for index, (tx, _) in exceptions.items():
            check(tx in transfers, f"Missing debit at {index}")
        data = {tx: (None, None, *values) for tx, values in transfers.items()}
        check(write_report(exceptions, data) == raw, "Source differs")
    else:
        sizes = recorded_sizes()
    return dict(
        sizes=exercise_sizes(sizes),
        debits=len(transfers),
        recipients=len(recipients),
        micro_usdc=gross,
        previous_unconfirmed=repeat,
        same_payee=matching,
        live_debits=live,
    )


def exercise_sizes(sizes):
    check(sizes == recorded_sizes(), "Different purchase sizes")
    result = subprocess.run(
        ["node", CIPHER, "sizes"], input=json.dumps(sizes).encode(), capture_output=True, check=True, timeout=120
    )
    check(int(result.stdout) == len(sizes), "Incomplete size trial")
    return dict(
        synthetic_roundtrips=len(sizes), bytes=sum(sizes), fits_32=sum(n <= 32 for n in sizes), largest=max(sizes)
    )
