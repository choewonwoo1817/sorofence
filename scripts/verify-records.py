"""Build or check a deterministic bundle of the published sources and receipts."""
import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "docs/verification-records.zip"
EXPECTED = "be22e767094b0b6bdd12fe1b203f5910d24d69672c8948e94646e7b6a8a06c73"
FILES = (
    "deploy/purchase-build.json", "deploy/current-onchain-proof.json", "deploy/current-webauthn-proof.json",
    "deploy/x402-capability-proof.json", "deploy/purchase-http.json", "deploy/purchase-cost.json",
    "deploy/order-delivery.json", "deploy/payment-identifier.json", "deploy/stellar-shop.json", "deploy/checkout.json",
    "docs/registry-source.zip", "docs/payment-source.zip", "docs/testnet-history.json.gz",
    "docs/x402-capability-xdr.json.gz", "docs/purchase-http-xdr.json.gz", "docs/purchase-cost-xdr.json.gz",
    "docs/order-delivery-xdr.json.gz", "docs/payment-identifier-xdr.json.gz", "docs/checkout-xdr.json.gz",
    "docs/browser-xdr.json.gz", "docs/account-calls.json.gz",
)


def bundle():
    inputs = json.loads((ROOT / "deploy/purchase-build.json").read_bytes())["source_inputs_sha256"]
    out = io.BytesIO()
    with zipfile.ZipFile(BUNDLE) as saved, zipfile.ZipFile(out, "w") as z:
        for name in sorted([*inputs, *FILES]):
            data = saved.read(name) if name in inputs else (ROOT / name).read_bytes()
            if name in inputs and hashlib.sha256(data).hexdigest() != inputs[name]:
                raise ValueError(f"Build input mismatch: {name}")
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            z.writestr(entry, data)
    return out.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", type=Path, help="Create a candidate at a new path for review")
    args = parser.parse_args()
    raw = bundle()
    digest = hashlib.sha256(raw).hexdigest()
    if args.write:
        with args.write.open("xb") as target:
            target.write(raw)
    elif digest != EXPECTED or raw != BUNDLE.read_bytes():
        raise SystemExit("Archive differs from the checkout or pinned digest")
    print(digest)
