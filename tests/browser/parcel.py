"""Check the public file demo, including local downloads and failover from a bad receipt."""

import argparse
import hashlib
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

URL = (Path(__file__).resolve().parents[2] / "docs/parcel.html").as_uri()
HORIZON = "https://horizon-testnet.stellar.org/**"
DIGEST = "b1d76af1b1ced1875859b840166614508ff4b5ed41e228f9f33701597ce953a5"


def verify(browser, url, width, shots):
    page = browser.new_page(
        viewport={"width": width, "height": 900},
        offline=url.startswith("file:"),
        service_workers="block",
        extra_http_headers={"Cache-Control": "no-cache"},
    )
    page.goto(url)
    page.locator("#open").click(timeout=12000)
    expect(page.locator("#state")).to_have_text("Recovered")
    expect(page.locator("#total")).to_have_text("11.506812")
    expect(page.locator("#recipients")).to_have_text("180")
    if shots:
        page.screenshot(path=str(shots / f"parcel-{width}.png"), full_page=True)
    with page.expect_download() as download:
        page.locator("#save").click()
    assert hashlib.sha256(download.value.path().read_bytes()).hexdigest() == DIGEST
    for name, count in [("different", 20), ("repeat", 41), ("all", 291)]:
        page.locator(f"[data-filter={name}]").click()
        expect(page.locator("#range")).to_have_text(f"1–5 of {count}")
        page.locator("#next").click()
        expect(page.locator("#range")).to_have_text(f"6–10 of {count}")
        page.locator("#prev").click()
        assert page.evaluate("document.documentElement.scrollWidth") <= width
    page.close()
    print("Verified download and review", width, flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true")
    cli.add_argument("--shots", type=Path)
    cli.add_argument("--pages", action="store_true")
    args = cli.parse_args()
    if not __debug__:
        cli.error("Enable assertions")
    url = "https://choewonwoo1817.github.io/sorofence/parcel.html" if args.pages else URL
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        for width in (1280, 375, 320):
            verify(browser, url, width, args.shots)
        page = browser.new_page(service_workers="block", extra_http_headers={"Cache-Control": "no-cache"})
        page.goto(url)
        page.route(HORIZON, lambda route: route.abort())
        page.locator("#live").click()
        expect(page.locator("#state")).to_have_text("Offline")
        page.locator("#open").click()
        expect(page.locator("#state")).to_have_text("Recovered")
        page.unroute(HORIZON)
        page.route(
            HORIZON,
            lambda route: route.fulfill(json={"successful": False}, headers={"Access-Control-Allow-Origin": "*"}),
        )
        page.locator("#live").click()
        expect(page.locator("#state")).to_have_text("Mismatch")
        assert page.locator("#save").is_disabled() and page.locator("#open").is_disabled()
        assert page.locator("#records").is_hidden()
        if args.live:
            page.unroute(HORIZON)
            page.locator("#live").click()
            expect(page.locator("#status")).to_contain_text("Four live receipts matched", timeout=48000)
            assert page.locator("#save").is_enabled()
            print("Four Horizon records and mismatch recovery passed")
        browser.close()
