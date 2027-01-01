"""Headless Chrome check of local CSV analysis, offline recovery and optional live reads."""

import argparse
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
URL = (ROOT / "docs/delivery.html").as_uri()
HORIZON = "https://horizon-testnet.stellar.org/**"


def check(browser, width, shots):
    page = browser.new_page(viewport={"width": width, "height": 880}, offline=True, service_workers="block")
    requests = []
    page.on("request", lambda r: requests.append(r.url) if r.url.startswith("http") else None)
    page.goto(URL)
    page.wait_for_selector("#answer", timeout=5500)
    assert page.locator("#raw").inner_text() == "2026-11|40|30|823350"
    if shots:
        page.screenshot(path=str(shots / f"desk-{width}.png"), full_page=True)
    with page.expect_download() as item:
        page.locator("#save").click()
    assert item.value.path().read_bytes() == b"2026-11|40|30|823350"
    page.locator("#silent").click()
    assert page.locator("#answer").is_hidden() and page.locator("#fee").inner_text() == "0"
    page.locator("#paid").click()
    assert page.locator("#answer").is_visible()
    page.locator("#sample").click()
    assert "1 delivered" in page.locator("#feedback").inner_text()
    page.locator("#file").set_input_files(str(ROOT / "docs/route-sample.csv"))
    expect(page.locator("#queue")).to_contain_text("report")
    assert "3000 micro-USDC" in page.locator("#feedback").inner_text()
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    bad = (ROOT / "docs/route-sample.csv").read_bytes().replace(b",report,d,", b",report,c,")
    page.locator("#file").set_input_files({"name": "bad.csv", "mimeType": "text/csv", "buffer": bad})
    expect(page.locator("#feedback")).to_contain_text("unique")
    assert page.locator("#queue").inner_text() == "" and not requests
    page.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--live", action="store_true")
    cli.add_argument("--shots", type=Path)
    args = cli.parse_args()
    if not __debug__:
        cli.error("Enable Python assertions")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)
        for width in [1280, 375, 320]:
            check(browser, width, args.shots)
            print(width, "offline OK", flush=True)
        page = browser.new_page()
        page.goto(URL)
        page.route(
            HORIZON,
            lambda route: route.fulfill(json={"successful": False}, headers={"Access-Control-Allow-Origin": "*"}),
        )
        page.locator("#live").click()
        page.wait_for_selector("#live:enabled")
        assert page.locator("#save").is_disabled() and page.locator("#answer").is_hidden()
        if args.live:
            page.unroute(HORIZON)
            page.locator("#live").click()
            page.wait_for_selector("#live:enabled", timeout=70000)
            assert page.locator("#state").inner_text() == "Verified"
            print("5 live Horizon records matched")
        browser.close()
