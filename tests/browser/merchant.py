"""Optional Chrome check of the bundled order desk. No seller requests or payments."""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
DESK = (ROOT / "docs/merchant.html").as_uri()
HORIZON = "https://horizon-testnet.stellar.org/**"


def offline(browser, files, width, locale):
    context = browser.new_context(
        viewport={"width": width, "height": 940}, locale=locale, offline=True, service_workers="block"
    )
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(DESK)
    page.wait_for_selector("#desk")
    assert page.locator("#matched a").count() == 6
    assert page.locator("#matched a").all_text_contents() == ["11,730"] * 3 + ["100"] * 3
    for i, name in enumerate(("es.json", "fr.json", "de.json", "tr-example.json")):
        with page.expect_download() as download:
            (page.locator("#replies button").nth(i) if i < 3 else page.locator("#example")).click()
        item = download.value
        assert item.suggested_filename == name
        actual, expected = item.path().read_bytes(), (files.parent / "relay" / name).read_bytes()
        if i == 3:
            assert json.loads(actual) == json.loads(expected)
        else:
            assert actual == expected
    for index, name in enumerate(("seoul.json", "busan.json", "translation-request.json")):
        page.locator(".row").nth(index).click()
        assert page.evaluate("document.documentElement.scrollWidth") <= width
        with page.expect_download() as download:
            page.locator("#download").click()
        item = download.value
        assert item.suggested_filename == name
        actual, expected = item.path().read_bytes(), (files / name).read_bytes()
        if index == 2:
            assert json.loads(actual) == json.loads(expected)
        else:
            assert actual == expected
    assert not errors, errors
    context.close()


def recheck(browser, live):
    page = browser.new_page(locale="en-US")
    page.goto(DESK)
    button = page.locator("#live")
    save = page.locator("#download")
    page.route(
        HORIZON, lambda route: route.fulfill(json={"successful": False}, headers={"Access-Control-Allow-Origin": "*"})
    )
    button.click()
    page.wait_for_selector("#live:enabled")
    assert "mismatch" in page.locator("#progress").inner_text() and save.is_disabled()
    page.unroute(HORIZON)
    page.route(HORIZON, lambda route: route.abort())
    button.click()
    page.wait_for_selector("#live:enabled")
    page.locator(".row").last.click()
    page.locator("#language").click()
    assert save.is_disabled()
    assert page.locator("#example").is_disabled()
    assert page.locator("#replies button:disabled").count() == 3
    if live:
        page.unroute(HORIZON)
        page.locator("#language").click()
        button.click()
        page.wait_for_selector("#live:enabled", timeout=201000)
        assert "All 16" in page.locator("#progress").inner_text() and save.is_enabled()
    page.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Finish with a read-only Stellar Testnet comparison")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with Python assertions enabled")
    with TemporaryDirectory() as folder, sync_playwright() as pw:
        files = Path(folder) / "orders"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/verify-translation.py"), "--export", str(Path(folder) / "relay")],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/merchant-desk.py"), "--export", str(files)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        browser = pw.chromium.launch(channel="chrome", headless=True)
        for width, locale in ((1366, "en-US"), (375, "ko-KR"), (320, "ko-KR")):
            offline(browser, files, width, locale)
        recheck(browser, args.live)
        browser.close()
        print("Three layouts, order downloads and mismatch handling passed.", "Horizon matched." if args.live else "")
