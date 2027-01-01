"""Render the recorded trials and local SDK panels without a network connection.

With an existing Chrome installation, run in a fresh Python environment:
python -m pip install -r console/video-tools.txt
python scripts/build-judge-video.py --chrome --out preview.mp4
Omit --chrome to use an already installed Playwright Chromium browser.
"""

from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

import imageio_ffmpeg
from fastapi.testclient import TestClient
from playwright.sync_api import Page, Route, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/assets/sorofence.mp4"
ORIGIN = "http://testserver"
FPS = 30


def capture(page: Page, client: TestClient) -> list[bytes]:
    def local_only(route: Route) -> None:
        request = route.request
        path = urlsplit(request.url).path
        if request.method != "GET" or not request.url.startswith(ORIGIN + "/"):
            route.abort()
        elif path == "/api/live/status":
            route.fulfill(json={"ok": False, "error": "Offline recording"})
        elif path in {"/", "/favicon.svg", "/api/state", "/api/x402/catalog"} or path.startswith("/assets/"):
            response = client.get(path)
            route.fulfill(status=response.status_code, body=response.content,
                          content_type=response.headers["content-type"])
        else:
            route.abort()

    page.route("**/*", local_only)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(ORIGIN)
    timeline = page.locator("section.panel:has(.quorum-steps)")
    timeline.get_by_text("A repeats · still 1", exact=True).wait_for()
    page.evaluate("document.fonts.ready")

    def record_trial(key: str) -> bytes:
        trial = client.get("/api/state").json()[key]
        links = timeline.locator("a").evaluate_all("items => items.map(item => item.href)")
        explorer = "https://stellar.expert/explorer/testnet/"
        expected = [explorer + "tx/" + s["tx_hash"] for s in trial["steps"]]
        expected.append(explorer + "contract/" + trial["registry_id"])
        if links != expected:
            raise RuntimeError(f"Unexpected receipt links for {key}")
        return timeline.screenshot(animations="disabled")

    votes = record_trial("quorum_timeline")
    page.get_by_role("tab", name="Recovery").click()
    timeline.get_by_text("D approves payment", exact=True).wait_for()
    recovery = record_trial("recovery_timeline")
    budget = page.locator(".budget-example")
    budget.get_by_role("button", name="Max today").click()

    def record_budget(amount: str, before_midnight: bool) -> bytes:
        decisions = budget.locator(".budget-quote").evaluate_all(
            "items => items.map(item => item.classList.contains('ok'))"
        )
        if budget.locator("input.input").input_value() != amount or decisions != [before_midnight, True]:
            raise RuntimeError(f"Unexpected SDK decision for {amount}")
        return budget.screenshot(animations="disabled")

    exact = record_budget("1.5", True)
    budget.get_by_role("button", name="Max + 1 stroop").click()
    above = record_budget("1.5000001", False)
    budget.get_by_role("slider").press("ArrowRight")
    budget.get_by_text("Daily limit · 10.5 XLM").wait_for()
    raised = record_budget("1.5000001", True)
    if errors:
        raise RuntimeError(str(errors))
    return [votes, recovery, exact, above, raised]


def slides(page: Page, panels: list[bytes], folder: Path) -> list[tuple[Path, int]]:
    story = [
        ("Stellar Testnet   /   Recorded transactions", "Who can stop an AI payment?",
         "A reports twice and gets one vote. B confirms. Vault C denies the payment.", 10),
        ("Stellar Testnet   /   Separate registry", "How does payment resume?",
         "Here one report is enough. After the registry clears it, D approves a payment.", 10),
        ("Local SDK   /   Daily limit of 10 XLM", "Spend the last 1.5 XLM",
         "The agent has spent 8.5 XLM today. A 1.5 XLM payment fits on either side of midnight.", 8),
        ("Local SDK   /   Daily limit of 10 XLM", "Add one stroop",
         "1.5000001 XLM exceeds today’s remaining limit. At midnight UTC the daily allowance resets.", 9),
        ("Local SDK   /   Daily limit of 10.5 XLM", "Raise the daily limit by 0.5 XLM",
         "The same request now passes at both times. These previews move no funds.", 8),
        ("Run the console locally", "Try your own spending limit",
         "Open Overview to inspect the two registries and compare payments across midnight.", 7),
    ]
    output = []
    for i, ((label, title, explanation, seconds), panel) in enumerate(zip(story, [*panels, None], strict=True)):
        content = ('<img src="data:image/png;base64,' + base64.b64encode(panel).decode() + '">' if panel
                   else '<code>python scripts/run-demo.py</code>')
        page.set_content(f"""<!doctype html><meta charset="utf-8"><style>
        body {{margin:0; background:#0c1119; color:#f5f8ff; font-family:Arial,sans-serif; padding:38px 52px}}
        header, footer {{display:flex; align-items:center; justify-content:space-between}}
        header {{font-size:21px; font-weight:700}} header span {{color:#90a5c4; font-size:16px}}
        b {{color:#59e8be}} h1 {{font-size:49px; letter-spacing:-1.6px; margin:34px 0 10px}}
        p {{font-size:23px; line-height:1.35; color:#c2cfe0; margin:0}}
        main {{height:402px; display:grid; place-items:center}}
        img {{width:1176px; max-height:380px; object-fit:contain}}
        code {{font-size:48px; padding:36px; background:#182339; color:#7bf8cf; border-radius:16px}}
        footer {{position:absolute; bottom:34px; width:1176px; font-size:17px; color:#a1b3cd}}
        i {{width:75px; height:5px; margin-left:6px; display:inline-block; background:#29384c}}
        i:nth-child(-n+{i+1}) {{background:#59e8be}}
        </style><header><div><b>◆</b> SoroFence</div><span>STELLAR HACKS &nbsp; / &nbsp; FULL ORBIT</span></header>
        <h1>{escape(title)}</h1><p>{escape(explanation)}</p><main>{content}</main>
        <footer>{escape(label)}<div>{'<i></i>' * len(story)}</div></footer>""")
        page.evaluate("Promise.all(Array.from(document.images, img => img.decode()))")
        if page.evaluate("document.querySelector('main').getBoundingClientRect().bottom > 655"):
            raise RuntimeError(f"Caption overflow in scene {i+1}")
        frame = folder / f"{i}.png"
        page.screenshot(path=frame)
        output.append((frame, seconds))
    return output


def encode(frames: list[tuple[Path, int]], out: Path) -> None:
    # The concat demuxer needs a final duplicate to honor the last duration.
    manifest = frames[0][0].parent / "frames.txt"
    manifest.write_text("".join(f"file {path.name}\nduration {seconds}\n" for path, seconds in frames)
                        + f"file {frames[-1][0].name}\n", encoding="ascii")
    count = FPS * sum(seconds for _, seconds in frames)
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    temp = manifest.parent / "video.mp4"
    subprocess.run([ffmpeg, "-v", "error", "-f", "concat", "-i", str(manifest), "-vf", f"fps={FPS}",
                    "-frames:v", str(count), "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p", "-crf", "16",
                    "-movflags", "+faststart", str(temp)], check=True)
    temp.replace(out)
    print(f"{out} ({count} frames at {FPS} fps)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
        folder = Path(tmp).resolve()
        os.environ["ORBITGUARD_DB_PATH"] = ":memory:"
        sys.path.insert(0, str(ROOT))
        from console.app import app

        with TestClient(app) as client, sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome" if args.chrome else None)
            panels = capture(browser.new_page(viewport={"width": 1440, "height": 900},
                                              device_scale_factor=2, locale="en-US"), client)
            frames = slides(browser.new_page(viewport={"width": 1280, "height": 720}), panels, folder)
            browser.close()
        encode(frames, args.out.resolve())


if __name__ == "__main__":
    main()
