"""Local checks shared by the source launcher and deployment readiness probe."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path


class _EntryPage(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.root = False
        self.scripts: list[str] = []
        self.styles: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "div" and attributes.get("id") == "root":
            self.root = True
        if tag == "script" and attributes.get("type") == "module":
            self.scripts.append(attributes.get("src") or "")
        if tag == "link" and attributes.get("rel") == "stylesheet":
            self.styles.append(attributes.get("href") or "")


def ui_ready(dist: Path) -> bool:
    """Check Vite's entry page and the nonempty JS and CSS it references."""
    page = _EntryPage()
    try:
        page.feed((dist / "index.html").read_text(encoding="utf-8"))
        page.close()
        if not page.root or not page.scripts or not page.styles:
            return False
        for url in page.scripts + page.styles:
            name = url.removeprefix("/assets/")
            if name == url or "/" in name or "\\" in name:
                return False
            asset = dist / "assets" / name
            if not asset.is_file() or not asset.stat().st_size:
                return False
    except (OSError, UnicodeError):
        return False
    return True
