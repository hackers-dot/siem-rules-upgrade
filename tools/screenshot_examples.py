"""Take the README screenshots of the example reports (docs/img/examples/*.png).

Dev-only: not part of the installed package. Needs Playwright in your venv (see CONTRIBUTING.md,
"Updating screenshots"). First create the reports with the commands in examples/<name>/README.md.

    python tools/screenshot_examples.py

The reports are offline files; every request that is not a local file is blocked, so nothing is
loaded from or sent to the internet. Fixed viewport and light colours keep the images stable.
"""

import sys
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "out" / "examples"
IMAGES = ROOT / "docs" / "img" / "examples"
VIEWPORT = {"width": 1280, "height": 900}


def block_network(page: Page) -> None:
    """Abort every request that is not a local file:// URL."""
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith("file:")
               else route.abort())


def summary_and_work_estimate(page: Page, out: Path) -> None:
    """From the "Summary" heading to the end of the "Work estimate" table."""
    top = page.locator("h2", has_text="Summary").first.bounding_box()
    table = page.locator("h2:text-is('Work estimate') ~ table").first.bounding_box()
    body = page.locator("body").bounding_box()
    page.screenshot(path=out, full_page=True, clip={
        "x": body["x"], "y": top["y"] - 8, "width": body["width"],
        "height": table["y"] + table["height"] - top["y"] + 16})


def rule_section(rule_id: int, open_parts: tuple[str, ...] = ()):
    """A shot function for one rule's section, with the <details> whose summary starts with
    one of open_parts opened first."""
    def shot(page: Page, out: Path) -> None:
        section = page.locator(f"#rule-{rule_id}")
        section.evaluate("""(s, parts) => s.querySelectorAll('details').forEach(d => {
            if (parts.some(p => d.querySelector('summary').textContent.startsWith(p))) d.open = true;
        })""", list(open_parts))
        section.screenshot(path=out)
    return shot


SHOTS = {
    "sysmon": summary_and_work_estimate,
    "json-app": rule_section(110102, ("Wazuh 5 YAML", "Notes")),
    "o365": rule_section(110203),
}


def main() -> int:
    """Take every screenshot; return 1 if a report is missing."""
    missing = [n for n in SHOTS if not (REPORTS / n / "report.html").is_file()]
    if missing:
        print(f"Missing reports for {', '.join(missing)}: run the commands in examples/<name>/README.md first.")
        return 1
    IMAGES.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport=VIEWPORT, color_scheme="light", device_scale_factor=1)
        for name, shot in SHOTS.items():
            page = context.new_page()
            block_network(page)
            page.goto((REPORTS / name / "report.html").as_uri())
            out = IMAGES / f"{name}.png"
            shot(page, out)
            print(f"{out.relative_to(ROOT)}  {out.stat().st_size} bytes")
            page.close()
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
