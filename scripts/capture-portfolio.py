"""Capture actual dashboard screenshots using the disposable PostgreSQL fixture."""
import json
import os
import subprocess
import secrets
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
output = Path(os.environ.get("SIF_SCREENSHOT_DIR", root / "docs" / "screenshots"))
output.mkdir(parents=True, exist_ok=True)
password = secrets.token_hex(24)
fixture = subprocess.Popen(["node", "scripts/browser-fixture.js", "--portfolio"], cwd=root,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                           env={**os.environ, "SIF_FIXTURE_PASSWORD": password})
try:
    settings = json.loads(fixture.stdout.readline())
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROME_BIN") or None)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.goto(settings["url"] + "/dashboard/")
        page.locator("#email").fill(settings["email"])
        page.locator("#password").fill(password)
        page.locator("#login-button").click()
        expect(page.locator("#active-sessions")).to_have_text("4")
        expect(page.locator("#open-alerts")).to_have_text("3")
        expect(page.locator("#recent-rows")).to_contain_text("demo-remote")
        page.screenshot(path=str(output / "overview.png"), full_page=True)
        page.locator('button.nav[data-panel="events"]').click()
        expect(page.locator("#detail-rows")).to_contain_text("demo-remote")
        page.screenshot(path=str(output / "events.png"), full_page=True)
        page.locator('button[data-panel="alerts"]').click()
        expect(page.locator("#detail-rows")).to_contain_text("demo-client")
        page.screenshot(path=str(output / "alerts.png"), full_page=True)
        page.locator('button[data-panel="overview"]').click()
        expect(page.locator("#open-alerts")).to_have_text("3")
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path=str(output / "mobile.png"), full_page=True)
        browser.close()
        print("Actual dashboard screenshots captured from synthetic API traffic.")
finally:
    fixture.stdin.close()
    if fixture.wait(timeout=20):
        raise RuntimeError("Portfolio fixture failed")
