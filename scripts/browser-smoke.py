"""Opt-in local Chromium UI smoke test (requires Python Playwright and *_test DB)."""
import json
import os
import subprocess
import secrets
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
password = secrets.token_hex(24)
fixture = subprocess.Popen(["node", "scripts/browser-fixture.js"], cwd=root, stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, text=True,
                           env={**os.environ, "SIF_FIXTURE_PASSWORD": password})
try:
    settings = json.loads(fixture.stdout.readline())
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROME_BIN") or None)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(settings["url"] + "/dashboard/")
        page.locator("#email").fill(settings["email"])
        page.locator("#password").fill(password)
        page.locator("#login-button").click()
        expect(page.locator("#active-sessions")).to_have_text("2")
        expect(page.locator("#open-alerts")).to_have_text("1")
        page.locator('button[data-panel="alerts"]').click()
        page.get_by_role("button", name="Acknowledge").click()
        page.locator("#confirm-action").click()
        expect(page.locator("#detail-rows")).to_contain_text("acknowledged")
        page.locator('button[data-panel="sessions"]').click()
        page.get_by_label("Filter status").select_option("active")
        row = page.locator("#detail-rows tr").filter(has_text="target")
        row.get_by_role("button", name="Terminate").click()
        page.locator("#confirm-action").click()
        expect(row).to_have_count(0)
        page.locator('button[data-panel="actions"]').click()
        expect(page.locator("#detail-rows")).to_contain_text("Session terminated", ignore_case=True)
        expect(page.locator("#detail-rows")).to_contain_text("Alert acknowledged", ignore_case=True)
        page.locator('button[data-panel="overview"]').click()
        expect(page.locator("#active-sessions")).to_have_text("1")
        if os.getenv("SIF_SCREENSHOT_DIR"):
            output = Path(os.environ["SIF_SCREENSHOT_DIR"])
            output.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(output / "sif-desktop.png"), full_page=True)
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "Mobile horizontal overflow"
        if os.getenv("SIF_SCREENSHOT_DIR"):
            page.screenshot(path=str(output / "sif-mobile.png"), full_page=True)
        assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
        page.locator("#logout").click()
        expect(page.locator("#login")).to_be_visible()
        assert not errors, errors
        browser.close()
        print("Chromium smoke test passed: login, overview, filters, alert acknowledgement, termination, audit, mobile layout, memory-only token, logout.")
finally:
    fixture.stdin.close()
    if fixture.wait(timeout=20):
        raise RuntimeError("Browser fixture failed")
