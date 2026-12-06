"""Opt-in real GitHub/Docker/browser acceptance check. Requires a running server."""
import os
from pathlib import Path
import re

from playwright.sync_api import expect, sync_playwright

output = Path(os.getenv("FLAME_TEST_OUTPUT", ".flame/acceptance"))
output.mkdir(parents=True, exist_ok=True)
with sync_playwright() as p:
    options = {"headless": True}
    if os.getenv("CHROMIUM_PATH"):
        options["executable_path"] = os.environ["CHROMIUM_PATH"]
    browser = p.chromium.launch(**options)
    page = browser.new_page(viewport={"width": 1440, "height": 1050})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(os.getenv("FLAME_TEST_URL", "http://127.0.0.1:3000"))
    if os.getenv("FLAME_ACCESS_TOKEN"):
        page.locator("#access-token").fill(os.environ["FLAME_ACCESS_TOKEN"])
        page.get_by_role("button", name="Unlock workspace").click()
    page.locator("#repository").fill("david-a-wheeler/flawfinder")
    page.get_by_role("button", name="Load revisions").click()
    expect(page.locator("#revision")).not_to_have_value("", timeout=30000)
    page.get_by_role("button", name="Start analysis").click()
    expect(page.locator("#scan-view")).to_be_visible()
    expect(page.locator("#scan-state")).to_have_text(re.compile("^(completed|partial|failed|cancelled)$"), timeout=120000)
    state = page.locator("#scan-state").text_content()
    print("OUTCOME", state, "FINDINGS", page.locator("#finding-count").inner_text())
    assert state == "completed", page.locator("#tool-runs").inner_text() + page.locator("#warnings").text_content()
    page.locator(".finding-button").first.click()
    page.locator("#review-status").select_option("confirmed")
    page.locator("#review-note").fill("Verified during end-to-end acceptance check.")
    page.get_by_role("button", name="Save review").click()
    expect(page.locator("#finding-dialog")).not_to_be_visible()
    page.reload()
    expect(page.locator("#scan-view")).to_be_visible()
    page.locator("#review-filter").select_option("confirmed")
    expect(page.locator("#page-info")).to_have_text("1–1 of 1")
    with page.expect_download() as download:
        page.get_by_role("button", name="Export CSV").click()
    download.value.save_as(output / "report.csv")
    assert "confirmed" in (output / "report.csv").read_text()
    page.locator("#review-filter").select_option("")
    expect(page.locator("#findings tr")).not_to_have_count(1)
    page.screenshot(path=str(output / "results-desktop.png"), full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    page.get_by_role("button", name="New analysis").click()
    page.screenshot(path=str(output / "interface-mobile.png"), full_page=True)
    assert page.evaluate("() => document.documentElement.scrollWidth <= innerWidth"), "Mobile horizontal overflow"
    assert not errors, errors
    print("PASS: revisions, real scanners, review, reload, filtering, CSV download, mobile layout; no JavaScript errors")
    browser.close()
