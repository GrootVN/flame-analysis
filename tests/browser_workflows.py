"""Opt-in complete snapshot-credential/deployment workflows with real scanners."""
import os
import re
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

output = Path(os.getenv('FLAME_TEST_OUTPUT', '.flame/acceptance'))
output.mkdir(parents=True, exist_ok=True)
with sync_playwright() as p:
    options = {'headless': True}
    if os.getenv('CHROMIUM_PATH'):
        options['executable_path'] = os.environ['CHROMIUM_PATH']
    browser = p.chromium.launch(**options)
    page = browser.new_page(viewport={'width':1440, 'height':1000})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(os.getenv('FLAME_TEST_URL', 'http://127.0.0.1:3000'))
    if os.getenv('FLAME_ACCESS_TOKEN'):
        page.locator('#access-token').fill(os.environ['FLAME_ACCESS_TOKEN'])
        page.get_by_role('button', name='Unlock workspace').click()
    expect(page.locator('#run')).to_be_enabled(timeout=30000)
    expect(page.locator('[name=check]')).to_have_count(5)
    for kind, tool, limitation in [('iac','trivy','built-image'), ('secrets','gitleaks','no Git history')]:
        page.get_by_role('button', name='New analysis').click()
        page.locator('#repository').fill('GrootVN/flame-analysis')
        page.locator('#revision').fill('feat/repository-analysis')
        page.locator('#subdirectory').fill('tests/fixtures/scanners/deployment')
        for checkbox in page.locator('[name=check]').all():
            checkbox.set_checked(checkbox.get_attribute('value') == kind)
        expect(page.locator('#language-field')).not_to_be_visible()
        page.get_by_role('tab', name='Advanced options').click()
        expect(page.locator('[name=tool]')).to_have_count(1)
        expect(page.locator('[name=tool]')).to_have_value(tool)
        page.get_by_role('button', name='Start analysis').click()
        expect(page.locator('#scan-view')).to_be_visible()
        expect(page.locator('#scan-state')).to_have_text('completed', timeout=150000)
        expect(page.locator('#coverage-notes')).to_contain_text(limitation)
        if kind == 'iac':
            expect(page.locator('.finding-button').first).to_be_visible()
            page.locator('.finding-button').first.click()
            # Missing-instruction checks apply to the whole file and have no line anchor.
            expect(page.locator('#source-link')).to_have_attribute('href', re.compile(r'/blob/[0-9a-f]{40}/tests/fixtures/scanners/deployment/Dockerfile(?:#L\d+)?$'))
            page.locator('#review-status').select_option('confirmed')
            page.get_by_role('button', name='Save review').click()
            expect(page.locator('#finding-dialog')).not_to_be_visible()
        else:
            expect(page.locator('#finding-count')).to_have_text('0')
        page.reload()
        expect(page.locator('#scan-view')).to_be_visible()
        expect(page.locator('#scan-state')).to_have_text('completed', timeout=150000)
        expect(page.locator('#coverage-notes')).to_contain_text(limitation)
        with page.expect_download() as download:
            page.get_by_role('button', name='Export CSV').click()
        report = output / f'{kind}-report.csv'
        download.value.save_as(report)
        assert limitation in report.read_text()
        page.screenshot(path=str(output / f'{kind}-results.png'), full_page=True)
        page.get_by_role('button', name='Repeat analysis').click()
        expect(page.locator(f'[name=check][value={kind}]')).to_be_checked()
        expect(page.locator('[name=check]:checked')).to_have_count(1)
        expect(page.locator('[name=tool]')).to_have_value(tool)
        print(f'PASS: {kind}, exclusive {tool}, scope, reload, CSV, repeat; exact source/review for IaC')
    # A directory with no deployment inputs must fail clearly, never appear clean.
    for checkbox in page.locator('[name=check]').all():
        checkbox.set_checked(checkbox.get_attribute('value') == 'iac')
    page.locator('#subdirectory').fill('tests/fixtures/scanners/python')
    page.get_by_role('button', name='Start analysis').click()
    expect(page.locator('#scan-view')).to_be_visible()
    expect(page.locator('#scan-state')).to_have_text('failed', timeout=90000)
    expect(page.locator('#warnings')).to_contain_text('No supported input files')
    assert not errors, errors
    browser.close()
