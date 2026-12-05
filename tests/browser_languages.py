"""Opt-in browser acceptance for new languages using public repository fixtures."""
import os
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
    for language, tool, rule in [('python','bandit','B307'), ('shell','shellcheck','SC2086')]:
        page.get_by_role('button', name='New analysis').click()
        page.locator('#repository').fill('GrootVN/flame-analysis')
        page.locator('#revision').fill('feat/repository-analysis')
        page.locator('#subdirectory').fill('tests/fixtures/scanners/' + language)
        page.locator('#language').select_option(language)
        page.get_by_role('tab', name='Advanced options').click()
        expect(page.locator('[name=tool]')).to_have_count(1)
        expect(page.locator('[name=tool]')).to_have_value(tool)
        page.locator('#mode').select_option('custom')
        expect(page.locator('[name=tool]')).to_be_checked()
        page.get_by_role('button', name='Start analysis').click()
        expect(page.locator('#scan-view')).to_be_visible()
        expect(page.locator('#scan-state')).to_have_text('completed', timeout=90000)
        expect(page.locator('.finding-button', has_text=rule)).to_be_visible()
        expect(page.locator('#tool-filter option')).to_have_count(2)
        page.locator('.finding-button', has_text=rule).click()
        expect(page.locator('#source-link')).to_have_attribute('href', __import__('re').compile(r'https://github.com/GrootVN/flame-analysis/blob/[0-9a-f]{40}/'))
        page.locator('#review-status').select_option('confirmed')
        page.get_by_role('button', name='Save review').click()
        expect(page.locator('#finding-dialog')).not_to_be_visible()
        with page.expect_download() as download:
            page.get_by_role('button', name='Export CSV').click()
        download.value.save_as(output / f'{language}-report.csv')
        assert rule in (output / f'{language}-report.csv').read_text()
        page.screenshot(path=str(output / f'{language}-results.png'), full_page=True)
        page.get_by_role('button', name='Repeat analysis').click()
        expect(page.locator('#language')).to_have_value(language)
        expect(page.locator('[name=tool]')).to_have_value(tool)
        print(f'PASS: {language} repository scan, {tool}, {rule}, exact source link, review, CSV, repeat configuration')
    assert not errors, errors
    browser.close()
