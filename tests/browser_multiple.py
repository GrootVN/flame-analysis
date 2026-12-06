"""Opt-in real multi-check analysis and independent queue acceptance."""
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

output = Path(os.getenv('FLAME_TEST_OUTPUT', '.flame/acceptance'))
output.mkdir(parents=True, exist_ok=True)
base = os.getenv('FLAME_TEST_URL', 'http://127.0.0.1:3000').rstrip('/')
with sync_playwright() as p:
    options = {'headless':True}
    if os.getenv('CHROMIUM_PATH'): options['executable_path'] = os.environ['CHROMIUM_PATH']
    browser = p.chromium.launch(**options)
    page = browser.new_page(viewport={'width':1440,'height':1050})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(base)
    if os.getenv('FLAME_ACCESS_TOKEN'):
        page.locator('#access-token').fill(os.environ['FLAME_ACCESS_TOKEN'])
        page.get_by_role('button',name='Unlock workspace').click()
    expect(page.locator('#run')).to_be_enabled(timeout=30000)
    for checkbox in page.locator('[name=check]').all(): checkbox.uncheck()
    expect(page.locator('#run')).to_be_disabled()
    for checkbox in page.locator('#analysis-type [name=check]').all(): checkbox.check()
    page.locator('#language').select_option('python')
    page.locator('#repository').fill('GrootVN/flame-analysis')
    page.locator('#revision').fill('feat/repository-analysis')
    page.locator('#subdirectory').fill('tests/fixtures/scanners')
    page.get_by_role('tab',name='Advanced options').click()
    expect(page.locator('[name=tool]')).to_have_count(3)
    page.locator('#mode').select_option('custom')
    page.locator('[name=tool][value=trivy]').uncheck()
    expect(page.locator('#run')).to_be_disabled()
    page.locator('[name=tool][value=trivy]').check()
    page.get_by_role('button',name='Start analysis').click()
    expect(page.locator('#scan-view')).to_be_visible()
    first = page.url.split('#')[1]
    # Submit independently while the first scan is still running.
    page.get_by_role('button',name='New analysis').click()
    page.get_by_role('tab',name='Basic options').click()
    page.locator('#subdirectory').fill('tests/fixtures/scanners/python')
    page.get_by_role('button',name='Start analysis').click()
    expect(page.locator('#scan-view')).to_be_visible()
    second = page.url.split('#')[1]
    assert first != second
    page.goto(base+'/#'+first); page.reload()
    expect(page.locator('#scan-view')).to_be_visible()
    expect(page.locator('#scan-state')).to_have_text('completed',timeout=240000)
    expect(page.locator('#check-runs .tool-run')).to_have_count(3)
    assert page.locator('#check-runs').inner_text().count('completed') == 3
    expect(page.locator('.finding-button',has_text='B307')).to_be_visible()
    expect(page.locator('.finding-button',has_text='DS-0002')).to_be_visible()
    expect(page.locator('#coverage-notes')).to_contain_text('no Git history')
    expect(page.locator('#coverage-notes')).to_contain_text('built-image')
    with page.expect_download() as download: page.get_by_role('button',name='Export CSV').click()
    report = output/'combined-report.csv'; download.value.save_as(report)
    text = report.read_text()
    assert all(value in text for value in ('source,secrets,iac','check_outcomes','B307','DS-0002'))
    page.screenshot(path=str(output/'combined-results.png'),full_page=True)
    page.get_by_role('button',name='Repeat analysis').click()
    expect(page.locator('[name=check]:checked')).to_have_count(3)
    expect(page.locator('#language')).to_have_value('python')
    expect(page.locator('[name=tool]:checked')).to_have_count(3)
    page.set_viewport_size({'width':390,'height':844})
    assert page.evaluate('() => document.documentElement.scrollWidth <= innerWidth')
    page.screenshot(path=str(output/'combined-mobile.png'),full_page=True)
    page.goto(base+'/#'+second); page.reload()
    expect(page.locator('#scan-view')).to_be_visible()
    expect(page.locator('#scan-state')).to_have_text('partial',timeout=240000)
    expect(page.locator('#tool-runs')).to_contain_text('No supported input files found')
    expect(page.locator('.finding-button',has_text='B307')).to_be_visible()
    assert page.locator('#check-runs').inner_text().count('completed') == 2
    expect(page.locator('#check-runs')).to_contain_text('failed')
    assert not errors,errors
    print('PASS: combined checks, independent queued analyses, per-check outcomes, missing-input partial result, CSV, reload, repeat, mobile')
    browser.close()
