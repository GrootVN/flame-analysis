"""Isolated UI acceptance for grouped capabilities; no live scans or screenshots."""
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright
import uvicorn

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from flame import runner
from flame.app import create_app
from flame.workflows import coverage_for


with tempfile.TemporaryDirectory() as directory,patch('flame.runner.image_id',return_value='image'),patch('flame.runner.available_tools',return_value=set(runner.TOOLS)):
    app=create_app(directory,start_worker=False,access_token='capability-test')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        server=uvicorn.Server(uvicorn.Config(app,log_level='error'))
        thread=threading.Thread(target=server.run,kwargs={'sockets':[listener]},daemon=True);thread.start()
        try:
            deadline=time.monotonic()+10
            while not server.started and thread.is_alive() and time.monotonic()<deadline:time.sleep(0.05)
            assert server.started
            with sync_playwright() as p:
                options={'headless':True}
                if os.getenv('CHROMIUM_PATH'):options['executable_path']=os.environ['CHROMIUM_PATH']
                browser=p.chromium.launch(**options);page=browser.new_page(viewport={'width':1440,'height':1000})
                errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(f'http://127.0.0.1:{listener.getsockname()[1]}')
                page.locator('#access-token').fill('capability-test');page.get_by_role('button',name='Unlock workspace').click()
                expect(page.locator('#run')).to_be_enabled(timeout=10000)
                expect(page.locator('[data-input-type]')).to_have_count(3)
                expect(page.locator('#analysis-type [name=check]')).to_have_count(3)
                expect(page.locator('[name=check][value=dependencies]')).not_to_be_visible()
                page.locator('[data-input-type=runtime]').click()
                expect(page.locator('#repository-options')).not_to_be_visible()
                expect(page.locator('#integration-gaps')).to_contain_text('authorized test deployment')
                expect(page.locator('#run')).to_be_disabled()
                expect(page.locator('#advanced-tab')).to_be_disabled()
                page.locator('[data-input-type=artifact]').click()
                expect(page.locator('#integration-gaps')).to_contain_text('harness')
                expect(page.locator('#integration-gaps')).to_contain_text('provenance')
                page.locator('[data-input-type=repository]').click()
                page.locator('#additional-checks summary').click()
                page.locator('[name=check][value=semantic]').check()
                expect(page.locator('#language')).to_have_value('python')
                expect(page.locator('#language option[value=cpp]')).to_be_disabled()
                page.locator('[name=check][value=dependencies]').check()
                expect(page.locator('#run')).to_be_disabled()
                page.get_by_role('button',name='Manage database').click()
                expect(page.locator('#database-settings')).to_have_attribute('open','')
                with patch.object(app.state.advisories,'refresh',return_value={'ready':False,'status':'missing','updating':True}):
                    page.locator('#refresh-database').click()
                    expect(page.locator('#refresh-database')).to_be_disabled()
                with patch.object(app.state.advisories,'status',return_value={'ready':True,'status':'ready','updating':False}):
                    expect(page.locator('#advisory-status')).to_have_text('ready',timeout=10000)
                    expect(page.locator('#run')).to_be_enabled()
                page.get_by_role('tab',name='Basic options').click()
                page.set_viewport_size({'width':390,'height':844})
                assert page.evaluate('() => document.documentElement.scrollWidth <= innerWidth')
                assert not app.state.store.list()
                fixture=app.state.store.create({'repository':'example/scope-fixture','revision':'main','subdirectory':'',
                    'analysisTypes':['source','secrets'],'toolIds':['bandit','gitleaks'],'language':'python',
                    'groupBy':'file','mode':'default','coverage':coverage_for(['source','secrets'])},'scope-fixture')
                app.state.store.update(fixture['id'],lambda doc:doc.update(state='completed'))
                page.goto(f'http://127.0.0.1:{listener.getsockname()[1]}/#{fixture["id"]}');page.reload()
                expect(page.locator('#coverage-notes details')).to_have_count(2)
                expect(page.locator('#coverage-notes details').first).to_have_js_property('open',False)
                page.locator('#coverage-notes summary').first.click()
                expect(page.locator('#coverage-notes details').first).to_have_js_property('open',True)
                assert page.evaluate('() => document.documentElement.scrollWidth <= innerWidth')
                assert not errors,errors
                browser.close()
            print('PASS: three input groups, progressive checks, language gating, DB prerequisites/update, mobile; no live scans saved')
        finally:
            server.should_exit=True;thread.join(timeout=10)
