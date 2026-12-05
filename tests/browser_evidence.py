"""Isolated acceptance for saved evidence and reviewer history, with no network scans."""
import json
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from flame.app import create_app
from flame.findings import consolidate

with tempfile.TemporaryDirectory() as directory, patch('flame.runner.image_id', return_value=None):
    app=create_app(directory,start_worker=False,access_token='evidence-test')
    store=app.state.store
    doc=store.create(dict(repository='owner/repo',revision='a'*40,subdirectory='',language='cpp',mode='default',groupBy='file',analysisTypes=['source'],toolIds=['cppcheck']),'test')
    findings=consolidate([dict(tool='cppcheck',rule='example',path='app.c',line=1,message='example warning',severity='error',category=None,original='scanner evidence')])
    store.update(doc['id'],lambda d:d.update(state='completed',commit='a'*40,findings=findings,scannerVersions='Cppcheck test',scannerImage='sha256:example'))
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        server=uvicorn.Server(uvicorn.Config(app,log_level='error'))
        thread=threading.Thread(target=server.run,kwargs={'sockets':[listener]},daemon=True)
        thread.start()
        try:
            deadline=time.monotonic()+10
            while not server.started and time.monotonic()<deadline: time.sleep(.05)
            assert server.started
            with sync_playwright() as p:
                options={'headless':True}
                if os.getenv('CHROMIUM_PATH'): options['executable_path']=os.environ['CHROMIUM_PATH']
                browser=p.chromium.launch(**options)
                page=browser.new_page(); errors=[]
                page.on('pageerror',lambda e:errors.append(str(e)))
                page.goto(f'http://127.0.0.1:{listener.getsockname()[1]}/#{doc["id"]}')
                page.locator('#access-token').fill('evidence-test')
                page.get_by_role('button',name='Unlock workspace').click()
                expect(page.locator('#scan-state')).to_have_text('completed')
                with page.expect_download() as download:
                    page.locator('#export-json').click()
                first=json.loads(Path(download.value.path()).read_text())
                self_review=first['scan']['findings'][0]['review']['status']
                assert self_review=='unreviewed'
                expect(page.locator('#saved-reports button')).to_have_count(1)
                page.locator('.finding-button').click()
                expect(page.locator('#review-history')).to_contain_text('No edits recorded')
                page.locator('#review-status').select_option('confirmed')
                page.locator('#review-note').fill('Reviewed with source')
                page.locator('#save-review').click()
                expect(page.locator('#finding-dialog')).not_to_be_visible()
                page.locator('.finding-button').click()
                expect(page.locator('#review-history')).to_contain_text('unreviewed → confirmed')
                expect(page.locator('#review-history')).to_contain_text('Reviewed with source')
                page.locator('#close-detail').click()
                with page.expect_download() as download:
                    page.locator('#saved-reports button').first.click()
                assert json.loads(Path(download.value.path()).read_text())==first
                with page.expect_download(): page.locator('#export-csv').click()
                expect(page.locator('#saved-reports button')).to_have_count(2)
                page.reload()
                expect(page.locator('#saved-reports button')).to_have_count(2)
                page.set_viewport_size({'width':390,'height':844})
                assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), 'mobile overflow'
                assert not errors,errors
                browser.close()
            print('PASS: immutable export, saved report reload, review history, mobile, no JavaScript errors')
        finally:
            server.should_exit=True; thread.join(timeout=10)
