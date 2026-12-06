"""Isolated sidebar acceptance; creates no scans or screenshots in the live workspace."""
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


with tempfile.TemporaryDirectory() as directory, patch('flame.runner.image_id', return_value=None):
    app = create_app(directory, start_worker=False, access_token='history-test')
    store = app.state.store
    def add(key, repo, state):
        doc = store.create({'repository':repo,'revision':'main','subdirectory':'','language':None,
                            'analysisType':'secrets','analysisTypes':['secrets'],'toolIds':['gitleaks'],
                            'mode':'default','groupBy':'file'},key)
        return store.update(doc['id'],lambda saved:saved.update(state=state))
    add('old','owner/repo','completed')
    latest = add('latest','owner/repo','partial')
    add('other','owner/other','completed')
    running = add('running','owner/repo','queued')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        server = uvicorn.Server(uvicorn.Config(app,log_level='error'))
        thread = threading.Thread(target=server.run,kwargs={'sockets':[listener]},daemon=True)
        thread.start()
        try:
            deadline = time.monotonic()+10
            while not server.started and thread.is_alive() and time.monotonic()<deadline:
                time.sleep(0.05)
            assert server.started
            with sync_playwright() as p:
                options = {'headless':True}
                if os.getenv('CHROMIUM_PATH'): options['executable_path']=os.environ['CHROMIUM_PATH']
                browser = p.chromium.launch(**options)
                page = browser.new_page()
                errors=[]
                page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(f'http://127.0.0.1:{listener.getsockname()[1]}')
                page.locator('#access-token').fill('history-test')
                page.get_by_role('button',name='Unlock workspace').click()
                expect(page.locator('#history button')).to_have_count(2)
                expect(page.locator('#history button',has_text='owner/repo')).to_have_count(1)
                expect(page.locator('#history')).not_to_contain_text('queued')
                expect(page.locator('#activity button')).to_have_count(1)
                expect(page.locator('#activity')).to_contain_text('queued')
                store.update(running['id'],lambda doc:doc.update(state='running'))
                expect(page.locator('#activity')).to_contain_text('running',timeout=10000)
                expect(page.locator('#history button')).to_have_count(2)
                # Completion while the New analysis screen is open refreshes the final history.
                store.update(running['id'],lambda doc:doc.update(state='completed'))
                expect(page.locator('#activity')).not_to_be_visible(timeout=10000)
                result=page.locator('#history button',has_text='owner/repo')
                expect(result).to_have_count(1)
                expect(result).to_contain_text('completed',timeout=10000)
                expect(result).to_have_attribute('data-scan-id',running['id'])
                # Another job finishing must update history even while viewing a queued job.
                following=add('following','owner/repo','running')
                queued=add('viewed-queue','owner/other','queued')
                page.reload()
                expect(page.locator('#activity button')).to_have_count(2)
                page.locator('#activity button',has_text='owner/other').click()
                expect(page.locator('#scan-state')).to_have_text('queued')
                store.update(following['id'],lambda doc:doc.update(state='completed'))
                expect(result).to_have_attribute('data-scan-id',following['id'],timeout=10000)
                expect(page.locator('#scan-state')).to_have_text('queued')
                store.update(queued['id'],lambda doc:doc.update(state='cancelled'))
                expect(page.locator('#activity')).not_to_be_visible(timeout=10000)
                result.click()
                expect(page.locator('#scan-state')).to_have_text('completed')
                page.reload()
                expect(page.locator('#history button')).to_have_count(2)
                expect(page.locator('#scan-state')).to_have_text('completed')
                assert store.get(latest['id'])['state']=='partial'
                assert not errors,errors
                browser.close()
            print('PASS: latest final result per repository, separate active jobs, live transitions, reload, old records preserved; no live test runs saved')
        finally:
            server.should_exit=True
            thread.join(timeout=10)
