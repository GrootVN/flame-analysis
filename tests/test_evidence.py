import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from flame.app import create_app
from flame.evidence import canonical, digest
from flame.findings import consolidate
from flame.store import Store, Conflict


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(self.temp.name)
        self.scan = self.store.create({'repository':'owner/repo','revision':'a'*40,'toolIds':['cppcheck']},'one')
        self.values = consolidate([dict(tool='cppcheck',rule='test',path='test.c',line=1,message='test',severity='error',category=None,original='evidence')])
        self.id = self.scan['id']; self.finding = self.values[0]['id']
        self.store.update(self.id, lambda d: d.update(state='completed',commit='a'*40,findings=self.values,
                          scannerImage='sha256:example',scannerVersions='Cppcheck 2.10',applicationProvenance={'codeDigest':'engine'}))
        artifacts = Path(self.temp.name)/'artifacts'/self.id
        artifacts.mkdir(parents=True); (artifacts/'cppcheck.stdout').write_text('raw')

    def tearDown(self):
        self.temp.cleanup()

    def test_history_and_review_update_are_atomic_and_survive_restart(self):
        self.store.review(self.id,self.finding,'confirmed','first',0)
        with self.assertRaises(Conflict):
            self.store.review(self.id,self.finding,'false_positive','stale',0)
        self.store.review(self.id,self.finding,'accepted_risk','second',1)
        restored = Store(self.temp.name)
        history = restored.reviews(self.id,self.finding)
        self.assertEqual(len(history),2)
        self.assertEqual(history[1]['previous']['note'],'first')
        self.assertEqual(history[1]['current']['note'],'second')
        self.assertEqual(history[0]['actor']['type'],'shared_workspace')
        self.assertEqual(len(restored.reviews(self.id,self.finding,after=history[0]['sequence'])),1)

    def test_reports_are_immutable_and_provenance_complete(self):
        first = self.store.save_report(self.id)
        self.assertEqual(first['id'], digest(first['manifest']))
        self.assertEqual(first['manifest']['artifacts'][0]['sha256'],hashlib.sha256(b'raw').hexdigest())
        self.assertEqual(self.store.save_report(self.id)['id'], first['id'])
        self.store.review(self.id,self.finding,'confirmed','new review',0)
        second = self.store.save_report(self.id)
        self.assertNotEqual(first['id'],second['id'])
        with patch('flame.findings.export_report', side_effect=AssertionError('must use saved bytes')):
            restored = Store(self.temp.name).report(self.id,first['id'])
        self.assertEqual(restored['text'],first['text'])
        self.assertEqual(restored['manifest']['scan']['findings'][0]['review']['status'],'unreviewed')
        for text in ('sha256:example','Cppcheck 2.10','codeDigest','exact-evidence-v2'):
            self.assertIn(text, first['text']); self.assertIn(text,first['csv'])
        for table in ('reports','review_history'):
            with self.assertRaises(sqlite3.IntegrityError), self.store.transaction() as db:
                db.execute('DELETE FROM '+table)
        with self.assertRaises(KeyError):
            self.store.report('different-scan',first['id'])

    def test_api_history_saved_reports_and_access_checks(self):
        with TestClient(create_app(self.temp.name,start_worker=False,access_token='token')) as client:
            headers={'Authorization':'Bearer token'}
            path=f'/api/scans/{self.id}'
            self.assertEqual(client.get(path+'/reports').status_code,401)
            result=client.get(path+'/report?format=json',headers=headers)
            report_id=result.headers['X-Flame-Evidence-ID']
            self.assertEqual(report_id,digest(result.json()))
            self.assertEqual(result.headers['etag'],'"'+hashlib.sha256(result.content).hexdigest()+'"')
            review={'status':'confirmed','note':'reviewed','version':0,'reviewer':'forged person'}
            self.assertEqual(client.patch(path+f'/findings/{self.finding}/review',headers=headers,json=review).status_code,200)
            history=client.get(path+f'/findings/{self.finding}/review/history',headers=headers).json()['items']
            self.assertEqual(history[0]['current']['reviewer'],'workspace owner')
            old=client.get(path+f'/reports/{report_id}?format=json',headers=headers)
            self.assertEqual(old.json(),result.json())
            self.assertEqual(len(client.get(path+'/reports',headers=headers).json()['items']),1)
            self.assertEqual(client.get(path+f'/reports/{report_id}/../secrets',headers=headers).status_code,404)

    def test_legacy_review_is_preserved_as_prior_state_without_invented_history(self):
        self.store.update(self.id,lambda d:d['findings'][0].update(review={'status':'confirmed','note':'legacy','version':3}))
        self.assertEqual(self.store.reviews(self.id,self.finding),[])
        self.store.review(self.id,self.finding,'false_positive','checked again',3)
        self.assertEqual(self.store.reviews(self.id,self.finding)[0]['previous']['version'],3)
        legacy=self.store.save_report(self.id)['manifest']['scan']
        self.assertEqual(legacy['scannerImage'],'sha256:example')
