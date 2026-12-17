import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'platform'))
import briefing


class BriefingTests(unittest.TestCase):
    def setUp(self):
        self.client=briefing.report_app().test_client()
        eligible=patch.object(briefing,'eligible_models',return_value=[briefing.MODEL,'other-free'])
        self.eligible=eligible.start()
        self.addCleanup(eligible.stop)
        environment=patch.dict(os.environ,{'BYNARA_API_KEY':'mock-only'})
        environment.start()
        self.addCleanup(environment.stop)
        opener=patch.object(briefing,'build_opener')
        self.open=opener.start().return_value.open
        self.addCleanup(opener.stop)

    def post(self,**overrides):
        return self.client.post('/api/report/brief',headers={'X-CyberLab':'report'},
                                json={'lang':'ar','mode':'overview',**overrides})

    def test_unconfigured(self):
        os.environ.pop('BYNARA_API_KEY')
        self.assertIn('68',self.post().json['text'])
        self.assertIn('159',self.post(mode='quality').json['text'])
        self.open.assert_not_called()

    def test_model(self):
        self.open.return_value=io.BytesIO(json.dumps({'choices':[{'message':{'content':'Example'}}]}).encode())
        response=self.post(lang='en')
        self.assertEqual(response.json,{'source':'model','model':'muse-ember-1.1-free','text':'Example'})
        req=self.open.call_args.args[0]
        self.assertEqual(req.full_url,'https://router.bynara.id/v1/chat/completions')
        self.assertEqual(req.get_header('Authorization'),'Bearer mock-only')
        body=json.loads(req.data)
        self.assertEqual(body['model'],'muse-ember-1.1-free')
        self.assertNotIn('mock-only',str(response.json))
        counts=json.loads(body['messages'][1]['content'])
        self.assertTrue(all(type(n) is int for n in counts.values()))
        self.assertEqual(set(counts),set(briefing.LEVELS)|{'total','details','packets','ports'})

    def test_no_custom_text(self):
        for args in [{'prompt':'hello'},{'lang':'other'},{'mode':'invalid'}]:
            self.assertEqual(self.post(**args).status_code,400)
        self.assertEqual(self.client.post('/api/report/brief',json={}).status_code,403)
        self.open.assert_not_called()

    def test_failure(self):
        for exc in [TimeoutError(),HTTPError('',401,'',{},None),HTTPError('',503,'',{},None)]:
            self.open.side_effect=exc
            reply=self.post().json
            self.assertEqual(reply['source'],'local')
            self.assertNotIn('mock-only',str(reply))

    def test_malformed_response(self):
        for raw in (b'{}',b'bad json',b'{"choices":[{"message":{"content":"mock-only"}}]}'):
            self.open.return_value=io.BytesIO(raw)
            self.assertEqual(self.post().json['source'],'local')

    def test_assets(self):
        for path in ['/','/review.html','/gallery.html','/orbit/ember.css','/orbit/ridge.png']:
            with self.client.get(path) as response:
                self.assertEqual(response.status_code,200)
        self.assertEqual(self.client.get('/server.py').status_code,404)

    def test_dashboard_entry(self):
        from bs4 import BeautifulSoup
        page = BeautifulSoup(self.client.get('/').data,'html.parser')
        keys = ['overview','nmap','wireshark','openvas','metasploit','reports']
        self.assertEqual([b['data-tab'] for b in page.select('.nav-item[data-tab]')],keys)
        for key in keys:
            self.assertIsNotNone(page.select_one('#view-'+key))
        self.assertIsNone(page.select_one('script[src="/static/app.js"]'))
        for key in keys[1:5]:
            view = page.select_one('#view-'+key)
            self.assertTrue(view.select('button[disabled]'))
            self.assertFalse(view.select('button:not([disabled])'))
        for url in {a['href'].split('#')[0] for a in page.select('a[href]')}:
            with self.client.get(url) as result:
                self.assertEqual(result.status_code,200,url)
        self.assertIn('href="/"', self.client.get('/review.html').get_data(as_text=True))
        for url in ['/data/nmap.json','/documents/unknown','/static/app.js']:
            self.assertEqual(self.client.get(url).status_code,404)

    def test_ephemeral_key(self):
        self.open.return_value=io.BytesIO(b'{"choices":[{"message":{"content":"Example"}}]}')
        origin='http://127.0.0.1:8093'
        headers={'X-CyberLab':'report','X-Ember-Key':'test-only-key','Origin':origin}
        def send():
            return self.client.post('/api/report/brief',base_url=origin,headers=headers,json={'lang':'ar','mode':'overview'})
        self.assertEqual(send().json['source'],'model')
        self.assertEqual(self.open.call_args.args[0].get_header('Authorization'),'Bearer test-only-key')
        headers['Origin']='https://example.org'
        self.assertEqual(send().status_code,403)
        self.open.assert_called_once()
        os.environ.pop('BYNARA_API_KEY')
        self.assertEqual(self.post().json['reason'],'unconfigured')

    def test_chat_is_model_only(self):
        origin='http://127.0.0.1:8093'
        headers={'Origin':origin,'X-CyberLab':'report'}
        def send():
            return self.client.post('/api/report/chat',base_url=origin,headers=headers,json={'lang':'ar','turns':['first','answer','follow up']})
        os.environ.pop('BYNARA_API_KEY')
        self.assertEqual(send().status_code,401)
        self.open.assert_not_called()
        headers['X-Ember-Key']='test-only-key'
        self.open.return_value=io.BytesIO(b'{"choices":[{"message":{"content":"model output"}}]}')
        self.assertEqual(send().json['text'],'model output')
        messages=json.loads(self.open.call_args.args[0].data)['messages']
        self.assertEqual([x['content'] for x in messages[1:]],['first','answer','follow up'])
        self.open.side_effect=TimeoutError()
        self.assertEqual(send().json,{'error':'unavailable'})

    def test_provider_errors_are_distinct(self):
        for status,body,reason in [(403,b'error code: 1010','provider_filter'),
                                   (403,b'{}','forbidden'),(401,b'{}','auth')]:
            error=HTTPError('',status,'',{},io.BytesIO(body))
            self.assertEqual(briefing.provider_failure(error),(reason,status))

    def test_connection_check_and_diagnostics(self):
        origin='http://127.0.0.1:8093'
        def check():
            return self.client.post('/api/report/chat',base_url=origin,headers={'Origin':origin,'X-CyberLab':'report'},json={'lang':'ar','check':True})
        self.open.return_value=io.BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')
        self.assertTrue(check().json['verified'])
        payload=json.loads(self.open.call_args.args[0].data)
        self.assertEqual(payload['messages'],[{'role':'user','content':'Reply with OK.'}])
        error=b'{"error":{"message":"model rejected mock-only","request_id":"abcd1234-1234"}}'
        self.open.side_effect=HTTPError('',400,'',{},io.BytesIO(error))
        self.assertEqual(check().json,{'error':'provider_model','request_id':'abcd1234-1234'})

class CatalogTests(unittest.TestCase):
    def test_only_free_and_available(self):
        rows=[{'alias':'plain','is_free':True},{'alias':'fake-free','is_free':False},{'alias':'restricted','is_free':True}]
        with patch.object(briefing,'catalogue',side_effect=[rows,[{'id':'plain'},{'id':'fake-free'}]]) as fetch:
            self.assertEqual(briefing.eligible_models('mock-key'),['plain'])
            self.assertEqual(fetch.call_args_list[0].args,('https://router.bynara.id/api/pricing',))
            self.assertEqual(fetch.call_args_list[1].args[-1],'mock-key')

    def test_selection(self):
        with patch.object(briefing,'eligible_models',return_value=['plain']),patch.object(briefing,'complete',return_value='reply') as call:
            with briefing.report_app().test_request_context():
                self.assertEqual(briefing.model_reply([], 'mock-key','paid')[1],403)
                call.assert_not_called()
                self.assertEqual(briefing.model_reply([], 'mock-key','plain').json['model'],'plain')
                self.assertEqual(call.call_args.args[0]['model'],'plain')
