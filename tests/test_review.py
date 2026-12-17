import json
import unittest
from review.build import ROOT, build, summarize, chat_counts

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.inputs = [json.loads((ROOT/'data'/f'{name}.json').read_text()) for name in ('openvas','pcap','nmap')]

    def test_counts(self):
        result = summarize(*self.inputs)
        self.assertEqual(sum(result['counts'][:-1]),68)
        self.assertEqual(result['details'],[11,11,40,6,91])
        self.assertEqual(result['counts'][-1],92)

    def test_invalid(self):
        for value in [None,-1,'160',159]:
            self.inputs[0]['total']=value
            with self.assertRaises(ValueError):
                summarize(*self.inputs)

    def test_empty(self):
        with self.assertRaises(KeyError):
            summarize({}, {}, {})

    def test_artifact(self):
        self.assertEqual(build(),(ROOT/'platform/static/review.html').read_text())

    def test_mismatched_host(self):
        self.inputs[2]['host']='unrelated'
        with self.assertRaises(ValueError):
            summarize(*self.inputs)

    def test_incorrect_port_count(self):
        self.inputs[2]['open_ports']+=1
        with self.assertRaises(ValueError):
            summarize(*self.inputs)

    def test_bad_dates(self):
        for value in ['bad',None,'2000-01-01T00:00:00Z']:
            self.inputs[0]['scan_end']=value
            with self.assertRaises(ValueError):
                summarize(*self.inputs)

    def test_invalid_categories(self):
        self.inputs[0]['severities']['unknown']=0
        with self.assertRaises(ValueError):
            summarize(*self.inputs)

    def test_bad_rows(self):
        for row in [None,{},dict(family=' ',severity='log'),dict(family='x',severity='other')]:
            self.inputs[0]['vulns']=[row]
            with self.assertRaises(ValueError):
                summarize(*self.inputs)

    def test_no_details(self):
        self.inputs[0]['vulns']=[]
        self.assertEqual(summarize(*self.inputs)['details'],[0]*5)

    def test_boolean_is_not_count(self):
        self.inputs[1]['packets']=True
        with self.assertRaises(ValueError):
            summarize(*self.inputs)

    def test_exact_match(self):
        self.inputs[0]['vulns'].append(dict(severity='log',family='Example'))
        result=summarize(*self.inputs)
        self.assertEqual(result['counts'],result['details'])

    def test_chat_snapshot(self):
        self.assertEqual(chat_counts(),(ROOT/'platform/static/orbit/counts.js').read_text())
