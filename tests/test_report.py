import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import eccscan
import eccreport


def sample():
    row = {'target_id': 1, 'host': 'app.test', 'port': 443, 'identity': 'app.test', 'scheme': 'https',
           'proxy': None, 'proxy_mode': 'direct', 'status': 'OBSERVED', 'ecc_exposure': 'ECC_DETECTED'}
    hs = {'target_id': 1, 'established': True, 'requested_version': '1.3', 'protocol': 'TLSv1.3', 'cipher': 'TLS_AES_256_GCM_SHA384',
          'key_exchange': {'name': 'X25519'}, 'path_validation': {'status': 'VALID', 'trust_store_id': 'store',
          'validated_chain': [{'sha256': 'a'*64}, {'sha256': 'b'*64}]}}
    return {'schema_version': 1, 'target_results': [row, {**row, 'target_id': 2, 'status': 'DUPLICATE', 'duplicate_of': 1},
              {'target_id': 3, 'host': 'bad.test', 'port': 443, 'identity': 'bad.test', 'status': 'ERROR', 'ecc_exposure': 'UNKNOWN'}],
            'tls': [hs], 'certificates': [{'target_id': 1, 'sha256': 'a'*64}], 'errors': [{'error': 'TimeoutExpired'}]}


class ReportTests(unittest.TestCase):
    def test_coverage_failure_and_duplicate(self):
        rows, source = eccreport.ingest('dev', sample(), 'digest')
        s = eccreport.summary(rows, [source])
        self.assertEqual(s['connections'], 2)
        self.assertEqual(s['duplicate_inputs'], 1)
        self.assertEqual(s['observed'], 1)
        self.assertEqual(s['observation_coverage_percent'], 50)
        self.assertEqual(s['exposure_counts']['UNKNOWN'], 1)
        self.assertEqual(s['gap_count'], 1)

    def test_invalid_duplicate_retained(self):
        data = sample()
        data['target_results'][1]['scheme'] = 'smtp'
        rows, source = eccreport.ingest('dev', data, 'digest')
        self.assertEqual(len(rows), 3)
        self.assertEqual(source['duplicate_inputs'], 0)
        self.assertEqual(source['gap_reasons']['INVALID_DUPLICATE_REFERENCE'], 1)

    def test_no_false_negative(self):
        data = sample()
        data['target_results'][0]['ecc_exposure'] = 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE'
        data['tls'][0]['path_validation']['status'] = 'NOT_VALIDATED'
        rows, source = eccreport.ingest('dev', data, 'digest')
        self.assertEqual(rows[0]['exposure'], 'UNKNOWN')
        self.assertEqual(source['observed'], 0)

    def test_cluster_partial_and_planned(self):
        data = {'schema_version': 1, 'platform': 'openshift', 'connections': [
            {'namespace':'dev', 'segment':'reencrypt_backend', 'status':'PARTIAL','ecc_exposure':'ECC_DETECTED', 'certificates':[{'sha256':'a'*64,'public_key':{'ecc':True},'signature':{'ecc':False}}]},
            {'namespace':'dev', 'status':'PLANNED','ecc_exposure':'UNKNOWN'}], 'gaps':[{'reason':'ACCESS_DENIED'}]}
        rows, source = eccreport.ingest('runner', data, 'digest')
        s = eccreport.summary(rows, [source])
        self.assertEqual(s['observation_coverage_percent'], 0)
        self.assertEqual(s['exposure_counts']['ECC_DETECTED'], 1)
        self.assertEqual(s['gap_count'], 1)

    def test_comparison_preserves_observation_points(self):
        rows, _ = eccreport.ingest('dev', sample(), 'digest')
        other, _ = eccreport.ingest('runner', sample(), 'digest')
        result = eccreport.compare(rows[:1], other[:1])
        self.assertEqual({r['status'] for r in result}, {'NEW_OBSERVATION','NOT_IN_CURRENT_REPORT'})
        changed = {**rows[0], 'validated_fingerprints':['new-leaf','root']}
        result = eccreport.compare(rows[:1], [changed])
        self.assertEqual(result[0]['status'], 'CHANGED')
        self.assertIn('validated_fingerprints', result[0]['fields'])
        self.assertEqual(eccreport.compare(rows[:1], [rows[0], rows[0]])[0]['status'], 'AMBIGUOUS')

    def test_legacy_no_coverage(self):
        rows, source = eccreport.ingest('dev', {'schema_version':1,'tls':[],'certificates':[{'sha256':'c'*64}]}, 'digest')
        self.assertIsNone(eccreport.summary(rows,[source])['observation_coverage_percent'])
        self.assertEqual(source['gap_count'],1)

    def test_html_and_csv_safety(self):
        rows, source = eccreport.ingest('<script>alert(1)</script>', sample(), 'digest')
        result = {'summary':eccreport.summary(rows,[source]),'sources':[source],'observations':rows}
        self.assertNotIn('<script>', eccreport.export_html(result))
        self.assertIn('&lt;script&gt;', eccreport.export_html(result))
        self.assertEqual(eccreport.csv_cell(' =1+1'), "' =1+1")
        self.assertEqual(eccreport.csv_cell('@cmd'), "'@cmd")

    def test_cli_offline_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'data.json'
            p.write_text(json.dumps(sample()))
            with patch('subprocess.run') as network, contextlib.redirect_stdout(io.StringIO()) as out:
                code=eccscan.main(['report','--stdout','--input','dev='+str(p)])
            network.assert_not_called()
            r=json.loads(out.getvalue())
            self.assertEqual(code,0)
            self.assertEqual(len(r['sources'][0]['sha256']),64)
            self.assertEqual(r['summary']['connections'],2)

    def test_invalid_report_rejected(self):
        data=sample()
        data['target_results'].append(data['target_results'][0])
        with self.assertRaises(ValueError):
            eccreport.ingest('dev', data, 'digest')


if __name__ == '__main__':
    unittest.main()
