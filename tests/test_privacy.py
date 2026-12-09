import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import eccscan
import eccoutput
import eccreport
import eccshift


class PrivacyTests(unittest.TestCase):
    def run(self, result=None):
        with patch('eccshift.sleep'):
            return super().run(result)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = self.root/'settings.xml'
        self.config.write_text('<url>https://audit.example.invalid/repo</url>')

    def test_default_local_file_no_stdout(self):
        with patch('eccoutput.Path.home', return_value=self.root), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(eccscan.main(['--discover-config',str(self.config)]),0)
        self.assertEqual(out.getvalue(),'')
        d = self.root/'.eccscan-results'
        self.assertEqual(stat.S_IMODE(d.stat().st_mode),0o700)
        f, = d.glob('*.json')
        self.assertEqual(stat.S_IMODE(f.stat().st_mode),0o600)
        self.assertEqual(json.loads(f.read_text())['candidates'][0]['target'],'https://audit.example.invalid:443')

    def test_no_overwrite_or_follow_symlink(self):
        p = self.root/'report.json'
        eccoutput.save('first',p)
        with self.assertRaises(FileExistsError):
            eccoutput.save('second',p)
        self.assertEqual(p.read_text(),'first')
        link = self.root/'link.json'
        link.symlink_to(p)
        with self.assertRaises(FileExistsError):
            eccoutput.save('third',link)
        self.assertFalse(list(self.root.glob('.partial-*')))
        self.assertEqual(p.read_text(),'first')

    def test_insecure_directory_rejected_without_stdout(self):
        shared = self.root/'shared'
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            rc=eccscan.main(['--discover-config',str(self.config),'--output',str(shared/'result.json')])
        self.assertEqual(rc,2)
        self.assertEqual(out.getvalue(),'')
        self.assertFalse(list(shared.iterdir()))

    def test_symlink_directory_rejected(self):
        link=self.root/'linked'
        link.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(OSError):
            eccoutput.save('test',link/'report.json')
        self.assertFalse((self.root/'report.json').exists())

    def test_report_and_targets_local(self):
        p=self.root/'discovery.json'
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(eccscan.main(['--discover-config',str(self.config),'--output',str(p)]),0)
            self.assertEqual(eccscan.main(['report','--input','local='+str(p),'--format','html','--output',str(self.root/'report.html')]),0)
            self.assertEqual(eccscan.main(['--discover-config',str(self.config),'--emit-targets','--output',str(self.root/'targets.txt')]),0)
        self.assertEqual(out.getvalue(),'')
        self.assertTrue((self.root/'report.html').read_text().startswith('<!doctype html>'))
        self.assertEqual((self.root/'targets.txt').read_text(),'https://audit.example.invalid:443\n')

    def test_preflight_retains_targets(self):
        with patch('eccscan.subprocess.run') as run, contextlib.redirect_stdout(io.StringIO()) as out:
            rc=eccscan.main(['--stdout','--target','https://one.invalid','--target','https://two.invalid','--intermediate',str(self.root/'absent.pem')])
        self.assertEqual(rc,2)
        run.assert_not_called()
        rows=json.loads(out.getvalue())['target_results']
        self.assertEqual(len(rows),2)
        self.assertTrue(all(r['status']=='ERROR' and r['ecc_exposure']=='UNKNOWN' for r in rows))

    def test_cluster_proxy_requires_opt_in(self):
        inv={'gaps':[],'connections':[{'id':1,'host':'app.dev.svc','port':443,'identity':'app.dev.svc','segment':'service'}]}
        args=SimpleNamespace(namespace=['dev'],accessible_namespaces=False,all_namespaces=False,timeout=5,
            discover_only=False,ca_file=None,proxy=None,proxy_env=False,direct=False,tls_version='auto',require_valid_path=False)
        with patch.dict(os.environ,{'HTTPS_PROXY':'http://proxy.example.invalid:3128'},clear=True),patch('eccshift.discover',return_value=(inv,{})),patch('eccscan.inspect_tls') as probe:
            result=eccshift.run(args)
        probe.assert_not_called()
        self.assertEqual(result['connections'][0]['error'],'EXPLICIT_PROXY_POLICY_REQUIRED')

    def test_empty_namespaces_retained(self):
        def get(oc,resource,namespace=None,all_namespaces=False,timeout=15):
            return ([{'metadata':{'name':'empty'}}],'OK') if resource=='namespaces' else ([], 'OK')
        with patch('eccshift.get',side_effect=get):
            inv,_=eccshift.discover(oc='kubectl',all_namespaces=True,kubernetes=True)
        self.assertEqual(inv['namespaces'],['empty'])

    def test_invalid_fingerprint_not_accepted(self):
        with self.assertRaises(ValueError):
            eccreport.fingerprints([{'sha256':'bad'}])

    def test_mixed_certificates_accounted(self):
        data={'schema_version':1,'target_results':[{'target_id':1,'status':'ERROR'}],'tls':[],
              'certificates':[{'sha256':'a'*64}],'errors':[]}
        _,source=eccreport.ingest('local',data,'digest')
        self.assertEqual(source['offline_certificate_count'],1)
        self.assertEqual(source['offline_certificate_fingerprints'],['a'*64])
        self.assertIn('OFFLINE_CERTIFICATE_EVIDENCE_RETAIN_ORIGINAL',source['gap_reasons'])


if __name__=='__main__':
    unittest.main()
