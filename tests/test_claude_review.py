import contextlib
import datetime
import io
import json
import socket
import ssl
import threading
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from test_path import issue,pem
import eccscan
import eccreport
import eccdiscover
import eccpolicy
import eccoutput

class ClaudeReviewTests(unittest.TestCase):
    def test_real_static_rsa_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            leaf_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            ca=issue('Synthetic RSA Root',ca_key,None,ca_key,True)
            leaf=issue('localhost',leaf_key,ca,ca_key,False,[x509.DNSName('localhost')])
            ca_file=root/'ca.pem';ca_file.write_bytes(pem(ca))
            cert=root/'cert.pem';cert.write_bytes(pem(leaf))
            key=root/'key.pem';key.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version=tls.maximum_version=ssl.TLSVersion.TLSv1_2
            tls.set_ciphers('AES128-SHA')
            tls.load_cert_chain(cert,key)
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5)
                failed=[]
                def serve():
                    try:
                        conn,_=listener.accept()
                        with conn:
                            conn.settimeout(5)
                            with tls.wrap_socket(conn,server_side=True) as s:
                                s.recv(1)
                    except OSError as e:
                        failed.append(type(e).__name__)
                worker=threading.Thread(target=serve,daemon=True);worker.start()
                p=listener.getsockname()[1]
                output=root/'scan.json'
                rc=eccscan.main(['--tls-host','127.0.0.1','--port',str(p),'--sni','localhost','--tls-version','1.2','--direct','--ca-file',str(ca_file),'--output',str(output)])
                worker.join(6)
                self.assertFalse(worker.is_alive())
                self.assertFalse(failed,failed)
            data=json.loads(output.read_text())
            self.assertEqual(rc,0,data.get('errors'))
            hs=data['tls'][0]
            self.assertEqual(hs['cipher'],'AES128-SHA')
            self.assertEqual(hs['key_exchange']['name'],'RSA_STATIC')
            self.assertFalse(hs['key_exchange']['ecc'])
            self.assertEqual(hs['path_validation']['status'],'VALID')
            self.assertEqual(hs['ecc_exposure'],'NO_ECC_DETECTED_IN_OBSERVED_SCOPE')
            self.assertTrue(data['provenance']['openssl_cli_version'].startswith('OpenSSL'))
            self.assertEqual(data['provenance']['tool_version'],eccoutput.VERSION)
            policy=eccpolicy.load(Path(__file__).resolve().parents[1]/'risk-policy.json')
            rows,source=eccreport.ingest('loopback',data,'hash',policy)
            self.assertEqual(rows[0]['exposure'],'NO_ECC_DETECTED_IN_OBSERVED_SCOPE')
            self.assertEqual(rows[0]['policy_assessment']['decision'],'NO_ECC_RULE')
            self.assertEqual(rows[0]['trust_source'],'explicit_ca_bundle')
            self.assertEqual(source['provenance'],data['provenance'])

    def test_static_rsa_requires_correct_protocol_and_cipher(self):
        for protocol,cipher in [('TLSv1.3','AES128-SHA'),('TLSv1.2','ECDHE-RSA-AES128-SHA'),('TLSv1.2','unknown')]:
            h=eccscan.parse_handshake(f'New, {protocol}, Cipher is {cipher}')
            self.assertIsNone(h['key_exchange']['ecc'])
        h=eccscan.parse_handshake('New, TLSv1.2, Cipher is AES128-SHA\nServer Temp Key: X25519, 253 bits')
        self.assertTrue(h['key_exchange']['ecc'])
        self.assertIsNone(eccscan.peer_signature_ecc({'protocol':'TLSv1.3','cipher':'AES128-SHA','key_exchange':{'name':'RSA_STATIC'}}))

    def test_provenance_legacy_and_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            legacy=root/'old.json';legacy.write_text(json.dumps({'schema_version':1,'certificates':[],'tls':[]}))
            current=root/'new.json'
            with patch('subprocess.Popen') as no_process:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(eccscan.main(['--discover-config',str(root/'missing.conf'),'--output',str(current)]),2)
                no_process.assert_not_called()
            buf=io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(eccscan.main(['report','--input','local='+str(current),'--baseline','local='+str(legacy),'--stdout']),0)
            r=json.loads(buf.getvalue())
            self.assertEqual(r['provenance']['tool_version'],eccoutput.VERSION)
            self.assertIsNotNone(datetime.datetime.fromisoformat(r['provenance']['generated_at_utc']).tzinfo)
            self.assertEqual(r['sources'][0]['provenance'],json.loads(current.read_text())['provenance'])
            self.assertIsNone(r['baseline_sources'][0]['provenance'])
            html=eccreport.export_html(r)
            self.assertIn('Baseline source provenance',html)
            self.assertIn(eccoutput.VERSION,html)

    def test_policy_source_separation(self):
        p=eccpolicy.load(Path(__file__).resolve().parents[1]/'risk-policy.json')
        joint='https://openai.com/index/joint-statement-recent-advances-cryptography/'
        self.assertEqual([r['id'] for r in p['rules'] if joint in r['sources']],['PQC'])
        internal=[r for r in p['rules'] if r.get('basis_type')=='internal_assumption']
        self.assertEqual({r['id'] for r in internal},{'ED25519','K1','LARGER-ECC','P256-KEX','X25519-KEX'})
        self.assertTrue(all(r['sources']==[] for r in internal))

    def test_profile_exact_websocket_and_fallback(self):
        r=eccdiscover.discover(profiles=['github-copilot'])
        suffixes=['-centralus','-centralus-02','-eastasia','-austriaeast','-westus','-westus3','']
        expected={'wss://production-copilot-host'+suffix+'.webpubsub.azure.com:443' for suffix in suffixes}
        self.assertEqual({x['target'] for x in r['candidates'] if x['target'].startswith('wss:')},expected)
        self.assertTrue({'copilot-reports-*.b01.azurefd.net','usagereports*.blob.core.windows.net'}<=set(r['profiles'][0]['unresolved_patterns']))
        self.assertEqual(eccscan.parse_target('wss://example.test:443')[:3],('example.test',443,'wss'))

    def test_deep_json_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'deep.json';p.write_text('['*3000+'0'+']'*3000)
            stderr=io.StringIO()
            with contextlib.redirect_stderr(stderr),self.assertRaises(SystemExit) as exc:
                eccreport.main(['--input','x='+str(p),'--stdout'])
            self.assertEqual(exc.exception.code,2)
            self.assertNotIn('Traceback',stderr.getvalue())
