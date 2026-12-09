import datetime
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit,parse_qs
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import eccapi
import eccshift

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        s=self.server
        n=len(s.events)+1
        s.events.append((time.monotonic(),self.path,self.headers.get('Authorization')))
        code=200
        headers={}
        data={'kind':'ServiceList','apiVersion':'v1','metadata':{'resourceVersion':'12','continue':'next' if n==1 else ''},'items':[{'metadata':{'namespace':'lab','name':'object'+str(n)}}]}
        if s.mode=='rotate' and n==1:
            s.token.write_text('token-two')
        elif s.mode=='429' and n==2:
            code=429;headers={'Retry-After':'120'};data={}
        elif s.mode=='redirect':
            code=302;headers={'Location':'https://localhost:1/'};data={}
        elif s.mode=='401':
            code=401;data={}
        elif s.mode=='410' and n==2:
            code=410;data={}
        elif s.mode=='repeat':
            data['metadata']['continue']='next'
        elif s.mode=='snapshot' and n==2:
            data['metadata']['resourceVersion']='13'
        elif s.mode=='wrong_namespace':
            data['items'][0]['metadata']['namespace']='outside'
        elif s.mode=='oversize':
            data['items'][0]['padding']='a'*(eccapi.PAGE_BYTES+1)
        raw=json.dumps(data).encode()
        try:
            self.send_response(code)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)))
            for k,v in headers.items():self.send_header(k,v)
            self.end_headers()
            if s.mode=='trickle':
                for byte in raw:
                    self.wfile.write(bytes([byte]));self.wfile.flush();time.sleep(.06)
            else:
                self.wfile.write(raw)
        except (OSError,ssl.SSLError):pass

class StrictTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=Path(cls.tmp.name)
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])
        now=datetime.datetime.now(datetime.timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).sign(key,hashes.SHA256()))
        cls.ca=cls.root/'ca.pem';cls.ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private=cls.root/'key.pem';private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        cls.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);cls.ctx.load_cert_chain(cls.ca,private)
    def setup_server(self,mode,host='localhost',limit=10):
        self.token=self.root/'token';self.token.write_text('token-one')
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        server.daemon_threads=True;server.mode=mode;server.events=[];server.token=self.token
        server.socket=self.ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.05},daemon=True)
        thread.start()
        self.addCleanup(thread.join,2);self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        guard=eccshift.ScanGuard(.12,limit,10)
        return eccapi.StrictAPI('https://'+host+':'+str(server.server_port),self.ca,self.token,guard),server
    def test_rotation_and_pacing(self):
        api,s=self.setup_server('rotate')
        items,status=api.get('services','lab',2)
        self.assertEqual((len(items),status),(2,'OK'))
        self.assertEqual([e[2] for e in s.events],['Bearer token-one','Bearer token-two'])
        self.assertEqual(parse_qs(urlsplit(s.events[1][1]).query),{'limit':['100'],'continue':['next']})
        self.assertGreaterEqual(s.events[1][0]-s.events[0][0],.12)
    def test_429_stops_and_discards(self):
        api,s=self.setup_server('429')
        self.assertEqual(api.get('services','lab',2),([], 'API_RATE_LIMITED'))
        self.assertEqual(api.retry_after_seconds,120)
        self.assertEqual(api.get('endpoints','lab',2),([], 'API_GUARD_STOPPED'))
        self.assertEqual(len(s.events),2)
    def test_redirect_not_followed(self):
        api,s=self.setup_server('redirect')
        self.assertEqual(api.get('services','lab',2),([], 'API_ERROR'))
        self.assertEqual(len(s.events),1)
    def test_wrong_identity_rejected(self):
        api,s=self.setup_server('normal',host='127.0.0.1')
        self.assertEqual(api.get('services','lab',2),([], 'API_TLS_VERIFICATION_FAILED'))
        self.assertEqual(s.events,[])
    def test_401_stops(self):
        api,s=self.setup_server('401')
        self.assertEqual(api.get('services','lab',2),([], 'API_AUTH_FAILED'))
        self.assertEqual(len(s.events),1)
    def test_snapshot_expired(self):
        api,s=self.setup_server('410')
        self.assertEqual(api.get('services','lab',2),([], 'API_SNAPSHOT_EXPIRED'))
        self.assertEqual(len(s.events),2)
    def test_snapshot_changed(self):
        api,s=self.setup_server('snapshot')
        self.assertEqual(api.get('services','lab',2),([], 'API_SNAPSHOT_MISMATCH'))
    def test_repeat_continue(self):
        api,s=self.setup_server('repeat')
        self.assertEqual(api.get('services','lab',2),([], 'API_INVALID_CONTINUE'))
    def test_wrong_namespace(self):
        api,s=self.setup_server('wrong_namespace')
        self.assertEqual(api.get('services','lab',2),([], 'INVALID_RESPONSE'))
    def test_response_limit(self):
        api,s=self.setup_server('oversize')
        self.assertEqual(api.get('services','lab',3),([], 'API_RESPONSE_LIMIT'))
    def test_absolute_trickle_timeout(self):
        api,s=self.setup_server('trickle')
        before=time.monotonic()
        self.assertEqual(api.get('services','lab',.6),([], 'API_TIMEOUT'))
        self.assertLess(time.monotonic()-before,2)
    def test_request_budget(self):
        api,s=self.setup_server('normal',limit=1)
        self.assertEqual(api.get('services','lab',2),([], 'API_GUARD_STOPPED'))
        self.assertEqual(api.guard.reason,'COMMAND_BUDGET_EXHAUSTED')
        self.assertEqual(len(s.events),1)
    def test_local_lock(self):
        with tempfile.TemporaryDirectory() as d,patch('eccapi.Path.home',return_value=Path(d)):
            with eccapi.local_scan_lock():
                with self.assertRaises(BlockingIOError):
                    with eccapi.local_scan_lock():pass
            with eccapi.local_scan_lock():pass
    def test_origin_reject(self):
        for value in ('http://localhost','https://user@localhost','https://localhost/path','https://localhost:0','https://localhost?x=y'):
            with self.assertRaises(ValueError):eccapi.endpoint(value)

    def test_strict_no_namespace_no_cli(self):
        with patch('eccshift.current_namespace') as fallback, patch('eccshift.get') as cli:
            inventory,_=eccshift.discover(api_config=('https://localhost',self.ca,self.root/'token'))
        fallback.assert_not_called()
        cli.assert_not_called()
        self.assertEqual(inventory['control_plane_guard']['stop_reason'],'CURRENT_PROJECT_UNKNOWN')

    def test_wrong_ca_rejected(self):
        api,server=self.setup_server('normal')
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Different Root')])
        now=datetime.datetime.now(datetime.timezone.utc)
        ca=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).sign(key,hashes.SHA256())
        wrong=self.root/'wrong-ca.pem'
        wrong.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        api.config['ca_file']=str(wrong)
        self.assertEqual(api.get('services','lab',2),([], 'API_TLS_VERIFICATION_FAILED'))
        self.assertEqual(server.events,[])

    def test_total_inventory_limit(self):
        api,server=self.setup_server('normal')
        with patch('eccapi.TOTAL_OBJECTS',1):
            self.assertEqual(api.get('services','lab',2),([], 'API_INVENTORY_LIMIT'))
        self.assertEqual(len(server.events),2)
        self.assertEqual(api.guard.reason,'API_INVENTORY_LIMIT')
