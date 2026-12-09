import contextlib
import io
import json
import os
import select
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
import eccscan as ci
import test_path as fixtures


class EndpointTests(unittest.TestCase):
    def run_cli(self, args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = ci.main(['--stdout', *args])
        return code, json.loads(out.getvalue())

    def test_target_parse(self):
        self.assertEqual(ci.parse_target('https://EXAMPLE.test/path'), ('example.test', 443, 'https', None))
        self.assertEqual(ci.parse_target('[::1]:8443'), ('::1', 8443, 'tls', None))
        self.assertEqual(ci.parse_target('smtp://mail.test'), ('mail.test', 587, 'smtp', 'smtp'))
        self.assertEqual(ci.parse_target('ldaps://ldap.test'), ('ldap.test', 636, 'ldaps', None))
        for raw in ['https://user:password@host.test', 'ssh://host.test', 'tls://host.test:0', 'https://host.test/?token=secret', 'https://-host.test']:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ci.parse_target(raw)

    def test_proxy_policy(self):
        with patch.dict(os.environ, {'HTTPS_PROXY': 'http://proxy.test:3128', 'NO_PROXY': '.internal.test'}, clear=True):
            self.assertEqual(ci.select_proxy('public.test', 443, use_env=True), ('proxy.test:3128', 'environment_http_connect'))
            self.assertEqual(ci.select_proxy('app.internal.test', 443, use_env=True), (None, 'environment_no_proxy'))
            self.assertEqual(ci.select_proxy('app.internal.test', 443, 'proxy2.test:8080', True), ('proxy2.test:8080', 'explicit_http_connect'))
        with patch.dict(os.environ, {'HTTPS_PROXY': 'http://user:secret@proxy.test:3128'}, clear=True):
            with self.assertRaises(ValueError):
                ci.select_proxy('public.test', 443, use_env=True)

    def test_batch_partial_and_dedup(self):
        valid = ([], {'path_validation': {'status': 'VALID'}, 'ecc_exposure': 'ECC_DETECTED'}, [])
        with patch('eccscan.inspect_tls', return_value=valid) as run:
            code, data = self.run_cli(['--direct', '--target', 'https://ok.test', '--target', 'tls://ok.test', '--target', 'https://user:secret@bad.test'])
        self.assertEqual(code, 2)
        self.assertEqual(run.call_count, 1)
        self.assertEqual([row['status'] for row in data['target_results']], ['OBSERVED', 'DUPLICATE', 'ERROR'])
        self.assertEqual(data['target_results'][1]['duplicate_of'], 1)
        self.assertNotIn('secret', json.dumps(data))

    def test_proxy_failure_no_direct_fallback(self):
        with patch.dict(os.environ, {'HTTPS_PROXY': 'https://proxy.test:443'}, clear=True), patch('eccscan.inspect_tls') as run:
            code, data = self.run_cli(['--target', 'https://ok.test'])
        self.assertEqual(code, 2)
        self.assertEqual(data['target_results'][0]['status'], 'ERROR')
        run.assert_not_called()

    def test_file_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'targets.txt'
            p.write_text('# comment\n\nhttps://ok.test\n')
            valid = ([], {'path_validation': {'status': 'VALID'}, 'ecc_exposure': 'ECC_DETECTED'}, [])
            with patch('eccscan.inspect_tls', return_value=valid):
                code, data = self.run_cli(['--direct', '--targets-file', str(p), '--targets-file', str(Path(tmp)/'missing')])
        self.assertEqual(code, 2)
        self.assertEqual(len(data['target_results']), 1)


class LiveAdapters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.PathTests.setUpClass()
        cls.f = fixtures.PathTests

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.ca = d/'ca.pem'
        self.ca.write_bytes(fixtures.pem(self.f.root))
        chain = d/'chain.pem'
        chain.write_bytes(fixtures.pem(self.f.leaf)+fixtures.pem(self.f.inter))
        key = d/'key.pem'
        key.write_bytes(self.f.leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(chain, key)

    def listener(self):
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(('127.0.0.1', 0))
        sock.listen(1)
        sock.settimeout(5)
        return sock

    def worker(self, fn):
        errors = []
        def wrapped():
            try:
                fn()
            except Exception as exc:
                errors.append(exc)
        thread = threading.Thread(target=wrapped, daemon=True)
        thread.start()
        return thread, errors

    def join(self, worker):
        thread, errors = worker
        thread.join(6)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors, errors)

    def serve_tls(self, conn):
        with self.ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)
            try:
                tls.unwrap().close()
            except OSError:
                pass

    def test_smtp_starttls(self):
        listener = self.listener()
        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                conn.sendall(b'220 localhost ESMTP\r\n')
                with conn.makefile('rb') as stream:
                    self.assertTrue(stream.readline().upper().startswith(b'EHLO '))
                    conn.sendall(b'250-localhost\r\n250 STARTTLS\r\n')
                    self.assertEqual(stream.readline().strip().upper(), b'STARTTLS')
                    conn.sendall(b'220 Ready\r\n')
                self.serve_tls(conn)
        worker = self.worker(serve)
        records, handshake, errors = ci.inspect_tls('127.0.0.1', listener.getsockname()[1], '1.3', 5, ca_file=self.ca, starttls='smtp')
        self.join(worker)
        self.assertEqual(handshake['path_validation']['status'], 'VALID', handshake)
        self.assertEqual(len(records), 2)
        self.assertFalse(errors, errors)

    def test_http_connect(self):
        backend = self.listener()
        proxy = self.listener()
        target = '127.0.0.1:'+str(backend.getsockname()[1])
        def serve():
            conn, _ = backend.accept()
            with conn:
                conn.settimeout(5)
                self.serve_tls(conn)
        def tunnel():
            client, _ = proxy.accept()
            with client, socket.create_connection(backend.getsockname(), timeout=5) as upstream:
                client.settimeout(5)
                head = b''
                while not head.endswith(b'\r\n\r\n'):
                    chunk = client.recv(1)
                    if not chunk or len(head) > 8192:
                        raise ValueError('bad CONNECT')
                    head += chunk
                self.assertTrue(head.startswith(('CONNECT '+target+' HTTP/').encode()))
                client.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                active = [client, upstream]
                while active:
                    ready, _, _ = select.select(active, [], [], 5)
                    if not ready:
                        raise TimeoutError('tunnel')
                    for src in ready:
                        dst = upstream if src is client else client
                        data = src.recv(65536)
                        if not data:
                            active.remove(src)
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                        else:
                            dst.sendall(data)
        w1, w2 = self.worker(serve), self.worker(tunnel)
        records, handshake, errors = ci.inspect_tls('127.0.0.1', backend.getsockname()[1], '1.3', 5, ca_file=self.ca, proxy='127.0.0.1:'+str(proxy.getsockname()[1]))
        self.join(w1)
        self.join(w2)
        self.assertEqual(handshake['path_validation']['status'], 'VALID', handshake)
        self.assertEqual(len(records), 2)
        self.assertFalse(errors, errors)


if __name__ == '__main__':
    unittest.main()
