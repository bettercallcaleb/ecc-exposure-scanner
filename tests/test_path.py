import datetime
import contextlib
import io
import json
from unittest.mock import patch
import ipaddress
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import eccscan as ci


def issue(name, key, issuer, issuer_key, ca, san=None, expired=False):
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-datetime.timedelta(days=3))
        .not_valid_after(now+datetime.timedelta(days=-1 if expired else 1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=not ca, data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False), critical=True))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


class PathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root_key = ec.generate_private_key(ec.SECP256R1())
        cls.inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.root = issue('Root', cls.root_key, None, cls.root_key, True)
        cls.inter = issue('Intermediate', cls.inter_key, cls.root, cls.root_key, True)
        cls.san = [x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]
        cls.leaf = issue('localhost', cls.leaf_key, cls.inter, cls.inter_key, False, cls.san)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ca = Path(self.tmp.name)/'ca.pem'
        self.ca.write_bytes(pem(self.root))
        self.data = pem(self.leaf)+pem(self.inter)

    def test_root_not_presented_and_ecc(self):
        result = ci.verify_path(self.data, 'localhost', self.ca)
        self.assertEqual(result['status'], 'VALID', result)
        self.assertEqual([c['role'] for c in result['validated_chain']], ['leaf', 'intermediate', 'trust_anchor'])
        self.assertTrue(result['validated_chain'][-1]['public_key']['ecc'])
        self.assertFalse(result['validated_chain'][-1]['signature_used_in_path'])
        self.assertTrue(result['validated_chain'][1]['signature']['ecc'])

    def test_missing_intermediate(self):
        self.assertEqual(ci.verify_path(pem(self.leaf), 'localhost', self.ca)['status'], 'NOT_VALIDATED')
        self.assertEqual(ci.verify_path(pem(self.leaf), 'localhost', self.ca, [self.inter])['status'], 'VALID')

    def test_wrong_identity(self):
        self.assertEqual(ci.verify_path(self.data, 'wrong.invalid', self.ca)['status'], 'NOT_VALIDATED')
        self.assertEqual(ci.verify_path(self.data, '127.0.0.1', self.ca)['status'], 'VALID')

    def test_untrusted_root(self):
        other = issue('Other', self.inter_key, None, self.inter_key, True)
        self.ca.write_bytes(pem(other))
        self.assertEqual(ci.verify_path(self.data, 'localhost', self.ca)['status'], 'NOT_VALIDATED')

    def test_expired(self):
        expired = issue('localhost', self.leaf_key, self.inter, self.inter_key, False, self.san, expired=True)
        self.assertEqual(ci.verify_path(pem(expired)+pem(self.inter), 'localhost', self.ca)['status'], 'NOT_VALIDATED')

    def test_invalid_bundle(self):
        self.ca.write_bytes(b'bad')
        self.assertEqual(ci.verify_path(self.data, 'localhost', self.ca)['status'], 'UNKNOWN')

    def test_peer_provided_root_is_not_trusted(self):
        other = issue('Other', self.inter_key, None, self.inter_key, True)
        self.ca.write_bytes(pem(other))
        self.assertEqual(ci.verify_path(self.data+pem(self.root), 'localhost', self.ca)['status'], 'NOT_VALIDATED')

    def test_unknown_not_negative(self):
        records = [ci.describe(self.leaf)]
        handshake = {'established': True, 'key_exchange': {'ecc': False}, 'peer_signature_type': 'RSA-PSS'}
        self.assertEqual(ci.observed_exposure(records, handshake, {'status': 'NOT_VALIDATED', 'validated_chain': []}), 'UNKNOWN')

    def test_exit_code_compatibility(self):
        result = ([], {'path_validation': {'status': 'NOT_VALIDATED'}}, [])
        with patch('eccscan.inspect_tls', return_value=result), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ci.main(['--stdout','--tls-host', 'localhost']), 0)
            self.assertEqual(ci.main(['--stdout','--tls-host', 'localhost', '--require-valid-path']), 2)

    def test_live_tls12(self):
        self.live_loopback('1.2')

    def test_live_tls13(self):
        self.live_loopback('1.3')

    def live_loopback(self, version):
        cert_file = Path(self.tmp.name)/'chain.pem'
        cert_file.write_bytes(self.data)
        key_file = Path(self.tmp.name)/'key.pem'
        key_file.write_bytes(self.leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(5)
            failures = []
            def serve():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(5)
                        with context.wrap_socket(conn, server_side=True) as tls:
                            tls.recv(1)
                            try:
                                tls.unwrap().close()
                            except OSError:
                                pass
                except Exception as exc:
                    failures.append(exc)
            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            records, handshake, errors = ci.inspect_tls('127.0.0.1', listener.getsockname()[1], version, 5, 'localhost', self.ca)
            worker.join(6)
            self.assertFalse(worker.is_alive())
            self.assertFalse(failures)
            self.assertEqual(handshake['protocol'], 'TLSv'+version)
            self.assertEqual(len(records), 2)
            self.assertEqual(handshake['path_validation']['status'], 'VALID', handshake)
            self.assertEqual(len(handshake['path_validation']['validated_chain']), 3)
            self.assertEqual(handshake['ecc_exposure'], 'ECC_DETECTED')
            self.assertFalse(errors, errors)


if __name__ == '__main__':
    unittest.main()

