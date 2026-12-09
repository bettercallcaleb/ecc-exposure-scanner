import contextlib
import datetime
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
from cryptography.x509.oid import NameOID

import eccscan as ci


def cert(subject_key, issuer_key, ca=False):
    now = datetime.datetime.now(datetime.timezone.utc)
    return x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test-subject')])).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test-issuer')])).public_key(subject_key.public_key()).serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True).sign(issuer_key, None if isinstance(issuer_key, ed25519.Ed25519PrivateKey) else hashes.SHA256())


class InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec = ec.generate_private_key(ec.SECP256R1())
        cls.ed = ed25519.Ed25519PrivateKey.generate()

    def test_rsa_leaf_ecc_issuer(self):
        result = ci.describe(cert(self.rsa, self.ec))
        self.assertFalse(result['public_key']['ecc'])
        self.assertTrue(result['signature']['ecc'])

    def test_ecc_leaf_rsa_issuer(self):
        result = ci.describe(cert(self.ec, self.rsa))
        self.assertTrue(result['public_key']['ecc'])
        self.assertEqual(result['public_key']['curve'], 'secp256r1')
        self.assertFalse(result['signature']['ecc'])

    def test_rsa_only(self):
        result = ci.describe(cert(self.rsa, self.rsa))
        self.assertFalse(result['public_key']['ecc'])
        self.assertFalse(result['signature']['ecc'])

    def test_ed25519(self):
        result = ci.describe(cert(self.ed, self.ed))
        self.assertTrue(result['public_key']['ecc'])
        self.assertTrue(result['signature']['ecc'])

    def test_bundle_and_private_key_ignored(self):
        a = cert(self.rsa, self.ec).public_bytes(serialization.Encoding.PEM)
        b = cert(self.ec, self.ec, True).public_bytes(serialization.Encoding.PEM)
        private = self.ec.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        records, errors = ci.certificates(a + private + b, 'bundle')
        self.assertEqual(len(records), 2)
        self.assertEqual(errors, [])
        self.assertTrue(records[1]['ca'])
        self.assertNotIn('PRIVATE KEY', json.dumps(records))

    def test_der(self):
        records, errors = ci.certificates(cert(self.ec, self.rsa).public_bytes(serialization.Encoding.DER), 'der')
        self.assertEqual(len(records), 1)
        self.assertFalse(errors)

    def test_bad_input(self):
        self.assertTrue(ci.certificates(b'bad', 'bad')[1])
        self.assertTrue(ci.certificates(b'-----BEGIN CERTIFICATE-----\ninvalid', 'bad')[1])

    def test_tls_rsa_certificate_ecdh(self):
        text = 'New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519, 253 bits\nPeer signature type: RSA-PSS\nVerify return code: 0 (ok)'
        result = ci.parse_handshake(text)
        self.assertTrue(result['established'])
        self.assertTrue(result['key_exchange']['ecc'])
        self.assertEqual(result['peer_signature_type'], 'RSA-PSS')

    def test_hybrid_group(self):
        self.assertTrue(ci.group_info('X25519MLKEM768')['ecc'])
        self.assertFalse(ci.group_info('ffdhe3072')['ecc'])
        self.assertIsNone(ci.group_info('future-unknown')['ecc'])

    def test_failed_handshake(self):
        result = ci.parse_handshake('New, TLSv1.3, Cipher is (NONE)\nServer Temp Key: X25519')
        self.assertFalse(result['established'])
        self.assertIsNone(result['key_exchange']['ecc'])

    def test_offline_no_network_and_nonzero_failure(self):
        with tempfile.TemporaryDirectory() as tmp, patch('eccscan.subprocess.run') as run, contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(tmp) / 'cert.pem'
            path.write_bytes(cert(self.ec, self.rsa).public_bytes(serialization.Encoding.PEM))
            self.assertEqual(ci.main(['--stdout', str(path), str(Path(tmp) / 'missing')]), 2)
            run.assert_not_called()
            report = json.loads(output.getvalue())
            self.assertEqual(len(report['certificates']), 1)
            self.assertEqual(len(report['errors']), 1)


if __name__ == '__main__':
    unittest.main()
