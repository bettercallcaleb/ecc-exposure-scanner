import argparse
import ipaddress
import json
import re
import subprocess
import sys
import ssl
import datetime
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa, dsa, x25519, x448

PEM = re.compile(rb'-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----', re.DOTALL)


def key_info(key):
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {'family': 'EC', 'curve': key.curve.name, 'bits': key.key_size, 'ecc': True}
    if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return {'family': 'Ed25519' if isinstance(key, ed25519.Ed25519PublicKey) else 'Ed448', 'ecc': True}
    if isinstance(key, (x25519.X25519PublicKey, x448.X448PublicKey)):
        return {'family': 'X25519' if isinstance(key, x25519.X25519PublicKey) else 'X448', 'ecc': True}
    if isinstance(key, rsa.RSAPublicKey):
        return {'family': 'RSA', 'bits': key.key_size, 'ecc': False}
    dsa_type = getattr(dsa, 'DSAPublicKey', None)
    if dsa_type is not None and isinstance(key, dsa_type):
        return {'family': 'DSA', 'bits': key.key_size, 'ecc': False}
    return {'family': type(key).__name__, 'ecc': None}


def describe(cert):
    oid = cert.signature_algorithm_oid.dotted_string
    sig_ecc = oid.startswith('1.2.840.10045.4.') or oid in {'1.3.101.112', '1.3.101.113'}
    known_non_ecc = oid.startswith('1.2.840.113549.1.1.') or oid in {'1.2.840.10040.4.3', '2.16.840.1.101.3.4.3.1', '2.16.840.1.101.3.4.3.2'}
    try:
        public_key = key_info(cert.public_key())
    except Exception:
        public_key = {'family': 'unsupported', 'ecc': None}
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = None
    return {'subject': cert.subject.rfc4514_string(), 'issuer': cert.issuer.rfc4514_string(), 'sha256': cert.fingerprint(hashes.SHA256()).hex(), 'not_after': cert.not_valid_after_utc.isoformat(), 'ca': ca, 'public_key': public_key, 'signature': {'oid': oid, 'ecc': True if sig_ecc else False if known_non_ecc else None}}


def certificates(data, source, pem_only=False):
    blocks = PEM.findall(data)
    records, errors = [], []
    if not blocks and not pem_only:
        if b'-----BEGIN' in data:
            return [], [{'source': source, 'error': 'no complete PEM certificate found'}]
        blocks = [data]
    if not blocks:
        return [], [{'source': source, 'error': 'no certificate returned'}]
    for i, block in enumerate(blocks):
        try:
            cert = x509.load_pem_x509_certificate(block) if block.startswith(b'-----BEGIN') else x509.load_der_x509_certificate(block)
            records.append({'source': source, 'index': i, **describe(cert)})
        except Exception as exc:
            errors.append({'source': source, 'index': i, 'error': type(exc).__name__})
    if data.count(b'-----BEGIN CERTIFICATE-----') != len(PEM.findall(data)):
        errors.append({'source': source, 'error': 'incomplete PEM certificate block'})
    return records, errors


def group_info(raw):
    if not raw:
        return {'name': None, 'ecc': None}
    name = raw.strip()
    lower = name.lower()
    if any(x in lower for x in ('x25519', 'x448', 'secp', 'prime256', 'brainpool', 'p-256', 'p-384', 'p-521', 'p256', 'p384', 'p521', 'ecdh')):
        ecc = True
    elif 'ffdhe' in lower or lower.startswith('dh,') or lower == 'dh' or lower in {'mlkem512', 'mlkem768', 'mlkem1024'}:
        ecc = False
    else:
        ecc = None
    return {'name': name, 'ecc': ecc}


def parse_handshake(output):
    def field(pattern):
        match = re.search(pattern, output, re.MULTILINE | re.IGNORECASE)
        return match.group(1).strip() if match else None
    group = field(r'^\s*Negotiated TLS[\d.]+ group:\s*([^\r\n]+)') or field(r'^\s*(?:Server|Peer) Temp Key:\s*([^\r\n]+)')
    protocol = field(r'^New,\s*(TLSv[\d.]+),') or field(r'^\s*Protocol\s*:\s*([^\r\n]+)')
    cipher = field(r'^New,\s*TLSv[\d.]+,\s*Cipher is\s*([^\r\n]+)') or field(r'^\s*Cipher\s*:\s*([^\r\n]+)')
    verify = field(r'^\s*Verify return code:\s*([^\r\n]+)')
    established = bool(protocol and cipher and cipher not in {'(NONE)', '0000', 'NONE'})
    return {'established': established, 'protocol': protocol, 'cipher': cipher, 'key_exchange': group_info(group) if established else group_info(None), 'peer_signature_type': field(r'^\s*Peer signature type:\s*([^\r\n]+)'), 'verify_return_code': verify}


def load_trust(ca_file=None):
    if ca_file:
        data = Path(ca_file).read_bytes()
        blocks = PEM.findall(data)
        if not blocks or data.count(b'-----BEGIN CERTIFICATE-----') != len(blocks):
            raise ValueError('invalid CA bundle')
        anchors = [x509.load_pem_x509_certificate(block) for block in blocks]
        source = 'explicit_ca_bundle'
    else:
        context = ssl.create_default_context()
        anchors = [x509.load_der_x509_certificate(der) for der in context.get_ca_certs(binary_form=True)]
        source = 'system_enumerated_ca_certificates'
    if not anchors:
        raise ValueError('empty trust store')
    unique = {cert.fingerprint(hashes.SHA256()): cert for cert in anchors}
    return list(unique.values()), source


def verify_path(data, identity, ca_file=None, intermediates=()):
    report = {'status': 'UNKNOWN', 'identity': identity, 'policy': 'cryptography_webpki_server', 'revocation': 'NOT_CHECKED', 'aia': 'NOT_FETCHED', 'trust_source': None, 'validated_chain': [], 'error': None}
    try:
        blocks = PEM.findall(data)
        if not blocks or data.count(b'-----BEGIN CERTIFICATE-----') != len(blocks):
            raise ValueError('missing or incomplete presented chain')
        peer = [x509.load_pem_x509_certificate(block) for block in blocks]
        anchors, source = load_trust(ca_file)
        report['trust_source'] = source
        report['trust_anchor_count'] = len(anchors)
        report['trust_store_id'] = hashlib.sha256(b''.join(sorted(c.fingerprint(hashes.SHA256()) for c in anchors))).hexdigest()
        try:
            subject = x509.IPAddress(ipaddress.ip_address(identity))
        except ValueError:
            subject = x509.DNSName(identity.encode('idna').decode('ascii'))
        verifier = PolicyBuilder().store(Store(anchors)).time(datetime.datetime.now(datetime.timezone.utc)).build_server_verifier(subject)
        try:
            chain = verifier.verify(peer[0], peer[1:] + list(intermediates))
        except VerificationError:
            report['status'] = 'NOT_VALIDATED'
            report['error'] = 'no valid path under selected policy and available certificates'
            return report
        report['validated_chain'] = [
            {**describe(cert), 'role': 'trust_anchor' if i == len(chain)-1 else 'leaf' if i == 0 else 'intermediate',
             'signature_used_in_path': i != len(chain)-1}
            for i, cert in enumerate(chain)
        ]
        report['status'] = 'VALID'
    except Exception as exc:
        report['error'] = type(exc).__name__
    return report


def observed_exposure(records, handshake, validation):
    values = [item['public_key']['ecc'] for item in records]
    values += [item['signature']['ecc'] for item in records]
    for item in validation['validated_chain']:
        values.append(item['public_key']['ecc'])
        if item['signature_used_in_path']:
            values.append(item['signature']['ecc'])
    values.append(handshake['key_exchange']['ecc'])
    peer = (handshake.get('peer_signature_type') or '').lower()
    values.append(True if any(x in peer for x in ('ecdsa', 'ed25519', 'ed448')) else False if peer in {'rsa', 'rsa-pss', 'dsa'} else None)
    if True in values:
        return 'ECC_DETECTED'
    if validation['status'] != 'VALID' or not handshake['established'] or None in values:
        return 'UNKNOWN'
    return 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE'


def inspect_tls(host, port, version, timeout, sni=None, ca_file=None, intermediates=()):
    if not host or host.startswith('-') or any(c.isspace() or ord(c) < 32 for c in host):
        raise ValueError('invalid host')
    try:
        address = ipaddress.ip_address(host)
        target = f'[{host}]:{port}' if address.version == 6 else f'{host}:{port}'
        verify_args = ['-verify_ip', host] if not sni else ['-verify_hostname', sni]
    except ValueError:
        if ':' in host or '/' in host:
            raise ValueError('invalid host')
        target = f'{host}:{port}'
        verify_args = ['-verify_hostname', sni or host]
    if sni and (sni.startswith('-') or any(c.isspace() or ord(c) < 32 for c in sni)):
        raise ValueError('invalid SNI')
    args = ['openssl', 's_client', '-connect', target, '-showcerts', *verify_args]
    if sni:
        args += ['-servername', sni]
    elif ':' not in host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            args += ['-servername', host]
    if ca_file:
        args += ['-CAfile', str(ca_file), '-no-CApath', '-no-CAstore']
    if version != 'auto':
        args += ['-tls1_2' if version == '1.2' else '-tls1_3']
    result = subprocess.run(args, input=b'', capture_output=True, timeout=timeout, check=False)
    output = result.stdout.decode('utf-8', 'replace') + '\n' + result.stderr.decode('utf-8', 'replace')
    records, errors = certificates(result.stdout, target, pem_only=True)
    handshake = parse_handshake(output)
    handshake.update({'target': target, 'requested_version': version, 'return_code': result.returncode, 'chain_scope': 'peer-supplied only; trust anchor may be absent', 'trust_note': 'OpenSSL verification reported, not enforced; inspect verify_return_code'})
    if not handshake['established'] or result.returncode:
        errors.append({'source': target, 'error': 'TLS probe did not complete cleanly'})
    if handshake['established'] and handshake['key_exchange']['ecc'] is None:
        errors.append({'source': target, 'error': 'key exchange family unknown'})
    validation = verify_path(result.stdout, sni or host, ca_file, intermediates)
    handshake['path_validation'] = validation
    handshake['ecc_exposure'] = observed_exposure(records, handshake, validation)
    if errors and handshake['ecc_exposure'] != 'ECC_DETECTED':
        handshake['ecc_exposure'] = 'UNKNOWN'
    return records, handshake, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only ECC dependency inventory; not a vulnerability scanner')
    parser.add_argument('files', nargs='*', type=Path)
    parser.add_argument('--tls-host')
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--sni')
    parser.add_argument('--ca-file', type=Path)
    parser.add_argument('--intermediate', action='append', type=Path, default=[])
    parser.add_argument('--require-valid-path', action='store_true')
    parser.add_argument('--tls-version', choices=['auto', '1.2', '1.3'], default='auto')
    parser.add_argument('--timeout', type=float, default=10)
    args = parser.parse_args(argv)
    if not args.files and not args.tls_host:
        parser.error('provide certificate files or an authorized TLS host')
    if not args.tls_host and (args.ca_file or args.intermediate or args.require_valid_path):
        parser.error('TLS verification options require --tls-host')
    if not 1 <= args.port <= 65535 or not 0 < args.timeout <= 120:
        parser.error('invalid port or timeout')
    report = {'schema_version': 1, 'classification': 'algorithm dependency only; no vulnerability determination', 'certificates': [], 'tls': [], 'errors': []}
    for path in args.files:
        try:
            records, errors = certificates(path.read_bytes(), str(path))
            report['certificates'].extend(records)
            report['errors'].extend(errors)
        except OSError as exc:
            report['errors'].append({'source': str(path), 'error': type(exc).__name__})
    if args.tls_host:
        try:
            intermediates = []
            for path in args.intermediate:
                data = path.read_bytes()
                blocks = PEM.findall(data)
                if not blocks or data.count(b'-----BEGIN CERTIFICATE-----') != len(blocks):
                    raise ValueError('invalid intermediate bundle')
                intermediates.extend(x509.load_pem_x509_certificate(block) for block in blocks)
            records, handshake, errors = inspect_tls(args.tls_host, args.port, args.tls_version, args.timeout, args.sni, args.ca_file, intermediates)
            report['certificates'].extend(records)
            report['tls'].append(handshake)
            if args.require_valid_path and handshake['path_validation']['status'] != 'VALID':
                errors.append({'source': args.tls_host, 'error': 'required certificate path not validated'})
            report['errors'].extend(errors)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            report['errors'].append({'source': args.tls_host, 'error': type(exc).__name__})
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return 2 if report['errors'] else 0


if __name__ == '__main__':
    sys.exit(main())
