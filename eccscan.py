import argparse
import ipaddress
import json
import re
import subprocess
import sys
import ssl
import datetime
import hashlib
from urllib.parse import urlsplit
from urllib.request import getproxies_environment, proxy_bypass_environment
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


STATIC_RSA_CIPHERS = {
    'AES128-SHA', 'AES256-SHA', 'AES128-SHA256', 'AES256-SHA256',
    'AES128-GCM-SHA256', 'AES256-GCM-SHA384', 'AES128-CCM', 'AES256-CCM',
    'AES128-CCM8', 'AES256-CCM8', 'CAMELLIA128-SHA', 'CAMELLIA256-SHA',
    'CAMELLIA128-SHA256', 'CAMELLIA256-SHA256', 'ARIA128-GCM-SHA256',
    'ARIA256-GCM-SHA384', 'NULL-SHA', 'NULL-SHA256', 'NULL-MD5',
}

def static_rsa(protocol, cipher):
    return protocol in {'TLSv1','TLSv1.1','TLSv1.2'} and cipher in STATIC_RSA_CIPHERS

def peer_signature_ecc(handshake):
    peer=(handshake.get('peer_signature_type') or '').lower()
    if any(x in peer for x in ('ecdsa','ed25519','ed448')):
        return True
    if peer in {'rsa','rsa-pss','dsa'} or re.fullmatch(r'rsa_(?:pss_(?:rsae|pss)|pkcs1)_sha(?:1|256|384|512)',peer):
        return False
    if not peer and (handshake.get('key_exchange') or {}).get('name')=='RSA_STATIC' and static_rsa(handshake.get('protocol'),handshake.get('cipher')):
        return False
    return None

def parse_handshake(output):
    def field(pattern):
        match = re.search(pattern, output, re.MULTILINE | re.IGNORECASE)
        return match.group(1).strip() if match else None
    group = field(r'^\s*Negotiated TLS[\d.]+ group:\s*([^\r\n]+)') or field(r'^\s*(?:Server|Peer) Temp Key:\s*([^\r\n]+)')
    protocol = field(r'^New,\s*(TLSv[\d.]+),') or field(r'^\s*Protocol\s*:\s*([^\r\n]+)')
    cipher = field(r'^New,\s*TLSv[\d.]+,\s*Cipher is\s*([^\r\n]+)') or field(r'^\s*Cipher\s*:\s*([^\r\n]+)')
    verify = field(r'^\s*Verify return code:\s*([^\r\n]+)')
    established = bool(protocol and cipher and cipher not in {'(NONE)', '0000', 'NONE'})
    kex={'name':'RSA_STATIC','ecc':False,'basis':'negotiated_cipher'} if established and not group and static_rsa(protocol,cipher) else group_info(group) if established else group_info(None)
    return {'established': established, 'protocol': protocol, 'cipher': cipher, 'key_exchange': kex, 'peer_signature_type': field(r'^\s*Peer signature type:\s*([^\r\n]+)'), 'verify_return_code': verify}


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
    values.append(peer_signature_ecc(handshake))
    if True in values:
        return 'ECC_DETECTED'
    if validation['status'] != 'VALID' or not handshake['established'] or None in values:
        return 'UNKNOWN'
    return 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE'


TARGET_SCHEMES = {
    'https': (443, None), 'wss': (443, None), 'tls': (443, None), 'ldaps': (636, None),
    'smtps': (465, None), 'amqps': (5671, None), 'imaps': (993, None),
    'pop3s': (995, None), 'smtp': (587, 'smtp'), 'ldap': (389, 'ldap'),
    'imap': (143, 'imap'), 'pop3': (110, 'pop3'),
    'postgresql': (5432, 'postgres'), 'mysql': (3306, 'mysql'),
    'nntp': (119, 'nntp'), 'ftps': (21, 'ftp'),
}


def normalized_host(host):
    if not host or any(c.isspace() or ord(c) < 32 for c in host) or '%' in host:
        raise ValueError('invalid hostname')
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        host = host.encode('idna').decode('ascii').lower()
        if len(host) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.rstrip('.').split('.')):
            raise ValueError('invalid hostname')
        return host


def parse_target(raw):
    if not raw or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ValueError('invalid target')
    try:
        ip = ipaddress.ip_address(raw)
        return str(ip), 443, 'tls', None
    except ValueError:
        pass
    explicit = '://' in raw
    parsed = urlsplit(raw if explicit else '//' + raw)
    scheme = parsed.scheme.lower() if explicit else 'tls'
    if scheme not in TARGET_SCHEMES or parsed.username is not None or parsed.password is not None:
        raise ValueError('unsupported scheme or credentials in target')
    if (parsed.path and scheme != 'https') or parsed.query or parsed.fragment:
        raise ValueError('unsupported path, query or fragment')
    host = normalized_host(parsed.hostname)
    default_port, starttls = TARGET_SCHEMES[scheme]
    port = parsed.port if parsed.port is not None else default_port
    if not 1 <= port <= 65535:
        raise ValueError('invalid port')
    return host, port, scheme, starttls


def authority(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def proxy_address(raw):
    if any(c.isspace() or ord(c) < 32 for c in raw):
        raise ValueError('invalid proxy')
    parsed = urlsplit(raw if '://' in raw else 'http://' + raw)
    if parsed.scheme != 'http' or parsed.username is not None or parsed.password is not None or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
        raise ValueError('unsupported proxy configuration')
    host = normalized_host(parsed.hostname)
    port = parsed.port if parsed.port is not None else 8080
    if not 1 <= port <= 65535:
        raise ValueError('invalid proxy port')
    return authority(host, port)


def select_proxy(host, port, explicit=None, use_env=False):
    if explicit:
        return proxy_address(explicit), 'explicit_http_connect'
    if not use_env:
        return None, 'direct'
    proxies = getproxies_environment()
    if proxy_bypass_environment(authority(host, port), proxies):
        return None, 'environment_no_proxy'
    configured = proxies.get('https') or proxies.get('all') or proxies.get('http')
    if configured:
        return proxy_address(configured), 'environment_http_connect'
    return None, 'environment_no_proxy_configured'


def inspect_tls(host, port, version, timeout, sni=None, ca_file=None, intermediates=(), starttls=None, proxy=None):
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
    if starttls:
        args += ['-starttls', starttls]
    if proxy:
        args += ['-proxy', proxy]
    if ca_file:
        args += ['-CAfile', str(ca_file), '-no-CApath', '-no-CAstore']
    if version != 'auto':
        args += ['-tls1_2' if version == '1.2' else '-tls1_3']
    result = subprocess.run(args, input=b'', capture_output=True, timeout=timeout, check=False)
    return analyze_tls_result(result, target, sni or host, version, ca_file, intermediates)


def analyze_tls_result(result, target, identity, version, ca_file=None, intermediates=()):
    output = result.stdout.decode('utf-8', 'replace') + '\n' + result.stderr.decode('utf-8', 'replace')
    records, errors = certificates(result.stdout, target, pem_only=True)
    handshake = parse_handshake(output)
    handshake.update({'target': target, 'requested_version': version, 'return_code': result.returncode, 'chain_scope': 'peer-supplied only; trust anchor may be absent', 'trust_note': 'OpenSSL verification reported, not enforced; inspect verify_return_code'})
    if not handshake['established'] or result.returncode:
        errors.append({'source': target, 'error': 'TLS probe did not complete cleanly'})
    if handshake['established'] and handshake['key_exchange']['ecc'] is None:
        errors.append({'source': target, 'error': 'key exchange family unknown'})
    validation = verify_path(result.stdout, identity, ca_file, intermediates)
    handshake['path_validation'] = validation
    handshake['ecc_exposure'] = observed_exposure(records, handshake, validation)
    if errors and handshake['ecc_exposure'] != 'ECC_DETECTED':
        handshake['ecc_exposure'] = 'UNKNOWN'
    return records, handshake, errors


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == 'report':
        import eccreport
        return eccreport.main(argv[1:])
    parser = argparse.ArgumentParser(description='Read-only ECC dependency inventory; not a vulnerability scanner')
    import eccoutput
    eccoutput.add_options(parser)
    parser.add_argument('files', nargs='*', type=Path)
    parser.add_argument('--tls-host')
    parser.add_argument('--discover-config', action='append', type=Path, default=[])
    parser.add_argument('--profile', action='append', choices=['github-copilot'], default=[])
    parser.add_argument('--emit-targets', action='store_true')
    platform = parser.add_mutually_exclusive_group()
    platform.add_argument('--openshift', action='store_true')
    platform.add_argument('--kubernetes', action='store_true')
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument('-n', '--namespace', action='append', default=[])
    scope.add_argument('--accessible-namespaces', action='store_true')
    scope.add_argument('--all-namespaces', action='store_true')
    parser.add_argument('--api-transport', choices=['cli','strict'], default='cli')
    parser.add_argument('--api-server')
    parser.add_argument('--api-ca-file', type=Path)
    parser.add_argument('--api-token-file', type=Path)
    parser.add_argument('--discover-only', action='store_true')
    parser.add_argument('--probe-scope', choices=['all','frontend','internal'], default='all', help='cluster connection segments to probe; other rows remain planned')
    parser.add_argument('--target', action='append', default=[])
    parser.add_argument('--targets-file', action='append', type=Path, default=[])
    proxy_group = parser.add_mutually_exclusive_group()
    proxy_group.add_argument('--proxy')
    proxy_group.add_argument('--proxy-env', action='store_true')
    proxy_group.add_argument('--direct', action='store_true')
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--sni')
    parser.add_argument('--ca-file', type=Path)
    parser.add_argument('--intermediate', action='append', type=Path, default=[])
    parser.add_argument('--require-valid-path', action='store_true')
    parser.add_argument('--tls-version', choices=['auto', '1.2', '1.3'], default='auto')
    parser.add_argument('--timeout', type=float, default=10)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535 or not 0 < args.timeout <= 120:
        parser.error('invalid port or timeout')
    api_options=bool(args.api_server or args.api_ca_file or args.api_token_file or args.api_transport!='cli')
    if api_options and not (args.openshift or args.kubernetes):
        parser.error('API transport options require cluster mode')
    if args.api_transport=='strict':
        if not (args.api_server and args.api_ca_file and args.api_token_file and (args.namespace or args.all_namespaces or args.accessible_namespaces)):
            parser.error('strict mode requires explicit API origin, CA file, token file and namespace scope')
        from eccapi import endpoint
        try:
            endpoint(args.api_server)
        except ValueError:
            parser.error('invalid strict API origin')
    elif api_options:
        parser.error('API credentials require --api-transport strict')
    if args.discover_config or args.profile:
        if args.openshift or args.kubernetes or args.files or args.target or args.targets_file or args.tls_host or args.namespace or args.accessible_namespaces or args.all_namespaces or args.discover_only or args.probe_scope != 'all' or args.ca_file or args.intermediate or args.proxy or args.proxy_env or args.direct or args.sni or args.port != 443 or args.require_valid_path or args.tls_version != 'auto':
            parser.error('offline discovery cannot be combined with scan options')
        import eccdiscover
        result = eccdiscover.discover(args.discover_config, args.profile)
        if args.emit_targets:
            if not eccoutput.emit(args, ''.join(row['target']+'\n' for row in result['candidates']), 'txt'):
                return 2
        elif not eccoutput.emit(args, result):
            return 2
        return 2 if result['gaps'] or not result['candidates'] else 0
    if args.emit_targets:
        parser.error('--emit-targets requires offline discovery')
    if args.openshift or args.kubernetes:
        if args.files or args.tls_host or args.target or args.targets_file or args.sni or args.port != 443 or args.intermediate:
            parser.error('Cluster mode cannot be combined with explicit targets or intermediate bundles')
        import eccshift
        from eccapi import local_scan_lock
        try:
            with local_scan_lock():
                result = eccshift.run(args)
        except OSError:
            print('eccscan: cluster scan refused or local lock unavailable', file=sys.stderr)
            return 2
        if not eccoutput.emit(args, result):
            return 2
        incomplete = bool(result['gaps']) or any(r['status'] in {'ERROR', 'PARTIAL'} for r in result['connections'])
        return 2 if incomplete else 0
    if args.namespace or args.accessible_namespaces or args.all_namespaces or args.discover_only or args.probe_scope != 'all':
        parser.error('Cluster options require --openshift or --kubernetes')
    has_targets = bool(args.target or args.targets_file)
    if args.tls_host and has_targets:
        parser.error('use --tls-host or batch targets, not both')
    if has_targets and (args.sni or args.port != 443):
        parser.error('--sni and --port are only supported with --tls-host; use a target URL with a port')
    if not args.files and not args.tls_host and not has_targets:
        parser.error('provide certificate files or an authorized TLS host')
    if not (args.tls_host or has_targets) and (args.ca_file or args.intermediate or args.require_valid_path or args.proxy or args.proxy_env or args.direct):
        parser.error('TLS verification options require a network target')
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
    if args.tls_host or has_targets:
        targets = [(None, raw) for raw in args.target]
        for file in args.targets_file:
            try:
                for line in file.read_text(encoding='utf-8').splitlines():
                    line = line.strip()
                    if line and not line.startswith('#'):
                        targets.append((None, line))
            except (OSError, UnicodeError) as exc:
                report['errors'].append({'source': 'targets_file', 'error': type(exc).__name__})
        if args.tls_host:
            targets = [('legacy', args.tls_host)]
        try:
            intermediates = []
            for path in args.intermediate:
                data = path.read_bytes()
                blocks = PEM.findall(data)
                if not blocks or data.count(b'-----BEGIN CERTIFICATE-----') != len(blocks):
                    raise ValueError('invalid intermediate bundle')
                intermediates.extend(x509.load_pem_x509_certificate(block) for block in blocks)
        except (OSError, ValueError) as exc:
            report['errors'].append({'source': 'intermediate_bundle', 'error': type(exc).__name__})
            report['target_results'] = [{'target_id': i, 'status': 'ERROR', 'ecc_exposure': 'UNKNOWN', 'error': 'PREFLIGHT_FAILED'} for i, _ in enumerate(targets, 1)]
            eccoutput.emit(args, report)
            return 2
        seen = {}
        report['target_results'] = []
        for index, (mode, raw) in enumerate(targets, 1):
            row = {'target_id': index, 'status': 'UNKNOWN', 'ecc_exposure': 'UNKNOWN'}
            report['target_results'].append(row)
            source = f'target:{index}'
            try:
                if mode == 'legacy':
                    host, port, scheme, upgrade = normalized_host(raw), args.port, 'tls', None
                else:
                    host, port, scheme, upgrade = parse_target(raw)
                identity = normalized_host(args.sni) if args.sni else host
                row.update({'host': host, 'port': port, 'scheme': scheme, 'identity': identity})
                proxy, proxy_mode = select_proxy(host, port, args.proxy, args.proxy_env or (has_targets and not args.direct))
                row.update({'proxy_mode': proxy_mode, 'proxy': proxy})
                key = (host, port, upgrade, identity, proxy, args.tls_version)
                if key in seen:
                    row['status'] = 'DUPLICATE'
                    row['duplicate_of'] = seen[key]
                    continue
                seen[key] = index
                if mode == 'legacy' and not proxy and not upgrade:
                    records, handshake, errors = inspect_tls(host, port, args.tls_version, args.timeout, args.sni, args.ca_file, intermediates)
                else:
                    records, handshake, errors = inspect_tls(host, port, args.tls_version, args.timeout, args.sni, args.ca_file, intermediates, starttls=upgrade, proxy=proxy)
                handshake.update({'target_id': index, 'scheme': scheme, 'proxy_mode': proxy_mode, 'proxy': proxy, 'upstream_visibility': 'UNKNOWN' if proxy else 'DIRECT_CONNECTION_OBSERVED'})
                report['certificates'].extend({**record, 'target_id': index} for record in records)
                report['tls'].append(handshake)
                row['ecc_exposure'] = handshake.get('ecc_exposure', 'UNKNOWN')
                row['status'] = 'PARTIAL' if errors or handshake['path_validation']['status'] != 'VALID' else 'OBSERVED'
                if args.require_valid_path and handshake['path_validation']['status'] != 'VALID':
                    errors.append({'source': source, 'error': 'required certificate path not validated'})
                report['errors'].extend({**error, 'target_id': index} for error in errors)
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                row['status'] = 'ERROR'
                row['error'] = type(exc).__name__
                report['errors'].append({'source': source, 'error': type(exc).__name__})
        if not targets:
            report['errors'].append({'source': 'targets', 'error': 'empty target list'})
    if not eccoutput.emit(args, report):
        return 2
    return 2 if report['errors'] else 0


if __name__ == '__main__':
    sys.exit(main())
