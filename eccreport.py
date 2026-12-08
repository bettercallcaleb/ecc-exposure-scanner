import argparse
import csv
import hashlib
import html
import io
import json
from collections import Counter
from pathlib import Path

MAX_REPORT_BYTES = 64 * 1024 * 1024
EXPOSURES = {'ECC_DETECTED', 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE', 'UNKNOWN'}
FIELDS = ('point', 'platform', 'namespace', 'resource', 'name', 'segment', 'host', 'port', 'identity',
          'scheme', 'proxy', 'proxy_mode', 'requested_version', 'status', 'exposure', 'trust', 'trust_store_id', 'established',
          'protocol', 'cipher', 'key_exchange', 'peer_signature', 'presented_fingerprints', 'validated_fingerprints')


def objects(value):
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ValueError('invalid report array')
    return value


def scalar(value):
    return value if isinstance(value, (str, int, bool)) else None


def fingerprints(records):
    return [r['sha256'] for r in objects(records) if isinstance(r.get('sha256'), str)]


def normalized(point, platform, row, handshake, certs):
    path = handshake.get('path_validation') or {}
    status = row.get('status', 'UNKNOWN')
    exposure = row.get('ecc_exposure', 'UNKNOWN')
    if exposure not in EXPOSURES:
        exposure = 'UNKNOWN'
    if status not in {'OBSERVED', 'PARTIAL'} or (status != 'OBSERVED' and exposure != 'ECC_DETECTED'):
        exposure = 'UNKNOWN'
    if exposure == 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE' and (path.get('status') != 'VALID' or handshake.get('established') is not True or not path.get('validated_chain')):
        exposure = 'UNKNOWN'
    result = {key: scalar(row.get(key)) for key in ('namespace', 'resource', 'name', 'segment', 'host', 'port', 'identity', 'scheme', 'proxy', 'proxy_mode')}
    result.update(point=point, platform=platform, status=scalar(status) or 'UNKNOWN', exposure=exposure,
                  trust=scalar(path.get('status')) or 'UNKNOWN', trust_store_id=scalar(path.get('trust_store_id')),
                  requested_version=scalar(handshake.get('requested_version')),
                  established=handshake.get('established') is True, protocol=scalar(handshake.get('protocol')), cipher=scalar(handshake.get('cipher')),
                  key_exchange=scalar((handshake.get('key_exchange') or {}).get('name')),
                  peer_signature=scalar(handshake.get('peer_signature_type')),
                  presented_fingerprints=fingerprints(certs), validated_fingerprints=fingerprints(path.get('validated_chain', [])))
    return result


def ingest(point, data, digest):
    if not isinstance(data, dict) or data.get('schema_version') != 1:
        raise ValueError('unsupported report schema')
    rows = []
    duplicates = 0
    gaps = []
    if 'connections' in data and data.get('platform') in {'openshift', 'kubernetes'}:
        for row in objects(data['connections']):
            rows.append(normalized(point, data['platform'], row, row.get('tls') or {}, row.get('certificates', [])))
        gaps.extend(objects(data.get('gaps', [])))
        kind = data['platform']
    elif 'target_results' in data:
        targets = objects(data['target_results'])
        ids = [r.get('target_id') for r in targets]
        if any(type(i) is not int for i in ids) or len(set(ids)) != len(ids):
            raise ValueError('invalid target IDs')
        handshakes = {}
        for h in objects(data.get('tls', [])):
            key = h.get('target_id')
            if key not in ids or key in handshakes:
                raise ValueError('unmatched or duplicate handshake')
            handshakes[key] = h
        grouped = {}
        for cert in objects(data.get('certificates', [])):
            if 'target_id' not in cert:
                continue
            key = cert['target_id']
            if key not in ids:
                raise ValueError('unmatched certificate')
            grouped.setdefault(key, []).append(cert)
        by_id = dict(zip(ids, targets))
        for row in targets:
            key = row['target_id']
            if row.get('status') == 'DUPLICATE':
                original = row.get('duplicate_of')
                previous = by_id.get(original)
                from eccscan import TARGET_SCHEMES
                same = previous and row.get('scheme') in TARGET_SCHEMES and previous.get('scheme') in TARGET_SCHEMES and TARGET_SCHEMES[row['scheme']][1] == TARGET_SCHEMES[previous['scheme']][1] and all(previous.get(k) == row.get(k) for k in ('host', 'port', 'identity', 'proxy'))
                if same and original < key and previous.get('status') != 'DUPLICATE':
                    duplicates += 1
                    continue
                gaps.append({'reason': 'INVALID_DUPLICATE_REFERENCE'})
            rows.append(normalized(point, 'endpoint', row, handshakes.get(key, {}), grouped.get(key, [])))
        gaps.extend(objects(data.get('errors', [])))
        kind = 'endpoint'
    elif data.get('mode') == 'offline_candidate_discovery':
        kind = 'candidate_discovery'
        for candidate in objects(data.get('candidates', [])):
            from eccscan import parse_target
            try:
                host, port, scheme, _ = parse_target(candidate.get('target'))
                row = {'host': host, 'port': port, 'identity': host, 'scheme': scheme, 'status': 'PLANNED'}
            except (ValueError, TypeError):
                row = {'status': 'ERROR'}
            rows.append(normalized(point, 'candidate', row, {}, []))
        gaps.extend(objects(data.get('gaps', [])))
    elif 'certificates' in data and 'tls' in data:
        kind = 'legacy_or_certificate_only'
        gaps.extend(objects(data.get('errors', [])))
        gaps.append({'reason': 'NO_PER_TARGET_COVERAGE_EVIDENCE'})
    else:
        raise ValueError('unrecognized report type')
    counts = Counter(r['exposure'] for r in rows)
    statuses = Counter(r['status'] for r in rows)
    observed = sum(r['status'] == 'OBSERVED' and r['established'] and r['trust'] == 'VALID' and bool(r['validated_fingerprints']) and r['protocol'] is not None for r in rows)
    classified = counts['ECC_DETECTED'] + counts['NO_ECC_DETECTED_IN_OBSERVED_SCOPE']
    source = {'point': point, 'sha256': digest, 'kind': kind, 'connections': len(rows), 'duplicate_inputs': duplicates,
              'observed': observed, 'classified': classified, 'status_counts': dict(statuses),
              'gap_count': len(gaps), 'gap_reasons': dict(Counter(str(g.get('reason') or g.get('error') or 'UNKNOWN') for g in gaps))}
    return rows, source


def read_inputs(specs):
    rows, sources = [], []
    labels = set()
    for spec in specs:
        point, sep, path = spec.partition('=')
        if not sep or not point.strip() or not path or point in labels:
            raise ValueError('each input needs a unique observation point label and path')
        labels.add(point)
        with Path(path).open('rb') as stream:
            data = stream.read(MAX_REPORT_BYTES + 1)
        if len(data) > MAX_REPORT_BYTES:
            raise ValueError('report exceeds size limit')
        parsed = json.loads(data)
        observed, source = ingest(point, parsed, hashlib.sha256(data).hexdigest())
        rows.extend(observed)
        sources.append(source)
    return rows, sources


def summary(rows, sources):
    counts = Counter(r['exposure'] for r in rows)
    observed = sum(s['observed'] for s in sources)
    n = len(rows)
    return {'connections': n, 'duplicate_inputs': sum(s['duplicate_inputs'] for s in sources),
            'observed': observed, 'observation_coverage_percent': round(100 * observed / n, 2) if n else None,
            'exposure_counts': {k: counts[k] for k in sorted(EXPOSURES)},
            'gap_count': sum(s['gap_count'] for s in sources),
            'scope': 'listed connection observations only; gaps and inaccessible resources are not measurable as enterprise-wide coverage'}


def comparison_key(row):
    if not row['host'] or not row['port'] or not row['identity'] or not row['requested_version']:
        return None
    return tuple(row.get(k) for k in ('point', 'platform', 'namespace', 'resource', 'name', 'segment', 'host', 'port', 'identity', 'scheme', 'proxy', 'proxy_mode', 'requested_version'))


def compare(before, after):
    def index(rows):
        result, unknown = {}, []
        for row in rows:
            key = comparison_key(row)
            if key is None:
                unknown.append(row)
            else:
                result.setdefault(key, []).append(row)
        return result, unknown
    left, left_unknown = index(before)
    right, right_unknown = index(after)
    result = []
    changed_fields = ('status', 'exposure', 'trust', 'trust_store_id', 'established', 'protocol', 'cipher', 'key_exchange', 'peer_signature', 'presented_fingerprints', 'validated_fingerprints')
    for key in sorted(left.keys() | right.keys(), key=repr):
        a, b = left.get(key, []), right.get(key, [])
        if len(a) > 1 or len(b) > 1:
            result.append({'status': 'AMBIGUOUS', 'before': a, 'after': b})
        elif not a or not b:
            result.append({'status': 'NEW_OBSERVATION' if b else 'NOT_IN_CURRENT_REPORT', 'before': a, 'after': b})
        else:
            changes = [k for k in changed_fields if a[0][k] != b[0][k]]
            result.append({'status': 'CHANGED' if changes else 'UNCHANGED', 'fields': changes, 'before': a, 'after': b})
    for side, rows in (('before', left_unknown), ('after', right_unknown)):
        for row in rows:
            result.append({'status': 'UNMATCHABLE', side: [row]})
    return result


def csv_cell(value):
    if isinstance(value, list):
        value = ';'.join(value)
    value = '' if value is None else str(value)
    if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')):
        value = "'" + value
    return value


def export_csv(rows):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(FIELDS)
    for row in rows:
        writer.writerow([csv_cell(row.get(k)) for k in FIELDS])
    return out.getvalue()


def export_html(report):
    esc = lambda value: html.escape(str(value), quote=True)
    cols = ('point', 'platform', 'namespace', 'name', 'segment', 'host', 'port', 'status', 'exposure', 'trust', 'key_exchange')
    body = ['<!doctype html><html lang="en"><meta charset="utf-8"><title>ECC inventory</title>',
            '<style>body{font:15px system-ui;margin:2rem;color:#222}table{border-collapse:collapse}td,th{padding:.5rem;border:1px solid #ccc;text-align:left}pre{white-space:pre-wrap}</style>',
            '<h1>ECC inventory</h1><p>Observed algorithm dependencies only; not a vulnerability determination.</p>',
            '<h2>Coverage</h2><pre>'+esc(json.dumps(report['summary'], indent=2))+'</pre>',
            '<h2>Sources and gaps</h2><pre>'+esc(json.dumps(report['sources'], indent=2))+'</pre>',
            '<h2>Connection observations</h2><table><thead><tr>'+''.join('<th>'+esc(k)+'</th>' for k in cols)+'</tr></thead><tbody>']
    for row in report['observations']:
        body.append('<tr>'+''.join('<td>'+esc(row.get(k) if row.get(k) is not None else '')+'</td>' for k in cols)+'</tr>')
    body.append('</tbody></table>')
    if 'comparison' in report:
        body.append('<h2>Comparison</h2><pre>'+esc(json.dumps(report['comparison'], indent=2))+'</pre>')
    body.append('</html>')
    return '\n'.join(body)


def main(argv):
    parser = argparse.ArgumentParser(prog='eccscan report', description='Offline report aggregation')
    parser.add_argument('--input', action='append', required=True, metavar='POINT=FILE')
    parser.add_argument('--baseline', action='append', default=[], metavar='POINT=FILE')
    parser.add_argument('--format', choices=['json', 'csv', 'html'], default='json')
    args = parser.parse_args(argv)
    if args.baseline and args.format == 'csv':
        parser.error('comparison requires JSON or HTML')
    try:
        rows, sources = read_inputs(args.input)
        report = {'schema_version': 1, 'mode': 'offline_aggregate', 'summary': summary(rows, sources), 'sources': sources, 'observations': rows}
        if args.baseline:
            old, old_sources = read_inputs(args.baseline)
            report['baseline_sources'] = old_sources
            report['comparison'] = compare(old, rows)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        parser.exit(2, 'eccscan report: invalid or unreadable input report\n')
    if args.format == 'csv':
        print(export_csv(rows), end='')
    elif args.format == 'html':
        print(export_html(report))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    return 0

