import argparse
import csv
import hashlib
import html
import io
import json
import re
from collections import Counter
from pathlib import Path

MAX_REPORT_BYTES = 64 * 1024 * 1024
EXPOSURES = {'ECC_DETECTED', 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE', 'UNKNOWN'}
FIELDS = ('point', 'platform', 'namespace', 'resource', 'name', 'segment', 'host', 'port', 'identity',
          'scheme', 'proxy', 'proxy_mode', 'requested_version', 'status', 'exposure', 'trust', 'trust_store_id', 'established',
          'protocol', 'cipher', 'key_exchange', 'peer_signature', 'presented_fingerprints', 'validated_fingerprints', 'ready', 'backend_weight', 'service')


def objects(value):
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ValueError('invalid report array')
    return value


def scalar(value):
    return value if isinstance(value, (str, int, bool)) else None


def fingerprints(records):
    values = [r.get('sha256') for r in objects(records)]
    if any(not isinstance(v, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', v) for v in values):
        raise ValueError('invalid certificate fingerprint')
    return [v.lower() for v in values]


def supported_exposure(certs, handshake, path):
    from eccscan import group_info, static_rsa, peer_signature_ecc
    def flags(records, validated=False):
        result = []
        for record in records:
            if not isinstance(record, dict):
                result.append(None)
                continue
            key = record.get('public_key') or {}
            sig = record.get('signature') or {}
            result.append(key.get('ecc') if type(key.get('ecc')) is bool else None)
            if not validated or record.get('signature_used_in_path') is True:
                result.append(sig.get('ecc') if type(sig.get('ecc')) is bool else None)
            elif record.get('signature_used_in_path') is not False:
                result.append(None)
        return result

    values = flags(certs)
    chain = path.get('validated_chain', [])
    if path.get('status') == 'VALID':
        values += flags(chain, validated=True)
    if handshake.get('established') is True and handshake.get('protocol') and handshake.get('cipher'):
        group = handshake.get('key_exchange') or {}
        name = group.get('name')
        inferred = False if name=='RSA_STATIC' and static_rsa(handshake.get('protocol'),handshake.get('cipher')) else group_info(name)['ecc'] if isinstance(name,str) else None
        declared = group.get('ecc')
        values.append(inferred if declared is None or (type(declared) is bool and declared == inferred) else None)
        values.append(peer_signature_ecc(handshake))
    else:
        values.append(None)
    if True in values:
        return 'ECC_DETECTED'
    if certs and chain and path.get('status') == 'VALID' and handshake.get('established') is True and all(v is False for v in values):
        return 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE'
    return 'UNKNOWN'


def normalized(point, platform, row, handshake, certs):
    path = handshake.get('path_validation') or {}
    status = row.get('status', 'UNKNOWN')
    exposure = row.get('ecc_exposure', 'UNKNOWN')
    if exposure not in EXPOSURES:
        exposure = 'UNKNOWN'
    if status not in {'OBSERVED', 'PARTIAL'} or (status != 'OBSERVED' and exposure != 'ECC_DETECTED'):
        exposure = 'UNKNOWN'
    presented = fingerprints(certs)
    validated = fingerprints(path.get('validated_chain', []))
    if exposure != 'UNKNOWN' and supported_exposure(certs, handshake, path) != exposure:
        exposure = 'UNKNOWN'
    result = {key: scalar(row.get(key)) for key in ('namespace', 'resource', 'name', 'segment', 'host', 'port', 'identity', 'scheme', 'proxy', 'proxy_mode')}
    result.update(point=point, platform=platform, status=scalar(status) or 'UNKNOWN', exposure=exposure,
                  trust=scalar(path.get('status')) or 'UNKNOWN', trust_store_id=scalar(path.get('trust_store_id')),
                  trust_source=scalar(path.get('trust_source')),
                  requested_version=scalar(handshake.get('requested_version')),
                  established=handshake.get('established') is True, protocol=scalar(handshake.get('protocol')), cipher=scalar(handshake.get('cipher')),
                  key_exchange=scalar((handshake.get('key_exchange') or {}).get('name')),
                  peer_signature=scalar(handshake.get('peer_signature_type')),
                  presented_fingerprints=presented, validated_fingerprints=validated,
                  ready=row.get('ready') if type(row.get('ready')) is bool else None,
                  backend_weight=row.get('backend_weight') if type(row.get('backend_weight')) is int and 0 <= row['backend_weight'] <= 256 else None,
                  service=scalar(row.get('service')),
                  skip_reason=row.get('skip_reason') if status == 'PLANNED' and row.get('skip_reason') in {'OUTSIDE_SELECTED_PROBE_SCOPE','CONTROL_PLANE_GUARD_STOPPED','COMMAND_BUDGET_EXHAUSTED','TIME_BUDGET_EXHAUSTED','CONSECUTIVE_TLS_FAILURES'} else None)
    return result


def ingest(point, data, digest, policy=None, readiness=False):
    if not isinstance(data, dict) or data.get('schema_version') != 1:
        raise ValueError('unsupported report schema')
    rows = []
    duplicates = 0
    gaps = []
    offline_count = 0
    offline_records = []
    def append_observation(platform, row, handshake, certs):
        normalized_row = normalized(point, platform, row, handshake, certs)
        if policy is not None:
            from eccpolicy import assess
            normalized_row['policy_assessment'] = assess(normalized_row, handshake, certs, policy)
        if readiness:
            from eccreadiness import assess
            normalized_row['migration_readiness'] = assess(normalized_row, handshake, certs)
        rows.append(normalized_row)
        if row.get('ecc_exposure') in EXPOSURES - {'UNKNOWN'} and normalized_row['exposure'] == 'UNKNOWN':
            gaps.append({'reason': 'UNSUPPORTED_EXPOSURE_CLAIM'})
    if 'connections' in data and data.get('platform') in {'openshift', 'kubernetes'}:
        for row in objects(data['connections']):
            append_observation(data['platform'], row, row.get('tls') or {}, row.get('certificates', []))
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
                offline_count += 1
                offline_records.append(cert)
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
            append_observation('endpoint', row, handshakes.get(key, {}), grouped.get(key, []))
        gaps.extend(objects(data.get('errors', [])))
        if offline_count:
            gaps.append({'reason': 'OFFLINE_CERTIFICATE_EVIDENCE_RETAIN_ORIGINAL'})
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
            candidate_row = normalized(point, 'candidate', row, {}, [])
            if readiness:
                from eccreadiness import assess
                candidate_row['migration_readiness'] = assess(candidate_row, {}, [])
            rows.append(candidate_row)
        gaps.extend(objects(data.get('gaps', [])))
    elif 'certificates' in data and 'tls' in data:
        kind = 'legacy_or_certificate_only'
        offline_records = objects(data.get('certificates', []))
        offline_count = len(offline_records)
        gaps.extend(objects(data.get('errors', [])))
        gaps.append({'reason': 'NO_PER_TARGET_COVERAGE_EVIDENCE'})
    else:
        raise ValueError('unrecognized report type')
    counts = Counter(r['exposure'] for r in rows)
    statuses = Counter(r['status'] for r in rows)
    observed = sum(r['status'] == 'OBSERVED' and r['established'] and r['trust'] == 'VALID' and bool(r['validated_fingerprints']) and r['protocol'] is not None for r in rows)
    classified = counts['ECC_DETECTED'] + counts['NO_ECC_DETECTED_IN_OBSERVED_SCOPE']
    source = {'offline_certificate_count': offline_count, 'offline_certificate_fingerprints': fingerprints(offline_records), 'point': point, 'sha256': digest, 'kind': kind, 'connections': len(rows), 'duplicate_inputs': duplicates,
              'observed': observed, 'classified': classified, 'status_counts': dict(statuses),
              'gap_count': len(gaps), 'gap_reasons': dict(Counter(str(g.get('reason') or g.get('error') or 'UNKNOWN') for g in gaps))}
    from eccoutput import PROVENANCE_FIELDS
    prov=data.get('provenance')
    source['provenance']={k:scalar(prov.get(k)) for k in PROVENANCE_FIELDS} if isinstance(prov,dict) else None
    for field in ('control_plane_guard','probe_guard'):
        guard=data.get(field)
        if kind in {'openshift','kubernetes'} and isinstance(guard,dict):
            source[field]={k:scalar(guard.get(k)) if k not in {'min_start_interval_seconds','time_budget_seconds'} else guard.get(k) if type(guard.get(k)) in (int,float) else None for k in ('commands_started','max_commands','min_start_interval_seconds','time_budget_seconds','stop_reason','list_page_size','automatic_retries','transport','request_level_limit','http_requests_started','max_response_bytes','max_inventory_bytes','max_inventory_objects','retry_after_seconds','bytes_received','objects_received') if k in guard}
    return rows, source


def read_inputs(specs, policy=None, readiness=False):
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
        observed, source = ingest(point, parsed, hashlib.sha256(data).hexdigest(), policy, readiness)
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
    changed_fields = ('status', 'exposure', 'trust', 'trust_store_id', 'established', 'protocol', 'cipher', 'key_exchange', 'peer_signature', 'presented_fingerprints', 'validated_fingerprints', 'ready', 'backend_weight', 'service', 'trust_source', 'migration_readiness')
    for key in sorted(left.keys() | right.keys(), key=repr):
        a, b = left.get(key, []), right.get(key, [])
        if len(a) > 1 or len(b) > 1:
            result.append({'status': 'AMBIGUOUS', 'before': a, 'after': b})
        elif not a or not b:
            result.append({'status': 'NEW_OBSERVATION' if b else 'NOT_IN_CURRENT_REPORT', 'before': a, 'after': b})
        else:
            changes = [k for k in changed_fields if a[0].get(k) != b[0].get(k)]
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


def executive_metrics(rows, sources):
    skipped = [r for r in rows if r.get('status') == 'PLANNED' and r.get('skip_reason') == 'OUTSIDE_SELECTED_PROBE_SCOPE']
    eligible = [r for r in rows if not (r.get('status') == 'PLANNED' and r.get('skip_reason') == 'OUTSIDE_SELECTED_PROBE_SCOPE')]
    established = [r for r in eligible if r.get('established') is True]
    ecc = Counter(r.get('exposure') for r in eligible)
    valid = sum(r.get('trust') == 'VALID' and bool(r.get('validated_fingerprints')) for r in established)
    invalid = sum(r.get('trust') == 'NOT_VALIDATED' for r in established)
    gaps = Counter()
    for source in sources:
        gaps.update(source.get('gap_reasons', {}))
    gaps.pop('OUTSIDE_SELECTED_PROBE_SCOPE', None)
    return {'listed':len(rows),'excluded':len(skipped),'eligible':len(eligible),'established':len(established),
            'ecc':ecc['ECC_DETECTED'],'no_ecc':ecc['NO_ECC_DETECTED_IN_OBSERVED_SCOPE'],
            'unknown':len(eligible)-ecc['ECC_DETECTED']-ecc['NO_ECC_DETECTED_IN_OBSERVED_SCOPE'],
            'valid':valid,'not_validated':invalid,'trust_unknown':len(established)-valid-invalid,
            'errors':sum(r.get('status')=='ERROR' for r in eligible),
            'planned':sum(r.get('status')=='PLANNED' for r in eligible),
            'router_limitations':sum(r.get('segment')=='reencrypt_backend' for r in established),
            'other_gap_events':sum(gaps.values()),'gap_reasons':dict(gaps)}


def policy_html(report, esc):
    policy=report.get('risk_policy')
    if not policy:
        return ''
    labels={'P1_CONDITIONAL':'P1 — Confirm deadline applicability','P2':'P2 — Plan replacement','P3':'P3 — Monitor / retain','P4':'P4 — No replacement triggered','NO_ECC_RULE':'No ECC found in tested scope / no ECC rule triggered','UNASSESSED':'Insufficient evidence / no matching rule','SKIPPED':'Intentionally outside scope'}
    counts=Counter((r.get('policy_assessment') or {}).get('decision','UNASSESSED') for r in report['observations'])
    rules={r['id']:r for r in policy['rules']}
    out=['<section class="panel section"><h2>Decision list — preview policy</h2><p>Preview only, not an approved enterprise policy. P1 is conditional: the actual browser and client trust chain must be confirmed. No immediate fix is automatically inferred.</p><p class="note">'+esc(policy['version']+' | '+policy['as_of'])+'</p><div class="tablewrap"><table><thead><tr><th>Decision</th><th>Observations</th></tr></thead><tbody>']
    for key,label in labels.items():
        out.append('<tr><td>'+esc(label)+'</td><td>'+str(counts[key])+'</td></tr>')
    out.append('</tbody></table></div><details><summary>Show action list by connection</summary><div class="tablewrap"><table><thead><tr><th>Resource / observation point</th><th>Connection</th><th>Priority</th><th>Evidence and next action</th></tr></thead><tbody>')
    for row in report['observations']:
        a=row.get('policy_assessment') or {}
        if a.get('decision')=='SKIPPED':
            continue
        matches=[]
        for match in a.get('matches',[]):
            rule=rules[match['rule_id']]
            msg=f"{match['algorithm']} ({match['use']}, {match['evidence']}) — {rule['priority']}: {rule['action']}"
            if rule.get('basis_type')=='internal_assumption':
                msg+=' (Internal precautionary assumption, not a confirmed algorithm break.)'
            if rule.get('deadline'):
                msg+=' Deadline: '+rule['deadline']+'. '+rule['condition']+' Scanner trust source: '+str(row.get('trust_source') or 'not recorded')+'. This is not a determination of browser root-program membership.'
            matches.append(msg)
        if a.get('unmapped_evidence'):
            matches.append('Additional algorithm or role evidence is not mapped; manual review required.')
        if not matches:
            matches.append('No ECC rule triggered in the tested scope; other cryptographic risks are outside this assessment.' if a.get('decision')=='NO_ECC_RULE' else 'No supported policy match; do not infer compliance.')
        out.append('<tr><td>'+esc(str(row.get('name') or row.get('resource') or '')+' / '+str(row.get('point') or ''))+'</td><td>'+esc(str(row.get('host') or '')+':'+str(row.get('port') or ''))+'</td><td>'+esc(labels.get(a.get('decision'),'Unassessed'))+'</td><td>'+'<br>'.join(esc(x) for x in dict.fromkeys(matches))+'</td></tr>')
    out.append('</tbody></table></div></details><details><summary>Risk policy rules and source references</summary><pre>'+esc(json.dumps(policy,indent=2))+'</pre></details></section>')
    return ''.join(out)


def guard_notice(sources, esc):
    stops=[]
    for source in sources:
        for field,label in [('control_plane_guard','Cluster discovery'),('probe_guard','TLS testing')]:
            guard=source.get(field) or {}
            if guard.get('stop_reason'):
                stops.append(f"{source['point']}: {label} stopped to protect the environment ({guard['stop_reason']}). Results are incomplete; review conditions before starting another scan.")
    if not stops:
        return ''
    return '<section class="panel decision section"><h2>Scan stopped for environment protection</h2><ul>'+''.join('<li>'+esc(x)+'</li>' for x in stops)+'</ul></section>'


def export_html(report):
    esc = lambda value: html.escape(str(value), quote=True)
    rows, sources = report['observations'], report['sources']
    m = executive_metrics(rows, sources)
    from eccreadiness import render as readiness_html
    def ratio(n,d):
        return f'{100*n/d:.1f}%' if d else 'N/A'
    def tile(label, value, description):
        return '<article class="tile"><div class="label">'+esc(label)+'</div><div class="metric">'+esc(value)+'</div><p>'+esc(description)+'</p></article>'
    def bar(parts,total):
        return '<div class="bar" role="img" aria-label="'+esc(', '.join(f'{label}: {n}' for label,n,_ in parts))+'">'+''.join(f'<span class="{cls}" style="width:{100*n/total:.4f}%"></span>' for _,n,cls in parts if total and n)+'</div><div class="legend">'+''.join('<span><i class="'+cls+'"></i>'+esc(label)+' <b>'+str(n)+'</b></span>' for label,n,cls in parts)+'</div>'
    def action(label, count, meaning, decision, owner):
        return '<tr>'+''.join('<td>'+esc(v)+'</td>' for v in [label,count,meaning,decision,owner])+'</tr>'
    pending = m['eligible']-m['established']
    decisions = [
        action('Investigate',m['not_validated'],'The scanner could not establish certificate trust with the supplied identity and CA configuration.','Check whether this is expected. Correct certificate or trust configuration if confirmed.','Application / PKI owner'),
        action('Plan migration',m['ecc'],'Current encryption or certificate authentication uses elliptic-curve cryptography.','Assess against the organization’s cryptography policy and post-quantum migration plan. Replace only where required.','Cryptography / security architecture'),
        action('No trust repair indicated',m['valid'],'The certificate chain and expected server identity passed this scanner’s checks.','No certificate-trust repair indicated by this check. Other risks and migration requirements still apply.','Application owner'),
        action('Collect more evidence',m['trust_unknown'],'Certificate trust could not be assessed for an established connection.','Obtain the correct trust evidence and reassess.','PKI owner'),
        action('Complete testing',pending,'An in-scope observation has no established TLS handshake.','Resolve connectivity or missing evidence; do not assume compliance.','Network / application owner'),
        action('Resolve classification',m['unknown'],'The algorithm evidence does not support a definitive classification.','Review the original evidence and retest if necessary.','Security engineering')]
    cols = ('point', 'platform', 'namespace', 'name', 'segment', 'host', 'port', 'status', 'exposure', 'trust', 'trust_source', 'key_exchange', 'ready', 'backend_weight', 'service','skip_reason')
    body = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ECC exposure | Executive dashboard</title>',
            """<style>
:root{color-scheme:light;--ink:#162338;--muted:#52647b;--line:#dbe3ed;--navy:#172d48;--blue:#3978be;--teal:#187c79;--amber:#b66b13;--gray:#a7b1bf}
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:var(--ink);font:15px/1.5 system-ui,-apple-system,sans-serif}main{max-width:1360px;margin:auto;padding:28px}header{background:var(--navy);color:white;padding:28px 32px;border-radius:14px;margin-bottom:20px}header p{margin:6px 0 0;color:#d7e3f0}h1{font-size:32px;line-height:1.2;margin:7px 0}h2{font-size:20px;margin:0 0 13px}h3{font-size:16px;margin:0 0 12px}.eyebrow{font-size:12px;letter-spacing:1.8px;text-transform:uppercase;font-weight:700}.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.tile,.panel{background:white;border:1px solid var(--line);border-radius:12px;padding:20px}.tile .label{font-weight:650;color:var(--muted)}.metric{font-size:36px;line-height:1.2;font-weight:750;font-variant-numeric:tabular-nums;margin:8px 0}.tile p,.note{font-size:13px;color:var(--muted);margin:0}.section{margin-top:18px}.split{display:grid;grid-template-columns:1fr 1fr;gap:14px}.bar{height:14px;background:#e8edf3;border-radius:8px;overflow:hidden;display:flex;margin:14px 0}.bar span{height:100%}.blue{background:var(--blue)}.teal{background:var(--teal)}.amber{background:var(--amber)}.gray{background:var(--gray)}.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:13px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}.legend b{margin-left:4px}.decision{border-left:5px solid var(--amber)}.lead{font-size:21px;margin:0 0 8px}.decision-table td:first-child{font-weight:700;white-space:nowrap}.decision-table td:nth-child(2){font-size:19px;font-weight:700}.actions{margin:0;padding-left:22px}.actions li{padding:5px 0}.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}th{background:#eaf0f7;white-space:nowrap}td{overflow-wrap:anywhere}details{margin-top:16px;background:white;border:1px solid var(--line);border-radius:12px;padding:16px}summary{cursor:pointer;font-weight:650}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}footer{margin:20px 0;color:var(--muted);font-size:12px}@media(max-width:900px){.tiles{grid-template-columns:1fr 1fr}.split{grid-template-columns:1fr}}@media(max-width:500px){main{padding:12px}.tiles{grid-template-columns:1fr}header{padding:20px}}@media print{body{background:white}main{padding:0}.tile,.panel,header{break-inside:avoid}header{color:#162338;background:white;border:1px solid #dbe3ed}header p{color:#52647b}details{display:none}}
</style></head><body><main>""",
            '<header><div class="eyebrow">Management decision brief</div><h1>ECC Exposure | Executive Dashboard</h1><p>What needs attention, what needs planning, and what this scan does not prove.</p></header>',
            guard_notice(sources, esc),
            policy_html(report, esc),
            readiness_html(report, esc),
            '<section class="panel decision"><h2>Do we need to fix anything now?</h2><p class="lead">Immediate remediation requirement: <strong>Not determined by this scan.</strong></p><p>ECC is a widely used encryption and authentication technology. Its presence is not itself a vulnerability. Whether replacement is required depends on your approved cryptography policy, specific security advisories and migration deadlines. Certificate trust exceptions require investigation, not automatic replacement.</p></section>',
            '<div class="tiles section">',
            tile('Investigate certificate trust',m['not_validated'],'The scanner could not confirm the certificate chain and expected server identity.'),
            tile('Assess for migration',m['ecc'],'Observations using elliptic-curve cryptography; assess against your policy.'),
            tile('No trust repair indicated',m['valid'],'Certificate trust checks passed; this does not establish overall security.'),
            tile('Connections tested successfully',f"{m['established']} / {m['eligible']}",'Successful encrypted handshakes out of selected observation rows.'),
            '</div><p class="note section">Counts overlap: a connection can pass certificate trust checks and still require migration planning. These are observation counts, not unique applications or confirmed vulnerabilities.</p>',
            '<section class="panel section"><h2>Who needs to do what?</h2><div class="tablewrap"><table class="decision-table"><thead><tr><th>Action</th><th>Count</th><th>What it means</th><th>Next decision</th><th>Suggested owner</th></tr></thead><tbody>'+''.join(decisions)+'</tbody></table></div></section>',
            '<section class="panel section"><h2>Certificate trust exceptions</h2><p>The connection was established, but the scanner could not verify the certificate against the supplied trust settings and server name. An expected test configuration or missing CA may explain this result. A confirmed production defect must be corrected according to your policy.</p><div class="tablewrap"><table><thead><tr><th>Observation point</th><th>Resource</th><th>Connection</th><th>Next action</th></tr></thead><tbody>']
    for row in rows:
        if row.get('established') is True and row.get('trust') == 'NOT_VALIDATED':
            body.append('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in [row.get('point'),row.get('name') or row.get('resource') or '',str(row.get('host') or '')+':'+str(row.get('port') or ''),'Check expected server identity and trusted CA; correct if confirmed.'])+'</tr>')
    if not m['not_validated']:
        body.append('<tr><td colspan="4">No certificate trust exceptions observed in established connections.</td></tr>')
    body.extend(['</tbody></table></div></section>',
            '<section class="panel section"><h2>How much of the selected scope was tested?</h2>',
            bar([('Encrypted connection established',m['established'],'teal'),('Not established or not tested',pending,'gray')],m['eligible']),
            '<p class="note">A successful connection does not mean certificate trust or migration readiness passed.</p><div class="tablewrap"><table><thead><tr><th>Observation point</th><th>Selected</th><th>Connected</th><th>Uses ECC</th><th>Trust review</th><th>Intentionally skipped</th></tr></thead><tbody>'])
    for source in sources:
        point=source['point']
        x=executive_metrics([r for r in rows if r['point']==point],[source])
        body.append('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in [point,x['eligible'],x['established'],x['ecc'],x['not_validated'],x['excluded']])+'</tr>')
    body.extend(['</tbody></table></div><p class="note">'+esc(f"{m['listed']} listed observation rows; {m['excluded']} intentional scope skips excluded only from executive denominators. {m['errors']} error rows; {m['planned']} other planned rows; {m['other_gap_events']} other gap events. No cross-point or cross-cluster deduplication. These figures do not measure enterprise-wide coverage.")+'</p>',
            '<p class="note">'+esc(f"{m['router_limitations']} established re-encrypt backend observations do not reproduce actual router trust policy. Original strict observation coverage remains {str(report['summary']['observation_coverage_percent'])+'%' if report['summary'].get('observation_coverage_percent') is not None else 'N/A'} of all listed rows.")+'</p></section>',
            '<details><summary>Technical evidence and coverage definitions</summary><h3>Original coverage</h3><pre>'+esc(json.dumps(report['summary'], indent=2))+'</pre>',
            '<h3>Report generation metadata</h3><pre>'+esc(json.dumps(report.get('provenance'),indent=2))+'</pre>',
            '<h3>Source provenance and gaps</h3><pre>'+esc(json.dumps(sources, indent=2))+'</pre>',
            '<h3>Baseline source provenance</h3><pre>'+esc(json.dumps(report.get('baseline_sources',[]),indent=2))+'</pre>',
            '<h3>Connection observations (all rows)</h3><div class="tablewrap"><table><thead><tr>'+''.join('<th>'+esc(k)+'</th>' for k in cols)+'</tr></thead><tbody>'])
    for row in rows:
        body.append('<tr>'+''.join('<td>'+esc(row.get(k) if row.get(k) is not None else '')+'</td>' for k in cols)+'</tr>')
    body.append('</tbody></table></div>')
    if 'comparison' in report:
        body.append('<h3>Comparison</h3><pre>'+esc(json.dumps(report['comparison'], indent=2))+'</pre>')
    body.append('</details><footer>Local-only report • ECC Exposure Scanner • Source digests identify input bytes, not authenticity.</footer></main></body></html>')
    return '\n'.join(body)


def main(argv):
    parser = argparse.ArgumentParser(prog='eccscan report', description='Offline report aggregation')
    import eccoutput
    eccoutput.add_options(parser)
    parser.add_argument('--input', action='append', required=True, metavar='POINT=FILE')
    parser.add_argument('--baseline', action='append', default=[], metavar='POINT=FILE')
    parser.add_argument('--format', choices=['json', 'csv', 'html'], default='json')
    parser.add_argument('--policy', type=Path, help='explicit local preview risk policy (JSON or HTML report)')
    parser.add_argument('--migration-readiness', action='store_true', help='include offline migration reference assessment')
    args = parser.parse_args(argv)
    if args.migration_readiness and args.format == 'csv':
        parser.error('migration readiness requires JSON or HTML')
    if args.policy and args.format == 'csv':
        parser.error('policy assessment requires JSON or HTML')
    if args.baseline and args.format == 'csv':
        parser.error('comparison requires JSON or HTML')
    try:
        from eccpolicy import load
        policy = load(args.policy) if args.policy else None
        rows, sources = read_inputs(args.input, policy, args.migration_readiness)
        report = {'schema_version': 1, 'mode': 'offline_aggregate', 'summary': summary(rows, sources), 'sources': sources, 'observations': rows}
        report['provenance']=eccoutput.provenance(report)
        if args.migration_readiness:
            from eccreadiness import summarize
            report['migration_readiness'] = summarize(rows)
        if policy is not None:
            report['risk_policy'] = policy
        if args.baseline:
            old, old_sources = read_inputs(args.baseline, policy, args.migration_readiness)
            report['baseline_sources'] = old_sources
            report['comparison'] = compare(old, rows)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        parser.exit(2, 'eccscan report: invalid or unreadable input report\n')
    if args.format == 'csv':
        return 0 if eccoutput.emit(args, export_csv(rows), 'csv') else 2
    elif args.format == 'html':
        return 0 if eccoutput.emit(args, export_html(report), 'html') else 2
    else:
        return 0 if eccoutput.emit(args, report) else 2
    return 0

