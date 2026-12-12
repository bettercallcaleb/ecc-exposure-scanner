import re
from collections import Counter

from eccpolicy import algorithm
from eccscan import static_rsa

BASELINE = {
    'version': '1-preview', 'as_of': '2026-12-12',
    'status': 'REFERENCE_ONLY_NOT_ENTERPRISE_APPROVED',
    'rsa_min_bits': 3072, 'rsa_reference_deadline': '2030-12-31',
    'references': [
        'https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111',
        'https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001'
    ],
    'scope': 'Observed local trust path and negotiated TLS only; not enterprise compliance or capability enumeration.'
}
CLASSICAL_KEYS = {'RSA', 'EC', 'DSA', 'Ed25519', 'Ed448'}
RSA_SIGS = {'1.2.840.113549.1.1.' + n for n in ('5','10','11','12','13','14','15','16')}
EC_SIGS = {'1.2.840.10045.4.1', '1.3.101.112', '1.3.101.113'} | {'1.2.840.10045.4.3.' + n for n in ('1','2','3','4')}
CLASSICAL_SIGS = RSA_SIGS | EC_SIGS | {'1.2.840.10040.4.3','2.16.840.1.101.3.4.3.1','2.16.840.1.101.3.4.3.2'}


def assess(row, handshake, certs=()):
    result = {'rsa_leaf': 'UNKNOWN', 'rsa_ca': 'UNKNOWN', 'rsa_gaps': [],
              'key_establishment': 'UNKNOWN', 'authentication': 'UNKNOWN',
              'enterprise_readiness': 'NOT_ASSESSED', 'path_evidence': [],
              'actions': [], 'evidence_issues': []}
    if row.get('status') != 'OBSERVED' or handshake.get('established') is not True or not handshake.get('protocol') or not handshake.get('cipher'):
        return result
    group = handshake.get('key_exchange') or {}
    name = group.get('name')
    alg = algorithm(name)
    tls13 = handshake['protocol'] == 'TLSv1.3' and handshake['cipher'] in {'TLS_AES_128_GCM_SHA256','TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256','TLS_AES_128_CCM_SHA256','TLS_AES_128_CCM_8_SHA256'}
    if alg in {'X25519MLKEM768','ML-KEM-512','ML-KEM-768','ML-KEM-1024'} and not tls13:
        result['evidence_issues'].append('PQC_PROTOCOL_MISMATCH')
    elif alg == 'X25519MLKEM768' and group.get('ecc') is True:
        result['key_establishment'] = 'HYBRID_PQC_OBSERVED'
    elif alg in {'ML-KEM-512','ML-KEM-768','ML-KEM-1024'} and group.get('ecc') is False:
        result['key_establishment'] = 'PQC_OBSERVED'
    elif (alg in {'X25519','X448','P-256','P-384','P-521','secp256k1'} and group.get('ecc') is True) or (isinstance(name,str) and group.get('ecc') is False and (re.fullmatch(r'(?:ffdhe(?:2048|3072|4096|6144|8192)|dh)(?:,\s*\d+\s+bits)?',name,re.I) or (name == 'RSA_STATIC' and static_rsa(handshake['protocol'],handshake['cipher'])))):
        result['key_establishment'] = 'CLASSICAL_ONLY_OBSERVED'
        result['actions'].append('Evaluate supported PQC or hybrid key establishment.')
    path = handshake.get('path_validation') or {}
    chain = path.get('validated_chain') or []
    if path.get('status') != 'VALID' or len(chain) < 2:
        return result
    if not row.get('identity') or path.get('identity') != row['identity']:
        result['evidence_issues'].append('PATH_IDENTITY_MISMATCH')
        return result
    if [c.get('role') for c in chain] != ['leaf'] + ['intermediate']*(len(chain)-2) + ['trust_anchor']:
        return result
    if any(c.get('ca') is not (i != 0) or c.get('signature_used_in_path') is not (i != len(chain)-1) for i,c in enumerate(chain)):
        return result
    def fingerprint(c):
        value = c.get('sha256')
        return value.lower() if isinstance(value,str) else None
    if not certs or fingerprint(chain[0]) != fingerprint(certs[0]):
        result['evidence_issues'].append('PRESENTED_LEAF_MISMATCH')
        return result
    evidence = {}
    for c in [*certs, *chain]:
        fp = fingerprint(c)
        fields = {k:c.get(k) for k in ('ca','public_key','signature','subject','issuer','not_after') if k in c}
        if not fp or any(k in evidence.get(fp,{}) and evidence[fp][k] != v for k,v in fields.items()):
            result['evidence_issues'].append('CERTIFICATE_EVIDENCE_CONFLICT')
            return result
        evidence.setdefault(fp,{}).update(fields)
    if any(k not in certs[0] for k in ('ca','public_key','signature')):
        result['evidence_issues'].append('PRESENTED_LEAF_EVIDENCE_MISSING')
        return result
    for c in chain:
        key = c.get('public_key') or {}
        result['path_evidence'].append({'role':c['role'], 'sha256':c.get('sha256'), 'family':key.get('family'), 'bits':key.get('bits')})
    for label, records in [('rsa_leaf',chain[:1]),('rsa_ca',chain[1:])]:
        states = []
        for c in records:
            key = c.get('public_key') or {}
            bits = key.get('bits')
            if key.get('family') == 'RSA' and key.get('ecc') is False and type(bits) is int and bits > 0:
                if bits < BASELINE['rsa_min_bits']:
                    states.append('GAP_OBSERVED')
                    result['rsa_gaps'].append({'role':c['role'],'bits':bits,'sha256':c.get('sha256')})
                else:
                    states.append('MEETS_RSA_SIZE_BASELINE')
            elif (key.get('family') in {'EC','Ed25519','Ed448'} and key.get('ecc') is True) or (key.get('family') == 'DSA' and key.get('ecc') is False):
                states.append('NOT_RSA')
            else:
                states.append('UNKNOWN')
        result[label] = 'GAP_OBSERVED' if 'GAP_OBSERVED' in states else 'UNKNOWN' if 'UNKNOWN' in states else 'MIXED_CA_RSA_SIZE_BASELINE_MET' if 'MEETS_RSA_SIZE_BASELINE' in states and 'NOT_RSA' in states else 'MEETS_RSA_SIZE_BASELINE' if 'MEETS_RSA_SIZE_BASELINE' in states else 'NOT_APPLICABLE_RSA'
        if result[label] == 'GAP_OBSERVED':
            result['actions'].append('Review RSA '+('leaf' if label=='rsa_leaf' else 'CA')+' replacement against the 2030 reference baseline; consider PQC plans first.')
    peer = handshake.get('peer_signature_type')
    leaf = chain[0].get('public_key') or {}
    peer_matches = isinstance(peer,str) and (
        (leaf.get('family')=='RSA' and re.fullmatch(r'rsa(?:-pss|_(?:pss_(?:rsae|pss)|pkcs1)_sha(?:1|256|384|512))?',peer,re.I))
        or (leaf.get('family')=='EC' and re.fullmatch(r'ecdsa(?:_secp(?:256r1|384r1|521r1|256k1)_sha(?:256|384|512))?',peer,re.I))
        or (leaf.get('family') in {'Ed25519','Ed448','DSA'} and peer.lower()==leaf['family'].lower()))
    if (peer_matches or (not peer and name=='RSA_STATIC' and leaf.get('family')=='RSA' and static_rsa(handshake['protocol'],handshake['cipher']))) and all((c.get('public_key') or {}).get('family') in CLASSICAL_KEYS for c in chain) and all((c.get('signature') or {}).get('oid') in CLASSICAL_SIGS for c in chain[:-1]):
        result['authentication'] = 'CLASSICAL_ONLY_OBSERVED'
        result['actions'].append('Evaluate PQC authentication migration separately from key establishment.')
    return result


def summarize(rows):
    fields = ('rsa_leaf','rsa_ca','key_establishment','authentication')
    return {'baseline': dict(BASELINE), 'listed_observations':len(rows),
            'counts': {f:dict(Counter((r.get('migration_readiness') or {}).get(f,'UNKNOWN') for r in rows)) for f in fields},
            'enterprise_readiness':'NOT_ASSESSED'}


def render(report, esc):
    if 'migration_readiness' not in report:
        return ''
    m = report['migration_readiness']
    cols = ('rsa_leaf','rsa_ca','key_establishment','authentication')
    labels = ('RSA leaf','RSA CA path','Key establishment','Authentication')
    parts = ['<section class="panel section"><h2>Cryptographic Migration Readiness</h2><p>Reference baseline only, not enterprise compliance. RSA 3072-bit target by end of 2030 is separate from PQC migration. Government roadmap: 2031 high-priority systems; 2035 remaining systems. Applicability and system priority require owner review.</p><p>Counts cover listed observations, not unique applications. Unknown and untested observations remain in the denominator. Mixed CA means only RSA members meet the size target; other algorithms require separate evaluation. PQC capability and enterprise readiness are not inferred.</p><div class="tablewrap"><table><thead><tr><th>Dimension</th><th>Observed classification counts</th></tr></thead><tbody>']
    for field,label in zip(cols,labels):
        parts.append('<tr><td>'+esc(label)+'</td><td>'+esc('; '.join(f'{k}: {v}' for k,v in sorted(m['counts'][field].items())) or 'No observations')+'</td></tr>')
    parts.append('</tbody></table></div><div class="tablewrap"><table><thead><tr><th>Observation point</th><th>Endpoint</th>'+''.join('<th>'+esc(x)+'</th>' for x in labels)+'<th>Suggested actions</th></tr></thead><tbody>')
    for r in report['observations']:
        a=r.get('migration_readiness') or {}
        values=[r.get('point'),str(r.get('host') or '')+':'+str(r.get('port') or '')]+[a.get(f,'UNKNOWN') for f in cols]+[' '.join(a.get('actions',[]) + a.get('evidence_issues',[]))]
        parts.append('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in values)+'</tr>')
    parts.append('</tbody></table></div><details><summary>Reference policy and evidence</summary><pre>'+esc(str(m['baseline']))+'</pre></details></section>')
    return ''.join(parts)
