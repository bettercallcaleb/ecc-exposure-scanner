import json
import hashlib
import re
from pathlib import Path

PRIORITIES = ('P1','P2','P3','P4')
USES = {'ca_key','leaf_key','key_exchange','peer_signature','certificate_signature'}
ALIASES = {
    'p256':'P-256','secp256r1':'P-256','prime256v1':'P-256',
    'p384':'P-384','secp384r1':'P-384','p521':'P-521','secp521r1':'P-521',
    'secp256k1':'secp256k1','x25519':'X25519','x448':'X448','ed25519':'Ed25519','ed448':'Ed448',
    'x25519mlkem768':'X25519MLKEM768','mlkem512':'ML-KEM-512','mlkem768':'ML-KEM-768','mlkem1024':'ML-KEM-1024',
    'mldsa44':'ML-DSA-44','mldsa65':'ML-DSA-65','mldsa87':'ML-DSA-87','slhdsa':'SLH-DSA',
}

def algorithm(value):
    if not isinstance(value,str):
        return None
    value=re.sub(r',\s*\d+\s+bits$','',value.strip(),flags=re.I)
    name=re.sub(r'[-_]','',value.lower())
    if name in ALIASES:
        return ALIASES[name]
    m=re.fullmatch(r'ecdsa_(secp256r1|secp384r1|secp521r1|secp256k1)_sha(?:256|384|512)',value.lower())
    return ALIASES[m.group(1)] if m else None

def load(path):
    with Path(path).open('rb') as stream:
        raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024:
        raise ValueError('policy too large')
    data=json.loads(raw)
    if not isinstance(data,dict) or not all(isinstance(data.get(k),str) and data[k] for k in ('version','as_of','status')):
        raise ValueError('invalid policy metadata')
    rules=data.get('rules')
    if not isinstance(rules,list) or not rules:
        raise ValueError('invalid rules')
    ids=set()
    for rule in rules:
        if not isinstance(rule,dict) or not all(isinstance(rule.get(k),str) and rule[k] for k in ('id','action','basis')):
            raise ValueError('invalid rule')
        if rule['id'] in ids or rule.get('priority') not in PRIORITIES:
            raise ValueError('invalid rule identifier or priority')
        ids.add(rule['id'])
        for field in ('algorithms','uses','sources'):
            if not isinstance(rule.get(field),list) or (not rule[field] and not (field=='sources' and rule.get('basis_type')=='internal_assumption')) or not all(isinstance(x,str) and x for x in rule[field]):
                raise ValueError('invalid rule list')
        if not set(rule['uses'])<=USES or not all(algorithm(a)==a for a in rule['algorithms']):
            raise ValueError('invalid rule selector')
        if rule['priority']=='P1' and not (isinstance(rule.get('condition'),str) and rule['condition'] and isinstance(rule.get('deadline'),str) and rule['deadline']):
            raise ValueError('P1 requires applicability and deadline')
        for field in ('condition','deadline'):
            if rule.get(field) is not None and not isinstance(rule[field],str):
                raise ValueError('invalid rule context')
    data['sha256']=hashlib.sha256(raw).hexdigest()
    return data

def assess(row, handshake, certs, policy):
    if row['status']=='PLANNED' and row.get('skip_reason')=='OUTSIDE_SELECTED_PROBE_SCOPE':
        return {'decision':'SKIPPED','matches':[],'unmapped_evidence':[]}
    if row['status'] not in ('OBSERVED','PARTIAL'):
        return {'decision':'UNASSESSED','matches':[],'unmapped_evidence':[]}
    evidence=set()
    unknown=set()
    def add(value,use,origin,is_ecc=False):
        alg=algorithm(value)
        if alg:
            evidence.add((alg,use,origin))
        else:
            name=value.strip().lower() if isinstance(value,str) else ''
            known_non_ecc=(
                (use in {'ca_key','leaf_key'} and name in {'rsa','dsa'}) or
                (use=='key_exchange' and bool(re.fullmatch(r'(?:ffdhe(?:2048|3072|4096|6144|8192)|dh)(?:,\s*\d+\s+bits)?',name))) or
                (use=='peer_signature' and bool(re.fullmatch(r'(?:rsa|rsa-pss|dsa|rsa_pss_(?:rsae|pss)_sha(?:256|384|512)|rsa_pkcs1_sha(?:1|256|384|512))',name)))
            )
            if is_ecc or not known_non_ecc:
                unknown.add((use,origin))
    path=handshake.get('path_validation') or {}
    if not certs or path.get('status')!='VALID' or not path.get('validated_chain'):
        unknown.add(('certificate_path','incomplete'))
    chain=path.get('validated_chain',[]) if path.get('status')=='VALID' else []
    for origin,records in [('presented',certs),('locally_validated',chain)]:
        for cert in records:
            key=cert.get('public_key') or {}
            ca=cert.get('ca')
            use='ca_key' if ca is True else 'leaf_key' if ca is False else None
            if use:
                add(key.get('curve') or key.get('family'),use,origin,key.get('ecc') is True)
            else:
                unknown.add(('certificate_role',origin))
            sig=cert.get('signature') or {}
            if origin=='locally_validated' and cert.get('signature_used_in_path') is False:
                continue
            oid=sig.get('oid')
            if oid in ('1.3.101.112','1.3.101.113'):
                add('Ed25519' if oid.endswith('112') else 'Ed448','certificate_signature',origin)
            elif sig.get('ecc') is True:
                unknown.add(('certificate_signature_curve',origin))
            elif sig.get('ecc') is not False or not isinstance(oid,str) or not (oid.startswith('1.2.840.113549.1.1.') or oid in {'1.2.840.10040.4.3','2.16.840.1.101.3.4.3.1','2.16.840.1.101.3.4.3.2'}):
                unknown.add(('certificate_signature','unmapped_'+origin))
    if handshake.get('established') is True and handshake.get('protocol') and handshake.get('cipher'):
        group=handshake.get('key_exchange') or {}
        from eccscan import static_rsa
        rsa_static=group.get('name')=='RSA_STATIC' and group.get('ecc') is False and static_rsa(handshake.get('protocol'),handshake.get('cipher'))
        if not rsa_static:
            add(group.get('name'),'key_exchange','negotiated',group.get('ecc') is True)
        sig=handshake.get('peer_signature_type')
        if sig or not rsa_static:
            add(sig,'peer_signature','negotiated',isinstance(sig,str) and sig.lower().startswith(('ecdsa','ed25519','ed448')))
    else:
        unknown.add(('handshake','incomplete'))
    matches=[]
    for alg,use,origin in sorted(evidence):
        applicable=[r for r in policy['rules'] if alg in r['algorithms'] and use in r['uses']]
        if not applicable:
            unknown.add((use,origin))
        for rule in applicable:
            matches.append({'rule_id':rule['id'],'algorithm':alg,'use':use,'evidence':origin,'priority':rule['priority'],'conditional':rule['priority']=='P1'})
    highest=min((m['priority'] for m in matches),default=None)
    if row.get('exposure')=='ECC_DETECTED' and not any(not m['algorithm'].startswith(('ML-KEM-','ML-DSA-','SLH-DSA')) for m in matches):
        unknown.add(('ecc_exposure','unmapped_positive'))
    decision='P1_CONDITIONAL' if highest=='P1' else highest if highest and highest!='P4' else 'P4' if highest=='P4' and not unknown and row.get('exposure')!='UNKNOWN' and row.get('established') is True and row.get('trust')=='VALID' else 'UNASSESSED'
    if not matches and not unknown and row.get('exposure')=='NO_ECC_DETECTED_IN_OBSERVED_SCOPE' and row.get('established') is True and row.get('trust')=='VALID':
        decision='NO_ECC_RULE'
    return {'decision':decision,'matches':matches,'unmapped_evidence':[{'use':u,'evidence':e} for u,e in sorted(unknown)]}
