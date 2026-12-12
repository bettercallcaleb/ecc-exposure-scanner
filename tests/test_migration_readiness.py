import copy
import unittest
from eccreport import ingest, compare, export_html, summary
from eccreadiness import summarize
from test_report import sample


def fixture():
    d = sample()
    hs = d['tls'][0]
    hs['key_exchange'] = {'name':'X25519, 253 bits','ecc':True}
    hs['peer_signature_type'] = 'RSA-PSS'
    hs['path_validation']['validated_chain'] = [
        {'sha256': 'a'*64, 'role':'leaf','ca':False,'signature_used_in_path':True,'public_key':{'family':'RSA','bits':2048,'ecc':False},'signature':{'oid':'1.2.840.113549.1.1.11','ecc':False}},
        {'sha256': 'b'*64, 'role':'trust_anchor','ca':True,'signature_used_in_path':False,'public_key':{'family':'RSA','bits':4096,'ecc':False},'signature':{'oid':'1.2.840.113549.1.1.11','ecc':False}}]
    hs['path_validation']['identity'] = d['target_results'][0]['identity']
    d['certificates'][0].update(copy.deepcopy(hs['path_validation']['validated_chain'][0]))
    return d


class MigrationReadinessTests(unittest.TestCase):
    def assess(self,d):
        rows, _ = ingest('dev',d,'digest',readiness=True)
        return rows[0]['migration_readiness']

    def test_rsa_and_classical(self):
        a = self.assess(fixture())
        self.assertEqual(a['rsa_leaf'],'GAP_OBSERVED')
        self.assertEqual(a['rsa_ca'],'MEETS_RSA_SIZE_BASELINE')
        self.assertEqual(a['authentication'],'CLASSICAL_ONLY_OBSERVED')
        self.assertEqual(a['key_establishment'],'CLASSICAL_ONLY_OBSERVED')

    def test_hybrid_is_not_authentication(self):
        d=fixture()
        d['tls'][0]['key_exchange']={'name':'X25519MLKEM768','ecc':True}
        a=self.assess(d)
        self.assertEqual(a['key_establishment'],'HYBRID_PQC_OBSERVED')
        self.assertEqual(a['authentication'],'CLASSICAL_ONLY_OBSERVED')

    def test_ca_gap_and_leaf_3072(self):
        d=fixture()
        chain=d['tls'][0]['path_validation']['validated_chain']
        chain[0]['public_key']['bits']=3072
        d['certificates'][0]['public_key']['bits']=3072
        chain[1]['public_key']['bits']=2048
        a=self.assess(d)
        self.assertEqual(a['rsa_leaf'],'MEETS_RSA_SIZE_BASELINE')
        self.assertEqual(a['rsa_ca'],'GAP_OBSERVED')

    def test_unknown_and_invalid_path(self):
        d=fixture()
        d['tls'][0]['path_validation']['status']='NOT_VALIDATED'
        a=self.assess(d)
        self.assertEqual(a['rsa_leaf'],'UNKNOWN')
        self.assertEqual(a['authentication'],'UNKNOWN')
        self.assertEqual(a['key_establishment'],'CLASSICAL_ONLY_OBSERVED')

    def test_missing_or_invalid_evidence(self):
        d=fixture()
        hs=d['tls'][0]
        hs['key_exchange']={'name':'X25519MLKEM768-invalid','ecc':True}
        hs['path_validation']['validated_chain'][1]['public_key']['bits']=True
        a=self.assess(d)
        self.assertEqual(a['key_establishment'],'UNKNOWN')
        self.assertEqual(a['rsa_ca'],'UNKNOWN')

    def test_mismatched_leaf_and_partial(self):
        d=fixture()
        d['tls'][0]['path_validation']['validated_chain'][0]['sha256']='c'*64
        self.assertEqual(self.assess(d)['rsa_leaf'],'UNKNOWN')
        d=fixture()
        d['target_results'][0]['status']='PARTIAL'
        self.assertEqual(self.assess(d)['key_establishment'],'UNKNOWN')

    def test_opt_in_summary_comparison_html(self):
        d=fixture()
        rows,s=ingest('<script>',d,'digest',readiness=True)
        self.assertNotIn('migration_readiness',ingest('dev',d,'digest')[0][0])
        m=summarize(rows)
        self.assertEqual(m['listed_observations'],2)
        self.assertEqual(m['counts']['rsa_leaf'],{'GAP_OBSERVED':1,'UNKNOWN':1})
        report={'observations':rows,'sources':[s],'summary':summary(rows,[s]),'migration_readiness':m}
        h=export_html(report)
        self.assertIn('Cryptographic Migration Readiness',h)
        self.assertNotIn('<script>',h)
        modified=copy.deepcopy(rows)
        modified[0]['migration_readiness']['rsa_leaf']='UNKNOWN'
        self.assertIn('migration_readiness',compare(rows,modified)[0]['fields'] if compare(rows,modified)[0]['status']=='CHANGED' else compare(rows,modified)[1]['fields'])

    def test_protocol_mismatch(self):
        for group,ecc in [('X25519MLKEM768',True),('ML-KEM-768',False)]:
            d=fixture()
            d['tls'][0].update(protocol='TLSv1.2',cipher='ECDHE-RSA-AES256-GCM-SHA384',key_exchange={'name':group,'ecc':ecc})
            a=self.assess(d)
            self.assertEqual(a['key_establishment'],'UNKNOWN')
            self.assertIn('PQC_PROTOCOL_MISMATCH',a['evidence_issues'])

    def test_identity_mismatch(self):
        for identity in ('different.test',None):
            d=fixture()
            d['tls'][0]['path_validation']['identity']=identity
            a=self.assess(d)
            self.assertEqual(a['rsa_leaf'],'UNKNOWN')
            self.assertEqual(a['authentication'],'UNKNOWN')
            self.assertIn('PATH_IDENTITY_MISMATCH',a['evidence_issues'])

    def test_fingerprint_conflict(self):
        d=fixture()
        d['tls'][0]['path_validation']['validated_chain'][0]['public_key']['bits']=4096
        a=self.assess(d)
        self.assertEqual(a['rsa_leaf'],'UNKNOWN')
        self.assertIn('CERTIFICATE_EVIDENCE_CONFLICT',a['evidence_issues'])

    def test_mixed_ca(self):
        d=fixture()
        d['tls'][0]['path_validation']['validated_chain'].insert(1,{'sha256':'c'*64,'role':'intermediate','ca':True,'signature_used_in_path':True,'public_key':{'family':'EC','curve':'secp256r1','ecc':True},'signature':{'oid':'1.2.840.113549.1.1.11','ecc':False}})
        self.assertEqual(self.assess(d)['rsa_ca'],'MIXED_CA_RSA_SIZE_BASELINE_MET')

    def test_candidate_schema(self):
        d={'schema_version':1,'mode':'offline_candidate_discovery','candidates':[{'target':'https://app.test'}]}
        self.assertEqual(self.assess(d)['rsa_leaf'],'UNKNOWN')
