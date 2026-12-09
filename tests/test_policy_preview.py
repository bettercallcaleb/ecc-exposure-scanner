import json
import tempfile
import unittest
from pathlib import Path
import eccpolicy
import eccreport

class PreviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy=eccpolicy.load(Path(__file__).resolve().parents[1]/'risk-policy.json')

    def assess(self, certs=(), group=None, status='OBSERVED', **extra):
        row={'status':status,'exposure':'ECC_DETECTED','established':True,'trust':'VALID',**extra}
        tls={'established':True,'protocol':'TLSv1.3','cipher':'TLS_AES_256_GCM_SHA384','key_exchange':{'name':group,'ecc':True}}
        return eccpolicy.assess(row,tls,certs,self.policy)

    def cert(self, ca, curve):
        return {'ca':ca,'public_key':{'curve':curve,'ecc':True},'signature':{'ecc':False}}

    def test_ca_vs_leaf(self):
        a=self.assess([self.cert(True,'secp256r1')])
        self.assertEqual(a['decision'],'P1_CONDITIONAL')
        self.assertTrue(a['matches'][0]['conditional'])
        a=self.assess([self.cert(False,'secp256r1')])
        self.assertEqual(a['decision'],'P2')
        self.assertFalse(any(m['priority']=='P1' for m in a['matches']))

    def test_group_exact_and_hybrid(self):
        self.assertEqual(self.assess(group='X25519, 253 bits')['decision'],'P2')
        self.assertEqual(self.assess(group='X25519MLKEM768')['decision'],'P3')
        self.assertEqual(self.assess(group='unrecognized-X25519')['decision'],'UNASSESSED')
        self.assertEqual(self.assess(group='secp384r1')['decision'],'P3')

    def test_skips_and_missing(self):
        self.assertEqual(self.assess(group='X25519',status='PLANNED',skip_reason='OUTSIDE_SELECTED_PROBE_SCOPE')['decision'],'SKIPPED')
        self.assertEqual(self.assess(group='X25519',status='ERROR')['decision'],'UNASSESSED')
        self.assertEqual(self.assess()['decision'],'UNASSESSED')

    def test_signature_oid_not_curve(self):
        c=self.cert(False,'secp384r1')
        c['signature']={'oid':'1.2.840.10045.4.3.2','ecc':True}
        a=self.assess([c])
        self.assertEqual(a['decision'],'P3')
        self.assertIn('certificate_signature_curve',[x['use'] for x in a['unmapped_evidence']])

    def test_invalid_policy_rejected(self):
        p=json.loads(json.dumps(self.policy))
        p['rules'][0]['deadline']=None
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'invalid.json'
            f.write_text(json.dumps(p))
            with self.assertRaises(ValueError):
                eccpolicy.load(f)

    def test_integration_and_legacy(self):
        c=dict(self.cert(True,'secp256r1'),sha256='a'*64)
        raw={'schema_version':1,'platform':'openshift','connections':[{'status':'PARTIAL','ecc_exposure':'ECC_DETECTED','certificates':[c]}]}
        old,_=eccreport.ingest('test',raw,'digest')
        new,_=eccreport.ingest('test',raw,'digest',self.policy)
        self.assertNotIn('policy_assessment',old[0])
        self.assertEqual(new[0]['policy_assessment']['decision'],'P1_CONDITIONAL')
        self.assertEqual({k:v for k,v in new[0].items() if k!='policy_assessment'},old[0])
