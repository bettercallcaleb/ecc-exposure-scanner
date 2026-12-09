import unittest
from pathlib import Path
from unittest.mock import patch
import eccapi
import eccpolicy
import eccshift

class ReleaseBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy=eccpolicy.load(Path(__file__).resolve().parents[1]/'risk-policy.json')

    def api(self):
        return eccapi.StrictAPI('https://localhost','/unused','/unused',eccshift.ScanGuard(0,100,300))

    def page(self,kind='ServiceList',version='v1',metadata=None,item_fields=None):
        return {'status':200,'size':100,'data':{'kind':kind,'apiVersion':version,'metadata':{'resourceVersion':'1'},'items':[{**(item_fields or {}),'metadata':metadata if metadata is not None else {'name':'test','namespace':'lab'}}]}}

    def test_wrong_list_kind(self):
        api=self.api()
        with patch.object(api,'page',return_value=self.page(kind='SecretList')):
            self.assertEqual(api.get('services','lab',1),([], 'INVALID_RESPONSE'))
        self.assertEqual(api.guard.reason,'INVALID_RESPONSE')

    def test_wrong_api_version(self):
        api=self.api()
        with patch.object(api,'page',return_value=self.page(version='v2')):
            self.assertEqual(api.get('services','lab',1),([], 'INVALID_RESPONSE'))

    def test_wrong_item_kind(self):
        api=self.api()
        with patch.object(api,'page',return_value=self.page(item_fields={'kind':'Secret'})):
            self.assertEqual(api.get('services','lab',1),([], 'INVALID_RESPONSE'))

    def test_name_required(self):
        api=self.api()
        with patch.object(api,'page',return_value=self.page(metadata={'namespace':'lab'})):
            self.assertEqual(api.get('services','lab',1),([], 'INVALID_RESPONSE'))

    def test_namespace_required_for_cluster_list(self):
        api=self.api()
        with patch.object(api,'page',return_value=self.page(metadata={'name':'test'})):
            self.assertEqual(api.get('services',None,1),([], 'INVALID_RESPONSE'))

    def test_valid_optional_item_type(self):
        api=self.api()
        with patch.object(api,'page',return_value=self.page()):
            rows,status=api.get('services','lab',1)
            self.assertEqual(status,'OK')
            self.assertEqual(len(rows),1)

    def assessment(self,cert,signature,exposure='NO_ECC_DETECTED_IN_OBSERVED_SCOPE'):
        row={'status':'OBSERVED','exposure':exposure,'established':True,'trust':'VALID'}
        hs={'established':True,'protocol':'TLSv1.3','cipher':'TLS_AES_256_GCM_SHA384','key_exchange':{'name':'ML-KEM-768','ecc':False},'peer_signature_type':signature,'path_validation':{'status':'VALID','validated_chain':[cert]}}
        return eccpolicy.assess(row,hs,[cert],self.policy)

    def test_unknown_authentication_not_p4(self):
        cert={'ca':False,'public_key':{'family':'unrecognized_curve','ecc':None},'signature':{'ecc':None}}
        a=self.assessment(cert,'unknown_signature','ECC_DETECTED')
        self.assertEqual(a['decision'],'UNASSESSED')
        self.assertTrue(a['unmapped_evidence'])

    def test_p4_supported_positive_control(self):
        cert={'ca':False,'public_key':{'family':'RSA','ecc':False},'signature':{'oid':'1.2.840.113549.1.1.11','ecc':False}}
        self.assertEqual(self.assessment(cert,'RSA-PSS')['decision'],'P4')

    def test_unmapped_positive_not_p4(self):
        cert={'ca':False,'public_key':{'family':'RSA','ecc':False},'signature':{'oid':'1.2.840.113549.1.1.11','ecc':False}}
        self.assertEqual(self.assessment(cert,'RSA-PSS','ECC_DETECTED')['decision'],'UNASSESSED')

    def test_unknown_authentication_even_with_negative_claim(self):
        cert={'ca':False,'public_key':{'family':'unrecognized_curve','ecc':None},'signature':{'ecc':None}}
        a=self.assessment(cert,'unknown_signature')
        self.assertEqual(a['decision'],'UNASSESSED')
        self.assertTrue(any(x['use']=='peer_signature' for x in a['unmapped_evidence']))
