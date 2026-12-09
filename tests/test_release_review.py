import copy
import unittest
from unittest.mock import patch
import eccreport
import eccshift
from test_openshift import route, slice_, api

class ReviewRegression(unittest.TestCase):
    def run(self, result=None):
        with patch('eccshift.sleep'):
            return super().run(result)

    def row(self, **extra):
        return {'status':'OBSERVED','ecc_exposure':'ECC_DETECTED','id':1,'namespace':'dev','name':'route','segment':'passthrough_backend','host':'10.0.0.1','identity':'route.example.test','port':8443,**extra}

    def ingest(self, row):
        return eccreport.ingest('review',{'schema_version':1,'platform':'openshift','connections':[row]},'digest')

    def test_unsupported_positive_downgraded(self):
        for evidence in ({}, {'tls':{'established':False,'protocol':'TLSv1.3','cipher':'TLS_AES_256_GCM_SHA384','key_exchange':{'name':'X25519','ecc':True}}}, {'certificates':[{'sha256':'a'*64}]}):
            rows,source=self.ingest(self.row(**evidence))
            self.assertEqual(rows[0]['exposure'],'UNKNOWN')
            self.assertEqual(source['gap_reasons']['UNSUPPORTED_EXPOSURE_CLAIM'],1)

    def test_positive_preserves_actual_evidence(self):
        for evidence in ({'certificates':[{'sha256':'a'*64,'public_key':{'ecc':True},'signature':{'ecc':False}}]}, {'tls':{'established':True,'protocol':'TLSv1.3','cipher':'TLS_AES_256_GCM_SHA384','key_exchange':{'name':'X25519','ecc':True}}}):
            rows,source=self.ingest(self.row(status='PARTIAL',**evidence))
            self.assertEqual(rows[0]['exposure'],'ECC_DETECTED')
            self.assertNotIn('UNSUPPORTED_EXPOSURE_CLAIM',source['gap_reasons'])

    def test_negative_requires_algorithm_evidence(self):
        row=self.row(ecc_exposure='NO_ECC_DETECTED_IN_OBSERVED_SCOPE',certificates=[{'sha256':'a'*64}],tls={'established':True,'protocol':'TLSv1.3','cipher':'TLS_AES_256_GCM_SHA384','key_exchange':{'name':'ffdhe2048','ecc':False},'peer_signature_type':'RSA-PSS','path_validation':{'status':'VALID','validated_chain':[{'sha256':'a'*64}]}})
        self.assertEqual(self.ingest(row)[0][0]['exposure'],'UNKNOWN')
        row['certificates'][0].update(public_key={'ecc':False},signature={'ecc':False})
        row['tls']['path_validation']['validated_chain']=[dict(row['certificates'][0],signature_used_in_path=True),{'sha256':'b'*64,'public_key':{'ecc':False},'signature_used_in_path':False}]
        self.assertEqual(self.ingest(row)[0][0]['exposure'],'NO_ECC_DETECTED_IN_OBSERVED_SCOPE')
        row['certificates'][0]['public_key']['ecc']=True
        self.assertEqual(self.ingest(row)[0][0]['exposure'],'UNKNOWN')

    def test_readiness_and_weight_all_exports(self):
        rows,source=self.ingest(self.row(ready=False,backend_weight=10,service='primary'))
        r=rows[0]
        self.assertIs(r['ready'],False)
        self.assertEqual(r['backend_weight'],10)
        self.assertEqual(r['service'],'primary')
        self.assertIn('ready,backend_weight,service',eccreport.export_csv(rows))
        self.assertIn('<td>False</td>',eccreport.export_html({'summary':{},'sources':[source],'observations':rows}))
        self.assertIsNone(self.ingest(self.row())[0][0]['ready'])
        self.assertIsNone(self.ingest(self.row())[0][0]['backend_weight'])

    def test_route_weight_zero_primary_and_alternate(self):
        for primary,alternate in [(100,0),(0,10),(0,0),(None,10)]:
            r=route('weights','passthrough',alternate=True)
            if primary is not None:
                r['spec']['to']['weight']=primary
            r['spec']['alternateBackends'][0]['weight']=alternate
            data={'routes.route.openshift.io':[r],'endpointslices.discovery.k8s.io':[slice_('app',['10.0.0.1']),slice_('canary',['10.0.0.2'])]}
            with patch('eccshift.get',side_effect=api(data)):
                inv,_=eccshift.discover(namespaces=['dev'])
            actual={x['service']:x['backend_weight'] for x in inv['connections'] if x['segment']=='passthrough_backend'}
            expected={}
            if primary!=0: expected['app']=100 if primary is None else primary
            if alternate!=0: expected['canary']=alternate
            self.assertEqual(actual,expected)
            self.assertEqual(sum(x['reason']=='ROUTE_BACKEND_WEIGHT_ZERO' for x in inv['gaps']),int(primary==0)+int(alternate==0))
            self.assertEqual(sum(x['segment']=='frontend' for x in inv['connections']),1)

    def test_invalid_weight_not_probed(self):
        r=route('weights','reencrypt')
        r['spec']['to']['weight']=-1
        with patch('eccshift.get',side_effect=api({'routes.route.openshift.io':[r],'endpointslices.discovery.k8s.io':[slice_('app',['10.0.0.1'])]})):
            inv,_=eccshift.discover(namespaces=['dev'])
        self.assertEqual([x['segment'] for x in inv['connections']],['frontend'])
        self.assertIn('INVALID_BACKEND_WEIGHT',[x['reason'] for x in inv['gaps']])
