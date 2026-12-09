import unittest
from unittest.mock import patch
import eccreport

class ExecutiveDashboardTests(unittest.TestCase):
    def sample(self):
        rows=[
            {'point':'dev','status':'OBSERVED','established':True,'exposure':'ECC_DETECTED','trust':'VALID','validated_fingerprints':['a'*64]},
            {'point':'dev','status':'PARTIAL','established':True,'exposure':'ECC_DETECTED','trust':'NOT_VALIDATED','segment':'reencrypt_backend'},
            {'point':'dev','status':'PLANNED','skip_reason':'OUTSIDE_SELECTED_PROBE_SCOPE','exposure':'UNKNOWN'},
            {'point':'dev','status':'PLANNED','exposure':'UNKNOWN'},
            {'point':'dev','status':'ERROR','skip_reason':'OUTSIDE_SELECTED_PROBE_SCOPE','exposure':'UNKNOWN'},
        ]
        sources=[{'point':'dev','gap_reasons':{'OUTSIDE_SELECTED_PROBE_SCOPE':1,'ACCESS_DENIED':2}}]
        return rows,sources

    def test_scope_denominators(self):
        rows,sources=self.sample()
        m=eccreport.executive_metrics(rows,sources)
        self.assertEqual((m['listed'],m['excluded'],m['eligible'],m['established']), (5,1,4,2))
        self.assertEqual((m['ecc'],m['unknown'],m['valid'],m['not_validated'],m['errors'],m['planned'],m['other_gap_events']), (2,2,1,1,1,1,2))
        self.assertEqual(m['router_limitations'],1)

    def test_zero_denominator_and_no_false_success(self):
        html=eccreport.export_html({'summary':{'observation_coverage_percent':None},'sources':[],'observations':[]})
        self.assertIn('N/A',html)
        self.assertNotIn('100.0%',html)
        self.assertNotIn('N/A%',html)

    def test_scope_skip_preserved_and_not_inferred(self):
        r={'status':'PLANNED','skip_reason':'OUTSIDE_SELECTED_PROBE_SCOPE'}
        self.assertEqual(eccreport.normalized('p','openshift',r,{},[])['skip_reason'],'OUTSIDE_SELECTED_PROBE_SCOPE')
        self.assertIsNone(eccreport.normalized('p','openshift',{'status':'PLANNED'}, {},[])['skip_reason'])
        self.assertIsNone(eccreport.normalized('p','openshift',dict(r,status='ERROR'),{},[])['skip_reason'])

    def test_html_escaping_and_original_rows(self):
        rows,sources=self.sample()
        sources[0]['point']='<script>bad</script>'
        rows[0]['point']=sources[0]['point']
        output=eccreport.export_html({'summary':{'observation_coverage_percent':20},'sources':sources,'observations':rows})
        self.assertIn('ECC Exposure | Executive Dashboard',output)
        self.assertIn('Original strict observation coverage remains 20%',output)
        self.assertIn('5 listed observation rows; 1 intentional scope skips',output)
        self.assertIn('&lt;script&gt;bad&lt;/script&gt;',output)
        self.assertNotIn('<script>',output)
        self.assertIn('<details>',output)

    def test_no_unsupported_trust_success(self):
        rows=[{'status':'PARTIAL','established':True,'trust':'VALID','exposure':'UNKNOWN'}]
        m=eccreport.executive_metrics(rows,[])
        self.assertEqual((m['valid'],m['trust_unknown']), (0,1))
