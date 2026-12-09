import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import eccshift
import eccreport

class Clock:
    def __init__(self): self.t=0; self.waits=[]
    def now(self): return self.t
    def sleep(self,seconds): self.waits.append(seconds); self.t+=seconds

class GuardTests(unittest.TestCase):
    def test_spacing_and_command_budget(self):
        c=Clock()
        g=eccshift.ScanGuard(1,3,10,c.now,c.sleep)
        self.assertEqual([g.acquire(2) for _ in range(3)],[2,2,2])
        self.assertEqual(c.waits,[1,1])
        self.assertIsNone(g.acquire(2))
        self.assertEqual(g.reason,'COMMAND_BUDGET_EXHAUSTED')
        self.assertEqual(g.commands,3)

    def test_remaining_timeout_budget(self):
        c=Clock()
        g=eccshift.ScanGuard(1,9,2.5,c.now,c.sleep)
        self.assertEqual(g.acquire(10),2.5)
        c.t=2
        self.assertEqual(g.acquire(10),.5)
        self.assertIsNone(g.acquire(10))
        self.assertEqual(g.reason,'TIME_BUDGET_EXHAUSTED')

    def test_api_status_and_pagination(self):
        for error,expected in [(b'TooManyRequests','API_RATE_LIMITED'),(b'HTTP 429','API_RATE_LIMITED'),(b'context deadline exceeded','API_TIMEOUT'),(b'ServiceUnavailable','API_ERROR'),(b'Forbidden','ACCESS_DENIED')]:
            with patch('eccshift.subprocess.run',return_value=SimpleNamespace(returncode=1,stderr=error,stdout=b'')) as run:
                self.assertEqual(eccshift.get('oc','services','dev',timeout=2.5),([],expected))
                cmd=run.call_args.args[0]
                self.assertIn('--chunk-size=100',cmd)
                self.assertIn('--request-timeout=2500ms',cmd)
                self.assertEqual(run.call_args.kwargs['timeout'],2.5)
                self.assertEqual(run.call_count,1)
        with patch('eccshift.subprocess.run',side_effect=subprocess.TimeoutExpired('oc',2)):
            self.assertEqual(eccshift.get('oc','services','dev',timeout=2),([], 'API_TIMEOUT'))

    def test_429_timeout_and_unavailable_stop_no_retry(self):
        for status in ('API_RATE_LIMITED','API_TIMEOUT','API_ERROR','INVALID_RESPONSE'):
            with patch('eccshift.get',return_value=([],status)) as get:
                inv,_=eccshift.discover(namespaces=['dev','prod'])
            self.assertEqual(get.call_count,1)
            self.assertEqual(inv['control_plane_guard']['stop_reason'],status)
            self.assertEqual(len(inv['discovery']),12)
            self.assertEqual(sum(x['status']=='API_GUARD_STOPPED' for x in inv['discovery']),11)
            self.assertTrue(inv['gaps'])

    def test_access_denied_does_not_masquerade_as_overload(self):
        with patch('eccshift.get',side_effect=[([], 'ACCESS_DENIED')]+[([], 'OK')]*5) as get,patch('eccshift.sleep'):
            inv,_=eccshift.discover(namespaces=['dev'])
        self.assertEqual(get.call_count,6)
        self.assertIsNone(inv['control_plane_guard']['stop_reason'])
        self.assertTrue(any(x['reason']=='ACCESS_DENIED' for x in inv['gaps']))

    def args(self):
        return SimpleNamespace(namespace=['dev'],accessible_namespaces=False,all_namespaces=False,timeout=5,discover_only=False,probe_scope='all',direct=True,proxy=None,ca_file=None,tls_version='auto',require_valid_path=False)

    def inventory(self,reason=None):
        return {'control_plane_guard':{'stop_reason':reason},'connections':[{'id':i,'host':'127.0.0.1','port':443,'identity':'localhost','segment':'service','status':'PLANNED','ecc_exposure':'UNKNOWN'} for i in range(1,6)],'gaps':[]}

    def test_control_plane_stop_suppresses_tls(self):
        with patch('eccshift.discover',return_value=(self.inventory('API_RATE_LIMITED'),{})),patch('eccscan.inspect_tls') as tls:
            inv=eccshift.run(self.args())
        tls.assert_not_called()
        self.assertEqual(inv['probe_guard']['commands_started'],0)
        self.assertTrue(all(x['skip_reason']=='CONTROL_PLANE_GUARD_STOPPED' for x in inv['connections']))

    def test_three_tls_timeouts_stop(self):
        with patch('eccshift.discover',return_value=(self.inventory(),{})),patch('eccscan.inspect_tls',side_effect=subprocess.TimeoutExpired('openssl',5)) as tls,patch('eccshift.sleep'):
            inv=eccshift.run(self.args())
        self.assertEqual(tls.call_count,3)
        self.assertEqual(inv['probe_guard']['stop_reason'],'CONSECUTIVE_TLS_FAILURES')
        self.assertEqual([r['status'] for r in inv['connections']],['ERROR']*3+['PLANNED']*2)
        self.assertTrue(all(r['skip_reason']=='CONSECUTIVE_TLS_FAILURES' for r in inv['connections'][3:]))

    def test_trust_exceptions_not_transport_failures(self):
        hs={'established':True,'ecc_exposure':'ECC_DETECTED','path_validation':{'status':'NOT_VALIDATED'}}
        with patch('eccshift.discover',return_value=(self.inventory(),{})),patch('eccscan.inspect_tls',return_value=([],hs,[])) as tls,patch('eccshift.sleep'):
            inv=eccshift.run(self.args())
        self.assertEqual(tls.call_count,5)
        self.assertIsNone(inv['probe_guard']['stop_reason'])

    def test_stops_visible_not_scope_exclusions(self):
        raw={'schema_version':1,'platform':'openshift','connections':[{'status':'PLANNED','skip_reason':'CONTROL_PLANE_GUARD_STOPPED'}],'control_plane_guard':{'stop_reason':'API_RATE_LIMITED','commands_started':1}}
        rows,src=eccreport.ingest('test',raw,'hash')
        self.assertEqual(rows[0]['skip_reason'],'CONTROL_PLANE_GUARD_STOPPED')
        self.assertEqual(eccreport.executive_metrics(rows,[src])['eligible'],1)
        self.assertIn('API_RATE_LIMITED',eccreport.guard_notice([src],str))
