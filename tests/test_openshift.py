import contextlib
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import eccscan
import eccshift
import test_path as fixtures


def meta(name, ns='dev'):
    return {'name': name, 'namespace': ns}


def route(name, termination, service='app', alternate=False, ns='dev'):
    spec = {'host': name+'.apps.example.test', 'to': {'kind': 'Service', 'name': service}, 'port': {'targetPort': 'tls'},
            'tls': {'termination': termination, 'key': 'PRIVATE_KEY_SENTINEL', 'certificate': 'CERT_SENTINEL'}}
    if alternate:
        spec['alternateBackends'] = [{'name': 'canary'}]
    return {'metadata': meta(name, ns), 'spec': spec, 'status': {'ingress': [{'routerName': 'default', 'conditions': [{'type': 'Admitted', 'status': 'True'}]}]}}


def slice_(service, addresses, ns='dev', pod=True):
    return {'metadata': {**meta(service+'-slice', ns), 'labels': {'kubernetes.io/service-name': service}},
            'ports': [{'name': 'tls', 'port': 8443}],
            'endpoints': [{'addresses': [addr], 'conditions': {'ready': i == 0},
                           'targetRef': {'kind': 'Pod', 'namespace': ns} if pod else {}} for i, addr in enumerate(addresses)]}


def api(data, denied=()):
    def read(oc, resource, namespace=None, all_namespaces=False, timeout=15):
        if resource in denied:
            return [], 'ACCESS_DENIED'
        rows = data.get(resource, [])
        if namespace:
            rows = [r for r in rows if r['metadata'].get('namespace') == namespace]
        return rows, 'OK'
    return read


class DiscoveryTests(unittest.TestCase):
    def run(self, result=None):
        with patch('eccshift.sleep'):
            return super().run(result)

    def sample(self):
        return {'routes.route.openshift.io': [route('edge1', 'edge'), route('edge2', 'edge'), route('pass', 'passthrough'), route('re', 'reencrypt', alternate=True)],
                'endpointslices.discovery.k8s.io': [slice_('app', ['10.0.0.1', '10.0.0.2']), slice_('canary', ['10.0.0.3'])]}

    def test_route_segments_and_no_private_fields(self):
        with patch('eccshift.get', side_effect=api(self.sample())):
            result, ca = eccshift.discover(namespaces=['dev'])
        rows = result['connections']
        self.assertEqual(len([r for r in rows if r['segment'] == 'frontend']), 4)
        self.assertEqual(len([r for r in rows if r['segment'] == 'passthrough_backend']), 2)
        self.assertEqual(len([r for r in rows if r['segment'] == 'reencrypt_backend']), 3)
        self.assertTrue(any(r.get('ready') is False for r in rows))
        self.assertNotIn('PRIVATE_KEY_SENTINEL', json.dumps(result))
        self.assertNotIn('CERT_SENTINEL', json.dumps(result))
        self.assertFalse(ca)

    def test_accessible_projects_and_denial(self):
        data = self.sample()
        data['projects'] = [{'metadata': {'name': 'dev'}}, {'metadata': {'name': 'uat'}}]
        data['routes.route.openshift.io'].append(route('other', 'edge', ns='hidden'))
        with patch('eccshift.get', side_effect=api(data, denied=['endpointslices.discovery.k8s.io', 'endpoints'])):
            result, _ = eccshift.discover(accessible=True)
        self.assertEqual(result['namespaces'], ['dev', 'uat'])
        self.assertTrue(all(r['namespace'] == 'dev' for r in result['connections']))
        self.assertTrue(any(g['reason'] == 'ACCESS_DENIED' for g in result['gaps']))
        self.assertTrue(any(g['reason'] == 'BACKEND_ENDPOINTS_UNAVAILABLE' for g in result['gaps']))

    def test_current_project_and_all(self):
        data = self.sample()
        data['routes.route.openshift.io'].append(route('uat', 'edge', ns='uat'))
        with patch('eccshift.get', side_effect=api(data)), patch('eccshift.current_namespace', return_value='uat'):
            current, _ = eccshift.discover()
            all_, _ = eccshift.discover(all_namespaces=True)
        self.assertEqual(current['namespaces'], ['uat'])
        self.assertEqual(len(current['connections']), 1)
        self.assertEqual(all_['namespaces'], ['dev', 'uat'])

    def test_services_and_external_backends(self):
        service = {'metadata': meta('app'), 'spec': {'clusterIP': '10.1.1.1', 'type': 'ClusterIP', 'ports': [{'name': 'tls', 'port': 443, 'targetPort': 8443}, {'name': 'http', 'port': 80}]}}
        data = {'services': [service], 'endpointslices.discovery.k8s.io': [slice_('app', ['10.0.0.1']), slice_('app', ['192.0.2.1'], pod=False)],
                'ingresses.networking.k8s.io': [{'metadata': meta('ing'), 'spec': {'tls': [{'hosts': ['app.example.test']}]}}]}
        with patch('eccshift.get', side_effect=api(data)):
            result, _ = eccshift.discover(namespaces=['dev'])
        self.assertEqual({r['segment'] for r in result['connections']}, {'service', 'service_backend', 'frontend'})
        self.assertNotIn('192.0.2.1', json.dumps(result))
        self.assertTrue(any(g['reason'] == 'NON_POD_BACKEND_REQUIRES_EXPLICIT_TARGET' for g in result['gaps']))

    def test_discovery_only_no_probe(self):
        with patch('eccshift.get', side_effect=api(self.sample())), patch('eccscan.inspect_tls') as probe, contextlib.redirect_stdout(io.StringIO()) as out:
            code = eccscan.main(['--stdout','--openshift', '-n', 'dev', '--discover-only'])
        probe.assert_not_called()
        result = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertTrue(all(r['status'] == 'PLANNED' for r in result['connections']))

    def test_reencrypt_never_reports_negative(self):
        result = {'gaps': [], 'connections': [{'id': 1, 'host': '10.0.0.1', 'port': 8443, 'identity': 'app.dev.svc', 'segment': 'reencrypt_backend', 'ecc_exposure': 'UNKNOWN'}]}
        handshake = {'ecc_exposure': 'NO_ECC_DETECTED_IN_OBSERVED_SCOPE', 'path_validation': {'status': 'VALID'}}
        args = SimpleNamespace(namespace=['dev'], accessible_namespaces=False, all_namespaces=False, timeout=5, discover_only=False, ca_file=None, proxy=None, direct=True, tls_version='auto', require_valid_path=False)
        with patch('eccshift.discover', return_value=(result, {})), patch('eccscan.inspect_tls', return_value=([], handshake, [])):
            output = eccshift.run(args)
        self.assertEqual(output['connections'][0]['ecc_exposure'], 'UNKNOWN')
        self.assertEqual(output['connections'][0]['status'], 'PARTIAL')

    def test_destination_ca_sanitized(self):
        fixtures.PathTests.setUpClass()
        r = route('re', 'reencrypt')
        r['spec']['tls']['destinationCACertificate'] = fixtures.pem(fixtures.PathTests.root).decode()+'PRIVATE_KEY_SENTINEL'
        with patch('eccshift.get', side_effect=api({'routes.route.openshift.io': [r], 'endpointslices.discovery.k8s.io': [slice_('app', ['10.0.0.1'])]})):
            output, ca = eccshift.discover(namespaces=['dev'])
        self.assertEqual(len(ca), 1)
        self.assertNotIn(b'PRIVATE_KEY_SENTINEL', next(iter(ca.values())))
        self.assertNotIn('BEGIN CERTIFICATE', json.dumps(output))

    def test_gateway_listener(self):
        gateway = {'metadata': meta('gw'), 'spec': {'listeners': [{'name': 'https', 'hostname': 'gw.example.test', 'port': 8443, 'protocol': 'HTTPS'}]},
                   'status': {'conditions': [{'type': 'Programmed', 'status': 'True'}]}}
        with patch('eccshift.get', side_effect=api({'gateways.gateway.networking.k8s.io': [gateway]})):
            result, _ = eccshift.discover(namespaces=['dev'])
        self.assertEqual(result['connections'][0]['port'], 8443)
        self.assertEqual(result['connections'][0]['resource'], 'Gateway')
        self.assertTrue(any(g['reason'] == 'GATEWAY_BACKEND_TLS_NOT_INFERRED' for g in result['gaps']))

    def test_kubernetes_current_context(self):
        response = SimpleNamespace(returncode=0, stdout=b'', stderr=b'')
        with patch('eccshift.subprocess.run', return_value=response) as run:
            self.assertEqual(eccshift.current_namespace('kubectl', 5, kubernetes=True), 'default')
        self.assertEqual(run.call_args.args[0][:4], ['kubectl', 'config', 'view', '--minify'])

    def test_kubernetes_discovery(self):
        data = {'namespaces': [{'metadata': {'name': 'dev'}}], 'services': [],
                'routes.route.openshift.io': [route('ignored', 'edge')]}
        with patch('eccshift.get', side_effect=api(data)) as read:
            result, _ = eccshift.discover(oc='kubectl', kubernetes=True, accessible=True)
        self.assertEqual(result['platform'], 'kubernetes')
        self.assertEqual(result['namespaces'], ['dev'])
        self.assertFalse(result['connections'])
        self.assertFalse(any(c.args[1] == 'routes.route.openshift.io' for c in read.call_args_list))
        self.assertTrue(any(r['status'] == 'NOT_APPLICABLE' for r in result['discovery']))

    def test_kubernetes_denied_namespace_list(self):
        with patch('eccshift.get', side_effect=api({}, denied=['namespaces'])):
            result, _ = eccshift.discover(oc='kubectl', kubernetes=True, accessible=True)
        self.assertFalse(result['namespaces'])
        self.assertTrue(any(g['reason'] == 'PROJECT_ENUMERATION_ACCESS_DENIED' for g in result['gaps']))

    def test_pending_endpointslice_null_ports(self):
        pending = slice_('app', [])
        pending['ports'] = None
        data = {'routes.route.openshift.io': [route('pending', 'passthrough')], 'endpointslices.discovery.k8s.io': [pending]}
        with patch('eccshift.get', side_effect=api(data)):
            result, _ = eccshift.discover(namespaces=['dev'])
        self.assertEqual(len(result['connections']), 1)
        self.assertTrue(any(g['reason'] == 'BACKEND_ENDPOINTS_UNAVAILABLE' for g in result['gaps']))

    def test_probe_scope_retains_skipped_rows(self):
        import copy
        from types import SimpleNamespace
        from unittest.mock import patch
        data = {'connections': [
            {'id':1,'segment':'frontend','host':'route.example.test','identity':'route.example.test','port':443,'status':'PLANNED','ecc_exposure':'UNKNOWN'},
            {'id':2,'segment':'service_backend','host':'10.0.0.2','identity':'app.dev.svc','port':8443,'status':'PLANNED','ecc_exposure':'UNKNOWN'}],
            'gaps':[]}
        hs = {'ecc_exposure':'ECC_DETECTED','path_validation':{'status':'VALID'}}
        for scope, expected in [('frontend',1),('internal',2)]:
            args = SimpleNamespace(namespace=['dev'],accessible_namespaces=False,all_namespaces=False,timeout=3,discover_only=False,probe_scope=scope,direct=True,proxy=None,ca_file=None,tls_version='auto',require_valid_path=False)
            with patch('eccshift.discover',return_value=(copy.deepcopy(data),{})),patch('eccscan.inspect_tls',return_value=([],hs,[])) as probe:
                report = eccshift.run(args)
            self.assertEqual(probe.call_count,1)
            self.assertEqual(report['connections'][expected-1]['status'],'OBSERVED')
            skipped = report['connections'][2-expected]
            self.assertEqual(skipped['status'],'PLANNED')
            self.assertEqual(skipped['ecc_exposure'],'UNKNOWN')
            self.assertEqual(report['gaps'][0]['reason'],'OUTSIDE_SELECTED_PROBE_SCOPE')

    def test_no_oc_mutation_or_raw_error_output(self):
        response = SimpleNamespace(returncode=1, stdout=b'', stderr=b'Forbidden PRIVATE_KEY_SENTINEL')
        with patch('eccshift.subprocess.run', return_value=response) as run:
            self.assertEqual(eccshift.get('oc', 'routes.route.openshift.io', 'dev'), ([], 'ACCESS_DENIED'))
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:3], ['oc', 'get', 'routes.route.openshift.io'])
        self.assertNotIn('secrets', cmd)


if __name__ == '__main__':
    unittest.main()
