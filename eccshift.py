import json
import ipaddress
import re
import subprocess
import tempfile
from pathlib import Path
from time import monotonic, sleep


API_INTERVAL = 1.0
API_MAX_COMMANDS = 100
API_BUDGET = 300.0
API_PAGE_SIZE = 100
PROBE_INTERVAL = 0.5
PROBE_MAX_COMMANDS = 500
PROBE_BUDGET = 600.0
PROBE_FAILURE_LIMIT = 3


class ScanGuard:
    def __init__(self, interval, limit, budget, clock=None, sleeper=None):
        self.interval, self.limit, self.budget = interval, limit, budget
        self.clock, self.sleeper = clock or monotonic, sleeper or sleep
        self.started = self.clock()
        self.last = None
        self.commands = 0
        self.reason = None

    def stop(self, reason):
        if self.reason is None:
            self.reason = reason

    def acquire(self, timeout):
        if self.reason:
            return None
        if self.commands >= self.limit:
            self.stop('COMMAND_BUDGET_EXHAUSTED')
            return None
        remaining = self.budget - (self.clock() - self.started)
        wait = max(0.0, self.interval - (self.clock() - self.last)) if self.last is not None else 0.0
        if remaining <= wait + 0.001:
            self.stop('TIME_BUDGET_EXHAUSTED')
            return None
        if wait:
            self.sleeper(wait)
        remaining = self.budget - (self.clock() - self.started)
        if remaining <= 0.001:
            self.stop('TIME_BUDGET_EXHAUSTED')
            return None
        self.last = self.clock()
        self.commands += 1
        return min(timeout, remaining)

    def report(self):
        return {'commands_started':self.commands,'max_commands':self.limit,'min_start_interval_seconds':self.interval,'time_budget_seconds':self.budget,'stop_reason':self.reason}


def get(oc, resource, namespace=None, all_namespaces=False, timeout=15):
    cmd = [oc, 'get', resource, '-o', 'json', '--request-timeout='+str(max(1,int(timeout*1000)))+'ms', '--chunk-size='+str(API_PAGE_SIZE)]
    if namespace:
        cmd += ['-n', namespace]
    elif all_namespaces:
        cmd += ['-A']
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        if result.returncode:
            error = result.stderr.lower()
            if any(x in error for x in (b'too many requests', b'toomanyrequests', b'rate limit', b'status code 429', b'http 429', b'(429)', b'429 too')):
                return [], 'API_RATE_LIMITED'
            if any(x in error for x in (b'timeout', b'timed out', b'deadline exceeded')):
                return [], 'API_TIMEOUT'
            if b'forbidden' in error or b'unauthorized' in error:
                return [], 'ACCESS_DENIED'
            if b"doesn't have a resource type" in error or b'could not find the requested resource' in error:
                return [], 'NOT_AVAILABLE'
            return [], 'API_ERROR'
        data = json.loads(result.stdout)
        if not isinstance(data, dict) or not isinstance(data.get('items'), list):
            return [], 'INVALID_RESPONSE'
        return data['items'], 'OK'
    except subprocess.TimeoutExpired:
        return [], 'API_TIMEOUT'
    except (OSError, ValueError):
        return [], 'API_ERROR'


def current_namespace(oc, timeout, kubernetes=False):
    try:
        cmd = [oc, 'config', 'view', '--minify', '-o', 'jsonpath={.contexts[0].context.namespace}'] if kubernetes else [oc, 'project', '-q', '--request-timeout='+str(max(1,int(timeout*1000)))+'ms']
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        if r.returncode == 0:
            name = r.stdout.decode().strip()
            if kubernetes and not name:
                name = 'default'
            if name and all(c.isalnum() or c == '-' for c in name):
                return name
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        pass
    return None


def ref(obj):
    meta = obj.get('metadata', {})
    return meta.get('namespace'), meta.get('name')


def tls_hint(port):
    name = (port.get('name') or '').lower()
    app = (port.get('appProtocol') or '').lower()
    return port.get('protocol', 'TCP') == 'TCP' and (
        name in {'https', 'tls', 'ldaps', 'imaps', 'pop3s', 'smtps', 'amqps', 'tcps'}
        or name.startswith(('https-', 'tls-')) or app in {'https', 'kubernetes.io/wss', 'tls'})


def discover(oc='oc', namespaces=(), accessible=False, all_namespaces=False, timeout=15, kubernetes=False, api_config=None):
    inventory = {'scope': 'all_namespaces' if all_namespaces else 'accessible_projects' if accessible else 'explicit_or_current',
                 'namespaces': [], 'discovery': [], 'connections': [], 'gaps': []}
    inventory['platform'] = 'kubernetes' if kubernetes else 'openshift'
    private_ca = {}
    guard = ScanGuard(API_INTERVAL, API_MAX_COMMANDS, API_BUDGET)
    api = None
    if api_config is not None:
        from eccapi import StrictAPI
        api = StrictAPI(*api_config, guard)
    def gap(namespace, resource, name, reason):
        inventory['gaps'].append({'namespace': namespace, 'resource': resource, 'name': name, 'status': 'UNKNOWN', 'reason': reason})
    def read(resource, ns=None, cluster=False):
        if api is not None:
            items, status = api.get(resource, ns, timeout) if not guard.reason else ([], 'API_GUARD_STOPPED')
            inventory['discovery'].append({'resource': resource, 'namespace': ns, 'status': status, 'count': len(items)})
            return items, status
        allowed = guard.acquire(timeout)
        if allowed is None:
            items, status = [], 'API_GUARD_STOPPED'
        else:
            items, status = get(oc, resource, ns, cluster, allowed)
            if status in {'API_RATE_LIMITED','API_TIMEOUT','API_ERROR','INVALID_RESPONSE'}:
                guard.stop(status)
        inventory['discovery'].append({'resource': resource, 'namespace': ns, 'status': status, 'count': len(items)})
        return items, status
    def add(ns, kind, name, segment, host, port, identity=None, ca=None, **extra):
        from eccscan import normalized_host
        try:
            host = normalized_host(host)
            identity = normalized_host(identity) if identity else host
            if not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError('port')
        except (ValueError, TypeError, AttributeError):
            gap(ns, kind, name, 'INVALID_TARGET')
            return
        index = len(inventory['connections'])+1
        row = {'id': index, 'namespace': ns, 'resource': kind, 'name': name,
               'segment': segment, 'host': host, 'port': port, 'identity': identity,
               'status': 'PLANNED', 'ecc_exposure': 'UNKNOWN', **extra}
        if ca:
            from eccscan import PEM
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            row['destination_ca_configured'] = True
            try:
                data = ca.encode()
                blocks = PEM.findall(data)
                if not blocks or data.count(b'-----BEGIN CERTIFICATE-----') != len(blocks):
                    raise ValueError('invalid destination CA')
                private_ca[index] = b''.join(x509.load_pem_x509_certificate(b).public_bytes(serialization.Encoding.PEM) for b in blocks)
                from eccscan import certificates
                row['destination_ca_certificates'], _ = certificates(private_ca[index], 'destination_ca', pem_only=True)
            except (ValueError, AttributeError, TypeError):
                gap(ns, kind, name, 'INVALID_DESTINATION_CA')
                row['destination_ca_configured'] = 'INVALID'
        inventory['connections'].append(row)
    if all_namespaces:
        projects, status = read('namespaces' if kubernetes else 'projects')
        inventory['namespace_enumeration_status'] = status
        inventory['namespaces'] = sorted({p.get('metadata', {}).get('name') for p in projects if p.get('metadata', {}).get('name')})
        if status != 'OK':
            gap(None, 'namespaces', None, 'NAMESPACE_ENUMERATION_'+status)
    if accessible:
        projects, status = read('namespaces' if kubernetes else 'projects')
        if status != 'OK':
            gap(None, 'projects', None, 'PROJECT_ENUMERATION_'+status)
        namespaces = sorted({p.get('metadata', {}).get('name') for p in projects if p.get('metadata', {}).get('name')})
    elif not all_namespaces and not namespaces:
        allowed = guard.acquire(timeout) if api is None else None
        ns = (current_namespace(oc, allowed, kubernetes=True) if kubernetes else current_namespace(oc, allowed)) if allowed is not None else None
        if not ns:
            guard.stop('CURRENT_PROJECT_UNKNOWN')
        namespaces = [ns] if ns else []
        if not ns:
            gap(None, 'projects', None, 'CURRENT_PROJECT_UNKNOWN')
    if not all_namespaces:
        for namespace in dict.fromkeys(namespaces):
            if isinstance(namespace, str) and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', namespace):
                inventory['namespaces'].append(namespace)
            else:
                gap(None, 'projects', None, 'INVALID_NAMESPACE')
    resources = ('routes.route.openshift.io', 'services', 'endpointslices.discovery.k8s.io', 'endpoints', 'ingresses.networking.k8s.io', 'gateways.gateway.networking.k8s.io')
    for ns in ([None] if all_namespaces else inventory['namespaces']):
        data = {}
        states = {}
        for resource in resources:
            if kubernetes and resource == resources[0]:
                data[resource], states[resource] = [], 'NOT_APPLICABLE'
                inventory['discovery'].append({'resource': resource, 'namespace': ns, 'status': 'NOT_APPLICABLE', 'count': 0})
            else:
                data[resource], states[resource] = read(resource, ns, all_namespaces)
        routes, services, slices, endpoints, ingresses, gateways = (data[r] for r in resources)
        slice_map = {}
        for item in slices:
            namespace, _ = ref(item)
            service = item.get('metadata', {}).get('labels', {}).get('kubernetes.io/service-name')
            if service:
                slice_map.setdefault((namespace, service), []).append(item)
        ep_map = {ref(e): e for e in endpoints}
        def backends(namespace, service, target, owner, kind, identity, segment, ca=None, backend_weight=None):
            found = []
            key = (namespace, service)
            def allowed(endpoint):
                target_ref = endpoint.get('targetRef') or {}
                if target_ref.get('kind') != 'Pod' or target_ref.get('namespace', namespace) != namespace:
                    gap(namespace, kind, owner, 'NON_POD_BACKEND_REQUIRES_EXPLICIT_TARGET')
                    return False
                return True
            groups = slice_map.get(key, [])
            if groups:
                for item in groups:
                    ports = [p for p in (item.get('ports') or []) if p.get('protocol', 'TCP') == 'TCP' and p.get('port')]
                    matches = [p for p in ports if (p.get('name') == target if isinstance(target, str) else p.get('port') == target)] if target is not None else ports
                    if len(matches) != 1:
                        gap(namespace, kind, owner, 'AMBIGUOUS_OR_MISSING_BACKEND_PORT')
                        continue
                    for endpoint in (item.get('endpoints') or []):
                        if not allowed(endpoint):
                            continue
                        for addr in (endpoint.get('addresses') or []):
                            found.append((addr, matches[0]['port'], endpoint.get('conditions', {}).get('ready')))
            elif key in ep_map:
                for subset in ep_map[key].get('subsets', []):
                    ports = [p for p in (subset.get('ports') or []) if p.get('protocol', 'TCP') == 'TCP' and p.get('port')]
                    matches = [p for p in ports if (p.get('name') == target if isinstance(target, str) else p.get('port') == target)] if target is not None else ports
                    if len(matches) != 1:
                        gap(namespace, kind, owner, 'AMBIGUOUS_OR_MISSING_BACKEND_PORT')
                        continue
                    for field, ready in [('addresses', True), ('notReadyAddresses', False)]:
                        for addr in subset.get(field, []):
                            if not allowed(addr):
                                continue
                            found.append((addr.get('ip'), matches[0]['port'], ready))
            if not found:
                gap(namespace, kind, owner, 'BACKEND_ENDPOINTS_UNAVAILABLE')
            for addr, port, ready in dict.fromkeys(found):
                try:
                    ipaddress.ip_address(addr)
                except (ValueError, TypeError):
                    gap(namespace, kind, owner, 'NON_IP_BACKEND_REQUIRES_EXPLICIT_TARGET')
                    continue
                add(namespace, kind, owner, segment, addr, port, identity, ca, service=service,
                    ready=ready, **({'backend_weight': backend_weight} if backend_weight is not None else {}), router_trust='NOT_REPRODUCED' if segment == 'reencrypt_backend' else None)
        for route in routes:
            namespace, name = ref(route)
            spec = route.get('spec', {})
            tls = spec.get('tls') or {}
            termination = tls.get('termination')
            if not termination:
                gap(namespace, 'Route', name, 'NO_ROUTE_TLS_CONFIGURED')
                continue
            if termination not in {'edge', 'passthrough', 'reencrypt'}:
                gap(namespace, 'Route', name, 'UNSUPPORTED_TERMINATION')
                continue
            host = spec.get('host')
            if not host:
                gap(namespace, 'Route', name, 'ROUTE_HOST_UNAVAILABLE')
                continue
            admitted = [i for i in route.get('status', {}).get('ingress', []) if any(c.get('type') == 'Admitted' and c.get('status') == 'True' for c in (i.get('conditions') or []))]
            if not admitted:
                gap(namespace, 'Route', name, 'ROUTE_ADMISSION_UNCONFIRMED')
                continue
            add(namespace, 'Route', name, 'frontend', host, 443, termination=termination,
                router_names=sorted({i['routerName'] for i in admitted if i.get('routerName')}),
                custom_certificate=bool(tls.get('certificate') or tls.get('externalCertificate')))
            if len(admitted) > 1:
                gap(namespace, 'Route', name, 'MULTIPLE_ROUTER_PATHS_NOT_INDIVIDUALLY_PROBED')
            if termination in {'reencrypt', 'passthrough'}:
                for backend in [spec.get('to') or {}]+(spec.get('alternateBackends') or []):
                    service = backend.get('name')
                    if not service or backend.get('kind', 'Service') != 'Service':
                        gap(namespace, 'Route', name, 'UNSUPPORTED_BACKEND')
                        continue
                    weight = backend.get('weight')
                    if weight is None:
                        weight = 100
                    if type(weight) is not int or not 0 <= weight <= 256:
                        gap(namespace, 'Route', name, 'INVALID_BACKEND_WEIGHT')
                        continue
                    if weight == 0:
                        inventory['gaps'].append({'namespace': namespace, 'resource': 'Route', 'name': name,
                                                  'service': service, 'backend_weight': 0, 'status': 'UNKNOWN',
                                                  'reason': 'ROUTE_BACKEND_WEIGHT_ZERO'})
                        continue
                    identity = host if termination == 'passthrough' else f'{service}.{namespace}.svc'
                    backends(namespace, service, (spec.get('port') or {}).get('targetPort'), name, 'Route',
                             identity, termination+'_backend', tls.get('destinationCACertificate') if termination == 'reencrypt' else None, backend_weight=weight)
        for service in services:
            namespace, name = ref(service)
            spec = service.get('spec', {})
            for port in (spec.get('ports') or []):
                if not tls_hint(port):
                    gap(namespace, 'Service', name, 'TLS_NOT_DECLARED_FOR_PORT')
                    continue
                if spec.get('type') == 'ExternalName':
                    gap(namespace, 'Service', name, 'EXTERNAL_NAME_REQUIRES_EXPLICIT_TARGET')
                    continue
                identity = f'{name}.{namespace}.svc'
                if spec.get('clusterIP') not in (None, '', 'None'):
                    add(namespace, 'Service', name, 'service', identity, port.get('port'), identity)
                backends(namespace, name, port.get('name') or port.get('targetPort') or port.get('port'), name,
                         'Service', identity, 'service_backend')
                if spec.get('type') == 'NodePort' or port.get('nodePort'):
                    gap(namespace, 'Service', name, 'NODEPORT_NODE_ADDRESSES_NOT_ENUMERATED')
                if spec.get('type') == 'LoadBalancer':
                    for ingress in service.get('status', {}).get('loadBalancer', {}).get('ingress', []):
                        host = ingress.get('hostname') or ingress.get('ip')
                        if host:
                            add(namespace, 'Service', name, 'loadbalancer', host, port.get('port'), identity)
                    gap(namespace, 'Service', name, 'LOADBALANCER_TLS_IDENTITY_UNCONFIRMED')
        for ingress in ingresses:
            namespace, name = ref(ingress)
            for tls in ingress.get('spec', {}).get('tls', []):
                for host in (tls.get('hosts') or []):
                    if '*' in host:
                        gap(namespace, 'Ingress', name, 'WILDCARD_REQUIRES_CONCRETE_HOST')
                    else:
                        add(namespace, 'Ingress', name, 'frontend', host, 443)
            gap(namespace, 'Ingress', name, 'BACKEND_TLS_NOT_INFERRED')
        for gateway in gateways:
            namespace, name = ref(gateway)
            programmed = any(c.get('type') == 'Programmed' and c.get('status') == 'True' for c in gateway.get('status', {}).get('conditions', []))
            for listener in gateway.get('spec', {}).get('listeners', []):
                if listener.get('protocol') not in {'HTTPS', 'TLS'}:
                    continue
                host = listener.get('hostname')
                if not programmed or not host or '*' in host:
                    gap(namespace, 'Gateway', name, 'LISTENER_HOST_OR_PROGRAMMING_UNCONFIRMED')
                    continue
                add(namespace, 'Gateway', name, 'frontend', host, listener.get('port'), listener=listener.get('name'))
            gap(namespace, 'Gateway', name, 'GATEWAY_BACKEND_TLS_NOT_INFERRED')
        for resource, status in states.items():
            if status not in {'OK', 'NOT_APPLICABLE'} and not (resource == resources[-1] and status == 'NOT_AVAILABLE'):
                gap(ns, resource, None, status)
        if all_namespaces:
            inventory['namespaces'] = sorted(set(inventory['namespaces']) | {ref(o)[0] for items in data.values() for o in items if ref(o)[0]})
    inventory['control_plane_guard'] = {**guard.report(), 'list_page_size':API_PAGE_SIZE, 'automatic_retries':0}
    inventory['control_plane_guard'].update(api.report() if api is not None else {'transport':'cli_compatibility','request_level_limit':False})
    inventory['schema_version'] = 1
    inventory['classification'] = 'algorithm dependency only; no vulnerability determination'
    inventory['coverage_note'] = 'Only visible resources and explicitly inferred TLS connections; project discovery is not proof of complete RBAC coverage. Route private fields are never serialized. No ingress equivalence assumption.'
    return inventory, private_ca


def run(args):
    from eccscan import inspect_tls, select_proxy
    kubernetes = getattr(args, 'kubernetes', False)
    inventory, private_ca = discover(oc='kubectl' if kubernetes else 'oc', kubernetes=kubernetes, namespaces=args.namespace, accessible=args.accessible_namespaces,
                                     all_namespaces=args.all_namespaces, timeout=args.timeout, **({'api_config':(args.api_server,args.api_ca_file,args.api_token_file)} if getattr(args,'api_transport','cli')=='strict' else {}))
    probe_scope = getattr(args, 'probe_scope', 'all')
    inventory['probe_scope'] = probe_scope
    if args.discover_only:
        return inventory
    probe_guard = ScanGuard(PROBE_INTERVAL, PROBE_MAX_COMMANDS, PROBE_BUDGET)
    if (inventory.get('control_plane_guard') or {}).get('stop_reason'):
        probe_guard.stop('CONTROL_PLANE_GUARD_STOPPED')
    failures = 0
    with tempfile.TemporaryDirectory(prefix='eccscan-ca-') as tmp:
        for row in inventory['connections']:
            internal = row['segment'] in {'service', 'service_backend', 'passthrough_backend', 'reencrypt_backend'}
            if (probe_scope == 'internal' and not internal) or (probe_scope == 'frontend' and internal):
                row['status'] = 'PLANNED'
                row['ecc_exposure'] = 'UNKNOWN'
                row['skip_reason'] = 'OUTSIDE_SELECTED_PROBE_SCOPE'
                inventory['gaps'].append({'namespace': row.get('namespace'), 'resource': row.get('resource'), 'name': row.get('name'), 'connection_id': row['id'], 'status':'UNKNOWN', 'reason':'OUTSIDE_SELECTED_PROBE_SCOPE'})
                continue
            if probe_guard.reason:
                row.update({'status':'PLANNED','ecc_exposure':'UNKNOWN','skip_reason':probe_guard.reason})
                inventory['gaps'].append({'namespace':row.get('namespace'),'resource':row.get('resource'),'name':row.get('name'),'connection_id':row['id'],'status':'UNKNOWN','reason':probe_guard.reason})
                continue
            try:
                ca = args.ca_file
                if row['id'] in private_ca:
                    path = Path(tmp)/f"{row['id']}.pem"
                    path.write_bytes(private_ca[row['id']])
                    ca = path
                proxy, mode = select_proxy(row['host'], row['port'], args.proxy, not args.direct)
                if proxy and not args.proxy and not getattr(args, 'proxy_env', False):
                    row.update({'status': 'ERROR', 'error': 'EXPLICIT_PROXY_POLICY_REQUIRED'})
                    continue
                allowed = probe_guard.acquire(args.timeout)
                if allowed is None:
                    row.update({'status':'PLANNED','ecc_exposure':'UNKNOWN','skip_reason':probe_guard.reason})
                    inventory['gaps'].append({'namespace':row.get('namespace'),'resource':row.get('resource'),'name':row.get('name'),'connection_id':row['id'],'status':'UNKNOWN','reason':probe_guard.reason})
                    continue
                certs, handshake, errors = inspect_tls(row['host'], row['port'], args.tls_version, allowed,
                                                       row['identity'] if row['identity'] != row['host'] else None,
                                                       ca, proxy=proxy)
                row.update({'proxy_mode': mode, 'proxy': proxy, 'certificates': certs, 'tls': handshake,
                            'ecc_exposure': handshake['ecc_exposure'], 'errors': errors,
                            'status': 'PARTIAL' if errors or handshake['path_validation']['status'] != 'VALID' else 'OBSERVED'})
                if row['segment'] == 'reencrypt_backend':
                    row['status'] = 'PARTIAL'
                    if row['ecc_exposure'] != 'ECC_DETECTED':
                        row['ecc_exposure'] = 'UNKNOWN'
                if args.require_valid_path and handshake['path_validation']['status'] != 'VALID':
                    row['status'] = 'PARTIAL'
                if proxy:
                    row['upstream_visibility'] = 'UNKNOWN'
                failures = 0 if handshake.get('established') is True else failures + 1
            except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
                row.update({'status': 'ERROR', 'error': type(exc).__name__})
                if isinstance(exc, (OSError, subprocess.TimeoutExpired)):
                    failures += 1
            if failures >= PROBE_FAILURE_LIMIT:
                probe_guard.stop('CONSECUTIVE_TLS_FAILURES')
    inventory['probe_guard'] = {**probe_guard.report(), 'automatic_retries':0}
    return inventory

