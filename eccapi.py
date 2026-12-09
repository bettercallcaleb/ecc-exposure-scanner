import contextlib
import fcntl
import http.client
import json
import os
import re
import ssl
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode, urlsplit

PAGE_SIZE = 100
PAGE_BYTES = 4 * 1024 * 1024
TOTAL_BYTES = 64 * 1024 * 1024
TOTAL_OBJECTS = 10000
RESOURCES = {
    'namespaces': ('/api/v1','namespaces',False),
    'projects': ('/apis/project.openshift.io/v1','projects',False),
    'services': ('/api/v1','services',True),
    'endpoints': ('/api/v1','endpoints',True),
    'routes.route.openshift.io': ('/apis/route.openshift.io/v1','routes',True),
    'endpointslices.discovery.k8s.io': ('/apis/discovery.k8s.io/v1','endpointslices',True),
    'ingresses.networking.k8s.io': ('/apis/networking.k8s.io/v1','ingresses',True),
    'gateways.gateway.networking.k8s.io': ('/apis/gateway.networking.k8s.io/v1','gateways',True),
}

KINDS = {
    'namespaces':'Namespace', 'projects':'Project', 'services':'Service',
    'endpoints':'Endpoints', 'routes.route.openshift.io':'Route',
    'endpointslices.discovery.k8s.io':'EndpointSlice',
    'ingresses.networking.k8s.io':'Ingress',
    'gateways.gateway.networking.k8s.io':'Gateway',
}

def endpoint(server):
    u=urlsplit(server)
    if u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None or u.path not in ('','/') or u.query or u.fragment or any(c.isspace() for c in server):
        raise ValueError('explicit HTTPS API origin required')
    from eccscan import normalized_host
    host=normalized_host(u.hostname)
    port=u.port if u.port is not None else 443
    if not 1<=port<=65535: raise ValueError('invalid API port')
    return host,port

def bounded_file(path, limit):
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('credential must be regular file')
        raw=stream.read(limit+1)
        if len(raw)>limit: raise ValueError('credential too large')
        return raw

def request(config):
    host,port=endpoint(config['server'])
    token=bounded_file(config['token_file'],65536).strip().decode('ascii')
    if not re.fullmatch(r'[A-Za-z0-9._~+/-]+=*',token):
        raise ValueError('invalid bearer token')
    ca=bounded_file(config['ca_file'],2*1024*1024).decode('ascii')
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_verify_locations(cadata=ca)
    conn=http.client.HTTPSConnection(host,port,context=tls,timeout=config['timeout'])
    try:
        conn.request('GET',config['path'],headers={'Authorization':'Bearer '+token,'Accept':'application/json','Accept-Encoding':'identity','Connection':'close'})
        response=conn.getresponse()
        if response.status!=200:
            retry=response.getheader('Retry-After','') if response.status==429 else ''
            return {'status':response.status,'retry_after_seconds':int(retry) if re.fullmatch(r'[0-9]{1,9}',retry) else None}
        if response.getheader('Content-Encoding','identity').lower()!='identity':
            return {'error':'INVALID_RESPONSE'}
        raw=response.read(PAGE_BYTES+1)
        if len(raw)>PAGE_BYTES:
            return {'error':'API_RESPONSE_LIMIT'}
        return {'status':200,'size':len(raw),'data':json.loads(raw)}
    finally:
        conn.close()

def worker():
    try:
        result=request(json.loads(sys.stdin.buffer.read(16385)))
    except TimeoutError:
        result={'error':'API_TIMEOUT'}
    except ssl.SSLError:
        result={'error':'API_TLS_VERIFICATION_FAILED'}
    except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException):
        result={'error':'API_ERROR'}
    sys.stdout.write(json.dumps(result,ensure_ascii=True))

class StrictAPI:
    def __init__(self,server,ca_file,token_file,guard):
        endpoint(server)
        self.config={'server':server,'ca_file':str(Path(ca_file).absolute()),'token_file':str(Path(token_file).absolute())}
        self.guard=guard
        self.total_bytes=0
        self.total_objects=0
        self.retry_after_seconds=None

    def page(self,path,timeout):
        allowed=self.guard.acquire(timeout)
        if allowed is None: return {'error':'API_GUARD_STOPPED'}
        config={**self.config,'path':path,'timeout':allowed}
        try:
            r=subprocess.run([sys.executable,str(Path(__file__).resolve())],input=json.dumps(config).encode(),capture_output=True,timeout=allowed,check=False)
            if r.returncode or len(r.stdout)>PAGE_BYTES*6+65536:
                return {'error':'API_ERROR'}
            data=json.loads(r.stdout)
            return data if isinstance(data,dict) else {'error':'INVALID_RESPONSE'}
        except subprocess.TimeoutExpired:
            return {'error':'API_TIMEOUT'}
        except (OSError,ValueError):
            return {'error':'API_ERROR'}
        finally:
            self.guard.last=self.guard.clock()

    def get(self,resource,namespace,timeout):
        if self.guard.reason:
            return [],'API_GUARD_STOPPED'
        prefix,name,namespaced=RESOURCES[resource]
        if namespace and (not namespaced or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',namespace)):
            return [],'INVALID_RESPONSE'
        path=prefix+('/namespaces/'+namespace if namespace else '')+'/'+name
        collected=[]; seen=set(); token=''; version=None
        def fail(status):
            if status not in ('ACCESS_DENIED','NOT_AVAILABLE'):
                self.guard.stop(status)
            return [],status
        while True:
            params={'limit':PAGE_SIZE}
            if token: params['continue']=token
            result=self.page(path+'?'+urlencode(params),timeout)
            if result.get('error'):
                return fail(result['error'])
            code=result.get('status')
            if code==429:
                self.retry_after_seconds=result.get('retry_after_seconds')
                return fail('API_RATE_LIMITED')
            if code==403: return fail('ACCESS_DENIED')
            if code==401: return fail('API_AUTH_FAILED')
            if code==404: return fail('NOT_AVAILABLE')
            if code==410: return fail('API_SNAPSHOT_EXPIRED')
            if code!=200: return fail('API_ERROR')
            d=result.get('data')
            if not isinstance(d,dict) or not isinstance(d.get('items'),list) or not isinstance(d.get('metadata'),dict):
                return fail('INVALID_RESPONSE')
            kind=KINDS[resource]
            version_name=prefix.removeprefix('/apis/') if prefix.startswith('/apis/') else prefix.removeprefix('/api/')
            if d.get('kind')!=kind+'List' or d.get('apiVersion')!=version_name:
                return fail('INVALID_RESPONSE')
            items=d['items']; meta=d['metadata']; rv=meta.get('resourceVersion'); next_token=meta.get('continue','')
            if not isinstance(rv,str) or not rv or (version is not None and version!=rv):
                return fail('API_SNAPSHOT_MISMATCH')
            if not isinstance(next_token,str) or len(next_token)>8192 or (next_token and next_token in seen):
                return fail('API_INVALID_CONTINUE')
            if len(items)>PAGE_SIZE or any(not isinstance(x,dict) or not isinstance(x.get('metadata'),dict) for x in items):
                return fail('INVALID_RESPONSE')
            for item in items:
                meta_item=item['metadata']
                item_name=meta_item.get('name')
                ns_name=meta_item.get('namespace')
                if not isinstance(item_name,str) or not item_name or len(item_name)>253:
                    return fail('INVALID_RESPONSE')
                if item.get('kind',kind)!=kind or item.get('apiVersion',version_name)!=version_name:
                    return fail('INVALID_RESPONSE')
                if namespaced and (not isinstance(ns_name,str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',ns_name) or (namespace and ns_name!=namespace)):
                    return fail('INVALID_RESPONSE')

            size=result.get('size')
            if type(size) is not int or size<0 or size>PAGE_BYTES:
                return fail('INVALID_RESPONSE')
            self.total_bytes+=size
            self.total_objects+=len(items)
            if self.total_bytes>TOTAL_BYTES or self.total_objects>TOTAL_OBJECTS:
                return fail('API_INVENTORY_LIMIT')
            collected.extend(items);version=rv
            if not next_token:return collected,'OK'
            seen.add(next_token);token=next_token

    def report(self):
        return {'transport':'strict_https','request_level_limit':True,'http_requests_started':self.guard.commands,'max_response_bytes':PAGE_BYTES,'max_inventory_bytes':TOTAL_BYTES,'max_inventory_objects':TOTAL_OBJECTS,'retry_after_seconds':self.retry_after_seconds,'bytes_received':self.total_bytes,'objects_received':self.total_objects}

@contextlib.contextmanager
def local_scan_lock():
    root=Path.home()/'.eccscan-lock'
    root.mkdir(mode=0o700,exist_ok=True)
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    fd=None
    try:
        info=os.fstat(d)
        if info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
            raise PermissionError('unsafe lock directory')
        fd=os.open('cluster.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=d)
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
            raise PermissionError('unsafe lock file')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        if fd is not None: os.close(fd)
        os.close(d)

if __name__=='__main__':
    worker()
