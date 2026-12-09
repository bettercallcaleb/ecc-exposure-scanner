import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

MAX_CONFIG_BYTES = 2 * 1024 * 1024
URL = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://[^\s<>\"'\x00-]+)")
PROFILE = {
    'source': 'https://docs.github.com/en/copilot/reference/copilot-allowlist-reference',
    'reviewed_on': '2026-12-09',
    'hosts': (
        'github.com', 'github.githubassets.com', 'avatars.githubusercontent.com',
        'api.github.com', 'collector.github.com', 'copilot-telemetry.githubusercontent.com',
        'default.exp-tas.com', 'copilot-proxy.githubusercontent.com',
        'origin-tracker.githubusercontent.com', 'copilot-reports.github.com'
    ),
    'websocket_hosts': (
        'production-copilot-host-centralus.webpubsub.azure.com',
        'production-copilot-host-centralus-02.webpubsub.azure.com',
        'production-copilot-host-eastasia.webpubsub.azure.com',
        'production-copilot-host-austriaeast.webpubsub.azure.com',
        'production-copilot-host-westus.webpubsub.azure.com',
        'production-copilot-host-westus3.webpubsub.azure.com',
        'production-copilot-host.webpubsub.azure.com',
    ),
    'unresolved_patterns': (
        '*.githubcopilot.com', '*.individual.githubcopilot.com',
        '*.business.githubcopilot.com', '*.enterprise.githubcopilot.com',
        'copilot-proxy.SUBDOMAIN.ghe.com', 'copilot-reports-*.b01.azurefd.net', 'usagereports*.blob.core.windows.net'
    )
}


def config_kind(path):
    name = path.name.lower()
    if name == 'jenkinsfile' or name.startswith('jenkinsfile.'):
        return 'jenkins'
    if name in {'pom.xml', 'settings.xml'}:
        return 'maven'
    if name.endswith(('.gradle', '.gradle.kts')) or name == 'gradle.properties':
        return 'gradle'
    if name == '.npmrc':
        return 'npm'
    if name in {'pip.conf', 'pip.ini'}:
        return 'pip'
    if (name == 'config' and path.parent.name == '.git') or name == '.gitmodules':
        return 'git'
    if name.endswith(('.properties', '.yaml', '.yml', '.json', '.xml', '.toml', '.ini', '.conf', '.txt')):
        return 'configuration'
    return None


def canonical(raw):
    from eccscan import TARGET_SCHEMES, normalized_host, authority
    if '$' in raw or '{' in raw or '}' in raw or '*' in raw:
        return None, 'DYNAMIC_OR_WILDCARD'
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in TARGET_SCHEMES:
            return None, 'PLAINTEXT_OR_UNSUPPORTED_SCHEME'
        host = normalized_host(parsed.hostname)
        port = parsed.port if parsed.port is not None else TARGET_SCHEMES[scheme][0]
        if not 1 <= port <= 65535:
            raise ValueError('invalid port')
        return scheme+'://'+authority(host, port), None
    except (ValueError, TypeError, UnicodeError):
        return None, 'INVALID_LITERAL'


def discover(paths=(), profiles=()):
    report = {'schema_version': 1, 'mode': 'offline_candidate_discovery',
              'candidates': [], 'sources': [], 'gaps': [], 'profiles': [],
              'coverage_note': 'Static URL literals and profile seeds only; candidates are not observed connections. No execution, expansion, redirect following, DNS or network requests.'}
    found = {}
    def add(target, evidence):
        if target not in found:
            found[target] = {'target': target, 'status': 'UNVERIFIED_CANDIDATE', 'evidence': []}
        found[target]['evidence'].append(evidence)
    for index, raw_path in enumerate(paths, 1):
        path = Path(raw_path)
        kind = config_kind(path)
        source = {'source_id': index, 'kind': kind or 'unsupported', 'status': 'UNKNOWN'}
        report['sources'].append(source)
        def gap(reason, line=None):
            item = {'source_id': index, 'reason': reason}
            if line is not None:
                item['line'] = line
            report['gaps'].append(item)
        if not kind:
            gap('UNSUPPORTED_FILE_TYPE')
            continue
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CONFIG_BYTES:
                gap('NOT_REGULAR_OR_TOO_LARGE')
                continue
            with path.open('rb') as stream:
                data = stream.read(MAX_CONFIG_BYTES + 1)
            if len(data) > MAX_CONFIG_BYTES or b'\0' in data:
                gap('BINARY_OR_TOO_LARGE')
                continue
            content = data.decode('utf-8-sig')
        except (OSError, UnicodeError):
            gap('FILE_UNREADABLE')
            continue
        source['status'] = 'PARSED'
        for line_no, line in enumerate(content.splitlines(), 1):
            if line.lstrip().startswith(('#', '//', ';', '<!--')):
                continue
            for match in URL.finditer(line):
                raw = match.group(1).rstrip('.,);')
                while raw.endswith(']') and raw.count(']') > raw.count('['):
                    raw = raw[:-1]
                target, reason = canonical(raw)
                if reason:
                    gap(reason, line_no)
                else:
                    add(target, {'source_id': index, 'line': line_no, 'kind': kind})
    for name in dict.fromkeys(profiles):
        if name != 'github-copilot':
            report['gaps'].append({'profile': name, 'reason': 'UNKNOWN_PROFILE'})
            continue
        report['profiles'].append({'name': name, 'source': PROFILE['source'], 'reviewed_on': PROFILE['reviewed_on'],
                                   'unresolved_patterns': list(PROFILE['unresolved_patterns'])})
        for host in PROFILE['hosts']:
            add('https://'+host+':443', {'profile': name})
        for host in PROFILE['websocket_hosts']:
            add('wss://'+host+':443', {'profile':name})
        report['gaps'].append({'profile': name, 'reason': 'TENANT_WILDCARDS_AND_CLIENT_SPECIFIC_ENDPOINTS_REQUIRE_EXPLICIT_INPUT'})
    report['candidates'] = sorted(found.values(), key=lambda x: x['target'])
    return report

