import argparse
import json
import os
import secrets
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


VERSION = '0.7.0rc1'
PROVENANCE_FIELDS = ('generated_at_utc','tool_version','python_version','cryptography_version','python_openssl_version','openssl_cli_version')

def provenance(data):
    import ssl
    import cryptography
    import subprocess
    tls = data.get('tls') or any(isinstance(r,dict) and r.get('tls') for r in data.get('connections',[]))
    cli=None
    if tls:
        try:
            with subprocess.Popen(['openssl','version'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as process:
                try:
                    raw,_=process.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raw=b''
                if process.returncode==0 and len(raw)<=1024:
                    cli=raw.decode('ascii','replace').strip()
        except OSError:
            pass
    return {'generated_at_utc':datetime.now(timezone.utc).isoformat(),'tool_version':VERSION,'python_version':sys.version.split()[0],'cryptography_version':cryptography.__version__,'python_openssl_version':ssl.OPENSSL_VERSION,'openssl_cli_version':cli}

def add_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--output', type=Path, help='write to a new file in an owner-only directory')
    group.add_argument('--stdout', action='store_true', help='explicitly allow report data on stdout')


def save(text, output=None, suffix='json'):
    if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
        raise OSError('protected output unsupported on this platform')
    if output is None:
        parent = Path.home() / '.eccscan-results'
        parent.mkdir(mode=0o700, exist_ok=True)
        name = 'scan-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + secrets.token_hex(8) + '.' + suffix
    else:
        output = Path(output)
        parent, name = output.parent, output.name
        if name in ('', '.', '..'):
            raise ValueError('invalid output filename')
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    tmp = '.partial-' + secrets.token_hex(16)
    created = False
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError('output directory must be owned by current user with mode 0700')
        f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        created = True
        with os.fdopen(f, 'w', encoding='utf-8', newline='') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(tmp, dir_fd=fd)
        created = False
        os.fsync(fd)
    finally:
        if created:
            os.unlink(tmp, dir_fd=fd)
        os.close(fd)
    return parent / name


def emit(args, data, suffix='json'):
    if suffix=='json' and isinstance(data,dict) and 'provenance' not in data:
        data={**data,'provenance':provenance(data)}
    text = json.dumps(data, indent=2, ensure_ascii=True) + '\n' if suffix == 'json' else data
    if args.stdout:
        sys.stdout.write(text)
        return True
    try:
        save(text, args.output, suffix)
    except (OSError, ValueError):
        print('eccscan: protected local output failed; no report written to stdout', file=sys.stderr)
        return False
    return True

