import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import eccscan
import eccdiscover


class DiscoveryTests(unittest.TestCase):
    def test_config_candidates_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'Jenkinsfile'
            p.write_text('''// https://ignored.test
url = "https://user:password-SENTINEL@jenkins.test:8443/job/private?token=TOKEN-SENTINEL"
url = "https://jenkins.test:8443/another"
url = "https://artifactory.test/artifactory/libs"
url = "https://${HOST}/path"
url = "http://plaintext.test"
url = "ssh://git@github.test/repo"
''')
            with patch('subprocess.run') as run:
                result = eccdiscover.discover([p])
            run.assert_not_called()
        self.assertEqual([r['target'] for r in result['candidates']], ['https://artifactory.test:443', 'https://jenkins.test:8443'])
        self.assertEqual(len(result['candidates'][1]['evidence']), 2)
        data = json.dumps(result)
        for value in ('password-SENTINEL', 'TOKEN-SENTINEL', '/job/private', 'ignored.test', str(p)):
            self.assertNotIn(value, data)
        self.assertTrue(any(g['reason'] == 'DYNAMIC_OR_WILDCARD' for g in result['gaps']))

    def test_maven_git_and_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            (d/'.git').mkdir()
            files=[d/'settings.xml',d/'.git'/'config',d/'application.properties']
            files[0].write_text('<url>https://repo.test/artifactory</url>')
            files[1].write_text('[remote "origin"]\nurl = https://github.test/team/repo.git')
            files[2].write_text('spring.datasource.url=jdbc:postgresql://db.test:5433/app')
            r=eccdiscover.discover(files)
        self.assertEqual({x['target'] for x in r['candidates']}, {'https://repo.test:443','https://github.test:443','postgresql://db.test:5433'})
        self.assertEqual([x['kind'] for x in r['sources']], ['maven','git','configuration'])

    def test_profile_no_wildcard_expansion(self):
        with patch('subprocess.run') as run:
            r=eccdiscover.discover(profiles=['github-copilot'])
        run.assert_not_called()
        self.assertEqual(len(r['candidates']), 17)
        self.assertTrue(all('*' not in x['target'] for x in r['candidates']))
        self.assertTrue(r['profiles'][0]['unresolved_patterns'])
        self.assertTrue(r['gaps'])

    def test_bounds_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            big=d/'big.conf'
            big.write_bytes(b'x'*(eccdiscover.MAX_CONFIG_BYTES+1))
            link=d/'link.conf'
            link.symlink_to(big)
            r=eccdiscover.discover([big,link,d/'absent.conf'])
        self.assertFalse(r['candidates'])
        self.assertEqual(len(r['gaps']),3)

    def test_ipv6_and_invalid_port(self):
        self.assertEqual(eccdiscover.canonical('https://[::1]:8443/a')[0], 'https://[::1]:8443')
        self.assertIsNone(eccdiscover.canonical('https://host.test:99999')[0])
        self.assertIsNone(eccdiscover.canonical('https://*.githubcopilot.com')[0])
        self.assertIsNone(eccdiscover.canonical('https://[::1')[0])

    def test_cli_offline_and_explicit_scan_separation(self):
        with patch('eccscan.inspect_tls') as probe, contextlib.redirect_stdout(io.StringIO()) as out:
            code=eccscan.main(['--stdout','--profile','github-copilot','--emit-targets'])
        probe.assert_not_called()
        self.assertEqual(code,2)
        self.assertEqual(len(out.getvalue().splitlines()),17)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            eccscan.main(['--stdout','--profile','github-copilot','--target','https://example.test'])


if __name__ == '__main__':
    unittest.main()
