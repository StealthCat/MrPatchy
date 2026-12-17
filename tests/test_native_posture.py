"""Opt-in Linux bridge to rule checks. Never print account or configuration values."""
import json
import os
import sys
import time
import unittest

from app import posture, posture_accounts, posture_audit, posture_firewall, posture_mac, posture_sudo

FAMILIES = {
    'ssh': posture.evaluate_ssh,
    'sudo': posture_sudo.evaluate_sudo,
    'account': posture_accounts.evaluate_accounts,
    'mac': posture_mac.evaluate_mac,
    'audit': posture_audit.evaluate_audit,
    'firewall': posture_firewall.evaluate_firewall,
}


@unittest.skipUnless(sys.platform == 'linux' and os.environ.get('MRPATCHY_NATIVE_POSTURE') == '1',
                     'Requires explicit opt-in on an isolated Linux test machine')
class NativePosture(unittest.TestCase):
    def test_local_collectors(self):
        from target import bridge

        self.assertEqual(os.geteuid(), 0, 'Use the test target agent execution account')
        for family, evaluate in FAMILIES.items():
            with self.subTest(family=family):
                started = time.monotonic()
                before = time.time()
                raw = getattr(bridge, family + '_posture')()
                now = time.time()
                size = len(json.dumps(raw).encode())
                self.assertLessEqual(size, 512 * 1024)
                self.assertLess(time.monotonic() - started, 30)
                self.assertEqual(raw.get('version'), 1)
                self.assertTrue(before <= raw['collected_at'] <= now)
                # Never interpolate raw account data into assertion failures.
                if family == 'account':
                    for account in raw.get('accounts', []):
                        self.assertTrue(account.keys() == posture_accounts.ACCOUNT_FIELDS)
                        self.assertTrue(account['password'] in posture_accounts.PASSWORD_STATES)
                    for entry in raw.get('key_files', []):
                        self.assertTrue(entry.keys() == posture_accounts.KEY_FILE_FIELDS)
                        self.assertTrue(all(key.keys() == posture_accounts.KEY_FIELDS for key in entry['keys']))
                if family == 'sudo':
                    for grant in raw.get('rules', []):
                        self.assertTrue(grant.keys() == {'principal', 'nopasswd', 'all_commands'})
                current = evaluate(raw, now)
                self.assertTrue(bool(current['results']))
                self.assertIn(current['state'], posture.STATES)
                self.assertEqual(sum(current['counts'].values()), len(current['results']))
                if family == 'mac' and any(os.path.lexists(path) for path in (
                        '/run/systemd/container', '/.dockerenv', '/run/.containerenv')):
                    self.assertEqual(raw.get('error'), 'container_scope')
                if 'error' in raw:
                    self.assertEqual(current['state'], 'unknown')
                if raw.get('applicable') is False:
                    self.assertEqual(current['state'], 'not_applicable')
                ids = {rule['rule'] for rule in current['results']}
                self.assertEqual(len(ids), len(current['results']))
                for rule in current['results']:
                    self.assertTrue(rule['expected'])
                    self.assertTrue('measured' in rule)
                    self.assertIn(rule['state'], posture.STATES)
                    self.assertEqual(rule['rule_version'], current['version'])
                    if rule['state'] == 'fail':
                        self.assertTrue(bool(rule['remediation']))
                for evidence, clock in (
                    (raw, now + posture.DEFAULT_MAX_AGE + 1),
                    (raw, before - posture.FUTURE_SKEW - 1),
                    (dict(raw, error='collection_failed'), now),
                ):
                    report = evaluate(evidence, clock)
                    self.assertEqual(report['state'], 'unknown')
                    self.assertEqual({r['rule'] for r in report['results']}, ids)
                    self.assertTrue(all(r['state'] == 'unknown' for r in report['results']))
                    self.assertEqual(report['counts']['unknown'], len(current['results']))
                print(f"{family} v{current['version']} {size} bytes {current['state']}")
