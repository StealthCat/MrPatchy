"""Tests for the pure strongSwan legacy ipsec.conf updown contract (roadmap F slice, #1624 increment 6)."""
from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'app'))

import strongswan_ipsec_conf as sic

CONF = '/etc/ipsec.conf'
NATIVE = os.path.join(os.path.dirname(__file__), 'fixtures', 'strongswan_ipsec_conf_native.json')


def run(text, files=None, directories=None, **kwargs):
    captured = {CONF: text}
    captured.update(files or {})
    return sic.evaluate(files=captured, directories=directories or {}, **kwargs)


def commands(result):
    return {r['connection']: r['command'] for r in result['commands'] if r['runs']}


def codes(result, kind='gaps'):
    return [entry['code'] for entry in result[kind]]


class NativeStarterTest(unittest.TestCase):
    """Every captured native 5.9.13 starter/charon case matches the contract, end by end."""

    def test_native_cases(self):
        with open(NATIVE, encoding='utf-8') as handle:
            data = json.load(handle)
        includes = data['includes']
        directories = {}
        for path in includes:
            directory, name = os.path.split(path)
            directories.setdefault(directory, []).append(name)
        directories['/etc/ipsec.d/nomatch'] = None
        self.assertEqual(len(data['cases']), 13)
        for case in data['cases']:
            with self.subTest(case=case['name']):
                result = run(case['conf'], files=includes, directories=directories,
                             local_addresses=data['local_addresses'])
                loaded = {r['connection']: {s: r['ends'][s]['command'] for s in sic.SIDES}
                          for r in result['commands'] if not r['connection_ignored']}
                self.assertEqual(loaded, case['native'])
                if not case['native']:
                    self.assertFalse(result['root_commands'])


class GrammarTest(unittest.TestCase):
    def test_precedence_own_also_default(self):
        result = run('conn %default\n\tleftupdown=/d.sh\n\tauto=add\n'
                     'conn a\n\talso=b\n\tright=192.0.2.1\n\tauto=start\n'
                     'conn b\n\tleftupdown=/b.sh\n\talso=c\n'
                     'conn c\n\tleftupdown=/c.sh\n\trightupdown=/c-r.sh\n\tauto=ignore\n'
                     'conn e\n\tright=192.0.2.2\n')
        rows = {r['connection']: r for r in result['commands']}
        # b's own value beats c's; also= beats %default, so b and c inherit c's auto=ignore and do not load.
        self.assertEqual(sorted(rows), ['a', 'e'])
        self.assertEqual(rows['a']['command'], '/b.sh')
        self.assertEqual(rows['a']['ends']['right']['command'], '/c-r.sh')
        self.assertEqual(rows['e']['command'], '/d.sh')
        self.assertTrue(result['complete'])

    def test_default_auto_is_ignore_and_route_start_load(self):
        result = run('conn a\n\tleftupdown=/a.sh\nconn b\n\tleftupdown=/b.sh\n\tauto=route\n'
                     'conn c\n\tleftupdown=/c.sh\n\tauto=start\n')
        self.assertEqual(commands(result), {'b': '/b.sh', 'c': '/c.sh'})
        self.assertEqual(result['commands'][0]['argv'], ['/bin/sh', '-c', '2>&1 /b.sh'])
        self.assertEqual(result['root_commands'], [0, 1])

    def test_values_words_quotes_comments_escapes(self):
        result = run('conn a\n\tauto=add\n\tleftupdown=/x.sh  a   b#c d\n'
                     'conn b\n\tauto=add\n\tleftupdown="q #k \\"z\\" \\$v \\q\\tt\\nn" w\n')
        self.assertEqual(commands(result), {'a': '/x.sh a b', 'b': 'q #k "z" $v q\tt\nn w'})
        notes = [n for n in result['notes'] if n['code'] == 'multiline_command']
        self.assertEqual([n['connection'] for n in notes], ['b'])
        self.assertIsNone(result['commands'][1]['program'])
        self.assertEqual(result['commands'][0]['program'], '/x.sh')

    def test_duplicate_sections_merge_and_last_value_wins(self):
        result = run('conn a\n\tauto=add\n\tleftupdown=/1.sh\n\tleftupdown=/2.sh\nconn a\n\tleftupdown=/3.sh\n')
        self.assertEqual(commands(result), {'a': '/3.sh'})
        self.assertEqual(result['commands'][0]['line'], 6)

    def test_firewall(self):
        result = run('conn %default\n\tauto=add\n\tleftfirewall=yes\n'
                     'conn a\n\tright=192.0.2.1\n'
                     'conn b\n\tleftupdown=/b.sh\n'
                     'conn c\n\tleftfirewall=no\n\tleftupdown=\n'
                     'conn d\n\tleftfirewall=YES\n'
                     'conn e\n\tleftfirewall=no\n\trightfirewall=yes\n\trightupdown=/r.sh\n')
        rows = {r['connection']: r for r in result['commands']}
        self.assertEqual(rows['a']['command'], sic.FIREWALL_COMMAND)
        self.assertEqual(rows['a']['source'], 'leftfirewall')
        self.assertEqual(rows['b']['ignored_reason'], 'firewall_and_updown')
        self.assertFalse(rows['b']['runs'])
        self.assertIsNone(rows['c']['command'])
        self.assertFalse(rows['c']['runs'])
        self.assertEqual(rows['d']['ignored_reason'], 'bad_argument_value')
        self.assertEqual(rows['e']['ignored_reason'], 'firewall_and_updown')
        self.assertEqual(commands(result), {'a': sic.FIREWALL_COMMAND})
        self.assertTrue(result['complete'])

    def test_bad_auto_ignores_connection(self):
        result = run('conn a\n\tauto=bogus\n\tleftupdown=/a.sh\n')
        self.assertEqual(result['commands'][0]['ignored_reason'], 'bad_argument_value')
        self.assertEqual(commands(result), {})

    def test_fatal_errors_load_nothing(self):
        cases = {
            'also_missing': 'conn a\n\tauto=add\n\tleftupdown=/a.sh\n\talso=nope\n',
            'also_loop': 'conn a\n\tauto=add\n\talso=b\nconn b\n\talso=a\n\tleftupdown=/b.sh\n',
            'unterminated_quote': 'conn a\n\tauto=add\n\tleftupdown="/a.sh\n',
            'syntax': 'conn a\n\tauto=add\n\tleftupdown=/a.sh x=y\n',
        }
        for reason, text in cases.items():
            with self.subTest(reason=reason):
                result = run('conn ok\n\tauto=add\n\tleftupdown=/ok.sh\n' + text)
                self.assertEqual(result['commands'], [])
                self.assertEqual(result['config_rejected']['code'], reason)
                self.assertIn('config_rejected', codes(result))
                self.assertFalse(result['complete'])
        result = run('conn a\n\tauto=add\nleftupdown=/x.sh\n')
        self.assertEqual(result['config_rejected']['code'], 'syntax')
        result = run('\tleftupdown=/x.sh\nconn a\n\tauto=add\n')
        self.assertEqual(result['config_rejected']['code'], 'syntax')

    def test_ca_and_config_setup_are_not_connections(self):
        result = run('config setup\n\tcharondebug="cfg 2"\nca x\n\tauto=add\n\tleftupdown=/ca.sh\n'
                     'conn a\n\tauto=add\n\tleftupdown=/a.sh\n')
        self.assertEqual(commands(result), {'a': '/a.sh'})


class IncludeTest(unittest.TestCase):
    def test_sorted_hidden_relative_and_settings_after_include(self):
        files = {'/etc/rel/b.conf': 'conn b\n\tauto=add\n\tleftupdown=/b.sh\n',
                 '/etc/rel/a.conf': 'conn a\n\tauto=add\n',
                 '/etc/rel/.h.conf': 'conn h\n\tauto=add\n\tleftupdown=/h.sh\n'}
        result = run('include rel/*.conf\n\tleftupdown=/after.sh\n', files=files,
                     directories={'/etc/rel': ['b.conf', '.h.conf', 'a.conf']})
        self.assertEqual([r['connection'] for r in result['commands']], ['a', 'b'])
        # The indented setting after the include belongs to b, the last section that file opened.
        self.assertEqual(commands(result), {'b': '/after.sh'})
        self.assertEqual(result['files'], [CONF, '/etc/rel/a.conf', '/etc/rel/b.conf'])
        self.assertTrue(result['complete'])

    def test_no_match_and_absent_directory_are_notes(self):
        result = run('include /etc/x/*.conf\ninclude /etc/y/*.conf\nconn a\n\tauto=add\n\tleftupdown=/a.sh\n',
                     directories={'/etc/x': [], '/etc/y': None})
        self.assertTrue(result['complete'])
        self.assertEqual(codes(result, 'notes').count('include_no_match'), 2)

    def test_unobserved_and_unsupported_are_blocking(self):
        cases = {
            'directory_not_observed': ('include /etc/x/*.conf\n', {}, {}),
            'file_not_observed': ('include /etc/x/one.conf\n', {}, {}),
            'include_pattern_unsupported': ('include /etc/*/x.conf\n', {}, {}),
            'nul_byte': ('include /etc/x/n.conf\n', {'/etc/x/n.conf': 'conn a\x00\n'}, {}),
            'include_depth': ('include /etc/ipsec.conf\n', {}, {}),
        }
        for code, (text, files, dirs) in cases.items():
            with self.subTest(code=code):
                result = run(text, files=files, directories=dirs)
                self.assertIn(code, codes(result))
                self.assertFalse(result['complete'])
        self.assertIn('file_not_observed', codes(sic.evaluate(files={})))
        self.assertEqual(sic.evaluate(files={CONF: None})['commands'], [])

    def test_limits(self):
        self.assertIn('text_too_large', codes(run('#' * (sic.MAX_TEXT + 1))))


class LocalEndTest(unittest.TestCase):
    BODY = '\tauto=add\n\tleftupdown=/l.sh\n\trightupdown=/r.sh\n'

    def side(self, ends, local):
        result = run('conn a\n' + ends + self.BODY, local_addresses=local)
        return result['commands'][0], result

    def test_left_any_is_local(self):
        for ends in ('', '\tleft=%any\n\tright=192.0.2.1\n', '\tleft=%defaultroute\n'):
            row, result = self.side(ends, None)
            self.assertEqual((row['side'], row['command']), ('left', '/l.sh'))
            self.assertTrue(result['complete'])

    def test_swap_when_right_is_local(self):
        # Native: "left is other host, swapping ends", and charon uses rightupdown.
        row, _result = self.side('\tleft=192.0.2.200\n\tright=127.0.0.1\n', ['127.0.0.1'])
        self.assertEqual((row['side'], row['command'], row['side_reason']), ('right', '/r.sh', 'right_is_local_swapped'))
        row, _ = self.side('\tleft=192.0.2.200\n\tright=192.0.2.9\n', ['127.0.0.1'])
        self.assertEqual((row['side'], row['side_reason']), ('left', 'neither_local_assume_left'))
        row, _ = self.side('\tleft=2001:db8::1\n\tright=::1\n', ['0:0::1'])
        self.assertEqual(row['side'], 'right')

    def test_unresolved_end_is_blocking(self):
        for ends, local, reason in (('\tleft=192.0.2.200\n', None, 'local_addresses_not_observed'),
                                    ('\tleft=vpn.example\n', ['127.0.0.1'], 'left_not_ip_literal'),
                                    ('\tleft=192.0.2.200\n\tright=peer.example\n', ['127.0.0.1'],
                                     'right_not_ip_literal')):
            with self.subTest(reason=reason):
                row, result = self.side(ends, local)
                self.assertIsNone(row['side'])
                self.assertFalse(row['runs'])
                self.assertEqual(row['side_reason'], reason)
                self.assertIn('local_end_unresolved', codes(result))
                self.assertFalse(result['complete'])

    def test_invalid_local_address(self):
        _, result = self.side('', ['not-an-ip'])
        self.assertIn('local_address_invalid', codes(result))


class AccountAndSafetyTest(unittest.TestCase):
    def test_uid_and_invariants(self):
        text = 'conn a\n\tauto=add\n\tleftupdown=/a.sh; id\n'
        result = run(text)
        self.assertEqual(result['commands'][0]['uid'], 0)
        self.assertEqual(result['commands'][0]['shell_metacharacters'], [';'])
        self.assertEqual((result['origin'], result['authorizes_response']), ('not_assessed', False))
        self.assertIn('updown_plugin_load_not_assessed', codes(result, 'notes'))
        non_root = run(text, charon_uid=100)
        self.assertIn('charon_not_root', codes(non_root))
        self.assertEqual(non_root['root_commands'], [])
        for bad in (-1, True, 2 ** 32, '0'):
            invalid = run(text, charon_uid=bad)
            self.assertIsNone(invalid['commands'][0]['uid'])
            self.assertIn('charon_uid_invalid', codes(invalid))

    def test_fingerprint_tracks_commands(self):
        a = run('conn a\n\tauto=add\n\tleftupdown=/a.sh\n')
        b = run('# moved\n\nconn a\n\tauto=add\n\tleftupdown=/a.sh\n')
        c = run('conn a\n\tauto=add\n\tleftupdown=/b.sh\n')
        self.assertEqual(a['command_sha256'], b['command_sha256'])
        self.assertNotEqual(a['command_sha256'], c['command_sha256'])

    def test_long_acyclic_also_chain_is_bounded(self):
        # Review of 8f3d201: 1,100 chained sections raised RecursionError instead of returning a result.
        sections = ['conn c0\n\tauto=add\n\tleftupdown=/x.sh\n'] + [
            f'conn c{i}\n\talso=c{i - 1}\n' for i in range(1, 1100)]
        for order, parts in (('forward', sections), ('reverse', sections[::-1])):
            with self.subTest(order=order):
                result = run(''.join(parts))
                deep = sorted(int(g['connection'][1:]) for g in result['gaps'] if g['code'] == 'also_depth')
                # c0..c32 have chains of at most MAX_ALSO_DEPTH also= links, whatever the section order.
                self.assertEqual(deep, list(range(sic.MAX_ALSO_DEPTH + 1, 1100)))
                self.assertIsNone(result['config_rejected'])
                self.assertFalse(result['complete'])
                self.assertEqual(sorted(commands(result), key=lambda n: int(n[1:])),
                                 [f'c{i}' for i in range(sic.MAX_ALSO_DEPTH + 1)])
                self.assertEqual(set(commands(result).values()), {'/x.sh'})
        shallow = run(''.join(sections[:sic.MAX_ALSO_DEPTH + 1][::-1]))
        self.assertTrue(shallow['complete'])
        self.assertEqual(len(commands(shallow)), sic.MAX_ALSO_DEPTH + 1)

    def test_multi_name_also_is_blocking(self):
        result = run('conn a\n\tauto=add\n\talso=b c\nconn b\n\tleftupdown=/b.sh\nconn c\n\tleftupdown=/c.sh\n')
        self.assertIn('also_value_unverified', codes(result))
        self.assertFalse(result['complete'])


if __name__ == '__main__':
    unittest.main()
