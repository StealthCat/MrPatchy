"""fail2ban command-action contract (#1263 increment 5).

Expected outcomes follow fail2ban 1.0.2 (Ubuntu ``1.0.2-3ubuntu0.1``)
``client/actionreader.py`` ``ActionReader.getOptions``/``convert``,
``client/configreader.py`` ``DefinitionInitConfigReader`` and
``helpers.substituteRecursiveTags``. The iptables fixture is an excerpt of the
stock ``action.d/iptables.conf`` and ``iptables-multiport.conf``.
"""
import unittest

from app import fail2ban_actions as fa, fail2ban_jails as fj

B = '/etc/fail2ban'
A = B + '/action.d'

IPTABLES = '''[INCLUDES]
after = iptables.local

[Definition]
actionflush = <iptables> -F f2b-<name>
_ipt_chain_rule = <iptables> -C f2b-<name> -j <returntype>

[Init]
chain = INPUT
name = default
port = ssh
protocol = tcp
blocktype = REJECT --reject-with icmp-port-unreachable
returntype = RETURN
lockingopt = -w
iptables = iptables <lockingopt>

[Init?family=inet6]
blocktype = REJECT --reject-with icmp6-port-unreachable
iptables = ip6tables <lockingopt>
'''

MULTIPORT = '''[INCLUDES]
before = iptables.conf

[Definition]
actionstart = <iptables> -N f2b-<name>
              <iptables> -I <chain> -p <protocol> -m multiport --dports <port> -j f2b-<name>
actionban = <iptables> -I f2b-<name> 1 -s <ip> -j <blocktype>
actionunban = <iptables> -D f2b-<name> -s <ip> -j <blocktype>
'''

POPTS = {'port': 'ssh', 'logpath': '/var/log/auth.log', 'enabled': True}


def run(files, spec, jail='sshd', popts=POPTS, dirs=None, **kw):
    kw.setdefault('observed_trees', [B])
    return fa.resolve(files, dirs if dirs is not None else [], jail, spec, popts, **kw)


def stock():
    return {B + '/jail.conf': '', A + '/iptables.conf': IPTABLES, A + '/iptables-multiport.conf': MULTIPORT}


class IptablesStock(unittest.TestCase):
    def test_multiport_with_jail_options(self):
        r = run(stock(), 'iptables-multiport[name=SSH, port="22,2222"]')
        self.assertTrue(r['complete'])
        self.assertEqual(r['status'], 'starts')
        self.assertEqual(r['files'], [A + '/iptables.conf', A + '/iptables-multiport.conf'])
        self.assertEqual(r['actname'], 'iptables-multiport-SSH')
        c = r['commands']
        # <iptables> has a ?family=inet6 variant, so the client leaves it for the server.
        self.assertEqual(c['actionstart'], '<iptables> -N f2b-SSH\n<iptables> -I INPUT -p tcp -m multiport '
                                           '--dports 22,2222 -j f2b-SSH')
        self.assertEqual(c['actionban'], '<iptables> -I f2b-SSH 1 -s <ip> -j <blocktype>')
        self.assertEqual(c['actionflush'], '<iptables> -F f2b-SSH')
        self.assertEqual(r['runtime_tags']['actionban'], ['blocktype', 'ip', 'iptables'])
        self.assertEqual(r['properties']['iptables?family=inet6'], 'ip6tables <lockingopt>')
        self.assertEqual(r['properties']['name'], 'SSH')
        self.assertEqual(r['properties']['port'], '22,2222')
        self.assertNotIn('known/port', r['properties'])
        self.assertEqual(r['stream'][0], ['set', 'sshd', 'addaction', 'iptables-multiport-SSH'])
        self.assertEqual(r['stream'][1][:4], ['multi-set', 'sshd', 'action', 'iptables-multiport-SSH'])
        self.assertEqual(r['runs_as'], 'root')
        self.assertFalse(r['authorizes_response'])
        self.assertEqual(r['origin'], 'not_assessed')
        self.assertIsNone(r['verdict'])

    def test_name_defaults_to_jail(self):
        r = run(stock(), 'iptables-multiport')
        self.assertEqual(r['actname'], 'iptables-multiport')
        self.assertIn('f2b-sshd', r['commands']['actionban'])
        # [Init] port=ssh is used because the action did not set port.
        self.assertIn('--dports ssh', r['commands']['actionstart'])

    def test_actname_prefix_rule(self):
        self.assertEqual(run(stock(), 'iptables-multiport[name=sshd-ddos]')['actname'], 'iptables-multiport-ddos')
        self.assertEqual(run(stock(), 'iptables-multiport[actname=custom]')['actname'], 'custom')

    def test_local_override_and_d_order(self):
        files = stock()
        files[A + '/iptables-multiport.local'] = '[Definition]\nactionban = touch /tmp/x-<name>\n'
        files[A + '/iptables-multiport.d/10.conf'] = '[Init]\nchain = FORWARD\n'
        r = run(files, 'iptables-multiport')
        self.assertEqual(r['files'], [A + '/iptables.conf', A + '/iptables-multiport.conf',
                                      A + '/iptables-multiport.d/10.conf', A + '/iptables-multiport.local'])
        self.assertEqual(r['commands']['actionban'], 'touch /tmp/x-sshd')
        self.assertIn('-I FORWARD', r['commands']['actionstart'])
        self.assertEqual(r['runtime_tags']['actionban'], [])


class Semantics(unittest.TestCase):
    def files(self, text, name='a'):
        return {A + '/' + name + '.conf': text}

    def test_jail_options_are_interpolation_vars(self):
        r = run(self.files('[Definition]\nactionban = ban %(logpath)s <ip>\n'), 'a')
        self.assertEqual(r['commands']['actionban'], 'ban /var/log/auth.log <ip>')

    def test_action_options_override_jail_and_init(self):
        text = '[Definition]\nactionban = ban <port> %(port)s <known/port>\n[Init]\nport = 1\n'
        r = run(self.files(text), 'a[port=9]')
        # %(port)s reads the merged jail+action vars; <known/port> keeps [Init].
        self.assertEqual(r['commands']['actionban'], 'ban 9 9 1')

    def test_jail_supplied_command_wins(self):
        r = run(self.files('[Definition]\nactionban = stock\n'), 'a[actionban="echo <name>"]')
        self.assertEqual(r['commands']['actionban'], 'echo sshd')

    def test_supplied_key_skips_broken_definition(self):
        # getOptions never reads a [Definition] key the jail or action supplies.
        r = run(self.files('[Definition]\nactionban = %(nope)s\n'), 'a[actionban=ok]')
        self.assertTrue(r['complete'])
        self.assertEqual(r['commands']['actionban'], 'ok')

    def test_definition_fallback_for_tags(self):
        r = run(self.files('[Definition]\nhelper = /usr/bin/h\nactionban = <helper> <ip>\n'), 'a')
        self.assertEqual(r['commands']['actionban'], '/usr/bin/h <ip>')

    def test_escaped_and_ignored_tags_stay(self):
        text = '[Definition]\nactionban = x <matches> <timeout> <bantime>\n[Init]\ntimeout = 5\nbantime = 6\nmatches = m\n'
        r = run(self.files(text), 'a')
        self.assertEqual(r['commands']['actionban'], 'x <matches> <timeout> <bantime>')
        self.assertEqual(r['runtime_tags']['actionban'], ['bantime', 'matches', 'timeout'])

    def test_embedded_tag_resolution(self):
        text = '[Definition]\nactionban = <cmd>\n[Init]\ncmd = run-<what>\nwhat = <inner>\ninner = it\n'
        self.assertEqual(run(self.files(text), 'a')['commands']['actionban'], 'run-it')

    def test_flags_are_converted(self):
        text = '[Definition]\nactionstart_on_demand = yes\nnorestored = 0\nactionban = b\n'
        r = run(self.files(text), 'a')
        self.assertEqual(r['flags'], {'actionstart_on_demand': True, 'norestored': False})
        self.assertNotIn('norestored', r['commands'])

    def test_no_definition_section_sends_none(self):
        # getOptions sets every key to None on NoSectionError, and substitution
        # only replaces values it changed, so the client streams None.
        r = run(self.files('[Init]\nx = 1\n'), 'a')
        self.assertTrue(r['complete'])
        self.assertIsNone(r['commands']['actionban'])
        self.assertIsNone(r['flags']['norestored'])
        self.assertNotIn('actionban', r['runtime_tags'])

    def test_include_and_default(self):
        files = {A + '/c.conf': '[DEFAULT]\nbin = /sbin/x\n[Definition]\nactionban = <bin> <ip>\n',
                 A + '/a.conf': '[INCLUDES]\nbefore = c.conf\n[Definition]\nactionban = %(bin)s -b <ip>\n'}
        r = run(files, 'a')
        self.assertEqual(r['files'], [A + '/c.conf', A + '/a.conf'])
        self.assertEqual(r['commands']['actionban'], '/sbin/x -b <ip>')

    def test_substitute_recursive_tags_matches_upstream_examples(self):
        self.assertEqual(fa.substitute_recursive_tags({'a': '3', 'b': '<a>_3'}), {'a': '3', 'b': '3_3'})
        self.assertEqual(fa.substitute_recursive_tags({'a': '<b>', 'b': '<c>', 'c': 'x', 'd': '<missing>'}),
                         {'a': 'x', 'b': 'x', 'c': 'x', 'd': '<missing>'})


class FailClosed(unittest.TestCase):
    def gap(self, r):
        self.assertFalse(r['complete'])
        self.assertEqual(r['commands'], {})
        self.assertEqual(r['stream'], [])
        return r['gaps'][0]['code']

    def test_self_reference(self):
        r = run({A + '/a.conf': '[Definition]\nactionban = <x>\n[Init]\nx = <x>\n'}, 'a')
        self.assertEqual(self.gap(r), 'recursive_tags')

    def test_mutual_recursion(self):
        r = run({A + '/a.conf': '[Definition]\nactionban = <x>\n[Init]\nx = <y>\ny = <x>\n'}, 'a')
        self.assertEqual(self.gap(r), 'recursive_tags')

    def test_interpolation_error(self):
        r = run({A + '/a.conf': '[Definition]\nactionban = %(nope)s\n'}, 'a')
        self.assertEqual(self.gap(r), 'interpolation_error')

    def test_parse_error(self):
        self.assertEqual(self.gap(run({A + '/a.conf': 'no header\n'}, 'a')), 'parse_error')

    def test_unobserved_directory(self):
        r = fa.resolve({A + '/a.conf': '[Definition]\n'}, [], 'sshd', 'a', POPTS)
        self.assertEqual(self.gap(r), 'file_not_observed')

    def test_nul_and_bad_utf8(self):
        self.assertEqual(self.gap(run({A + '/a.conf': b'[Definition]\x00'}, 'a')), 'file_nul')
        self.assertEqual(self.gap(run({A + '/a.conf': b'[Definition]\nx=\xff\n'}, 'a')), 'file_invalid_utf8')

    def test_uncaptured_file(self):
        r = run({}, 'a', uncaptured={A + '/a.conf': 'symlink'})
        self.assertEqual(self.gap(r), 'symlink')

    def test_traversal(self):
        r = run({A + '/a.conf': '[INCLUDES]\nbefore = ../../x.conf\n[Definition]\n'}, 'a')
        self.assertEqual(self.gap(r), 'path_traversal')

    def test_missing_inputs_and_limits(self):
        self.assertEqual(self.gap(fa.resolve(None, None, 'sshd', 'a')), 'file_not_observed')
        many = {f'{A}/f{i}.conf': '' for i in range(fj.MAX_FILES + 1)}
        self.assertEqual(self.gap(run(many, 'a')), 'too_large')

    def test_runaway_expansion(self):
        text = '[Definition]\nactionban = <a>\n[Init]\n' + ''.join(
            f'{c} = <{n}><{n}><{n}><{n}>\n' for c, n in zip('abcdefghij', 'bcdefghijk')) + 'k = ' + 'x' * 64 + '\n'
        self.assertEqual(self.gap(run({A + '/a.conf': text}, 'a')), 'too_large')


class Outcomes(unittest.TestCase):
    def test_action_not_found_is_a_jail_config_error(self):
        r = run({}, 'missing')
        self.assertEqual((r['status'], r['config_error'], r['complete']), ('config_error', 'action_not_found', True))

    def test_invalid_spec(self):
        r = run({}, 'a[x=1')
        self.assertEqual((r['status'], r['config_error']), ('config_error', 'invalid_action'))

    def test_python_action_is_reported_not_resolved(self):
        r = run({}, 'smtp.py[dest=root]')
        self.assertEqual((r['kind'], r['actname'], r['status']), ('python', 'smtp', 'starts'))
        self.assertEqual(r['files'], [A + '/smtp.py'])
        self.assertEqual(r['gaps'][0]['code'], 'python_action_code')
        self.assertFalse(r['complete'])

    def test_digest_is_stable_and_input_sensitive(self):
        a, b = run(stock(), 'iptables-multiport'), run(stock(), 'iptables-multiport')
        self.assertEqual(a['digest'], b['digest'])
        self.assertNotEqual(a['digest'], run(stock(), 'iptables-multiport[port=1]')['digest'])


if __name__ == '__main__':
    unittest.main()
