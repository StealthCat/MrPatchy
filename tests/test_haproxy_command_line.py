"""Pure HAProxy command-line contract (#1555 increment 7)."""
import random
import unittest

from app import haproxy_command_line as hcl

DEFAULTS = hcl.DEFAULTS_PATH
SYSCONFIG = hcl.SYSCONFIG_PATH
# The stock files shipped by the packages (comments only on Ubuntu, an empty OPTIONS on CentOS Stream 9).
UBUNTU_DEFAULTS = ('# Defaults file for HAProxy\n#\n# This is sourced by both, the initscript and the systemd unit '
                   'file, so do not\n# treat it as a shell script fragment.\n\n# Change the config file location if '
                   'needed\n#CONFIG="/etc/haproxy/haproxy.cfg"\n\n# Add extra flags here, see haproxy(1) for a few '
                   'options\n#EXTRAOPTS="-de -m 16"\n')
RPM_SYSCONFIG = ('# Add extra options to the haproxy daemon here. This can be useful for\n# specifying multiple '
                 'configuration files with multiple -f options.\n# See haproxy(1) for a complete list of options.\n'
                 'OPTIONS=""\n')
ABSENT = {'state': 'absent'}


def regular(text):
    return {'state': 'regular', 'text': text}


def codes(result):
    return [g['code'] for g in result['gaps']]


class StockUnits(unittest.TestCase):
    def test_stock_debian_matches_evaluation(self):
        r = hcl.assess('debian', {DEFAULTS: regular(UBUNTU_DEFAULTS), SYSCONFIG: ABSENT})
        self.assertEqual(r['argv'], ['/usr/sbin/haproxy', '-Ws', '-f', '/etc/haproxy/haproxy.cfg', '-p',
                                     '/run/haproxy.pid', '-S', '/run/haproxy-master.sock'])
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg'])
        self.assertTrue(r['matches_evaluated'])
        self.assertTrue(r['complete'])
        self.assertEqual(r['gaps'], [])
        self.assertEqual(r['environment_files'], [])
        self.assertFalse(r['authorizes_response'])

    def test_stock_rpm_matches_evaluation(self):
        r = hcl.assess('rpm', {SYSCONFIG: regular(RPM_SYSCONFIG)})
        self.assertEqual(r['argv'], ['/usr/sbin/haproxy', '-Ws', '-f', '/etc/haproxy/haproxy.cfg', '-f',
                                     '/etc/haproxy/conf.d', '-p', '/run/haproxy.pid'])
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg', '/etc/haproxy/conf.d'])
        self.assertTrue(r['complete'])
        self.assertEqual(r['environment_files'], [SYSCONFIG])

    def test_missing_files_are_harmless(self):
        self.assertTrue(hcl.assess('debian', {DEFAULTS: ABSENT, SYSCONFIG: ABSENT})['complete'])
        self.assertTrue(hcl.assess('rpm', {SYSCONFIG: ABSENT})['complete'])

    def test_rpm_unit_ignores_etc_default(self):
        r = hcl.assess('rpm', {DEFAULTS: regular('CONFIG=/srv/x.cfg\n'), SYSCONFIG: ABSENT})
        self.assertTrue(r['complete'])
        self.assertEqual(r['config_files'][0], '/etc/haproxy/haproxy.cfg')

    def test_unknown_family_is_blocking(self):
        r = hcl.assess(None, {})
        self.assertEqual(codes(r), ['family_unknown'])
        self.assertFalse(r['complete'])
        self.assertFalse(r['authorizes_response'])


class Precedence(unittest.TestCase):
    def test_environment_file_overrides_unit_environment(self):
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG="/srv/lb.cfg"\n'), SYSCONFIG: ABSENT})
        self.assertEqual(r['config_files'], ['/srv/lb.cfg'])
        self.assertEqual(codes(r), ['config_files_changed'])
        self.assertIn('/srv/lb.cfg', r['gaps'][0]['detail'])
        self.assertFalse(r['complete'])

    def test_sysconfig_wins_over_default_on_debian(self):
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG=/a.cfg\n'), SYSCONFIG: regular('CONFIG=/b.cfg\n')})
        self.assertEqual(r['config_files'], ['/b.cfg'])
        self.assertEqual(r['environment_files'], [DEFAULTS, SYSCONFIG])

    def test_last_assignment_in_a_file_wins(self):
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG=/a.cfg\nCONFIG=/etc/haproxy/haproxy.cfg\n'),
                                  SYSCONFIG: ABSENT})
        self.assertTrue(r['complete'])

    def test_extra_f_in_options_and_extraopts(self):
        r = hcl.assess('rpm', {SYSCONFIG: regular('OPTIONS="-f /etc/haproxy/extra.cfg"\n')})
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg', '/etc/haproxy/conf.d',
                                             '/etc/haproxy/extra.cfg'])
        self.assertEqual(codes(r), ['config_files_changed'])
        r = hcl.assess('debian', {DEFAULTS: regular('EXTRAOPTS="-de -m 16 -f /etc/haproxy/conf.d"\n'),
                                  SYSCONFIG: ABSENT})
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg', '/etc/haproxy/conf.d'])
        self.assertEqual(codes(r), ['config_files_changed'])

    def test_stock_extraopts_example_is_harmless(self):
        r = hcl.assess('debian', {DEFAULTS: regular('EXTRAOPTS="-de -m 16"\n'), SYSCONFIG: ABSENT})
        self.assertTrue(r['complete'])
        self.assertNotIn('-S', r['argv'])  # the file replaces the unit's EXTRAOPTS

    def test_config_with_two_words_adds_a_file(self):
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG="/etc/haproxy/haproxy.cfg -f /srv/b.cfg"\n'),
                                  SYSCONFIG: ABSENT})
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg', '/srv/b.cfg'])
        self.assertEqual(codes(r), ['config_files_changed'])

    def test_empty_config_makes_f_take_the_next_word(self):
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG=\n'), SYSCONFIG: ABSENT})
        self.assertEqual(r['config_paths'], ['-p'])
        self.assertEqual(r['stops_before_config'], 'usage')
        self.assertEqual(codes(r), ['stops_before_config'])


class EnvironmentFiles(unittest.TestCase):
    def test_unobserved_and_unreadable_files_are_blocking(self):
        for observed in (None, {'state': 'unreadable'}, {'state': 'not_regular'}, {'state': 'unknown'},
                         {'state': 'regular'}):
            r = hcl.assess('debian', {DEFAULTS: observed, SYSCONFIG: ABSENT})
            self.assertEqual(codes(r), ['environment_file_unobserved'], observed)
            self.assertFalse(r['complete'])

    def test_unparsed_lines_fail_closed(self):
        for text in ('CONFIG=$HOME/x\n', 'CONFIG="a\\"b"\n', 'CONFIG=/a \\\n', 'export CONFIG=/a\n',
                     'CONFIG = /a\n', 'CONFIG="/a\x01"\n', 'garbage\n', 'CONFIG="/a\n'):
            r = hcl.assess('debian', {DEFAULTS: regular(text), SYSCONFIG: ABSENT})
            self.assertIn('environment_file_unparsed', codes(r), repr(text))
            self.assertFalse(r['complete'])

    def test_other_variables_are_blocking(self):
        r = hcl.assess('rpm', {SYSCONFIG: regular('OPTIONS=""\nLD_PRELOAD=/tmp/x.so\nLUA_INIT=@/tmp/a.lua\n')})
        self.assertEqual(codes(r), ['environment_variable_set', 'environment_variable_set'])
        self.assertIn('LD_PRELOAD', r['gaps'][0]['detail'])
        self.assertFalse(r['complete'])

    def test_comments_are_ignored(self):
        r = hcl.assess('debian', {DEFAULTS: regular('# CONFIG=/x\n; CONFIG=/y\n\n'), SYSCONFIG: ABSENT})
        self.assertTrue(r['complete'])


class HaproxyArguments(unittest.TestCase):
    def parse(self, *words):
        return hcl.parse_arguments(['/usr/sbin/haproxy', *words])

    def test_double_dash_takes_every_later_word(self):
        r = self.parse('-Ws', '--', 'a.cfg', '-p', 'b')
        self.assertEqual(r['config_paths'], ['a.cfg', '-p', 'b'])
        self.assertIsNone(r['stops_before_config'])

    def test_version_and_usage_stop_in_order(self):
        self.assertEqual(self.parse('-f', 'a', '-v')['stops_before_config'], 'version')
        self.assertEqual(self.parse('-f', 'a', '-vv')['stops_before_config'], 'version')
        self.assertEqual(self.parse('-f', 'a', 'extra')['stops_before_config'], 'usage')
        self.assertEqual(self.parse('-f', 'a', '')['stops_before_config'], 'usage')
        self.assertEqual(self.parse('-f')['stops_before_config'], 'usage')
        self.assertEqual(self.parse('-Ws')['stops_before_config'], 'usage')
        self.assertEqual(self.parse('-f', 'a', '-S')['stops_before_config'], 'usage')

    def test_prefix_matched_and_unmodelled_options_stop_the_model(self):
        for word in ('-fx', '-sf', '-st', '-cc', '-dM', '-dKall', '-dC', '-dL', '-Cdir', '-vfoo', '-Wsx', '-s',
                     '---', '-Z'):
            r = self.parse('-f', 'a', word, '/x')
            self.assertEqual(r['not_modelled'], word, word)

    def test_modelled_flags_and_values(self):
        r = self.parse('-Ws', '-q', '-V', '-D', '-db', '-dW', '-de', '-dr', '-x', '/s', '-L', 'peer', '-n', '9',
                       '-N', '9', '-m', '16', '-S', '/m', '-p', '/pid', '-f', 'a')
        self.assertEqual(r['config_paths'], ['a'])
        self.assertIsNone(r['not_modelled'])
        self.assertIsNone(r['stops_before_config'])

    def test_change_dir_and_check_mode(self):
        r = hcl.assess('debian', {DEFAULTS: regular('EXTRAOPTS="-C /srv -c"\n'), SYSCONFIG: ABSENT})
        self.assertEqual(r['change_dir'], '/srv')
        self.assertTrue(r['check_only'])
        self.assertEqual(codes(r), ['config_check_only', 'working_directory_changed'])
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG=lb.cfg\nEXTRAOPTS="-C srv"\n'), SYSCONFIG: ABSENT})
        self.assertEqual(r['config_files'], ['/srv/lb.cfg'])
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG=haproxy/haproxy.cfg\nEXTRAOPTS="-C /etc"\n'),
                                  SYSCONFIG: ABSENT})
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg'])
        self.assertEqual(codes(r), ['working_directory_changed'])

    def test_relative_path_without_change_dir_resolves_against_root(self):
        r = hcl.assess('debian', {DEFAULTS: regular('CONFIG=etc/haproxy/haproxy.cfg\n'), SYSCONFIG: ABSENT})
        self.assertEqual(r['config_files'], ['/etc/haproxy/haproxy.cfg'])
        self.assertTrue(r['complete'])

    def test_word_limit(self):
        r = hcl.assess('debian', {DEFAULTS: regular('EXTRAOPTS="' + ' '.join(['-q'] * 300) + '"\n'),
                                  SYSCONFIG: ABSENT})
        self.assertEqual(codes(r), ['word_limit'])
        self.assertEqual(len(r['argv']), hcl.MAX_WORDS)


class Differential(unittest.TestCase):
    """A seeded reference model: complete only when the effective files equal the evaluated files."""

    WORDS = ['-q', '-V', '-de', '-c', '-f', '/etc/haproxy/haproxy.cfg', '/etc/haproxy/conf.d', '/srv/x.cfg', '-v',
             '-C', '/etc', '--', '-sf', 'plain', '-m', '16', '-p', '/pid']

    def test_seeded(self):
        rng = random.Random(1555)
        checked = 0
        for _ in range(3000):
            family = rng.choice(hcl.FAMILIES)
            words = [rng.choice(self.WORDS) for _ in range(rng.randrange(0, 6))]
            name = 'EXTRAOPTS' if family == 'debian' else 'OPTIONS'
            path = DEFAULTS if family == 'debian' else SYSCONFIG
            files = {path: regular(f'{name}="{" ".join(words)}"\n')}
            if family == 'debian':
                files[SYSCONFIG] = ABSENT
            r = hcl.assess(family, files)
            self.assertFalse(r['authorizes_response'])
            self.assertEqual(r['complete'], not any(g['blocking'] for g in r['gaps']))
            if r['complete']:
                checked += 1
                self.assertEqual(tuple(r['config_files']), hcl.EVALUATED_CONFIG[family])
                self.assertFalse(r['check_only'])
                self.assertIsNone(r['change_dir'])
                self.assertIsNone(r['stops_before_config'])
        self.assertGreater(checked, 300)


if __name__ == '__main__':
    unittest.main()
