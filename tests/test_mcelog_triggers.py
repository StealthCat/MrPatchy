"""Tests for the pure mcelog trigger contract (#1927)."""
from __future__ import annotations

import unittest

from app import mcelog_triggers as mt

# The active lines of mcelog's shipped mcelog.conf.
SHIPPED = """\
# comment
#run-credentials-user = root

[server]
client-user = root
socket-path = /var/run/mcelog-client

[dimm]
dimm-tracking-enabled = yes
dmi-prepopulate = yes
uc-error-threshold = 1 / 24h
#uc-error-trigger = dimm-error-trigger
ce-error-threshold = 10 / 24h
#ce-error-trigger = dimm-error-trigger

[socket]
socket-tracking-enabled = yes
mem-uc-error-threshold = 100 / 24h
# mem-uc-error-trigger = socket-memory-error-trigger
mem-ce-error-threshold = 100 / 24h
mem-ce-error-trigger = socket-memory-error-trigger
mem-ce-error-log = yes
bus-uc-threshold-trigger = bus-error-trigger
iomca-threshold-trigger = iomca-error-trigger
unknown-threshold-trigger = unknown-error-trigger

[cache]
cache-threshold-trigger = cache-error-trigger
cache-threshold-log = yes

[page]
memory-ce-threshold = 10 / 24h
memory-ce-counter-replacement-threshold = 20 / 24h
memory-ce-counter-replacement-trigger = page-error-counter-replacement-trigger
memory-ce-action = soft
memory-pre-sync-soft-ce-trigger = page-error-pre-sync-soft-trigger
memory-post-sync-soft-ce-trigger = page-error-post-sync-soft-trigger

[trigger]
children-max = 2
directory = /etc/mcelog
"""


def run(text, arguments=('--daemon', '--foreground')):
    return mt.evaluate({'state': 'read', 'text': text}, None if arguments is None else list(arguments))


def codes(result):
    return [g['code'] for g in result['gaps']]


def by_key(result):
    return {t['key']: t for t in result['triggers']}


class ShippedConfigTests(unittest.TestCase):
    def test_shipped_config_runs_eight_triggers_from_etc_mcelog_as_root(self):
        result = run(SHIPPED)
        self.assertTrue(result['starts'])
        self.assertTrue(result['complete'], result['gaps'])
        self.assertTrue(result['daemon_mode'])
        self.assertEqual(result['trigger_directory'], {'path': '/etc/mcelog', 'line': 41, 'section': 'trigger'})
        self.assertEqual(result['children_max'], {'value': '2', 'line': 40})
        self.assertEqual(result['runs_as']['user'], 'root')
        self.assertEqual(result['runs_as']['group'], 'root')
        triggers = by_key(result)
        self.assertEqual(sorted(triggers), sorted([
            'mem-ce-error-trigger', 'bus-uc-threshold-trigger', 'iomca-threshold-trigger',
            'unknown-threshold-trigger', 'cache-threshold-trigger', 'memory-ce-counter-replacement-trigger',
            'memory-pre-sync-soft-ce-trigger', 'memory-post-sync-soft-ce-trigger']))
        bus = triggers['bus-uc-threshold-trigger']
        self.assertEqual(bus['checked_path'], '/etc/mcelog/bus-error-trigger')
        self.assertEqual(bus['executed_path'], '/etc/mcelog/bus-error-trigger')
        self.assertEqual(bus['argv'], ['bus-error-trigger'])
        self.assertEqual(bus['line'], 23)
        self.assertEqual(bus['modes'], mt.EVERY_MODE)
        pre = triggers['memory-pre-sync-soft-ce-trigger']
        self.assertEqual(pre['argv'], ['page-error-pre-sync-soft-trigger', '<page address>'])
        self.assertEqual(pre['modes'], mt.DAEMON_ONLY)
        self.assertTrue(all(t['applies'] for t in result['triggers']))

    def test_absent_default_config_runs_no_trigger(self):
        result = mt.evaluate({'state': 'absent'}, ['--daemon'])
        self.assertTrue(result['starts'])
        self.assertTrue(result['complete'])
        self.assertEqual(result['triggers'], [])

    def test_unreadable_or_unobserved_config_is_incomplete(self):
        self.assertIn('config_unreadable', codes(mt.evaluate({'state': 'unreadable'}, [])))
        result = mt.evaluate(None, [])
        self.assertIn('config_not_observed', codes(result))
        self.assertFalse(result['complete'])
        self.assertIsNone(result['starts'])

    def test_oversized_or_non_text_config_is_a_gap(self):
        big = mt.evaluate({'state': 'read', 'text': '#' * (mt.MAX_CONFIG_BYTES + 1)}, [])
        self.assertIn('config_too_large', codes(big))
        self.assertIn('input_malformed', codes(mt.evaluate({'state': 'read', 'text': 3}, [])))


class ParserTests(unittest.TestCase):
    def test_hash_truncates_inside_a_value(self):
        result = run('[cache]\ncache-threshold-trigger = /opt/x#y\n')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['value'], '/opt/x')

    def test_nul_truncates_the_line(self):
        result = run('[cache]\ncache-threshold-trigger = /opt/x\0/evil\n')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['value'], '/opt/x')

    def test_white_space_is_stripped_around_name_and_value(self):
        result = run('[cache]\n\t cache-threshold-trigger\x0b=\x0c /opt/x \r\n')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['value'], '/opt/x')

    def test_first_assignment_wins_across_repeated_sections(self):
        result = run('[cache]\ncache-threshold-trigger = /opt/a\n[socket]\n[cache]\n'
                     'cache-threshold-trigger = /opt/b\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual((trigger['value'], trigger['line']), ('/opt/a', 2))

    def test_section_lookup_falls_back_to_global(self):
        result = run('cache-threshold-trigger = /opt/global\n[cache]\ncache-threshold-log = yes\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual((trigger['value'], trigger['found_in']), ('/opt/global', 'global'))

    def test_section_value_beats_global(self):
        result = run('cache-threshold-trigger = /opt/global\n[cache]\ncache-threshold-trigger = /opt/cache\n')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['found_in'], 'cache')

    def test_explicit_global_header_is_the_global_section(self):
        result = run('[global]\nrun-credentials-user = *\ndirectory = /srv/t\n[cache]\n'
                     'cache-threshold-trigger = c\n')
        self.assertEqual(result['trigger_directory']['section'], 'global')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['executed_path'], '/srv/t/c')
        self.assertEqual(result['runs_as']['user'], 'root')

    def test_header_name_is_not_stripped(self):
        self.assertEqual(run('[ cache ]\ncache-threshold-trigger = /opt/x\n')['triggers'], [])

    def test_section_names_are_case_sensitive(self):
        self.assertEqual(run('[Cache]\ncache-threshold-trigger = /opt/x\n')['triggers'], [])

    def test_option_after_a_header_comment_belongs_to_that_header(self):
        result = run('[cache] # note\ncache-threshold-trigger = /opt/x\n')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['found_in'], 'cache')

    def test_fatal_parse_errors_stop_mcelog(self):
        for text, reason, line in (
            ('[cache\n', 'header_without_end', 1),
            ('\n[cache] x\n', 'header_trailing_text', 2),
            ('[cache] = /opt/x\n', 'header_trailing_text', 1),
            ('[cache]\ncache-threshold-trigger /opt/x\n', 'line_not_field_nor_header', 2),
        ):
            with self.subTest(text=text):
                result = run('[socket]\nbus-uc-threshold-trigger = /opt/b\n' + text)
                self.assertFalse(result['starts'])
                self.assertEqual(result['fatal']['reason'], reason)
                self.assertEqual(result['fatal']['line'], line + 2)
                self.assertEqual(result['triggers'], [])
                self.assertIsNone(result['runs_as'])

    def test_blank_and_comment_only_lines_are_ignored(self):
        result = run('\n   \n# x = y\n\t#[bad\n[cache]\ncache-threshold-trigger=/opt/x\n')
        self.assertTrue(result['starts'])
        self.assertEqual(by_key(result)['cache-threshold-trigger']['line'], 6)


class PathTests(unittest.TestCase):
    def test_absolute_trigger_with_directory_checks_a_different_path(self):
        result = run('[trigger]\ndirectory = /etc/mcelog\n[cache]\ncache-threshold-trigger = /usr/local/bin/x\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual(trigger['checked_path'], '/etc/mcelog//usr/local/bin/x')
        self.assertEqual(trigger['executed_path'], '/usr/local/bin/x')
        self.assertIn('checked_path_differs', codes(result))
        self.assertTrue(result['complete'])

    def test_relative_trigger_without_directory_is_blocking(self):
        result = run('[cache]\ncache-threshold-trigger = cache-error-trigger\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual(trigger['executed_path'], 'cache-error-trigger')
        self.assertIn('relative_trigger_path', codes(result))
        self.assertFalse(result['complete'])

    def test_absolute_trigger_without_directory(self):
        result = run('[cache]\ncache-threshold-trigger = /opt/x\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual((trigger['checked_path'], trigger['executed_path']), ('/opt/x', '/opt/x'))
        self.assertTrue(result['complete'])

    def test_relative_directory_is_blocking(self):
        result = run('[trigger]\ndirectory = triggers\n[cache]\ncache-threshold-trigger = c\n')
        self.assertEqual(by_key(result)['cache-threshold-trigger']['executed_path'], 'triggers/c')
        self.assertIn('relative_trigger_directory', codes(result))
        self.assertFalse(result['complete'])

    def test_empty_directory_runs_no_trigger(self):
        result = run('[trigger]\ndirectory =\n[cache]\ncache-threshold-trigger = c\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual(trigger['checked_path'], '/c')
        self.assertIsNone(trigger['executed_path'])
        self.assertIsNone(trigger['argv'])
        self.assertIn('empty_trigger_directory', codes(result))

    def test_empty_trigger_without_directory_is_fatal(self):
        result = run('[cache]\ncache-threshold-trigger =\n')
        self.assertFalse(result['starts'])
        self.assertEqual(result['fatal']['reason'], 'empty_trigger')

    def test_empty_trigger_with_directory_never_runs(self):
        result = run('[trigger]\ndirectory = /etc/mcelog\n[cache]\ncache-threshold-trigger =\n')
        trigger = by_key(result)['cache-threshold-trigger']
        self.assertEqual(trigger['checked_path'], '/etc/mcelog/')
        self.assertIsNone(trigger['executed_path'])
        self.assertIn('empty_trigger', codes(result))


class ModeAndAccountTests(unittest.TestCase):
    CONFIG = ('[dimm]\nce-error-trigger = /opt/dimm\n[cache]\ncache-threshold-trigger = /opt/cache\n'
              '[page]\nmemory-ce-trigger =\n')

    def test_non_daemon_mode_only_applies_every_mode_triggers(self):
        result = run(self.CONFIG, ['--ignorenodev', '--filter'])
        self.assertTrue(result['starts'])
        self.assertFalse(result['daemon_mode'])
        triggers = by_key(result)
        self.assertFalse(triggers['ce-error-trigger']['applies'])
        self.assertTrue(triggers['cache-threshold-trigger']['applies'])
        # The empty page trigger is never checked outside daemon mode, so it is not fatal.
        self.assertFalse(triggers['memory-ce-trigger']['applies'])
        self.assertEqual(result['runs_as']['source'], 'invoking account')

    def test_daemon_option_in_config_enables_daemon_mode(self):
        result = run('daemon = Yes\n[dimm]\nce-error-trigger = /opt/dimm\n', [])
        self.assertTrue(result['daemon_mode'])
        self.assertTrue(by_key(result)['ce-error-trigger']['applies'])
        self.assertFalse(run('daemon = off\n', [])['daemon_mode'])

    def test_daemon_option_in_a_section_is_not_global(self):
        self.assertFalse(run('[dimm]\ndaemon = yes\n', [])['daemon_mode'])

    def test_unparseable_daemon_option_is_fatal(self):
        result = run('daemon = maybe\n', [])
        self.assertFalse(result['starts'])
        self.assertEqual(result['fatal']['reason'], 'daemon_not_boolean')

    def test_empty_daemon_trigger_is_fatal_in_daemon_mode(self):
        result = run(self.CONFIG)
        self.assertFalse(result['starts'])
        self.assertEqual(result['fatal']['reason'], 'empty_trigger')

    def test_named_run_credentials_need_host_resolution(self):
        result = run('run-credentials-user = mcelog\n[cache]\ncache-threshold-trigger = /opt/x\n')
        self.assertEqual(result['runs_as']['user'], 'mcelog')
        self.assertIsNone(result['runs_as']['group'])
        self.assertIn('account_not_resolved', codes(result))
        self.assertFalse(result['complete'])

    def test_run_credentials_only_read_from_global(self):
        result = run('[cache]\nrun-credentials-user = nobody\n')
        self.assertEqual(result['runs_as']['user'], 'root')
        self.assertTrue(result['complete'])

    def test_star_keeps_root_and_group_only_is_a_gap(self):
        result = run('run-credentials-user = *\nrun-credentials-group = adm\n')
        self.assertEqual((result['runs_as']['user'], result['runs_as']['group']), ('root', 'adm'))
        self.assertIn('account_not_resolved', codes(result))


class ArgumentTests(unittest.TestCase):
    def test_unobserved_arguments_assume_the_packaged_service(self):
        result = run('[dimm]\nce-error-trigger = /opt/d\n', None)
        self.assertTrue(result['daemon_mode'])
        self.assertIn('arguments_not_observed', codes(result))
        self.assertFalse(result['complete'])

    def test_unmodelled_argument_is_a_gap(self):
        result = run('', ['--daemon', '--cpu=k8'])
        self.assertIn('arguments_unverified', codes(result))
        self.assertFalse(result['complete'])

    def test_valued_arguments_consume_their_value(self):
        result = run('', ['--daemon', '--logfile', '/var/log/mcelog', '--pidfile=/run/m.pid'])
        self.assertTrue(result['complete'], result['gaps'])

    def test_config_override_prefix_match(self):
        for arguments in (['--config-file', '/etc/other.conf'], ['--conf=/etc/other.conf'],
                          ['--config-file=/etc/ignored.conf', '/etc/other.conf'],
                          ['--daemon', '--confusing', '/etc/other.conf']):
            with self.subTest(arguments=arguments):
                result = run(SHIPPED, arguments)
                self.assertEqual(result['config_path'], '/etc/other.conf')
                self.assertIn('config_path_overridden', codes(result))
                self.assertFalse(result['complete'])
                self.assertEqual(result['triggers'], [])

    def test_config_argument_after_double_dash_is_ignored(self):
        result = run('', ['--daemon', '--', '--config-file=/etc/other.conf'])
        self.assertEqual(result['config_path'], mt.CONFIG_PATH)

    def test_option_after_double_dash_is_not_interpreted(self):
        config = '[dimm]\nce-error-trigger = /opt/dimm\n'
        before = run(config, ['--daemon', '--'])
        self.assertTrue(before['daemon_mode'])
        self.assertTrue(by_key(before)['ce-error-trigger']['applies'])
        after = run(config, ['--', '--daemon'])
        self.assertFalse(after['daemon_mode'])
        self.assertFalse(by_key(after)['ce-error-trigger']['applies'])
        # The operands after the marker stay disclosed as unverified.
        self.assertIn('arguments_unverified', codes(after))
        self.assertFalse(after['complete'])
        # A valued option takes '--' as its value, so the marker is not reached.
        valued = run(config, ['--logfile', '--', '--daemon'])
        self.assertTrue(valued['daemon_mode'])

    def test_naming_the_default_config_is_not_an_override(self):
        result = run(SHIPPED, ['--daemon', '--config-file', mt.CONFIG_PATH])
        self.assertTrue(result['complete'], result['gaps'])

    def test_last_config_file_equals_keeps_the_default_file(self):
        result = run(SHIPPED, ['--daemon', '--config-file=/etc/other.conf'])
        self.assertEqual(result['config_path'], mt.CONFIG_PATH)
        self.assertTrue(result['complete'], result['gaps'])

    def test_config_argument_without_value_stops_mcelog(self):
        for arguments in (['--daemon', '--config-file'], ['--daemon', '--logfile']):
            with self.subTest(arguments=arguments):
                result = run(SHIPPED, arguments)
                self.assertFalse(result['starts'])
                self.assertEqual(result['fatal']['reason'], 'missing_value')

    def test_malformed_arguments(self):
        self.assertIn('input_malformed', codes(mt.evaluate({'state': 'absent'}, '--daemon')))
        self.assertIn('input_malformed', codes(mt.evaluate({'state': 'absent'}, [1])))


class BoundsTests(unittest.TestCase):
    def test_gap_list_is_bounded(self):
        text = '[cache]\n' * 4
        arguments = ['--daemon'] + [f'--x{i}' for i in range(mt.MAX_GAPS + 10)]
        result = run(text, arguments)
        self.assertEqual(len(result['gaps']), mt.MAX_GAPS)
        self.assertEqual(result['gaps'][-1]['code'], 'gaps_truncated')

    def test_result_never_authorizes_anything(self):
        result = run(SHIPPED)
        self.assertEqual(result['not_a_verdict'], mt.NOT_A_VERDICT)
        self.assertNotIn('authorized', result)


if __name__ == '__main__':
    unittest.main()
