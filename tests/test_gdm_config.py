"""Tests for the pure GDM custom.conf display contract (#2317) and the Init applicability fix (#2316)."""
from __future__ import annotations

import json
import unittest

from app import gdm_config as c
from app import gdm_scripts as g

UDS = {'user_display_server': True, 'xdmcp': True}


def conf(text: str | None, runtime: str | None = None, build: dict | None = None) -> dict:
    return {'custom_conf': {'state': 'absent'} if text is None else {'state': 'present', 'text': text},
            'runtime_conf': {'state': 'absent'} if runtime is None else {'state': 'present', 'text': runtime},
            'build': UDS if build is None else build}


class DisplayTests(unittest.TestCase):
    def test_ubuntu_default_file_uses_wayland_and_never_runs_init(self) -> None:
        r = c.evaluate(conf('# GDM configuration storage\n\n[daemon]\n# Uncomment the line below to force'
                            ' the login screen to use Xorg\n#WaylandEnable=false\n\n[security]\n\n[xdmcp]\n\n'
                            '[chooser]\n\n[debug]\n#Enable=true\n'))
        self.assertTrue(r['complete'], r['gaps'])
        self.assertEqual(r['display_server'], 'wayland')
        self.assertEqual(r['init'], {'runs': False, 'reason': 'user_display_server'})
        self.assertTrue(r['local_displays'])
        self.assertFalse(r['xdmcp_displays'])
        self.assertEqual(r['settings']['daemon/WaylandEnable']['source'], 'default')
        self.assertFalse(r['phases']['Init']['can_run'])
        self.assertTrue(r['phases']['PreSession']['can_run'])
        self.assertTrue(r['phases']['PreSession']['remote_host_used'])  # RemoteLoginEnable defaults to true
        self.assertFalse(r['authorizes_response'])

    def test_wayland_disabled_uses_xorg_user_display_server(self) -> None:
        r = c.evaluate(conf('[daemon]\nWaylandEnable=false\n'))
        self.assertEqual((r['display_server'], r['init']['runs']), ('xorg', False))
        self.assertEqual(r['settings']['daemon/WaylandEnable'],
                         {'value': False, 'raw': 'false', 'source': 'custom_conf', 'valid': True})

    def test_legacy_xorg_runs_init(self) -> None:
        r = c.evaluate(conf('[daemon]\nPreferredDisplayServer=legacy-xorg\n'))
        self.assertTrue(r['complete'], r['gaps'])
        self.assertEqual(r['display_server'], 'legacy-xorg')
        self.assertEqual(r['init'], {'runs': True, 'reason': 'legacy_xorg_display_on_seat0'})
        self.assertTrue(r['phases']['Init']['can_run'])
        self.assertFalse(r['phases']['Init']['remote_host_used'])

    def test_legacy_xorg_needs_xorg_enabled(self) -> None:
        r = c.evaluate(conf('[daemon]\nPreferredDisplayServer=legacy-xorg\nXorgEnable=false\n'))
        self.assertEqual((r['display_server'], r['local_displays'], r['init']['runs']), ('wayland', True, False))

    def test_both_disabled_or_unknown_preference_starts_no_local_display(self) -> None:
        for text in ('[daemon]\nWaylandEnable=false\nXorgEnable=false\n',
                     '[daemon]\nPreferredDisplayServer=Xorg\n'):
            r = c.evaluate(conf(text, build={'xdmcp': False}))
            self.assertTrue(r['complete'], r['gaps'])
            self.assertEqual((r['display_server'], r['local_displays']), ('none', False))
            self.assertEqual(r['init'], {'runs': False, 'reason': 'no_local_displays'})

    def test_without_user_display_server_local_displays_are_legacy(self) -> None:
        r = c.evaluate(conf(None, build={'user_display_server': False, 'xdmcp': False}))
        self.assertEqual(r['init'], {'runs': True, 'reason': 'legacy_xorg_display_without_user_display_server'})

    def test_unknown_user_display_server_is_a_gap_only_when_it_matters(self) -> None:
        r = c.evaluate(conf(None, build={'xdmcp': False}))
        self.assertFalse(r['complete'])
        self.assertIsNone(r['init']['runs'])
        self.assertIn('build_fact_not_observed', [x['code'] for x in r['gaps']])
        r = c.evaluate(conf('[daemon]\nPreferredDisplayServer=legacy-xorg\n', build={'xdmcp': False}))
        self.assertTrue(r['complete'], r['gaps'])

    def test_xdmcp_without_local_greeter_stops_local_displays(self) -> None:
        r = c.evaluate(conf('[daemon]\nPreferredDisplayServer=legacy-xorg\n[xdmcp]\nEnable=true\n'
                            'ShowLocalGreeter=false\n'))
        self.assertTrue(r['complete'], r['gaps'])
        self.assertFalse(r['local_displays'])
        self.assertFalse(r['init']['runs'])
        self.assertTrue(r['xdmcp_displays'])
        self.assertTrue(r['phases']['PostLogin']['can_run'])
        self.assertTrue(r['phases']['PostLogin']['remote_host_used'])

    def test_xdmcp_needs_the_build_fact(self) -> None:
        r = c.evaluate(conf('[xdmcp]\nEnable=1\n', build={'user_display_server': True}))
        self.assertIsNone(r['xdmcp_displays'])
        self.assertFalse(r['complete'])
        r = c.evaluate(conf('[xdmcp]\nEnable=1\n[daemon]\nRemoteLoginEnable=false\n',
                            build={'user_display_server': True, 'xdmcp': False}))
        self.assertTrue(r['complete'], r['gaps'])
        self.assertFalse(r['xdmcp_displays'])
        self.assertFalse(r['phases']['PostSession']['remote_host_used'])


class SettingsLayerTests(unittest.TestCase):
    def test_runtime_conf_wins_then_custom_then_default(self) -> None:
        r = c.evaluate(conf('[daemon]\nWaylandEnable=false\nXorgEnable=false\n',
                            runtime='[daemon]\nWaylandEnable=true\n'))
        self.assertEqual(r['settings']['daemon/WaylandEnable']['source'], 'runtime_conf')
        self.assertEqual(r['settings']['daemon/XorgEnable']['source'], 'custom_conf')
        self.assertEqual(r['settings']['xdmcp/Enable']['source'], 'default')
        self.assertEqual(r['display_server'], 'wayland')

    def test_boolean_spellings_and_invalid_values_keep_gdm_initial_value(self) -> None:
        for raw, value in (('TRUE', True), ('tRuE', True), ('1', True), ('False', False), ('0', False)):
            self.assertEqual(c.evaluate(conf(f'[daemon]\nWaylandEnable={raw}\n'))['settings']
                             ['daemon/WaylandEnable']['value'], value)
        # "yes" fails GDM's parser: WaylandEnable keeps FALSE, so Xorg is used.
        r = c.evaluate(conf('[daemon]\nWaylandEnable=yes\n'))
        entry = r['settings']['daemon/WaylandEnable']
        self.assertEqual((entry['value'], entry['valid'], entry['note']),
                         (False, False, 'unparsed_boolean_kept_initial_value'))
        self.assertEqual(r['display_server'], 'xorg')
        # ShowLocalGreeter's initial value is TRUE.
        r = c.evaluate(conf('[xdmcp]\nEnable=true\nShowLocalGreeter=no\n'))
        self.assertTrue(r['settings']['xdmcp/ShowLocalGreeter']['value'])
        self.assertTrue(r['local_displays'])

    def test_keyfile_details(self) -> None:
        text = ('  # c\n[daemon]\nWaylandEnable = false\n[xdmcp]\n[daemon]\nWaylandEnable=true\n'
                'XorgEnable[de]=false\n\t[security] \n')
        r = c.evaluate(conf(text))
        self.assertTrue(r['complete'], r['gaps'])
        self.assertTrue(r['settings']['daemon/WaylandEnable']['value'])  # later duplicate wins
        self.assertEqual(r['settings']['daemon/XorgEnable']['source'], 'default')  # locale key is separate
        self.assertEqual(c.evaluate(conf('[Daemon]\nWaylandEnable=false\n'))['display_server'], 'wayland')

    def test_unparsed_lines_fail_closed(self) -> None:
        for text in ('WaylandEnable=false\n', '[daemon]\ngarbage\n', '[daemon\n', '[daemon]\nk ey=1\n',
                     '[daemon]\nPreferredDisplayServer=legacy-xorg \n', '[daemon]\nWaylandEnable=false\r\n',
                     '[daemon]\nPreferredDisplayServer=a\\sb\n'):
            r = c.evaluate(conf(text))
            self.assertFalse(r['complete'], text)
            self.assertIn('config_line_not_parsed', [x['code'] for x in r['gaps']], text)
            self.assertIsNone(r['display_server'], text)

    def test_unknown_files_and_caps(self) -> None:
        r = c.evaluate({'custom_conf': {'state': 'absent'}, 'build': UDS})
        self.assertIn({'code': 'config_not_observed', 'source': 'runtime_conf'}, r['gaps'])
        self.assertIsNone(r['settings']['daemon/WaylandEnable']['source'])
        self.assertFalse(r['complete'])
        r = c.evaluate(conf('[daemon]\n' + 'X=1\n' * c.MAX_LINES))
        self.assertIn('config_over_cap', [x['code'] for x in r['gaps']])
        self.assertFalse(r['complete'])

    def test_invalid_observations(self) -> None:
        for obs in (None, [], {'custom_conf': {'state': 'present'}}, {'custom_conf': {'state': 'absent', 'text': ''}},
                    {'custom_conf': {'state': 'weird'}}, {'build': {'xdmcp': 'yes'}}, {'build': {'other': True}},
                    {'extra': 1}):
            r = c.evaluate(obs)
            self.assertFalse(r['complete'])
            self.assertEqual(r['gaps'][0]['code'], 'invalid_observation')
            self.assertFalse(r['authorizes_response'])
            json.dumps(r)


class InitApplicabilityTests(unittest.TestCase):
    """#2316: GDM 46.2 runs Init only from the legacy display's GdmServer, never for XDMCP."""

    def test_init_applies_to_legacy_xorg_displays_only(self) -> None:
        obs = {'confdir': '/etc/gdm3', 'paths': {'/etc/gdm3/Init/:0': {'state': 'present', 'kind': 'regular',
                                                                      'executable': True}}}
        r = g.select(obs, 'Init', ':0')
        self.assertEqual(r['outcome'], 'runs')
        self.assertEqual(r['applies_to'], 'legacy_xorg_displays')
        self.assertNotIn('xdmcp', json.dumps(g.evaluate(obs)['phases'][0]))


if __name__ == '__main__':
    unittest.main()
