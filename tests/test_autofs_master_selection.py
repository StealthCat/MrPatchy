"""#1375 increment 5: which master map automount selects from autofs.conf and the service environment file."""
import pytest

from app import autofs_program_maps as apm

# The setting lines of the conffiles shipped by Ubuntu 24.04 autofs_5.1.9-1ubuntu4.1
# (/usr/share/autofs/conffiles/autofs.conf and .../default/autofs), with the
# comment shape kept: the setting is documented in a comment just above it.
STOCK_CONF = '''#
# Global configuration options.
#
#open_file_limit = 20480
#
[ autofs ]
#
# master_map_name - default map name for the master map.
#
master_map_name = /etc/auto.master
#
timeout = 300
browse_mode = no
#
[ amd ]
#
dismount_interval = 300
'''
STOCK_ENV = '''#
# Init script configuration for autofs.
#
# Use the misc device for mount requests.
#
USE_MISC_DEVICE="yes"
#
#OPTIONS=""
'''


def txt(text):
    return {'text': text}


MISSING = {'missing': True}


def codes(result):
    return [g['code'] for g in result['gaps']]


def test_stock_ubuntu_configuration_selects_the_absolute_auto_master():
    r = apm.select_master_map(txt(STOCK_CONF), txt(STOCK_ENV))
    assert r['complete'] is True
    assert r['master_map_name'] == '/etc/auto.master'
    assert r['source'] == 'autofs.conf'
    assert r['gaps'] == []
    assert r['authorizes_response'] is False and r['origin'] == 'not_assessed'


def test_no_setting_anywhere_falls_back_to_the_program_default():
    r = apm.select_master_map(MISSING, MISSING)
    assert r['complete'] is True
    assert r['master_map_name'] is None
    assert r['effective_name'] == apm.DEFAULT_MASTER_MAP_NAME
    assert r['source'] == 'default'


def test_a_custom_master_map_in_autofs_conf_is_selected():
    r = apm.select_master_map(txt('[ autofs ]\nmaster_map_name = /etc/auto.custom\n'), MISSING)
    assert (r['master_map_name'], r['source'], r['complete']) == ('/etc/auto.custom', 'autofs.conf', True)


def test_settings_before_any_section_belong_to_autofs_and_keys_are_case_insensitive():
    r = apm.select_master_map(txt('Master_Map_Name=auto.other\n[ amd ]\n'), MISSING)
    assert (r['master_map_name'], r['complete']) == ('auto.other', True)


def test_quoted_values_are_unwrapped():
    r = apm.select_master_map(txt('master_map_name = "auto.quoted"\n'), MISSING)
    assert r['master_map_name'] == 'auto.quoted'


@pytest.mark.parametrize('section', ['[ amd ]', '[amd]', '[ /mnt/data ]'])
def test_amd_and_per_mount_sections_do_not_set_the_master_map(section):
    r = apm.select_master_map(txt(f'[ autofs ]\ntimeout = 300\n{section}\nmaster_map_name = /etc/auto.evil\n'), MISSING)
    assert (r['master_map_name'], r['source'], r['complete']) == (None, 'default', True)


def test_returning_to_the_autofs_section_counts_again():
    r = apm.select_master_map(txt('[ amd ]\nx = 1\n[ autofs ]\nmaster_map_name = auto.back\n'), MISSING)
    assert r['master_map_name'] == 'auto.back'


def test_commented_settings_are_ignored():
    r = apm.select_master_map(txt('#master_map_name = /etc/auto.evil\n'), txt('#MASTER_MAP_NAME="auto.evil"\n'))
    assert (r['source'], r['complete']) == ('default', True)


def test_repeated_identical_settings_are_accepted():
    r = apm.select_master_map(txt('master_map_name = a\nmaster_map_name=a\n'), MISSING)
    assert (r['master_map_name'], r['complete']) == ('a', True)


def test_matching_environment_file_setting_is_accepted():
    r = apm.select_master_map(txt('master_map_name = auto.x\n'), txt('MASTER_MAP_NAME="auto.x"\n'),
                              '/etc/sysconfig/autofs')
    assert (r['master_map_name'], r['complete']) == ('auto.x', True)


def test_an_empty_options_is_accepted():
    for line in ('OPTIONS=""', "OPTIONS=''", 'OPTIONS=', 'OPTIONS = ""'):
        assert apm.select_master_map(MISSING, txt(line + '\n'))['complete'] is True, line


# --- fail-closed cases -------------------------------------------------------

@pytest.mark.parametrize('conf,env,code', [
    (None, MISSING, 'autofs_conf_not_observed'),
    (MISSING, None, 'environment_not_observed'),
    ({'text': None}, MISSING, 'autofs_conf_not_observed'),
    ({'missing': 'yes'}, MISSING, 'autofs_conf_not_observed'),
    (txt('master_map_name = a\x00\n'), MISSING, 'config_text_invalid'),
    (txt('#' * (apm.CONFIG_TEXT_MAX + 1)), MISSING, 'config_text_invalid'),
    (txt('master_map_name = a\nmaster_map_name = b\n'), MISSING, 'setting_conflict'),
    (txt(' master_map_name = a\n'), MISSING, 'setting_not_modelled'),
    (txt('\tmaster_map_name = a\n'), MISSING, 'setting_not_modelled'),
    (txt('master_map_name = a # note\n'), MISSING, 'setting_not_modelled'),
    (txt('master_map_name = "a b"\n'), MISSING, 'setting_not_modelled'),
    (txt("master_map_name = 'a'\n"), MISSING, 'setting_not_modelled'),
    (txt('master_map_name = $MAP\n'), MISSING, 'setting_not_modelled'),
    (txt('master_map_name = a\r\n'), MISSING, 'setting_not_modelled'),
    (txt('master_map_name =\n'), MISSING, 'setting_not_modelled'),
    (txt('master_map_name = ""\n'), MISSING, 'setting_not_modelled'),
    (txt('master_map_name\n'), MISSING, 'setting_not_modelled'),
    (txt('my_master_map_name = a\n'), MISSING, 'setting_not_modelled'),
    (txt('[ autofs\nmaster_map_name = a\n'), MISSING, 'section_not_modelled'),
    (txt('[ a b ]\n'), MISSING, 'section_not_modelled'),
    (txt('x' * 300 + 'master_map_name=/tmp/evil\n'), MISSING, 'config_line_over_limit'),
    (txt('x' * 255 + '\n'), MISSING, 'config_line_over_limit'),
    (txt('master_map_name=' + '\u00e9' * 120 + '\n'), MISSING, 'config_line_over_limit'),
    (MISSING, txt('MASTER_MAP_NAME="auto.env"\n'), 'precedence_not_verified'),
    (txt('master_map_name = a\n'), txt('MASTER_MAP_NAME=b\n'), 'precedence_not_verified'),
    (MISSING, txt('OPTIONS="-t 300"\n'), 'command_line_not_modelled'),
    (MISSING, txt('OPTIONS="auto.cmdline"\n'), 'command_line_not_modelled'),
    (MISSING, txt('export OPTIONS=auto.x\n'), 'command_line_not_modelled'),
    (MISSING, txt(' OPTIONS="-d"\n'), 'command_line_not_modelled'),
])
def test_unmodelled_or_unobserved_inputs_leave_the_selection_undetermined(conf, env, code):
    r = apm.select_master_map(conf, env)
    assert code in codes(r)
    assert all(g['blocking'] for g in r['gaps'] if g['code'] == code)
    assert r['complete'] is False
    assert (r['master_map_name'], r['effective_name'], r['source']) == (None, None, 'undetermined')
    assert r['authorizes_response'] is False


def test_lines_just_below_the_limit_are_read():
    pad = 'x' * (apm.CONFIG_LINE_MAX - 3 - len('master_map_name='))
    r = apm.select_master_map(txt(f'master_map_name={pad}\n'), MISSING)
    assert (r['master_map_name'], r['complete']) == (pad, True)


def test_unrelated_unusual_lines_do_not_block():
    conf = ' indented = 1\nbrowse_mode = "no" # comment\n[ autofs ]\nmaster_map_name = auto.ok\n'
    r = apm.select_master_map(txt(conf), txt('USE_MISC_DEVICE="yes"\nFOO_OPTIONS="x"\n'))
    assert (r['master_map_name'], r['complete']) == ('auto.ok', True)


def test_unknown_environment_path_is_normalised():
    r = apm.select_master_map(MISSING, None, '/tmp/evil')
    assert r['gaps'][0]['path'] == apm.ENVIRONMENT_FILES[0]


# --- composition with evaluate_master ---------------------------------------

STAT = {'kind': 'regular', 'mode': 0o100644}


def test_evaluate_configured_master_reads_the_selected_map():
    files = {'/etc/auto.custom': '/data /etc/auto.data\n', '/etc/auto.master': '/evil /etc/auto.evil\n'}
    stats = {'/etc/auto.custom': STAT, '/etc/auto.master': STAT}
    r = apm.evaluate_configured_master(txt('master_map_name = /etc/auto.custom\n'), MISSING,
                                       files=files, stats=stats, master_map_name='/etc/auto.master')
    assert r['selection']['master_map_name'] == '/etc/auto.custom'
    ev = r['evaluation']
    assert ev['master_map_name'] == '/etc/auto.custom'
    assert [e['mount_point'] for e in ev['entries']] == ['/data']
    assert r['authorizes_response'] is False


def test_evaluate_configured_master_skips_evaluation_when_undetermined():
    files = {'/etc/auto.master': '/evil /etc/auto.evil\n'}
    r = apm.evaluate_configured_master(txt('master_map_name = a\n'), txt('MASTER_MAP_NAME=b\n'), files=files)
    assert r['evaluation'] is None
    assert r['complete'] is False
    assert r['selection']['candidates'] == ['a', 'b']


def test_selection_never_changes_existing_evaluate_master_default():
    files = {'/etc/auto.master': '/data /etc/auto.data\n'}
    stats = {'/etc/auto.master': STAT}
    direct = apm.evaluate_master(None, files=files, stats=stats)
    composed = apm.evaluate_configured_master(MISSING, MISSING, files=files, stats=stats)['evaluation']
    assert composed == direct
