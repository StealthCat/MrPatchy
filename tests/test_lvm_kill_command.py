"""How ``lvmlockctl --kill <vg>`` runs ``global/lvmlockctl_kill_command`` (#1599 increment 5).

Expected behaviour is read from lvm2 v2_03_16 ``daemons/lvmlockd/lvmlockctl.c``
(``_get_kill_command``, ``_run_command_pipe``, ``do_kill``),
``device_mapper/libdm-config.c`` ``_write_value``/``_write_config`` and
``libdm-string.c`` ``dm_escape_double_quotes``. lvmlockctl reads the value
lvmconfig prints, not the runtime ``_find_config_str()`` lookup, so wrong-type
values run nothing instead of falling back to the build default.
"""
from app import lvm_commands as lc

from tests.test_lvm_commands import _assess, _setting

KILL = 'global/lvmlockctl_kill_command'


def _kill(value_text):
    return _setting(_assess({'lvm.conf': 'global { lvmlockctl_kill_command = %s }\n' % value_text}), KILL)


def test_default_empty_value_runs_nothing():
    kill = _setting(_assess({'lvm.conf': 'global { }\n'}), KILL)
    assert kill['mode'] == 'not_run_no_usable_command' and kill['not_run_reason'] == 'empty_value'
    assert kill['disabled'] is True and 'argv' not in kill and kill['shell'] is False


def test_absolute_command_runs_as_argv_with_the_vg_name_and_no_shell():
    kill = _kill('"/usr/sbin/blkdeactivate  -r\twait"')
    assert kill['mode'] == 'argv_no_shell' and kill['shell'] is False
    assert kill['argv'] == ['/usr/sbin/blkdeactivate', '-r', 'wait', '<vg>']
    assert kill['program'] == '/usr/sbin/blkdeactivate' and kill['vg_name_appended'] is True
    assert kill['on_success'] == 'lvmlockctl_drops_the_vg_locks'
    assert kill['on_failure'] == 'vg_locks_stay_held_deactivate_lvs_manually'
    # Shell syntax is not interpreted: it is passed as literal arguments.
    shellish = _kill('"/bin/sh -c \'rm -rf /\' ; echo $HOME"')
    assert shellish['argv'] == ['/bin/sh', '-c', "'rm", '-rf', "/'", ';', 'echo', '$HOME', '<vg>']


def test_relative_and_leading_space_values_run_nothing():
    assert _kill('"blkdeactivate -r wait"')['not_run_reason'] == 'not_an_absolute_path'
    assert _kill('" /usr/sbin/blkdeactivate"')['not_run_reason'] == 'leading_space'
    assert _kill('""')['not_run_reason'] == 'empty_value'


def test_wrong_types_and_arrays_run_nothing_instead_of_the_build_default():
    for text in ('5', '1.5', '[ "/a", "/b" ]', '[ ]'):
        result = _assess({'lvm.conf': 'global { lvmlockctl_kill_command = %s }\n' % text})
        kill = _setting(result, KILL)
        assert kill['mode'] == 'not_run_no_usable_command', text
        assert kill['not_run_reason'] == 'not_a_single_string', text
        assert kill['configured_in'] == '/etc/lvm/lvm.conf'
        assert {'reason': 'kill_command_not_a_single_string_not_run', 'setting': KILL,
                'path': '/etc/lvm/lvm.conf'} in result['warnings']
        assert not any(w['reason'] in ('invalid_type_default_used', 'array_first_value_used')
                       and w['setting'] == KILL for w in result['warnings'])
    # A one-element array is written back without brackets, so it works.
    assert _kill('[ "/usr/sbin/k" ]')['argv'] == ['/usr/sbin/k', '<vg>']


def test_read_back_keeps_at_most_256_characters():
    long_path = '/' + 'a' * 299
    kill = _kill('"%s x"' % long_path)
    assert kill['read_truncated'] == 'value_over_256_characters'
    assert kill['read_value'] == long_path[:256]
    assert kill['argv'] == [long_path[:256], '<vg>']


def test_quote_ends_the_read_and_the_dangling_backslash_escapes_the_separator():
    # "/usr/bin/k\"x" is printed as "/usr/bin/k\"x"; the read stops at the
    # escaped quote, keeping "/usr/bin/k\", whose backslash then escapes the
    # space before the VG name.
    kill = _kill(r'"/usr/bin/k\"x --flag"')
    assert kill['read_truncated'] == 'quote_or_newline_in_value'
    assert kill['read_value'] == '/usr/bin/k\\'
    assert kill['argv'] == ['/usr/bin/k <vg>'] and kill['vg_name_appended'] is True


def test_backslashes_round_trip_through_lvmconfig():
    assert _kill(r'"/usr/bin/a\\b c"')['argv'] == ['/usr/bin/a\\b', 'c', '<vg>']
    assert _kill("'/usr/bin/a\\b c'")['argv'] == ['/usr/bin/a\\b', 'c', '<vg>']


def test_newline_ends_the_read():
    kill = _kill('"/usr/sbin/k --one\n--two"')
    assert kill['read_truncated'] == 'quote_or_newline_in_value'
    assert kill['argv'] == ['/usr/sbin/k', '--one', '<vg>']


def test_non_ascii_or_control_character_ends_the_command_line_before_the_vg_name():
    kill = _kill('"/usr/sbin/k --café more"')
    assert kill['argv'] == ['/usr/sbin/k', '--caf'] and kill['vg_name_appended'] is False
    assert kill['split_stopped'] == 'control_or_non_ascii_character'
    assert _kill('"/usr/sbin/k\x01x"')['argv'] == ['/usr/sbin/k']


def test_configured_private_use_character_is_not_taken_for_the_appended_vg_name():
    # The appended VG name is tracked by position, so U+E000 in the configured
    # text stops splitting like any other non-ASCII character.
    kill = _kill('"/bin/true a\ue000b"')
    assert kill['argv'] == ['/bin/true', 'a'] and kill['vg_name_appended'] is False
    assert kill['split_stopped'] == 'control_or_non_ascii_character'
    trailing = _kill('"/bin/true a\ue000"')
    assert trailing['argv'] == ['/bin/true', 'a'] and trailing['vg_name_appended'] is False
    assert lc._split_command_line('/a \ue000') == (['/a'], 'control_or_non_ascii_character')


def test_trailing_backslash_still_escapes_the_separator_before_the_vg_name():
    # Positional marker tracking keeps the escaped separator joining the VG name.
    line = '/usr/bin/k\\' + ' ' + lc._VG
    argv, stop = lc._split_command_line(line, vg_at=len(line) - 1)
    assert argv == ['/usr/bin/k ' + lc._VG] and stop is None


def test_thirty_two_argument_limit_includes_the_vg_name():
    fits = _kill('"/k%s"' % (' a' * 30))
    assert fits['mode'] == 'argv_no_shell' and len(fits['argv']) == lc.KILL_MAX_ARGS
    over = _kill('"/k%s"' % (' a' * 31))
    assert over['mode'] == 'not_run_argument_limit_kill_fails' and 'argv' not in over
    assert over['disabled'] is False and over['argument_limit'] == 32


def test_splitter_backslash_rules():
    assert lc._split_command_line('/a\\xb c') == (['/a'], 'backslash_sequence')
    assert lc._split_command_line('/a b\\') == (['/a', 'b'], 'trailing_backslash')
    assert lc._split_command_line('/a\\ b\\\\c') == (['/a b\\c'], None)


def test_host_tag_file_value_is_the_one_lvmlockctl_reads():
    result = _assess({'lvm.conf': 'tags { hosttags = 1 }\nglobal { lvmlockctl_kill_command = "/a" }\n',
                      'lvm_vm.conf': 'global { lvmlockctl_kill_command = "/b -x" }\n'})
    kill = _setting(result, KILL)
    assert kill['source'] == '/etc/lvm/lvm_vm.conf' and kill['argv'] == ['/b', '-x', '<vg>']


def test_execution_form_is_no_longer_listed_as_not_modelled():
    result = _assess({'lvm.conf': 'global { }\n'})
    assert 'lvmlockctl_kill_command_shell_or_argv_execution' not in result['not_modelled']
    assert 'lvmlockctl_kill_invoker_and_lvm_path' not in result['not_modelled']
    assert 'sanlock_killpath_helper_account' in result['not_modelled']
    assert result['origin'] == 'not_assessed'


# #1599 increment 9: who runs lvmlockctl --kill, and how it reads the setting.
# Native evidence: Ubuntu 24.04 lvm2-lockd 2.03.16-3ubuntu3.2 (lvmlockd builds
# "%slockctl" from "/usr/sbin/lvm" and registers "--kill %s" with
# sanlock_killpath(); lvmlockctl runs "%s config --typeconfig full
# global/lvmlockctl_kill_command" with "/usr/sbin/lvm") and sanlock 3.8.5-2build3.


def test_kill_command_reports_the_sanlock_killpath_invoker_and_lvm_path():
    for kill in (_kill('"/usr/sbin/blkdeactivate -r wait"'), _setting(_assess({'lvm.conf': 'global { }\n'}), KILL)):
        assert kill['invoked_by'] == {
            'program': '/usr/sbin/lvmlockctl',
            'argv': ['/usr/sbin/lvmlockctl', '--kill', '<vg>'],
            'registered_by': 'lvmlockd_sanlock_killpath',
            'started_by': 'sanlock_daemon_when_the_vg_lease_cannot_be_renewed',
            'lock_types': ['sanlock'],
            'not_registered_for': ['dlm'],
            'manual': 'an_administrator_may_run_it',
            'account': 'not_verified',
        }
        assert kill['read_by_argv'] == ['/usr/sbin/lvm', 'config', '--typeconfig', 'full',
                                        'global/lvmlockctl_kill_command']
        assert kill['run_as_verified'] is False and kill['run_as'] == 'root'
    assert lc.LVMLOCKCTL == lc.LVM_PATH + 'lockctl' == '/usr/sbin/lvmlockctl'


def test_kill_invoker_is_a_copy_and_other_settings_carry_no_invoker():
    result = _assess({'lvm.conf': 'global { lvmlockctl_kill_command = "/sbin/x" }\n'})
    kill = _setting(result, KILL)
    kill['invoked_by']['argv'].append('mutated')
    kill['read_by_argv'].append('mutated')
    again = _setting(_assess({'lvm.conf': 'global { }\n'}), KILL)
    assert again['invoked_by']['argv'] == ['/usr/sbin/lvmlockctl', '--kill', '<vg>']
    assert again['read_by_argv'][-1] == 'global/lvmlockctl_kill_command'
    others = [s for s in result['settings'] if s['setting'] != KILL]
    assert others and all('invoked_by' not in s and 'run_as_verified' not in s for s in others)


def test_not_modelled_names_the_unverified_helper_account_not_the_invoker():
    nm = _assess({'lvm.conf': 'global { }\n'})['not_modelled']
    assert 'sanlock_killpath_helper_account' in nm and 'lvm_path_on_other_builds' in nm
    assert 'lvmlockctl_kill_invoker_and_lvm_path' not in nm
