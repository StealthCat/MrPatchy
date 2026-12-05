"""``%`` substitutions and invocation of ``dfree command`` and ``magic script`` (#1580 increment 10).

Each case replays native Ubuntu 24.04 smbd 4.19.5 (``samba 2:4.19.5+dfsg-4ubuntu9.x``) runs.
``smbd -D`` listened on loopback ports 4455 and 139 with guest ``smbclient`` connections:

* A ``dfree command`` holding every ``%`` + letter was logged by smbd (``sys_disk_free``) after
  substitution as ``/srv/smbt/rec.sh dfree Vista %b %c 1219 %e %f %g vm 127.0.0.1 127_0_0_1 %k %l
  mach_x y ... 20261205_204116 %u 4.19.5-Ubuntu \\ ... SRV %E %F %G %H 127.0.0.1 127_0_0_1 %K SRV
  127.0.0.1 SRV %O %P %Q SMB3_11 %S 2026/12/05 20:41:16 a_b_q__id_ 4294967295 ... /root`` for user
  ``a;b|Q$(id)`` and machine ``mach;x y``: ``%u``/``%g``/``%G``/``%H``/``%S``/``%P`` stay literal.
* ``strace`` of that smbd showed ``execve("<whole substituted value>", ["<value>", "."])``, which
  failed with ``ENOENT``; smbd then reported the file system's own free space. With
  ``dfree command = /srv/smbt/%U`` the user name ``REC.sh`` made smbd run ``/srv/smbt/rec.sh``
  (uid 65534, gid 0, argv ``["."]``, in the share path).
* ``magic script = %U.sh`` with user ``Zed`` ran (and deleted) ``zed.sh``, writing
  ``magic output = /srv/smbt/magic-%U.out`` to ``magic-zed.out``. ``magic script = %S%u.sh`` ran a
  file literally named ``%S%u.sh`` and ignored ``%Su.sh`` and ``enobody.sh``.
"""
from __future__ import annotations

from app import samba_commands as sc

# The letters native smbd 4.19.5 substituted in the logged dfree command.
NATIVE_BASIC_SUBSTITUTED = set('adhijmtvwDIJLMNRTUV')
NATIVE_LITERAL_IN_BASIC = set('ugGHSP')


def _cfg(body: str) -> dict:
    return sc.analyze('[global]\n  workgroup = WG\n' + body)


def _command(result: dict, parameter: str, share: str | None = 's') -> dict:
    return next(c for c in result['commands'] if c['parameter'] == parameter and c['share'] == share)


def test_basic_macro_table_matches_native_dfree_substitution():
    assert set(sc.BASIC_MACRO_SOURCES) == NATIVE_BASIC_SUBSTITUTED
    assert NATIVE_BASIC_SUBSTITUTED | NATIVE_LITERAL_IN_BASIC == set(sc.MACRO_SOURCES)
    assert {k for k, (_, chosen) in sc.BASIC_MACRO_SOURCES.items() if chosen} == {'U', 'm', 'L', 'M'}


def test_dfree_command_with_client_user_name_is_assessed():
    cmd = _command(_cfg('[s]\n  path = /srv\n  dfree command = /srv/bin/%U\n'), 'dfree command')
    assert cmd['macros'] == [{'macro': '%U', 'source': 'client_user_name', 'client_chosen': True,
                              'filter': sc.CLIENT_NAME_FILTER}]
    assert cmd['client_chosen_text'] is True
    assert (cmd['invocation'], cmd['runs_as_written']) == ('program_path', True)


def test_account_and_share_macros_stay_literal_in_file_commands():
    value = '/srv/bin/x%u%g%G%H%S%P'
    result = _cfg(f'[s]\n  path = /srv\n  dfree command = {value}\n  magic script = %S%u.sh\n')
    for parameter in ('dfree command', 'magic script'):
        cmd = _command(result, parameter)
        assert cmd['macros'] == [] and cmd['client_chosen_text'] is False, parameter
    # The same letters are substituted in a connect command.
    pre = _command(_cfg(f'[s]\n  path = /srv\n  root preexec = {value}\n'), 'root preexec')
    assert [m['macro'] for m in pre['macros']] == ['%u', '%g', '%G', '%H', '%S', '%P']


def test_server_macros_in_dfree_are_not_client_chosen():
    cmd = _command(_cfg('[s]\n  path = /srv\n  dfree command = /srv/%d%h%i%v%D%N%T%a%R%I%J%$(HOME)\n'), 'dfree command')
    assert cmd['client_chosen_text'] is False
    assert [m['macro'] for m in cmd['macros']][-1] == '%$(HOME)'


def test_dfree_with_a_space_never_runs_and_is_not_a_root_finding():
    result = _cfg('[s]\n  path = /srv\n  admin users = bob\n  dfree command = /srv/bin/df %U\n'
                  '[t]\n  path = /srv\n  admin users = bob\n  dfree command = /srv/bin/%U\n')
    spaced, single = _command(result, 'dfree command'), _command(result, 'dfree command', 't')
    assert spaced['runs_as_written'] is False and spaced['client_chosen_text'] is True
    assert single['runs_as_written'] is True
    assert [c['share'] for c in result['root_commands']] == ['t']
    assert [c['share'] for c in result['client_text_root_commands']] == ['t']


def test_magic_script_name_with_client_text():
    result = _cfg('[s]\n  path = /srv\n  admin users = bob\n  magic script = %U.sh\n')
    cmd = _command(result, 'magic script')
    assert (cmd['invocation'], cmd['runs_as_written'], cmd['client_supplied_program']) == ('client_file', True, True)
    assert cmd['client_chosen_text'] is True
    assert cmd in result['client_text_root_commands']


def test_other_commands_report_their_invocation():
    result = _cfg('[s]\n  path = /srv\n  root preexec = /bin/x\n  printable = yes\n  printing = bsd\n'
                  '[global]\n  add user script = /sbin/useradd %u\n')
    assert (_command(result, 'root preexec')['invocation'], _command(result, 'root preexec')['runs_as_written']) == ('shell', True)
    for parameter, share in (('print command', 's'), ('add user script', None)):
        cmd = _command(result, parameter, share)
        assert (cmd['invocation'], cmd['runs_as_written']) == ('not_assessed', None), parameter
