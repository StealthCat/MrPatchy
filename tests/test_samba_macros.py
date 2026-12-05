"""``%`` substitutions in Samba commands (#1580 increment 9).

Each case replays native Ubuntu 24.04 smbd 4.19.5 (``samba 2:4.19.5+dfsg-4ubuntu9.x``) runs.
``smbd -F`` listened on loopback ports 4455 and 139, and a ``root preexec``, ``preexec``,
``postexec`` and ``root postexec`` ran a program that recorded its uid and argv. Guest and
named ``smbclient`` connections varied the user name (``-U``), machine name (``-n``) and called
server name (``//NAME/s`` on port 139):

* ``-U 'a;b'`` gave ``%U`` = ``a_b``; ``A|B`` gave ``a_b``; ``q$(id)r`` gave ``q__id_r``;
  ``c`d`e`` gave ``c_d_e``; ``gt>lt<`` gave ``gt_lt_``; ``sp ace`` gave the two arguments ``sp`` and
  ``ace``; ``Mixed.Case-_~!@#^*()+={}[],?/`` gave ``mixed.case-__________________``.
* ``-n 'x y'`` gave ``%m`` = the two arguments ``x`` and ``y``; ``a;b|c`` gave ``a_b_c``.
* ``//EVIL NAME/s`` on port 139 gave ``%L`` = ``evil`` and ``name``; on port 445 ``%L`` was the
  server's own name (``SRV``) whatever the client called.
* ``-W`` did not change ``%D`` for these logins (``SRV``).
* ``%%U`` gave ``%`` followed by the user name. ``%x`` (and every letter outside
  ``MACRO_SOURCES``), ``%$(HO ME)`` and an unset ``%$(NOPE)`` stayed literal; ``%$(HOME)`` gave
  smbd's ``HOME``.
"""
from __future__ import annotations

import re

from app import samba_commands as sc


def _cfg(body: str) -> dict:
    return sc.analyze('[global]\n  workgroup = WG\n' + body)


def _command(result: dict, parameter: str, share: str | None = 's') -> dict:
    return next(c for c in result['commands'] if c['parameter'] == parameter and c['share'] == share)


# The letters native smbd 4.19.5 substituted in a root preexec holding every ``%`` + ASCII letter.
NATIVE_SUBSTITUTED = set('adghijmtuvwDGHIJLMNPRSTUV')


def test_macro_table_matches_native_substitutions():
    assert set(sc.MACRO_SOURCES) == NATIVE_SUBSTITUTED
    client = {k for k, (_, chosen) in sc.MACRO_SOURCES.items() if chosen}
    assert client == {'U', 'm', 'L', 'M'}


def test_root_preexec_with_client_user_name_is_flagged():
    result = _cfg('[s]\n  path = /srv\n  root preexec = /usr/local/bin/log %U %I %S\n')
    cmd = _command(result, 'root preexec')
    assert [m['macro'] for m in cmd['macros']] == ['%U', '%I', '%S']
    assert cmd['macros'][0] == {'macro': '%U', 'source': 'client_user_name', 'client_chosen': True,
                                'filter': sc.CLIENT_NAME_FILTER}
    assert cmd['macros'][1] == {'macro': '%I', 'source': 'client_address', 'client_chosen': False}
    assert cmd['macros'][2]['source'] == 'share'
    assert cmd['client_chosen_text'] is True
    assert cmd in result['client_text_root_commands']
    # Every implicit-IPC$ copy is inherited only from [global]; this share-level command is not.
    assert [c['share'] for c in result['client_text_root_commands']] == ['s']


def test_global_root_preexec_reaches_ipc_with_client_text():
    result = sc.analyze('[global]\n  root preexec = /bin/audit %m\n')
    shares = sorted(c['share'] for c in result['client_text_root_commands'])
    assert shares == ['IPC$']
    assert _command(result, 'root preexec', 'IPC$')['macros'][0]['source'] == 'client_machine_name'


def test_user_preexec_with_client_text_is_not_a_root_finding_unless_admin_users():
    result = _cfg('[s]\n  path = /srv\n  preexec = /bin/x %m\n[t]\n  path = /srv\n  preexec = /bin/x %L\n  admin users = bob\n')
    assert _command(result, 'preexec')['client_chosen_text'] is True
    assert [c['share'] for c in result['client_text_root_commands']] == ['t']


def test_unavailable_share_is_not_a_root_finding():
    result = _cfg('[s]\n  path = /srv\n  available = no\n  root postexec = /bin/x %U\n')
    assert _command(result, 'root postexec')['client_chosen_text'] is True
    assert result['client_text_root_commands'] == []


def test_server_and_account_macros_are_not_client_chosen():
    result = _cfg('[s]\n  path = /srv\n  root preexec = /bin/x %u %g %G %H %P %d %h %v %w %D %N %T %t %i %j %V %a %R %J %$(HOME)\n')
    cmd = _command(result, 'root preexec')
    assert cmd['client_chosen_text'] is False
    assert not any(m['client_chosen'] for m in cmd['macros'])
    assert cmd['macros'][-1] == {'macro': '%$(HOME)', 'source': 'server_environment', 'client_chosen': False}
    assert result['client_text_root_commands'] == []


def test_reverse_dns_name_is_client_chosen_without_an_observed_filter():
    cmd = _command(_cfg('[s]\n  path = /srv\n  root preexec = /bin/x %M\n'), 'root preexec')
    assert cmd['macros'] == [{'macro': '%M', 'source': 'client_reverse_dns', 'client_chosen': True}]


def test_literal_forms_follow_native_scanning():
    # %%U holds %U (native: "%" + user name); %x, %$(HO ME), a trailing % and an unterminated
    # %$( stay literal; repeated macros are listed once.
    cmd = _command(_cfg('[s]\n  path = /srv\n  root preexec = /bin/x %%U %x %$(HO ME) %U %$(HOME %\n'), 'root preexec')
    assert cmd['macros'] == [{'macro': '%U', 'source': 'client_user_name', 'client_chosen': True,
                              'filter': sc.CLIENT_NAME_FILTER}]


def test_no_macros():
    cmd = _command(_cfg('[s]\n  path = /srv\n  root preexec = /bin/true\n'), 'root preexec')
    assert cmd['macros'] == [] and cmd['client_chosen_text'] is False


def test_other_commands_list_macros_without_assessing_them():
    # dfree command and magic script are assessed since increment 10 (tests/test_samba_file_macros.py).
    result = _cfg('[s]\n  path = /srv\n  printable = yes\n  printing = bsd\n'
                  '  print command = lpr %s %J\n[global]\n  add user script = /sbin/useradd %u\n')
    for parameter, share, tokens in (('print command', 's', ['%s', '%J']),
                                     ('add user script', None, ['%u'])):
        cmd = _command(result, parameter, share)
        assert [m['macro'] for m in cmd['macros']] == tokens
        assert all(m['source'] == 'not_assessed' and m['client_chosen'] is None for m in cmd['macros'])
        assert cmd['client_chosen_text'] is None
    assert result['client_text_root_commands'] == []


def _native_filter(text: str) -> list[str]:
    """What the recording program saw for a client-chosen name: lowercased, unsafe characters to
    ``_``, then split into words by /bin/sh."""
    return re.sub(r'[^a-z0-9. _-]', '_', text.lower()).split()


def test_documented_filter_reproduces_native_observations():
    observed = {
        'a;b': ['a_b'], 'A|B': ['a_b'], 'x&y': ['x_y'], 'q$(id)r': ['q__id_r'], 'c`d`e': ['c_d_e'],
        "p'q\"r": ['p_q_r'], 'sp ace': ['sp', 'ace'], 'gt>lt<': ['gt_lt_'],
        'Mixed.Case-_~!@#^*()+={}[],?/': ['mixed.case-__________________'],
        'x y': ['x', 'y'], 'a;b|c': ['a_b_c'], 'UP-Case.dot_u': ['up-case.dot_u'], 'q$(id)': ['q__id_'],
        'EVIL NAME': ['evil', 'name'], 'Ev il;x': ['ev', 'il_x'], 'n;1 2': ['n_1', '2'],
    }
    for sent, argv in observed.items():
        assert _native_filter(sent) == argv, sent
    assert sc.CLIENT_NAME_FILTER == 'lowercase_letters_digits_dot_dash_underscore_space'


def test_macro_list_is_bounded():
    value = '/bin/x ' + ' '.join(f'%$(V{i})' for i in range(100))
    cmd = _command(_cfg(f'[s]\n  path = /srv\n  root preexec = {value}\n'), 'root preexec')
    assert len(cmd['macros']) == sc.MAX_MACROS


def test_classification_uses_every_macro_not_the_displayed_ones():
    # Review of 0df4b598: with 32 distinct server-environment macros, a client-chosen %U placed
    # after them must still classify the command, exactly as when %U comes first.
    env = ' '.join(f'%$(V{i})' for i in range(sc.MAX_MACROS))
    results = {}
    for order, value in (('first', f'/bin/x %U {env}'), ('last', f'/bin/x {env} %U')):
        result = _cfg(f'[s]\n  path = /srv\n  root preexec = {value}\n')
        cmd = _command(result, 'root preexec')
        assert len(cmd['macros']) == sc.MAX_MACROS, order
        assert cmd['macros_truncated'] is True, order
        assert cmd['client_chosen_text'] is True, order
        results[order] = [c['parameter'] for c in result['client_text_root_commands']]
    assert results['first'] == results['last'] == ['root preexec']
    assert [m['macro'] for m in _command(_cfg(f'[s]\n  path = /srv\n  root preexec = /bin/x {env} %U\n'),
                                         'root preexec')['macros']][-1] == f'%$(V{sc.MAX_MACROS - 1})'


def test_macros_within_the_display_bound_are_not_truncated():
    cmd = _command(_cfg('[s]\n  path = /srv\n  root preexec = /bin/x %U %I\n'), 'root preexec')
    assert cmd['macros_truncated'] is False and len(cmd['macros']) == 2
