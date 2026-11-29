"""Samba smb.conf command contract (#1580).

Expected values replay ``testparm -s -v`` from Ubuntu 24.04 ``samba 2:4.19.5`` on the
same fixtures, and a native ``smbd -F`` run (guest connection with ``smbclient``) that
showed ``root preexec``/``root postexec`` writing uid 0, ``preexec`` writing the guest
uid 65534 and an ``available = no`` share refusing the tree connect without running its
command. Further native runs (#1581 review) showed that smbd adds ``IPC$`` from the final
``[global]`` defaults and runs its inherited ``root preexec`` as uid 0 and ``preexec`` as
the guest uid on every connection, that an explicit ``[IPC$]`` keeps its creation-time
snapshot and is forced available, and that ``force user = root``, ``force user = daemon``
and ``admin users = nobody`` ran ``preexec`` as uid 0, 1 and 0. ``test_live_testparm_differential`` repeats the comparison when ``testparm`` is
installed.

Increment 5 native runs (Ubuntu 24.04 ``smbd 4.19.5``, guest ``smbclient`` ``du`` and ``put``
of a file named by ``magic script``) recorded ``/proc/self/status`` from the programs:
``dfree command`` ran with argument ``.`` in the share path with every uid set to the guest
uid 65534 (``force user = daemon``: 1; ``force user = root`` and ``admin users = nobody``: 0)
but every gid 0. ``magic script`` ran ``./<name>`` with the same uids and the account's own
gid (65534, 1, 65534 for admin users, 0), then smbd deleted the script and kept its output.
A read-only share refused the write, so the magic script did not run. Neither ran on the
implicit or an explicit ``IPC$``, nor on ``ADMIN$`` with ``enable asu support``; an explicit
``[ADMIN$]`` without it ran ``dfree command`` like any share, and an ``available = no`` share
refused the tree connect.
"""
import shutil
import subprocess

import pytest

from app import samba_commands as sc


def cmds(result, share=None):
    return {(c['share'], c['parameter']): c['command'] for c in result['commands'] if share is None or c['share'] == share}


def test_names_synonyms_sections_and_global_defaults():
    text = ('# comment\n; comment2\n[global]\n   Root PreExec = /bin/echo global-root\n'
            '   rootpostexec = /bin/gpost\n   EXEC = /bin/userpre\n   add user script = /usr/sbin/useradd %u\n'
            '[share1]\n   path = /srv/s1\n   root preexec = /bin/s1 \\\n       continued arg\n'
            '   preexec close = yes\n[Share1]\n   postexec = /bin/s1post\n[homes]\n   browseable = no\n'
            '[off]\n   available = no\n   root preexec=/bin/off\n[global]\n   root_preexec = /bin/underscore\n')
    r = sc.analyze(text)
    assert r['loads'] and r['complete'] and r['authorizes_response'] is False and r['origin'] == 'not_assessed'
    got = cmds(r)
    assert got[('share1', 'root preexec')] == '/bin/s1 continued arg'
    assert got[('share1', 'root postexec')] == '/bin/gpost'  # inherited [global] default
    assert got[('share1', 'preexec')] == '/bin/userpre'      # exec is a synonym
    assert got[('share1', 'postexec')] == '/bin/s1post'      # [Share1] reopens share1
    assert got[('homes', 'root preexec')] == '/bin/echo global-root'
    assert got[(None, 'add user script')] == '/usr/sbin/useradd %u'
    assert '/bin/underscore' not in got.values()             # underscores are not ignored
    pre = next(c for c in r['commands'] if c['share'] == 'share1' and c['parameter'] == 'preexec')
    assert pre['account'] == 'connecting_user' and pre['refuses_connection_on_failure'] is True
    off = next(c for c in r['commands'] if c['share'] == 'off')
    assert off['share_available'] is False and off not in r['root_commands']
    homes = next(c for c in r['commands'] if c['share'] == 'homes' and c['parameter'] == 'root preexec')
    assert homes['template'] == 'homes' and homes['account'] == 'root' and homes['line'] == 4


def test_share_snapshots_defaults_when_created():
    text = ('[global]\nroot preexec = /bin/g1\n[early]\npath = /srv/e\n[global]\nroot preexec = /bin/g2\n'
            'postexec = /bin/gp\n[late]\npath = /srv/l\n[early]\ncomment = reopened\n')
    got = cmds(sc.analyze(text))
    assert got[('early', 'root preexec')] == '/bin/g1' and ('early', 'postexec') not in got
    assert got[('late', 'root preexec')] == '/bin/g2' and got[('late', 'postexec')] == '/bin/gp'


def test_line_handling_matches_tini():
    text = ('root preexec = /bin/top\t\tx  \t y\r\n[cont]\r\npath=/c\nroot preexec = /bin/a\\\nb   \\\n   c\n'
            'postexec = x \\ y\npreexec = "/bin/quoted arg"   \n[ sp  ace ] trailing junk\n'
            'root postexec = /bin/a    b\tc   ; not comment # nor this\npreexec = a=b\ngarbage without equals\n'
            '[s]\npath=/s\n# root preexec = /bin/commented\n  ;root postexec = /bin/c2\nroot postexec = a \\\n# not comment\n')
    r = sc.analyze(text)
    got = cmds(r)
    assert got[('cont', 'root preexec')] == '/bin/ab c'
    assert got[('cont', 'postexec')] == 'x \\ y'
    assert got[('cont', 'preexec')] == '"/bin/quoted arg"'
    assert got[(' sp ace ', 'root postexec')] == '/bin/a b\tc ; not comment # nor this'
    assert got[(' sp ace ', 'preexec')] == 'a=b'
    assert got[(' sp ace ', 'root preexec')] == '/bin/top\tx y'  # top-of-file is [global]
    assert got[('s', 'root postexec')] == 'a # not comment'
    assert got[('s', 'root preexec')] == '/bin/top\tx y'


def test_spaced_global_header_and_global_only_parameter_in_share():
    r = sc.analyze('[ GLOBALS ]\nroot preexec = /bin/g\n[s]\npath=/s\nadd user script = /bin/au\n'
                   'Root   PreExec   Close = YES\n')
    got = cmds(r)
    assert got[('s', 'root preexec')] == '/bin/g' and (None, 'add user script') not in got
    assert any('ignored by Samba' in n for n in r['notes'])
    assert r['commands'][0]['refuses_connection_on_failure'] is True


@pytest.mark.parametrize('text', [
    '[s]\npath=/s\navailable = maybe\nroot preexec=/bin/x\n',
    '[s]\npath=/s\n = x\nroot preexec=/bin/x\n',
    '[s]\npath=/s\nroot preexec=/bin/x\n[s5\n',
])
def test_samba_rejects_whole_file(text):
    r = sc.analyze(text)
    assert r['loads'] is False and r['commands'] == [] and r['root_commands'] == [] and r['reject_reason']


@pytest.mark.parametrize('text, reason', [
    ('[s]\npath=/s\navailable = SECRET-maybe-value\n', '/etc/samba/smb.conf:3: available is not set to a boolean'),
    ('[s]\npreexec close = hunter2\n', '/etc/samba/smb.conf:2: preexec close is not set to a boolean'),
    ('[s]\npath=/s\n = SECRET\n', '/etc/samba/smb.conf:3: empty parameter name'),
    ('[s]\n[SECRET-share\n', '/etc/samba/smb.conf:2: section header without ]'),
    (''.join(f'[s{i}]\n' for i in range(1025)), 'more than 1024 shares'),
])
def test_reject_reason_is_a_fixed_text_without_the_rejected_value(text, reason):
    # #1737 (CodeQL py/stack-trace-exposure): the reason is built from known outcomes, never from an
    # exception's text, and never echoes the rejected value or section name.
    r = sc.analyze(text)
    assert r['loads'] is False and r['reject_reason'] == reason
    assert 'SECRET' not in r['reject_reason'] and 'hunter2' not in r['reject_reason']


def test_reject_reason_in_an_include_names_the_include_and_its_line():
    r = sc.analyze('[s]\ninclude = /etc/samba/inc.conf\n', {'/etc/samba/inc.conf': '\n[t]\navailable = nope\n'})
    assert r['loads'] is False and r['reject_reason'] == '/etc/samba/inc.conf:3: available is not set to a boolean'


def test_include_is_textual_and_missing_include_is_skipped():
    text = ('[s2]\npath = /srv/s2\ninclude = /etc/samba/inc.conf\npostexec = /bin/after-include\n'
            '[s3]\npath=/s3\ninclude = /etc/samba/missing.conf\ninclude = /etc/samba/nohdr.conf\n')
    r = sc.analyze(text, {'/etc/samba/inc.conf': '[incs]\npath=/srv/i\nroot postexec = /bin/inc\n',
                          '/etc/samba/missing.conf': None,
                          '/etc/samba/nohdr.conf': 'root postexec = /bin/noheader\n'})
    got = cmds(r)
    assert got[('incs', 'postexec')] == '/bin/after-include' and ('s2', 'postexec') not in got
    assert got[('incs', 'root postexec')] == '/bin/inc'
    assert got[('s3', 'root postexec')] == '/bin/noheader'
    src = next(c for c in r['commands'] if c['share'] == 's3')
    assert (src['file'], src['line']) == ('/etc/samba/nohdr.conf', 1)
    assert r['complete'] and any('absent' in n for n in r['notes'])


def test_self_include_exceeds_depth_and_rejects():
    r = sc.analyze('[s]\npath=/s\ninclude = /etc/samba/smb.conf\n',
                   {'/etc/samba/smb.conf': '[s]\npath=/s\ninclude = /etc/samba/smb.conf\n'})
    assert r['loads'] is False and r['reject_reason'] == '/etc/samba/smb.conf:3: maximum include depth (100) exceeded'


@pytest.mark.parametrize('line, code', [
    ('include = /etc/samba/%m.conf', 'substituted_include'),
    ('include = registry', 'registry_configuration'),
    ('include = conf.d/x.conf', 'relative_include'),
    ('include = /etc/samba/unseen.conf', 'unobserved_include'),
])
def test_blocking_gaps(line, code):
    r = sc.analyze(f'[s]\npath=/s\n{line}\n')
    assert r['complete'] is False and [g['code'] for g in r['gaps']] == [code]


@pytest.mark.parametrize('text, code', [
    ('[global]\nconfig file = /etc/samba/%m.conf\n', 'alternate_configuration'),
    ('[global]\nconfig backend = registry\n', 'alternate_configuration'),
    ('[s]\npath=/s\x00\n', 'nul_byte'),
    ('[s]\npath=/s\ud800\n', 'invalid_utf8'),
    ('#' * (sc.MAX_TEXT_BYTES + 1), 'input_too_large'),
])
def test_input_gaps(text, code):
    r = sc.analyze(text)
    assert r['complete'] is False and r['gaps'][0]['code'] == code


def test_unobserved_config_and_not_evaluated_parameters():
    assert sc.analyze(None)['gaps'][0]['code'] == 'unobserved_config'
    r = sc.analyze('[global]\nconfig backend = file\nmessage command = /bin/msg %s\ndns update command = /bin/dns\n'
                   '[p]\npath=/p\nprint command = lpr %s\n')
    assert r['complete'] and r['configured_not_evaluated'] == ['dns update command']
    # #1580 increment 6: a print command on a share that is not printable never runs.
    assert not [c for c in r['commands'] if c['parameter'] == 'print command']
    msg = r['commands'][0]
    assert msg['parameter'] == 'message command' and msg['account'] == 'guest'


@pytest.mark.skipif(shutil.which('testparm') is None, reason='testparm not installed')
def test_live_testparm_differential(tmp_path):
    inc = tmp_path / 'inc.conf'
    inc.write_text('[incs]\nroot postexec = /bin/inc\n')
    text = (f'[global]\nroot preexec = /bin/g1\n EXEC = /bin/e \\ \n  more\nadd user script = /bin/au %u\n'
            f'[a]\npath=/a\npostexec = a  b\t\tc\n[ globals ]\nroot preexec = /bin/g2\n[B]\npath=/b\n'
            f'include = {inc}\npreexec = /bin/after\n[a]\nroot postexec = /bin/ra\n'
            f'[cp]\npath=/c\npostexec = /bin/own\ncopy = B\n[cp2]\npath=/c\ncopy = a\ncopy = incs\n'
            f'[global]\ndfree command = /bin/df1\n[fd]\npath=/f\nmagic script = m.sh\n[fd2]\npath=/f\ncopy = fd\n'
            f'dfree command = /bin/df2\n')
    conf = tmp_path / 'smb.conf'
    conf.write_text(text)
    r = sc.analyze(text, {str(inc): inc.read_text()}, config_path=str(conf))
    got = cmds(r)
    for share in r['shares']:
        if share in ('IPC$', 'ADMIN$'):
            continue  # testparm does not add the implicit IPC shares
        for param in (*sc.SHARE_COMMANDS, *sc.FILE_COMMANDS):
            out = subprocess.run(['testparm', '-s', '-v', '--section-name', share, '--parameter-name', param,
                                  str(conf)], capture_output=True, text=True, check=True).stdout.rstrip('\n')
            assert out == got.get((share, param), ''), (share, param)


def test_implicit_ipc_share_takes_final_global_defaults():
    text = ("[global]\nroot preexec = /bin/g1\n[fu]\npath=/s\nroot preexec =\n"
            "[global]\nroot preexec = /bin/g2\npreexec = /bin/gpre\n")
    r = sc.analyze(text)
    got = cmds(r)
    assert ('fu', 'root preexec') not in got
    assert got[('IPC$', 'root preexec')] == '/bin/g2' and got[('IPC$', 'preexec')] == '/bin/gpre'
    ipc = [c for c in r['root_commands'] if c['share'] == 'IPC$']
    assert len(ipc) == 1 and ipc[0]['implicit_share'] is True and ipc[0]['line'] == 7
    assert r['complete']
    # Only [global]: the review's case where no ordinary share inherits the command.
    only = sc.analyze('[global]\nroot preexec = /bin/only\n')
    assert [(c['share'], c['account']) for c in only['root_commands']] == [('IPC$', 'root')]


def test_explicit_ipc_section_keeps_snapshot_and_is_forced_available():
    text = ("[IPC$]\nroot preexec = /bin/explicit\navailable = no\n"
            "[global]\nforce user = root\npreexec = /bin/gpre\n[plain]\npath=/s\n")
    r = sc.analyze(text)
    got = cmds(r)
    assert got[('IPC$', 'root preexec')] == '/bin/explicit' and ('IPC$', 'preexec') not in got
    ipc = next(c for c in r['commands'] if c['share'] == 'IPC$')
    assert ipc['share_available'] is True and ipc['implicit_share'] is False
    plain = next(c for c in r['commands'] if c['share'] == 'plain')
    assert plain['account'] == 'root' and plain['forced_user'] == 'root' and plain in r['root_commands']


def test_admin_share_only_with_asu_support():
    assert ('ADMIN$', 'root preexec') not in cmds(sc.analyze('[global]\nroot preexec = /bin/g\n'))
    r = sc.analyze('[global]\nenable asu support = yes\nroot preexec = /bin/g\n')
    assert cmds(r)[('ADMIN$', 'root preexec')] == '/bin/g'
    assert sc.analyze('[global]\nenable asu support = perhaps\n')['loads'] is False


def test_force_user_and_admin_users_accounts():
    text = ("[fu]\npath=/s\nforce user = root\npreexec = /bin/fu\nroot postexec = /bin/rp\n"
            "[adm]\npath=/s\nadmin users = nobody @wheel\npreexec = /bin/adm\n"
            "[dmn]\npath=/s\nforce user = daemon\npostexec = /bin/dmn\n"
            "[toor]\npath=/s\nforce user = toor\npreexec = /bin/toor\n"
            "[plain]\npath=/s\npreexec = /bin/plain\n")
    passwd = 'root:x:0:0::/root:/bin/sh\ndaemon:x:1:1::/:/bin/false\ntoor:x:0:0::/root:/bin/sh\n'
    r = sc.analyze(text, passwd_text=passwd)
    by = {c['share']: c for c in r['commands'] if c['parameter'] in ('preexec', 'postexec')}
    assert by['fu']['account'] == 'root' and by['toor']['account'] == 'root'
    assert by['dmn']['account'] == 'forced_user' and by['dmn']['forced_user'] == 'daemon'
    assert by['adm']['account'] == 'connecting_user' and by['adm']['root_for_admin_users'] == 'nobody @wheel'
    assert by['plain']['account'] == 'connecting_user' and by['plain']['root_for_admin_users'] is None
    roots = {(c['share'], c['parameter']) for c in r['root_commands']}
    assert roots == {('fu', 'preexec'), ('fu', 'root postexec'), ('toor', 'preexec'), ('adm', 'preexec')}
    assert r['complete']


@pytest.mark.parametrize('value, passwd', [
    ('daemon', None),             # no /etc/passwd captured: uid unknown
    ('ghost', 'root:x:0:0::/:/bin/sh\n'),
    ('%U', 'root:x:0:0::/:/bin/sh\n'),
])
def test_unresolved_force_user_is_blocking(value, passwd):
    r = sc.analyze(f'[s]\npath=/s\nforce user = {value}\npreexec = /bin/x\n', passwd_text=passwd)
    cmd = next(c for c in r['commands'] if c['share'] == 's')
    assert cmd['account'] == 'not_assessed' and r['complete'] is False
    assert {g['code'] for g in r['gaps']} == {'unresolved_force_user'}


# copy = (#1580 increment 4). Each case replays native Ubuntu 24.04 samba 2:4.19.5 ``testparm -s``
# output on the same text (see docs/checkpoints/1580.md).
def test_copy_takes_source_values_except_explicit_ones():
    text = ('[a]\npath=/tmp\npreexec = /a\nroot postexec = /ra\n[b]\npath=/tmp\nroot postexec = /rb\ncopy = A\n')
    r = sc.analyze(text)
    assert r['loads'] and r['complete']
    assert cmds(r, 'b') == {('b', 'preexec'): '/a', ('b', 'root postexec'): '/rb'}
    pre = next(c for c in r['commands'] if c['share'] == 'b' and c['parameter'] == 'preexec')
    assert pre['copied_from'] == 'a' and pre['line'] == 3
    own = next(c for c in r['commands'] if c['share'] == 'b' and c['parameter'] == 'root postexec')
    assert own['copied_from'] is None


def test_copy_chain_after_line_and_synonym():
    chain = sc.analyze('[a]\npath=/tmp\npreexec=/a\n[b]\npath=/tmp\ncopy=a\nroot preexec=/rb\n[c]\npath=/tmp\ncopy=b\n')
    assert cmds(chain, 'c') == {('c', 'preexec'): '/a', ('c', 'root preexec'): '/rb'}
    c_pre = next(c for c in chain['commands'] if c['share'] == 'c' and c['parameter'] == 'preexec')
    assert c_pre['copied_from'] == 'a'
    after = sc.analyze('[a]\npath=/tmp\npreexec=/a\n[b]\npath=/tmp\ncopy=a\npreexec=/b\n')
    assert cmds(after, 'b') == {('b', 'preexec'): '/b'}
    assert next(c for c in after['commands'] if c['share'] == 'b')['copied_from'] is None
    synonym = sc.analyze('[a]\npath=/tmp\nexec=/a\n[b]\npath=/tmp\nexec=/b\ncopy=a\n')
    assert cmds(synonym, 'b') == {('b', 'preexec'): '/b'}


def test_copy_overwrites_inherited_and_earlier_copied_values():
    # The source's creation-time [global] snapshot wins over the destination's, an empty source
    # value clears an inherited one, and a second copy replaces the first copy's values.
    defaults = sc.analyze('[global]\nroot preexec=/g1\n[a]\npath=/tmp\n[global]\nroot preexec=/g2\npostexec=/gp\n'
                          '[b]\npath=/tmp\ncopy=a\n[c]\npath=/tmp\n')
    assert cmds(defaults, 'b') == {('b', 'root preexec'): '/g1'}
    assert cmds(defaults, 'c') == {('c', 'root preexec'): '/g2', ('c', 'postexec'): '/gp'}
    twice = sc.analyze('[a]\npath=/tmp\npreexec=/a\n[c]\npath=/tmp\npostexec=/c\n[b]\npath=/tmp\npreexec=/b\n'
                       'copy=c\ncopy=a\n')
    assert cmds(twice, 'b') == {('b', 'preexec'): '/b'}
    twice2 = sc.analyze('[a]\npath=/tmp\npreexec=/a\n[c]\npath=/tmp\npostexec=/c\n[b]\npath=/tmp\npostexec=/bp\n'
                        'copy=a\ncopy=c\n')
    assert cmds(twice2, 'b') == {('b', 'postexec'): '/bp'}


def test_copy_carries_accounts_availability_and_close_flags():
    reopen = sc.analyze('[a]\npath=/tmp\npreexec=/a\nforce user=root\n[b]\npath=/tmp\npreexec=/b\n[c]\npath=/tmp\n'
                        '[b]\ncopy=a\n')
    b = next(c for c in reopen['commands'] if c['share'] == 'b')
    assert b['command'] == '/b' and b['account'] == 'root' and b['forced_user'] == 'root'
    flags = sc.analyze('[a]\npath=/tmp\nroot preexec close=yes\nadmin users=bob\nroot preexec=/r\npreexec=/p\n'
                       '[b]\npath=/tmp\ninclude=/etc/samba/none.conf\ncopy = a \n', {'/etc/samba/none.conf': None})
    rb = {c['parameter']: c for c in flags['commands'] if c['share'] == 'b'}
    assert rb['root preexec']['refuses_connection_on_failure'] is True
    assert rb['preexec']['root_for_admin_users'] == 'bob' and rb['preexec'] in flags['root_commands']
    avail = sc.analyze('[a]\npath=/tmp\navailable=no\npreexec=/a\n[b]\npath=/tmp\ncopy=a\n')
    assert all(c['share_available'] is False for c in avail['commands'])


def test_copy_lookup_is_case_insensitive_but_not_whitespace_insensitive():
    case = sc.analyze('[A]\npath=/tmp\npreexec=/a\n[b]\npath=/tmp\ncopy=a\n[a]\npreexec=/a2\n[d]\npath=/tmp\ncopy=A\n')
    assert cmds(case, 'b')[('b', 'preexec')] == '/a' and cmds(case, 'd')[('d', 'preexec')] == '/a2'
    spaced = sc.analyze('[my share]\npath=/tmp\npreexec=/a\n[b]\npath=/tmp\ncopy=MY SHARE\n')
    assert cmds(spaced, 'b') == {('b', 'preexec'): '/a'}
    assert sc.analyze('[my share]\npath=/tmp\npreexec=/a\n[b]\npath=/tmp\ncopy=myshare\n')['loads'] is False


@pytest.mark.parametrize('text, reason', [
    ('[a]\npath=/tmp\ncopy = nope\npreexec=/x\n', '3: copy = names no share defined before this line'),
    ('[b]\npath=/tmp\ncopy=a\n[a]\npath=/tmp\npreexec=/x\n', '3: copy = names no share defined before this line'),
    ('[b]\npath=/tmp\ncopy=IPC$\n', '3: copy = names no share defined before this line'),
    ('[b]\npath=/tmp\ncopy=global\n', '3: copy = names no share defined before this line'),
    ('[a]\npath=/tmp\n[b]\npath=/tmp\ncopy=\n', '5: copy = names no share defined before this line'),
    ('[a]\npath=/tmp\ncopy = a\npreexec=/x\n', '3: copy = names the share it is in'),
    ('[global]\ncopy = a\n[a]\npath=/tmp\npreexec=/x\n', '2: copy = in [global] has no share to copy into'),
])
def test_failed_copy_rejects_the_whole_file(text, reason):
    r = sc.analyze(text)
    assert r['loads'] is False and r['commands'] == [] and r['complete']
    assert r['reject_reason'] == f'{sc.DEFAULT_CONFIG_PATH}:{reason}'
    assert 'nope' not in r['reject_reason']


def file_cmds(result, parameter):
    return {c['share']: c for c in result['commands'] if c['parameter'] == parameter}


def test_dfree_command_and_magic_script_are_share_commands():
    r = sc.analyze('[global]\ndfree command = /usr/local/bin/df.sh\n[pub]\npath=/p\nmagic script = run.sh\n'
                   '[homes]\nbrowseable = no\n')
    assert r['complete'] and r['configured_not_evaluated'] == []
    dfree, magic = file_cmds(r, 'dfree command'), file_cmds(r, 'magic script')
    assert set(dfree) == {'pub', 'homes'}  # inherited from [global], but not by IPC$
    assert set(magic) == {'pub'}
    d = dfree['pub']
    assert (d['account'], d['trigger'], d['primary_group'], d['client_supplied_program']) == (
        'connecting_user', 'disk_free_query', 'root', False)
    assert (d['file'], d['line'], d['share_available'], d['refuses_connection_on_failure']) == (sc.DEFAULT_CONFIG_PATH, 2,
                                                                                               True, False)
    assert dfree['homes']['template'] == 'homes'
    m = magic['pub']
    assert (m['account'], m['trigger'], m['primary_group'], m['client_supplied_program'], m['command']) == (
        'connecting_user', 'client_file_close', None, True, 'run.sh')
    assert r['root_commands'] == []
    others = [c for c in r['commands'] if c['parameter'] not in sc.FILE_COMMANDS]
    assert all(c['primary_group'] is None and c['client_supplied_program'] is False for c in others)


def test_file_commands_follow_force_user_and_admin_users():
    passwd = 'root:x:0:0::/root:/bin/sh\ndaemon:x:1:1::/:/bin/false\ntoor:x:0:0::/:/bin/sh\n'
    text = ('[global]\ndfree command = /bin/df\nmagic script = m.sh\n[forced]\npath=/f\nforce user = daemon\n'
            '[froot]\npath=/f\nforce user = root\n[toor]\npath=/f\nforce user = toor\n'
            '[admin]\npath=/f\nadmin users = nobody\n[off]\npath=/f\navailable = no\nroot preexec close = no\n')
    r = sc.analyze(text, passwd_text=passwd)
    assert r['complete']
    for parameter in sc.FILE_COMMANDS:
        got = file_cmds(r, parameter)
        assert got['forced']['account'] == 'forced_user' and got['forced']['forced_user'] == 'daemon'
        assert got['froot']['account'] == 'root' and got['toor']['account'] == 'root'
        assert got['admin']['account'] == 'connecting_user' and got['admin']['root_for_admin_users'] == 'nobody'
        assert got['off']['share_available'] is False
    roots = {(c['share'], c['parameter']) for c in r['root_commands']}
    assert roots == {(s, p) for s in ('froot', 'toor', 'admin') for p in sc.FILE_COMMANDS}


def test_file_commands_with_unresolved_force_user_are_blocking():
    r = sc.analyze('[s]\npath=/s\nforce user = alice\ndfree command = /bin/df\n')
    assert r['complete'] is False and [g['code'] for g in r['gaps']] == ['unresolved_force_user']
    assert 'dfree command' in r['gaps'][0]['detail']
    assert file_cmds(r, 'dfree command')['s']['account'] == 'not_assessed'


def test_file_commands_never_run_on_ipc_shares():
    base = '[global]\ndfree command = /bin/df\nmagic script = m.sh\n'
    r = sc.analyze(base + '[IPC$]\npath=/i\n')
    assert file_cmds(r, 'dfree command') == {} and file_cmds(r, 'magic script') == {}
    r = sc.analyze(base + 'enable asu support = yes\n[ADMIN$]\npath=/a\n')
    assert file_cmds(r, 'dfree command') == {}
    r = sc.analyze(base + '[ADMIN$]\npath=/a\n')  # without asu support ADMIN$ is an ordinary share
    assert set(file_cmds(r, 'dfree command')) == {'ADMIN$'}


def test_file_commands_are_copied_and_global_only_rules_do_not_apply():
    r = sc.analyze('[src]\npath=/s\ndfree command = /bin/df\nmagic script = m.sh\n[dst]\npath=/d\n'
                   'magic script = own.sh\ncopy = src\n')
    dfree, magic = file_cmds(r, 'dfree command'), file_cmds(r, 'magic script')
    assert dfree['dst']['command'] == '/bin/df' and dfree['dst']['copied_from'] == 'src'
    assert magic['dst']['command'] == 'own.sh' and magic['dst']['copied_from'] is None
    assert sc.command_parameter('Dfree Command') and sc.command_parameter('magicscript') and sc.tracked('magic script')
    assert 'dfree command' not in sc.NOT_EVALUATED and 'magic script' not in sc.NOT_EVALUATED
