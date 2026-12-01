"""Tests for the pure Mercurial system configuration contract (#1932).

Expected outcomes follow Mercurial 6.7.4 ``config.py``, ``scmposix.py``,
``rcutil.py``, ``ui.py``, ``hook.py``, ``extensions.py`` and ``dispatch.py``.
The ordering cases were confirmed by running ``hg root`` with ``pre-root``
echo hooks over the same tree (see docs/checkpoints/1932.md).
"""
from app import mercurial_system_config as mc

E = '/etc/mercurial'
U = '/usr/etc/mercurial'
DIRS = ['/etc', E, E + '/hgrc.d', '/usr/etc']


def run(files, dirs=DIRS, hg='/usr/bin/hg'):
    return mc.assess(files, dirs, hg)


def hook_names(result):
    return [h['name'] for h in result['hooks']]


def gap_codes(result):
    return [g['code'] for g in result['gaps']]


def test_native_fixture_order_and_kinds():
    files = {
        E + '/hgrc': (b'\xef\xbb\xbf# system\n[hooks]\npre-root.b = echo B\npre-root.a = echo A\n'
                      b'  echo A2\n# comment in continuation\n    echo A3\n'
                      b'priority.pre-root.late = 5\npre-root.late = echo LATE\npre-root.gone = echo GONE\n'
                      b'%include inc/more.rc\n%include missing.rc\n'),
        E + '/inc/more.rc': '[hooks]\npre-root.inc = echo INC\n',
        E + '/hgrc.d/10-site.rc': '[hooks]\n%unset pre-root.gone\npre-root.b = echo B2\npre-root.empty =\n'
                                  'tonative.pre-root.b = 1\npre-root:opt = x\n',
        E + '/hgrc.d/.hidden.rc': '[hooks]\npre-root.z = echo Z\n',
        E + '/hgrc.d/skip.conf': '[hooks]\npre-root.never = echo NEVER\n',
    }
    r = run(files, DIRS + [E + '/inc'])
    assert r['complete'] and r['starts'] is True and r['gaps'] == []
    assert r['loaded_files'] == [E + '/hgrc', E + '/hgrc.d/.hidden.rc', E + '/hgrc.d/10-site.rc']
    # Native hg runs LATE, A (three lines), INC, Z, B2; the empty hook never runs.
    assert hook_names(r) == ['pre-root.late', 'pre-root.a', 'pre-root.inc', 'pre-root.z',
                             'pre-root.b', 'pre-root.empty']
    by = {h['name']: h for h in r['hooks']}
    assert by['pre-root.late']['priority'] == 5
    assert by['pre-root.a']['command'] == 'echo A\necho A2\necho A3'
    assert by['pre-root.a']['source'] == E + '/hgrc:7'
    assert by['pre-root.inc']['source'] == E + '/inc/more.rc:2'
    assert by['pre-root.b']['command'] == 'echo B2'
    assert by['pre-root.empty']['kind'] == 'disabled'
    assert {h['event'] for h in r['hooks']} == {'pre-root'}
    assert r['origin'] == 'not_assessed' and r['verdict'] is None and len(r['digest']) == 64


def test_extensions_and_shell_aliases():
    files = {E + '/hgrc': '[extensions]\nrebase =\nhgext.rebase =\nmine = /opt/hg/./mine.py\n'
                          'shelve =\nstrip = !\nevolve:opt = 1\n'
                          '[alias]\nhi = !echo hi $1\nlg = log -G\nhi:doc = !x\n'}
    r = run(files)
    loads = [(e['name'], e['load']) for e in r['extensions']]
    assert loads == [('rebase', 'module'), ('hgext.rebase', 'already_loaded'), ('mine', 'path'),
                     ('shelve', 'builtin_ignored'), ('strip', 'disabled')]
    assert r['extensions'][2]['path'] == '/opt/hg/mine.py'
    assert r['shell_aliases'] == [{'name': 'hi', 'command': 'echo hi $1', 'source': E + '/hgrc:9'}]


def test_python_hook_kind():
    r = run({E + '/hgrc': '[hooks]\nchangegroup.x = python:/opt/h.py:run\n'})
    assert r['hooks'][0]['kind'] == 'python' and r['hooks'][0]['event'] == 'changegroup'


def test_prefix_rc_read_first_and_root_prefix_skipped():
    files = {U + '/hgrc': '[hooks]\npre-root.p = echo P\n', E + '/hgrc': '[hooks]\npre-root.e = echo E\n'}
    r = run(files, DIRS + [U, U + '/hgrc.d'])
    assert r['rc_files'][:2] == [U + '/hgrc', E + '/hgrc']
    assert hook_names(r) == ['pre-root.p', 'pre-root.e']
    r = run(files, DIRS, hg='/bin/hg')
    assert r['rc_files'] == [E + '/hgrc'] and hook_names(r) == ['pre-root.e']


def test_absent_configuration_is_complete_and_empty():
    r = run({}, ['/etc', '/usr/etc'])
    assert r['complete'] and r['starts'] is True and r['hooks'] == [] and r['loaded_files'] == []


def test_unobserved_paths_fail_closed():
    assert gap_codes(run({}, ['/usr/etc'])) == ['file_not_observed']
    # Files were captured under hgrc.d, but its listing was not.
    partial = {E + '/hgrc': '[hooks]\n', E + '/hgrc.d/a.rc': '[hooks]\n'}
    assert gap_codes(run(partial, ['/etc', E, '/usr/etc'])) == ['file_not_observed']
    r = mc.assess(None, None)
    assert not r['complete'] and gap_codes(r) == ['file_not_observed']


def test_parse_error_stops_every_command():
    r = run({E + '/hgrc': '[hooks]\npre-root.a = echo A\n', E + '/hgrc.d/20-bad.rc': ' bad line\n'})
    assert r['complete'] and r['starts'] is False and r['hooks'] == []
    assert r['parse_error'] == {'location': E + '/hgrc.d/20-bad.rc:1',
                                'message': 'unexpected leading whitespace:  bad line'}
    r = run({E + '/hgrc': 'just text\n'})
    assert r['starts'] is False and r['parse_error']['message'] == 'just text'


def test_include_rules():
    files = {E + '/hgrc': '%include sub\n'}
    r = run(files, DIRS + [E + '/sub'])
    assert r['starts'] is False and 'Is a directory' in r['parse_error']['message']
    loop = {E + '/hgrc': '%include hgrc\n'}
    assert gap_codes(run(loop)) == ['include_limit']
    for rel in ('$HOME/x.rc', '~/x.rc', '${X}.rc'):
        assert gap_codes(run({E + '/hgrc': f'%include {rel}\n'})) == ['path_host_dependent']
    # Mercurial normalizes the joined path; an observed-absent target is skipped.
    r = run({E + '/hgrc': '%include ../other/x.rc\n[hooks]\nx.a = a\n'})
    assert r['complete'] and hook_names(r) == ['x.a']
    assert gap_codes(run({}, DIRS, hg='/usr/../bin/hg')) == ['file_not_observed']
    # An include outside any listed directory is unobserved.
    assert gap_codes(run({E + '/hgrc': '%include /opt/x.rc\n'})) == ['file_not_observed']


def test_unset_and_reassignment_move_to_end():
    files = {E + '/hgrc': '[hooks]\nx.1 = a\nx.2 = b\nx.3 = c\nx.1 = a2\n%unset x.2\nx.2 = b2\n'}
    r = run(files)
    assert hook_names(r) == ['x.3', 'x.1', 'x.2']
    assert [h['command'] for h in r['hooks']] == ['c', 'a2', 'b2']


def test_later_file_unset_removes_earlier_item():
    files = {E + '/hgrc': '[hooks]\nx.1 = a\n', E + '/hgrc.d/a.rc': '[hooks]\n%unset x.1\n'}
    assert run(files)['hooks'] == []


def test_hook_priority_invalid_fails_closed_and_negative_sorts_last():
    r = run({E + '/hgrc': '[hooks]\nx.a = a\npriority.x.a = soon\n'})
    assert gap_codes(r) == ['invalid_hook_priority'] and not r['complete'] and r['hooks'] == []
    r = run({E + '/hgrc': '[hooks]\nx.a = a\nx.b = b\npriority.x.a = -1\n'})
    assert hook_names(r) == ['x.b', 'x.a']


def test_extension_path_host_dependent():
    assert gap_codes(run({E + '/hgrc': '[extensions]\nx = ~/x.py\n'})) == ['path_host_dependent']
    assert gap_codes(run({E + '/hgrc': '[extensions]\nx = !~/x.py\n'})) == []


def test_bad_bytes_and_limits():
    assert gap_codes(run({E + '/hgrc': b'[hooks]\x00\n'})) == ['file_nul']
    assert gap_codes(run({E + '/hgrc': b'[hooks]\nx = \xff\n'})) == ['file_invalid_utf8']
    assert gap_codes(run({E + '/hgrc': '#' * (mc.MAX_TEXT + 1)})) == ['too_large']
    many = {f'{E}/hgrc.d/{i}.rc': '' for i in range(mc.MAX_FILES + 1)}
    assert gap_codes(run(many)) == ['too_large']


def test_rc_directory_entry_is_skipped():
    files = {E + '/hgrc': '[hooks]\nx.a = a\n'}
    r = run(files, DIRS + [E + '/hgrc.d/dir.rc'])
    assert r['complete'] and r['loaded_files'] == [E + '/hgrc']


def test_unicode_line_separators_do_not_split_lines():
    # bytes.splitlines() splits only on \n, \r and \r\n.
    r = run({E + '/hgrc': '[hooks]\nx.a = echo a b\r\nx.b = echo c\r'})
    assert [h['command'] for h in r['hooks']] == ['echo a b', 'echo c']


def test_hgrc_d_captured_as_regular_file_contributes_no_entries():
    # scmposix._rcfiles catches the OSError from listing a non-directory.
    files = {E + '/hgrc': '[hooks]\npre-root.e = echo E\n', E + '/hgrc.d': 'not a directory\n'}
    r = run(files, ['/etc', E, '/usr/etc'])
    assert r['complete'] and r['gaps'] == []
    assert r['rc_files'] == ['/usr/etc/mercurial/hgrc', E + '/hgrc']
    assert hook_names(r) == ['pre-root.e']
    # Undecodable bytes still show a regular file was observed there.
    r = run({E + '/hgrc.d': b'\0'}, ['/etc', E, '/usr/etc'])
    assert r['complete'] and r['rc_files'] == ['/usr/etc/mercurial/hgrc', E + '/hgrc']


def test_prefix_follows_invocation_path_not_symlink_target():
    # /opt/link/bin/hg may be a symlink to /opt/venv/bin/hg; hg reads the
    # prefix of the path it was invoked by (sys.argv[0]).
    link, venv = '/opt/link/etc/mercurial', '/opt/venv/etc/mercurial'
    files = {link + '/hgrc': '[hooks]\ncommit.link = echo L\n',
             venv + '/hgrc': '[hooks]\ncommit.real = echo R\n'}
    dirs = DIRS + ['/opt', '/opt/link', '/opt/link/etc', link, '/opt/venv', '/opt/venv/etc', venv]
    assert hook_names(run(files, dirs, hg='/opt/link/bin/hg')) == ['commit.link']
    assert hook_names(run(files, dirs, hg='/opt/venv/bin/hg')) == ['commit.real']
    # A relative invocation reads relative to the working directory: a gap.
    r = run(files, dirs, hg='bin/hg')
    assert not r['complete'] and gap_codes(r) == ['file_not_observed']


def test_relative_extension_path_depends_on_working_directory():
    # extensions.loadpath opens a relative path against the hg process's cwd,
    # so `evil = evil.py` loads ./evil.py wherever any account runs hg.
    for value in ('evil.py', './evil.py', 'sub/evil', 'hgext/evil.py'):
        r = run({E + '/hgrc': f'[extensions]\nevil = {value}\n'})
        assert not r['complete'] and r['extensions'] == []
        assert r['gaps'] == [{'code': 'extension_path_relative', 'detail': 'extensions.evil',
                              'blocking': True}]
    # Disabled, built-in and duplicate entries never load the path.
    r = run({E + '/hgrc': '[extensions]\nx = !rel.py\nshelve = rel.py\nm = /opt/m.py\nhgext.m = rel.py\n'})
    assert r['complete'] and r['gaps'] == []
    assert [e['load'] for e in r['extensions']] == ['disabled', 'builtin_ignored', 'path', 'already_loaded']


def test_include_through_regular_file_aborts():
    # config.parse swallows only ENOENT; ENOTDIR from a regular-file ancestor
    # becomes "cannot include", which aborts every hg command.
    files = {E + '/hgrc': '%include hgrc.d/x.rc/inner\n[hooks]\nx.a = a\n',
             E + '/hgrc.d/x.rc': '[hooks]\nx.b = b\n'}
    r = run(files)
    assert r['starts'] is False and r['hooks'] == []
    assert r['parse_error'] == {'location': E + '/hgrc:1',
                                'message': f'cannot include {E}/hgrc.d/x.rc/inner (Not a directory)'}
    assert r['complete'] and r['gaps'] == []
