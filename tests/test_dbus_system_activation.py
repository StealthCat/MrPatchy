"""Tests for the pure D-Bus system-bus activation contract (roadmap F slice).

Expected argv values were captured from dbus-daemon 1.14.10 on Ubuntu 24.04,
and helper outcomes from the setuid ``dbus-daemon-launch-helper``.
"""

import pytest

from app import dbus_system_activation as m

LOCAL, USR, LIB = m.DEFAULT_SERVICE_DIRS


def svc(name, exec_line='/usr/libexec/d', user='root', extra=''):
    body = f'[D-BUS Service]\nName={name}\nExec={exec_line}\n'
    if user is not None:
        body += f'User={user}\n'
    return (body + extra).encode()


def run(layout, **kw):
    files, dirs = {}, {d: [] for d in m.DEFAULT_SERVICE_DIRS}
    for path, data in layout.items():
        d, _, n = path.rpartition('/')
        dirs.setdefault(d, []).append(n)
        files[path] = data
    return m.assess(files, dirs, **kw)


def by_name(result):
    return {s['name']: s for s in result['services']}


@pytest.mark.parametrize('line,argv', [
    ("p one 'a b'", ['p', 'one', 'a b']),
    ('p trailing ', ['p', 'trailing', '']),
    ('p x#y z', ['p', 'x']),
    ('p a\nb c#d\ne f', ['p', 'a', 'b', 'ce', 'f']),
    ('p "c\\"d" e\\ f "x\\$y" "m\\qn" g"h i"j \'k\\l\'',
     ['p', 'c"d', 'e f', 'x$y', 'm\\qn', 'gh ij', 'k\\l']),
])
def test_argv_matches_native_daemon(line, argv):
    assert m.parse_argv(line) == argv


@pytest.mark.parametrize('line', ['p "unclosed', "p 'x", 'p tail\\'])
def test_argv_refusals(line):
    with pytest.raises(m.ArgvError):
        m.parse_argv(line)


def test_desktop_file_rules():
    secs = m.load(b'# c\n\n[Other]\nName=x\n[D-BUS Service]\nName=a\nExec = p \\s\\tq\nExec=second\n'
                  b'Name[de]=ignored\n[D-BUS Service]\nUser=late\n')
    assert m.get(secs, 'Name') == 'a'
    assert m.get(secs, 'Exec') == 'p  \tq'
    assert m.get(secs, 'User') is None  # only the first matching section is searched
    assert m.load(b'[D-BUS Service]\r\nName=a  \rExec=p\r\n')[0][1] == [('Name', 'a  '), ('Exec', 'p')]
    # A whitespace-only line may end in CRLF; is_blank_line treats CR as blank.
    assert m.get(m.load(b'[D-BUS Service]\n \t\r\nName=a\n'), 'Name') == 'a'


@pytest.mark.parametrize('data,code', [
    (b' [D-BUS Service]\n', 'key_before_section'),
    (b'[D-BUS Service]\n Name=a\n', 'empty_key'),
    (b'[D-BUS Service]\nExec=p \\"x\n', 'invalid_escape'),
    (b'[D-BUS Service]\nExec=p\\\n', 'escape_at_end'),
    (b'[D-BUS Service]\nNa_me=a\n', 'invalid_key'),
    (b'[D-BUS Service]\nName\n', 'no_equals'),
    (b'[D-BUS]Service]\n', 'invalid_section_name'),
    (b'[]\n', 'invalid_section_header'),
    (b'[D-BUS Service]\nName=\xff\n', 'invalid_utf8'),
    (b'[D-BUS Service]\nName=a\x00\n', 'invalid_utf8'),
    (b'[D-BUS Service]\n#' + b'x' * m.MAX_FILE_BYTES, 'too_large'),
])
def test_load_refusals(data, code):
    with pytest.raises(m.LoadError) as exc:
        m.load(data)
    assert str(exc.value) == code


def test_helper_runs_exec_as_user_without_systemd_unit():
    r = run({f'{USR}/com.ubuntu.SoftwareProperties.service':
             svc('com.ubuntu.SoftwareProperties', '/usr/lib/software-properties/software-properties-dbus')})
    s = by_name(r)['com.ubuntu.SoftwareProperties']
    assert r['complete'] and s['route'] == 'launch_helper' and s['runs'] is True
    assert s['run_as'] == 'root' and s['argv'] == ['/usr/lib/software-properties/software-properties-dbus']
    assert s['helper_argv'] == [m.HELPER, 'com.ubuntu.SoftwareProperties']
    assert r['origin'] == 'not_assessed' and r['verdict'] is None


def test_systemd_service_hands_off_and_systemd1_waits():
    r = run({f'{USR}/org.freedesktop.PackageKit.service':
             svc('org.freedesktop.PackageKit', extra='SystemdService=packagekit.service\n'),
             f'{USR}/org.freedesktop.systemd1.service': svc('org.freedesktop.systemd1', '/bin/false')})
    s = by_name(r)
    assert s['org.freedesktop.PackageKit']['route'] == 'systemd_unit'
    assert s['org.freedesktop.PackageKit']['unit'] == 'packagekit.service'
    assert s['org.freedesktop.systemd1']['route'] == 'waits_for_systemd'
    off = by_name(run({f'{USR}/org.freedesktop.PackageKit.service':
                       svc('org.freedesktop.PackageKit', extra='SystemdService=packagekit.service\n')},
                      systemd_activation=False))
    assert off['org.freedesktop.PackageKit']['route'] == 'launch_helper'


def test_local_directory_shadows_usr_share_for_daemon_and_helper():
    r = run({f'{LOCAL}/a.b.service': svc('a.b', '/opt/planted'),
             f'{USR}/a.b.service': svc('a.b', '/usr/libexec/real')})
    s = by_name(r)['a.b']
    assert s['argv'] == ['/opt/planted'] and s['daemon_entry']['path'] == f'{LOCAL}/a.b.service'
    assert [x['reason'] for x in r['skipped_files']] == ['name_already_loaded']


def test_helper_skips_unloadable_file_and_uses_next_directory():
    # Native: a local file with an invalid escape fell through to /usr/share.
    r = run({f'{LOCAL}/mp.broken.service': svc('mp.broken', '/p broken\\q'),
             f'{USR}/mp.broken.service': svc('mp.broken', '/p fallback')})
    s = by_name(r)['mp.broken']
    assert s['argv'] == ['/p', 'fallback'] and s['helper_file'] == f'{USR}/mp.broken.service'
    assert s['helper_tried'][0]['state'] == 'error'


def test_helper_refusals():
    r = run({f'{USR}/mp.nouser.service': svc('mp.nouser', user=None),
             f'{USR}/odd.service': svc('mp.other'),
             f'{LOCAL}/mp.x.service': svc('mp.y'),
             f'{USR}/mp.x.service': svc('mp.x'),
             f'{USR}/mp.q.service': svc('mp.q', '/p "open')})
    s = by_name(r)
    assert s['mp.nouser']['reason'] == 'no_user_in_daemon_entry'
    assert s['mp.other']['reason'] == 'helper_file_not_found'
    assert s['mp.other']['daemon_entry']['canonical_file_name'] is False
    # The daemon loads mp.x from /usr/share, but the helper finds the local file first.
    assert s['mp.x']['reason'] == 'helper_name_mismatch' and s['mp.x']['helper_name'] == 'mp.y'
    assert s['mp.q']['reason'] == 'exec_not_parsable'


def test_helper_reads_its_own_file_not_the_daemon_entry():
    r = run({f'{LOCAL}/zz.service': svc('mp.n', '/p daemon'),
             f'{USR}/mp.n.service': svc('mp.n', '/p helper', user='nobody')})
    s = by_name(r)['mp.n']
    assert s['daemon_entry']['exec'] == '/p daemon'
    assert s['argv'] == ['/p', 'helper'] and s['run_as'] == 'nobody' and s['differs_from_daemon_entry']


def test_gaps_block_completion_and_skip_non_service_names():
    files = {f'{USR}/a.service': svc('a')}
    r = m.assess(files, {LOCAL: None, USR: ['a.service', 'b.service', 'README'], LIB: []})
    assert not r['complete'] and r['status'] == 'incomplete'
    assert {g['code'] for g in r['gaps']} == {'unobserved_directory', 'unobserved_file'}
    assert by_name(r)['a']['runs'] is None and by_name(r)['a']['reason'] == 'helper_file_unobserved'
    r2 = m.assess(files, {LOCAL: [], USR: ['a.service', 'b.service'], LIB: []}, absent=[f'{USR}/b.service'])
    assert r2['complete'] and by_name(r2)['a']['runs'] is True


def test_fingerprint_is_deterministic_and_dirs_deduplicated():
    layout = {f'{USR}/a.service': svc('a')}
    a = run(layout, service_dirs=[LOCAL, USR, USR, LIB])
    assert a['service_dirs'] == [LOCAL, USR, LIB]
    assert a['fingerprint'] == run(layout)['fingerprint']


def _reference_lines(text):
    """The original per-line ``find`` splitter, kept as a semantics oracle."""
    pos, n = 0, len(text)
    while pos < n:
        ends = [i for i in (text.find('\r', pos), text.find('\n', pos)) if i >= 0]
        if not ends:
            yield pos, n, n
            return
        end = min(ends)
        step = 2 if text.startswith('\r\n', end) else 1
        yield pos, end, end + step
        pos = end + step


def _reference_is_blank(text, pos):
    """Direct port of ``is_blank_line``: scan to the next LF, not CR."""
    while pos < len(text) and text[pos] != '\n':
        if text[pos] not in ' \t\r\f':
            return False
        pos += 1
    return True


def test_line_split_and_blank_scan_match_reference_semantics():
    import random
    rng = random.Random(1876)
    alphabet = ['\r', '\n', '\r\n', ' ', '\t', '\f', 'a', '#', '[', ']', '=']
    for _ in range(2000):
        text = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0, 40)))
        lines = list(m._lines(text))
        assert lines == list(_reference_lines(text))
        scan = m._BlankScanner(text)
        for start, _end, _next in lines:
            assert scan(start) == _reference_is_blank(text, start) == m._is_blank(text, start)


def test_cr_only_blank_lines_are_scanned_in_linear_time(monkeypatch):
    # A CR-only file has a single LF-scoped span, so is_blank_line from every
    # line start used to rescan the rest of the file (quadratic). Count the
    # characters the blank scanner examines instead of timing it.
    scanned = []
    real = m._NOT_BLANK

    class Counting:
        def search(self, text, pos):
            found = real.search(text, pos)
            scanned.append((found.start() if found else len(text)) - pos)
            return found

    monkeypatch.setattr(m, '_NOT_BLANK', Counting())
    body = ' \r' * (m.MAX_FILE_BYTES // 2 - 64)
    data = ('[D-BUS Service]\nName=a\nExec=p\nUser=root\n' + body).encode()
    secs = m.load(data)
    assert m.get(secs, 'User') == 'root'
    assert sum(scanned) <= len(data)
    assert len(scanned) <= 4
