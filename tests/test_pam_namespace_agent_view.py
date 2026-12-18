"""Agent-reported namespace.conf/namespace.d lines evaluate like the full files (#1564 increment 3).

Agents cannot import the controller. They reduce /etc/security/namespace.conf and each non-hidden
namespace.d/*.conf drop-in to the lines app/pam_namespace_init reads (leading isspace skipped, cut at the
first '#', blank lines dropped). The controller validates the report, rebuilds text, takes init-script
states from the recorded modes and runs the contract. These tests compare that path with the contract
run on the original text, over hand-written native cases and a seeded random grammar, check that the
validator rejects reports an agent never produces, and check the fail-closed view states.
"""
import copy
import random
import time

import pytest

from app import pam_namespace_init as pni, persistence, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = persistence.PAM_NAMESPACE_CONF
D = persistence.PAM_NAMESPACE_D
INIT = persistence.PAM_NAMESPACE_INIT
SCOPE = ['/etc/crontab', CONF, D, INIT]
# Ubuntu 24.04 libpam-modules 1.5.3-5ubuntu5.7 /etc/security/namespace.conf, abridged (comments as shipped).
PACKAGED = (
    '# /etc/security/namespace.conf\n'
    '#\n'
    '# See /usr/share/doc/pam-*/txts/README.pam_namespace for more information.\n'
    '#\n'
    '# Uncommenting the following three lines will polyinstantiate\n'
    '# /tmp, /var/tmp and user\'s home directories. /tmp and /var/tmp will\n'
    '#/tmp     /tmp-inst/       \tlevel      root,adm\n'
    '#/var/tmp /var/tmp/tmp-inst/   \tlevel      root,adm\n'
    '#$HOME    $HOME/$USER.inst/    \tlevel\n'
)


def report(text):
    data = text.encode('utf-8', 'surrogateescape') if isinstance(text, str) else text
    result = agent.parse_pam_namespace(data)
    persistence.validate_pam_namespace(result, CONF)
    return result


def row(path, text=None, mode=0o644, kind='regular'):
    out = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1}
    if kind == 'symlink':
        out['target'] = '/elsewhere'
    else:
        out['sha256'] = 'a' * 64
    if text is not None:
        out['pam_namespace'] = report(text)
    return out


def inventory(entries, missing=(), state='collected', gaps=()):
    inv = {'scope': list(SCOPE), 'state': state, 'entries': entries, 'gaps': list(gaps), 'skipped': len(gaps),
           'missing_roots': list(missing)}
    persistence.validate(inv)
    return inv


def full(conf, dropins=None, scripts=None):
    return pni.resolve({'model': None, 'namespace_conf': {'state': 'regular', 'text': conf},
                        'namespace_d': {'state': 'listed', 'entries': {k: {'state': 'regular', 'text': v} for k, v in (dropins or {}).items()}},
                        'scripts': scripts or {}})


def comparable(result):
    keys = ('path', 'line', 'polydir', 'instance_prefix', 'method', 'flags', 'iscript', 'script', 'script_state', 'effect', 'applies_to', 'error', 'fields')
    return {'outcome': result['config_outcome'], 'fatal': result['config_fatal'], 'stops': result['session_stops_at'],
            'commands': [{k: v for k, v in c.items()} for c in result['commands']],
            'directories': [{k: d.get(k) for k in keys} for d in result['directories']],
            'invalid': [{k: d.get(k) for k in ('path', 'line', 'error', 'fields')} for d in result['invalid_lines']]}


def view(conf, dropins=None, modes=None, extra=()):
    entries = [row(CONF, conf)] + [row(D + '/' + n, t if persistence.pam_namespace_reads(D + '/' + n) else None)
                                  for n, t in (dropins or {}).items()]
    for path, mode in (modes or {}).items():
        entries.append(row(path, mode=mode))
    entries += list(extra)
    return si.pam_namespace_view(inventory(entries))


CASES = [
    PACKAGED,
    '/tmp /tmp-inst/ level root,adm\n/var/tmp /var/tmp/tmp-inst/ level root,adm\n$HOME $HOME/$USER.inst/ level\n',
    '  \t/tmp   /tmp-inst/   user:iscript=planted    root\n',
    '/tmp /tmp-inst/ "user:iscript=/opt/my script" ~alice,bob # trailing\n',
    '/tmp "/tmp inst/#not" tmpdir:create=0700,root,root:noinitx\n',
    '/tmp tmpfs tmpfs:mntopts=size=10M\n/a /b/ bogus\n/c\n',
    '/tmp /tmp-inst/ :\n/x/../y /i/ user\n',
    'rel /i/ user\n/tmp /i/ user extra fields here\r\n',
    '/tmp /tmp-\\tinst/ user:iscript=one:iscript=:iscript=two\n',
    '#only a comment\n\n   \n\t# indented comment\n',
    '/tmp /tmp-inst/ user',
    '/' + 'p' * 4200 + ' /i/ user\n',
]


@pytest.mark.parametrize('text', CASES)
def test_reduced_lines_evaluate_like_the_full_file(text):
    scripts = {INIT: 'executable', D + '/planted': 'executable', '/opt/my script': 'not_executable', D + '/two': 'absent'}
    reduced = pni.resolve({'model': None, 'namespace_conf': {'state': 'regular', 'text': si.pam_namespace_text(report(text))},
                           'namespace_d': {'state': 'listed', 'entries': {}}, 'scripts': scripts})
    assert comparable(reduced) == comparable(full(text, scripts=scripts))


def test_seeded_random_grammar_matches_the_full_file():
    rng = random.Random(1564)
    parts = ['/tmp', '/var/tmp', '$HOME', '$USER', '/tmp-inst/', 'tmpfs', 'user', 'level', 'tmpdir', 'context', 'bogus',
             ':', 'user:noinit', 'user:iscript=x', 'tmpfs:iscript=/s', 'root,adm', '~alice', '#', '"', '\\', '\\n',
             '"a b"', '../x', ' ', '\t', '\r', '\v', 'iscript=', '/a//', '#c']
    scripts = {INIT: 'executable', D + '/x': 'not_executable', '/s': 'executable'}
    for _ in range(400):
        lines = [''.join(rng.choice(parts) + rng.choice(['', ' ', '\t']) for _ in range(rng.randint(0, 7)))
                 for _ in range(rng.randint(0, 6))]
        text = '\n'.join(lines) + rng.choice(['', '\n'])
        reduced = pni.resolve({'model': None, 'namespace_conf': {'state': 'regular', 'text': si.pam_namespace_text(report(text))},
                               'namespace_d': {'state': 'listed', 'entries': {}}, 'scripts': scripts})
        assert comparable(reduced) == comparable(full(text, scripts=scripts)), text


def test_agent_keeps_only_evaluated_lines_and_refuses_undecodable_bytes():
    out = report(PACKAGED + '/tmp /tmp-inst/ user # keep only this part\n')
    assert out == {'parsed': True, 'error': None, 'withheld': [], 'truncated': False,
                   'lines': [{'line': 10, 'text': '/tmp /tmp-inst/ user '}]}
    assert report(b'/tmp /i/ user\x00\n')['error'] == 'nul_byte'
    assert report(b'/tmp /\xff/ user\n')['error'] == 'invalid_utf8'
    long = report('/' + 'x' * 9000 + ' /i/ user\n/tmp /i/ user\n')
    assert long['withheld'] == [1] and [i['line'] for i in long['lines']] == [2]
    many = report(''.join(f'/d{n} /i/ user\n' for n in range(1500)))
    assert many['truncated'] and len(many['lines']) == persistence.PAM_NAMESPACE_LINES


def _bad(mutate, path=CONF):
    good = report('/tmp /tmp-inst/ user\n/var/tmp /v/ user\n')
    mutate(good)
    with pytest.raises(ValueError):
        persistence.validate_pam_namespace(good, path)


@pytest.mark.parametrize('mutate', [
    lambda r: r.update(extra=1),
    lambda r: r.update(parsed=1),
    lambda r: r.update(error='nul_byte'),
    lambda r: r.update(parsed=False),
    lambda r: r.update(truncated=True),
    lambda r: r['lines'].reverse(),
    lambda r: r['lines'][0].update(text='# comment'),
    lambda r: r['lines'][0].update(text=' /tmp /i/ user'),
    lambda r: r['lines'][0].update(text=''),
    lambda r: r['lines'][0].update(text='/tmp\n/i/ user'),
    lambda r: r['lines'][0].update(text='x' * 8193),
    lambda r: r['lines'][0].update(line=0),
    lambda r: r['lines'][0].update(line=True),
    lambda r: r['lines'][0].update(note='x'),
    lambda r: r.update(withheld=[1]),
    lambda r: r.update(withheld=[5, 4]),
])
def test_validator_rejects_reports_agents_never_produce(mutate):
    _bad(mutate)


def test_validator_rejects_paths_the_agent_never_reduces():
    for path in (INIT, D + '/.hidden.conf', D + '/notes.txt', D + '/sub/x.conf', '/etc/security/limits.conf'):
        _bad(lambda r: None, path)
    persistence.validate_pam_namespace(report('/tmp /i/ user\n'), D + '/tmp.conf')
    entry = row(INIT)
    entry['pam_namespace'] = report('/tmp /i/ user\n')
    with pytest.raises(ValueError):
        persistence.validate({'scope': SCOPE, 'state': 'collected', 'entries': [entry], 'gaps': [], 'skipped': 0, 'missing_roots': []})


def test_view_shows_scripts_root_runs_with_argv_and_script_state():
    result = view('/tmp /tmp-inst/ level root,adm\n',
                  {'b.conf': '/var/tmp /var/tmp-inst/ user:iscript=planted ~alice\n', 'a.conf': '/srv /srv-inst/ tmpdir:noinit\n',
                   '.hidden.conf': '/h /h/ user:iscript=/never\n'},
                  {INIT: 0o755, D + '/planted': 0o700})
    assert [(c['path'], c['script'], c['argv'][:4]) for c in result['commands']] == [
        (CONF, INIT, [INIT, '/tmp', '/tmp-inst/<selinux_instance>', '<newdir:0|1>']),
        (D + '/b.conf', D + '/planted', [D + '/planted', '/var/tmp', '/var/tmp-inst/<user_or_hash>', '<newdir:0|1>']),
    ]
    assert result['commands'][1]['applies_to'] == {'mode': 'only_listed', 'users': ['alice']}
    assert all(c['runs_as'] == 'root' and c['reachable'] is True for c in result['commands'])
    assert [d['effect'] for d in result['directories']] == ['runs_as_root', 'noinit', 'runs_as_root']
    assert result['config_outcome'] == 'ok' and result['origin'] == 'not_assessed' and result['authorizes_response'] is False
    # The Linux-PAM version that decides the argv form is not verified, so the view is never complete yet.
    assert result['complete'] is False and {g['code'] for g in result['gaps']} == {'version_unverified', 'pam_stack_not_joined'}
    assert '/never' not in repr(result)


def test_non_executable_script_fails_the_session_and_absent_script_runs_nothing():
    result = view('/tmp /i/ user\n/var/tmp /v/ user:iscript=missing\n/srv /s/ user:iscript=/etc/security/namespace.d/ro\n',
                  modes={INIT: 0o644, D + '/ro': 0o644})
    assert [d['effect'] for d in result['directories']] == ['session_fails_here', 'script_absent_nothing_runs', 'session_fails_here']
    assert result['session_stops_at'] == {'path': CONF, 'line': 1} and result['commands'] == []


def test_absent_namespace_init_is_proven_only_by_a_missing_root():
    absent = si.pam_namespace_view(inventory([row(CONF, '/tmp /i/ user\n')], missing=[INIT]))
    assert absent['directories'][0]['effect'] == 'script_absent_nothing_runs'
    unknown = si.pam_namespace_view(inventory([row(CONF, '/tmp /i/ user\n')]))
    assert unknown['directories'][0]['effect'] == 'script_unobserved'
    assert {'code': 'script_unobserved', 'path': INIT, 'blocking': True} in unknown['gaps']


def test_scripts_outside_the_inventory_or_behind_symlinks_stay_unobserved():
    result = view('/a /i/ user:iscript=/usr/local/bin/hook\n/b /i/ user:iscript=../../../bin/sh\n/c /i/ user:iscript=link\n',
                  extra=[row(D + '/link', kind='symlink')])
    assert [d['effect'] for d in result['directories']] == ['script_unobserved'] * 3
    codes = {(g['code'], g.get('path')) for g in result['gaps']}
    assert ('script_symlink_not_followed', D + '/link') in codes and ('script_unobserved', '/usr/local/bin/hook') in codes


def test_missing_namespace_conf_fails_every_session_even_with_drop_ins():
    result = si.pam_namespace_view(inventory([row(D + '/x.conf', '/tmp /i/ user\n'), row(INIT, mode=0o755)], missing=[CONF]))
    assert result['config_outcome'] == 'every_session_fails' and result['config_fatal'] == {'path': CONF, 'reason': 'cannot_open'}
    assert result['commands'][0]['reachable'] is False


def test_invalid_line_outcome_depends_on_the_unjoined_pam_stack():
    result = view('/tmp /i/ bogus\n/var/tmp /v/ user\n', modes={INIT: 0o755})
    assert result['config_outcome'] == 'depends_on_ignore_config_error'
    assert result['invalid_lines'] == [{'path': CONF, 'line': 1, 'error': 'unknown_method', 'fields': ['/tmp', '/i/', 'bogus']}]
    assert result['commands'][0]['reachable'] is None


@pytest.mark.parametrize('conf_row,code', [
    (lambda: row(CONF), 'not_reported_by_agent'),
    (lambda: row(CONF, b'/tmp /i/ user\x00'), 'nul_byte'),
    (lambda: row(CONF, b'\xfe'), 'invalid_utf8'),
    (lambda: row(CONF, kind='symlink'), 'symlink_not_followed'),
    (lambda: row(CONF, '/' + 'x' * 9000 + ' /i/ user\n'), 'lines_withheld'),
    (lambda: row(CONF, ''.join(f'/d{n} /i/ user\n' for n in range(1100))), 'line_limit_reached'),
])
def test_unobserved_configuration_is_a_blocking_gap(conf_row, code):
    result = si.pam_namespace_view(inventory([conf_row(), row(INIT, mode=0o755)]))
    assert any(g['code'] == code and g['blocking'] for g in result['gaps'])
    assert result['complete'] is False


def test_drop_in_listing_needs_complete_coverage():
    entries = [row(CONF, ''), row(D + '/a.conf', '/tmp /i/ user\n'), row(INIT, mode=0o755)]
    unrelated = si.pam_namespace_view(inventory(entries, state='incomplete', gaps=['/etc/crontab: File exceeds 1 MiB inventory limit']))
    assert len(unrelated['commands']) == 1 and not any(g['code'] == 'listing_unobserved' for g in unrelated['gaps'])
    for gap in (D + '/b.conf: OSError', D + ': Persistence root inaccessible or symlinked', 'Inventory: Persistence inventory budget exhausted'):
        result = si.pam_namespace_view(inventory(entries, state='incomplete', gaps=[gap]))
        assert result['commands'] == [] and any(g['code'] == 'listing_unobserved' for g in result['gaps'])
    hidden = inventory(entries, state='incomplete', gaps=['/etc/crontab: x'])
    hidden['skipped'] = 60
    assert any(g['code'] == 'listing_unobserved' for g in si.pam_namespace_view(hidden)['gaps'])
    nested = si.pam_namespace_view(inventory([*entries, row(D + '/dir.conf/inner')]))
    assert any(g['code'] == 'file_not_modelled' and g['path'] == D + '/dir.conf' for g in nested['gaps'])


def test_agent_walk_attaches_lines_and_never_runs_scripts(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    security = tmp_path / 'security'
    (security / 'namespace.d').mkdir(parents=True)
    (security / 'namespace.conf').write_text(PACKAGED + '/tmp /tmp-inst/ level root,adm\n')
    (security / 'namespace.d' / 'tmp.conf').write_text('/var/tmp /var/tmp-inst/ user:iscript=planted root\n')
    (security / 'namespace.d' / 'planted').write_text(f'#!/bin/sh\ntouch {marker}\n')
    (security / 'namespace.d' / 'planted').chmod(0o755)
    (security / 'namespace.init').write_text(f'#!/bin/sh\ntouch {marker}\n')
    (security / 'namespace.init').chmod(0o755)
    files = (str(security / 'namespace.conf'), str(security / 'namespace.init'))
    roots = (str(security / 'namespace.d'),)
    for name, value in (('PERSISTENCE_ROOTS', roots), ('PERSISTENCE_FILES', files), ('NESTED_PERSISTENCE_FILES', files),
                        ('NESTED_PERSISTENCE_ROOTS', roots), ('PAM_NAMESPACE_CONF', files[0]), ('PAM_NAMESPACE_D', roots[0])):
        monkeypatch.setattr(agent, name, value)
    # The agent also recognizes the absolute /etc/security/namespace.init path.
    original = agent.pam_evidence_path
    monkeypatch.setattr(agent, 'pam_evidence_path', lambda path: path == files[1] or original(path))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and result['state'] == 'collected'
    rows = {r['path']: r for r in result['entries']}
    assert rows[files[0]]['pam_namespace']['lines'] == [{'line': 10, 'text': '/tmp /tmp-inst/ level root,adm'}]
    assert 'pam_namespace' in rows[roots[0] + '/tmp.conf'] and 'pam_namespace' not in rows[roots[0] + '/planted']
    assert 'pam_namespace' not in rows[files[1]] and '#!/bin/sh' not in repr(result)
    # Mapped to the real paths, the controller accepts the receipt and evaluates it.
    real = copy.deepcopy(result)
    real['scope'] = list(SCOPE)
    real['missing_roots'] = ['/etc/crontab']
    for entry in real['entries']:
        entry['path'] = entry['path'].replace(str(security), '/etc/security')
    # Package receipts must refer to the same remapped files as the inventory.
    packages = real.get('pam_stack', {}).get('packages')
    if packages:
        for item in packages['files']:
            item['path'] = item['path'].replace(str(security), '/etc/security')
    persistence.validate(real)
    view_result = si.pam_namespace_view(real)
    assert [c['script'] for c in view_result['commands']] == [INIT, D + '/planted']


def test_startup_page_attaches_one_evaluation_and_catalog_counts(admin):
    inv = inventory([row(CONF, '/tmp /i/ user\n'), row(D + '/a.conf', '/v /i/ user:iscript=hook\n'), row(D + '/hook', mode=0o755),
                     row(INIT, mode=0o755)], missing=['/etc/crontab'])
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    data = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in data['items']}
    assert [p for p, r in rows.items() if 'pam_namespace' in r] == [CONF]
    assert [c['script'] for c in rows[CONF]['pam_namespace']['commands']] == [INIT, D + '/hook']
    assert rows[CONF]['pam_namespace_state'] == 'parsed' and rows[D + '/a.conf']['pam_namespace_lines'] == 1
    assert 'pam_namespace_state' not in rows[D + '/hook'] and 'pam_namespace_state' not in rows[INIT]
    labels = {c['id']: c['label'] for c in data['catalog']}
    assert labels['pam_namespace'].endswith('· 1 parsed file') and labels['pam_namespace_d'].endswith('· 1 parsed file')
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': 'iscript=hook'}).json()['items']
    assert [r['path'] for r in found] == [D + '/a.conf']


def _limit_gap(result, code, path=None):
    return any(g['code'] == code and g['blocking'] and (path is None or g.get('path') == path) for g in result['gaps'])


@pytest.mark.parametrize('where', ['conf', 'dropin'])
def test_exactly_one_mebibyte_file_is_a_blocking_gap_not_a_page_failure(where):
    # 1,048,575 newlines then one non-empty last line: the agent and validator accept it, and the
    # rebuilt text (which always ends in a newline) is one character over pam_namespace_init.MAX_TEXT.
    data = b'\n' * (1024 * 1024 - 1) + b'x'
    assert len(si.pam_namespace_text(report(data))) == pni.MAX_TEXT + 1
    conf, dropins = (data, None) if where == 'conf' else ('', {'big.conf': data})
    result = view(conf, dropins, {INIT: 0o755})
    path = CONF if where == 'conf' else D + '/big.conf'
    assert _limit_gap(result, 'text_limit_reached', path) and result['complete'] is False
    assert result['authorizes_response'] is False
    # A file one character under the limit is still evaluated.
    small = view(b'\n' * (1024 * 1024 - 2) + b'x', None, {INIT: 0o755})
    assert not _limit_gap(small, 'text_limit_reached')


def test_contract_refusal_gives_a_fixed_incomplete_view_on_the_page(monkeypatch):
    def refuse(observation):
        raise pni.Invalid('refused')
    monkeypatch.setattr(pni, 'resolve', refuse)
    result = si.pam_namespace_page_view(inventory([row(CONF, ''), row(INIT, mode=0o755)]))
    assert result['complete'] is False and result['authorizes_response'] is False and result['commands'] == []
    assert [g['code'] for g in result['gaps']] == ['evaluation_refused']


def test_startup_page_still_loads_for_a_one_mebibyte_namespace_conf(admin):
    inv = inventory([row(CONF, b'\n' * (1024 * 1024 - 1) + b'x'), row(INIT, mode=0o755)], missing=['/etc/crontab'])
    with Session() as s:
        s.add(Host(id='big', name='big', address='192.0.2.2', fingerprint='test'))
        s.add(Inspection(id='big-new', host_id='big', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    response = admin.get('/api/hosts/big/security/startup-inventory')
    assert response.status_code == 200
    tab = {r['path']: r for r in response.json()['items']}[CONF]['pam_namespace']
    assert tab['complete'] is False and tab['commands'] == []
    assert any(g['code'] == 'text_limit_reached' and g['path'] == CONF for g in tab['gaps'])
