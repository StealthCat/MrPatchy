"""Agent-reported /etc/dkms lines evaluate like the full files (#1524 increment 3).

Agents cannot import the controller. They reduce /etc/dkms/framework.conf, each non-hidden
framework.conf.d/*.conf drop-in and each top-level /etc/dkms/*.conf override to the lines
app/dkms_hooks.parse_assignments reads (lines that are empty or '#' comments after leading spaces and
tabs dropped; credential-like or over-long lines withheld by number). The controller validates the
report, rebuilds text and runs the contract. These tests compare that path with the contract run on the
original text, over hand-written native cases and a seeded random grammar, check that the validator
rejects reports an agent never produces, and check the fail-closed view states.
"""
import copy
import random
import time

import pytest

from app import dkms_hooks, persistence, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

ROOT = persistence.DKMS_DIR
FRAMEWORK = persistence.DKMS_FRAMEWORK
D = persistence.DKMS_FRAMEWORK_D
SCOPE = ['/etc/crontab', ROOT]
# Ubuntu 24.04 dkms 3.0.11-1ubuntu13 /etc/dkms/framework.conf, abridged (comments and layout as shipped).
PACKAGED = (
    '## This configuration file modifies the behavior of\n'
    '## DKMS (Dynamic Kernel Module Support) and is sourced\n'
    '## in by DKMS every time it is run.\n'
    '\n'
    '## Source Tree Location (default: /usr/src)\n'
    '# source_tree="/usr/src"\n'
    '\n'
    '## DKMS Tree Location (default: /var/lib/dkms)\n'
    '# dkms_tree="/var/lib/dkms"\n'
    '\n'
    '## Location of the sign-file kernel binary (default: depends on distribution)\n'
    '# sign_file="/lib/modules/${kernelver}/build/scripts/sign-file"\n'
    '\n'
    '## Script to sign modules during build, script is called with kernel version\n'
    '## and module name\n'
    '# sign_tool="/etc/dkms/sign_helper.sh"\n'
)


def report(text, path=FRAMEWORK):
    data = text.encode('utf-8', 'surrogateescape') if isinstance(text, str) else text
    result = agent.parse_dkms_conf(data)
    persistence.validate_dkms(result, path)
    return result


def row(path, text=None, mode=0o644, kind='regular'):
    out = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1}
    if kind == 'symlink':
        out['target'] = '/elsewhere'
    else:
        out['sha256'] = 'a' * 64
    if text is not None:
        out['dkms'] = report(text, path)
    return out


def inventory(entries, missing=(), state='collected', gaps=()):
    inv = {'scope': list(SCOPE), 'state': state, 'entries': entries, 'gaps': list(gaps), 'skipped': len(gaps),
           'missing_roots': list(missing)}
    persistence.validate(inv)
    return inv


def direct(framework, dropins=None):
    """The contract on the original text, with the drop-in listing as observed."""
    paths = {FRAMEWORK: {'state': 'file', 'text': framework} if framework is not None else {'state': 'absent'},
             D: {'state': 'directory', 'entries': {n: {'state': 'file', 'text': t} for n, t in (dropins or {}).items()}}}
    return dkms_hooks.assess(paths=paths)


def via_agent(framework, dropins=None):
    entries = [] if framework is None else [row(FRAMEWORK, framework)]
    entries += [row(f'{D}/{n}', t) for n, t in (dropins or {}).items()]
    return si.dkms_view(inventory(entries))


def comparable(result):
    return {'dkms_tree': result['framework']['dkms_tree'], 'sign_file': result['framework']['sign_file'],
            'files': [(f['path'], f['only_literal_assignments'], f['kept_assignments'],
                       [(u['line'], u.get('text')) for u in f['unparsed_lines']]) for f in result['framework']['sourced_files']],
            'gaps': sorted(g['code'] for g in result['gaps'] if g['code'] != 'module_dkms_conf_not_collected')}


CASES = [
    PACKAGED,
    'dkms_tree="/srv/dkms"\n',
    "  dkms_tree='/opt/d k'\n",
    'dkms_tree=/srv/a\ndkms_tree=/srv/b # later wins\n',
    'sign_file="/usr/bin/kmodsign"\nmok_signing_key=/var/lib/shim-signed/mok/MOK.priv\n',
    'dkms_tree=$(id >/tmp/x)\n',
    "dkms_tree='$(id)'\n",
    'source /etc/dkms/other\n',
    'dkms_tree=/srv/a \\\n',
    '\t# indented comment\n\n\t\ndkms_tree=relative\n',
    'dkms_tree="/srv/*"\n',
    'no_newline_at_end=/x',
]


@pytest.mark.parametrize('text', CASES)
def test_reduced_lines_evaluate_like_the_full_file(text):
    assert comparable(via_agent(text)) == comparable(direct(text))
    assert comparable(via_agent('', {'10-a.conf': text})) == comparable(direct('', {'10-a.conf': text}))


def test_seeded_random_grammar_matches_the_full_file():
    rng = random.Random(1524)
    pieces = ['dkms_tree=/srv/x', "dkms_tree='/a b'", 'dkms_tree="$HOME"', 'sign_file=/s', '# c', '   # c', '', '\t',
              'echo hi', 'x[2]=y', 'POST_BUILD=a.sh', 'dkms_tree=/a \\', 'tmp_location=/t', "verbose='1' # c", 'a=b c',
              'DKMS_DIRECTIVE=x', 'source_tree="/usr/src"', '  dkms_tree=/indented', 'dkms_tree=`id`']
    for _ in range(300):
        text = '\n'.join(rng.choice(pieces) for _ in range(rng.randint(0, 12))) + rng.choice(['', '\n'])
        drop = {'a.conf': '\n'.join(rng.choice(pieces) for _ in range(rng.randint(0, 4)))}
        assert comparable(via_agent(text, drop)) == comparable(direct(text, drop)), text


def test_agent_keeps_only_evaluated_lines_and_withholds_credentials():
    result = report('# comment\n\n  \t\ndkms_tree=/srv\n  # c2\nPOST_INSTALL="hook.sh --password=hunter2"\n' + 'x=' + 'y' * 5000 + '\n')
    assert result == {'parsed': True, 'error': None, 'lines': [{'line': 4, 'text': 'dkms_tree=/srv'}],
                      'withheld': [6, 7], 'truncated': False}
    assert 'hunter2' not in repr(result)
    assert agent.parse_dkms_conf(b'a=\x00') == {'parsed': False, 'error': 'nul_byte', 'lines': [], 'withheld': [], 'truncated': False}
    assert agent.parse_dkms_conf(b'a=\xff')['error'] == 'invalid_utf8'
    many = report('\n'.join(f'v{i}=1' for i in range(1100)))
    assert many['truncated'] and len(many['lines']) == persistence.DKMS_LINES


MARK = 'INERTMARK1771'
SIGNING_SECRET_LINES = [
    f'KBUILD_SIGN_PIN={MARK}',
    f'export KBUILD_SIGN_PIN="{MARK}"',
    f'SIGN_PIN="{MARK}"',
    f'mok_key_pin={MARK}',
    f'kbuild_sign_pin2={MARK}',
    f'sign_tool="/usr/bin/kmodsign --pin {MARK}"',
    f'mok_signing_key="pkcs11:token=mok;pin-value={MARK}"',
    f'SIGN_PINCODE={MARK}',
]


@pytest.mark.parametrize('line', SIGNING_SECRET_LINES)
def test_module_signing_pin_lines_are_withheld_and_rejected(line):
    # Coordinator review of 3901cd2: these lines were sent verbatim, marker included.
    result = report(f'dkms_tree=/srv\n{line}\nMAKE="make -j4"\n')
    assert result['withheld'] == [2]
    assert [item['line'] for item in result['lines']] == [1, 3]
    assert MARK not in repr(result)
    forged = copy.deepcopy(result)
    forged['lines'].insert(1, {'line': 2, 'text': line})
    forged['withheld'] = []
    with pytest.raises(ValueError):
        persistence.validate_dkms(forged, FRAMEWORK)
    view = via_agent(f'{line}\n')
    assert MARK not in repr(view) and view['complete'] is False


def test_pin_rule_keeps_names_that_only_contain_the_letters():
    kept = 'spinner=1\nPINGHOST=x\nMAKE="make -C /lib/modules/x/build pinctrl"\nopinion=y\n'
    assert report(kept)['withheld'] == []


def test_withheld_line_leaves_its_file_not_understood_without_disclosing_it():
    result = via_agent('dkms_tree=/srv/d\nsign_tool="x --token=abc"\n')
    framework = result['framework']
    assert framework['dkms_tree'] is None
    assert framework['sourced_files'][0]['only_literal_assignments'] is False
    assert framework['sourced_files'][0]['unparsed_lines'] == [{'line': 2, 'withheld': True}]
    assert any(g['code'] == 'lines_withheld' and g['blocking'] for g in result['gaps'])
    assert 'abc' not in repr(result) and result['complete'] is False


def _mutations():
    yield lambda r: r.update(extra=1)
    yield lambda r: r.update(parsed='yes')
    yield lambda r: r['lines'].append({'line': 1, 'text': 'dup=1'})
    yield lambda r: r['lines'][0].update(text='# comment')
    yield lambda r: r['lines'][0].update(text='   ')
    yield lambda r: r['lines'][0].update(text='a=\n1')
    yield lambda r: r['lines'][0].update(text='a' * 5000)
    yield lambda r: r['lines'][0].update(line=0)
    yield lambda r: r['withheld'].append(1)
    yield lambda r: r.update(withheld=[3, 3])
    yield lambda r: r.update(truncated=True)
    yield lambda r: r.update(error='nul_byte')
    yield lambda r: r.update(parsed=False)


@pytest.mark.parametrize('mutate', list(_mutations()))
def test_validator_rejects_reports_agents_never_produce(mutate):
    candidate = copy.deepcopy(report('a=1\nb=2\n' + 'x=' + 'y' * 5000 + '\n'))
    mutate(candidate)
    with pytest.raises(ValueError):
        persistence.validate_dkms(candidate, FRAMEWORK)


def test_validator_rejects_paths_the_agent_never_reduces():
    good = report('a=1\n')
    for path in ('/etc/dkms/sign_helper.sh', '/etc/dkms/framework.conf.d/.hidden.conf', '/etc/dkms/sub/x.conf',
                 '/etc/dkms/framework.conf.d/a.txt', '/etc/dkmsx.conf', '/usr/src/zfs-2.2/sub/dkms.conf',
                 '/usr/src/dkms.conf', '/usr/src/.zfs-2.2/dkms.conf', '/usr/src/zfs-2.2/Makefile',
                 '/var/lib/dkms/zfs/2.2/source/dkms.conf'):
        with pytest.raises(ValueError):
            persistence.validate_dkms(good, path)
    for path in (FRAMEWORK, D + '/a.conf', ROOT + '/zfs.conf', ROOT + '/zfs-2.2.2-6.8.0-1-generic.conf', ROOT + '/.x.conf',
                 '/usr/src/zfs-2.2.2/dkms.conf'):
        persistence.validate_dkms(good, path)
    entry = row(FRAMEWORK, 'a=1\n')
    entry.update(kind='symlink', target='/x')
    del entry['sha256']
    with pytest.raises(ValueError):
        persistence.validate({'scope': SCOPE, 'state': 'collected', 'entries': [entry], 'gaps': [], 'skipped': 0, 'missing_roots': []})


def test_override_hooks_and_make_commands_are_listed_with_reparse_and_last_wins():
    override = ('# vendor override\n'
                'PRE_BUILD="prep.sh --fast"\n'
                'POST_INSTALL=post.sh\n'
                "POST_INSTALL='$(touch /tmp/pwned)'\n"
                "MAKE[0]='make -j4 KERNELRELEASE=$kernelver'\n"
                'CLEAN="make clean"\n'
                'PACKAGE_NAME=zfs\n')
    result = si.dkms_view(inventory([row(FRAMEWORK, 'dkms_tree=/srv/dkms\n'), row(ROOT + '/zfs.conf', override)]))
    assert result['framework']['dkms_tree'] == '/srv/dkms' and result['framework']['dkms_tree_default'] is False
    [item] = result['overrides']
    assert item['name'] == 'zfs' and item['only_literal_assignments'] is True and item['kept_assignments'] == 6
    hooks = {(a['name'], a['line']): a for a in item['assignments']}
    pre = hooks[('PRE_BUILD', 2)]
    assert pre['program'] == '/srv/dkms/<module>/<version>/build/prep.sh' and pre['arguments'] == ['--fast']
    assert pre['runs_as'] == 'root' and pre['shell'] is False and pre['effective'] is True
    assert hooks[('POST_INSTALL', 3)]['effective'] is False and hooks[('POST_INSTALL', 3)]['directory_kind'] == 'source'
    sub = hooks[('POST_INSTALL', 4)]
    assert sub['state'] == 'unknown' and sub['reason'] == 'reinterpreted_value' and sub['executes_when_sourced'] is True
    assert 'program' not in sub and sub['effective'] is True
    make = hooks[('MAKE', 5)]
    assert make['state'] == 'unknown' and make['eval_as'] == 'root' and make['shell'] is True
    assert hooks[('CLEAN', 6)] == {'name': 'CLEAN', 'index': 0, 'line': 6, 'effective': True, 'state': 'known',
                                   'value': 'make clean', 'eval_as': 'root', 'shell': True}
    assert not any(a['name'] == 'PACKAGE_NAME' for a in item['assignments'])
    assert result['complete'] is False and result['authorizes_response'] is False and result['origin'] == 'not_assessed'
    assert any(g['code'] == 'module_dkms_conf_not_collected' and g['blocking'] for g in result['gaps'])


def test_override_with_shell_code_is_not_understood_and_unknown_tree_is_shown():
    result = si.dkms_view(inventory([row(FRAMEWORK, 'dkms_tree=$(cat /x)\n'),
                                     row(ROOT + '/nvidia-550.conf', 'POST_BUILD=fix.sh\nrm -rf /tmp/x\n')]))
    assert result['framework']['dkms_tree'] is None
    [item] = result['overrides']
    assert item['only_literal_assignments'] is False and item['unparsed_lines'] == [{'line': 2, 'text': 'rm -rf /tmp/x'}]
    hook = item['assignments'][0]
    assert hook['state'] == 'unknown' and hook['reason'] == 'conf_not_understood' and hook['literal_value'] == 'fix.sh'
    assert 'program' not in hook
    tree = si.dkms_view(inventory([row(FRAMEWORK, 'dkms_tree=$(cat /x)\n'), row(ROOT + '/a.conf', 'POST_BUILD=fix.sh\n')]))
    assert tree['overrides'][0]['assignments'][0]['program'] == '<dkms_tree>/<module>/<version>/build/fix.sh'


def test_framework_drop_ins_follow_byte_order_and_directory_named_conf_is_other():
    entries = [row(FRAMEWORK, ''), row(D + '/b.conf', 'dkms_tree=/b\n'), row(D + '/a.conf', 'dkms_tree=/a\n'),
               row(D + '/notes.txt'), row(D + '/dir.conf/inner', None)]
    result = si.dkms_view(inventory(entries))
    assert [f['path'] for f in result['framework']['sourced_files']] == [FRAMEWORK, D + '/a.conf', D + '/b.conf']
    assert result['framework']['dkms_tree'] == '/b'
    codes = {g['code'] for g in result['gaps']}
    assert {'path_other_type', 'order_locale_dependent'} <= codes


@pytest.mark.parametrize('entry,code', [
    (row(FRAMEWORK), 'not_reported_by_agent'),
    (row(FRAMEWORK, kind='symlink'), 'symlink_not_followed'),
    (dict(row(FRAMEWORK), dkms={'parsed': False, 'error': 'invalid_utf8', 'lines': [], 'withheld': [], 'truncated': False}), 'invalid_utf8'),
])
def test_unobserved_framework_is_a_blocking_gap(entry, code):
    result = si.dkms_view(inventory([entry]))
    assert any(g['code'] == code and g['blocking'] for g in result['gaps'])
    assert any(g['code'] == 'path_unreadable' and g['blocking'] for g in result['gaps'])
    assert result['framework']['dkms_tree'] == dkms_hooks.DEFAULT_DKMS_TREE  # nothing read, so the default stands
    assert result['complete'] is False


def test_unreadable_framework_with_unknown_default_does_not_claim_a_tree():
    # A truncated framework file is unreadable to the contract; it does not override dkms_tree.
    big = '\n'.join(f'v{i}=1' for i in range(1100)) + '\ndkms_tree=/later\n'
    result = si.dkms_view(inventory([row(FRAMEWORK, big)]))
    assert any(g['code'] == 'line_limit_reached' for g in result['gaps'])
    assert result['framework']['sourced_files'] == []


def test_drop_in_listing_needs_complete_coverage():
    incomplete = si.dkms_view(inventory([row(FRAMEWORK, '')], state='incomplete', gaps=[D + ': PermissionError']))
    assert any(g['code'] == 'path_not_observed' and g.get('path') == D for g in incomplete['gaps'])
    absent = si.dkms_view(inventory([], missing=[ROOT]))
    assert not any(g['code'] == 'path_not_observed' for g in absent['gaps'])
    assert absent['framework']['sourced_files'] == [] and absent['overrides'] == []


def test_non_conf_files_are_listed_as_not_sourced():
    result = si.dkms_view(inventory([row(FRAMEWORK, ''), row(ROOT + '/sign_helper.sh', mode=0o755),
                                     row(ROOT + '/template-dkms-mkdeb/control')]))
    assert result['not_sourced'] == [{'path': ROOT + '/sign_helper.sh', 'kind': 'regular'}]


def test_oversized_override_is_a_blocking_gap():
    text = '\n'.join('PACKAGE_NAME=' + 'z' * 4000 for _ in range(70))
    result = si.dkms_view(inventory([row(FRAMEWORK, ''), row(ROOT + '/big.conf', text)]))
    assert result['overrides'][0]['state'] == 'unreadable'
    assert any(g['code'] == 'too_large' and g['path'] == ROOT + '/big.conf' and g['blocking'] for g in result['gaps'])


def test_agent_walk_attaches_lines_and_never_sources_files(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'dkms'
    (root / 'framework.conf.d').mkdir(parents=True)
    (root / 'framework.conf').write_text(PACKAGED + f'sign_tool="/bin/sh -c \'touch {marker}\'"\n')
    (root / 'framework.conf.d' / 'a.conf').write_text('dkms_tree=/srv\n')
    (root / 'framework.conf.d' / '.hidden.conf').write_text('dkms_tree=/hidden\n')
    (root / 'zfs.conf').write_text(f'POST_INSTALL="$(touch {marker})"\nMOK_SIGNING_KEY=/root/x\n')
    (root / 'sign_helper.sh').write_text('#!/bin/sh\ntouch /tmp/x\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_DIR', str(root))
    monkeypatch.setattr(agent, 'DKMS_FRAMEWORK', str(root / 'framework.conf'))
    monkeypatch.setattr(agent, 'DKMS_FRAMEWORK_D', str(root / 'framework.conf.d'))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path'][len(str(root)):]: r for r in result['entries']}
    assert not marker.exists()
    assert {p for p, r in rows.items() if 'dkms' in r} == {'/framework.conf', '/framework.conf.d/a.conf', '/zfs.conf'}
    assert [line['text'] for line in rows['/framework.conf']['dkms']['lines']] == [f'sign_tool="/bin/sh -c \'touch {marker}\'"']
    assert rows['/zfs.conf']['dkms']['lines'][1] == {'line': 2, 'text': 'MOK_SIGNING_KEY=/root/x'}
    # Without cron_jobs (older controllers) nothing is reduced.
    plain = agent.persistence_inventory(time.monotonic() + 5)
    assert not any('dkms' in r for r in plain['entries'])


def test_startup_page_attaches_one_evaluation_and_catalog_counts(admin):
    inv = inventory([row(FRAMEWORK, PACKAGED), row(D + '/a.conf', 'dkms_tree=/srv/dkms\n'),
                     row(ROOT + '/zfs.conf', 'POST_BUILD="hook.sh arg"\n'), row(ROOT + '/old.conf')], missing=['/etc/crontab'])
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    data = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in data['items']}
    assert [p for p, r in rows.items() if 'dkms' in r] == [FRAMEWORK]
    tab = rows[FRAMEWORK]['dkms']
    assert tab['framework']['dkms_tree'] == '/srv/dkms'
    assert [o['name'] for o in tab['overrides']] == ['old', 'zfs'] and tab['overrides'][0]['state'] == 'unreadable'
    assert tab['overrides'][1]['assignments'][0]['program'] == '/srv/dkms/<module>/<version>/build/hook.sh'
    assert rows[FRAMEWORK]['dkms_state'] == 'parsed' and rows[ROOT + '/old.conf']['dkms_state'] == 'not_reported'
    assert rows[ROOT + '/zfs.conf']['dkms_lines'] == 1
    labels = {c['id']: c['label'] for c in data['catalog']}
    assert labels['dkms'].endswith('· 3 parsed files · not reported by this agent version')
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': 'hook.sh arg'}).json()['items']
    assert [r['path'] for r in found] == [ROOT + '/zfs.conf']
    assert 'dkms' in found[0]  # the evaluation follows the first matching DKMS row


def test_metadata_for_baselines_excludes_reported_lines():
    entry = row(FRAMEWORK, 'dkms_tree=/srv\n')
    assert 'dkms' not in persistence.metadata(entry)
