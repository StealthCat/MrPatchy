"""Startup Files evaluates the captured kdump hook directories into the run sequence (#1538 increment 5).

Agents hash /etc/kdump/{pre,post,emergency}.d entries with mode and kind (increment 4) and parse /etc/kdump.conf
(increment 3). The view builds ``kdump_hooks.assess`` listings from those entries and merges them with the parsed
configuration hooks in kdumpctl order. These tests hold the merged sequence to the contract run on the same
configuration text and listing, and cover every coverage gap.
"""
import random
import time


from app import kdump_hooks, persistence, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = '/etc/kdump.conf'
ROOT = '/etc/kdump'
SCOPE = [CONF, ROOT]


def conf(text):
    return {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': 'a' * 64, 'kdump': agent.parse_kdump_conf(text.encode())}


def hook(path, mode=0o755):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1,
            'sha256': 'b' * 64}


def link(path, target='/usr/local/bin/x'):
    return {'path': path, 'kind': 'symlink', 'uid': 0, 'gid': 0, 'mode': 0o777, 'size': len(target), 'mtime_ns': 1,
            'target': target}


def inventory(text, entries=(), scope=SCOPE, state='collected', missing=()):
    inv = {'scope': list(scope), 'state': state, 'entries': [conf(text), *entries], 'gaps': [] if state == 'collected'
           else ['time_limit'], 'skipped': 0, 'missing_roots': list(missing)}
    persistence.validate(inv)
    return inv


def view(inv):
    return startup_inventory.kdump_view(inv['entries'][0], inv)


def shape(sequence):
    return [(h['stage'], h['source'], h['program'], h['args'], h['on_failure'], h['observations']) for h in sequence]


TEXT = 'kdump_pre /pre\nkdump_post /post\nkdump_emergency /em\n'


def test_directory_hooks_join_the_sequence_in_kdumpctl_order():
    inv = inventory(TEXT, [
        hook(ROOT + '/pre.d/b-second'), hook(ROOT + '/pre.d/B-first'), hook(ROOT + '/pre.d/off', 0o644),
        hook(ROOT + '/pre.d/.hidden'), hook(ROOT + '/pre.d/sub/inner'),
        hook(ROOT + '/post.d/90-notify', 0o700), hook(ROOT + '/emergency.d/10-save', 0o500),
        hook(ROOT + '/not-a-hook-dir/x'),
    ])
    result = view(inv)
    assert [(h['source'], h['program']) for h in result['sequence']] == [
        ('kdump_pre', '/pre'), ('pre.d', ROOT + '/pre.d/B-first'), ('pre.d', ROOT + '/pre.d/b-second'),
        ('core_collector', 'makedumpfile'), ('post.d', ROOT + '/post.d/90-notify'), ('kdump_post', '/post'),
        ('emergency.d', ROOT + '/emergency.d/10-save'), ('kdump_emergency', '/em')]
    post = result['sequence'][4]
    assert post['args'] == ['<dump status>'] and post['on_failure'] == 'warn' and post['line'] is None
    assert result['sequence'][6]['observations'] == ['runs_on_capture_failure']
    skipped = {e['name']: e['reason'] for e in result['directories']['pre']['entries'] if e['runs'] is False}
    assert skipped == {'off': 'not_executable', '.hidden': 'hidden', 'sub': 'not_regular'}
    assert result['gaps'] == [] and result['directories_observed'] is True
    assert result['authorizes_response'] is False and result['origin'] == 'not_assessed'


def test_empty_hook_directories_mean_no_hooks_only_in_a_complete_collection():
    result = view(inventory(TEXT))
    assert [h['source'] for h in result['sequence']] == ['kdump_pre', 'core_collector', 'kdump_post', 'kdump_emergency']
    assert result['gaps'] == [] and all(d['state'] == 'listed' and d['entries'] == []
                                        for d in result['directories'].values())
    incomplete = view(inventory(TEXT, [hook(ROOT + '/post.d/x')], state='incomplete'))
    assert {(g['code'], g['path']) for g in incomplete['gaps']} == {('inventory_incomplete', p)
                                                                     for p in kdump_hooks.HOOK_DIRS.values()}
    assert incomplete['directories_observed'] is False
    # What was observed is still shown, but the sequence may be missing programs.
    assert [h['source'] for h in incomplete['sequence']].count('post.d') == 1
    assert incomplete['directories']['pre']['state'] == 'not_observed'


def test_missing_root_is_absent_and_older_agents_are_a_named_gap():
    absent = view(inventory(TEXT, missing=[ROOT]))
    assert absent['gaps'] == [] and {d['state'] for d in absent['directories'].values()} == {'absent'}
    older = view(inventory(TEXT, scope=[CONF]))
    assert {g['code'] for g in older['gaps']} == {'directory_not_in_scope'} and len(older['gaps']) == 3
    assert all(g['blocking'] for g in older['gaps']) and older['directories_observed'] is False
    assert [h['source'] for h in older['sequence']] == ['kdump_pre', 'core_collector', 'kdump_post', 'kdump_emergency']


def test_symlinks_are_not_followed():
    result = view(inventory(TEXT, [link(ROOT + '/post.d/notify'), link(ROOT + '/emergency.d', '/srv/em')]))
    codes = {(g['code'], g['path']) for g in result['gaps']}
    assert codes == {('symlink_not_followed', ROOT + '/post.d/notify'),
                     ('directory_symlink_not_followed', ROOT + '/emergency.d')}
    unresolved = next(h for h in result['sequence'] if h['source'] == 'post.d')
    assert unresolved['observations'] == ['unresolved']
    assert result['directories']['emergency']['state'] == 'not_observed'
    linked_root = view(inventory(TEXT, [link(ROOT, '/srv/kdump')]))
    assert {g['code'] for g in linked_root['gaps']} == {'directory_symlink_not_followed'}


def test_hook_directory_that_is_a_file_runs_nothing():
    result = view(inventory(TEXT, [hook(ROOT + '/pre.d')]))
    assert result['directories']['pre']['state'] == 'not_directory' and result['gaps'] == []
    assert 'pre.d' not in [h['source'] for h in result['sequence']]


def test_refused_configuration_runs_no_directory_hook():
    result = view(inventory('bogus 1\n', [hook(ROOT + '/pre.d/x')]))
    assert result['sequence'] == []
    assert [e['runs'] for e in result['directories']['pre']['entries']] == [True]


NAMES = ['a', 'B', '10-x', '.h', 'z z', 'é', 'sub/inner', 'sub/deeper/y']
LINES = ['kdump_pre /pre', 'kdump_post post', 'kdump_emergency "/e m"', 'core_collector cp -v', 'extra_bins /x',
         'path /var/crash', 'bogus 1', 'kdump_pre /again']


def random_case(rng):
    text = ''.join(line + '\n' for line in rng.sample(LINES, rng.randint(0, 4)))
    entries, listings = [], {}
    for stage, directory in kdump_hooks.HOOK_DIRS.items():
        kids = {}
        for name in rng.sample(NAMES, rng.randint(0, 4)):
            path = f'{directory}/{name}'
            head, _, rest = name.partition('/')
            if rng.random() < 0.15 and not rest:
                entries.append(link(path))
                kids[head] = {'name': head, 'type': 'symlink', 'mode': 0o777}
                continue
            mode = rng.choice([0o755, 0o644, 0o700, 0o100, 0o010])
            entries.append(hook(path, mode))
            kids[head] = {'name': head, 'type': 'directory', 'mode': None} if rest else \
                {'name': head, 'type': 'file', 'mode': mode}
        listings[stage] = {'state': 'listed', 'entries': list(kids.values())}
    return text, entries, listings


def test_view_matches_the_contract_on_random_cases():
    rng = random.Random(1538)
    checked = 0
    for _ in range(400):
        text, entries, listings = random_case(rng)
        inv = inventory(text, entries)
        result = view(inv)
        expected = kdump_hooks.assess(text, listings)
        assert shape(result['sequence']) == shape(expected['sequence']), (text, listings)
        assert result['directories_observed'] is expected['covered']
        assert {(g['code'], g['path']) for g in result['gaps']} == {(g['code'], g.get('path'))
                                                                     for g in expected['gaps']}
        checked += bool(expected['sequence'])
    assert checked > 200


def test_agent_collection_evaluates_end_to_end_without_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'kdump'
    for stage in ('pre.d', 'post.d', 'emergency.d'):
        (root / stage).mkdir(parents=True)
    pre = root / 'pre.d' / '10-sync'
    pre.write_text(f'#!/bin/sh\ntouch {marker}\n')
    pre.chmod(0o755)
    (root / 'pre.d' / 'off').write_text('#!/bin/sh\n')
    (root / 'pre.d' / 'off').chmod(0o644)
    (root / 'post.d' / '.hidden').write_text('#!/bin/sh\n')
    em = root / 'emergency.d' / 'save'
    em.write_text('#!/bin/sh\n')
    em.chmod(0o700)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    collected = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert collected['state'] == 'collected' and not marker.exists()
    entries = [dict(e, path=ROOT + e['path'][len(str(root)):]) for e in collected['entries']]
    result = view(inventory('kdump_post /post\n', entries))
    assert [(h['source'], h['program']) for h in result['sequence']] == [
        ('pre.d', ROOT + '/pre.d/10-sync'), ('core_collector', 'makedumpfile'), ('kdump_post', '/post'),
        ('emergency.d', ROOT + '/emergency.d/save')]
    assert result['gaps'] == [] and not marker.exists()


def store(inv):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()


def test_startup_view_returns_the_run_sequence(admin):
    store(inventory(TEXT, [hook(ROOT + '/pre.d/10-sync'), hook(ROOT + '/post.d/off', 0o600)]))
    items = admin.get('/api/hosts/one/security/startup-inventory').json()['items']
    row = next(r for r in items if r['path'] == CONF)
    assert [h['source'] for h in row['kdump_run']['sequence']] == [
        'kdump_pre', 'pre.d', 'core_collector', 'kdump_post', 'kdump_emergency']
    assert row['kdump_run']['directories']['post']['entries'][0]['reason'] == 'not_executable'
    # The stored configuration report is unchanged; the directory rows keep their own metadata.
    assert [h['source'] for h in row['kdump']['hooks']] == ['kdump_pre', 'core_collector', 'kdump_post',
                                                           'kdump_emergency']
    assert 'kdump_run' not in next(r for r in items if r['path'] == ROOT + '/pre.d/10-sync')


def test_unparsed_configuration_has_no_run_sequence(admin):
    inv = inventory(TEXT)
    inv['entries'][0]['kdump'] = agent.parse_kdump_conf(b'\xff\n')
    store(inv)
    row, = admin.get('/api/hosts/one/security/startup-inventory').json()['items']
    assert 'kdump_run' not in row


def test_contract_symlink_and_unmoded_directory_entries():
    result = kdump_hooks.assess('', {'pre': {'state': 'listed', 'entries': [
        {'name': 'l', 'type': 'symlink', 'mode': 0o777}, {'name': 'd', 'type': 'directory', 'mode': None}]},
        'post': {'state': 'absent'}, 'emergency': {'state': 'absent'}})
    assert {e['name']: (e['runs'], e['reason']) for e in result['directory_entries']['pre']} == {
        'l': (None, 'symlink_not_followed'), 'd': (False, 'not_regular')}
    assert [g['code'] for g in result['gaps']] == ['symlink_not_followed'] and result['covered'] is False
    # A file entry still needs its mode.
    missing = kdump_hooks.assess('', {'pre': {'state': 'listed', 'entries': [{'name': 'f', 'type': 'file'}]},
                                      'post': {'state': 'absent'}, 'emergency': {'state': 'absent'}})
    assert [g['code'] for g in missing['gaps']] == ['metadata_missing']
