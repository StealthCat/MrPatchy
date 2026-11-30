"""request-key drop-in read order and rules shadowed by an identical earlier rule (#1632).

/sbin/request-key reads its drop-ins in readdir() order, then request-key.conf, and keeps the first
line read when two rules match a request equally well. The agent reports the order its unsorted
scandir() walk met each drop-in; the controller validates it and marks rules that can never win.
"""
import copy
import os
import time

import pytest

from app import persistence
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = '/etc/request-key.conf'
A = '/etc/request-key.d/a.conf'
B = '/etc/request-key.d/b.conf'
RULE = 'create user mpk:* * /usr/sbin/helper %k\n'


def entry(path, text, parsed=True, kind='regular'):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1}
    if kind == 'regular':
        row['sha256'] = 'a' * 64
    else:
        row['target'] = '/x'
    if parsed:
        row['request_key'] = agent.parse_request_key(text.encode())
    return row


def inventory(files, order=None, others=()):
    result = {'scope': [CONF, '/etc/request-key.d'], 'state': 'collected',
              'entries': [entry(p, t) for p, t in files.items()] + list(others),
              'gaps': [], 'skipped': 0, 'missing_roots': []}
    if order is not None:
        result['request_key_order'] = order
    return result


def test_agent_reports_the_unsorted_walk_order_of_read_dropins(tmp_path, monkeypatch):
    conf = tmp_path / 'request-key.conf'
    conf.write_text(RULE)
    dropins = tmp_path / 'request-key.d'
    (dropins / 'sub').mkdir(parents=True)
    # Enough names that a sorted listing and the directory stream are unlikely to agree.
    names = [f'{c}{i}.conf' for i in range(12) for c in 'zqm']
    for name in names + ['.hidden.conf', 'x.conf.bak', 'sub/c.conf']:
        (dropins / name).write_text(RULE)
    (dropins / 'linked.conf').symlink_to(dropins / names[0])
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(dropins),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    monkeypatch.setattr(agent, 'REQUEST_KEY_CONF', str(conf))
    monkeypatch.setattr(agent, 'REQUEST_KEY_DIR', str(dropins))
    assert 'request_key_order' not in agent.persistence_inventory(time.monotonic() + 5)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    stream = [e.name for e in os.scandir(dropins)]
    assert result['request_key_order'] == [str(dropins / n) for n in stream if n in names]
    assert sorted(result['request_key_order']) == sorted(str(dropins / n) for n in names)


def test_agent_order_validates_against_the_reported_entries(tmp_path, monkeypatch):
    dropins = tmp_path / 'request-key.d'
    dropins.mkdir()
    for name in ('b.conf', 'a.conf', 'notes.txt'):
        (dropins / name).write_text(RULE)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(dropins),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'REQUEST_KEY_DIR', str(dropins))
    monkeypatch.setattr(persistence, 'REQUEST_KEY_DIR', str(dropins))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert len(result['request_key_order']) == 2
    persistence.validate(result)


def valid():
    return inventory({A: RULE, B: RULE, CONF: RULE}, order=[B, A])


BAD = [
    lambda v: v.update(request_key_order=None),
    lambda v: v.update(request_key_order=B),
    lambda v: v.update(request_key_order=[B]),
    lambda v: v.update(request_key_order=[B, A, A]),
    lambda v: v.update(request_key_order=[B, A, CONF]),
    lambda v: v.update(request_key_order=[B, A, '/etc/request-key.d/c.conf']),
    lambda v: v.update(request_key_order=[B, 1]),
    lambda v: v.update(request_key_order=[B, A] + [f'/etc/request-key.d/{i}.conf' for i in range(255)]),
]


def test_valid_order_is_accepted():
    persistence.validate(valid())
    persistence.validate(inventory({CONF: RULE}, order=[]))


@pytest.mark.parametrize('mutate', BAD)
def test_controller_rejects_malformed_orders(mutate):
    value = valid()
    mutate(value)
    with pytest.raises(ValueError):
        persistence.validate(value)


def test_order_names_only_regular_dropins_request_key_reads():
    skipped = [entry('/etc/request-key.d/linked.conf', '', parsed=False, kind='symlink'),
               entry('/etc/request-key.d/notes.txt', 'x', parsed=False)]
    persistence.validate(inventory({A: RULE}, order=[A], others=skipped))
    for extra in ('/etc/request-key.d/linked.conf', '/etc/request-key.d/notes.txt'):
        with pytest.raises(ValueError):
            persistence.validate(inventory({A: RULE}, order=[A, extra], others=skipped))


def test_order_is_not_part_of_baseline_comparison():
    before = valid()
    after = copy.deepcopy(before)
    after['request_key_order'] = [A, B]
    assert persistence.compare(before, after)['changes'] == []


def store(value):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': value}))
        s.commit()


def view(admin):
    return {r['path']: r['request_key'] for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}


@pytest.mark.parametrize('order', [[B, A], [A, B]])
def test_identical_rules_read_later_are_shadowed_in_read_order(admin, order):
    store(inventory({A: RULE, B: RULE + 'create user * * /bin/other\n', CONF: RULE}, order=order))
    rows = view(admin)
    first, second = order
    assert rows[first]['lookups']['read_order'] == [first, second, CONF]
    assert [rows[p]['read_position'] for p in (first, second, CONF)] == [1, 2, 3]
    assert rows[first]['rules'][0]['shadowed_by'] is None
    assert rows[second]['rules'][0]['shadowed_by'] == first + ':1'
    assert rows[CONF]['rules'][0]['shadowed_by'] == first + ':1'
    assert rows[B]['rules'][1]['shadowed_by'] is None


def test_repeated_rule_in_one_file_and_near_identical_rules(admin):
    text = RULE + 'create user mpk:* * /bin/second\ncreate user mpk:x * /bin/third\ncreate user mpk:* *  /bin/fourth\n'
    store(inventory({CONF: text}, order=[]))
    rules = view(admin)[CONF]['rules']
    assert [r['shadowed_by'] for r in rules] == [None, CONF + ':1', None, CONF + ':1']


def test_patterns_at_the_length_limit_are_not_compared(admin):
    long = 'create user ' + 'd' * 300 + ' * /bin/x\n'
    store(inventory({A: long, B: long}, order=[A, B]))
    rows = view(admin)
    assert len(rows[B]['rules'][0]['description']) == 256 and rows[A]['truncated']
    assert rows[B]['rules'][0]['shadowed_by'] is None


def test_older_agent_without_order_compares_only_within_each_file(admin):
    store(inventory({A: RULE + RULE, B: RULE, CONF: RULE}))
    rows = view(admin)
    assert all(rows[p]['lookups']['read_order'] is None and rows[p]['read_position'] is None for p in rows)
    assert [r['shadowed_by'] for r in rows[A]['rules']] == [None, A + ':1']
    assert rows[B]['rules'][0]['shadowed_by'] is None and rows[CONF]['rules'][0]['shadowed_by'] is None


def test_single_dropin_order_is_known_without_a_report(admin):
    store(inventory({A: RULE, CONF: RULE}))
    rows = view(admin)
    assert rows[CONF]['lookups']['read_order'] == [A, CONF]
    assert rows[CONF]['rules'][0]['shadowed_by'] == A + ':1'


def test_unparsed_or_symlinked_conf_keeps_its_position(admin):
    store(inventory({A: RULE}, order=[A], others=[entry(CONF, '', parsed=False, kind='symlink')]))
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[A]['request_key']['lookups']['read_order'] == [A, CONF]
    assert rows[CONF]['request_key_state'] == 'not_followed'


def test_incomplete_inventory_shows_observed_order_without_read_positions(admin):
    # Review of ad2d253: a traversal-budget gap means other drop-ins may not have been captured, so
    # absolute read positions are not established; the observed relative order and shadowing remain.
    value = inventory({A: RULE, B: RULE}, order=[A, B])
    value.update(state='incomplete', gaps=['Traversal: Scan budget exhausted; remaining entries not examined'], skipped=1)
    persistence.validate(value)
    store(value)
    rows = view(admin)
    for path in (A, B):
        assert rows[path]['lookups']['read_order'] == [A, B]
        assert rows[path]['lookups']['complete'] is True
        assert rows[path]['lookups']['read_order_complete'] is False
        assert rows[path]['read_position'] is None
    assert rows[B]['rules'][0]['shadowed_by'] == A + ':1'


def test_complete_inventory_reports_read_order_complete(admin):
    store(valid())
    rows = view(admin)
    assert all(rows[p]['lookups']['read_order_complete'] is True for p in (A, B, CONF))
    assert [rows[p]['read_position'] for p in (B, A, CONF)] == [1, 2, 3]
