"""Legacy /etc/ipsec.conf and /etc/ipsec.d join built-in startup scope as metadata only (#1624 increment 7)."""
import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = '/etc/ipsec.conf'
DIR = '/etc/ipsec.d'
PATHS = (CONF, DIR)
# The scope an agent from #1624 increment 5 or 6 reported, before these two paths were built in.
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/swanctl', '/etc/strongswan', '/etc/strongswan.conf', '/etc/strongswan.d')
FIELDS = {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
READERS = ('request_key_reads', 'lvm_reads', 'dovecot_reads', 'postgresql_reads', 'pam_namespace_reads', 'dkms_reads',
           'samba_reads', 'strongswan_conf_reads', 'swanctl_reads', 'collectd_reads', 'lighttpd_reads')


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None):
    rows = [entry('/etc/crontab'), entry('/etc/swanctl/swanctl.conf')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': []}


def upgraded(before, present=True):
    after = copy.deepcopy(before)
    after['scope'] += list(PATHS)
    if present:
        after['entries'] += [entry(CONF, 'c'), entry(DIR + '/site.conf', 'd'), entry(DIR + '/private/site.key', 'e')]
    else:
        after['missing_roots'] += list(PATHS)
    return after


def test_both_paths_are_built_in_additive_and_promoted():
    assert CONF in agent.PERSISTENCE_FILES and CONF in agent.PROMOTED_PERSISTENCE_FILES
    assert DIR in agent.PERSISTENCE_ROOTS and DIR in agent.PROMOTED_PERSISTENCE_ROOTS
    builtin = agent.validate_custom_paths([])
    assert CONF in builtin and DIR in builtin
    assert CONF in persistence.ADDITIVE_BUILTIN_SCOPE and DIR in persistence.ADDITIVE_BUILTIN_SCOPE
    # Neither path is parsed yet: no agent or controller reader claims them, so no content is retained.
    for name in READERS:
        for path in (CONF, DIR + '/site.conf', DIR + '/ipsec.conf'):
            assert not getattr(agent, name)(path), (name, path)
            if hasattr(persistence, name):
                assert not getattr(persistence, name)(path), (name, path)


def test_agent_hashes_the_files_without_running_parsing_or_following_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    conf = tmp_path / 'ipsec.conf'
    conf.write_text(f'conn site\n  leftupdown=/usr/bin/touch {marker}\n  auto=start\ninclude ipsec.d/*.conf\n')
    root = tmp_path / 'ipsec.d'
    (root / 'private').mkdir(parents=True)
    (root / 'cacerts').mkdir()
    (root / 'site.conf').write_text(f'conn other\n  leftfirewall=yes\n  rightupdown="touch {marker}"\n  auto=add\n')
    key = root / 'private' / 'site.key'
    key.write_text('-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n')
    key.chmod(0o600)
    (root / 'cacerts' / 'ca.pem').symlink_to('/etc/ssl/certs/ssl-cert-snakeoil.pem')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root), str(tmp_path / 'absent.d')))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected'
    assert set(rows) == {str(conf), str(root / 'site.conf'), str(key), str(root / 'cacerts' / 'ca.pem')}
    assert rows[str(key)]['mode'] == 0o600 and len(rows[str(key)]['sha256']) == 64
    assert rows[str(root / 'cacerts' / 'ca.pem')]['kind'] == 'symlink'
    assert rows[str(root / 'cacerts' / 'ca.pem')]['target'] == '/etc/ssl/certs/ssl-cert-snakeoil.pem'
    assert not marker.exists()
    assert all(set(row) <= FIELDS for row in result['entries'])
    assert 'not-a-real-key' not in repr(result) and 'leftupdown' not in repr(result)
    persistence.validate(result)


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == sorted(PATHS) and 'previously_custom' not in result


def test_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][2]['sha256'] = 'f' * 64
    after['entries'].append(entry(DIR + '/zz-local.conf'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [(CONF, 'changed'), (DIR + '/zz-local.conf', 'added')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([CONF], CONF), ([DIR], DIR + '/site.conf'), ([DIR + '/cacerts'], DIR + '/cacerts/ca.pem'),
    ([CONF, DIR + '/site.conf'], DIR + '/site.conf')])
def test_earlier_custom_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, *PATHS), entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result.get('previously_custom', []) == sorted(set(stored) - set(PATHS))
    assert result.get('newly_in_scope', []) == sorted(set(PATHS) - set(stored))
    assert [(c['path'], c['kind']) for c in result['changes']] == [(observed, 'changed')]


@pytest.mark.parametrize('extra', ['/etc/ipsec.secrets', '/etc/ipsec.conf.bak', '/etc/ipsec.d.old', '/var/lib/strongswan'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[CONF], [DIR], [DIR + '/cacerts', CONF], [DIR + '/private/site.key']])
def test_stored_custom_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


@pytest.mark.parametrize('path', PATHS)
def test_duplicate_promoted_paths_are_rejected(path):
    with pytest.raises(ValueError):
        agent.validate_custom_paths([path, path])


@pytest.mark.parametrize('value', ['/etc/ipsec.secrets', '/etc/ipsec.conf.bak', '/etc/ipsec.d.old/x', '/etc/ipsec'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


@pytest.mark.parametrize('value', [DIR + '/../shadow', DIR + '/', DIR + '//x', CONF + '/x/..'])
def test_non_canonical_paths_are_not_promoted(value):
    assert not agent.promoted_custom_path(value)
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_count_files_and_state_the_gap():
    assert startup_inventory.mechanism(CONF) == ('ipsec_conf', 'Legacy IPsec ipsec.conf configuration')
    assert startup_inventory.mechanism(DIR + '/private/site.key') == ('ipsec_d', 'Legacy IPsec ipsec.d configuration and credentials')
    for other in ('/etc/ipsec.conf.bak', '/etc/ipsec.d.old/x', '/etc/ipsec.secrets'):
        assert startup_inventory.mechanism(other) == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['ipsec_conf']['observed_files'] == 1 and rows['ipsec_d']['observed_files'] == 2
    # #1624 increment 9 counts reduced files; these entries carry no statements, so none is parsed and the
    # reducible ones are flagged as not reported, while ipsec.d/private credentials are never counted.
    assert rows['ipsec_conf']['label'].endswith('· 0 parsed files · not reported by this agent version')
    assert '· 0 parsed files' in rows['ipsec_d']['label']
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'strongswan')
    assert ('/etc/ipsec.conf', ('debian',)) in [(loc['path'], loc['families']) for loc in mechanism['locations']]
    assert CONF in startup_catalog._all_locations('debian') and DIR in startup_catalog._all_locations('debian')
    assert CONF not in startup_catalog._all_locations('rpm')
    gap = next(g for g in startup_inventory.GAPS if g.startswith('strongSwan:'))
    assert CONF in gap and DIR in gap and 'this view evaluates /etc/ipsec.conf' in gap and 'blocking gap' in gap and 'never private/' in gap and 'Libreswan' in gap and 'leftfirewall' in gap
    assert '/var/lib/strongswan/ipsec.conf.inc' in gap and '/etc/ipsec.secrets' in gap


def test_startup_view_lists_the_files_without_parsed_detail(admin):
    after = upgraded(inventory())
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time(), report={'persistence': after}))
        s.commit()
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in view['items']}
    assert rows[CONF]['mechanism'] == 'ipsec_conf' and rows[DIR + '/private/site.key']['mechanism'] == 'ipsec_d'
    for path in (CONF, DIR + '/site.conf'):
        assert 'strongswan_state' not in rows[path] and 'strongswan' not in rows[path]
    catalog = {r['id']: r for r in view['catalog']}
    assert catalog['ipsec_conf']['observed_files'] == 1
