"""Dovecot's packaged protocol includes, /usr/share/dovecot/protocols.d, as built-in startup scope (#1620 increment 4).

The stock Debian/Ubuntu dovecot.conf begins with ``!include_try /usr/share/dovecot/protocols.d/*.protocol``.
Each protocol package (dovecot-imapd, -pop3d, -lmtpd, ...) installs one ``<name>.protocol`` file there, for
example ``protocols = $protocols imap``. Before this increment, that include was outside the inventory, so
the Startup Files evaluation of every stock configuration stopped with a blocking ``unobserved_glob`` gap.
"""
from __future__ import annotations

import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from target import agent

ROOT = '/usr/share/dovecot/protocols.d'
CONF = '/etc/dovecot/dovecot.conf'
MASTER = '/etc/dovecot/conf.d/10-master.conf'
# The shape of the Ubuntu 24.04 dovecot-core 1:2.3.21 dovecot.conf (comments removed).
STOCK_CONF = ('!include_try /usr/share/dovecot/protocols.d/*.protocol\n'
              'dict {\n}\n'
              '!include conf.d/*.conf\n'
              '!include_try local.conf\n')
MASTER_TEXT = ('service imap-login {\n  inet_listener imap {\n  }\n}\n'
               'service lmtp {\n  unix_listener lmtp {\n  }\n}\n'
               'service auth {\n  unix_listener auth-userdb {\n  }\n}\n')
# What dovecot-imapd and dovecot-lmtpd install.
PROTOCOLS = {ROOT + '/imapd.protocol': 'protocols = $protocols imap\n',
             ROOT + '/lmtpd.protocol': 'protocols = $protocols lmtp\n'}
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/dovecot', '/etc/clamav')


def _row(path, text):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': 'a' * 64, 'dovecot': agent.parse_dovecot(text.encode())}


def _inventory(texts, scope=('/etc/dovecot', ROOT), missing=(), gaps=(), skipped=None):
    gaps = list(gaps)
    return {'scope': list(scope), 'state': 'collected', 'entries': [_row(p, t) for p, t in texts.items()],
            'gaps': gaps, 'skipped': len(gaps) if skipped is None else skipped, 'missing_roots': list(missing)}


def _stock(extra=None, **kwargs):
    texts = {CONF: STOCK_CONF, MASTER: MASTER_TEXT, **PROTOCOLS}
    texts.update(extra or {})
    return _inventory(texts, **kwargs)


def _blocking_globs(view):
    return [g for g in view['gaps'] if g['code'] in ('unobserved_glob', 'unobserved_file') and g['blocking']]


def test_stock_ubuntu_configuration_evaluates_with_the_packaged_protocols():
    inventory = _stock()
    persistence.validate(inventory)
    view = startup_inventory.dovecot_view(inventory)
    # On main this stopped at the protocols.d glob: config_accepted False and no services.
    assert _blocking_globs(view) == []
    assert view['config_accepted'] is not False
    assert set(view['protocols']['value'] if isinstance(view['protocols'], dict) else view['protocols']) >= {'imap', 'lmtp'}
    assert ROOT + '/imapd.protocol' in view['files'] and ROOT + '/lmtpd.protocol' in view['files']
    # Accounts are still not captured, and the view never claims completeness or authorizes anything.
    assert any(g['code'] == 'passwd_group_not_captured' and g['blocking'] for g in view['gaps'])
    assert view['complete'] is False and view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_protocol_files_drive_service_enablement():
    custom = 'service imap {\n  executable = imap /usr/local/bin/postlogin\n}\n'
    with_imap = startup_inventory.dovecot_view(_stock({MASTER: MASTER_TEXT + custom}))
    imap = [s for s in with_imap['services'] if s['service'] == 'imap']
    assert imap and imap[0]['enabled'] is True
    without = _stock({MASTER: MASTER_TEXT + custom})
    without['entries'] = [e for e in without['entries'] if e['path'] != ROOT + '/imapd.protocol']
    imap = [s for s in startup_inventory.dovecot_view(without)['services'] if s['service'] == 'imap']
    assert imap and imap[0]['enabled'] is False


def test_a_missing_directory_is_an_observed_empty_glob():
    inventory = _inventory({CONF: STOCK_CONF, MASTER: MASTER_TEXT}, missing=(ROOT,))
    persistence.validate(inventory)
    view = startup_inventory.dovecot_view(inventory)
    assert _blocking_globs(view) == [] and view['config_accepted'] is not False


@pytest.mark.parametrize('scope', [('/etc/dovecot',), ('/etc/dovecot', '/usr/share/dovecot')])
def test_older_agents_and_custom_walks_keep_the_blocking_gap(scope):
    # An agent that does not report the directory (or a saved custom path that walks it as custom scope)
    # leaves it unevaluated, as before.
    inventory = _stock(scope=scope)
    view = startup_inventory.dovecot_view(inventory)
    assert view['config_accepted'] is False and view['services'] == []
    assert any(g['code'] == 'unobserved_glob' and g['glob'].startswith(ROOT) for g in _blocking_globs(view))


@pytest.mark.parametrize('gap', [ROOT + ': Persistence root inaccessible or symlinked', ROOT + '/x.protocol: PermissionError',
                                 '/usr/share/dovecot: Persistence root inaccessible', '/usr: scan deadline'])
def test_a_gap_at_inside_or_above_the_directory_keeps_it_unobserved(gap):
    view = startup_inventory.dovecot_view(_stock(gaps=[gap]))
    assert view['config_accepted'] is False
    assert any(g['code'] == 'unobserved_glob' and g['glob'].startswith(ROOT) for g in _blocking_globs(view))


def test_an_unrelated_gap_does_not_hide_the_directory_but_a_full_gap_list_does():
    assert _blocking_globs(startup_inventory.dovecot_view(_stock(gaps=['/usr/share/dovecotx: PermissionError']))) == []
    # 50 gaps were kept but more were skipped: the dropped one could be inside the directory.
    full = _stock(gaps=['/etc/cron.d/x: PermissionError'], skipped=2)
    assert _blocking_globs(startup_inventory.dovecot_view(full))


def test_a_symlinked_protocol_file_is_not_read():
    inventory = _stock()
    inventory['entries'].append({'path': ROOT + '/pop3d.protocol', 'kind': 'symlink', 'uid': 0, 'gid': 0, 'mode': 0o777,
                                 'size': 4, 'mtime_ns': 1, 'target': '/srv/x'})
    persistence.validate(inventory)
    view = startup_inventory.dovecot_view(inventory)
    assert view['config_accepted'] is False
    assert any(g['code'] == 'unobserved_file' and g['path'] == ROOT + '/pop3d.protocol' for g in _blocking_globs(view))


def test_validation_accepts_statements_only_in_the_two_directories():
    report = agent.parse_dovecot(b'protocols = $protocols imap\n')
    persistence.validate_dovecot(copy.deepcopy(report), ROOT + '/imapd.protocol')
    for path in ('/usr/share/dovecot/stats.conf', '/usr/share/dovecot/protocols.dx/a', ROOT):
        with pytest.raises(ValueError):
            persistence.validate_dovecot(copy.deepcopy(report), path)


def test_built_in_scope_steps_aside_for_overlapping_custom_paths():
    assert ROOT in agent.PERSISTENCE_ROOTS and agent.DOVECOT_PROTOCOLS_DIR == ROOT == persistence.DOVECOT_PROTOCOLS_DIR
    assert ROOT in persistence.ADDITIVE_BUILTIN_SCOPE and ROOT not in agent.PROMOTED_PERSISTENCE_ROOTS
    default = agent.validate_custom_paths([])
    assert default.index(ROOT) == default.index('/etc/dovecot') + 1
    for custom in ('/usr', '/usr/share', '/usr/share/dovecot', ROOT, ROOT + '/imapd.protocol'):
        scope = agent.validate_custom_paths([custom])
        assert scope.count(custom) == 1 and (custom == ROOT or ROOT not in scope)
        agent.validate_inspection([], True, [custom])


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baselines_stay_comparable(present):
    before = {'scope': list(EARLIER), 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [],
              'entries': [{'path': '/etc/crontab', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4,
                           'mtime_ns': 1, 'sha256': 'a' * 64}]}
    after = copy.deepcopy(before)
    after['scope'].append(ROOT)
    if present:
        after['entries'].append(_row(ROOT + '/imapd.protocol', PROTOCOLS[ROOT + '/imapd.protocol']))
    else:
        after['missing_roots'].append(ROOT)
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result['changes'] == [] and result['newly_in_scope'] == [ROOT]


def test_agent_reduces_protocol_files_without_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    etc = tmp_path / 'etc-dovecot'
    share = tmp_path / 'protocols.d'
    (etc / 'conf.d').mkdir(parents=True)
    share.mkdir()
    (etc / 'dovecot.conf').write_text(f'!include_try {share}/*.protocol\n!include conf.d/*.conf\n')
    (etc / 'conf.d' / '10-master.conf').write_text(f'service imap {{\n  executable = imap /usr/bin/touch {marker}\n}}\n')
    (share / 'imapd.protocol').write_text('protocols = $protocols imap\n')
    (share / 'notes.txt').write_text('not a protocol\n')
    (share / 'linked.protocol').symlink_to(share / 'imapd.protocol')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(etc), str(share)))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'DBUS_SERVICE_DIRS', ())
    monkeypatch.setattr(agent, 'DOVECOT_DIR', str(etc))
    monkeypatch.setattr(agent, 'DOVECOT_PROTOCOLS_DIR', str(share))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and result['state'] == 'collected'
    rows = {r['path']: r for r in result['entries']}
    assert 'dovecot' in rows[str(share / 'imapd.protocol')] and 'dovecot' in rows[str(share / 'notes.txt')]
    assert rows[str(share / 'linked.protocol')]['kind'] == 'symlink' and 'dovecot' not in rows[str(share / 'linked.protocol')]
    text = repr(result).replace(str(etc), '/etc/dovecot').replace(str(share), ROOT)
    inventory = eval(text)  # noqa: S307 - repr of plain literals produced above
    inventory['scope'] = ['/etc/dovecot', ROOT]
    # Only the symlink stands between the stock include and an evaluation; without it the glob is observed.
    inventory['entries'] = [e for e in inventory['entries'] if e['kind'] != 'symlink']
    persistence.validate(inventory)
    view = startup_inventory.dovecot_view(inventory)
    assert _blocking_globs(view) == []
    assert [(s['service'], s['enabled']) for s in view['services']] == [('imap', True)]
    # The built-in directory is skipped when a saved custom path covers it, so it is walked once.
    custom = agent.persistence_inventory(time.monotonic() + 5, [str(share)], cron_jobs=True)
    assert [r['path'] for r in custom['entries']].count(str(share / 'imapd.protocol')) == 1


def test_catalog_lists_and_counts_the_directory():
    dovecot = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'dovecot')
    assert ROOT in [loc['path'] for loc in dovecot['locations']]
    assert startup_inventory.mechanism(ROOT + '/imapd.protocol')[0] == 'dovecot_protocols'
    labels = {r['id']: r['label'] for r in startup_inventory.catalog_rows(_stock())}
    assert labels['dovecot_protocols'].endswith('· 2 parsed files')
