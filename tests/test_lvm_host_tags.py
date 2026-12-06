"""Agents list /etc/lvm for host-tag lvm_<tag>.conf files and the cascade follows them (#1599 increment 4).

Before this increment agents reported only lvm.conf and lvmlocal.conf, so a cascade that named a host tag
always ended in a blocking ``file_unknown`` gap, even when the tag file was missing on the host. Agents
now list /etc/lvm one level deep, reduce each lvm_<tag>.conf with the same parser and never walk the
archive, backup, cache, devices or profile directories. The controller evaluates the reported tag files
and treats an unreported one as absent only when the complete inventory's scope covered it.
"""
import os
import time

import pytest

from app import persistence, startup_inventory as si
from target import agent

LVM_DIR = '/etc/lvm'
LVM, LOCAL = persistence.LVM_FILES
TAGGED = 'tags {\n\tweb { }\n}\n'
WEB = 'global {\n\tthin_check_executable = "/opt/web/thin_check"\n}\ntags {\n\tdb { }\n}\n'
DB = 'dmeventd {\n\tthin_command = "/opt/db/extend"\n}\n'


def _row(path, text, nodename='vm'):
    report = agent.parse_lvm_conf(text.encode())
    report['nodename'] = nodename
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text),
            'mtime_ns': 0, 'sha256': '0' * 64, 'lvm': report}


def _inventory(files, scope=(LVM, LOCAL, LVM_DIR), state='collected', missing=()):
    return {'state': state, 'entries': [_row(p, t) for p, t in files.items()], 'missing_roots': list(missing),
            'scope': list(scope), 'gaps': [], 'skipped': 0}


def _setting(view, name):
    return next(s for s in view['settings'] if s['setting'] == name)


def _agent_tree(tmp_path, monkeypatch):
    lvm = tmp_path / 'lvm'
    for sub in ('archive', 'backup', 'profile'):
        (lvm / sub).mkdir(parents=True)
    (lvm / 'lvm.conf').write_text(TAGGED)
    (lvm / 'lvm_web.conf').write_text(WEB)
    (lvm / 'lvm_db.conf').write_text(DB)
    (lvm / 'archive' / 'lvm_web.conf').write_text('global { thin_check_executable = "/archived" }\n')
    (lvm / 'profile' / 'lvm_db.conf').write_text('global { thin_check_executable = "/profiled" }\n')
    (lvm / 'lvm_-x.conf').write_text('global { }\n')
    (lvm / 'lvm_web.conf.bak').write_text('global { }\n')
    files = (str(lvm / 'lvm.conf'), str(lvm / 'lvmlocal.conf'))
    monkeypatch.setattr(agent, 'LVM_TAG_ROOT', str(lvm))
    monkeypatch.setattr(agent, 'LVM_FILES', files)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'NESTED_PERSISTENCE_FILES', files)
    # Keep the package-database query (#1599 increment 7) off the test host.
    monkeypatch.setattr(agent._bridge(), 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **k: ('', 'dpkg-query: no path found matching pattern x\n', 1))
    return lvm


def _as_etc(report, lvm):
    """Map the disposable directory onto /etc/lvm so the controller validates real paths."""
    swap = lambda p: LVM_DIR + p[len(str(lvm)):] if p == str(lvm) or p.startswith(str(lvm) + '/') else p
    return {**report, 'scope': [swap(p) for p in report['scope']], 'missing_roots': [swap(p) for p in report['missing_roots']],
            'entries': [{**r, 'path': swap(r['path'])} for r in report['entries']],
            # Package evidence (#1599 increment 7) names the same files.
            **({'lvm_dpkg': {**report['lvm_dpkg'], 'files': [{**f, 'path': swap(f['path'])} for f in report['lvm_dpkg']['files']]}}
               if 'lvm_dpkg' in report else {})}


def test_agent_lists_only_top_level_tag_files_and_the_cascade_follows_them(tmp_path, monkeypatch):
    lvm = _agent_tree(tmp_path, monkeypatch)
    assert agent.validate_custom_paths([]) == [*agent.PERSISTENCE_FILES, str(lvm)]
    report = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    paths = sorted(r['path'] for r in report['entries'])
    assert report['state'] == 'collected'
    assert paths == sorted([str(lvm / 'lvm.conf'), str(lvm / 'lvm_db.conf'), str(lvm / 'lvm_web.conf')])
    assert all(r['lvm']['parsed'] for r in report['entries'])
    assert report['missing_roots'] == [str(lvm / 'lvmlocal.conf')]
    inventory = _as_etc(report, lvm)
    persistence.validate(inventory)
    view = si.lvm_view(inventory)
    assert view['complete'] is True and view['gaps'] == []
    assert [t['tag'] for t in view['tags']] == ['web', 'db']
    assert _setting(view, 'global/thin_check_executable')['value'] == '/opt/web/thin_check'
    assert _setting(view, 'global/thin_check_executable')['source'] == '/etc/lvm/lvm_web.conf'
    assert _setting(view, 'dmeventd/thin_command')['value'] == '/opt/db/extend'
    assert si.mechanism('/etc/lvm/lvm_db.conf')[0] == 'lvm_tags'


def test_symlinked_tag_file_is_recorded_not_followed(tmp_path, monkeypatch):
    lvm = _agent_tree(tmp_path, monkeypatch)
    (lvm / 'lvm_db.conf').unlink()
    (tmp_path / 'elsewhere.conf').write_text(DB)
    os.symlink(tmp_path / 'elsewhere.conf', lvm / 'lvm_db.conf')
    inventory = _as_etc(agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True), lvm)
    persistence.validate(inventory)
    row = next(r for r in inventory['entries'] if r['path'] == '/etc/lvm/lvm_db.conf')
    assert row['kind'] == 'symlink' and 'lvm' not in row
    view = si.lvm_view(inventory)
    assert view['complete'] is False
    assert {'reason': 'symlink_not_followed', 'path': '/etc/lvm/lvm_db.conf', 'blocking': True} in view['gaps']


def test_tag_file_limit_is_a_gap(tmp_path, monkeypatch):
    lvm = _agent_tree(tmp_path, monkeypatch)
    monkeypatch.setattr(agent, 'LVM_TAG_FILES', 1)
    report = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert report['state'] == 'incomplete' and any('host-tag file limit' in g for g in report['gaps'])
    assert [r['path'] for r in report['entries'] if 'lvm_' in r['path']] == [str(lvm / 'lvm_db.conf')]
    view = si.lvm_view(_as_etc(report, lvm))
    assert view['complete'] is False


def test_custom_lvm_directory_keeps_its_walk_instead_of_the_listing(tmp_path, monkeypatch):
    lvm = _agent_tree(tmp_path, monkeypatch)
    for custom in ([str(lvm)], [str(lvm / 'profile')], [str(lvm / 'lvm_web.conf')]):
        scope = agent.validate_custom_paths(custom)
        assert str(lvm) not in scope or custom == [str(lvm)]
        assert scope.count(str(lvm)) <= 1
    report = agent.persistence_inventory(time.monotonic() + 5, custom_paths=[str(lvm)], cron_jobs=True)
    paths = [r['path'] for r in report['entries']]
    assert len(paths) == len(set(paths)) and str(lvm / 'archive' / 'lvm_web.conf') in paths
    # Only top-level tag files carry a reduced tree; the archived copy is hashed like any other file.
    assert 'lvm' not in next(r for r in report['entries'] if r['path'] == str(lvm / 'archive' / 'lvm_web.conf'))
    view = si.lvm_view(_as_etc(report, lvm))
    assert view['complete'] is True and _setting(view, 'dmeventd/thin_command')['value'] == '/opt/db/extend'


def test_unreported_tag_file_is_absent_only_when_complete_scope_covered_it():
    named = {LVM: TAGGED}
    covered = si.lvm_view(_inventory(named))
    assert covered['complete'] is True and covered['gaps'] == []
    assert {'path': '/etc/lvm/lvm_web.conf', 'state': 'absent'} in covered['files']
    # Older agents never listed /etc/lvm: the named tag file stays a blocking gap, as before.
    older = si.lvm_view(_inventory(named, scope=(LVM, LOCAL)))
    assert older['complete'] is False
    assert {'reason': 'file_unknown', 'path': '/etc/lvm/lvm_web.conf', 'blocking': True} in older['gaps']
    # An incomplete inventory proves nothing about absence, unless /etc/lvm itself was missing.
    partial = si.lvm_view(_inventory(named, state='incomplete'))
    assert partial['complete'] is False
    assert si.lvm_view(_inventory({}, state='incomplete', missing=(LVM, LOCAL, LVM_DIR)))['complete'] is True


def test_reported_tag_file_the_cascade_does_not_name_is_ignored():
    view = si.lvm_view(_inventory({LVM: 'global { }\n', '/etc/lvm/lvm_web.conf': WEB}))
    assert view['complete'] is True and view['tags'] == []
    assert _setting(view, 'global/thin_check_executable')['source'] == 'build_default'


@pytest.mark.parametrize('path', ['/etc/lvm/lvm_-x.conf', '/etc/lvm/lvm_.conf', '/etc/lvm/profile/lvm_web.conf',
                                  '/etc/lvm/lvm_web.conf.bak', '/etc/lvm/lvm_a b.conf', '/etc/lvmx/lvm_web.conf'])
def test_controller_rejects_reduced_trees_outside_tag_files(path):
    report = agent.parse_lvm_conf(b'global { }\n')
    report['nodename'] = 'vm'
    with pytest.raises(ValueError):
        persistence.validate_lvm(report, path)
    assert agent.lvm_tag_file(path) is False and persistence.lvm_tag_file(path) is False


def test_baselines_from_earlier_agents_compare_and_list_the_tag_files_as_new():
    before = _inventory({LVM: TAGGED}, scope=(LVM, LOCAL), missing=(LOCAL,))
    after = _inventory({LVM: TAGGED, '/etc/lvm/lvm_web.conf': WEB}, missing=(LOCAL,))
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['changes'] == []
    assert comparison['newly_in_scope'] == [LVM_DIR]
    later = _inventory({LVM: TAGGED, '/etc/lvm/lvm_web.conf': WEB, '/etc/lvm/lvm_db.conf': DB}, missing=(LOCAL,))
    changes = persistence.compare(after, later)['changes']
    assert [(c['path'], c['kind']) for c in changes] == [('/etc/lvm/lvm_db.conf', 'added')]


def test_unnamed_tag_files_never_make_the_cascade_incomplete():
    unnamed = {**_row('/etc/lvm/lvm_old.conf', 'global { lvmlockctl_kill_command = "/bin/kill --password=hunter2" }\n')}
    older = {k: v for k, v in _row('/etc/lvm/lvm_legacy.conf', 'global { }\n').items() if k != 'lvm'}
    link = {**{k: v for k, v in older.items() if k != 'sha256'}, 'path': '/etc/lvm/lvm_link.conf', 'kind': 'symlink'}
    inventory = _inventory({LVM: 'global { }\n'})
    inventory['entries'] += [unnamed, older, link]
    view = si.lvm_view(inventory)
    assert view['complete'] is True and view['gaps'] == []
    # Once a tag names them, each one blocks again.
    inventory['entries'][0] = _row(LVM, 'tags {\n\told { }\n\tlegacy { }\n\tlink { }\n}\n')
    reasons = {(g['reason'], g['path']) for g in si.lvm_view(inventory)['gaps']}
    assert {('agent_value_inexact', '/etc/lvm/lvm_old.conf'), ('not_reported_by_agent', '/etc/lvm/lvm_legacy.conf'),
            ('symlink_not_followed', '/etc/lvm/lvm_link.conf')} <= reasons
