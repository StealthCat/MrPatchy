import time

import pytest

from app import persistence, startup_inventory as si
from target import agent
from tests.test_rsnapshot_levels import BASE, _inventory, _view


def collect(monkeypatch, files):
    calls = []
    def read(path, deadline):
        calls.append(path)
        return 'regular', agent.parse_rsnapshot_conf(files[path].encode(), known=agent.RSNAPSHOT_KNOWN)

    monkeypatch.setattr(agent, 'read_rsnapshot_include', read)
    inventory = _inventory(BASE + 'include_conf\t/etc/primary.conf\nretain\tbeta\t2\n')
    entry = inventory['entries'][-1]
    direct = entry['rsnapshot_includes'] = agent.rsnapshot_includes(entry['rsnapshot'], time.monotonic()+2)
    entry['rsnapshot_nested'] = agent.rsnapshot_nested(direct, time.monotonic()+2)
    persistence.validate(inventory)
    return inventory, calls


def test_nested_levels_hooks_and_legacy_receipts(monkeypatch):
    report, calls = collect(monkeypatch, {
        '/etc/primary.conf': 'include_conf\t/etc/sub.conf\ninclude_conf\t/etc/last.conf\n',
        '/etc/sub.conf': 'include_conf\t/etc/inner.conf\n',
        '/etc/last.conf': 'cmd_postexec\t/bin/after\n',
        '/etc/inner.conf': 'retain\talpha\t6\ncmd_preexec\t/bin/before\n',
    })
    assert calls == ['/etc/primary.conf', '/etc/sub.conf', '/etc/last.conf', '/etc/inner.conf']
    entry = report['entries'][-1]
    assert [c['command'] for c in si.rsnapshot_view(entry)['commands']] == ['/bin/before', '/bin/after']
    assert _view(report)['levels']['levels'][0]['file'] == '/etc/inner.conf'
    assert '/bin/before' in si.rsnapshot_text_search(entry)
    assert 'rsnapshot_nested' not in persistence.metadata(entry)
    del entry['rsnapshot_nested']
    assert _view(report)['levels']['state'] == 'not_checked'


def test_nested_cycle_and_unsafe_references(monkeypatch):
    report, calls = collect(monkeypatch, {
        '/etc/primary.conf': 'include_conf\t/etc/sub.conf\n',
        '/etc/sub.conf': ''.join('include_conf\t' + path + '\n' for path in
                                 ('/etc/primary.conf', '/etc/../private', '/var/data', 'relative', '/etc/sub.conf')),
    })
    assert calls == ['/etc/primary.conf', '/etc/sub.conf']
    assert si.rsnapshot_view(report['entries'][-1])['rejected_by_parser']


def test_single_budget_and_strict_reachability(monkeypatch):
    files = {f'/etc/{n}.conf': 'retain\talpha\t4\n' for n in range(30)}
    files['/etc/primary.conf'] = ''.join(f'include_conf\t{p}\n' for p in files)
    report, calls = collect(monkeypatch, files)
    assert len(calls) == persistence.RSNAPSHOT_INCLUDES == agent.RSNAPSHOT_INCLUDES
    assert _view(report)['levels']['state'] == 'not_checked'
    nested = report['entries'][-1]['rsnapshot_nested']
    nested.reverse()
    with pytest.raises(ValueError):
        persistence.validate(report)
    nested.reverse()
    nested.pop()
    with pytest.raises(ValueError):
        persistence.validate(report)


def test_nested_records_drop_before_direct_records(monkeypatch):
    report, _ = collect(monkeypatch, {'/etc/primary.conf': 'include_conf\t/etc/a.conf\n',
                                      '/etc/a.conf': 'retain\talpha\t2\n'})
    monkeypatch.setattr(agent, 'SECURITY_INSPECTION_REPORT_LIMIT', 1)
    agent.trim_startup_packages({'persistence': report})
    assert 'rsnapshot_nested' not in report['entries'][-1]
    assert report['entries'][-1]['rsnapshot_includes']
    assert _view(report)['levels']['state'] == 'not_checked'
