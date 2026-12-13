import configparser
import os
from pathlib import Path

import pytest

from app import fail2ban_jails as fj, persistence, startup_inventory
from target import agent
from tests.test_fail2ban_reduction import B, entry, inventory, reduce

MAIN = B + '/jail.conf'
FILTER = B + '/filter.d/demo.conf'
CONFIG = B + '/fail2ban.conf'
DROP = B + '/fail2ban.d/override.local'


def receipt():
    reports = reduce({MAIN: '[sample]\nenabled=true\nfilter=demo\nfailregex=%(known/failregex)s\n'})
    support = {FILTER: '[Definition]\nfailregex=example <HOST>\njournalmatch=rule\n',
               CONFIG: '[Definition]\nloglevel=INFO\ndbmaxmatches=15\n',
               DROP: '[Definition]\nloglevel=DEBUG\n[Thread]\nstacksize=128\n'}
    inv = inventory([entry(MAIN, reports[MAIN])] + [entry(p) for p in support])
    inv['fail2ban_support'] = {p: agent.reduce_fail2ban_action(t.encode(), support=True) for p,t in support.items()}
    persistence.validate(inv)
    return inv


def test_server_dropins_and_known_filter_values():
    view = startup_inventory.fail2ban_view(receipt())
    assert view['server']['files'] == [CONFIG, DROP]
    settings = view['server']['settings']
    assert settings['loglevel'] == 'DEBUG' and settings['dbmaxmatches'] == 15
    assert settings['stacksize'] == 128 and settings['allowipv6'] == 'auto'
    assert view['jails'][0]['filter'] == {'name': 'demo', 'files': [FILTER], 'patterns': 1, 'ignored': 0,
                                          'journal': True, 'resolved': True}
    assert 'example <HOST>' not in repr(view)


def test_no_fallback_to_partial_server_reduction():
    inv = receipt()
    del inv['fail2ban_support'][DROP]
    view = startup_inventory.fail2ban_view(inv)
    assert view['server']['state'] == 'unavailable' and not view['complete']


@pytest.mark.parametrize('path', [CONFIG, DROP, FILTER, B+'/filter.d/a.d/a.local', B+'/filter.d/sshd.local'])
def test_paths(path):
    assert agent.fail2ban_support_path(path)
    assert not agent.fail2ban_support_path(path+'.bak')


def test_secret_filter_and_unbound_reports():
    inv = receipt()
    data = agent.reduce_fail2ban_action(b'[Definition]\ntoken=private\n', support=True)
    assert data['error'] == 'value_redacted'
    inv['fail2ban_support'][FILTER] = data
    assert not startup_inventory.fail2ban_view(inv)['complete']
    inv['fail2ban_support'][MAIN] = data
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_upstream_filter_reader():
    if 'MRPATCHY_FAIL2BAN_CONFIG' not in os.environ:
        pytest.skip('requires upstream fail2ban 1.0.2 and its stock config directory')
    from fail2ban.client.filterreader import FilterReader
    root = Path(os.environ['MRPATCHY_FAIL2BAN_CONFIG']).resolve()
    files = {B + '/' + p.relative_to(root).as_posix(): p.read_text(encoding='utf8')
             for p in (root / 'filter.d').glob('*.conf')}
    assert len(files) == 94
    fs = fj._FS(files, [], {}, [B])
    for path in sorted(files):
        data = agent.reduce_fail2ban_action(files[path].encode(), support=True)
        persistence.validate_fail2ban_actions({'entries': [entry(path)], 'fail2ban_support': {path:data}}, support=True)
        for backend in ('auto', 'systemd'):
            first = dict(backend=backend, enabled=True, filter=Path(path).stem)
            reader = FilterReader(first['filter'], 'sample', {}, basedir=str(root))
            assert reader.read()
            reader.applyAutoOptions(backend)
            if path.endswith('/selinux-common.conf'):
                with pytest.raises(configparser.InterpolationError):
                    reader.getOptions(first, all=True)
                with pytest.raises(fj._Unresolved):
                    fj.filter_options(fs, [path], first, {})
                continue
            reader.getOptions(first, all=True)
            assert fj.filter_options(fs, [path], first, {})[1] == reader.getCombined(), (path, backend)


@pytest.mark.parametrize('args,expected', [
    ([], 'standard'), ([b'-c', b'/etc/fail2ban/'], 'standard'),
    ([b'-c/opt/other'], 'alternate'), ([b'-c', b'private'], 'alternate'),
    ([b'-c'], 'unknown'), ([b'-c', b'/first', b'-c', b'/second'], 'unknown')])
def test_server_argv(args, expected):
    assert agent.fail2ban_config_mode([b'/usr/bin/python3', b'/usr/bin/fail2ban-server', *args]) == expected


def test_process_snapshot_never_reports_alternate_path(monkeypatch):
    import time
    from contextlib import nullcontext
    from io import BytesIO
    from types import SimpleNamespace
    def read(path, mode):
        if path.endswith('/comm'):
            return BytesIO(b'fail2ban-server\n')
        return BytesIO(b'fail2ban-server\0-c\0/private/secret\0')
    monkeypatch.setattr(agent, 'os', SimpleNamespace(scandir=lambda p: nullcontext([SimpleNamespace(name='22')])))
    monkeypatch.setattr(agent, 'open', read, raising=False)
    result = agent.fail2ban_process(time.monotonic()+3)
    assert result == 'alternate'
    inv = receipt()
    inv['fail2ban_host'] = {'process':result}
    view = startup_inventory.fail2ban_view(inv)
    assert view['process'] == 'alternate' and not view['complete']
    assert 'private' not in repr(view) and view['gaps'][0]['code']=='alternate_root'


def test_local_rpm_digests_cannot_establish_trust(monkeypatch):
    import time
    from app import startup_packages
    inv = receipt()
    def query(args, **kwargs):
        assert args[-2:] == ['--', 'fail2ban-server']
        return ('fail2ban-server\t8\n'+MAIN+'\t'+'a'*64+'\n'+FILTER+'\t'+'b'*64+'\n/other\tunknown\n', '', 0)
    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    owners = agent.fail2ban_rpm([MAIN, FILTER, CONFIG], time.monotonic()+5)
    assert set(owners)=={MAIN,FILTER}
    inv['fail2ban_host'] = {'process':'standard', 'rpm':owners}
    persistence.validate(inv)
    labels, _ = startup_packages.evaluate(inv)
    assert labels[MAIN]['basis']=='rpm_local_match' and labels[MAIN]['provenance']=='unverifiable'
    assert labels[FILTER]['provenance']=='modified'
    assert labels[CONFIG]['provenance']=='unknown'
    owners['/other'] = None
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_alternate_tree_is_isolated_and_bound_to_scope(admin):
    from tests.test_fail2ban_action_review import receipt as actions
    inv = actions()
    root = '/opt/other-fail2ban'
    inv['scope'].append(root)
    group = {'root':root, 'actions':{}, 'support':{}, 'jails':{}}
    for row in list(inv['entries']):
        original = row['path']
        path = root + original[len(B):]
        inv['entries'].append(entry(path))
        if 'fail2ban' in row:
            group['jails'][path] = row['fail2ban']
        else:
            group['actions'][path] = inv['fail2ban_actions'][original]
    inv['fail2ban_alternate'] = group
    persistence.validate(inv)
    view = startup_inventory.alternate_fail2ban_view(inv)
    assert view['alternate_root'] == root and view['loaded_files'] == [root+'/jail.conf']
    action = view['jails'][0]['actions'][0]
    assert all(p.startswith(root+'/') for p in action['files'])
    assert action['resolution']['example'] == 'echo ssh 192.0.2.1'
    import time
    from app.db import Host, Session
    from app.incidents import Inspection
    with Session() as session:
        session.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='new', host_id='one', created=time.time()-1, report={'persistence': inv}))
        session.commit()
    page = admin.get('/api/hosts/one/security/startup-inventory').json()
    tables = {r['path']:r['fail2ban'] for r in page['items'] if 'fail2ban' in r}
    assert tables[MAIN]['loaded_files'] == [MAIN]
    assert tables[root+'/jail.conf']['loaded_files'] == [root+'/jail.conf']
    inv['scope'].remove(root)
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_ticket_preview_refuses_shell_text_and_keeps_unresolved_tags():
    from app.fail2ban_actions import ticket_preview
    assert ticket_preview('<ip> <F-PORT> <F-ID> <other>', {'ip':'192.0.2.2'},
                          {'fport':22, 'fid':'sample'}) == '192.0.2.2 22 sample <other>'
    with pytest.raises(ValueError):
        ticket_preview('<matches>', {'matches':'unsafe material;'}, {})


def test_upstream_synthetic_ticket():
    if 'MRPATCHY_FAIL2BAN_CONFIG' not in os.environ:
        pytest.skip('requires fail2ban 1.0.2')
    from fail2ban.server.action import CommandAction
    from app.fail2ban_actions import ticket_preview
    template = '<ip> <F-ID> <F-PORT> <F-UNKNOWN> <unknown>'
    for ip in ('192.0.2.1','2001:db8::1'):
        values = {'ip':ip}
        captures = {'fid':'sample', 'fport':'22'}
        assert ticket_preview(template, values, captures) == CommandAction.replaceDynamicTags(
            template, {**values, 'F-*':captures})
