from contextlib import nullcontext
from io import BytesIO
from types import SimpleNamespace
import time

import pytest

from app import persistence, startup_ai
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_tcp_wrappers_commands import ALLOW, DENY, stored_inventory


def test_consumers_are_bounded_and_only_expose_basenames(monkeypatch):
    entries = [SimpleNamespace(name=str(i)) for i in range(6)]
    def readlink(path):
        if path.startswith('/proc/0/'):
            raise PermissionError()
        return '/private/' + ('sshd' if path.startswith('/proc/1/') else 'fake')
    def maps(path, mode):
        return BytesIO(b'xx /usr/lib/libwrap.so.0.7.6 (deleted)\n' if path.startswith('/proc/1/')
                       else b'xx /tmp/libwrap.so.bak\n')
    monkeypatch.setattr(agent, 'os', SimpleNamespace(scandir=lambda p: nullcontext(entries), readlink=readlink))
    monkeypatch.setattr(agent, 'open', maps, raising=False)
    assert agent.tcp_wrapper_consumers(time.monotonic()+5) == {'executables': ['sshd'], 'limited': True}
    assert agent.tcp_wrapper_consumers(0) == {'executables': [], 'limited': True}


@pytest.mark.parametrize('output,expected', [
    ('setup\n/etc/hosts.allow\n/etc/hosts.deny\n/etc/private\n', [ALLOW]),
    ('setup\n/etc/hosts.deny\n', []), ('setup\n/etc/hosts.allow', None),
    ('shadow\n/etc/hosts.allow\n', None), ('setup\njunk\n', None)])
def test_rpm_setup_query(monkeypatch, output, expected):
    def query(args, **kwargs):
        assert args[:4] == ['rpm', '--noplugins', '-q', '--qf']
        assert args[-2:] == ['--', 'setup'] and kwargs['timeout'] <= 3
        return output, '', 0
    monkeypatch.setattr(agent, 'tcp_wrapper_consumers', lambda deadline: {'executables': [], 'limited': True})
    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    assert agent.tcp_wrapper_host([ALLOW], time.monotonic()+5, True)['setup'] == expected
    assert agent.tcp_wrapper_host([ALLOW], 0, True)['setup'] is None
    assert 'setup' not in agent.tcp_wrapper_host([ALLOW], time.monotonic()+5, False)


def fixture():
    inv = stored_inventory('ALL: ALL: twist /private/cmd\n', 'sshd: ALL: spawn /private/test\n')
    inv['tcp_wrapper_host'] = {'limited': True, 'executables': ['hidden-daemon'], 'setup': [ALLOW]}
    persistence.validate(inv)
    return inv


@pytest.mark.parametrize('change', [
    {'executables': ['<img>']}, {'executables': ['x', 'x']}, {'executables': ['x'*81]},
    {'setup': ['/etc/passwd']}, {'setup': [ALLOW, ALLOW]}, {'limited': 1}, {'raw': 'maps'}])
def test_reject_unbound_or_unexpected_host_evidence(change):
    inv = fixture()
    inv['tcp_wrapper_host'].update(change)
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_startup_api_and_provider_boundary(admin):
    inv = fixture()
    with Session() as session:
        session.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='new', host_id='one', created=time.time()-1, report={'persistence': inv}))
        session.commit()
        review = startup_ai.file_review(session, 'one', inv)
    rows = {r['path']: r['tcp_wrappers'] for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[ALLOW]['rpm_setup'] == 'owned' and rows[DENY]['rpm_setup'] == 'not_listed'
    assert rows[ALLOW]['libwrap'] == {'executables': ['hidden-daemon'], 'limited': True}
    plans = {r['path']: r['tcp_wrappers'] for r in review['items']}
    assert plans[ALLOW]['commands'][0]['option'] == 'twist'
    assert plans[DENY]['commands'][0]['reachability'] == 'shadowed'
    assert plans[ALLOW]['libwrap_observed'] is True
    for private in ('hidden-daemon', '/private/', 'sshd'):
        assert private not in repr(review)
