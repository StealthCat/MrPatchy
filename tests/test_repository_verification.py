import hashlib
import io
import tarfile
import time

import pytest
from app import ai, ai_assessments, ai_runs, repository_verification as rv, worker
from app.db import Session, Host, Behavior, Setting
from app.security import seal
from target import bridge

EXE = '/usr/sbin/sshd'
LIB = '/usr/lib/x86_64-linux-gnu/libc.so.6'
SCRIPT = '/home/user/run.py'
EXE_HASH = 'a' * 64
LIB_HASH = 'b' * 64
OWNERS = {EXE: {'package': 'openssh-server', 'version': '1:9.6p1-3', 'architecture': 'amd64', 'path': EXE},
          LIB: {'package': 'libc6', 'version': '2.39-0', 'architecture': 'amd64', 'path': '/lib/x86_64-linux-gnu/libc.so.6'}}
ARTIFACTS = {'openssh-server': {EXE: EXE_HASH}, 'libc6': {'/lib/x86_64-linux-gnu/libc.so.6': LIB_HASH}}


def evidence(exe_hash=EXE_HASH, connections=(), provenance=None):
    return {'executable': EXE, 'sha256': exe_hash, 'uid': '0', 'network_namespace': 1, 'capture': 'sample',
            'provenance': provenance if provenance is not None else [
                {'kind': 'library', 'path': LIB, 'identity_verified': True, 'sha256': LIB_HASH, 'source': 'mapped-file'}],
            'connections': list(connections)}


class Stubs:
    def __init__(self, owners=OWNERS, artifacts=ARTIFACTS):
        self.owners, self.artifacts, self.calls, self.fetches = owners, artifacts, [], []

    def call(self, host, payload, timeout=60):
        assert payload['action'] == 'package-owners'
        self.calls.append(list(payload['paths']))
        return {'version': 1, 'backend': 'dpkg', 'owners': {p: self.owners.get(p) for p in payload['paths']}}

    def fetch(self, host_id, inv, access, package, version, architecture):
        self.fetches.append((host_id, package))
        if package not in self.artifacts:
            raise ValueError('not served')
        return self.artifacts[package], {'artifact_sha256': 'c' * 64}


def add_host(s, host_id='host-one', keys=None):
    s.add(Host(id=host_id, name=host_id, address='192.0.2.1', fingerprint='',
               inventory={'keys': keys or {'/etc/apt/trusted.gpg.d/a.gpg': 'AAAA'}, 'architecture': 'amd64'}))


@pytest.fixture(autouse=True)
def clear_owner_cache():
    rv._owner_cache.clear();rv._owner_failures.clear()


def seed(*rows, host='host-one'):
    with Session() as s:
        if not s.get(Host, host):
            add_host(s, host)
        for key, ev in rows:
            s.add(Behavior(id=key, host_id=host, evidence=ev, verdict='pending'))
        s.commit()


def test_sweep_resolves_repository_verified_behavior_without_ai(client):
    seed(('one', evidence()))
    stubs = Stubs()
    totals = rv.sweep(call=stubs.call, fetch=stubs.fetch)
    assert totals == {'checked': 1, 'verified': 1}
    with Session() as s:
        row = s.get(Behavior, 'one')
        assert row.verdict == 'low' and not row.approved
        report = row.evidence['trusted_verification']
        assert report['status'] == 'verified'
        assert {f['method'] for f in report['files']} == {rv.METHOD_REPOSITORY}
        assert ai_runs.viewer_status(s)['pending'] == 0
        assert rv.status(s)['resolved_without_ai'] == 1


@pytest.mark.parametrize('ev,gap,status', [
    (evidence(exe_hash='f' * 64), 'executable_mismatch', 'mismatch'),
    (evidence(provenance=[{'kind': 'script', 'path': SCRIPT, 'identity_verified': True, 'sha256': 'd' * 64}]),
     'script_unowned', 'unverified'),
    (evidence(provenance=[{'kind': 'library', 'identity_verified': False, 'error': 'PermissionError'}]),
     'library_identity_unverified', 'unverified'),
    (evidence(connections=[{'protocol': 'tcp', 'remote': '203.0.113.9', 'remote_port': 443,
                            'listen_port': None, 'bind_address': None}]), 'remote_network_activity', 'unverified'),
])
def test_unverifiable_files_or_behavior_stay_for_ai(client, ev, gap, status):
    seed(('one', ev))
    rv.sweep(call=Stubs().call, fetch=Stubs().fetch)
    with Session() as s:
        row = s.get(Behavior, 'one')
        assert row.verdict == 'pending'
        assert row.evidence['trusted_verification']['status'] == status
        assert gap in row.evidence['trusted_verification']['gaps']
        assert s.get(rv.Check, 'one').status == status


def test_listening_and_loopback_sockets_are_allowed_but_not_for_interpreters(client):
    listening = [{'protocol': 'tcp', 'remote': '0.0.0.0', 'remote_port': 0, 'listen_port': 22, 'bind_address': '0.0.0.0'},
                 {'protocol': 'tcp', 'remote': '127.0.0.1', 'remote_port': 5432, 'listen_port': None, 'bind_address': None}]
    assert rv.behavior_gaps(evidence(connections=listening)) == []
    shell = {**evidence(connections=listening), 'executable': '/usr/bin/bash'}
    assert rv.behavior_gaps(shell) == ['interpreter_or_dual_use_network_activity']
    # Without network activity, an interpreter still needs an attested script file.
    assert rv.behavior_gaps({**evidence(), 'executable': '/usr/bin/bash'}) == ['interpreter_program_unverified']
    attested = [{'kind': 'script', 'path': SCRIPT, 'identity_verified': True, 'sha256': 'd' * 64}]
    assert rv.behavior_gaps({**evidence(provenance=attested), 'executable': '/usr/bin/bash'}) == []


SCRIPT_ENTRY = {'kind': 'script', 'path': SCRIPT, 'identity_verified': True, 'sha256': 'd' * 64}


@pytest.mark.parametrize('name,provenance', [
    ('java', []), ('php', []), ('php8.3', []), ('zsh', []), ('awk', []), ('gawk', []), ('busybox', []),
    ('lua5.4', []), ('tclsh', []), ('gdb', []), ('openssl', []), ('socat', []),
    # A verified file that is not an attested entry script of a supported family does not count.
    ('java', [SCRIPT_ENTRY]), ('php', [SCRIPT_ENTRY]),
    # Supported families: inline code or no entry point leaves no verified script.
    ('python3', []), ('bash', []), ('perl', [{'kind': 'script', 'identity_verified': False,
                                              'error': 'Interpreter entry point or options cannot be verified'}]),
])
def test_interpreter_without_attested_program_is_never_resolved(name, provenance):
    ev = {**evidence(provenance=provenance), 'executable': '/usr/bin/' + name}
    assert rv.behavior_gaps(ev) == ['interpreter_program_unverified']


def test_offline_interpreter_with_authentic_files_stays_for_ai(client):
    exe = '/usr/bin/java'
    owners = {exe: {'package': 'openjdk-21-jre-headless', 'version': '21', 'architecture': 'amd64', 'path': exe}}
    seed(('java', {**evidence(provenance=[]), 'executable': exe}))
    stubs = Stubs(owners=owners, artifacts={'openjdk-21-jre-headless': {exe: EXE_HASH}})
    assert rv.sweep(call=stubs.call, fetch=stubs.fetch)['verified'] == 0
    with Session() as s:
        row = s.get(Behavior, 'java')
        assert row.verdict == 'pending'
        report = row.evidence['trusted_verification']
        assert report['gaps'] == ['interpreter_program_unverified'] and report['status'] == 'unverified'


def test_evidence_change_during_verification_is_not_resolved_by_old_report(client, monkeypatch):
    from sqlalchemy import update
    seed(('one', evidence()))
    stubs = Stubs()
    real_verify = rv.verify
    changed = evidence(connections=[{'protocol': 'tcp', 'remote': '203.0.113.9', 'remote_port': 443,
                                     'listen_port': None, 'bind_address': None}])

    def slow_verify(s, host, ev, **kw):
        report = real_verify(s, host, ev, **kw)
        # A collector update lands while the (minutes-long) download/verify runs. Issued on
        # the sweep's own connection because SQLite allows one writer; the refresh before
        # apply() sees it exactly as it would see another worker's committed update.
        s.execute(update(Behavior).where(Behavior.id == 'one').values(evidence=changed))
        return report

    monkeypatch.setattr(rv, 'verify', slow_verify)
    rv.sweep(call=stubs.call, fetch=stubs.fetch)
    with Session() as s:
        row = s.get(Behavior, 'one')
        assert row.verdict == 'pending', 'old verified report resolved updated evidence with a remote connection'
        assert 'trusted_verification' not in row.evidence
        assert s.get(rv.Check, 'one') is None, 'the new evidence revision was not recorded as checked'
    # The next sweep verifies the new evidence itself and keeps it for AI.
    monkeypatch.setattr(rv, 'verify', real_verify)
    rv.sweep(call=stubs.call, fetch=stubs.fetch)
    with Session() as s:
        row = s.get(Behavior, 'one')
        assert row.verdict == 'pending'
        assert 'remote_network_activity' in row.evidence['trusted_verification']['gaps']
        assert s.get(rv.Check, 'one').revision == rv.revision(changed)


@pytest.mark.parametrize('change', ['ai_verdict', 'approval', 'retriage', 'claim'])
def test_change_committed_during_verification_wins_over_the_sweep(client, monkeypatch, change):
    # 03:37Z review: on MySQL REPEATABLE READ the sweep's re-check after verify() read
    # the pre-verification snapshot, so an AI verdict, approval, re-triage request or
    # claim committed meanwhile by another connection was overwritten or ignored. The
    # change is committed from a separate session, as another worker would.
    from app.ai_claims import Claim
    seed(('one', evidence()))
    stubs = Stubs()
    real_verify = rv.verify

    def concurrent_verify(s, host, ev, **kw):
        with Session() as other:
            row = other.get(Behavior, 'one')
            if change == 'ai_verdict':
                row.verdict = 'high'
            elif change == 'approval':
                row.approved = True
            elif change == 'retriage':
                other.add(ai_assessments.Refresh(subject='one', id='r', actor='admin', reason='check', previous=''))
            else:
                now = time.time()
                other.add(Claim(subject='one', host_id='host-one', token='t', worker_id='w', boot_id='b',
                                run_id='r', revision='', configuration='', created=now, renewed=now,
                                expires=now + 60))
            other.commit()
        return real_verify(s, host, ev, **kw)

    monkeypatch.setattr(rv, 'verify', concurrent_verify)
    assert rv.sweep(call=stubs.call, fetch=stubs.fetch) == {'checked': 0, 'verified': 0}
    with Session() as s:
        row = s.get(Behavior, 'one')
        assert row.verdict == ('high' if change == 'ai_verdict' else 'pending')
        assert 'trusted_verification' not in row.evidence
        assert s.get(rv.Check, 'one') is None


def test_apply_refuses_a_report_for_other_evidence(client):
    seed(('one', evidence()))
    stubs = Stubs()
    with Session() as s:
        row = s.get(Behavior, 'one')
        report = rv.verify(s, s.get(Host, 'host-one'), row.evidence, call=stubs.call, fetch=stubs.fetch)
        assert report['status'] == 'verified' and report['revision'] == rv.revision(row.evidence)
        row.evidence = evidence(exe_hash='f' * 64)
        assert rv.apply(s, row, report) is False
        assert row.verdict == 'pending' and s.get(rv.Check, 'one') is None
        assert rv.apply(s, row, {**report, 'revision': ''}) is False
        s.rollback()
        row = s.get(Behavior, 'one')
        assert rv.apply(s, row, report) is True and row.verdict == 'low'
        assert s.get(rv.Check, 'one').revision == report['revision']


def test_artifacts_are_shared_only_under_the_same_signing_keys(client):
    seed(('one', evidence()))
    seed(('two', evidence(connections=[{'protocol': 'tcp', 'remote': '0.0.0.0', 'remote_port': 0,
                                        'listen_port': 22, 'bind_address': '0.0.0.0'}])), host='host-two')
    with Session() as s:
        add_host(s, 'host-three', keys={'/etc/apt/trusted.gpg.d/other.gpg': 'BBBB'})
        s.add(Behavior(id='three', host_id='host-three', evidence=evidence(), verdict='pending'))
        s.commit()
    stubs = Stubs()
    assert rv.sweep(call=stubs.call, fetch=stubs.fetch)['verified'] == 3
    fetched = sorted(stubs.fetches)
    # Two packages for the first key set, two again for the different key set.
    assert len(fetched) == 4 and sum(1 for h, _ in fetched if h == 'host-three') == 2


def test_unavailable_version_is_cached_and_left_for_ai(client):
    seed(('one', evidence()))
    stubs = Stubs(artifacts={'libc6': ARTIFACTS['libc6']})
    rv.sweep(call=stubs.call, fetch=stubs.fetch)
    with Session() as s:
        assert s.get(Behavior, 'one').verdict == 'pending'
        assert 'executable_artifact_unavailable' in s.get(rv.Check, 'one').gaps
        artifact = s.scalars(rv.select(rv.Artifact).where(rv.Artifact.package == 'openssh-server')).one()
        assert artifact.state == 'unavailable'
    # Not refetched within the retry window, and the check is not repeated.
    rv.sweep(call=stubs.call, fetch=stubs.fetch)
    assert stubs.fetches.count(('host-one', 'openssh-server')) == 1


def test_retriage_approved_and_claimed_items_are_untouched(client):
    from app.ai_claims import Claim
    seed(('refresh', evidence()), ('approved', evidence(exe_hash='e' * 64)), ('claimed', evidence(exe_hash='9' * 64)))
    with Session() as s:
        s.add(ai_assessments.Refresh(subject='refresh', id='r', actor='admin', reason='check', previous=''))
        s.get(Behavior, 'approved').approved = True
        now = time.time()
        s.add(Claim(subject='claimed', host_id='host-one', token='t', worker_id='w', boot_id='b', run_id='r',
                    revision='', configuration='', created=now, renewed=now, expires=now + 60))
        s.commit()
    assert rv.sweep(call=Stubs().call, fetch=Stubs().fetch)['checked'] == 0
    with Session() as s:
        assert all(s.get(Behavior, k).verdict == 'pending' for k in ('refresh', 'approved', 'claimed'))


def test_helper_files_verify_against_controller_release(client):
    released = rv.controller_release_files()
    path = '/usr/local/lib/mrpatchy/agent.py'
    ev = {'executable': '/usr/bin/python3.12', 'sha256': EXE_HASH, 'provenance': [
        {'kind': 'script', 'path': path, 'identity_verified': True, 'sha256': released[path]}], 'connections': []}
    owners = {'/usr/bin/python3.12': {'package': 'python3.12', 'version': '1', 'architecture': 'amd64',
                                      'path': '/usr/bin/python3.12'}}
    seed(('agent', ev))
    stubs = Stubs(owners=owners, artifacts={'python3.12': {'/usr/bin/python3.12': EXE_HASH}})
    assert rv.sweep(call=stubs.call, fetch=stubs.fetch)['verified'] == 1
    with Session() as s:
        methods = {f['method'] for f in s.get(Behavior, 'agent').evidence['trusted_verification']['files']}
        assert methods == {rv.METHOD_CONTROLLER, rv.METHOD_REPOSITORY}


def test_triage_path_verifies_before_any_provider_call(client, monkeypatch):
    seed(('one', evidence()))
    with Session() as s:
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'gpt-fixture'}))
        s.merge(Setting(key='openai_key', value={'encrypted': seal('private-key')}))
        s.commit()
    stubs = Stubs()
    monkeypatch.setattr(rv, 'owners', lambda host, paths, call=None: {p: OWNERS.get(p) for p in paths})
    real = rv.artifact
    monkeypatch.setattr(rv, 'artifact', lambda s, host, owner, fetch=None: real(s, host, owner, fetch=stubs.fetch))

    def provider(*args):
        raise AssertionError('AI must not be called for a verified behavior')
    monkeypatch.setattr(ai, 'investigate', provider)
    worker.investigate_one()
    with Session() as s:
        row = s.get(Behavior, 'one')
        assert row.verdict == 'low' and row.evidence['trusted_verification']['status'] == 'verified'


def _deb(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w:gz') as archive:
        for name, content in files.items():
            info = tarfile.TarInfo('.' + name); info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    members = [('debian-binary', b'2.0\n'), ('control.tar.gz', b''), ('data.tar.gz', data.getvalue())]
    out = b'!<arch>\n'
    for name, body in members:
        out += (name.ljust(16) + '0'.ljust(12) + '0'.ljust(6) + '0'.ljust(6) + '100644'.ljust(8)
                + str(len(body)).ljust(10) + '`\n').encode() + body + (b'\n' if len(body) % 2 else b'')
    return out


def test_debian_archive_file_digests(tmp_path):
    path = tmp_path / 'pkg.deb'
    path.write_bytes(_deb({'/usr/bin/tool': b'binary', '/usr/share/doc/tool/README': b'doc'}))
    files, artifact = rv._debian_files(path)
    assert files == {'/usr/bin/tool': hashlib.sha256(b'binary').hexdigest(),
                     '/usr/share/doc/tool/README': hashlib.sha256(b'doc').hexdigest()}
    assert artifact == hashlib.sha256(path.read_bytes()).hexdigest()


def test_bridge_owner_lookup_follows_merged_usr_and_rejects_ambiguity(monkeypatch):
    def bounded(args, **kwargs):
        if args[:2] == ['dpkg-query', '-S']:
            path = args[-1]
            if path == '/bin/bash':
                return 'bash: /bin/bash\n', '', 0
            if path == '/usr/bin/diverted':
                return 'diversion by x from: /usr/bin/diverted\nfoo: /usr/bin/diverted\n', '', 0
            return '', 'not found', 1
        if args[:2] == ['dpkg-query', '-W']:
            return 'bash\t5.2-1\tamd64\tii \n', '', 0
        raise AssertionError(args)
    monkeypatch.setattr(bridge, 'bounded', bounded)
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    answer = bridge.package_owners(['/usr/bin/bash', '/usr/bin/diverted', '/opt/app/run'])
    assert answer['owners']['/usr/bin/bash'] == {'package': 'bash', 'version': '5.2-1', 'architecture': 'amd64',
                                                 'path': '/bin/bash'}
    assert answer['owners']['/usr/bin/diverted'] is None and answer['owners']['/opt/app/run'] is None
    with pytest.raises(ValueError):
        bridge.package_owners(['relative'])


def test_admin_status_endpoint(admin):
    assert admin.get('/api/investigation-status/trusted-verification').status_code == 200


def test_old_helper_backs_off_instead_of_one_ssh_call_per_row(client):
    seed(*[(f'row-{n}', evidence(exe_hash=f'{n:x}'*64 if n < 10 else 'a'*64)) for n in range(1, 6)])
    calls = []

    def unsupported(host, payload, timeout=60):
        calls.append(payload['action']);raise RuntimeError('Unsupported action')
    rv.sweep(call=unsupported, fetch=Stubs().fetch)
    assert calls == ['package-owners']
    with Session() as s:
        assert 'package_owner_lookup_unavailable' in s.get(rv.Check, 'row-1').gaps
        assert s.get(Behavior, 'row-1').verdict == 'pending'


def test_sweep_uses_the_target_transport_by_default(client, monkeypatch):
    seed(('one', evidence()))
    stubs = Stubs()
    monkeypatch.setattr(rv, 'target_call', lambda: stubs.call)
    assert rv.sweep(fetch=stubs.fetch)['verified'] == 1
    assert stubs.calls and set(stubs.calls[0]) == {EXE, LIB}


def test_ai_input_carries_only_a_mismatch_signal():
    unverified = {**evidence(), 'trusted_verification': {'status': 'unverified', 'gaps': ['script_unowned'], 'files': []}}
    assert 'trusted_verification' not in ai.investigation_input(unverified)
    mismatch = {**evidence(), 'trusted_verification': {'status': 'mismatch', 'files': [
        {'role': 'executable', 'path': EXE, 'sha256': 'f' * 64, 'expected_sha256': EXE_HASH, 'status': 'mismatch',
         'package': 'openssh-server', 'version': '1', 'method': rv.METHOD_REPOSITORY, 'architecture': 'amd64'}]}}
    shared = ai.investigation_input(mismatch)['trusted_verification']
    assert shared['status'] == 'mismatch' and shared['files'][0]['expected_sha256'] == EXE_HASH
    assert 'architecture' not in shared['files'][0]
