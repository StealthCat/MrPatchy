"""Read-only automation conflict findings API (#1965, part of #405)."""
import time

import pytest

from app import automation_conflict_findings as view
from app.db import Host, Job, Session
from app.identity import User
from app.incidents import Inspection

URL = '/api/hosts/one/security/automation-conflicts'
APT_LOCK = ('E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (unattended-upgr)\n'
            'E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?')


def cron_job(line, command, **extra):
    return {'line': line, 'schedule': '0 3 * * *', 'account': 'root', 'command': command,
            'redacted': False, 'command_truncated': False, 'stdin': False, **extra}


def cron_file(path, *jobs):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 420, 'size': 10, 'mtime_ns': 1, 'sha256': 'c' * 64,
            'cron': {'format': 'system', 'jobs': list(jobs), 'unparsed': 0, 'environment': 0, 'truncated': False}}


ENTRIES = [
    cron_file('/etc/cron.d/apt-upgrade', cron_job(2, 'test -x /usr/bin/unattended-upgrade && /usr/bin/unattended-upgrade -d')),
    cron_file('/etc/cron.d/fw', cron_job(1, 'fwupdmgr refresh --force'), cron_job(2, 'fwupdmgr get-devices')),
    cron_file('/etc/cron.d/nightly', cron_job(1, '/sbin/shutdown -r now'), cron_job(3, 'sudo -u root systemctl restart mrpatchy-agent.service'),
              cron_job(4, "sed -i 's/a/b/' /etc/apt/sources.list.d/extra.list"), cron_job(5, 'ufw deny 22/tcp')),
    # Named like a package updater, but runs nothing known: the name alone never tags it.
    cron_file('/etc/cron.d/apt-get-reboot-fwupdmgr', cron_job(1, '/opt/backup/run --quiet')),
    {'path': '/etc/systemd/system/apt-daily-upgrade.timer', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 420, 'size': 10,
     'mtime_ns': 1, 'sha256': 'd' * 64},
]


@pytest.fixture
def seeded(admin):
    with Session() as s:
        s.add(Host(id='one', name='fixture', address='192.0.2.1', fingerprint='fixture'))
        s.add(Host(id='two', name='other', address='192.0.2.2', fingerprint='fixture'))
        s.add(Inspection(id='receipt', host_id='one', report={'persistence': dict(
            state='collected', scope=['/etc/cron.d', '/etc/systemd/system'], entries=ENTRIES, gaps=[], missing_roots=[], skipped=0)}))
        now = time.time()
        s.add(Job(id='locked', host_id='one', action='patch', state='failed', output=APT_LOCK, created=now - 60))
        s.add(Job(id='interrupted', host_id='one', action='release-upgrade', state='recovery_required', output='Connection lost', created=now - 120))
        s.add(Job(id='old', host_id='one', action='patch', state='failed', output=APT_LOCK, created=now - 40 * 86400))
        s.add(Job(id='other-host', host_id='two', action='patch', state='failed', output=APT_LOCK, created=now - 60))
        s.add(Job(id='scan', host_id='one', action='security-scan', state='failed', output=APT_LOCK, created=now - 60))
        s.commit()
    return admin


def by_id(body):
    return {f['entry_id']: f for f in body['findings']}


def test_findings_classify_each_rule_family_from_stored_data_only(seeded, monkeypatch):
    from app import ai, ssh
    monkeypatch.setattr(ai, 'request', lambda *a, **k: pytest.fail('no AI'))
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: pytest.fail('nothing runs on the host'))
    with Session() as s:
        jobs_before = s.query(Job).count()
    body = seeded.get(URL).json()
    found = by_id(body)
    assert body['state'] == 'available' and body['inspection_id'] == 'receipt' and body['execution'] == 'none'
    assert found['/etc/cron.d/apt-upgrade#2']['behaviors'] == ['runs_package_manager']
    assert found['/etc/cron.d/fw#1']['behaviors'] == ['runs_firmware_updater']
    assert found['/etc/cron.d/fw#2']['behaviors'] == []
    assert found['/etc/cron.d/nightly#1']['behaviors'] == ['reboots_host']
    assert found['/etc/cron.d/nightly#3']['behaviors'] == ['stops_managed_helper']
    assert found['/etc/cron.d/nightly#4']['behaviors'] == ['rewrites_managed_config']
    assert found['/etc/cron.d/nightly#5']['behaviors'] == ['changes_access_network']
    # Observed only through linked evidence: the apt lock names unattended-upgr, which one entry runs.
    observed = found['/etc/cron.d/apt-upgrade#2']
    assert observed['state'] == 'observed' and observed['rule'] == {'id': 'R1', 'version': 1}
    assert [(e['kind'], e['operation'], e['job_id']) for e in observed['evidence']] == [('lock_contention', 'patch', 'locked')]
    assert observed['affected_operations'] == ['patch'] and observed['gaps']
    # Tagged entries without linked evidence stay insufficient_evidence; nothing is "likely" by schedule.
    assert {f['state'] for k, f in found.items() if k != '/etc/cron.d/apt-upgrade#2'} == {'insufficient_evidence'}
    # The interrupted release job cannot be attributed, so it is counted, not linked.
    assert body['unlinked_evidence'] == 1 and body['evidence_jobs'] == 2
    with Session() as s:
        assert s.query(Job).count() == jobs_before


def test_names_alone_never_match_and_untagged_entries_are_reported(seeded):
    found = by_id(seeded.get(URL).json())
    named = found['/etc/cron.d/apt-get-reboot-fwupdmgr#1']
    assert named['behaviors'] == [] and named['state'] == 'insufficient_evidence' and named['rule'] is None
    assert 'cannot be classified' in named['reason']
    timer = found['/etc/systemd/system/apt-daily-upgrade.timer']
    assert timer['mechanism'] == 'systemd_timer' and timer['behaviors'] == [] and timer['state'] == 'insufficient_evidence'
    assert timer['entry_digest'] == 'd' * 64


def test_response_exposes_no_plan_or_action(seeded):
    body = seeded.get(URL).json()
    text = repr(body)
    for word in ('binding', 'requires_approval', 'prevent_future_starts', 'typed_operation', "'action'"):
        assert word not in text
    for method in ('post', 'put', 'delete'):
        assert getattr(seeded, method)(URL).status_code == 405


def test_ambiguous_holder_is_not_linked(seeded):
    extra = cron_file('/etc/cron.d/second', cron_job(1, 'timeout 30m unattended-upgrade'))
    with Session() as s:
        row = s.get(Inspection, 'receipt')
        row.report = {'persistence': {**row.report['persistence'], 'entries': ENTRIES + [extra]}}
        s.commit()
    body = seeded.get(URL).json()
    assert {f['state'] for f in body['findings']} == {'insufficient_evidence'}
    assert body['unlinked_evidence'] == 2


def test_roles_unavailable_inventory_and_deleted_hosts(seeded):
    assert seeded.get(URL.replace('/one/', '/two/')).json()['state'] == 'unavailable'
    assert seeded.get(URL.replace('/one/', '/missing/')).status_code == 404
    for role in ('operator', 'viewer'):
        with Session() as s:
            s.get(User, 'admin').role = role
            s.commit()
        assert seeded.get(URL).status_code == 403
    with Session() as s:
        s.get(User, 'admin').role = 'admin'
        host = s.get(Host, 'one')
        host.enabled = False
        host.deleted_at = time.time()
        s.commit()
    assert seeded.get(URL).status_code == 409


@pytest.mark.parametrize('command,tags', [
    ('apt list --upgradable', []),
    ('dpkg -l', []),
    ('rpm -qa', []),
    ('rpm -Uvh /tmp/x.rpm', ['runs_package_manager']),
    ('sudo -u root nice -n 10 dnf -y upgrade', ['runs_package_manager']),
    ('env DEBIAN_FRONTEND=noninteractive apt-get -y upgrade >/dev/null 2>&1', ['runs_package_manager']),
    ('flock -n /run/x.lock apt-get -y dist-upgrade', ['runs_package_manager']),
    ("/bin/sh -c 'apt-get update && reboot'", ['reboots_host', 'runs_package_manager']),
    ('rpi-eeprom-update', []),
    ('rpi-eeprom-update -a', ['runs_firmware_updater']),
    ('shutdown -h now', []),
    ('init 6', ['reboots_host']),
    ('systemctl reboot', ['reboots_host']),
    ('pkill -f mrpatchy', ['stops_managed_helper']),
    ('systemctl status mrpatchy-agent', []),
    ('echo deb http://x stable main > /etc/apt/sources.list.d/x.list', ['rewrites_managed_config']),
    ('cat /etc/yum.repos.d/x.repo', []),
    ('echo repo > /etc/apt/sources.list && echo done', ['rewrites_managed_config']),
    ('cp /tmp/x /etc/dnf/dnf.conf 2>/tmp/log', ['rewrites_managed_config']),
    ('cp /etc/dnf/dnf.conf /tmp/x 2>/tmp/log', []),
    ('rsync --exclude /etc/apt/sources.list /src/ /backup/', []),
    ('cp -a -- /etc/yum.repos.d /backup/', []),
    ('cp -a /etc/apt/sources.list /backup/', []),
    ('cp /etc/apt/sources.list /backup/ 2>&1', []),
    ('cp /backup/config /etc/apt/sources.list 2>&1', ['rewrites_managed_config']),
    ('cp /backup/config /etc/apt/sources.list.save', []),
    ('cp -t /etc/yum.repos.d /tmp/test.repo', ['rewrites_managed_config']),
    ('cp --target-directory=/backup /etc/dnf/dnf.conf', []),
    ('sudo install -m 644 /etc/dnf/dnf.conf /backup/config', []),
    ('install -Dt/etc/apt/apt.conf.d /tmp/new', ['rewrites_managed_config']),
    ('install -d /etc/apt/apt.conf.d /tmp/foo', ['rewrites_managed_config']),
    ('ln -s /etc/apt/sources.list /tmp/current', []),
    ('mv /etc/apt/sources.list /tmp/previous', ['rewrites_managed_config']),
    ('rsync -a /etc/apt/ /etc/apt/sources.list.d/', ['rewrites_managed_config']),
    ('rsync -a /etc/yum.repos.d/ /backup/', []),
    ('rsync --remove-source-files /etc/yum.repos.d/ /backup/', ['rewrites_managed_config']),
    ('rsync -an /backup/ /etc/zypp/repos.d/', []),
    ('rsync -a --dry-run /backup/ /etc/zypp/repos.d/', []),
    ('cp /tmp/config /etc/apt/sources.list --verbose', ['rewrites_managed_config']),
    ('iptables -L -n', []),
    ('systemctl restart sshd.service', ['changes_access_network']),
    ('ip link set eth0 down', ['changes_access_network']),
    ('test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )', []),
])
def test_behavior_tags_come_from_known_tool_commands(command, tags):
    assert view.behaviors(command) == tags


def test_anacron_jobs_are_keyed_by_line_and_truncation_is_disclosed(seeded, monkeypatch):
    def job(line, identifier, command):
        return {'line': line, 'period_days': 1, 'period_name': None, 'delay_minutes': 5, 'identifier': identifier, 'command': command,
                'command_truncated': line == 9, 'redacted': False, 'duplicate_of_line': None if line == 8 else 8}
    anacron = {'path': '/etc/anacrontab', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 420, 'size': 10, 'mtime_ns': 1, 'sha256': 'e' * 64,
               'anacron': {'parsed': True, 'jobs': [job(8, 'daily', 'apt-get -y upgrade'), job(9, 'daily', 'reboot')], 'environment': 0,
                           'settings': {'start_hours_range': None, 'random_delay': None}, 'unparsed': 0, 'truncated': False, 'redacted': False}}
    with Session() as s:
        row = s.get(Inspection, 'receipt')
        row.report = {'persistence': {**row.report['persistence'], 'scope': ['/etc/cron.d', '/etc/systemd/system', '/etc/anacrontab'], 'entries': ENTRIES + [anacron]}}
        s.commit()
    found = by_id(seeded.get(URL).json())
    assert found['/etc/anacrontab#8']['mechanism'] == 'anacron_job' and found['/etc/anacrontab#8']['behaviors'] == ['runs_package_manager']
    assert found['/etc/anacrontab#9']['behaviors'] == ['reboots_host'] and found['/etc/anacrontab#9']['command_truncated'] is True
    monkeypatch.setattr(view.automation_conflicts, 'MAX_ENTRIES', 3)
    body = seeded.get(URL).json()
    assert len(body['findings']) == 3 and any('Only the first 3 of' in g for g in body['gaps'])
