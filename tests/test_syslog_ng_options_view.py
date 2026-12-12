"""syslog-ng option files are reduced to SYSLOGNG_OPTS and evaluated in Startup Files (#1570 increment 4)."""
import copy
import random
import time

import pytest

from app import persistence, startup_inventory, syslog_ng_service
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

DEFAULTS = '/etc/default/syslog-ng'
SYSCONFIG = '/etc/sysconfig/syslog-ng'
ROOT = '/etc/syslog-ng'
# The packaged Ubuntu 24.04 syslog-ng-core 4.3.1-2build5 /etc/default/syslog-ng.
PACKAGED = (b'# If a variable is not set here, then the corresponding\n# parameter will not be changed.\n'
            b'# If a variable is set, then every invocation of\n# syslog-ng\'s init script will set them.\n\n'
            b'# Additional options that are passed to the Daemon.\n#SYSLOGNG_OPTS="--no-caps"\n')


def reduced(data):
    return agent.parse_syslog_ng_options(data)


def entry(path, data=None, kind='regular'):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1}
    if kind == 'regular':
        row['sha256'] = 'a' * 64
        if data is not None:
            row['syslog_ng_options'] = reduced(data)
    else:
        row['target'] = '/srv/syslog-ng'
    return row


def inventory(entries, missing=(), scope=(ROOT, DEFAULTS, SYSCONFIG), state='collected'):
    return {'scope': list(scope), 'state': state, 'entries': entries, 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing)}


# --- agent reduction ------------------------------------------------------------------------------

def test_agent_grammar_matches_the_contract_on_random_environment_files():
    # app/syslog_ng_service.parse_environment_file is checked natively against systemd's load_env_file
    # (tests/test_syslog_ng_service.py); the agent port must agree with it exactly.
    rng = random.Random(1570)
    alphabet = ['S', 'x', '=', ' ', '\t', '\n', '\r', '\\', '"', "'", '#', ';', '$', '`', 'SYSLOGNG_OPTS',
                ' ', '--user', 'export ']
    for _ in range(20000):
        text = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 48)))
        assert agent.systemd_environment_assignments(text) == syslog_ng_service.parse_environment_file(text), repr(text)


def test_agent_keeps_only_syslogng_opts_values_in_order():
    data = (b'TOKEN=hunter2\nSYSLOGNG_OPTS="--user log"\n# SYSLOGNG_OPTS=--no-caps\nexport SYSLOGNG_OPTS=x\n'
            b"SYSLOGNG_OPTS='--no-caps' \\\n --group adm\nOTHER='s3cret'\n")
    out = reduced(data)
    assert out == {'values': ['--user log', '--no-caps --group adm'], 'dropped': 3, 'error': None}
    assert 'hunter2' not in repr(out) and 's3cret' not in repr(out)
    assert reduced(PACKAGED) == {'values': [], 'dropped': 0, 'error': None}


@pytest.mark.parametrize('data,error', [
    (b'SYSLOGNG_OPTS=' + b'x' * 65536, 'over_limit'),
    (b'SYSLOGNG_OPTS=a\x00', 'binary'),
    (b'SYSLOGNG_OPTS=\xff', 'not_utf8'),
    (b'SYSLOGNG_OPTS=a\n' * 65, 'over_limit'),
])
def test_agent_refuses_unreadable_files_without_values(data, error):
    assert reduced(data) == {'values': None, 'dropped': 0, 'error': error}


def test_agent_reduces_the_hashed_option_files_and_validates(tmp_path, monkeypatch):
    defaults = tmp_path / 'default' / 'syslog-ng'
    defaults.parent.mkdir()
    defaults.write_bytes(b'PASSWORD=hunter2\nSYSLOGNG_OPTS="--user syslog --group adm"\n')
    sysconfig = tmp_path / 'sysconfig' / 'syslog-ng'
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(defaults), str(sysconfig)))
    monkeypatch.setattr(agent, 'SYSLOG_NG_OPTION_FILES', (str(defaults), str(sysconfig)))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(defaults)]['syslog_ng_options'] == {'values': ['--user syslog --group adm'], 'dropped': 1, 'error': None}
    assert result['missing_roots'] == [str(sysconfig)]
    assert 'hunter2' not in repr(result)
    # Without job parsing nothing is reduced, as before.
    plain = agent.persistence_inventory(time.monotonic() + 5)
    assert 'syslog_ng_options' not in plain['entries'][0]
    # The controller validator is bound to the real paths.
    real = copy.deepcopy(result)
    real['entries'][0]['path'] = DEFAULTS
    real['missing_roots'] = [SYSCONFIG]
    real['scope'] = [DEFAULTS, SYSCONFIG]
    # On a dpkg host the agent also reports package evidence naming the temporary paths; that evidence is
    # covered by tests/test_syslog_ng_dpkg.py.
    real.pop('syslog_ng_dpkg', None)
    persistence.validate(real)
    assert 'syslog_ng_options' not in persistence.metadata(real['entries'][0])


# --- controller validation ------------------------------------------------------------------------

GOOD = {'values': ['--user log'], 'dropped': 0, 'error': None}


@pytest.mark.parametrize('path,report', [
    ('/etc/default/syslog', GOOD),
    (ROOT + '/syslog-ng.conf', GOOD),
    (DEFAULTS, {**GOOD, 'extra': 1}),
    (DEFAULTS, {'values': ['x'], 'dropped': 0}),
    (DEFAULTS, {'values': ['x'], 'dropped': 0, 'error': 'binary'}),
    (DEFAULTS, {'values': None, 'dropped': 1, 'error': 'binary'}),
    (DEFAULTS, {'values': None, 'dropped': 0, 'error': 'other'}),
    (DEFAULTS, {'values': None, 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': 'x', 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': [1], 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': ['a\x00'], 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': ['\ud800'], 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': ['a'] * 65, 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': ['a' * 65537], 'dropped': 0, 'error': None}),
    (DEFAULTS, {'values': [], 'dropped': -1, 'error': None}),
    (DEFAULTS, {'values': [], 'dropped': True, 'error': None}),
])
def test_validator_rejects_malformed_reports(path, report):
    with pytest.raises(ValueError):
        persistence.validate_syslog_ng_options(report, path)


def test_validator_requires_a_regular_file():
    row = entry(DEFAULTS, kind='symlink')
    row['syslog_ng_options'] = dict(GOOD)
    with pytest.raises(ValueError):
        persistence.validate(inventory([row]))


@pytest.mark.parametrize('report', [GOOD, {'values': [], 'dropped': 7, 'error': None},
                                    {'values': None, 'dropped': 0, 'error': 'not_utf8'}])
def test_validator_accepts_agent_shapes(report):
    for path in (DEFAULTS, SYSCONFIG):
        persistence.validate_syslog_ng_options(report, path)


# --- contract over reduced assignments --------------------------------------------------------------

CORPUS = [
    {DEFAULTS: PACKAGED, SYSCONFIG: None},
    {DEFAULTS: b'SYSLOGNG_OPTS="--user log --group adm"\n', SYSCONFIG: None},
    {DEFAULTS: b'SYSLOGNG_OPTS=--no-caps\n', SYSCONFIG: b'SYSLOGNG_OPTS="-u daemon"\n'},
    {DEFAULTS: b'SYSLOGNG_OPTS=--no-caps\n', SYSCONFIG: b'OTHER=1\n'},
    {DEFAULTS: None, SYSCONFIG: b'SYSLOGNG_OPTS="-f /opt/alt.conf"\n'},
    {DEFAULTS: b'SYSLOGNG_OPTS="--syntax-only"\n', SYSCONFIG: None},
    {DEFAULTS: b'SYSLOGNG_OPTS="--bogus"\n', SYSCONFIG: None},
    {DEFAULTS: b'SYSLOGNG_OPTS="--user"\n', SYSCONFIG: None},
    {DEFAULTS: b"SYSLOGNG_OPTS='--user \"x\"'\n", SYSCONFIG: None},
    {DEFAULTS: b'SYSLOGNG_OPTS=\xff\n', SYSCONFIG: b'SYSLOGNG_OPTS=--no-caps\n'},
    {DEFAULTS: b'SYSLOGNG_OPTS=a\x00', SYSCONFIG: None},
    {DEFAULTS: b'SYSLOGNG_OPTS="--chroot /srv --caps cap_net_bind_service"\n'},
    {SYSCONFIG: b'SYSLOGNG_OPTS=""\n'},
    {},
]


@pytest.mark.parametrize('files', CORPUS)
def test_reduced_evaluation_equals_the_text_evaluation(files):
    reports = {p: (None if d is None else reduced(d)) for p, d in files.items()}
    assert syslog_ng_service.evaluate_reduced(reports) == syslog_ng_service.evaluate(files)


# --- Startup Files view ------------------------------------------------------------------------------

def view(entries, **kw):
    return startup_inventory.syslog_ng_service_view(inventory(entries, **kw))


def test_packaged_defaults_run_as_root_from_the_default_configuration():
    out = view([entry(DEFAULTS, PACKAGED)], missing=[SYSCONFIG])
    assert out['status'] == 'starts' and out['complete'] is True
    assert out['account'] == {'user': 'root', 'group': None, 'source': 'package_default'}
    assert out['cfgfile'] == '/etc/syslog-ng/syslog-ng.conf' and out['argv'] == ['/usr/sbin/syslog-ng', '-F']
    assert out['files'] == [{'path': DEFAULTS, 'state': 'reduced'}, {'path': SYSCONFIG, 'state': 'absent'}]
    assert out['gaps'] == [] and out['origin'] == 'not_assessed' and out['authorizes_response'] is False


def test_user_and_group_options_and_sysconfig_precedence():
    out = view([entry(DEFAULTS, b'SECRET=x\nSYSLOGNG_OPTS="--user log"\n'),
                entry(SYSCONFIG, b'SYSLOGNG_OPTS="--user syslog --group adm --no-caps"\n')])
    assert out['account'] == {'user': 'syslog', 'group': 'adm', 'source': 'option'}
    assert out['opts_source'] == SYSCONFIG and out['caps'] == 'disabled' and out['dropped'] == 1
    assert out['complete'] is True and 'x' not in (out['opts'] or '').split()


def test_older_agent_symlink_and_unobserved_files_are_blocking_gaps():
    out = view([entry(DEFAULTS)], missing=[SYSCONFIG])
    assert out['status'] == 'unresolved' and out['complete'] is False
    assert out['files'][0] == {'path': DEFAULTS, 'state': 'not_reported'}
    gap = out['gaps'][0]
    assert gap['kind'] == 'not_reported' and gap['path'] == DEFAULTS and gap['blocking'] is True
    assert 'Update the agent' in gap['detail']
    # The package defaults are not shown while an unobserved file may still set --user or --cfgfile.
    assert out['account'] == {'user': None, 'group': None, 'source': None} and out['cfgfile'] is None
    out = view([entry(DEFAULTS, kind='symlink')], missing=[SYSCONFIG])
    assert out['files'][0]['state'] == 'not_followed' and out['gaps'][0]['kind'] == 'not_followed'
    # An agent from before the option files joined built-in scope did not look for the sysconfig file.
    out = view([entry(DEFAULTS, PACKAGED)], scope=(ROOT,))
    assert out['files'][1] == {'path': SYSCONFIG, 'state': 'not_observed'}
    assert out['gaps'][0]['kind'] == 'not_observed' and out['complete'] is False
    # An incomplete inspection does not prove the file absent.
    out = view([entry(DEFAULTS, PACKAGED)], state='incomplete')
    assert out['files'][1]['state'] == 'not_observed' and out['complete'] is False


def test_refused_rejected_exiting_and_alternate_configurations():
    out = view([entry(DEFAULTS, b'SYSLOGNG_OPTS=\xff\n')], missing=[SYSCONFIG])
    assert out['gaps'][0]['kind'] == 'invalid_utf8' and out['argv'] is None and out['status'] == 'unresolved'
    assert out['account']['user'] is None and out['cfgfile'] is None
    out = view([entry(DEFAULTS, b'SYSLOGNG_OPTS=--bogus\n')], missing=[SYSCONFIG])
    assert out['status'] == 'rejected' and out['reject_reason'] == 'unknown option --bogus'
    out = view([entry(DEFAULTS, b'SYSLOGNG_OPTS=--syntax-only\n')], missing=[SYSCONFIG])
    assert out['status'] == 'exits'
    out = view([entry(DEFAULTS, b'SYSLOGNG_OPTS="-f /opt/alt.conf"\n')], missing=[SYSCONFIG])
    assert out['cfgfile'] == '/opt/alt.conf' and out['gaps'][0]['kind'] == 'alternate_config' and not out['complete']


def test_startup_inventory_api_attaches_the_view_to_option_file_rows(admin):
    report = inventory([entry(ROOT + '/syslog-ng.conf'), entry(DEFAULTS, b'SYSLOGNG_OPTS="--user log"\n')],
                       missing=[SYSCONFIG])
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time(), report={'persistence': report}))
        s.commit()
    response = admin.get('/api/hosts/one/security/startup-inventory')
    assert response.status_code == 200, response.text
    rows = {r['path']: r for r in response.json()['items']}
    row = rows[DEFAULTS]
    assert row['syslog_ng_options_state'] == 'reduced'
    assert row['syslog_ng_service']['account']['user'] == 'log' and row['syslog_ng_service']['complete'] is True
    assert 'syslog_ng_service' not in rows[ROOT + '/syslog-ng.conf']
    assert 'syslog_ng_options' not in row


def test_coverage_gap_describes_the_evaluated_command_line():
    gap = next(g for g in startup_inventory.GAPS if g.startswith('syslog-ng:'))
    assert 'SYSLOGNG_OPTS values' in gap and '--user/--group' in gap and 'program() sources and destinations' in gap
