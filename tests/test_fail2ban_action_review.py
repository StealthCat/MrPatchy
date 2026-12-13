import pytest

from app import fail2ban_actions, persistence, startup_ai, startup_inventory
from target import agent
from tests.test_fail2ban_reduction import B, entry, inventory, reduce


JAIL = B + '/jail.conf'
ACTION = B + '/action.d/sample.conf'
COMMON = B + '/action.d/shared.conf'


def receipt():
    reports = reduce({JAIL: '[demo]\nenabled=true\nfilter=\naction=sample[port=ssh]\n'})
    inv = inventory([entry(JAIL, reports[JAIL]), entry(ACTION), entry(COMMON)])
    inv['fail2ban_actions'] = {
        ACTION: agent.reduce_fail2ban_action(b'[INCLUDES]\nbefore=shared.conf\n[Definition]\nactionban=echo <port> <ip>\n'),
        COMMON: agent.reduce_fail2ban_action(b'[Definition]\nactionstop=echo private-text\n')}
    persistence.validate(inv)
    return inv


def test_file_review_uses_loaded_includes_and_keeps_text_local():
    inv = receipt()
    view = startup_inventory.fail2ban_view(inv)
    item = view['jails'][0]['actions'][0]
    assert item['files'] == [COMMON, ACTION]
    resolution = item['resolution']
    assert resolution['commands'] == {'actionban': 'echo ssh <ip>', 'actionstop': 'echo private-text'}
    assert resolution['runtime_tags']['actionban'] == ['ip']
    plan = startup_ai.action_review(view, COMMON)
    assert plan['actions'][0]['templates'] == ['actionban', 'actionstop']
    assert 'private-text' not in repr(plan) and 'ssh' not in repr(plan)
    assert startup_ai.action_review(view, JAIL)['actions'] == []


@pytest.mark.parametrize('sensitive', ['password = sensitive', 'actionban = https://u:sensitive@local',
                                       'actionban = echo token=sensitive', 'api_key = sensitive'])
def test_refused_secrets_block_resolution(sensitive):
    inv = receipt()
    data = agent.reduce_fail2ban_action(('[Definition]\n' + sensitive).encode())
    assert data['error'] == 'value_redacted' and 'sensitive' not in repr(data)
    inv['fail2ban_actions'][COMMON] = data
    persistence.validate(inv)
    result = startup_inventory.fail2ban_view(inv)
    assert not result['complete']
    assert result['jails'][0]['actions'][0]['resolution'] == {'complete': False, 'reason': 'value_redacted'}


@pytest.mark.parametrize('bad', ['path', 'missing', 'section', 'symlink', 'null'])
def test_controller_rejects_invalid_definition(bad):
    inv = receipt()
    reports = inv['fail2ban_actions']
    if bad == 'path':
        reports[JAIL] = reports.pop(ACTION)
    if bad == 'missing':
        reports[ACTION + '.local'] = reports.pop(ACTION)
    if bad == 'section':
        reports[ACTION]['sections'][0][0] = 'Extra'
    if bad == 'symlink':
        inv['entries'][1] = entry(ACTION, kind='symlink')
    if bad == 'null':
        reports[ACTION]['sections'][0][1][0][1] = None
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_older_reports_and_action_limits():
    inv = receipt()
    del inv['fail2ban_actions']
    old = startup_inventory.fail2ban_view(inv)
    assert not old['complete'] and not old['jails'][0]['actions'][0]['resolution']
    inv = receipt()
    inv['entries'][0]['fail2ban'] = reduce({JAIL: '[demo]\nenabled=true\nfilter=\naction=' + ' '.join(
        'sample' for _ in range(65)) + '\n'})[JAIL]
    view = startup_inventory.fail2ban_view(inv)
    assert any(g['code'] == 'action_review_limit' for g in view['gaps'])


def test_family_override_with_known_and_unknown_tags():
    inv = receipt()
    inv['fail2ban_actions'][ACTION] = agent.reduce_fail2ban_action(
        b'[Definition]\nactionban = <tool> <known/port> <port> <ip>\n'
        b'[Init]\ntool = v4\nport = original\n[Init?family=inet6]\ntool = v6\n')
    resolution = startup_inventory.fail2ban_view(inv)['jails'][0]['actions'][0]['resolution']
    assert resolution['families']['inet4']['actionban'] == 'v4 original ssh <ip>'
    assert resolution['families']['inet6']['actionban'] == 'v6 original ssh <ip>'


def test_upstream_actionreader_when_installed(monkeypatch):
    """Optional differential against fail2ban 1.0.2, without starting the server or executing actions."""
    import os
    from pathlib import Path
    if 'MRPATCHY_FAIL2BAN_CONFIG' not in os.environ:
        pytest.skip('requires upstream fail2ban 1.0.2 and its config directory')
    from fail2ban.client.actionreader import ActionReader
    from fail2ban.version import version
    from fail2ban.server.action import CommandAction, ADD_REPL_TAGS
    for key in ('fq-hostname', 'sh-hostname'):
        monkeypatch.delitem(ADD_REPL_TAGS, key, raising=False)
    assert version == '1.0.2'
    root = Path(os.environ['MRPATCHY_FAIL2BAN_CONFIG']).resolve()
    files = {B + '/' + p.relative_to(root).as_posix(): p.read_text(encoding='utf8')
             for p in (root / 'action.d').glob('*.conf')}
    assert len(files) == 63
    for path in sorted(files):
        name = Path(path).stem
        reader = ActionReader(name, 'sshd', {}, basedir=str(root))
        assert reader.read()
        reader.getOptions({})
        result = fail2ban_actions.resolve(files, [], 'sshd', name, observed_trees=[B])
        assert result['stream'] == reader.convert(), name

        values = {**result['properties'], **result['commands']}
        for family, commands in fail2ban_actions.family_templates(result).items():
            for key, template in commands.items():
                expected = CommandAction.replaceTag('<'+key+'>', values, conditional='family='+family)
                assert template == expected, (name, family, key)
        reduced = agent.reduce_fail2ban_action(files[path].encode())
        persistence.validate_fail2ban_actions({'entries': [entry(path)], 'fail2ban_actions': {path: reduced}})
        if reduced['parsed']:
            assert agent.reduce_fail2ban_action(startup_inventory.fail2ban_text(reduced).encode()) == reduced
        else:
            assert reduced['error'] == 'value_redacted'
