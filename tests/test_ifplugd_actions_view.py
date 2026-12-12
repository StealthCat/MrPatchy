"""ifplugd action evaluation from stored Startup Files metadata (#1377 increment 8).

Agents already hash every file under /etc/ifplugd as startup scope. The controller runs app/ifplugd_actions over
that stored metadata, for the default -r program: whether /etc/ifplugd/ifplugd.action is the shipped script and
which /etc/ifplugd/action.d programs run-parts runs, in which order. These tests check the stock install, custom
and skipped entries, the fail-closed states (symlinks, unrecorded files, incomplete receipts, an empty or missing
action.d) and the Startup Files API row.
"""
import pytest

from app import ifplugd_actions as ia, persistence, startup_inventory as si

RUN = ia.DEFAULT_RUN
D = ia.ACTION_D
SCOPE = ['/etc/crontab', '/etc/ifplugd']


def row(path, mode=0o755, kind='regular', sha256='a' * 64):
    out = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1}
    if kind == 'symlink':
        out['target'] = '/elsewhere'
    else:
        out['sha256'] = sha256
    return out


STOCK = [row(RUN, sha256=ia.SHIPPED_SHA256[RUN]), row(D + '/ifupdown', sha256=ia.SHIPPED_SHA256[ia.IFUPDOWN_ACTION])]


def inventory(entries, missing=(), state='collected', gaps=(), scope=SCOPE):
    inv = {'scope': list(scope), 'state': state, 'entries': entries, 'gaps': list(gaps), 'skipped': len(gaps),
           'missing_roots': list(missing)}
    persistence.validate(inv)
    return inv


def codes(view):
    return [g['code'] for g in view['gaps'] if g['blocking']]


def paths(view, event):
    return [p['path'] for p in view['events'][event]['run_parts']['programs']]


def test_stock_install_runs_ifupdown_through_run_parts():
    view = si.ifplugd_actions_view(inventory(STOCK))
    assert view['run_state'] == 'stock_action' and view['complete'] is True and codes(view) == []
    up = view['events']['up']
    assert up['argv'] == [RUN, '<interface>', 'up'] and up['account'] == 'root'
    program = up['run_parts']['programs'][0]
    assert program['path'] == D + '/ifupdown' and program['shipped'] is True
    assert program['runs'] == [{'argv': ['/sbin/ifup', '<interface>'], 'account': 'root'}]
    assert view['events']['down']['run_parts']['programs'][0]['runs'][0]['argv'] == ['/sbin/ifdown', '<interface>']
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed'
    # The daemon's own ARGS are not joined, which is stated but does not block the default-program result.
    assert [g['code'] for g in view['gaps']] == ['daemon_args_not_joined']


def test_custom_programs_are_ordered_and_skips_explained():
    entries = [*STOCK, row(D + '/50-notify', sha256='b' * 64), row(D + '/10-vpn', sha256='c' * 64),
               row(D + '/off', mode=0o644), row(D + '/note.sh'), row(D + '/sub/inner')]
    view = si.ifplugd_actions_view(inventory(entries))
    assert paths(view, 'up') == [D + '/10-vpn', D + '/50-notify', D + '/ifupdown']
    assert paths(view, 'down') == [D + '/ifupdown', D + '/50-notify', D + '/10-vpn']
    custom = view['events']['up']['run_parts']['programs'][0]
    assert custom['shipped'] is False and custom['argv'] == [D + '/10-vpn', '<interface>', 'up']
    skipped = {s['name']: s['reason'] for s in view['events']['up']['run_parts']['skipped']}
    assert skipped == {'off': 'not_executable', 'note.sh': 'name_not_matched', 'sub': 'directory'}
    assert view['complete'] is True and view['events']['up']['always_fails'] is False


def test_modified_action_script_is_a_custom_root_program():
    view = si.ifplugd_actions_view(inventory([row(RUN, sha256='d' * 64), STOCK[1]]))
    assert view['run_state'] == 'custom_program' and view['complete'] is False
    assert codes(view) == ['run_target_not_modelled']
    assert view['events']['up']['argv'] == [RUN, '<interface>', 'up'] and 'run_parts' not in view['events']['up']


@pytest.mark.parametrize('entries,missing,state', [
    ([row(RUN, mode=0o644, sha256=ia.SHIPPED_SHA256[RUN]), STOCK[1]], (), 'exec_fails'),
    ([STOCK[1]], (), 'exec_fails'),
    ([row(RUN + '/x'), STOCK[1]], (), 'exec_fails'),
])
def test_unrunnable_action_script_fails_every_event(entries, missing, state):
    view = si.ifplugd_actions_view(inventory(entries, missing))
    assert view['run_state'] == state and view['events'] == {} and view['complete'] is True


def test_missing_ifplugd_directory_is_proven_only_by_a_missing_root():
    view = si.ifplugd_actions_view(inventory([], missing=['/etc/ifplugd']))
    assert view['run_state'] == 'exec_fails' and view['complete'] is True


@pytest.mark.parametrize('entries,code', [
    ([row(RUN, kind='symlink'), STOCK[1]], 'symlink_not_followed'),
    ([STOCK[0], row(D + '/vpn', kind='symlink')], 'symlink_not_followed'),
    ([STOCK[0]], 'empty_or_absent'),
])
def test_unobserved_metadata_is_a_blocking_gap(entries, code):
    view = si.ifplugd_actions_view(inventory(entries))
    assert code in codes(view) and view['complete'] is False


def test_symlinked_action_d_entry_is_reported_as_uncertain():
    view = si.ifplugd_actions_view(inventory([*STOCK, row(D + '/vpn', kind='symlink')]))
    programs = view['events']['up']['run_parts']['programs']
    assert {'path': D + '/vpn', 'certain': False} in programs
    assert 'action_entry_unobserved' in codes(view)


def test_listing_needs_a_receipt_that_covers_action_d():
    unrelated = si.ifplugd_actions_view(inventory(STOCK, state='incomplete', gaps=['/etc/crontab: File exceeds 1 MiB inventory limit']))
    assert unrelated['complete'] is True
    for gap in (D + '/big: File exceeds 1 MiB inventory limit', '/etc/ifplugd: Directory changed',
                'Inventory: Persistence inventory budget exhausted', D + ': Non-regular entry excluded'):
        view = si.ifplugd_actions_view(inventory(STOCK, state='incomplete', gaps=[gap]))
        assert 'listing_unobserved' in codes(view), gap
    hidden = inventory(STOCK, state='incomplete', gaps=['/etc/crontab: x'])
    hidden['skipped'] = 51
    assert 'listing_unobserved' in codes(si.ifplugd_actions_view(hidden))
    out_of_scope = si.ifplugd_actions_view(inventory([STOCK[0]], scope=['/etc/crontab', RUN]))
    assert 'listing_unobserved' in codes(out_of_scope)


def test_unrecorded_action_script_outside_a_complete_listing_is_unobserved():
    view = si.ifplugd_actions_view(inventory([STOCK[1]], state='incomplete', gaps=['/etc/ifplugd: Directory changed']))
    assert 'file_not_recorded' in codes(view) and 'run_target_unobserved' in codes(view)
    assert view['run_state'] is None and view['complete'] is False


def test_locale_dependent_order_is_not_stated():
    entries = [*STOCK, row(D + '/Zed'), row(D + '/alpha')]
    view = si.ifplugd_actions_view(inventory(entries))
    assert 'order_locale_dependent' in codes(view)
    assert view['events']['up']['run_parts']['order'] == 'unresolved'


def test_startup_files_api_carries_the_evaluation(admin):
    from tests.test_dhcpd_scope import store
    inv = {'scope': ['/etc/ifplugd'], 'state': 'collected', 'entries': [*STOCK, row(D + '/zz-<img src=x>', sha256='e' * 64)],
           'gaps': [], 'skipped': 0, 'missing_roots': []}
    store(inv, inv)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    item = next(r for r in body['items'] if r['path'] == RUN)
    view = item['ifplugd_actions']
    assert view['run_state'] == 'stock_action' and view['authorizes_response'] is False
    assert paths(view, 'up') == [D + '/ifupdown']
    assert {'name': 'zz-<img src=x>', 'reason': 'name_not_matched'} in view['events']['up']['run_parts']['skipped']
    assert all('ifplugd_actions' not in r for r in body['items'] if r['path'] != RUN)


def test_startup_files_api_uses_an_action_d_row_without_the_action_script(admin):
    from tests.test_dhcpd_scope import store
    inv = {'scope': ['/etc/ifplugd'], 'state': 'collected', 'entries': [STOCK[1]], 'gaps': [], 'skipped': 0,
           'missing_roots': []}
    store(inv, inv)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    assert next(r for r in body['items'] if r['path'] == D + '/ifupdown')['ifplugd_actions']['run_state'] == 'exec_fails'


INJECTED = '<img src=x onerror=window.__ifpActInjected=true>'


def browser_fixture_views():
    """The views tests/ui_startup_ifplugd_actions.cjs renders (#1377 increment 10)."""
    return {
        'stock': si.ifplugd_actions_view(inventory([
            *STOCK, row(D + '/50-notify', sha256='b' * 64), row(D + '/10-vpn', sha256='c' * 64),
            row(D + '/off', mode=0o644), row(D + '/' + INJECTED), row(D + '/sub/inner')])),
        'custom': si.ifplugd_actions_view(inventory([row(RUN, sha256='d' * 64), STOCK[1]])),
        'fails': si.ifplugd_actions_view(inventory([row(RUN, mode=0o644, sha256=ia.SHIPPED_SHA256[RUN]), STOCK[1]])),
        'link': si.ifplugd_actions_view(inventory([STOCK[0], row(D + '/ifupdown', kind='symlink')])),
        'unknown': si.ifplugd_actions_view(inventory([STOCK[1]], state='incomplete',
                                                     gaps=['/etc/ifplugd: read refused'])),
    }


def test_browser_fixtures_match_the_view():
    # The browser test renders these exact API views, so a view change must update the fixtures with it.
    import json
    import pathlib
    import re
    source = (pathlib.Path(__file__).parent / 'ui_startup_ifplugd_actions.cjs').read_text(encoding='utf-8')
    fixtures = json.loads(re.search(r'^const VIEWS=(\{.*\});$', source, re.M).group(1))
    assert fixtures == browser_fixture_views()
