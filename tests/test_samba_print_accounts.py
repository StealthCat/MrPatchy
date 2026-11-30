"""The account each Samba printing command runs as (#1580 increment 8).

Every expectation replays native Ubuntu 24.04 ``smbd 4.19.5-Ubuntu`` (``samba 2:4.19.5+dfsg-4ubuntu9.8``) runs on a
loopback port with ``printing = bsd`` and programs that record ``/proc/self/status``:

* ``smbclient print`` as guest (nobody, 65534) and as ``alice`` (1601): ``print command`` ran from rpcd_spoolss as
  65534/1601 on a plain share, 1/1 with ``force user = daemon`` and uid 0 with the user's own gid for
  ``admin users``. ``lpq command`` ran as 0/0 from samba-bgqd and as that same share account from rpcd_spoolss.
* SPOOLSS ``SetJob`` pause/resume/delete authenticated as ``alice`` ran ``lppause``/``lpresume``/``lprm command`` as
  1601/1601 on a share with ``admin users = alice`` and on one with ``force user = daemon``.
* SPOOLSS ``SetPrinter`` pause/resume by ``alice`` holding SePrintOperatorPrivilege ran ``queuepause``/
  ``queueresume command`` as 0/0 on plain, forced and admin-users shares.
"""
import pytest

from app import samba_commands as sc

BASE = '[global]\nprinting = bsd\n' + ''.join(f'{n} = /rec {n}\n' for n in sc.PRINT_COMMANDS)


def cmds(text, **kw):
    r = sc.analyze(BASE + text, **kw)
    assert r['loads'], r['reject_reason']
    return r, {(c['share'], c['parameter']): c for c in r['commands'] if c['parameter'] in sc.PRINT_COMMANDS}


def test_every_printing_command_has_an_observed_account():
    assert set(sc.PRINT_ACCOUNTS) == set(sc.PRINT_COMMANDS)
    _, got = cmds('[p]\nprintable = yes\n')
    assert {k[1]: c['account'] for k, c in got.items()} == {
        'print command': 'connecting_user', 'lpq command': 'root',
        'lprm command': 'authenticated_client', 'lppause command': 'authenticated_client',
        'lpresume command': 'authenticated_client',
        'queuepause command': 'root', 'queueresume command': 'root'}
    assert got[('p', 'lpq command')]['also_account'] == 'connecting_user'
    assert all(c['account'] != 'not_assessed' for c in got.values())


def test_force_user_applies_to_print_and_lpq_but_not_job_control():
    r, got = cmds('[p]\nprintable = yes\nforce user = daemon\n', force_user_uids={('/etc/samba/smb.conf', 'daemon'): 1})
    assert r['complete']
    print_cmd, lpq = got[('p', 'print command')], got[('p', 'lpq command')]
    assert (print_cmd['account'], print_cmd['forced_user']) == ('forced_user', 'daemon')
    assert (lpq['account'], lpq['also_account'], lpq['forced_user']) == ('root', 'forced_user', 'daemon')
    for name in ('lprm command', 'lppause command', 'lpresume command'):
        assert (got[('p', name)]['account'], got[('p', name)]['forced_user']) == ('authenticated_client', None)
    assert got[('p', 'queuepause command')]['forced_user'] is None


def test_admin_users_makes_print_root_but_not_job_control():
    r, got = cmds('[p]\nprintable = yes\nadmin users = alice\n')
    assert got[('p', 'print command')]['root_for_admin_users'] == 'alice'
    assert got[('p', 'lpq command')]['root_for_admin_users'] == 'alice'
    assert got[('p', 'lprm command')]['root_for_admin_users'] is None
    roots = {c['parameter'] for c in r['root_commands']}
    assert roots == {'print command', 'lpq command', 'queuepause command', 'queueresume command'}


def test_job_control_never_counts_as_root():
    r, _ = cmds('[p]\nprintable = yes\n')
    assert {c['parameter'] for c in r['root_commands']} == {'lpq command', 'queuepause command', 'queueresume command'}


def test_force_user_to_root_makes_print_root():
    _, got = cmds('[p]\nprintable = yes\nforce user = root\n')
    assert got[('p', 'print command')]['account'] == 'root'
    assert got[('p', 'lpq command')]['also_account'] == 'root'


@pytest.mark.parametrize('observed', [None, {}])
def test_unresolved_force_user_is_a_blocking_gap_for_share_account_commands(observed):
    kw = {} if observed is None else {'force_user_uids': observed}
    r, got = cmds('[p]\nprintable = yes\nforce user = ghost\n', **kw)
    assert not r['complete']
    assert {g['code'] for g in r['gaps']} == {'unresolved_force_user'}
    assert any('print command' in g['detail'] for g in r['gaps'])
    assert got[('p', 'print command')]['account'] == 'not_assessed'
    assert got[('p', 'lpq command')]['also_account'] == 'not_assessed'
    assert got[('p', 'lprm command')]['account'] == 'authenticated_client'


def test_job_control_alone_does_not_need_force_user():
    text = '[global]\nprinting = bsd\nlpq command =\nprint command =\n[p]\nprintable = yes\nforce user = ghost\nlprm command = /rec\n'
    r = sc.analyze(text, force_user_uids={})
    assert r['complete'], r['gaps']
    assert [c['account'] for c in r['commands']] == ['authenticated_client']


def test_samba_view_keeps_also_account():
    from app import startup_inventory
    assert "'also_account'" in open(startup_inventory.__file__).read()
