"""Samba printing commands (#1580 increment 6).

Each expected result replays Ubuntu 24.04 ``testparm -s -v`` (``samba 2:4.19.5``) on the same text; the
live differential reruns that comparison where ``testparm`` is installed.
"""
import os
import random
import shutil
import subprocess

import pytest

from app import samba_commands as sc


def printing(text):
    r = sc.analyze(text)
    assert r['loads'], r['reject_reason']
    return {(c['share'], c['parameter']): c for c in r['commands'] if c['parameter'] in sc.PRINT_COMMANDS}


def test_default_cups_backend_runs_no_print_commands():
    assert printing('[p]\nprintable = yes\nprint command = /bin/x %s\n') == {}
    assert printing('[p]\nprintable = yes\nprinting = iprint\nlpq command = /bin/q\n') == {}


def test_share_printing_resets_its_type_commands_and_later_values_win():
    got = printing('[p]\nprintable = yes\nprint command = /x %s\nprinting = BSD\n')
    assert {k[1]: c['command'] for k, c in got.items()} == {
        'print command': "lpr -r -P'%p' %s", 'lpq command': "lpq -P'%p'", 'lprm command': "lprm -P'%p' %j"}
    c = got[('p', 'print command')]
    assert c['printing'] == 'bsd' and c['value_source'] == 'printing_default' and c['line'] == 4
    assert c['account'] == 'connecting_user' and c['trigger'] == 'print_job_submit'
    got = printing('[p]\nprintable = yes\nprinting = bsd\nprint command = /x %s\n')
    assert got[('p', 'print command')]['command'] == '/x %s' and got[('p', 'print command')]['value_source'] == 'configured'


def test_type_reset_keeps_commands_its_type_does_not_list():
    got = printing('[global]\nlppause command = /bin/c1 %p\n[p1]\nprintable = yes\nprinting = nt\n')
    assert got[('p1', 'lppause command')]['command'] == '/bin/c1 %p'
    assert got[('p1', 'print command')]['command'] == "lpr -r -P'%p' %s"


def test_global_printing_changes_only_the_type():
    got = printing('[global]\nprinting = bsd\n[b]\nprintable = yes\n')
    assert {k[1]: (c['command'], c['value_source'], c['file']) for k, c in got.items()} == {
        'lpq command': ('%p', 'built_in_default', None)}
    got = printing('[global]\nprinting = bsd\nprint command = /g %s\n[b]\nprintable=yes\nprinting=sysv\n')
    assert got[('b', 'print command')]['command'] == 'lp -c -d%p %s; rm %s'
    assert got[('b', 'queuepause command')]['command'] == 'disable %p'


def test_printers_section_is_printable_and_copy_takes_reset_commands():
    got = printing('[p1]\nprinting = sysv\nprint ok = yes\n[printers]\nprinting = bsd\n')
    assert ('printers', 'print command') in got and got[('printers', 'print command')]['template'] == 'printers'
    assert got[('p1', 'print command')]['command'] == 'lp -c -d%p %s; rm %s'
    # copy takes the source's reset values; the copying share keeps its own printing type.
    got = printing('[a]\nprintable=yes\nprinting=bsd\n[b]\nprinting=sysv\ncopy=a\n')
    assert got[('b', 'print command')]['command'] == "lpr -r -P'%p' %s" and got[('b', 'print command')]['printing'] == 'sysv'
    assert got[('b', 'print command')]['copied_from'] == 'a'
    # A printing reset does not mark the commands as set, but an explicit value set before it stays explicit.
    got = printing('[a]\nprintable=yes\nprint command=/a\n[b]\nprint command=/b\nprinting=bsd\ncopy=a\n')
    assert got[('b', 'print command')]['command'] == "lpr -r -P'%p' %s"
    # A [printers] section made printable at its end makes a share copying it printable.
    got = printing('[PRINTERS]\nprint command = /c6\n[p1]\nprinting = bsd\ncopy = PRINTERS\n')
    assert got[('p1', 'print command')]['command'] == '/c6'


def test_not_printable_and_ipc_shares_run_nothing():
    assert printing('[p]\nprintable = no\nprinting = bsd\n') == {}
    assert printing('[IPC$]\nprintable = yes\nprinting = bsd\n') == {}


@pytest.mark.parametrize('value', ['bogus', '', 'test', 'vlp'])
def test_unknown_printing_rejects_the_file(value):
    r = sc.analyze(f'[p]\nprintable = yes\nprinting = {value}\n')
    assert not r['loads'] and r['commands'] == []
    assert not value or value not in (r['reject_reason'] or '').replace('printing', '')
    assert not sc.analyze('[p]\nprintable = maybe\n')['loads']


CMDS = list(sc.PRINT_COMMANDS)
TYPES = ['bsd', 'sysv', 'cups', 'iprint', 'lprng', 'qnx', 'hpux', 'aix', 'plp', 'nt', 'os2', 'BSD', 'Cups']


def _random_text(rng):
    out, names = [], []
    for _ in range(rng.randint(1, 5)):
        if rng.random() < 0.3:
            out.append('[global]')
        else:
            n = rng.choice(['p1', 'p2', 'printers', 'PRINTERS', 'q', 'P1', 'IPC$'])
            out.append(f'[{n}]')
            names.append(n)
        for _ in range(rng.randint(0, 5)):
            k = rng.random()
            if k < 0.25:
                out.append(f'printing = {rng.choice(TYPES)}')
            elif k < 0.45:
                out.append(f'{rng.choice(["printable", "print ok", "PrintAble"])} = {rng.choice(["yes", "no"])}')
            elif k < 0.55 and names and out[-1] != '[global]':
                out.append(f'copy = {rng.choice(names)}')
            else:
                out.append(f'{rng.choice(CMDS)} = /bin/c{rng.randint(0, 9)} %p')
    return '\n'.join(out) + '\n'


def _native(path):
    p = subprocess.run(['testparm', '-s', '-v', str(path)], capture_output=True, text=True, timeout=30)
    if 'Error loading services' in p.stderr + p.stdout:
        return None
    secs, cur = {}, None
    for line in p.stdout.splitlines():
        if line.startswith('['):
            cur = line[1:line.index(']')]
            secs[cur] = {}
        elif cur and '=' in line:
            k, v = line.strip().split('=', 1)
            secs[cur][k.strip()] = v.strip()
    g, out = secs.pop('global'), set()
    for name, ps in secs.items():
        def eff(k):
            return ps.get(k, g.get(k, ''))
        if name.upper() in ('IPC$', 'ADMIN$') or eff('printable') != 'Yes' or eff('printing') in ('cups', 'iprint'):
            continue
        out |= {(name.lower(), c, eff(c)) for c in CMDS if eff(c)}
    return out


@pytest.mark.skipif(shutil.which('testparm') is None, reason='testparm not installed')
def test_live_testparm_printing_differential(tmp_path):
    rng = random.Random(1580)
    path = tmp_path / 'smb.conf'
    loaded = 0
    for _ in range(int(os.environ.get('SAMBA_PRINT_CASES', '300'))):
        text = _random_text(rng)
        path.write_text(text)
        native, r = _native(path), sc.analyze(text)
        assert r['loads'] == (native is not None), text
        if native is None:
            continue
        loaded += 1
        ours = {(c['share'].lower(), c['parameter'], c['command']) for c in r['commands'] if c['parameter'] in CMDS}
        assert ours == native, text
    assert loaded > 50
