import shutil
import subprocess

import pytest

from app import startup_inventory
from tests.test_clamav_rules import FRESHCLAM, entry, store, stored_inventory

DIRECTORY = '/etc/clamav/onupdateexecute.d'


def script(name, mode=0o755):
    row = entry(DIRECTORY + '/' + name, '', parsed=False)
    row['mode'] = mode
    return row


def test_inspection_separates_directory_and_config(admin):
    data = stored_inventory({FRESHCLAM: 'OnErrorExecute /usr/bin/run-parts ' + DIRECTORY + '/\n'},
                            others=[script('01-demo'), script('off', 0o644), script('x.old'),
                                    entry(DIRECTORY + '/link', '', parsed=False, kind='symlink')])
    store(data)
    rows = admin.get('/api/hosts/one/security/startup-inventory').json()['items']
    labels = {r['path'].split('/')[-1]: r['freshclam_script'] for r in rows if 'freshclam_script' in r}
    assert labels['01-demo']['directives'] == ['OnErrorExecute']
    assert labels['01-demo']['selection'] == 'candidate'
    assert not labels['01-demo']['authorizes_response']
    assert labels['off']['selection'] == 'no_execute_bit'
    assert labels['link']['selection'] == 'unknown_target'
    assert labels['x.old']['selection'] == 'name_excluded'


@pytest.mark.parametrize('command', ['', 'Example\nOnUpdateExecute run-parts ' + DIRECTORY,
                                     'OnUpdateExecute run-parts ' + DIRECTORY + ' && true',
                                     'OnUpdateExecute run-parts --test ' + DIRECTORY,
                                     'OnUpdateExecute run-parts /etc/clamav/onerrorexecute.d'])
def test_no_false_reference(command):
    data = stored_inventory({FRESHCLAM: command + '\n'}, others=[script('x'), script('sub/item')])
    records = startup_inventory.freshclam_scripts(data)
    assert list(records) == [DIRECTORY + '/x']
    assert not records[DIRECTORY + '/x']['directives']


@pytest.mark.skipif(not shutil.which('run-parts'), reason='native run-parts required')
def test_native_default_selection(tmp_path):
    files = [script(n) for n in ('a', '_ok', '01-try', '.hidden', 'x.old', 'with space')] + [script('off', 0o644)]
    for row in files:
        path = tmp_path / row['path'].split('/')[-1]
        path.write_text('#!/bin/sh\nexit 1\n')
        path.chmod(row['mode'])
    actual = subprocess.check_output(['run-parts', '--test', str(tmp_path)], timeout=5, text=True)
    result = startup_inventory.freshclam_scripts(stored_inventory({}, others=files))
    assert sorted(actual.splitlines()) == sorted(str(tmp_path / p.split('/')[-1]) for p, r in result.items()
                                                 if r['selection'] == 'candidate')
