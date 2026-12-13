"""Drift guard for docs/CAPABILITY_MATRIX.md (#2716, part of #347).

The matrix must never present an unmerged PR as delivered, and must index each
issue in exactly one row.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
MATRIX = (ROOT / 'docs' / 'CAPABILITY_MATRIX.md').read_text(encoding='utf-8')
CHANGELOG = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
STARTUP = '## Startup Files contract roadmap issues'
ROW = re.compile(r'^\| \[#(\d+)\]\(https://github\.com/StealthCat/MrPatchy/issues/\1\) \|', re.M)
PR = re.compile(r'\[PR #(\d+)\]\(https://github\.com/StealthCat/MrPatchy/pull/(\d+)\) \(v([\d.]+)\)')


def startup_section():
    start = MATRIX.index(STARTUP)
    end = MATRIX.index('\n## ', start + 1)
    return MATRIX[start:end]


def cells(line):
    return [cell.strip() for cell in line.strip().strip('|').split(' | ')]


def startup_rows():
    return [cells(line) for line in startup_section().splitlines() if ROW.match(line)]


def changelog_version(pr):
    """Release heading of the changelog item whose own link is PR #pr."""
    version = None
    for line in CHANGELOG.splitlines():
        heading = re.match(r'## \[?v?([\d.]+)', line)
        if heading:
            version = heading.group(1)
        elif re.match(r'\d+\. \[PR #%d\]' % pr, line):
            return version
    return None


def test_every_issue_row_is_unique_across_the_matrix():
    numbers = ROW.findall(MATRIX)
    duplicates = sorted({n for n in numbers if numbers.count(n) > 1}, key=int)
    assert not duplicates


def test_startup_section_indexes_contract_issues_in_order():
    rows = startup_rows()
    numbers = [int(row[0][2:row[0].index(']')]) for row in rows]
    assert len(rows) == 30
    assert numbers == sorted(numbers)
    assert all(1237 <= n <= 1932 for n in numbers)
    for row in rows:
        assert len(row) == 6, row[0]
        issue = row[0].split(']')[0][2:]
        delivered = {'1263': '3001', '1271': '3003', '1377': '2991', '1390': '2997', '1405': '3013', '1551': '3011', '1624': '3005', '1874': '3009', '1532': '3015', '1603': '3017', '1632': '3021'}
        if issue in delivered:
            assert row[2] == 'Delivered'
            assert delivered[issue] in {number for number, _, _ in PR.findall(row[3])}
            assert f'checkpoints/{issue}.md' in row[5]
        else:
            assert row[2] in {'Partial', 'Partial (unwired)'}, row[0]


def test_startup_merged_slices_are_released_changelog_items():
    for row in startup_rows():
        merged = PR.findall(row[3])
        assert merged, row[0]
        for pr, link, version in merged:
            assert pr == link
            assert changelog_version(int(pr)) == version, (row[0], pr)


def test_in_review_prs_are_not_presented_as_released():
    for row in startup_rows():
        assert not PR.search(row[4]), row[0]
        assert row[4] == 'None.' or row[4].startswith('[PR #'), row[0]


def test_unwired_rows_name_contracts_with_no_startup_files_import():
    evaluation = (ROOT / 'app' / 'startup_inventory.py').read_text(encoding='utf-8')
    evaluation += (ROOT / 'app' / 'persistence.py').read_text(encoding='utf-8')
    unwired = {
        '1237': 'tuned_profiles',
        '1887': 'exim_commands', '1932': 'mercurial_system_config',
    }
    status = {row[0][2:row[0].index(']')]: row[2] for row in startup_rows()}
    assert {n for n, s in status.items() if s == 'Partial (unwired)'} == set(unwired)
    for module in unwired.values():
        imported = r'(from \. import[^\n]*\b{0}\b|from \.{0} import|\b{0}\.\w+\()'.format(module)
        assert not re.search(imported, evaluation), module


def test_newly_connected_evaluators_have_runtime_calls_and_release_evidence():
    evaluation = (ROOT / 'app' / 'startup_inventory.py').read_text(encoding='utf-8')
    rows = {row[0].split(']')[0][2:]: row for row in startup_rows()}
    for issue, call, pr in (
        ('1271', 'cloud_init_scripts.assess(', '2145'),
        ('1405', 'gdm_scripts.evaluate(', '2148'),
        ('1874', 'dbus_system_activation.assess(', '2127'),
    ):
        assert call in evaluation
        assert rows[issue][2] == ('Delivered' if issue in ('1271', '1405', '1874') else 'Partial')
        assert pr in {number for number, _, _ in PR.findall(rows[issue][3])}


def test_roadmap_history_is_separate_from_current_coverage():
    current, history = MATRIX.split('## Closed roadmap history from #512 onward')
    assert {'513', '515', '702', '1969'} <= set(ROW.findall(current))
    archived = [int(n) for n in ROW.findall(history)]
    assert archived == sorted(archived)
    assert {512, 570, 2717, 2757} <= set(archived)
    for line in history.splitlines():
        if ROW.match(line):
            assert len(cells(line)) == 3
            assert cells(line)[-1] in {'Closed', 'Retired'}


def test_release_evidence_is_consistent_with_snapshot():
    # Only inspect releases through the documented snapshot. Later merges
    # should not invalidate historical references.
    snapshot = re.search(r'Status through \[v([\d.]+)\]', MATRIX).group(1)
    assert '## ' + snapshot + ' ' in CHANGELOG
    for pr, link, version in set(PR.findall(MATRIX)):
        assert pr == link
        assert changelog_version(int(pr)) == version, (pr, version)
        assert tuple(map(int, version.split('.'))) <= tuple(map(int, snapshot.split('.')))
