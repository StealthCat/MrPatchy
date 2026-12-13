"""Live differential of the TuneD profile contract against TuneD's own loader (#1237).

The contract in ``app/tuned_profiles.py`` re-implements how ``tuned`` resolves and merges profiles. This test
runs the real TuneD 2.21.0 ``Locator``, ``Loader``, ``Factory``/``Profile``/``Unit`` and ``Merger`` from the
packaged Ubuntu 24.04 source (``tuned_2.21.0-1ubuntu2``) on the same files and requires both to agree on:

* refusal: TuneD's known-name check (``daemon._load_profiles``) or an ``InvalidProfileException`` from the
  loader, versus the contract's ``load_refused``;
* the files loaded, in order (``processed_files``);
* the merged profile: ``[main]`` options and every unit's name (in order), type, enabled, replace, devices,
  regexes, ``script_pre``/``script_post`` and options, including the concatenated ``script`` lists;
* for every case the contract resolves, its root invocations against those derived from TuneD's merged
  units with ``units/manager.py`` ordering (enabled only, stable ``int(priority)`` sort).

The corpus is every packaged profile in ``/usr/lib/tuned``, pairs of them with an ``/etc/tuned`` shadow or
custom include, and seeded random profile trees exercising includes (optional ``-name``, ``,``/``;``
separators, cycles, missing names), shadowing, ``replace``, ``drop``, ``enabled``, ``priority``,
``${i:PROFILE_DIR}`` and parse errors.

Safety: TuneD's ``Variables`` is replaced by a stub that returns text unchanged, so no ``${f:exec}`` or other
function ever runs. Only the pure profile modules are imported; nothing touches the host's TuneD state.

The test is skipped unless ``MRPATCHY_TUNED_ROOT`` names an extracted package root, for example::

    apt-get download tuned            # Ubuntu 24.04: tuned_2.21.0-1ubuntu2_all.deb
    dpkg-deb -x tuned_2.21.0-1ubuntu2_all.deb /tmp/tuned-root
    MRPATCHY_TUNED_ROOT=/tmp/tuned-root python -m pytest tests/test_tuned_profiles_differential.py
"""
import importlib
import os
import random
import shutil
import sys
from pathlib import Path

import pytest

from app import tuned_profiles as tp

ROOT = os.environ.get('MRPATCHY_TUNED_ROOT', '')
SOURCE = Path(ROOT, 'usr/lib/python3/dist-packages') if ROOT else None
PACKAGED = Path(ROOT, 'usr/lib/tuned') if ROOT else None

pytestmark = pytest.mark.skipif(
    not (SOURCE and (SOURCE / 'tuned/profiles/loader.py').is_file() and PACKAGED.is_dir()),
    reason='set MRPATCHY_TUNED_ROOT to an extracted tuned_2.21.0 package to run the live differential')

LIB, ETC = tp.LOAD_DIRECTORIES
RANDOM_CASES = 1500


@pytest.fixture(scope='module')
def tuned():
    sys.path.insert(0, str(SOURCE))
    try:
        modules = {name: importlib.import_module(f'tuned.profiles.{name}')
                   for name in ('locator', 'loader', 'factory', 'merger', 'exceptions')}
    finally:
        sys.path.remove(str(SOURCE))
    assert modules['loader'].__file__.startswith(str(SOURCE))
    return modules


class _NoExpandVariables:
    """Stands in for ``tuned.profiles.variables.Variables``: never expands, so no function can run."""

    def expand(self, value):
        return value

    def add_from_cfg(self, _options):
        pass


def _strip(value, prefix):
    if isinstance(value, str):
        return value.replace(prefix, '')
    if isinstance(value, list):
        return [_strip(item, prefix) for item in value]
    if isinstance(value, dict):
        return {key: _strip(item, prefix) for key, item in value.items()}
    return value


def _unit_view(unit):
    return (unit.name, unit.type, unit.enabled, unit.replace, unit.devices, unit.cpuinfo_regex,
            unit.uname_regex, unit.script_pre, unit.script_post, dict(unit.options))


def _real(tuned, root, names):
    """TuneD's own resolution: ('refused', None, None) or ('loaded', files, (options, units))."""
    locator = tuned['locator'].Locator([str(root / LIB[1:]), str(root / ETC[1:])])
    known = locator.get_known_names()
    if any(name not in known for name in names):  # daemon/daemon.py _load_profiles
        return 'refused', None, None
    loader = tuned['loader'].Loader(locator, tuned['factory'].Factory(), tuned['merger'].Merger(), None,
                                    _NoExpandVariables())
    names = [name for name in names if loader.safe_name(name)]
    if not names:
        return 'refused', None, None
    profiles, processed = [], []
    try:
        loader._load_profile(names, profiles, processed)
    except tuned['exceptions'].InvalidProfileException:
        return 'refused', None, None
    final = tuned['merger'].Merger().merge(profiles) if len(profiles) > 1 else profiles[0]
    prefix = str(root)
    return 'loaded', _strip(processed, prefix), (
        _strip(dict(final.options), prefix), [_strip(list(_unit_view(u)), prefix) for u in final.units.values()])


def _contract(capture, names):
    """The contract's resolution internals, mirroring ``tp._resolve`` up to the merge."""
    resolver = tp._Resolver(capture['files'], {k: frozenset(v) for k, v in capture['listings'].items()})
    try:
        if any(not resolver.known(name) for name in names):
            return 'refused', None, None
        names = [name for name in names if tp._SAFE_NAME.match(name)]
        if not names:
            return 'refused', None, None
        profiles = []
        resolver.load(names, profiles)
    except tp._Abort:
        return 'refused', None, None
    except tp._Incomplete:
        return 'gap', None, None
    final = profiles[0]
    for profile in profiles[1:]:
        final = tp._merge(final, profile)
    return 'loaded', list(resolver.loaded), (dict(final.options), [list(_unit_view(u)) for u in final.units.values()])


def _expected_invocations(units):
    """Invocation (kind, path) order from TuneD's merged units, per units/manager.py and plugin_script.py."""
    ordered = []
    for view in units:
        name, utype, enabled, _replace, _devices, _cpu, _uname, pre, post, options = view
        if name == 'variables' or not enabled:
            continue
        ordered.append((int(options.get('priority', 0)), utype, pre, post, options))
    ordered.sort(key=lambda item: item[0])
    runs = []
    for _priority, utype, pre, post, options in ordered:
        if pre is not None:
            runs.append(('script_pre', pre))
        if utype == 'script':
            runs.extend(('script', path) for path in options.get('script') or [])
        if post is not None:
            runs.append(('script_post', post))
    return runs


def _write_tree(root, tree):
    for directory, text in tree.items():
        path = root / directory[1:]
        path.mkdir(parents=True, exist_ok=True)
        (path / 'tuned.conf').write_text(text)


def _capture(root, names):
    """Read the tree back into the contract's capture shape, the way the collector would see it."""
    listings, files = {}, {}
    for directory in tp.LOAD_DIRECTORIES:
        base = root / directory[1:]
        listings[directory] = sorted(os.listdir(base)) if base.is_dir() else []
    candidates = {n for listing in listings.values() for n in listing}
    candidates |= {name.lstrip('-') for name in POOL} | {name for name in names}
    for directory in tp.LOAD_DIRECTORIES:
        for name in candidates:
            if '/' in name or name in ('', '.', '..'):
                continue
            conf = root / directory[1:] / name / 'tuned.conf'
            key = f'{directory}/{name}/tuned.conf'
            files[key] = {'type': 'file', 'text': conf.read_text()} if conf.is_file() else {'type': 'absent'}
    return {
        'family': 'rpm', 'installed': True,
        'active_profile': {'state': 'present', 'text': ' '.join(names) + '\n'},
        'profile_mode': {'state': 'present', 'text': 'manual\n'},
        'post_loaded_profile': {'state': 'absent'},
        'files': files, 'listings': listings,
    }


def _compare(tuned, root, names, counts):
    capture = _capture(root, names)
    real = _real(tuned, root, names)
    mine = _contract(capture, names)
    result = tp.evaluate(capture)
    if mine[0] == 'gap':
        # Declared not-modelled input (for example an include built from ${f:...}): never an answer.
        assert result['status'] == 'incomplete' and not result['complete'], (names, result['status'])
        assert any(g['blocking'] for g in result['gaps'])
        counts['gap'] += 1
        return
    assert mine == real, f'contract disagrees with TuneD for {names}'
    if real[0] == 'refused':
        assert result['status'] == 'load_refused', (names, result['status'], result['gaps'])
        counts['refused'] += 1
        return
    assert result['loaded_files'] == real[1]
    if result['status'] == 'resolved':
        assert [(i['kind'], i['path']) for i in result['invocations']] == _expected_invocations(real[2][1]), names
        counts['resolved'] += 1
    else:
        # The contract may stop short of a full answer only through a declared, blocking gap.
        assert result['status'] in ('incomplete', 'load_refused'), result['status']
        assert result['status'] == 'load_refused' or any(g['blocking'] for g in result['gaps'])
        counts['gap'] += 1


POOL = ['base', 'net', 'disk', 'web', 'db', 'hpc', '-opt', 'missing', 'odd+name']


def _random_profile(rng, directory):
    lines = []
    if rng.random() < 0.6:
        includes = rng.sample(POOL[:6], rng.randint(1, 3))
        if rng.random() < 0.3:
            includes.append(rng.choice(['-opt', '-missing', 'odd+name']))
        if rng.random() < 0.04:
            includes.append('missing')
        lines += ['[main]', 'include=' + rng.choice([',', ';', ' , ', ' ;']).join(includes)]
    for section in rng.sample(['script', 'cpu', 'sysctl', 'disk', 'custom', 'variables'], rng.randint(0, 4)):
        lines.append(f'[{section}]')
        if section == 'variables':
            lines.append(f'v{rng.randint(0, 3)}=x')
            continue
        if section in ('script', 'custom') and rng.random() < 0.8:
            lines.append('type=script')
            lines.append('script=' + rng.choice(['run.sh', '../shared/run.sh', '/opt/x.sh',
                                                 '${i:PROFILE_DIR}/run.sh', 'sub/./a.sh']))
        if rng.random() < 0.3:
            lines.append('replace=' + rng.choice(['1', 'true', 'True', 'false', 'yes']))
        if rng.random() < 0.3:
            lines.append('enabled=' + rng.choice(['0', 'false', 'true', '1', 'no', 'yes', 'TRUE']))
        if rng.random() < 0.3:
            lines.append('drop=' + rng.choice(['script', 'priority', 'opt , priority', 'a;b', 'opt.,priority', 'opt;;priority']))
        if rng.random() < 0.3:
            lines.append(f'priority={rng.randint(-5, 5)}')
        if rng.random() < 0.25:
            lines.append(rng.choice(['script_pre', 'script_post']) + '='
                         + rng.choice(['/usr/bin/pre', 'rel.sh', '${i:PROFILE_DIR}/hook']))
        if rng.random() < 0.3:
            lines.append(f'opt=value{rng.randint(0, 9)}  # comment')
        if rng.random() < 0.15:
            lines.append('Opt=CaseKept')
        if rng.random() < 0.1:
            lines.append('devices=sda,sdb')
    if rng.random() < 0.03:
        lines.append('this line has no delimiter')
    return '\n'.join(lines) + '\n'


def test_every_packaged_profile_matches_tuned(tuned, tmp_path):
    shutil.copytree(PACKAGED, tmp_path / LIB[1:])
    (tmp_path / ETC[1:]).mkdir(parents=True)
    packaged = sorted(p.name for p in PACKAGED.iterdir() if (p / 'tuned.conf').is_file())
    assert len(packaged) >= 30
    counts = {'refused': 0, 'resolved': 0, 'gap': 0}
    for name in packaged:
        _compare(tuned, tmp_path, [name], counts)
    rng = random.Random(1237)
    for _ in range(40):
        _compare(tuned, tmp_path, rng.sample(packaged, 2), counts)
    assert counts['resolved'] >= 30 and counts['refused'] == 0, counts


def test_etc_shadow_and_custom_includes_of_packaged_profiles_match_tuned(tuned, tmp_path):
    shutil.copytree(PACKAGED, tmp_path / LIB[1:])
    packaged = sorted(p.name for p in PACKAGED.iterdir() if (p / 'tuned.conf').is_file())
    rng = random.Random(4242)
    counts = {'refused': 0, 'resolved': 0, 'gap': 0}
    for case in range(60):
        etc = tmp_path / f'case{case}'
        shutil.copytree(tmp_path / LIB[1:], etc / LIB[1:])
        stock = rng.choice(packaged)
        shadow = (f'[main]\ninclude={rng.choice(["", "-"])}{stock}\n[script]\ntype=script\n'
                  f'script=${{i:PROFILE_DIR}}/local.sh\n[sysctl]\nreplace={rng.choice(["1", "0"])}\n'
                  f'vm.swappiness={rng.randint(0, 60)}\n')
        _write_tree(etc, {f'{ETC}/{stock}': shadow, f'{ETC}/custom': f'[main]\ninclude={rng.choice(packaged)}\n'})
        _compare(tuned, etc, rng.choice([[stock], ['custom'], ['custom', stock]]), counts)
    assert counts['resolved'] >= 20, counts


def test_random_profile_trees_match_tuned(tuned, tmp_path):
    rng = random.Random(20261203)
    counts = {'refused': 0, 'resolved': 0, 'gap': 0}
    names = [n for n in POOL if not n.startswith('-') and n != 'missing'] + ['opt']
    for case in range(RANDOM_CASES):
        root = tmp_path / str(case)
        tree = {}
        for directory in tp.LOAD_DIRECTORIES:
            (root / directory[1:]).mkdir(parents=True)
            # /usr/lib/tuned holds every name; /etc/tuned shadows a random subset.
            chosen = names if directory == LIB else rng.sample(names, rng.randint(0, len(names)))
            for name in chosen:
                tree[f'{directory}/{name}'] = _random_profile(rng, directory)
        _write_tree(root, tree)
        requested = rng.sample(names, rng.randint(1, 3))
        if rng.random() < 0.05:
            requested.append(rng.choice(['missing', '-opt']))
        _compare(tuned, root, requested, counts)
        if case % 50 == 0:
            shutil.rmtree(tmp_path)
            tmp_path.mkdir()
    assert counts['resolved'] >= RANDOM_CASES // 3 and counts['refused'] >= 50, counts


def test_reduced_packaged_profiles_preserve_resolved_invocations(tmp_path):
    from target import agent
    shutil.copytree(PACKAGED, tmp_path / LIB[1:])
    (tmp_path / ETC[1:]).mkdir(parents=True)
    resolved=0
    for name in sorted(p.name for p in PACKAGED.iterdir() if (p/'tuned.conf').is_file()):
        capture=_capture(tmp_path,[name])
        full=tp.evaluate(capture)
        for path,entry in capture['files'].items():
            if entry['type']!='file':
                continue
            text=agent.tuned_reduce(path,entry['text'].encode())
            entry.update(text=text,readable=text is not None)
        result=tp.evaluate(capture)
        if not result['complete']:
            assert not result['invocations']
            continue
        assert result['status']==full['status'],name
        assert result['invocations']==full['invocations'],name
        resolved+=int(result['status']=='resolved')
    assert resolved>=10,resolved
