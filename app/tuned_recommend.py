"""Pure TuneD profile recommender contract (roadmap F slice, #1237).

When TuneD runs in automatic mode, the daemon (``/usr/sbin/tuned``, running as
root) ignores ``/etc/tuned/active_profile`` and loads the profile its
recommender picks. ``tuned_profiles.evaluate`` reports that case as the blocking
``recommended_profile_not_modeled`` gap. This module models the recommender
itself: which profile it picks from captured, read-only state, which programs
it runs as root while deciding, and which host facts the answer depends on. It
performs no I/O, never runs anything and never authorizes a response action.

Semantics come from the TuneD 2.21.0 source as packaged in Ubuntu 24.04
(``tuned_2.21.0.orig.tar.gz``): ``tuned/utils/profile_recommender.py``,
``tuned/daemon/daemon.py``, ``tuned/utils/commands.py``, ``tuned/consts.py`` and
the ``Makefile`` install rule, not from recollection:

* ``recommend_command = 0`` in ``tuned-main.conf`` hard-codes the answer to
  ``balanced`` (``consts.DEFAULT_PROFILE``) and nothing else is read or run.
* Otherwise ``/etc/tuned/recommend.conf`` is processed first. Then every entry
  of ``/usr/lib/tuned/recommend.d`` and ``/etc/tuned/recommend.d`` is collected
  into one map keyed by entry name, so an ``/etc`` entry replaces a
  ``/usr/lib`` entry with the same name. The entries are processed in sorted
  name order. The packaged rules are installed as
  ``/usr/lib/tuned/recommend.d/50-tuned.conf``. A missing directory is skipped;
  any other listing error is only logged, so that directory adds nothing.
* A path that is not a regular file (symlinks followed) is skipped. A file is
  parsed by Python ``configparser`` with ``=`` as the only delimiter, ``#``
  inline comments, ``strict=False`` and case-sensitive option names. A parse
  or read error skips that whole file. ``[DEFAULT]`` options apply to every
  section.
* Sections are checked in file order. Every option of a section is evaluated,
  even after one fails, and the first section whose options all match wins.
  Its name, with a trailing ``,<suffix>`` removed, is the recommended profile.
  When no section of any file matches, the answer is ``balanced``.
* An empty value means ``^$``. ``virt`` runs ``virt-what`` as root (each time
  the option is evaluated) and ``re.match``-es its raw standard output with
  ``re.DOTALL``; a ``virt-what`` that cannot run gives empty output. ``system``
  matches ``/etc/system-release-cpe`` (empty when unreadable) with ``re.DOTALL``.
  An option starting with ``/`` names a path: it matches only when the path
  exists and its text (empty when it cannot be read) matches with ``re.DOTALL``;
  the regex is not compiled when the path is absent. An option starting with
  ``process`` searches the names of the processes running at that moment.
  ``chassis_type`` matches the DMI chassis type case-insensitively; it is
  read from ``/sys/devices/virtual/dmi/id/chassis_type`` and falls back to
  running ``dmidecode -s chassis-type`` as root when that read fails or is
  blank. ``syspurpose_role`` matches the subscription-manager role
  case-insensitively (empty when unavailable). Other options are ignored.
* A regex that does not compile raises out of the recommender, so the daemon
  fails to pick a profile. That is reported as the blocking
  ``recommender_error`` gap when the evaluation reaches it for certain, and
  as ``recommender_error_conditional`` when reaching it depends on the host.

A ``process*`` condition depends on what is running when TuneD starts, so it is
never decided here: it is the blocking ``condition_host_dependent`` gap. A
condition whose host fact was not captured is the blocking
``condition_unobserved`` gap. In both cases the contract keeps evaluating and
lists every profile the recommender could pick, in order, instead of guessing.
"""
from __future__ import annotations

import configparser
import re
from typing import Any

CONTRACT_VERSION = 1
REFERENCE = {
    'tuned': 'TuneD 2.21.0 (tuned_2.21.0.orig.tar.gz) tuned/utils/profile_recommender.py, '
             'tuned/daemon/daemon.py, tuned/utils/commands.py, tuned/consts.py, Makefile',
}
RUNS_AS = 'root'
DAEMON = '/usr/sbin/tuned'
DEFAULT_PROFILE = 'balanced'
RECOMMEND_CONF_FILE = '/etc/tuned/recommend.conf'
RECOMMEND_DIRECTORIES = ('/usr/lib/tuned/recommend.d', '/etc/tuned/recommend.d')
SYSTEM_RELEASE_FILE = '/etc/system-release-cpe'
CHASSIS_SYSFS_FILE = '/sys/devices/virtual/dmi/id/chassis_type'
VIRT_WHAT = ('virt-what',)
DMIDECODE = ('dmidecode', '-s', 'chassis-type')
MAX_FILES = 256
MAX_TEXT = 256 * 1024
MAX_LISTING = 4096
MAX_SECTIONS = 1024
MAX_GAPS = 64
BLOCKING = frozenset({
    'input_invalid', 'input_over_limit', 'setting_unobserved', 'listing_unobserved',
    'path_unobserved', 'file_unreadable', 'condition_unobserved', 'condition_host_dependent',
    'recommender_error', 'recommender_error_conditional',
})

_SUFFIX = re.compile(r',[^,]*$')
_FILE_TYPES = frozenset({'file', 'other', 'absent', 'unreadable'})


class _Unknown(Exception):
    """The fact needed to evaluate a condition was not captured."""

    def __init__(self, kind: str, subject: str):
        super().__init__(kind, subject)
        self.kind, self.subject = kind, subject


def _gap(result: dict, kind: str, path: str = '', detail: str = '') -> None:
    if any(g['kind'] == kind and g['path'] == path and g['detail'] == detail for g in result['gaps']):
        return
    if len(result['gaps']) >= MAX_GAPS:
        result['gaps_truncated'] = True
        result['complete'] = False
        return
    result['gaps'].append({'kind': kind, 'path': path, 'detail': detail, 'blocking': kind in BLOCKING})


def _file_state(entry: Any) -> tuple[str, str] | None:
    if not isinstance(entry, dict) or entry.get('type') not in _FILE_TYPES:
        return None
    text = entry.get('text', '')
    if entry['type'] == 'file' and not isinstance(text, str):
        return None
    return entry['type'], text if isinstance(text, str) else ''


def _compiles(pattern: str, flags: int = 0) -> bool:
    try:
        re.compile(pattern, flags)
    except (re.error, OverflowError, RecursionError):
        return False
    return True


def _match(pattern: str, text: str, flags: int) -> bool:
    return re.match(pattern, text, flags) is not None


class _Facts:
    def __init__(self, facts: dict):
        self._facts = facts

    def string(self, key: str) -> str:
        value = self._facts.get(key)
        if not isinstance(value, str):
            raise _Unknown('condition_unobserved', key)
        return value

    def system_release(self) -> str:
        state = _file_state(self._facts.get('system_release'))
        if state is None or state[0] == 'unreadable':
            raise _Unknown('condition_unobserved', SYSTEM_RELEASE_FILE)
        return state[1] if state[0] == 'file' else ''

    def path(self, path: str) -> tuple[bool, str]:
        paths = self._facts.get('paths')
        state = _file_state(paths.get(path)) if isinstance(paths, dict) else None
        if state is None or state[0] == 'unreadable':
            raise _Unknown('condition_unobserved', path)
        kind, text = state
        if kind == 'absent':
            return False, ''
        # os.path.exists is true for any entry; read_file gives '' when the
        # entry is not a readable regular file.
        return True, text if kind == 'file' else ''


def _condition(option: str, value: str, facts: _Facts, result: dict, path: str, section: str) -> dict:
    """Evaluate one option the way ProfileRecommender.process_config does."""
    record = {'option': option, 'regex': value, 'outcome': 'ignored', 'subject': ''}
    if option == 'virt':
        record['subject'] = 'virt-what output'
        result['invocations'].append({'argv': list(VIRT_WHAT), 'runs_as': RUNS_AS,
                                      'conditional': result['_undecided'],
                                      'when': f'{path} [{section}] virt='})
        if not _compiles(value, re.DOTALL):
            raise _Abort(path, section, option)
        record['outcome'] = 'match' if _match(value, facts.string('virt_what'), re.DOTALL) else 'mismatch'
    elif option == 'system':
        record['subject'] = SYSTEM_RELEASE_FILE
        if not _compiles(value, re.DOTALL):
            raise _Abort(path, section, option)
        record['outcome'] = 'match' if _match(value, facts.system_release(), re.DOTALL) else 'mismatch'
    elif option[:1] == '/':
        record['subject'] = option
        exists, text = facts.path(option)
        if not exists:
            record['outcome'] = 'mismatch'
        else:
            if not _compiles(value, re.DOTALL):
                raise _Abort(path, section, option)
            record['outcome'] = 'match' if _match(value, text, re.DOTALL) else 'mismatch'
    elif option[0:7] == 'process':
        record['subject'] = 'running process names'
        if not _compiles(value):
            raise _Abort(path, section, option)
        raise _Unknown('condition_host_dependent', option)
    elif option == 'chassis_type':
        record['subject'] = 'DMI chassis type'
        if 'dmidecode' not in result['_chassis_checked']:
            result['_chassis_checked'].add('dmidecode')
            result['invocations'].append({
                'argv': list(DMIDECODE), 'runs_as': RUNS_AS, 'conditional': True,
                'when': f'{path} [{section}] chassis_type=, only if {CHASSIS_SYSFS_FILE} '
                        'cannot be read or names no chassis type'})
        if not _compiles(value, re.IGNORECASE):
            raise _Abort(path, section, option)
        record['outcome'] = ('match' if _match(value, facts.string('chassis_type'), re.IGNORECASE)
                             else 'mismatch')
    elif option == 'syspurpose_role':
        record['subject'] = 'syspurpose role'
        if not _compiles(value, re.IGNORECASE):
            raise _Abort(path, section, option)
        record['outcome'] = ('match' if _match(value, facts.string('syspurpose_role'), re.IGNORECASE)
                             else 'mismatch')
    return record


class _Abort(Exception):
    def __init__(self, path: str, section: str, option: str):
        super().__init__(path, section, option)
        self.path, self.section, self.option = path, section, option


def _parse(text: str, path: str) -> configparser.ConfigParser | None:
    config = configparser.ConfigParser(delimiters=('=',), inline_comment_prefixes=('#',), strict=False,
                                       interpolation=None)
    config.optionxform = str  # type: ignore[assignment,method-assign]
    try:
        config.read_string(text, path)
    except configparser.Error:
        return None
    return config


def _base() -> dict:
    return {
        'contract_version': CONTRACT_VERSION, 'reference': dict(REFERENCE), 'daemon': DAEMON,
        'status': 'incomplete', 'complete': False, 'recommended_profile': None,
        'possible_profiles': [], 'sources': [], 'candidates': [], 'invocations': [], 'gaps': [],
        'authorizes_response': False,
    }


def evaluate(capture: Any) -> dict:
    """Say which profile tuned's recommender picks from captured, read-only state.

    ``capture`` keys: ``recommend_command`` (bool, ``tuned-main.conf``),
    ``recommend_conf`` (``{'type': 'file'|'other'|'absent'|'unreadable',
    'text': str}``), ``listings`` (``{directory: [names] | 'absent'}`` for both
    ``recommend.d`` directories), ``files`` (``{path: <file state>}`` for every
    listed entry) and ``facts``: ``virt_what`` (raw standard output, ``''``
    when it cannot run), ``system_release`` (file state),
    ``chassis_type`` and ``syspurpose_role`` (strings as TuneD would see
    them) and ``paths`` (``{path: <file state>}``). A fact the rules never
    ask about may be omitted.
    """
    result = _base()
    result['_chassis_checked'] = set()
    result['_undecided'] = False
    try:
        _evaluate(capture, result)
    finally:
        result.pop('_chassis_checked', None)
        result.pop('_undecided', None)
    if any(g['blocking'] for g in result['gaps']):
        result['complete'] = False
    return result


def _evaluate(capture: Any, result: dict) -> None:
    if not isinstance(capture, dict):
        _gap(result, 'input_invalid')
        return
    command = capture.get('recommend_command')
    if command is None:
        _gap(result, 'setting_unobserved', '/etc/tuned/tuned-main.conf', 'recommend_command')
        return
    if not isinstance(command, bool):
        _gap(result, 'input_invalid', '/etc/tuned/tuned-main.conf', 'recommend_command')
        return
    if not command:
        result.update(status='hardcoded', complete=True, recommended_profile=DEFAULT_PROFILE,
                      possible_profiles=[DEFAULT_PROFILE])
        return
    files, listings, facts = capture.get('files', {}), capture.get('listings', {}), capture.get('facts', {})
    if not isinstance(files, dict) or not isinstance(listings, dict) or not isinstance(facts, dict):
        _gap(result, 'input_invalid')
        return
    if len(files) > MAX_FILES:
        _gap(result, 'input_over_limit')
        return
    sources = [(RECOMMEND_CONF_FILE, capture.get('recommend_conf'))]
    merged: dict[str, str] = {}
    for directory in RECOMMEND_DIRECTORIES:
        names = listings.get(directory)
        if names == 'absent':
            continue
        if names is None:
            _gap(result, 'listing_unobserved', directory)
            return
        if not isinstance(names, list) or not all(isinstance(n, str) and n and '/' not in n for n in names):
            _gap(result, 'input_invalid', directory)
            return
        if len(names) > MAX_LISTING:
            _gap(result, 'input_over_limit', directory)
            return
        for name in names:
            merged[name] = f'{directory}/{name}'
    sources += [(merged[name], files.get(merged[name])) for name in sorted(merged)]
    _run(sources, _Facts(facts), result)


def _run(sources: list, facts: _Facts, result: dict) -> None:
    sections_seen = 0
    undecided = False
    for path, entry in sources:
        state = _file_state(entry)
        if state is None:
            _gap(result, 'path_unobserved' if entry is None else 'input_invalid', path)
            return
        kind, text = state
        if kind == 'unreadable':
            _gap(result, 'file_unreadable', path)
            return
        if kind != 'file':
            continue
        if len(text) > MAX_TEXT:
            _gap(result, 'input_over_limit', path)
            return
        config = _parse(text, path)
        if config is None:
            result['sources'].append({'path': path, 'parsed': False})
            continue
        result['sources'].append({'path': path, 'parsed': True})
        for section in config.sections():
            sections_seen += 1
            if sections_seen > MAX_SECTIONS:
                _gap(result, 'input_over_limit', path)
                return
            candidate = {'path': path, 'section': section, 'profile': _SUFFIX.sub('', section),
                         'conditions': [], 'outcome': 'match'}
            result['candidates'].append(candidate)
            try:
                for option in config.options(section):
                    value = config.get(section, option, raw=True)
                    if value == '':
                        value = r'^$'
                    try:
                        record = _condition(option, value, facts, result, path, section)
                    except _Unknown as unknown:
                        record = {'option': option, 'regex': value, 'outcome': 'unknown',
                                  'subject': unknown.subject}
                        _gap(result, unknown.kind, path, f'[{section}] {option}')
                    candidate['conditions'].append(record)
            except _Abort as abort:
                candidate['outcome'] = 'error'
                _gap(result, 'recommender_error_conditional' if undecided else 'recommender_error',
                     abort.path, f'[{abort.section}] {abort.option}')
                if not undecided:
                    result['status'] = 'recommender_error'
                    return
                result['status'] = 'conditional'
                return
            outcomes = {c['outcome'] for c in candidate['conditions']}
            if 'mismatch' in outcomes:
                candidate['outcome'] = 'mismatch'
            elif 'unknown' in outcomes:
                candidate['outcome'] = 'unknown'
                undecided = result['_undecided'] = True
                if candidate['profile'] not in result['possible_profiles']:
                    result['possible_profiles'].append(candidate['profile'])
            else:
                _finish(result, candidate['profile'], undecided)
                return
    _finish(result, DEFAULT_PROFILE, undecided)


def _finish(result: dict, profile: str, undecided: bool) -> None:
    if profile not in result['possible_profiles']:
        result['possible_profiles'].append(profile)
    if undecided:
        result['status'] = 'conditional'
        return
    result.update(status='recommended', complete=True, recommended_profile=profile)
