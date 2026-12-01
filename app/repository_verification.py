"""Deterministic trusted verification of process-triage subjects before any AI call.

A process behavior is resolved without an AI investigation only when every file
it runs (the executable, every mapped executable library and any interpreted
script) is verified by a trusted method and its recorded behavior has no
activity that file verification cannot explain. Trusted methods, in order:

1. a controller-authenticated vendor inspection (``file_status.repositories``);
2. this controller's own Mr Patchy helper files (the agent's scripts);
3. the server's own signed repositories: the controller downloads the exact
   installed package version through the server's APT/DNF configuration, which
   refuses unauthenticated sources and checks the archive against the signed
   index (DNF also checks the package signature), then compares the recorded
   SHA-256 with the authenticated file bytes (Debian) or the signed header
   file digests (RPM).

The target's package database only says *which* package to fetch. That answer
is an untrusted hint: a lie can only cause a miss, never a match, because the
bytes must still equal repository-authenticated bytes.

What stays for AI: any file that is unowned, locally modified, from a version
no repository still serves, or unverifiable; interpreters with any network
activity; and any process with remote network connections. A verified result is
a ``low`` verdict, never an administrator approval, and does not authorize any
response. Administrator Re-triage requests bypass this stage.
"""
import fcntl
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
from pathlib import Path

from sqlalchemy import JSON, Double, String, Text, and_, func, or_, select
from sqlalchemy.orm import Mapped, mapped_column

from .db import DATA, Base, Behavior, Host, Session, audit

log = logging.getLogger('uvicorn.error')

VERSION = 1
METHOD_VENDOR = 'authenticated_vendor_inspection'
METHOD_REPOSITORY = 'authenticated_repository_package'
METHOD_CONTROLLER = 'mrpatchy_controller_release'
RECHECK_UNVERIFIED = 6 * 3600
RETRY_UNAVAILABLE_ARTIFACT = 24 * 3600
OWNER_TTL = 3600
OWNER_BATCH = 512
SWEEP_HOSTS = 8
SWEEP_ROWS = 400
SWEEP_SECONDS = 240
APT_INDEX_SECONDS = 12 * 3600
ANALYSIS = ('Verified without AI: every file this process runs matches bytes authenticated by a trusted '
            'source ({methods}), and it shows no remote network activity. Authentic programs can still be '
            'misused; this result is not an administrator approval or a clean-host claim.')
_INTERPRETER = re.compile(r'(?:python(?:[0-9]+(?:\.[0-9]+)*)?|bash|sh|dash|zsh|ksh|fish|csh|tcsh|'
                          r'node(?:js)?|ruby(?:[0-9]+(?:\.[0-9]+)*)?|perl(?:[0-9]+(?:\.[0-9]+)*)?|php[0-9.]*|lua[0-9.]*|'
                          r'tclsh[0-9.]*|wish[0-9.]*|java|busybox|nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|'
                          r'telnet|openssl|gawk|mawk|awk|env|xargs|find|vim?|nvim|emacs|gdb|strace|ld-linux.*\.so.*)')
# Interpreter families whose entry script the target agent attests (target/agent.py
# interpreter_family). Any other interpreter or dual-use runner never resolves.
_ATTESTED_SCRIPT = re.compile(r'(?:python(?:[0-9]+(?:\.[0-9]+)*)?|bash|sh|dash|node(?:js)?|'
                              r'ruby(?:[0-9]+(?:\.[0-9]+)*)?|perl(?:[0-9]+(?:\.[0-9]+)*)?)')
_SHA = re.compile(r'[a-f0-9]{64}')


class Check(Base):
    """Latest deterministic verification outcome for one pending behavior."""
    __tablename__ = 'trusted_verification_checks'
    behavior_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), index=True)
    checked: Mapped[float] = mapped_column(Double, index=True)
    status: Mapped[str] = mapped_column(String(30))
    revision: Mapped[str] = mapped_column(String(64), default='')
    gaps: Mapped[list] = mapped_column(JSON, default=list)


class Artifact(Base):
    """Fleet cache of repository-authenticated package file digests.

    Keyed by package identity *and* the digest of the signing keys that
    authenticated it, so a server only reuses bytes its own keys would accept."""
    __tablename__ = 'repository_artifacts'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    backend: Mapped[str] = mapped_column(String(10))
    package: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(200))
    architecture: Mapped[str] = mapped_column(String(64))
    trust: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(20))
    files: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[dict] = mapped_column(JSON, default=dict)
    checked: Mapped[float] = mapped_column(Double)
    error: Mapped[str] = mapped_column(Text, default='')


# --------------------------------------------------------------------------- helpers

def revision(evidence):
    """Digest of the evidence a verification depends on (observation-only fields excluded)."""
    kept = {k: v for k, v in (evidence or {}).items()
            if k not in ('process_identity', 'trusted_verification', 'file_assessment', 'investigation')}
    return hashlib.sha256(json.dumps(kept, sort_keys=True, default=str).encode()).hexdigest()


def trust_digest(inv):
    keys = inv.get('keys') if isinstance(inv, dict) else None
    return hashlib.sha256(json.dumps(keys or {}, sort_keys=True).encode()).hexdigest()


def backend(inv):
    return 'rpm' if isinstance(inv, dict) and inv.get('package_manager') == 'rpm' else 'dpkg'


def artifact_id(kind, package, version, architecture, trust):
    return hashlib.sha256('\0'.join((kind, package, version, architecture, trust)).encode()).hexdigest()


def files_of(evidence):
    """Every file the process runs, or ``None`` when the evidence cannot be fully verified."""
    exe, checksum = evidence.get('executable'), evidence.get('sha256')
    if (not isinstance(exe, str) or not exe.startswith('/') or not isinstance(checksum, str)
            or not _SHA.fullmatch(checksum) or evidence.get('identity_verified') is False):
        return None, ['executable_identity_unverified']
    files = [{'role': 'executable', 'path': exe, 'sha256': checksum}]
    gaps = []
    for entry in evidence.get('provenance') or []:
        if not isinstance(entry, dict):
            gaps.append('provenance_malformed'); continue
        path, digest = entry.get('path'), entry.get('sha256')
        if (entry.get('identity_verified') is not True or not isinstance(path, str) or not path.startswith('/')
                or path.endswith(' (deleted)') or not isinstance(digest, str) or not _SHA.fullmatch(digest)):
            gaps.append(('script' if entry.get('kind') == 'script' else 'library') + '_identity_unverified')
            continue
        files.append({'role': 'script' if entry.get('kind') == 'script' else 'library', 'path': path, 'sha256': digest})
    return files, sorted(set(gaps))


def _loopback(address):
    return isinstance(address, str) and (address.startswith('127.') or address in ('::1', '::ffff:127.0.0.1')
                                         or address.startswith('::ffff:127.'))


def _attested_program(name, evidence):
    """Whether the program an interpreter runs is an agent-attested script file."""
    if not _ATTESTED_SCRIPT.fullmatch(name):
        return False
    return any(isinstance(entry, dict) and entry.get('kind') == 'script' and entry.get('identity_verified') is True
               for entry in evidence.get('provenance') or [])


def behavior_gaps(evidence):
    """Recorded behavior that file verification cannot explain."""
    connections = evidence.get('connections') or []
    name = os.path.basename(evidence.get('executable') or '')
    interpreter = _INTERPRETER.fullmatch(name) is not None
    if connections and interpreter:
        return ['interpreter_or_dual_use_network_activity']
    for connection in connections:
        if not isinstance(connection, dict):
            return ['network_activity_malformed']
        listening = connection.get('listen_port') is not None
        if not listening and not _loopback(connection.get('remote')):
            return ['remote_network_activity']
    # An authentic interpreter proves nothing about the program it runs: inline code,
    # a non-executable file (a jar, a PHP or awk script) or an unsupported family.
    if interpreter and not _attested_program(name, evidence):
        return ['interpreter_program_unverified']
    return []


def controller_release_files():
    """SHA-256 of the helper files this controller itself deploys to targets."""
    root = Path(__file__).resolve().parent.parent / 'target'
    result = {}
    for name in ('agent.py', 'bridge.py', 'release.py', 'rpm_support.py'):
        try:
            result['/usr/local/lib/mrpatchy/' + name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
        except OSError:
            pass
    return result


# --------------------------------------------------------------------------- ownership hints

def target_call():
    """The transport for ownership hints (a seam the test suite replaces)."""
    from . import ssh
    return ssh.call


_owner_cache = {}
_owner_failures = {}
_owner_lock = threading.Lock()
OWNER_FAILURE_BACKOFF = 1800


def owners(host, paths, call=None):
    """Untrusted package-ownership hints from the target, cached briefly per host."""
    call = call or target_call()
    now = time.time(); result = {}; missing = []
    with _owner_lock:
        for path in paths:
            cached = _owner_cache.get((host.id, path))
            if cached and cached[1] > now:
                result[path] = cached[0]
            else:
                missing.append(path)
    if missing and _owner_failures.get(host.id, 0) > now:
        raise RuntimeError('Package owner lookup recently failed for this server (helper upgrade may be required)')
    for offset in range(0, len(missing), OWNER_BATCH):
        chunk = missing[offset:offset + OWNER_BATCH]
        try:
            answer = call(host, {'action': 'package-owners', 'paths': chunk}, timeout=120)
        except Exception:
            with _owner_lock:
                _owner_failures[host.id] = time.time() + OWNER_FAILURE_BACKOFF
            raise
        if not isinstance(answer, dict) or answer.get('version') != 1 or not isinstance(answer.get('owners'), dict):
            raise ValueError('Target helper returned an invalid package owner answer')
        with _owner_lock:
            if len(_owner_cache) > 200000:
                _owner_cache.clear()
            for path in chunk:
                if path not in answer['owners']:
                    continue
                owner = answer['owners'][path]
                if owner is not None and not (isinstance(owner, dict) and all(
                        isinstance(owner.get(k), str) and owner.get(k) for k in ('package', 'version', 'architecture', 'path'))):
                    owner = None
                result[path] = owner
                _owner_cache[(host.id, path)] = (owner, now + OWNER_TTL)
    return result


# --------------------------------------------------------------------------- authenticated artifacts

def _host_lock(root):
    root.mkdir(parents=True, exist_ok=True)
    handle = open(root / '.verification.lock', 'w')
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def _debian_files(path):
    from . import vendor
    data = Path(path).read_bytes()
    parts = vendor.archive_files(data)
    rows = [v for k, v in parts.items() if k == 'data.tar' or k.startswith('data.tar.')]
    if len(rows) != 1:
        raise ValueError('Missing or ambiguous package data section')
    files = {}
    for archive, member, name in vendor.tar_members(rows[0], members=100000, member_size=512 * 1024 * 1024,
                                                     total_size=2 * 1024 * 1024 * 1024, seconds=180):
        if not member.isfile():
            continue
        digest = hashlib.sha256(); stream = archive.extractfile(member)
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
        files[name] = digest.hexdigest()
    return files, hashlib.sha256(data).hexdigest()


def fetch_debian(host_id, inv, access, package, version, architecture):
    from . import apt
    signature = hashlib.sha256(json.dumps([inv.get('files'), inv.get('keys'), inv.get('architecture'),
                                           inv.get('foreign_architectures'), access], sort_keys=True,
                                          default=str).encode()).hexdigest()
    root = DATA / 'apt-verify' / host_id
    with _host_lock(root):
        stamp = root / '.verification-index'
        state = {}
        try:
            state = json.loads(stamp.read_text())
        except (OSError, ValueError):
            pass
        root, cfg = apt.prepare(host_id, inv, access, base='apt-verify')
        if state.get('signature') != signature or time.time() - state.get('updated', 0) > APT_INDEX_SECONDS:
            apt.run(cfg, ['apt-get', 'update'])
            stamp.write_text(json.dumps({'signature': signature, 'updated': time.time()}))
        with tempfile.TemporaryDirectory(prefix='verify-', dir=root) as directory:
            archive = apt.download(cfg, package.split(':')[0] + ':' + architecture + '=' + version, directory)
            files, artifact = _debian_files(archive)
    return files, {'artifact_sha256': artifact, 'method': 'apt-get download (signed index, SHA-256 checked)'}


def fetch_rpm(host_id, inv, access, package, version, architecture):
    from .packages import native
    root = DATA / 'rpm-verify' / host_id
    with _host_lock(root):
        answer = native('artifact-files', inventory=inv, root=str(root.resolve()), access=access,
                        package=package, version=version, architecture=architecture)
    if not isinstance(answer, dict) or answer.get('state') != 'complete' or not isinstance(answer.get('files'), dict):
        raise ValueError(str((answer or {}).get('reason') or 'RPM artifact unavailable')[:300])
    return answer['files'], {'artifact_sha256': answer.get('artifact_sha256', ''),
                             'method': 'dnf download (package signature checked; signed header file digests)'}


def artifact(s, host, owner, fetch=None):
    """Return the cached or newly authenticated artifact for one owner hint, or ``None``."""
    from .worker import repository_access
    inv = host.inventory or {}
    kind = backend(inv); trust = trust_digest(inv)
    key = artifact_id(kind, owner['package'], owner['version'], owner['architecture'], trust)
    row = s.get(Artifact, key)
    if row is not None and (row.state == 'complete' or time.time() - row.checked < RETRY_UNAVAILABLE_ARTIFACT):
        return row
    fetch = fetch or (fetch_rpm if kind == 'rpm' else fetch_debian)
    try:
        files, source = fetch(host.id, inv, repository_access(s, host.id), owner['package'], owner['version'],
                              owner['architecture'])
        state, error = 'complete', ''
    except Exception as exc:  # Unavailable version, offline repository, invalid archive...
        files, source, state = {}, {}, 'unavailable'
        error = (type(exc).__name__ + ': ' + str(exc))[:1000]
    if row is None:
        row = Artifact(id=key, backend=kind, package=owner['package'], version=owner['version'],
                       architecture=owner['architecture'], trust=trust)
        s.add(row)
    row.state, row.files, row.source, row.checked, row.error = state, files, {**source, 'host_id': host.id}, time.time(), error
    s.flush()
    return row


# --------------------------------------------------------------------------- verification

def verify(s, host, evidence, *, call=None, fetch=None, proofs=None):
    """Return the deterministic verification report for one behavior's evidence."""
    from . import file_status
    # The report is bound to the evidence it was computed from; apply() refuses it for any other.
    report = {'version': VERSION, 'checked': time.time(), 'status': 'unverified', 'files': [], 'gaps': [],
              'revision': revision(evidence)}
    files, gaps = files_of(evidence)
    report['gaps'].extend(gaps)
    report['gaps'].extend(behavior_gaps(evidence))
    if files is None:
        return report
    proofs = file_status.repositories(s, host.id) if proofs is None else proofs
    released = controller_release_files()
    pending = []
    for item in files:
        if released.get(item['path']) == item['sha256']:
            report['files'].append({**item, 'status': 'verified', 'method': METHOD_CONTROLLER, 'package': 'mrpatchy-helper'})
            continue
        vendor = file_status.resolve(item['path'], item['sha256'], proofs)
        if vendor['status'] == 'verified':
            report['files'].append({**item, 'status': 'verified', 'method': METHOD_VENDOR,
                                    'package': vendor['reference']['package'], 'version': vendor['reference']['version']})
        elif vendor['status'] == 'changed':
            report['files'].append({**item, 'status': 'mismatch', 'method': METHOD_VENDOR,
                                    'package': vendor['reference']['package'], 'version': vendor['reference']['version']})
        else:
            pending.append(item)
    if pending:
        try:
            hints = owners(host, [item['path'] for item in pending], call=call)
        except Exception as exc:
            log.info('Package owner lookup unavailable for %s: %s', host.id, type(exc).__name__)
            hints = {}
            report['gaps'].append('package_owner_lookup_unavailable')
        for item in pending:
            owner = hints.get(item['path'])
            if item['path'] not in hints:
                report['files'].append({**item, 'status': 'unchecked'}); continue
            if owner is None:
                report['files'].append({**item, 'status': 'unowned'}); continue
            row = artifact(s, host, owner, fetch=fetch)
            facts = {'package': owner['package'], 'version': owner['version'], 'architecture': owner['architecture']}
            if row.state != 'complete':
                report['files'].append({**item, **facts, 'status': 'artifact_unavailable'}); continue
            expected = row.files.get(owner['path'])
            if expected is None:
                report['files'].append({**item, **facts, 'status': 'not_in_artifact'})
            elif expected == item['sha256']:
                report['files'].append({**item, **facts, 'status': 'verified', 'method': METHOD_REPOSITORY,
                                        'artifact_sha256': row.source.get('artifact_sha256', '')})
            else:
                report['files'].append({**item, **facts, 'status': 'mismatch', 'method': METHOD_REPOSITORY,
                                        'expected_sha256': expected})
    unverified = sorted({f['role'] + '_' + f['status'] for f in report['files'] if f['status'] != 'verified'})
    report['gaps'] = sorted(set(report['gaps']) | set(unverified))
    if not report['gaps'] and report['files'] and all(f['status'] == 'verified' for f in report['files']):
        report['status'] = 'verified'
    elif any(f['status'] == 'mismatch' for f in report['files']):
        report['status'] = 'mismatch'
    return report


def eligible(s, row):
    """Whether ``row`` may be resolved deterministically right now."""
    from . import ai_assessments
    if row is None or row.approved or row.verdict not in ('pending', 'error'):
        return False
    if s.get(ai_assessments.Refresh, row.id) is not None:  # Administrator asked for AI re-triage.
        return False
    return True


def current_revision(s, row):
    """Evidence revision as stored, read under a row lock held until the caller commits.

    Pending ORM changes are flushed first, and the stored (database-normalized) JSON is
    compared, so a collector update committed by another worker is always seen."""
    stored = s.execute(select(Behavior.evidence).where(Behavior.id == row.id).with_for_update()).scalar_one_or_none()
    return revision(stored)


def apply(s, row, report):
    """Record a report on a pending behavior; resolve it only when fully verified.

    Returns False and records nothing when the behavior's evidence changed after the
    report was computed: the old report must not resolve, or be recorded against, new
    evidence. The behavior stays pending and is checked again."""
    from . import ai_retry, triage_notifications
    verified_revision = report.get('revision')
    if not verified_revision or current_revision(s, row) != verified_revision:
        log.info('Trusted verification report for %s is stale; evidence changed during verification', row.id)
        return False
    check = s.get(Check, row.id)
    if check is None:
        check = Check(behavior_id=row.id, host_id=row.host_id)
        s.add(check)
    check.checked, check.status, check.revision, check.gaps = report['checked'], report['status'], verified_revision, report['gaps']
    row.evidence = {**(row.evidence or {}), 'trusted_verification': report}
    if report['status'] != 'verified':
        # Keep AI input small: list only what is not verified, count the rest.
        verified = [f for f in report['files'] if f['status'] == 'verified']
        compact = {**report, 'files': [f for f in report['files'] if f['status'] != 'verified'][:32],
                   'verified_files': len(verified)}
        row.evidence = {**(row.evidence or {}), 'trusted_verification': compact}
        return False
    methods = sorted({f['method'] for f in report['files']})
    row.verdict = 'low'
    row.analysis = ANALYSIS.format(methods=', '.join(
        {'authenticated_repository_package': "the server's signed package repositories",
         'authenticated_vendor_inspection': 'controller-authenticated vendor inspection',
         'mrpatchy_controller_release': "this controller's own Mr Patchy helper release"}[m] for m in methods))
    ai_retry.clear(s, row)
    triage_notifications.publish_verdict(s, row)
    return True


def needs_check(s, row, now=None):
    now = time.time() if now is None else now
    check = s.get(Check, row.id)
    return check is None or check.revision != revision(row.evidence) or (
        check.status != 'verified' and check.checked < now - RECHECK_UNVERIFIED)


# --------------------------------------------------------------------------- background sweep

def _candidates(s, now, limit_hosts=SWEEP_HOSTS, limit_rows=SWEEP_ROWS):
    from . import ai_assessments, ai_claims, ai_runs
    scope = ai_runs._pending_behavior_scope()
    stale = or_(Check.behavior_id.is_(None), and_(Check.status != 'verified', Check.checked < now - RECHECK_UNVERIFIED))
    base = (select(Behavior.host_id, func.min(Behavior.first_seen).label('oldest'))
            .outerjoin(Check, Check.behavior_id == Behavior.id).where(*scope, stale)
            .group_by(Behavior.host_id).order_by(func.min(Behavior.first_seen)).limit(limit_hosts))
    hosts = [h for h, _ in s.execute(base)]
    claimed = select(ai_claims.Claim.subject).where(ai_claims.Claim.expires > now)
    refresh = select(ai_assessments.Refresh.subject)
    for host_id in hosts:
        ids = list(s.scalars(select(Behavior.id).outerjoin(Check, Check.behavior_id == Behavior.id)
                             .where(*scope, stale, Behavior.host_id == host_id, Behavior.id.not_in(claimed),
                                    Behavior.id.not_in(refresh))
                             .order_by(Behavior.first_seen, Behavior.id).limit(limit_rows)))
        yield host_id, ids


def sweep(now=None, budget=SWEEP_SECONDS, call=None, fetch=None):
    """Verify a bounded batch of pending behaviors; independent of AI admission and pause."""
    from . import host_lifecycle
    started = time.monotonic(); now = time.time() if now is None else now
    totals = {'checked': 0, 'verified': 0}
    with Session() as s:
        batches = list(_candidates(s, now))
    for host_id, ids in batches:
        resolved = 0
        with Session() as s:
            host = s.get(Host, host_id)
            if host is None or not host_lifecycle.active(host):
                continue
            # One owner round trip for the whole batch.
            paths = set()
            rows = [s.get(Behavior, i) for i in ids]
            for row in rows:
                files, _ = files_of(row.evidence or {}) if row is not None else (None, [])
                paths.update(f['path'] for f in files or [])
            try:
                owners(host, sorted(paths), call=call)
            except Exception:
                log.info('Package owner batch unavailable for %s', host_id)  # verify() records the gap
            from . import file_status
            proofs = file_status.repositories(s, host_id)
            for row in rows:
                if time.monotonic() - started > budget:
                    break
                if row is None or not eligible(s, row) or not needs_check(s, row, now):
                    continue
                report = verify(s, host, row.evidence or {}, call=call, fetch=fetch, proofs=proofs)
                # End the transaction verify() ran in (keeping its artifact cache): on MySQL
                # REPEATABLE READ its snapshot predates any approval, AI result, re-triage
                # request or claim committed during the minutes-long verification. Then lock
                # the row and re-check against current state: a concurrent change wins.
                s.commit()
                row = s.get(Behavior, row.id, with_for_update=True, populate_existing=True)
                from . import ai_claims
                active = s.get(ai_claims.Claim, row.id, populate_existing=True) if row is not None else None
                if not eligible(s, row) or (active is not None and active.expires > time.time()):
                    s.rollback(); continue
                totals['checked'] += 1
                if apply(s, row, report):
                    resolved += 1
                s.commit()
            if resolved:
                audit(s, 'trusted verification resolved process behaviors',
                      host_id + ' ' + str(resolved) + ' verified without AI')
                s.commit()
        totals['verified'] += resolved
        if time.monotonic() - started > budget:
            break
    return totals


_running = threading.Event()


def tick(now):
    """Leader periodic producer: run one sweep in the background, never two at once."""
    if _running.is_set():
        return

    def run():
        try:
            sweep()
        except Exception:
            log.exception('Trusted verification sweep failed')
        finally:
            _running.clear()
    _running.set()
    threading.Thread(target=run, name='trusted-verification', daemon=True).start()


def status(s):
    """Counts for administrators: why pending behaviors still need AI."""
    from . import ai_runs
    scope = ai_runs._pending_behavior_scope()
    pending = s.scalar(select(func.count()).select_from(Behavior).where(*scope))
    checked = dict(s.execute(select(Check.status, func.count()).join(Behavior, Behavior.id == Check.behavior_id)
                             .where(*scope).group_by(Check.status)).all())
    gaps = {}
    for (values,) in s.execute(select(Check.gaps).join(Behavior, Behavior.id == Check.behavior_id)
                               .where(*scope).limit(5000)):
        for gap in values or []:
            gaps[gap] = gaps.get(gap, 0) + 1
    resolved = s.scalar(select(func.count()).select_from(Check).where(Check.status == 'verified'))
    return {'pending': pending, 'awaiting_check': pending - sum(checked.values()), 'unverified': checked,
            'resolved_without_ai': resolved, 'top_gaps_sample': dict(sorted(gaps.items(), key=lambda x: -x[1])[:15])}
