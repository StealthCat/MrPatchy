"""Local package attribution for the rsnapshot config and argument-free advisory features."""

from collections import Counter

from . import dpkg_provenance, persistence, rpm_provenance

CONF = persistence.RSNAPSHOT_CONF


def validate(inventory):
    data = inventory['rsnapshot_package']
    if (not isinstance(data, dict) or set(data) != {'backend', 'packages'}
            or data['backend'] not in ('dpkg', 'rpm')
            or not any(e['path'] == CONF and e['kind'] == 'regular' and 'rsnapshot' in e
                       for e in inventory['entries'])):
        raise ValueError('Invalid rsnapshot package evidence')
    check = persistence._validate_file_rpm if data['backend'] == 'rpm' else persistence._validate_dpkg
    check(data['packages'], {CONF}, 1, 'rsnapshot')


def origin(inventory, entry):
    data = inventory.get('rsnapshot_package')
    if not data or data['packages']['error']:
        return 'unknown'
    evidence = data['packages']
    engine = rpm_provenance if data['backend'] == 'rpm' else dpkg_provenance
    result = engine.evaluate([dict(f, sha256=entry['sha256']) for f in evidence['files']],
                             evidence['search'], evidence['packages'], schema='mrpatchy.rsnapshot.v1',
                             contract_version=1, max_files=1, accepts_path=lambda p: p == CONF,
                             label='rsnapshot', role_key='role', describe=lambda p: 'config')
    return next((r['provenance'] for r in result['records'] if r['path'] == CONF), 'unknown')


def advisory(inventory):
    from .startup_inventory import _rsnapshot_assessment, rsnapshot_state

    entry = next(e for e in inventory['entries'] if e['path'] == CONF)
    review = {'configuration_origin': origin(inventory, entry), 'authorizes_response': False,
              'hook_origin': 'not_assessed', 'configuration_complete': False}
    if rsnapshot_state(entry) != 'parsed':
        return review
    result, reports = _rsnapshot_assessment(entry)
    active = [c for c in result['commands'] if c.get('effective', True)]
    review.update(kinds=dict(Counter(c['kind'] for c in active)),
                  shell_commands=sum(bool(c['via_shell']) for c in active),
                  from_includes=sum(c['file'] != CONF for c in active),
                  parser_rejected=result['rejected_by_parser'],
                  configuration_complete=result['complete'] and all(not r['truncated'] and not r['inexact'] for _, r in reports))
    return review
