"""Local package attribution for the rsnapshot config and argument-free advisory features."""

from collections import Counter

from . import config_origin, persistence

CONF = persistence.RSNAPSHOT_CONF


def validate(inventory):
    config_origin.validate(inventory, 'rsnapshot', CONF, 'rsnapshot')


def origin(inventory, entry):
    return config_origin.origin(inventory, entry, 'rsnapshot', CONF)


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
