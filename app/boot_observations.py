"""Last observed Debian boot change with unchanged package evidence. No execution authority."""
import hashlib
import re

from .db import Setting

WINDOW = 7 * 86400


def _stamp(value):
    return type(value) in (float, int) and 0 < value < 253402300800


def _valid_digest(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) and value != '0'*64


def _binding(inventory, identity):
    machine = inventory.get('machine_id')
    status = inventory.get('status')
    if (not isinstance(machine, str) or not re.fullmatch('[a-f0-9]{32}', machine)
            or machine == '0'*32 or not isinstance(status, str) or not status
            or not isinstance(inventory.get('os'), str) or inventory.get('package_manager') == 'rpm'):
        return None
    digest = hashlib.sha256(repr((identity, machine, inventory['os'])).encode('utf8', 'surrogatepass'))
    digest.update(status.encode('utf8', 'surrogatepass'))
    return digest.hexdigest()


def observe(session, host, inventory, boot, now):
    key = 'boot-change:' + host.id
    row = session.get(Setting, key)
    previous = row.value if row and isinstance(row.value, dict) else {}
    at = inventory.get('collected')
    binding = None
    if (_valid_digest(boot)
            and _stamp(at) and abs(now-at) <= 300):
        binding = _binding(inventory, (host.fingerprint, host.lifecycle_revision))
    if not binding:
        if row:
            session.delete(row)
        return
    value = {'binding': binding, 'boot': boot, 'at': at, 'received': now}
    last = previous.get('at')
    received = previous.get('received')
    if (previous.get('binding') == binding and _valid_digest(previous.get('boot'))
            and _stamp(last) and _stamp(received)
            and 0 < at-last <= WINDOW and 0 < now-received <= WINDOW):
        if previous.get('boot') != boot:
            value.update(before=min(last, received), after=max(at, now))
        elif 'before' in previous and 'after' in previous:
            value.update(before=previous['before'], after=previous['after'])
    if row:
        row.value = value
    else:
        session.add(Setting(key=key, value=value))


def transition(session, item, inventory, identity, now):
    row = session.get(Setting, 'boot-change:' + item['host_id'])
    value = row.value if row and isinstance(row.value, dict) else {}
    before, after = value.get('before'), value.get('after')
    if (_stamp(before) and _stamp(after) and _valid_digest(value.get('boot'))
            and now-WINDOW <= before < after <= now
            and 0 < item['resolved_at'] < before and value.get('at') == inventory.get('collected')
            and value.get('binding') and value['binding'] == _binding(inventory, identity)):
        return {'before': before, 'after': after}
    return None
