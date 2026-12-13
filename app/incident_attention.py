"""Apply only verified exact-detection exceptions to scanner attention (#343)."""
from collections import Counter, defaultdict

from sqlalchemy import select

from . import incident_suppression as contract, incidents, notifications
from .db import Host
from .incident_suppression_store import IncidentSuppression

MAX_ACTIVE = 512
MAX_TARGETS = 4096


def identity(host_id, finding):
    return incidents.digest({'host':host_id,'path':finding['path'],'sha256':finding['sha256']})


def active(s, now, hosts=None):
    """Index the bounded active set. On overflow show every finding."""
    index = defaultdict(list)
    query = select(IncidentSuppression).where(
        IncidentSuppression.state=='active', IncidentSuppression.expires_at>now).limit(MAX_ACTIVE+1)
    rows = list(s.scalars(query))
    if len(rows)>MAX_ACTIVE:
        return None
    total = 0
    for row in rows:
        data = row.record
        if not contract.verify(data) or data['id']!=row.id or data['state']!='active':
            continue
        if row.host_id not in data['server_ids'] or identity(row.host_id,data['fingerprint'])!=row.incident_id:
            continue
        if data['created_at']!=row.created or data['expires_at']!=row.expires_at:
            continue
        total += len(data['server_ids'])
        if total>MAX_TARGETS:
            return None
        for host_id in data['server_ids']:
            if hosts is None or host_id in hosts:
                index[identity(host_id,data['fingerprint'])].append(data)
    return dict(index)


def matches(index, row, now):
    return any(contract.evaluate(record,row.host_id,row.evidence,now)['suppressed']
               for record in (index or {}).get(row.id,()))


def candidates(s, keys):
    keys = sorted(keys)
    for start in range(0,len(keys),400):
        yield from s.scalars(select(incidents.Incident).join(
            Host,Host.id==incidents.Incident.host_id).where(
            incidents.Incident.id.in_(keys[start:start+400]),
            incidents.Incident.state.in_(('open','acknowledged')), Host.deleted_at==0))


def counts(s, hosts, now):
    index = active(s,now,set(hosts))
    return Counter(row.host_id for row in candidates(s,index or {}) if matches(index,row,now)), index is not None


def muted_events(s, host_id=None):
    n,r = notifications.NotificationEvent,notifications.NotificationRevision
    query = select(n.subject_id).join(Host,Host.id==n.host_id).where(Host.deleted_at==0).join(r,(r.event_id==n.id)&(r.revision==n.revision)).where(
        n.source==incidents.NOTIFICATION_SOURCE,n.kind==incidents.NOTIFICATION_KIND,
        r.lifecycle=='resolved',r.subject_revision=='suppressed')
    if host_id is not None:
        query = query.where(n.host_id==host_id)
    return set(s.scalars(query))


def transition(s, row, suppressed, now):
    # Fixed reasons only. Exception owner, reason and fingerprint remain inside the case.
    notifications.publish(s,source=incidents.NOTIFICATION_SOURCE,kind=incidents.NOTIFICATION_KIND,
        subject_type=incidents.NOTIFICATION_SUBJECT,subject_id=row.id,host_id=row.host_id,
        subject_revision='suppressed' if suppressed else 'attention-restored:'+incidents.digest([row.scan_id,row.updated]),
        severity='info' if suppressed else 'high',minimum_role='admin',now=now,
        lifecycle='resolved' if suppressed else 'active',
        reason=('A temporary exception covers this exact scanner finding. The incident remains open.'
                if suppressed else 'The scanner finding is no longer covered by an exception. Review the current evidence.'),
        deep_link='#servers/'+row.host_id+'/security')


def reconcile(s, now):
    """Recheck the exception and event sets, including expiry without another scan."""
    index = active(s,now)
    muted = muted_events(s)
    for row in candidates(s,muted.union(index or {})):
        suppressed = matches(index,row,now)
        if suppressed != (row.id in muted):
            transition(s,row,suppressed,now)
