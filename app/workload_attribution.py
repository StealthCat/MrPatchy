"""Container workload to observed-process attribution contract (#2577, part of #336).

Pure and read-only. It links a normalised workload (``workload_inventory.normalize``)
to an observed process only when both carry the same full process identity:
boot ID, PID namespace, PID and start time. That is the identity the agent records
for triage observations. A PID alone is reused across process lifetimes, reboots
and namespaces, so a PID-only match is reported as a gap and never linked.

Nothing here reads /proc, runs a container runtime or touches storage. A process
that matches no workload is "not attributed"; that is not a claim that it runs
outside a container.
"""
import re

from app.workload_inventory import RUNTIMES

MAX_OBSERVATIONS=4096
MAX_IDENTITIES=64  # per workload; the inventory keeps at most 64 PIDs per container
MAX_PID=2**22
BOOT_ID=re.compile(r'^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$')
OBSERVATION_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
GAPS=[
    'A process links to a workload only when boot, PID namespace, PID and start time all match; a PID alone is never evidence.',
    'An observed process that matches no workload is not attributed. That does not prove it runs outside a container.',
]


def identity(value):
    """Return the comparable ``(boot_id, pid_namespace, pid, start_ticks)`` tuple, or None.

    Extra keys such as ``proc_device`` are ignored; the four identity fields must be
    present with exact types. ``bool`` is not accepted as an integer.
    """
    if not isinstance(value,dict):return None
    pid=value.get('pid');namespace=value.get('pid_namespace');start=value.get('start_ticks');boot=value.get('boot_id')
    if type(pid) is not int or not 0<pid<MAX_PID:return None
    if type(namespace) is not int or namespace<=0:return None
    if type(start) is not int or start<0:return None
    if not isinstance(boot,str) or not BOOT_ID.fullmatch(boot):return None
    return (boot,namespace,pid,start)


def _valid_pids(pids):
    return isinstance(pids,list) and all(type(pid) is int and 0<pid<MAX_PID for pid in pids)


def _workloads(inventory):
    """Return ``(workloads by key, rejected count)``.

    Every row that is not a dict with a string ``key``, a known ``state`` and a
    ``pids`` list of bounded non-bool integers is skipped and counted, so one
    malformed row cannot abort or silently shrink attribution of its valid peers.
    Rows that repeat a key are all withheld and counted, never guessed between.
    """
    items=inventory.get('workloads') if isinstance(inventory,dict) else None
    result={};rejected=0;duplicates=set()
    for item in items if isinstance(items,list) else []:
        if not (isinstance(item,dict) and isinstance(item.get('key'),str) and item.get('state') in ('running','stopped')
                and _valid_pids(item.get('pids'))):
            rejected+=1;continue
        key=item['key']
        if key in duplicates:rejected+=1;continue
        if key in result:del result[key];duplicates.add(key);rejected+=2;continue
        result[key]=item
    return result,rejected


def attribute(inventory,workload_identities,observations):
    """Link observed processes to workloads by exact full process identity.

    ``inventory`` is a normalised workload inventory. ``workload_identities`` maps a
    workload key to the full identities the collector recorded for that workload's
    PIDs. ``observations`` is a list of ``{'id': ..., 'identity': {...}}`` records,
    for example retained behaviour observations.

    Malformed, inconsistent or conflicting records are skipped and counted, never
    guessed. Output is deterministic for the same input.
    """
    rejected=0;truncated=False;conflicts=0
    gaps=list(GAPS)
    if not isinstance(inventory,dict):gaps.append('The workload inventory was missing or malformed; no process can be attributed.')
    workloads,skipped=_workloads(inventory);rejected+=skipped

    # 1. Identities claimed for each running workload. Each identity's PID must be
    # one of that workload's reported PIDs.
    claims={}
    raw=workload_identities if isinstance(workload_identities,dict) else {}
    if workload_identities is not None and not isinstance(workload_identities,dict):rejected+=1
    for key in sorted(raw,key=str):
        workload=workloads.get(key) if isinstance(key,str) else None
        items=raw[key]
        if workload is None or not isinstance(items,list):rejected+=1;continue
        if len(items)>MAX_IDENTITIES:rejected+=len(items)-MAX_IDENTITIES;items=items[:MAX_IDENTITIES];truncated=True
        for item in items:
            value=identity(item)
            if workload['state']!='running' or value is None or value[2] not in workload['pids']:rejected+=1;continue
            claims.setdefault(value,set()).add(key)
    # One collector snapshot sees one start time for a PID in a namespace. Two
    # different starts for the same slot, or one identity claimed by two
    # workloads, is inconsistent evidence: link neither.
    starts={}
    for value in claims:starts.setdefault(value[:3],set()).add(value[3])
    index={}
    for value,keys in claims.items():
        if len(keys)==1 and len(starts[value[:3]])==1:index[value]=next(iter(keys))
        else:conflicts+=1
    verified={}
    for value,key in index.items():verified.setdefault(key,set()).add(value[2])

    # 2. Observations, deduplicated by ID. A repeated ID with a different identity
    # is a conflict and both copies are skipped.
    records={};duplicates=set()
    if observations is not None and not isinstance(observations,list):rejected+=1
    items=observations if isinstance(observations,list) else []
    if len(items)>MAX_OBSERVATIONS:rejected+=len(items)-MAX_OBSERVATIONS;items=items[:MAX_OBSERVATIONS];truncated=True
    for item in items:
        oid=item.get('id') if isinstance(item,dict) else None
        value=identity(item.get('identity')) if isinstance(item,dict) else None
        if not isinstance(oid,str) or not OBSERVATION_ID.fullmatch(oid) or value is None:rejected+=1;continue
        if oid in duplicates:rejected+=1;continue
        if oid in records:
            if records[oid]==value:continue
            del records[oid];duplicates.add(oid);rejected+=2;conflicts+=1;continue
        records[oid]=value

    # 3. Link exact matches only; classify near misses so they are visible.
    claimed_pids={value[2] for value in claims}
    plain_pids=set()
    for key,workload in workloads.items():
        if workload['state']=='running':plain_pids.update(set(workload['pids'])-verified.get(key,set()))
    links=[];unattributed=[];reused=0;pid_only=0
    linked={key:[] for key in workloads}
    for oid in sorted(records):
        value=records[oid];key=index.get(value)
        if key is not None:
            links.append({'workload':key,'observation':oid,'pid':value[2],'image_digest':workloads[key].get('image_digest')})
            linked[key].append(oid);continue
        unattributed.append(oid)
        if value in claims:continue  # a conflicting identity, already counted
        if value[2] in claimed_pids:reused+=1
        elif value[2] in plain_pids:pid_only+=1

    summary=[]
    unverified=0
    for key in sorted(workloads):
        workload=workloads[key]
        pids=set(workload['pids']) if workload['state']=='running' else set()
        good=verified.get(key,set())&pids;missing=len(pids-good);unverified+=missing
        summary.append({'key':key,'state':workload['state'],'observations':linked[key],
                        'verified_pids':len(good),'unverified_pids':missing})

    if unverified:gaps.append(f'{unverified} workload PID(s) had no full process identity and cannot be linked.')
    if pid_only:gaps.append(f'{pid_only} observed process(es) shared only a PID with a workload and were not linked.')
    if reused:gaps.append(f'{reused} observed process(es) had a workload PID with a different start time, boot or PID namespace and were not linked.')
    if conflicts:gaps.append(f'{conflicts} process identity conflict(s) were found; the conflicting records were not linked.')
    if rejected:gaps.append(f'{rejected} malformed, inconsistent or excess record(s) were skipped.')
    if truncated:gaps.append('Input exceeded the attribution bounds; attribution is incomplete.')
    if isinstance(inventory,dict):
        if inventory.get('truncated'):gaps.append('The workload inventory is incomplete, so a process may belong to an unlisted workload.')
        runtimes=inventory.get('runtimes') if isinstance(inventory.get('runtimes'),dict) else {}
        for name in RUNTIMES:
            if runtimes.get(name)!='accessible':
                gaps.append(f'{name} workloads were not inventoried, so their processes cannot be attributed.')
    counts={'linked':len(links),'unattributed':len(unattributed),'pid_only':pid_only,'reused':reused,
            'conflicts':conflicts,'unverified_pids':unverified}
    return {'links':links,'workloads':summary,'unattributed':unattributed,'counts':counts,
            'rejected':rejected,'truncated':truncated,'gaps':gaps}
