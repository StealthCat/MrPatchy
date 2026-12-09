"""Self-maintenance impact planner for a proposed host transaction (#444, #2529).

Pure data and comparison: nothing here reads the database, a clock, the network or a host, and nothing
here drains, fails over, dispatches, approves or authorizes anything. A caller supplies

* ``rows``: placement rows from ``deployment_topology.classify`` (``id``, ``kind``, ``required``,
  ``host_identity``, ``storage_id``, ``state`` and an optional ``conflict`` flag);
* ``health``: the unified deployment-health state per component id (``deployment_health.STATES``);
  a missing entry is ``unknown``;
* ``transaction``: the target ``host_identity`` and the transaction's ``effects`` codes;
* ``executing``: the id of the worker that would carry out the transaction, if known;
* ``supported_failover``: component kinds whose failover the deployment genuinely supports.

``plan`` returns one decision, in increasing severity: ``proceed``, ``drain_first``, ``defer`` or
``block``. It is advisory observation only. Unknown, stale, unverified or conflicting placement and
unmodeled effects are never counted as safe, and database and shared-storage kinds are never counted as
redundant merely because a second component is registered.
"""
import hashlib
import json

from . import deployment_topology

PROCEED='proceed'
DRAIN_FIRST='drain_first'
DEFER='defer'
BLOCK='block'
DECISIONS=(PROCEED,DRAIN_FIRST,DEFER,BLOCK)
_SEVERITY={name:index for index,name in enumerate(DECISIONS)}

# Mr Patchy function each component kind provides.
FUNCTIONS={
    'controller':'api_and_ui',
    'scheduler':'dispatch',
    'worker':'job_execution',
    'database':'state',
    'proxy':'controller_access',
    'artifact_store':'durable_artifacts',
}
KINDS=tuple(sorted(FUNCTIONS))
# Kinds whose second instance is not a working substitute unless failover is explicitly supported.
FAILOVER_GATED=('artifact_store','database')

# Only an explicitly proven files-only package change is non-disruptive. Every other effect can stop or
# restart services on the target, including maintainer-script restarts nobody modelled.
NON_DISRUPTIVE=('package_files_only',)
DISRUPTIVE=('container_runtime_restart','distribution_upgrade','firmware_activation','kernel_change',
            'package_change','reboot','service_restart','unknown_restart')
EFFECTS=NON_DISRUPTIVE+DISRUPTIVE

HEALTH_STATES=('offline','degraded','unknown','maintenance','healthy')
READY='healthy'
DRAINED='maintenance'
# States in which a component is not serving, so it needs no drain. Degraded and unknown components may
# still be serving and are drained conservatively.
NOT_SERVING=(DRAINED,'offline')

MAX_COMPONENTS=1000
MAX_EFFECTS=32
MAX_TEXT=255

# Fixed reason codes.
R_INVALID='invalid_input'
R_UNKNOWN_EFFECT='unknown_effect'
R_UNKNOWN_KIND='unknown_component_kind'
R_UNPROVEN='unproven_required_placement'
R_CONFLICT='conflicting_required_placement'
R_NON_DISRUPTIVE='non_disruptive_transaction'
R_UNAFFECTED='no_component_on_target'
R_NO_SUBSTITUTE='no_ready_substitute'
R_NO_FAILOVER='no_supported_failover'
R_EXECUTOR_ON_TARGET='executing_worker_on_target'
R_NO_EXECUTOR='no_other_ready_worker'
R_DRAIN='affected_component_ready'
R_SUBSTITUTE='ready_substitute_available'


def _text(value):
    return isinstance(value,str) and 0<len(value)<=MAX_TEXT and value.strip()==value


def _refuse(code,field):
    return {'decision':BLOCK,'reasons':[R_INVALID],'error':{'code':code,'field':field},
            'affected':[],'drain':[],'functions_lost':[],'plan_fingerprint':None}


def _validate(rows,health,transaction,executing,supported_failover):
    if not isinstance(rows,list) or len(rows)>MAX_COMPONENTS:return 'rows_invalid','rows'
    seen=set()
    for index,row in enumerate(rows):
        if not isinstance(row,dict) or not _text(row.get('id')):return 'row_invalid','rows[%d]'%index
        if row['id'] in seen:return 'duplicate_component','rows[%d]'%index
        seen.add(row['id'])
        if row.get('state') not in ('verified','unverified','stale','unknown'):return 'row_state_invalid','rows[%d]'%index
        if not isinstance(row.get('required'),bool):return 'row_required_invalid','rows[%d]'%index
        if 'conflict' in row and not isinstance(row['conflict'],bool):return 'row_conflict_invalid','rows[%d]'%index
        # Unknown string kinds are refused later as an unknown kind; anything else is malformed.
        if row.get('kind') is not None and not isinstance(row.get('kind'),str):return 'row_kind_invalid','rows[%d]'%index
        if row['state']=='verified' and not _text(row.get('host_identity')):return 'row_host_invalid','rows[%d]'%index
        storage=row.get('storage_id')
        if storage is not None and not _text(storage):return 'row_storage_invalid','rows[%d]'%index
    if health is None:health={}
    if not isinstance(health,dict) or len(health)>MAX_COMPONENTS:return 'health_invalid','health'
    for key,value in health.items():
        if not _text(key) or value not in HEALTH_STATES:return 'health_invalid','health'
    if not isinstance(transaction,dict) or set(transaction)!={'host_identity','effects'}:return 'transaction_invalid','transaction'
    if not _text(transaction['host_identity']):return 'transaction_host_invalid','transaction.host_identity'
    effects=transaction['effects']
    if not isinstance(effects,list) or not effects or len(effects)>MAX_EFFECTS or not all(_text(e) for e in effects):
        return 'transaction_effects_invalid','transaction.effects'
    if executing is not None and not isinstance(executing,str):return 'executing_invalid','executing'
    if executing is not None and executing not in seen:return 'executing_unknown','executing'
    if not isinstance(supported_failover,(list,tuple)) or not all(k in KINDS for k in supported_failover):
        return 'supported_failover_invalid','supported_failover'
    return None


def _fingerprint(rows,health,transaction,executing,supported_failover):
    canonical={
        'rows':sorted(({k:r.get(k) for k in ('id','kind','required','host_identity','storage_id','state','conflict')}
                       for r in rows),key=lambda r:r['id']),
        'health':{k:health[k] for k in sorted(health)},
        'transaction':{'host_identity':transaction['host_identity'],'effects':sorted(set(transaction['effects']))},
        'executing':executing,
        'supported_failover':sorted(set(supported_failover)),
    }
    data=json.dumps(canonical,sort_keys=True,separators=(',',':'),default=str).encode()
    return hashlib.sha256(data).hexdigest()


def _domains(rows):
    """Map each verified component id to its failure domain, merging hosts that share storage."""
    domains=deployment_topology.failure_domains(rows)
    return {cid:index for index,group in enumerate(domains) for cid in group}


def plan(rows,transaction,health=None,executing=None,supported_failover=()):
    """Return an advisory decision for patching ``transaction['host_identity']``.

    The decision never authorizes a mutation, drain or failover; it only explains which Mr Patchy
    functions the transaction would interrupt and what must hold before it could proceed.
    """
    problem=_validate(rows,health,transaction,executing,supported_failover)
    if problem:return _refuse(*problem)
    health=dict(health or {})
    fingerprint=_fingerprint(rows,health,transaction,executing,supported_failover)
    reasons=set();decision=PROCEED

    def escalate(level,code):
        nonlocal decision
        reasons.add(code)
        if _SEVERITY[level]>_SEVERITY[decision]:decision=level

    effects=set(transaction['effects'])
    if effects-set(EFFECTS):escalate(BLOCK,R_UNKNOWN_EFFECT)
    if any(r.get('kind') not in FUNCTIONS for r in rows):escalate(BLOCK,R_UNKNOWN_KIND)
    disruptive=bool(effects-set(NON_DISRUPTIVE))
    result=lambda **extra:dict({'decision':decision,'reasons':sorted(reasons),'error':None,
                                'plan_fingerprint':fingerprint},**extra)
    if not disruptive:
        if decision==PROCEED:reasons.add(R_NON_DISRUPTIVE)
        return result(affected=[],drain=[],functions_lost=[])

    for row in rows:
        if not row['required']:continue
        if row.get('conflict'):escalate(BLOCK,R_CONFLICT)
        elif row['state']!='verified':escalate(BLOCK,R_UNPROVEN)
    if executing is not None:
        # The executing worker must be provably on or off the target, required or not.
        row=next(r for r in rows if r['id']==executing)
        if row.get('kind')!='worker' or row.get('conflict') or row['state']!='verified':escalate(BLOCK,R_UNPROVEN)

    target=transaction['host_identity']
    known=[r for r in rows if r.get('kind') in FUNCTIONS and r['state']=='verified' and not r.get('conflict')]
    domain=_domains(known)
    hit={domain[r['id']] for r in known if r['host_identity']==target}
    affected=sorted((r for r in known if domain[r['id']] in hit),key=lambda r:r['id'])
    affected_ids={r['id'] for r in affected}
    state=lambda cid:health.get(cid,'unknown')

    def substitutes(kind):
        return sorted(r['id'] for r in known if r['kind']==kind and r['id'] not in affected_ids and state(r['id'])==READY)

    lost=set();drain=set()
    for kind in sorted({r['kind'] for r in affected if r['required']}):
        if kind in FAILOVER_GATED and kind not in supported_failover:
            escalate(DEFER,R_NO_FAILOVER);lost.add(FUNCTIONS[kind]);continue
        if not substitutes(kind):
            escalate(DEFER,R_NO_SUBSTITUTE);lost.add(FUNCTIONS[kind]);continue
        reasons.add(R_SUBSTITUTE)
        ready=[r['id'] for r in affected if r['kind']==kind and state(r['id']) not in NOT_SERVING]
        if ready:escalate(DRAIN_FIRST,R_DRAIN);drain.update(ready)

    if executing is not None and executing in affected_ids:
        escalate(DRAIN_FIRST,R_EXECUTOR_ON_TARGET);drain.add(executing)
        if not substitutes('worker'):escalate(DEFER,R_NO_EXECUTOR);lost.add(FUNCTIONS['worker'])

    if not affected and decision==PROCEED:reasons.add(R_UNAFFECTED)
    return result(affected=[{'id':r['id'],'kind':r['kind'],'function':FUNCTIONS[r['kind']],
                             'required':r['required'],'health':state(r['id'])} for r in affected],
                  drain=sorted(drain) if decision==DRAIN_FIRST else [],
                  functions_lost=sorted(lost))
