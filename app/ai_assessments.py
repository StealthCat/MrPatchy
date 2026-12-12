"""Retained process assessments and explicit refresh intent, not a safe cache.

Writes use the existing distributed ai-triage lock. Rows never imply approval or
cross-host eligibility; diagnostic pruning intentionally does not delete them.
"""
import copy
import hashlib
import json
import time
import uuid
from sqlalchemy import String, Text, Double, JSON, Index, select, exists
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base, audit

COMPLETE=('low','medium','high','unknown')


class Assessment(Base):
    __tablename__='ai_behavior_assessments'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    subject: Mapped[str]=mapped_column(String(64),index=True)
    host_id: Mapped[str]=mapped_column(String(36),index=True)
    created: Mapped[float]=mapped_column(Double,default=time.time)
    source: Mapped[str]=mapped_column(String(30))
    model: Mapped[str]=mapped_column(String(100),default='')
    run_id: Mapped[str]=mapped_column(String(36),default='')
    policy_hash: Mapped[str]=mapped_column(String(64),default='')
    state_hash: Mapped[str]=mapped_column(String(64),index=True)
    result: Mapped[dict]=mapped_column(JSON)
    snapshot: Mapped[dict]=mapped_column(JSON)
    inputs: Mapped[list]=mapped_column(JSON,default=list)
    refresh: Mapped[dict]=mapped_column(JSON,default=dict)
    # Assessments are retained independently of diagnostic pruning. Keep the
    # exact-state lookup and per-host history bounded as that history grows.
    __table_args__=(
        Index('ix_ai_assessments_subject_state_created','subject','state_hash',created.desc(),id.desc()),
        Index('ix_ai_assessments_subject_host_created','subject','host_id',created.desc(),id.desc()),
    )


class Refresh(Base):
    __tablename__='ai_behavior_refreshes'
    subject: Mapped[str]=mapped_column(String(64),primary_key=True)
    id: Mapped[str]=mapped_column(String(36))
    created: Mapped[float]=mapped_column(Double,default=time.time)
    actor: Mapped[str]=mapped_column(String(64))
    reason: Mapped[str]=mapped_column(Text)
    previous: Mapped[str]=mapped_column(String(36))
    withdrew_approval: Mapped[bool]=mapped_column(default=False)


def exact_history_query(subject, state):
    query=(select(Assessment).where(Assessment.subject==subject,Assessment.state_hash==state)
        .order_by(Assessment.created.desc(),Assessment.id.desc()))
    return query.with_hint(Assessment,
        'FORCE INDEX FOR JOIN (ix_ai_assessments_subject_state_created)',dialect_name='mysql')


def subject_history_query(subject, host_id):
    query=(select(Assessment).where(Assessment.subject==subject,Assessment.host_id==host_id)
        .order_by(Assessment.created.desc(),Assessment.id.desc()))
    return query.with_hint(Assessment,
        'FORCE INDEX FOR JOIN (ix_ai_assessments_subject_host_created)',dialect_name='mysql')


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def state_hash(row):
    return digest([row.id,row.host_id,row.evidence,row.verdict,row.analysis])


def revision(row):
    return digest([state_hash(row),row.approved,row.attempted])


def lease_revision(row):
    # Same as revision() but ignores the observation-only process_identity, which
    # record_behavior refreshes whenever a new PID of the behavior appears. An
    # in-flight triage lease must survive that refresh.
    evidence={key:value for key,value in (row.evidence or {}).items() if key!='process_identity'}
    return digest([digest([row.id,row.host_id,evidence,row.verdict,row.analysis]),row.approved,row.attempted])


def refresh_info(row):
    return {} if not row else {'id':row.id,'created':row.created,'actor':row.actor,'reason':row.reason,
        'previous':row.previous,'withdrew_approval':row.withdrew_approval,'bypass_cache':True}


def refusal(s,row,expected,withdraw_approval):
    """Return why Re-triage cannot be queued for this exact revision, or ''."""
    if revision(row)!=expected:return 'Assessment or approval changed; reopen Re-triage before submitting'
    if row.verdict not in COMPLETE:return 'Re-triage requires a completed assessment; use Retry for failed or pending work'
    if s.get(Refresh,row.id):return 'A re-triage request already exists'
    if row.approved and not withdraw_approval:return 'Explicitly confirm withdrawal of the current approval before re-triage'
    from .ai_retry import TriageRetry
    retry=s.get(TriageRetry,row.id)
    if retry and retry.provider_until>time.time():return 'Provider Retry-After is still active; retry after the displayed eligibility time.'
    return ''


def queue(s,row,expected,reason,actor,withdraw_approval):
    from . import ai_retry
    problem=refusal(s,row,expected,withdraw_approval)
    if problem:raise ValueError(problem)
    ai_retry.manual(s,row)
    saved=s.scalar(exact_history_query(row.id,state_hash(row)).limit(1))
    if not saved:
        # Preserve only what actually exists; do not invent an old model, run,
        # input binding or assessment timestamp from the current saved settings.
        saved=Assessment(id=str(uuid.uuid4()),subject=row.id,host_id=row.host_id,source='legacy',
            state_hash=state_hash(row),result={'risk':row.verdict,'saved_analysis':row.analysis},snapshot=copy.deepcopy(row.evidence))
        s.add(saved)
    request=Refresh(subject=row.id,id=str(uuid.uuid4()),actor=actor,reason=reason,previous=saved.id,withdrew_approval=row.approved)
    s.add(request)
    if row.approved:audit(s,'withdraw behavior approval for re-triage',actor+' '+row.id+' '+reason)
    row.approved=False;row.attempted=0;row.verdict='pending'
    row.analysis='Administrator requested fresh triage. Previous result is retained in Assessment history; AI policy and admission limits still apply.'
    audit(s,'request AI re-triage',actor+' '+row.id+' '+request.id+' '+reason)
    return request


def triage_policy(first, followup):
    """Use a distinct policy digest for every split route, even on a one-call result."""
    from . import ai
    policy = ai.investigation_policy()
    if followup and followup != first:
        policy = {**policy, 'routing': {'version': 2, 'first': first, 'followup': followup}}
    return policy, [digest([policy]), digest([policy, policy])]


def record(s,row,model,result,inputs):
    from . import ai_runs
    request=s.get(Refresh,row.id)
    saved=Assessment(id=str(uuid.uuid4()),subject=row.id,host_id=row.host_id,source='ai',model=model.strip(),
        run_id=ai_runs.active.get() or '',policy_hash=digest([item['policy'] for item in inputs]),
        state_hash=state_hash(row),result=copy.deepcopy(result),snapshot=copy.deepcopy(row.evidence),
        inputs=copy.deepcopy(inputs),refresh=refresh_info(request))
    s.add(saved)
    if request:s.delete(request)
    return saved


def record_reuse(s, row, hit):
    """Retain an exact cache hit without misrepresenting it as a provider call."""
    if s.get(Refresh, row.id):
        raise ValueError('Explicit Re-triage cannot reuse a known-good candidate')
    result=copy.deepcopy(hit['result'])
    result['known_good_reuse']={'fingerprint':hit['fingerprint'],
        'source_assessment_id':hit['assessment_id'],
        'source_subject':hit['source_subject'],
        'source_host_id':hit['source_host_id'],'source_created':hit['created']}
    saved=Assessment(id=str(uuid.uuid4()),subject=row.id,host_id=row.host_id,
        source='known_good',model=hit['model'],run_id='',policy_hash=hit['policy_hash'],
        state_hash=state_hash(row),result=result,snapshot=copy.deepcopy(row.evidence),
        inputs=[],refresh={})
    s.add(saved)
    return saved


REUSE_SCAN_CHUNK=200


def reused_page(s, stmt, subject, offset, limit):
    """Return one page of rows whose current state came from an exact known-good reuse.

    ``stmt`` is the caller's ordered, already-authorized Behavior query without
    offset or limit, and ``subject`` is its Behavior ID column. A SQL EXISTS
    prefilter keeps the scan to completed rows with a retained known-good
    assessment; current_reuse then confirms each chunk, so the result matches the
    list badge exactly. offset/limit count confirmed rows, and the scan walks at
    most the prefiltered rows needed to fill the requested page.
    """
    stmt=stmt.where(exists().where(Assessment.subject==subject,Assessment.source=='known_good'))
    page=[];skipped=0;scanned=0
    while len(page)<limit:
        chunk=list(s.scalars(stmt.offset(scanned).limit(REUSE_SCAN_CHUNK)))
        if not chunk:break
        scanned+=len(chunk)
        marked=current_reuse(s,chunk)
        for row in chunk:
            if row.id not in marked:continue
            if skipped<offset:skipped+=1;continue
            page.append(row)
            if len(page)==limit:break
    return page


def retriage_candidates(s, stmt, subject, limit, cached=False):
    """Return up to ``limit`` rows Re-triage would accept now, plus whether more match.

    ``stmt`` is the caller's ordered, already-authorized Behavior query (the same
    scope as the Investigations list) and ``subject`` its Behavior ID column. Rows
    are kept in list order and filtered with the same checks the bulk endpoint
    applies before queueing, except approval withdrawal, which the administrator
    still confirms explicitly. Read-only: nothing is reserved or written, so the
    exact revision returned with each row is rechecked at submission.
    """
    from .ai_claims import Claim
    from .ai_retry import TriageRetry
    from .db import Behavior
    stmt=stmt.where(Behavior.verdict.in_(COMPLETE),~exists().where(Refresh.subject==subject))
    if cached:stmt=stmt.where(exists().where(Assessment.subject==subject,Assessment.source=='known_good'))
    found=[];scanned=0;now=time.time()
    while len(found)<=limit:
        chunk=list(s.scalars(stmt.offset(scanned).limit(REUSE_SCAN_CHUNK)))
        if not chunk:break
        scanned+=len(chunk)
        ids=[row.id for row in chunk]
        running=set(s.scalars(select(Claim.subject).where(Claim.subject.in_(ids),Claim.expires>now)))
        waiting=set(s.scalars(select(TriageRetry.subject).where(TriageRetry.subject.in_(ids),TriageRetry.provider_until>now)))
        marked=current_reuse(s,chunk) if cached else None
        for row in chunk:
            if row.verdict not in COMPLETE or row.id in running or row.id in waiting:continue
            if marked is not None and row.id not in marked:continue
            found.append(row)
            if len(found)>limit:break
    return found[:limit],len(found)>limit


def current_reuse(s, rows, include_source=False):
    """Map behavior IDs whose current state came from an exact known-good reuse.

    Only the newest retained assessment for each row's exact current state counts,
    so a later provider result, re-triage request or changed evidence clears the
    mark. One column-projected query serves the whole page. Non-administrators
    receive only the flag: source identifiers may belong to another server.
    """
    states={row.id:state_hash(row) for row in rows if row.verdict in COMPLETE}
    if not states:return {}
    newest={}
    query=(select(Assessment.id,Assessment.subject,Assessment.state_hash,Assessment.created,Assessment.source)
        .where(Assessment.subject.in_(list(states)),Assessment.state_hash.in_(set(states.values())))
        .order_by(Assessment.created.desc(),Assessment.id.desc()))
    for item in s.execute(query):
        if states.get(item.subject)==item.state_hash and item.subject not in newest:newest[item.subject]=item
    reused={subject:item.id for subject,item in newest.items() if item.source=='known_good'}
    if not include_source:return {subject:{'cached':True} for subject in reused}
    result={}
    for saved in s.scalars(select(Assessment).where(Assessment.id.in_(list(reused.values())))):
        link=saved.result.get('known_good_reuse') if isinstance(saved.result,dict) else None
        link=link if isinstance(link,dict) else {}
        result[saved.subject]={'cached':True,'assessment_id':saved.id,'created':saved.created,
            'source_assessment_id':link.get('source_assessment_id') if isinstance(link.get('source_assessment_id'),str) else None,
            'source_subject':link.get('source_subject') if isinstance(link.get('source_subject'),str) else None,
            'source_created':link.get('source_created') if isinstance(link.get('source_created'),(int,float)) else None}
    return result
