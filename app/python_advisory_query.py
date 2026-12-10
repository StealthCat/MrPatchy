"""OSV PyPI querybatch plan and pagination contract (issue #2613, part of #336).

Pure planning and read-back for the OSV ``querybatch`` API over a normalised
Python inventory (the output of ``app.python_dependency_inventory.normalize``).
Nothing here sends requests, reads files, touches the database or runs
Python: a caller performs the HTTP exchange and hands each parsed response to
``apply_response``.

Three outcomes are kept apart for every query, because collapsing any of them
would make a vulnerable component look clean:

* answered with advisory IDs;
* answered with no advisory (``no advisory returned``, which is not proof of safety);
* unanswered (malformed, incomplete or unpaged response), which is ``unknown``.

An advisory ID whose full record was not retrieved is also ``unknown`` for the
components that listed it; it never silently drops out of matching.
"""
import re

from app.python_dependency_inventory import VERSION, normalize_name

OSV_ECOSYSTEM='PyPI'
# OSV documents a maximum of 1000 queries per querybatch request.
MAX_QUERIES=1000
MAX_PAGES=10
MAX_IDS_PER_QUERY=1000
MAX_TOKEN=4096
ADVISORY_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
GAPS=[
    'Only the PyPI ecosystem is queried; an answered query with no advisory is not proof that the component is safe.',
]

MALFORMED_GAPS=('The inventory coverage gaps were malformed and could not all be carried over; '
                'coverage limits of this inventory are unknown.')


def plan(inventory):
    """Return a fresh query state for one normalised Python inventory.

    Components sharing one PEP 503 name and reported version share one
    query. Malformed components are counted and skipped. Queries beyond
    ``MAX_QUERIES`` are left out and named in a gap.
    """
    if not isinstance(inventory,dict):inventory={}
    raw=inventory.get('components')
    raw=raw if isinstance(raw,list) else []
    grouped={};skipped=0
    for comp in raw:
        if not isinstance(comp,dict):skipped+=1;continue
        key=comp.get('key');name=normalize_name(comp.get('name'));version=comp.get('version')
        if (not isinstance(key,str) or not key or name is None or name!=comp.get('name')
                or not isinstance(version,str) or not VERSION.fullmatch(version)):
            skipped+=1;continue
        grouped.setdefault((name,version),set()).add(key)
    ordered=sorted(grouped)
    left_out=ordered[MAX_QUERIES:]
    queries=[{'name':name,'version':version,'components':sorted(grouped[(name,version)]),
              'status':'pending','ids':[],'token':None,'pages':0,'reason':None}
             for name,version in ordered[:MAX_QUERIES]]
    gaps=list(GAPS)
    if skipped:gaps.append(f'{skipped} malformed component record(s) were not queried; their advisories are unknown.')
    if left_out:
        count=sum(len(grouped[k]) for k in left_out)
        gaps.append(f'More than {MAX_QUERIES} distinct package versions were listed; {len(left_out)} '
                    f'(covering {count} component(s)) were not queried and their advisories are unknown.')
    carried=inventory.get('gaps',[])
    if not isinstance(carried,list) or not all(isinstance(g,str) for g in carried):
        gaps.append(MALFORMED_GAPS)
    carried=carried if isinstance(carried,list) else []
    gaps.extend(g for g in carried if isinstance(g,str) and g not in gaps)
    return {'queries':queries,'skipped':skipped,'truncated':bool(left_out),
            'unqueried':sorted(k for pair in left_out for k in grouped[pair]),'gaps':gaps,'round':0}


def _pending(state):
    return [q for q in state['queries'] if q['status']=='pending']


def next_request(state):
    """Return the next querybatch body, or None when every query is settled.

    Settling the remaining queries as unanswered when the page limit is
    reached happens here, so a caller that stops early still gets no
    false ``no advisory returned``.
    """
    pending=_pending(state)
    if not pending:return None
    if state['round']>=MAX_PAGES:
        for q in pending:_unanswered(q,f'more than {MAX_PAGES} result pages were needed')
        return None
    body=[]
    for q in pending:
        query={'package':{'ecosystem':OSV_ECOSYSTEM,'name':q['name']},'version':q['version']}
        if q['token'] is not None:query['page_token']=q['token']
        body.append(query)
    return {'queries':body}


def _unanswered(query,reason):
    query['status']='unanswered';query['reason']=reason;query['token']=None


def apply_response(state,payload):
    """Consume one parsed querybatch response for the queries ``next_request`` sent.

    A response that is not a dict, has no ``results`` list or has the wrong
    number of results leaves every pending query unanswered. A malformed
    item, advisory ID or page token leaves only that query unanswered.
    """
    pending=_pending(state)
    if not pending:return state
    state['round']+=1
    results=payload.get('results') if isinstance(payload,dict) else None
    if not isinstance(results,list) or len(results)!=len(pending):
        for q in pending:_unanswered(q,'the advisory service returned an incomplete or malformed batch')
        return state
    for q,item in zip(pending,results):
        if not isinstance(item,dict):_unanswered(q,'the advisory service returned a malformed result');continue
        vulns=item.get('vulns',[])
        if not isinstance(vulns,list):_unanswered(q,'the advisory service returned a malformed advisory list');continue
        ids=[]
        for vuln in vulns:
            adv_id=vuln.get('id') if isinstance(vuln,dict) else None
            if not isinstance(adv_id,str) or not ADVISORY_ID.fullmatch(adv_id):ids=None;break
            ids.append(adv_id)
        if ids is None:_unanswered(q,'the advisory service returned an invalid advisory id');continue
        merged=sorted(set(q['ids'])|set(ids))
        if len(merged)>MAX_IDS_PER_QUERY:
            _unanswered(q,f'more than {MAX_IDS_PER_QUERY} advisories were listed');continue
        q['ids']=merged;q['pages']+=1
        token=item.get('next_page_token')
        if token in (None,''):q['status']='answered';q['token']=None
        elif not isinstance(token,str) or len(token)>MAX_TOKEN:_unanswered(q,'the advisory service returned a malformed page token')
        else:q['token']=token
    return state


def advisory_ids(state):
    """Distinct advisory IDs from answered queries, for record retrieval."""
    return sorted({i for q in state['queries'] if q['status']=='answered' for i in q['ids']})


def summary(state,records):
    """Summarise per-component query outcomes and select retrieved records.

    ``records`` maps an advisory ID to its full OSV record (a dict whose
    ``id`` equals the key) or to a reason string when retrieval failed.
    Returns the retrieved records in ID order, ready for the PyPI matcher,
    and one entry per component naming the unknown advisories.
    """
    records=records if isinstance(records,dict) else {}
    retrieved={};missing={}
    for adv_id in advisory_ids(state):
        record=records.get(adv_id)
        if isinstance(record,dict) and record.get('id')==adv_id:retrieved[adv_id]=record
        elif isinstance(record,str) and record:missing[adv_id]=record[:256]
        else:missing[adv_id]='the advisory record was not retrieved'
    components=[];counts={'answered':0,'no_advisory':0,'unanswered':0,'unretrieved':0}
    for q in state['queries']:
        status=q['status'] if q['status']!='pending' else 'unanswered'
        reason=q['reason'] if q['status']!='pending' else 'the query was never answered'
        unknown=[{'advisory':i,'reason':missing[i]} for i in q['ids'] if i in missing] if status=='answered' else []
        if status=='answered':
            outcome='no_advisory' if not q['ids'] else 'answered'
        else:outcome='unanswered'
        for key in q['components']:
            counts[outcome]+=1
            if unknown:counts['unretrieved']+=1
            components.append({'component':key,'name':q['name'],'version':q['version'],'outcome':outcome,
                               'advisories':list(q['ids']) if status=='answered' else [],
                               'unknown':unknown,'reason':reason if outcome=='unanswered' else None})
    components.sort(key=lambda c:c['component'])
    gaps=list(state['gaps'])
    if counts['unanswered']:
        gaps.append(f"{counts['unanswered']} component(s) had no complete advisory answer; their advisories are unknown, not absent.")
    if missing:
        gaps.append(f"{len(missing)} advisory record(s) could not be retrieved; {counts['unretrieved']} component(s) "
                    'listed by them are unknown for those advisories.')
    if counts['no_advisory']:
        gaps.append(f"{counts['no_advisory']} component(s) had no advisory returned; that is not proof of safety.")
    return {'ecosystem':OSV_ECOSYSTEM,'records':[retrieved[i] for i in sorted(retrieved)],
            'unretrieved':[{'advisory':i,'reason':missing[i]} for i in sorted(missing)],
            'components':components,'unqueried':list(state['unqueried']),'counts':counts,
            'truncated':state['truncated'],'gaps':gaps}
