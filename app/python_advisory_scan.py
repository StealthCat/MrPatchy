"""OSV PyPI scan driver over injected transport (issue #2638, part of #336).

Runs the pure OSV ``querybatch`` plan (``app.python_advisory_query``) and the
pure PyPI matcher (``app.python_advisory_match``) end to end for one
normalised Python inventory. The caller injects both network steps:

* ``send_batch(body)`` sends one querybatch body and returns the parsed JSON;
* ``fetch_records(ids)`` returns ``{advisory_id: record | reason}`` (for
  example ``app.advisories._fetch_records``).

Nothing here sends requests, reads files, touches the database or decides
whether sending is allowed: the advisory-check opt-in and data-sharing gates
stay with the caller. A failed or malformed exchange always becomes
``unknown``; it never makes a component look unaffected. Exception text from
a callable is never copied into the result, because it can carry URLs,
headers or response bodies.
"""
from app import python_advisory_match, python_advisory_query

MALFORMED_INVENTORY=('The Python inventory was malformed, so no advisory query was sent; '
                     'advisories for every component of this inventory are unknown.')
SEND_FAILED='the advisory service request failed'
FETCH_FAILED='the advisory record request failed'
INVALID_RECORDS='the advisory record request returned a malformed result'


def _well_formed(inventory):
    if not isinstance(inventory,dict):return False
    for field in ('components','environments'):
        if not isinstance(inventory.get(field,[]),list):return False
    gaps=inventory.get('gaps',[])
    return isinstance(gaps,list) and all(isinstance(g,str) for g in gaps)


def _not_run():
    return {'ecosystem':python_advisory_query.OSV_ECOSYSTEM,'complete':False,'sent':0,'fetched':0,
            'query':None,'match':None,'unknown_components':[],'gaps':[MALFORMED_INVENTORY]}


def run(inventory,send_batch,fetch_records):
    """Query, fetch and match one normalised Python inventory.

    Returns the query ``summary``, the ``match`` result, the number of
    querybatch rounds ``sent`` and record requests ``fetched``, the sorted
    ``unknown_components`` (unanswered, unqueried or with an unretrieved
    advisory) and ``complete``. ``complete`` is true only when every
    component was queried and answered, every listed record was retrieved and
    the matcher skipped and truncated nothing.
    """
    if not _well_formed(inventory):return _not_run()
    state=python_advisory_query.plan(inventory)
    sent=0
    while True:
        body=python_advisory_query.next_request(state)
        if body is None:break
        sent+=1
        try:payload=send_batch(body)
        except Exception:  # noqa: BLE001 - any transport failure is uncertainty, never safety
            for query in state['queries']:
                if query['status']=='pending':python_advisory_query._unanswered(query,SEND_FAILED)
            break
        python_advisory_query.apply_response(state,payload)
    ids=python_advisory_query.advisory_ids(state)
    records={};fetched=0
    if ids:
        fetched=1
        try:raw=fetch_records(list(ids))
        except Exception:  # noqa: BLE001 - any retrieval failure is uncertainty, never safety
            raw={i:FETCH_FAILED for i in ids}
        if not isinstance(raw,dict):raw={i:INVALID_RECORDS for i in ids}
        # Only requested IDs are kept, so an unrequested record can never enter matching.
        records={i:raw.get(i) for i in ids}
    summary=python_advisory_query.summary(state,records)
    match=python_advisory_match.match(inventory,summary['records'])
    unknown=sorted({c['component'] for c in summary['components'] if c['outcome']=='unanswered' or c['unknown']}
                   |set(summary['unqueried']))
    complete=(not unknown and not summary['truncated'] and not state['skipped']
              and not match['rejected'] and not match['truncated'])
    gaps=list(summary['gaps'])
    gaps.extend(g for g in match['gaps'] if g not in gaps)
    if not complete:
        gaps.append('This advisory scan is incomplete; components without a decided result are unknown, not unaffected.')
    return {'ecosystem':python_advisory_query.OSV_ECOSYSTEM,'complete':complete,'sent':sent,'fetched':fetched,
            'query':summary,'match':match,'unknown_components':unknown,'gaps':gaps}
