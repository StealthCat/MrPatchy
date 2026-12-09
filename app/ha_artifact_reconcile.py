"""Database-reference and artifact-store reconciliation for HA durable artifacts (#447, #2524).

Pure data and comparison: nothing here reads a file, the database, a clock, a key or the network,
and nothing here deletes, repairs, republishes or authorizes anything. A caller supplies

* ``references``: what the database says exists, one entry per artifact
  (``consumer``, ``artifact_id``, ``sha256``, ``size``);
* ``objects``: what the shared artifact store's manifest lists
  (``consumer``, ``artifact_id``, ``state`` of ``committed`` or ``staging``, ``sha256``, ``size``);
* ``listing_complete``: whether that listing covers the whole store.

``reconcile`` classifies every artifact and returns an admission verdict. Admission is granted only
when the input is valid, the listing is complete and every reference is backed by exactly one committed
object with the same digest and size. An unreferenced object is reported as an advisory and is never
marked for deletion, because only an administrator can tell an orphan from a reference that was lost.

Findings carry the consumer id, the validated artifact id and fixed codes only: never a path, file
content, key material or caller-supplied free text.
"""
import re

from . import ha_artifacts

# Authoritative consumers whose durable state is a set of identified, immutable artifacts.
ARTIFACT_CONSUMERS=('evidence_archive','vendor_packages','yara_rules')

COMMITTED='committed'
STAGING='staging'
STATES=(COMMITTED,STAGING)

CONSISTENT='consistent'
MISSING='missing'
UNPUBLISHED='unpublished'
CORRUPT='corrupt'
CONFLICT='conflict'
ORPHAN='orphan'
ABANDONED_STAGING='abandoned_staging'

BLOCKING=(MISSING,UNPUBLISHED,CORRUPT,CONFLICT)
ADVISORY=(ORPHAN,ABANDONED_STAGING)
CATEGORIES=(CONSISTENT,)+BLOCKING+ADVISORY

# Fixed, non-destructive guidance per finding. None of these is performed or authorized here.
NEXT_STEP={
    MISSING:'restore_from_matching_backup',
    UNPUBLISHED:'resume_or_restart_publication',
    CORRUPT:'restore_from_matching_backup',
    CONFLICT:'review_duplicate_entries',
    ORPHAN:'administrator_review',
    ABANDONED_STAGING:'administrator_review',
}

MAX_ENTRIES=20000
MAX_SAMPLE=50
MAX_SIZE=2**53-1

_ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
_SHA256=re.compile(r'[0-9a-f]{64}')
_REFERENCE_KEYS={'consumer','artifact_id','sha256','size'}
_OBJECT_KEYS={'consumer','artifact_id','state','sha256','size'}

INVALID_INPUT='invalid_input'
TOO_MANY_ENTRIES='too_many_entries'
INVALID_REFERENCE='invalid_reference'
INVALID_OBJECT='invalid_object'
UNKNOWN_CONSUMER='unknown_consumer'
LISTING_INCOMPLETE='listing_incomplete'
DISAGREEMENT='artifact_database_disagreement'


def _refused(reason,index=None):
    result={'admit':False,'reason':reason,'counts':{c:0 for c in CATEGORIES},
            'findings':{c:[] for c in BLOCKING+ADVISORY},'truncated':False}
    if index is not None:result['index']=index
    return result


def _identity(entry,allowed_keys):
    """Return (consumer, artifact_id, sha256, size) or an error code for one entry."""
    if not isinstance(entry,dict) or set(entry)!=allowed_keys:return INVALID_INPUT
    consumer,artifact_id,digest,size=entry['consumer'],entry['artifact_id'],entry['sha256'],entry['size']
    if not isinstance(consumer,str) or consumer not in ARTIFACT_CONSUMERS:return UNKNOWN_CONSUMER
    if not isinstance(artifact_id,str) or not _ID.fullmatch(artifact_id) or '..' in artifact_id:return INVALID_INPUT
    if not isinstance(digest,str) or not _SHA256.fullmatch(digest):return INVALID_INPUT
    if type(size) is not int or not 0<=size<=MAX_SIZE:return INVALID_INPUT
    return consumer,artifact_id,digest,size


def _validated(entries,allowed_keys,error):
    out=[]
    for index,entry in enumerate(entries):
        parsed=_identity(entry,allowed_keys)
        if parsed==UNKNOWN_CONSUMER:return UNKNOWN_CONSUMER,index
        if isinstance(parsed,str):return error,index
        if allowed_keys is _OBJECT_KEYS:
            state=entry['state']
            if not isinstance(state,str) or state not in STATES:return error,index
            parsed=parsed+(state,)
        out.append(parsed)
    return out,None


def reconcile(references,objects,listing_complete):
    """Classify every referenced and listed artifact and decide whether the store may be admitted.

    Returns ``admit``, a fixed ``reason`` code, per-category ``counts``, a capped, sorted sample of
    ``findings`` per non-consistent category and whether any sample was ``truncated``. A refused
    validation also returns the offending ``index`` and no findings.
    """
    if not isinstance(references,(list,tuple)) or not isinstance(objects,(list,tuple)):return _refused(INVALID_INPUT)
    if len(references)>MAX_ENTRIES or len(objects)>MAX_ENTRIES:return _refused(TOO_MANY_ENTRIES)
    if listing_complete is not True:return _refused(LISTING_INCOMPLETE)
    refs,index=_validated(references,_REFERENCE_KEYS,INVALID_REFERENCE)
    if index is not None:return _refused(refs,index)
    objs,index=_validated(objects,_OBJECT_KEYS,INVALID_OBJECT)
    if index is not None:return _refused(objs,index)

    by_ref={}
    for consumer,artifact_id,digest,size in refs:
        by_ref.setdefault((consumer,artifact_id),set()).add((digest,size))
    ref_counts={}
    for consumer,artifact_id,_,_ in refs:
        ref_counts[(consumer,artifact_id)]=ref_counts.get((consumer,artifact_id),0)+1
    by_obj={}
    for consumer,artifact_id,digest,size,state in objs:
        by_obj.setdefault((consumer,artifact_id),[]).append((state,digest,size))

    classified={c:[] for c in CATEGORIES}
    for key in sorted(set(by_ref)|set(by_obj)):
        listed=by_obj.get(key,[])
        committed=[(d,s) for state,d,s in listed if state==COMMITTED]
        if key not in by_ref:
            category=ORPHAN if committed else ABANDONED_STAGING
            if len(committed)>1:category=CONFLICT
        elif ref_counts[key]>1 or len(committed)>1:
            category=CONFLICT
        elif not listed:
            category=MISSING
        elif not committed:
            category=UNPUBLISHED
        else:
            category=CONSISTENT if committed[0] in by_ref[key] else CORRUPT
        classified[category].append(key)

    counts={c:len(classified[c]) for c in CATEGORIES}
    findings={}
    truncated=False
    for category in BLOCKING+ADVISORY:
        keys=classified[category]
        truncated=truncated or len(keys)>MAX_SAMPLE
        findings[category]=[{'consumer':consumer,'artifact_id':artifact_id,'code':category,
                             'next_step':NEXT_STEP[category]} for consumer,artifact_id in keys[:MAX_SAMPLE]]
    admit=not any(counts[c] for c in BLOCKING)
    return {'admit':admit,'reason':'' if admit else DISAGREEMENT,'counts':counts,
            'findings':findings,'truncated':truncated}


def consumers():
    """Artifact-bearing consumers with their inventory class, for callers and drift tests."""
    known={c['id']:c for c in ha_artifacts.inventory()}
    return [{'id':name,'class':known[name]['class'] if name in known else None} for name in ARTIFACT_CONSUMERS]
