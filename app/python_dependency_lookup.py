"""Read-only fleet lookup of servers with a Python package (#2673, part of #336).

Serves the pure ``python_dependency_search.search()`` contract over stored
per-server Python dependency evidence. Rows are read in bounded batches; nothing
is collected, written, matched against advisories or authorized here.

A server with no stored row, or with no verified report, is passed to the
contract as ``None`` so it is reported unknown, never absent. Each server row
also carries the evidence state and collection time from the per-server API,
because a stale report can no longer show the package is absent today.
"""
from sqlalchemy import select

from . import python_dependency_search
from .db import Host, HostPythonDependencies

# Bound each IN (...) list; MySQL and SQLite both accept this comfortably.
BATCH=500
STALE_GAP=('A server whose latest collection failed is searched using its last verified report; '
           'its evidence state is stale.')
QueryError=python_dependency_search.QueryError


def _state(row):
    """The per-server API's evidence state for one stored row (or ``None``)."""
    if row is None:return 'not_collected'
    if row.evidence is None:return 'unavailable'
    return 'stale' if (row.last_attempt or {}).get('outcome')=='failed' else 'current'


def lookup(session,name,version,scope):
    """Search enabled, non-deleted servers selected by ``scope(query)``.

    ``scope`` applies the caller's read policy to a ``select(Host.id)`` query.
    Raises ``QueryError`` for an invalid query before any row is read.
    """
    # Validate first so an invalid query reads nothing.
    python_dependency_search.search({},name,version)
    query=select(Host.id).where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
    ids=list(dict.fromkeys(session.scalars(scope(query)).all()))
    rows={}
    for start in range(0,len(ids),BATCH):
        chunk=ids[start:start+BATCH]
        rows.update({row.host_id:row for row in session.scalars(
            select(HostPythonDependencies).where(HostPythonDependencies.host_id.in_(chunk)))})
    inventories={host_id:(rows[host_id].evidence if host_id in rows else None) for host_id in ids}
    result=python_dependency_search.search(inventories,name,version)
    stale=False
    for server in result['servers']:
        row=rows.get(server['server'])
        state=_state(row);stale=stale or state=='stale'
        server['evidence']={'state':state,'collected_at':row.collected_at if row is not None and row.evidence is not None else None}
    if stale:result['gaps'].append(STALE_GAP)
    return result
