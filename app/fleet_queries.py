"""Saved server-side fleet queries over existing host and package fields.

A saved query is a versioned, bounded filter definition. Results are evaluated at read time
with the caller's authorization, carry the evaluation time and filter version, and drill down
to the exact hosts and packages that matched. Hosts without a fresh observation are flagged so
a missing observation is never presented as compliant.
"""
import re
import time
import uuid
from urllib.parse import urlencode
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict, field_validator
from sqlalchemy import String, JSON, Double, Integer, select, func, or_, and_, case, not_, exists, false, literal
from sqlalchemy.orm import Mapped, mapped_column
from . import asset_groups, asset_group_store
from .file_trust import Trust
from .incidents import Incident, indicator_condition
from fastapi import HTTPException
from .db import Base, Host, Package, config
from .advisories import ExposureHistory

PAGE_MAX=100
PACKAGES_PER_HOST=20
EXPOSURES_PER_HOST=20
CVE_ID=re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')
CVE_COVERAGE=('A CVE filter matches servers with an open exposure in the CVE exposure history: a manual advisory scan '
    'previously classified that CVE as affecting the installed version and no later scan of the package has resolved it '
    '(found it fixed, unaffected or no longer listed). A later scan whose result was uncertain leaves the exposure open, '
    'so check each exposure\'s latest scan status and time. Servers never scanned, or whose scans did not include the '
    'package, do not match, so an empty result is not proof that no server is exposed. An open exposure is version '
    'applicability, not proof of the current state, of a missing restart, or of exploitation.')
COMPLIANCE_DEFINITION_VERSION=1
DAY=86400
# Overdue age is the time since a package's priority deadline passed: (low, high] days.
OVERDUE_AGE_BUCKETS=(('0-7','0–7 days overdue',0,7),('8-30','8–30 days overdue',7,30),('31+','Over 30 days overdue',30,None))
COMPLIANCE_GROUPS=(('compliant','Compliant','Fresh evidence and no update past its priority deadline'),
    ('overdue','Overdue','Fresh evidence and at least one update past its priority deadline'),
    ('unknown','Unknown','No fresh observation, so compliance cannot be established'))

class SavedFleetQuery(Base):
    __tablename__='saved_fleet_queries'
    id:Mapped[str]=mapped_column(String(36),primary_key=True)
    name:Mapped[str]=mapped_column(String(120),unique=True)
    definition:Mapped[dict]=mapped_column(JSON)
    version:Mapped[int]=mapped_column(Integer,default=1)
    created_by:Mapped[str]=mapped_column(String(80),default='')
    created:Mapped[float]=mapped_column(Double,default=time.time)
    updated:Mapped[float]=mapped_column(Double,default=time.time)

class FleetFilter(BaseModel):
    """Every field narrows the result (logical AND); an empty filter matches all active servers."""
    model_config=ConfigDict(extra='forbid')
    os:str=Field(default='',max_length=120)
    package:str=Field(default='',max_length=200)
    state:str=Field(default='',max_length=40)
    enabled:bool|None=None
    updates_only:bool=False
    overdue_only:bool=False
    compliance:Literal['','compliant','overdue','unknown']=''
    overdue_age:Literal['','0-7','8-30','31+']=''
    # Asset metadata (#2434): exact, case-sensitive match on the stored, normalized value.
    owner:str=Field(default='',max_length=64)
    site:str=Field(default='',max_length=64)
    environment:Literal['',*asset_groups.ENVIRONMENTS]=''
    criticality:Literal['',*asset_groups.CRITICALITIES]=''
    cve:str=Field(default='',max_length=40)
    group_id:str=Field(default='',pattern=r'^(?:[a-z0-9][a-z0-9._:-]{0,31})?$')
    sha256:str=Field(default='',pattern=r'^(?:[A-Fa-f0-9]{64})?$')

    @field_validator('sha256')
    @classmethod
    def normalize_sha256(cls,value):
        return value.lower()

    @field_validator('cve')
    @classmethod
    def _cve(cls,value):
        value=value.strip().upper()
        if value and not CVE_ID.fullmatch(value):raise ValueError('CVE must look like CVE-2024-12345')
        return value

    @field_validator('owner','site',mode='before')
    @classmethod
    def asset_text(cls,value,info):
        # Same trimming and 1-64 printable-character rule as stored asset metadata.
        return asset_groups._text(value,info.field_name)

ASSET_FIELDS=('owner','site','environment','criticality')
# Filter fields added after saved queries first shipped. They are stored only when set, so a
# definition saved without them stays readable by a release that predates them.
OPTIONAL_FIELDS=('compliance','overdue_age',*ASSET_FIELDS,'cve','group_id','sha256')

# Filter fields whose results reveal administrator-only data. Evaluating a definition that uses one
# requires the administrator role; the definition itself names no server or exposure.
ADMIN_ONLY_FIELDS=('cve','group_id','sha256')

def requires_admin(definition):
    return any((definition or {}).get(key) for key in ADMIN_ONLY_FIELDS)

def cve_condition(cve):
    """Open exposure-history rows whose comma-separated CVE list contains exactly ``cve``."""
    listed=literal(',',String)+func.coalesce(ExposureHistory.cve_ids,'')+literal(',',String)
    return and_(ExposureHistory.resolved_at==0,listed.contains(','+cve+',',autoescape=True))

def definition(f):
    data=f.model_dump()
    for key in OPTIONAL_FIELDS:
        if not data[key]:data.pop(key)
    return data

class SavedQueryInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=1,max_length=120)
    filter:FleetFilter
    expected_version:int|None=Field(default=None,ge=1)

def public(row):
    return {'id':row.id,'name':row.name,'filter':row.definition,'version':row.version,'created_by':row.created_by,'created':row.created,'updated':row.updated}

def overdue_condition(cfg,now,low=0,high=None):
    """Packages with a candidate whose priority deadline passed more than ``low`` and at most ``high`` days ago."""
    terms=[]
    for priority,hours in cfg['deadlines'].items():
        due_before=now-hours*3600
        bound=[Package.priority==priority,Package.available_since<due_before-low*DAY]
        if high is not None:bound.append(Package.available_since>=due_before-high*DAY)
        terms.append(and_(*bound))
    return and_(Package.candidate!='',or_(*terms)) if terms else false()

def bucket_bounds(key):
    for name,_label,low,high in OVERDUE_AGE_BUCKETS:
        if name==key:return low,high
    raise ValueError(key)

def package_conditions(f,cfg,now):
    conditions=[]
    if f.package:conditions.append(Package.name.contains(f.package,autoescape=True))
    if f.updates_only or f.overdue_only:conditions.append(Package.candidate!='')
    if f.overdue_only:conditions.append(overdue_condition(cfg,now))
    if f.overdue_age:conditions.append(overdue_condition(cfg,now,*bucket_bounds(f.overdue_age)))
    return conditions

def freshness_window(cfg):
    return max(2*cfg['repo_minutes'],1)*60

def fresh_condition(s,now,fresh_after):
    """A server is fresh only with a plausible recent contact and a numeric, recent inventory time."""
    path='$.collected'
    kind=(func.json_type(Host.inventory,path) if s.get_bind().dialect.name=='sqlite' else
          func.json_type(func.json_extract(Host.inventory,path)))
    observed=Host.inventory['collected'].as_float()
    evidence=and_(Host.last_seen>0,Host.last_seen>=fresh_after,Host.last_seen<=now+300,
        func.lower(kind).in_(('integer','real','double')),observed>0,observed>=fresh_after,observed<=now+300)
    # SQL NULL (for example a missing collection time) must read as not fresh, never as unknown
    # truth that would drop a server out of every compliance group.
    return case((evidence,1),else_=0)==1

def compliance_condition(group,fresh,overdue_host):
    if group=='unknown':return not_(fresh)
    if group=='overdue':return and_(fresh,overdue_host)
    return and_(fresh,not_(overdue_host))

def group_filter(s, group_id):
    """Translate the validated direct membership rule into bounded SQL over stored metadata."""
    groups, revision = asset_group_store.load(s)
    group = next((g for g in groups if g['id'] == group_id), None)
    if not group:
        raise HTTPException(409, 'Asset group no longer exists. Edit the saved query.')
    if group['kind'] == 'static':
        return Host.id.in_(group['hosts']), revision

    def condition(c):
        field, op, value = c['field'], c['op'], c['value']
        choices = value if op == 'in' else [value]
        if field == 'tag':
            if s.bind.dialect.name == 'sqlite':
                tags = func.json_each(Host.asset, '$.tags').table_valued('value')
                return exists(select(1).select_from(tags).where(tags.c.value.in_(choices)).correlate(Host))
            return or_(*(func.json_contains(Host.asset, func.json_quote(tag), '$.tags') == 1 for tag in choices))
        if op == 'min':
            choices = asset_groups.CRITICALITIES[asset_groups.CRITICALITIES.index(value):]
        return Host.asset[field].as_string().in_(choices)

    combine = and_ if group['match'] == 'all' else or_
    return combine(*(condition(c) for c in group['conditions'])), revision


def hash_evidence(s, checksum, ids):
    counts = {i: 0 for i in ids}
    samples = {i: [] for i in ids}
    if not checksum or not ids:
        return counts, samples
    files = select(Trust.host_id, Trust.created, Trust.source, Trust.path, Trust.id,
                   literal('trust').label('kind')).where(Trust.host_id.in_(ids), Trust.sha256 == checksum)
    incidents = select(Incident.host_id, Incident.updated, Incident.state, Incident.evidence['path'].as_string(),
                       Incident.id, literal('incident')).where(Incident.host_id.in_(ids), indicator_condition(checksum))
    matches = files.union_all(incidents).subquery()
    ranked = select(matches, func.count().over(partition_by=matches.c.host_id).label('total'),
                    func.row_number().over(partition_by=matches.c.host_id,
                      order_by=(matches.c.created.desc(), matches.c.kind, matches.c.id)).label('position')).subquery()
    for row in s.execute(select(ranked).where(ranked.c.position <= 20)
                         .order_by(ranked.c.host_id, ranked.c.position)):
        counts[row.host_id] = row.total
        samples[row.host_id].append({'kind': row.kind, 'id': row.id, 'path': row.path, 'source': row.source, 'observed': row.created})
    return counts, samples


def evaluate(s,f,offset=0,limit=50,now=None):
    """Return one bounded page of matching active servers and their matching packages."""
    now=time.time() if now is None else now
    cfg=config(s)
    fresh_after=now-freshness_window(cfg)
    is_fresh=fresh_condition(s,now,fresh_after)
    host_filter=[Host.deleted_at==0]
    if f.group_id:
        matches, group_revision = group_filter(s, f.group_id)
        host_filter.extend([Host.enabled.is_(True), matches])
    if f.sha256:
        host_filter.append(Host.id.in_(select(Trust.host_id).where(Trust.sha256==f.sha256).union_all(
            select(Incident.host_id).where(indicator_condition(f.sha256)))))
    if f.os:host_filter.append(Host.inventory['os'].as_string().contains(f.os,autoescape=True))
    if f.state:host_filter.append(Host.state==f.state)
    if f.enabled is not None:host_filter.append(Host.enabled==f.enabled)
    for key in ASSET_FIELDS:
        # A server without a value for the field never matches a set filter.
        if getattr(f,key):host_filter.append(Host.asset[key].as_string()==getattr(f,key))
    if f.compliance:
        overdue_host=exists().where(Package.host_id==Host.id,overdue_condition(cfg,now))
        host_filter.append(compliance_condition(f.compliance,is_fresh,overdue_host))
    pkg=package_conditions(f,cfg,now)
    if pkg:host_filter.append(Host.id.in_(select(Package.host_id).where(*pkg)))
    if f.cve:host_filter.append(Host.id.in_(select(ExposureHistory.host_id).where(cve_condition(f.cve))))
    matched=s.scalar(select(func.count()).select_from(Host).where(*host_filter)) or 0
    fresh=case((is_fresh,True),else_=False)
    stale=s.scalar(select(func.count()).select_from(Host).where(*host_filter,fresh==False)) or 0
    rows=s.execute(select(Host.id,Host.name,Host.state,Host.enabled,Host.last_seen,fresh.label('fresh'))
        .where(*host_filter).order_by(Host.name,Host.id).offset(offset).limit(limit)).all()
    ids=[r.id for r in rows]; evidence={i:[] for i in ids}; counts={i:0 for i in ids}
    if pkg and ids:
        for host_id,total in s.execute(select(Package.host_id,func.count()).where(Package.host_id.in_(ids),*pkg).group_by(Package.host_id)):counts[host_id]=total
        ranked=(select(Package.host_id,Package.name,Package.installed,Package.candidate,Package.priority,Package.available_since,
            func.row_number().over(partition_by=Package.host_id,order_by=(Package.name,Package.id)).label('position'))
            .where(Package.host_id.in_(ids),*pkg).subquery())
        for p in s.execute(select(ranked).where(ranked.c.position<=PACKAGES_PER_HOST).order_by(ranked.c.host_id,ranked.c.name)):
            hours=cfg['deadlines'].get(p.priority)
            due=p.available_since+hours*3600 if p.candidate and hours is not None else None
            evidence[p.host_id].append({'name':p.name,'installed':p.installed,'candidate':p.candidate,'priority':p.priority,
                'available_since':p.available_since,'due':due,'overdue':False if not p.candidate else bool(now>due) if due is not None else None})
    exposure_counts,exposures=cve_evidence(s,f.cve,ids)
    file_counts,files=hash_evidence(s,f.sha256,ids)
    result={'as_of':now,'offset':offset,'limit':limit,'matched_hosts':matched,'stale_hosts':stale,'fresh_after':fresh_after,
            'hosts':[{'id':r.id,'name':r.name,'state':r.state,'enabled':r.enabled,'last_seen':r.last_seen,'fresh':bool(r.fresh),
                      'matching_package_count':counts[r.id],'matching_packages':evidence[r.id],
                      **({'matching_file_count':file_counts[r.id],'matching_files':files[r.id]} if f.sha256 else {}),
                      **({'matching_exposure_count':exposure_counts[r.id],'matching_exposures':exposures[r.id]} if f.cve else {})} for r in rows]}
    if f.group_id:result['group_revision']=group_revision
    if f.sha256:result['file_coverage']='Exact SHA-256 from retained file trust observations and incident records. Incident times reflect the last update. Historical matches do not establish current presence or behavior. Up to 20 newest observations per server.'
    if f.cve:result['cve_coverage']=CVE_COVERAGE
    return result

def cve_evidence(s,cve,ids):
    """Open exposures of ``cve`` on the listed servers: a count and at most EXPOSURES_PER_HOST rows each, bounded in SQL."""
    counts={i:0 for i in ids};evidence={i:[] for i in ids}
    if not cve or not ids:return counts,evidence
    condition=(ExposureHistory.host_id.in_(ids),cve_condition(cve))
    for host_id,total in s.execute(select(ExposureHistory.host_id,func.count()).where(*condition).group_by(ExposureHistory.host_id)):counts[host_id]=total
    ranked=(select(ExposureHistory.host_id,ExposureHistory.advisory_id,ExposureHistory.package,ExposureHistory.ecosystem,
        ExposureHistory.first_affected_at,ExposureHistory.first_affected_version,ExposureHistory.last_affected_at,
        ExposureHistory.last_affected_version,ExposureHistory.last_observed_at,ExposureHistory.last_status,ExposureHistory.fixed_version,ExposureHistory.reopened,
        func.row_number().over(partition_by=ExposureHistory.host_id,
            order_by=(ExposureHistory.package,ExposureHistory.advisory_id,ExposureHistory.id)).label('position'))
        .where(*condition).subquery())
    for e in s.execute(select(ranked).where(ranked.c.position<=EXPOSURES_PER_HOST).order_by(ranked.c.host_id,ranked.c.position)):
        evidence[e.host_id].append({'advisory_id':e.advisory_id,'package':e.package,'ecosystem':e.ecosystem or '',
            'first_affected_at':e.first_affected_at,'first_affected_version':e.first_affected_version,
            'last_affected_at':e.last_affected_at,'last_affected_version':e.last_affected_version,
            'last_observed_at':e.last_observed_at,'last_status':e.last_status or '','fixed_version':e.fixed_version or None,'reopened':e.reopened or 0})
    return counts,evidence

def drilldown_filter(group,age=''):
    # Overdue drill-downs also select the overdue packages, so each server shows its evidence.
    return FleetFilter(enabled=True,compliance=group,overdue_age=age,overdue_only=group=='overdue')

def drilldown_link(group,age=''):
    return '/api/fleet/patch-compliance/servers?'+urlencode({'group':group}|({'age':age} if age else {}))

def compliance_summary(s,now=None):
    """Aggregate patch compliance for enabled servers with two bounded SQL aggregate queries.

    Unknown (stale or missing observation) servers are never counted as compliant. Overdue-age
    buckets count overdue packages on servers in the overdue group, so every bucket drills down to
    servers that are also counted there.
    """
    now=time.time() if now is None else now
    cfg=config(s)
    window=freshness_window(cfg); fresh_after=now-window
    is_fresh=fresh_condition(s,now,fresh_after)
    population=(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
    overdue_host=exists().where(Package.host_id==Host.id,overdue_condition(cfg,now))
    tally=lambda condition:func.coalesce(func.sum(case((condition,1),else_=0)),0)
    row=s.execute(select(func.count(),*(tally(compliance_condition(key,is_fresh,overdue_host)) for key,_l,_d in COMPLIANCE_GROUPS))
        .select_from(Host).where(*population)).one()
    total,counts=row[0] or 0,dict(zip((key for key,_l,_d in COMPLIANCE_GROUPS),(int(v or 0) for v in row[1:])))
    bucket_terms=[]
    for key,_label,low,high in OVERDUE_AGE_BUCKETS:
        condition=overdue_condition(cfg,now,low,high)
        bucket_terms+=[tally(condition),func.count(func.distinct(case((condition,Package.host_id),else_=None)))]
    bucket_row=s.execute(select(*bucket_terms).select_from(Package).join(Host,Host.id==Package.host_id)
        .where(*population,is_fresh,overdue_condition(cfg,now))).one()
    groups=[{'key':key,'label':label,'description':description,'servers':counts[key],
        'filter':definition(drilldown_filter(key)),'results':drilldown_link(key)} for key,label,description in COMPLIANCE_GROUPS]
    buckets=[{'key':key,'label':label,'min_days_overdue':low,'max_days_overdue':high,
        'packages':int(bucket_row[2*i] or 0),'servers':int(bucket_row[2*i+1] or 0),
        'filter':definition(drilldown_filter('overdue',key)),'results':drilldown_link('overdue',key)}
        for i,(key,label,low,high) in enumerate(OVERDUE_AGE_BUCKETS)]
    return {'as_of':now,'definition_version':COMPLIANCE_DEFINITION_VERSION,
        'denominator':{'servers':total,'description':'Enabled servers that have not been removed'},
        'freshness':{'window_seconds':window,'fresh_after':fresh_after,
            'description':'A server is fresh when its last contact and inventory collection are both within the window and not in the future'},
        'deadlines_hours':dict(cfg['deadlines']),
        'groups':groups,'overdue_age_buckets':buckets,
        'bucket_scope':'Overdue packages on servers in the overdue group; a server can appear in more than one bucket'}

EXPORT_MAX_SERVERS=10000
EXPORT_COLUMNS=('as_of_utc','definition_version','freshness_window_seconds','server_id','server_name','state',
    'last_contact_utc','inventory_collected_utc','compliance_group','overdue_packages',
    *('overdue_packages_'+key for key,*_ in OVERDUE_AGE_BUCKETS))

def compliance_servers(s,now=None,limit=EXPORT_MAX_SERVERS):
    """Per-server rows behind compliance_summary(), evaluated at one ``now`` with bounded SQL.

    One aggregate over overdue packages grouped by server is joined to the same enabled, not
    removed population the summary counts, so per-group row counts and per-bucket package sums
    match the summary at the same time. Package rows are never loaded. Unknown servers report no
    overdue counts, because their evidence is stale or missing.
    """
    now=time.time() if now is None else now
    cfg=config(s)
    window=freshness_window(cfg); fresh_after=now-window
    is_fresh=fresh_condition(s,now,fresh_after)
    tally=lambda condition:func.coalesce(func.sum(case((condition,1),else_=0)),0)
    overdue=(select(Package.host_id.label('host_id'),func.count().label('total'),
        *(tally(overdue_condition(cfg,now,low,high)).label('b%d'%i) for i,(_k,_l,low,high) in enumerate(OVERDUE_AGE_BUCKETS)))
        .where(overdue_condition(cfg,now)).group_by(Package.host_id).subquery())
    collected=Host.inventory['collected'].as_float()
    fresh=case((is_fresh,True),else_=False)
    rows=s.execute(select(Host.id,Host.name,Host.state,Host.last_seen,collected.label('collected'),fresh.label('fresh'),
            overdue.c.total,*(overdue.c['b%d'%i] for i in range(len(OVERDUE_AGE_BUCKETS))))
        .outerjoin(overdue,overdue.c.host_id==Host.id)
        .where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
        .order_by(Host.name,Host.id).limit(limit+1)).all()
    servers=[]
    for r in rows[:limit]:
        if not r.fresh:group,counts='unknown',None
        else:
            total=int(r.total or 0)
            group='overdue' if total else 'compliant'
            counts=[total,*(int(r[7+i] or 0) for i in range(len(OVERDUE_AGE_BUCKETS)))]
        servers.append({'id':r.id,'name':r.name,'state':r.state,'last_seen':r.last_seen,'collected':r.collected,
            'group':group,'overdue_packages':counts})
    return {'as_of':now,'definition_version':COMPLIANCE_DEFINITION_VERSION,'freshness_window_seconds':window,
        'servers':servers,'truncated':len(rows)>limit,'limit':limit}

def _csv_time(value):
    try:
        if value is None or float(value)<=0:return ''
        return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(float(value)))
    except (TypeError,ValueError,OverflowError,OSError):return ''

def _csv_cell(value):
    text='' if value is None else str(value)
    # Server names and states are operator-controlled text; neutralise spreadsheet formulas.
    if text and (text.lstrip()[:1] in ('=','+','-','@') or text[0] in '\t\r\n'):text="'"+text
    return text

def compliance_servers_csv(result):
    """Serialize compliance_servers() without reading the database again."""
    import csv
    import io
    buffer=io.StringIO()
    writer=csv.writer(buffer,lineterminator='\r\n')
    writer.writerow(EXPORT_COLUMNS)
    meta=(_csv_time(result['as_of']),result['definition_version'],result['freshness_window_seconds'])
    for row in result['servers']:
        counts=row['overdue_packages'] or ['']*(1+len(OVERDUE_AGE_BUCKETS))
        writer.writerow([_csv_cell(value) for value in (*meta,row['id'],row['name'],row['state'],
            _csv_time(row['last_seen']),_csv_time(row['collected']),row['group'],*counts)])
    return buffer.getvalue()

def new_id():return str(uuid.uuid4())
