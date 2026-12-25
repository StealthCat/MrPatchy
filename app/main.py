import base64
import asyncio
import json
import logging
from contextlib import ExitStack, asynccontextmanager, contextmanager
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import threading
import math
import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import time
import uuid
from . import posture_review
from fastapi import FastAPI, HTTPException, Request, Response, Depends, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from typing import Annotated
from pydantic import AfterValidator, BaseModel, Field
from sqlalchemy import select, func, update, case, or_, not_, text, String, LargeBinary, cast
from sqlalchemy.orm import aliased, defer, load_only
from sqlalchemy.exc import IntegrityError, OperationalError
from .db import Session, engine, Host, Package, Behavior, Job, Setting, Audit, InventoryRevision, Observation, init, config, configured_settings, audit
from .security import password_hash, verify, token_hash, seal, needs_rehash, derive_key
from . import ssh, apt, worker, tls, scheduling, ai, ai_runs, update_scores, install_times, package_history, packages as package_backend
from . import ai_connection_inventory as ai_connections
from . import asset_groups, host_assets, retriage_start
from . import asset_group_preview, asset_group_store
from . import cert_watch, cert_observation
from . import service_tokens
from starlette.concurrency import run_in_threadpool
from .http_security import RequestSizeLimit
from . import fleet_queries, operations, incidents, connections, host_lifecycle, notifications as notification_events, agent_spool_health, os_upgrade, os_lifecycle, recovery_readiness, freezes, reboot_status, resource_attention_notifications, integrity_sweep_notifications
from .identity import User,consume_otp,new_secret
from .security import unseal
from . import rollout_ring_store
from . import firmware_policy_store
from . import patch_deferral_store, freeze_reviews
from . import rollout_ring_preview
from . import incident_suppression, incident_suppression_store
from . import idempotency_store

@asynccontextmanager
async def lifespan(app):
    from .database_config import runtime_guard
    from . import route_roles
    roles=route_roles.inventory(app,ROLE_DEPENDENCIES)  # fail closed if any route declares no role
    if any(roles.get(('GET',path))!='viewer' for path in service_tokens.READ_ROUTES):
        raise RuntimeError('Service token allowlist requires viewer GET routes')
    with runtime_guard():
        init()
        from .ai_control_migration import migrate_implicit_legacy
        migrate_implicit_legacy()  # once, non-expanding, audited (#1039)
        from .worker_preflight import publish
        publish(APP_VERSION)
        with Session() as s:
            if not s.get(Setting,'admin'):
                password=os.getenv('ADMIN_PASSWORD','')
                if len(password)<12 or password=='replace-with-a-long-unique-password': raise RuntimeError('Set ADMIN_PASSWORD to at least 12 characters before first start')
                s.add(Setting(key='admin',value={'hash':password_hash(password)})); s.commit()
        with Session() as s:
            if not s.get(User,'admin'):
                s.add(User(username='admin',password=s.get(Setting,'admin').value['hash'],role='admin'));s.commit()
        from .controller_registry import Presence
        scheduler=os.getenv('DISABLE_SCHEDULER')!='1'
        presence=Presence(scheduler).start()
        try:
            background=worker.start() if scheduler else None
        except BaseException:
            presence.close();raise
        try:
            yield
        finally:
            try:
                worker.stop.set()
                if background: background.join()
                ai.transport.close()
            finally:
                presence.close()
APP_VERSION = "1.353.32"
app=FastAPI(title='Mr Patchy',version=APP_VERSION,lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(RequestSizeLimit)
from starlette.middleware.sessions import SessionMiddleware
from . import sso, error_pages
app.add_middleware(SessionMiddleware,secret_key=derive_key('oidc-flow-cookie').hex(),session_cookie='oidc_flow',https_only=True,same_site='lax',max_age=300)
app.include_router(sso.router)


def _stream_limit():
    try:
        value = int(os.getenv('NOTIFICATION_STREAM_LIMIT', '32'))
    except ValueError:
        value = 32
    return min(256, max(1, value))


def _database_integer(value: int) -> int:
    if not -(2**63) <= value < 2**63:
        raise HTTPException(400, 'Integer outside the supported database range.')
    return value


DatabaseInteger = Annotated[int, AfterValidator(_database_integer)]


notification_streams = notification_events.StreamConnections(_stream_limit())
@app.exception_handler(host_lifecycle.Busy)
@app.exception_handler(host_lifecycle.Inactive)
async def lifecycle_busy(request,exc): return JSONResponse({'detail':str(exc)[:1000]},status_code=409)
@app.exception_handler(host_lifecycle.QueueFull)
async def queue_full(request,exc): return JSONResponse({'detail':str(exc)[:1000]},status_code=429)
@app.exception_handler(ValueError)
async def invalid_input(request,exc): return JSONResponse({'detail':str(exc)[:1000]},status_code=400)
@app.exception_handler(RequestValidationError)
async def invalid_request(request,exc):
    # Never echo `input` or `ctx` (they can contain passwords); return short field-labelled messages.
    if request.url.path=='/api/login': return JSONResponse({'detail':'Invalid credentials'},status_code=422)
    # `loc` can hold caller-chosen dict keys or forbidden extra field names, so only the first
    # declared-looking field label is shown; dynamic/unknown locations get a generic message.
    parts=[]
    for err in exc.errors()[:5]:
        if err.get('type')=='extra_forbidden':parts.append('Unexpected field');continue
        loc=[x for x in err.get('loc',()) if x not in ('body','query','path','header','cookie')]
        label=loc[0] if loc and isinstance(loc[0],str) and _VALIDATION_LABEL.fullmatch(loc[0]) else ''
        msg=str(err.get('msg',''))[:200]
        parts.append((label+': ' if label else '')+msg)
    return JSONResponse({'detail':('; '.join(parts) or 'Invalid request')[:1000]},status_code=422)
_VALIDATION_LABEL=re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}')
static=Path(__file__).parent/'static'
app.mount('/static',StaticFiles(directory=static),name='static')

@app.middleware('http')
async def guard(request,call_next):
    try:
        if service_tokens.has_bearer(request.headers) and not service_tokens.may_dispatch(request):
            await run_in_threadpool(service_tokens.denied_route)
            response=JSONResponse({'detail':'Service token cannot access that route'},status_code=403)
        else:
            response=await call_next(request)
    except Exception:
        # Unhandled errors would otherwise be answered outside this middleware, without the security headers.
        logging.getLogger('mrpatchy').exception('Unhandled error for %s %s',request.method,request.url.path)
        response=JSONResponse({'detail':'Internal server error'},status_code=500)
    if request.method not in ('GET','HEAD') and getattr(request.state,'actor',None):
        with Session() as s:
            audit(s,'request',request.state.actor+' '+request.method+' '+request.url.path+' '+str(response.status_code));s.commit()
    response=error_pages.decorate(request,response)
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    if request.url.path.startswith(('/api','/enroll','/auth')): response.headers['Cache-Control']='no-store'
    return response

ROLE_RANK={'viewer':1,'operator':2,'admin':3}
ROLE_DEPENDENCIES={}
def role_dependency(role,self_service=False):
    """Build the dependency a route declares to state the minimum role it needs.

    Authorization is declared per route, never inferred from the request path, so a
    route that declares no role is rejected when the application starts (see
    route_roles.inventory) instead of silently becoming readable by every viewer.
    """
    def dependency(request:Request): return authenticate(request,role)
    dependency.__name__=('self' if self_service else role)+'_user'
    dependency.required_role='self-service' if self_service else role
    ROLE_DEPENDENCIES[dependency]=dependency.required_role
    return dependency

def authenticate_service(request, minimum):
    route_path=getattr(request.scope.get('route'),'path',None)
    refresh=minimum=='operator' and request.method=='POST' and route_path==service_tokens.REFRESH_ROUTE
    if not refresh and (minimum!='viewer' or request.method!='GET' or route_path not in service_tokens.READ_ROUTES):
        service_tokens.denied_route()
        raise HTTPException(403,'Service token cannot access that route')
    with Session() as s:
        token_id=service_tokens.identify(s,request.headers)
        if token_id is None:
            raise HTTPException(401,'Invalid service token')
        host_id=request.path_params.get('host_id')
        allowed=service_tokens.selection(s,token_id)
        if allowed is not None and (not allowed or (host_id and host_id not in allowed)):
            audit(s,'service token denied',f'{token_id} server outside scope')
            s.commit()
            raise HTTPException(403,'Server outside service token scope')
        if host_id:
            host=s.get(Host,host_id,options=[load_only(Host.id,Host.deleted_at,Host.enabled)])
            if allowed is not None and (not host_lifecycle.active(host) or host.id!=host_id):
                audit(s,'service token denied',f'{token_id} unavailable server')
                s.commit()
                raise HTTPException(403,'Server outside service token scope')
            if host and host.deleted_at:
                audit(s,'service token denied',f'{token_id} deleted server access')
                s.commit()
                raise HTTPException(403,'Deleted server records require administrator access')
        if refresh and not service_tokens.refresh_allowed(s,token_id,host_id):
            audit(s,'service token denied',f'{token_id} refresh requires a grant')
            s.commit()
            raise HTTPException(403,'Service token cannot access that route')
        if not service_tokens.record_use(s,token_id,route_path):
            raise HTTPException(401,'Invalid service token')
        identity={'username':f'service-token:{token_id}','role':'viewer','mfa':False,'service_hosts':allowed}
        if refresh:
            request.state.actor=identity['username']
            identity['refresh_token_id']=token_id
        return identity


def authenticate(request:Request,minimum):
    if service_tokens.has_bearer(request.headers):
        return authenticate_service(request,minimum)
    token=request.cookies.get('mrpatchy','')
    with Session() as s:
        row=s.get(Setting,'session:'+token_hash(token))
        if not row or row.value['expires']<time.time(): raise HTTPException(401,'Sign in required')
        username=row.value.get('username')
        identity=s.get(User,username) if username else None
        if not identity or not identity.enabled or row.value.get('generation')!=identity.generation:
            raise HTTPException(401,'Session revoked; sign in again')
        if request.method not in ['GET','HEAD'] and not secrets.compare_digest(request.headers.get('x-csrf-token',''),row.value['csrf']): raise HTTPException(403,'Invalid CSRF token')
        path=request.url.path
        if ROLE_RANK.get(identity.role,0)<ROLE_RANK[minimum]:
            raise HTTPException(403,'Administrator access required' if minimum=='admin' else 'This role cannot perform that operation')
        host_path=re.match(r'^/api/(?:hosts|operations)/([^/]+)',path)
        if host_path:
            host=s.get(Host,host_path.group(1),options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
            if host and host.deleted_at and identity.role!='admin':raise HTTPException(403,'Deleted server records require administrator access')
            lifecycle_action=path=='/api/hosts/'+host_path.group(1) or path=='/api/hosts/'+host_path.group(1)+'/lifecycle'
            metadata_export=bool(re.fullmatch(r'/api/hosts/[^/]+/security/(?:quarantines/[^/]+/export|export)',path))
            installer_read=path.endswith('/installer')
            local_connection=bool(host and not host.deleted_at and request.method=='PUT' and path in ('/api/hosts/'+host.id+'/connection','/api/hosts/'+host.id+'/fingerprint','/api/hosts/'+host.id+'/security/ai-policy'))
            if host and not host_lifecycle.active(host) and (request.method not in ('GET','HEAD') or installer_read) and not lifecycle_action and not metadata_export and not local_connection:
                raise HTTPException(409,'Server management is disabled or deleted')
        request.state.actor=identity.username
        return {**row.value,'username':identity.username,'role':identity.role,'mfa':bool(identity.otp_secret)}

viewer_user=role_dependency('viewer')
operator_user=role_dependency('operator')
admin_user=role_dependency('admin')
self_user=role_dependency('viewer',self_service=True)

@contextmanager
def host_change(host_id,allow_quarantined=False,allow_inactive=False):
    # Unknown IDs must not create permanent lock files or in-memory lock entries.
    with Session() as s:host_or_404(s,host_id)
    lock=worker.host_lock(host_id)
    if not lock.acquire(False): raise HTTPException(409,'Server has an active operation. Retry this configuration change when it finishes.')
    try:
        with Session() as s:
            host=s.get(Host,host_id)
            if host and not allow_inactive and not host_lifecycle.active(host):raise HTTPException(409,'Server management is disabled or deleted')
        if not allow_quarantined:
            with Session() as s:
                if operations.host_quarantined(s,host_id):raise HTTPException(409,'Reconcile the host operation before making further changes')
        yield
    finally: lock.release()

def host_or_404(s,host_id,*,options=None):
    h=s.get(Host,host_id,options=options)
    if not h: raise HTTPException(404,'Server not found')
    return h

def require_host_read(s,host_id,user):
    """Apply retained-record policy after resolving query/indirect resource scope."""
    host=s.get(Host,host_id) if host_id else None
    if host and host.deleted_at and user['role']!='admin':
        raise HTTPException(403,'Deleted server records require administrator access')


def readable_host_records(query,host_column,user):
    # Filter in SQL before pagination; disabled servers retain their read policy.
    if user['role']!='admin':
        query=query.where(host_column.not_in(select(Host.id).where(Host.deleted_at>0)))
    return query


def object_dict(obj,exclude=()):
    result={c.name:getattr(obj,c.name) for c in obj.__table__.columns if c.name not in exclude}
    if isinstance(obj,Host) and 'asset' not in exclude:
        result['asset']=asset_groups.normalize_asset(obj.asset or {})
    return result
def public_job(job):
    """Return operation metadata without exposing its internal execution payload."""
    result=object_dict(job,('payload',))
    result['ai_deferred']=isinstance(job.payload,dict) and job.payload.get('_ai_deferred') is True
    attention=job.payload.get('_probe_attention') if isinstance(job.payload,dict) else None
    result['probe_attention']=[name for name in attention if isinstance(name,str)] if isinstance(attention,list) else []
    return result
# A fresh shell must request the scripts and styles that belong to its release.
shell_html = re.sub(r'((?:src|href)="/static/[^"]+\.(?:js|css))"', rf'\1?v={APP_VERSION}"',
                    (static / 'index.html').read_text(encoding='utf-8'))

@app.get('/')
def index():
    return HTMLResponse(shell_html, headers={'Cache-Control': 'no-cache'})
@app.get('/healthz')
def health(): return {'status':'ok','version':APP_VERSION}
@app.get('/readyz')
def ready():
    # Readiness for load balancers; /healthz stays liveness-only. Fixed reason codes only.
    from . import readiness
    from .db import Base
    status,body=readiness.readiness(engine,Base.metadata,key_check=readiness.instance_key_check)
    return JSONResponse(body,status_code=status,headers={'Cache-Control':'no-store'})
class Login(BaseModel):
    username:str=Field(default='admin',pattern=r'^[A-Za-z0-9_.-]{1,64}$')
    password:str=Field(max_length=1024)
    otp:str=Field(default='',max_length=16)
login_attempts={}; login_lock=threading.Lock(); login_throttle_logged={}
# Failures per account by source address, used only to detect guessing spread across addresses (never to block).
login_account_failures={}
login_account_next_sweep=0.0
LOGIN_BUCKET_LIMIT=10000
LOGIN_SUSPICIOUS_ADDRESSES=5
LOGIN_ACCOUNT_SWEEP_SECONDS=30
# Verified when an account is missing or disabled so response time does not reveal which usernames exist.
DUMMY_PASSWORD_HASH=password_hash('mrpatchy-timing-equaliser','00'*16)
def audit_login_event(action,username,ip,reason):
    # Usernames are pattern-restricted by Login; never record the submitted password or OTP.
    with Session() as s:
        audit(s,action,username+' '+ip+' '+reason); s.commit()
@app.post('/api/login')
def login(body:Login,request:Request,response:Response):
    global login_account_next_sweep
    ip=request.client.host; now=time.time()
    # Reserve an attempt before expensive password hashing; remove it only on success.
    bucket=ip+':'+body.username
    throttled=None
    with login_lock:
        for key in list(login_attempts):
            login_attempts[key]=[x for x in login_attempts[key] if now-x<300]
            if not login_attempts[key]: del login_attempts[key]
        for key in list(login_throttle_logged):
            if now-login_throttle_logged[key]>=300: del login_throttle_logged[key]
        # Sweep global detector state periodically, not on every authentication request.
        # The per-account failure path below still enforces the exact rolling window.
        if now>=login_account_next_sweep:
            for key,seen in list(login_account_failures.items()):
                for address,at in list(seen.items()):
                    if now-at>=300: del seen[address]
                if not seen: del login_account_failures[key]
            login_account_next_sweep=now+LOGIN_ACCOUNT_SWEEP_SECONDS
        recent=login_attempts.get(bucket,[])
        # Usernames cannot contain ':', so the address is everything before the last one.
        # A prefix match would also count other IPv6 addresses, e.g. ::1:2 under ::1.
        ip_attempts=sum(len(v) for k,v in login_attempts.items() if k.rsplit(':',1)[0]==ip)
        if len(recent)>=10 or ip_attempts>=50:
            scope,reason=(bucket,'account limit') if len(recent)>=10 else (ip,'address limit')
            # One audit entry per limit and window, so rejected requests cannot flood the log.
            throttled=reason if scope not in login_throttle_logged else ''
            login_throttle_logged.setdefault(scope,now)
        else:
            # Evict the buckets idle longest instead of rejecting every user at the cap.
            if bucket not in login_attempts and len(login_attempts)>=LOGIN_BUCKET_LIMIT:
                for key in sorted(login_attempts,key=lambda k:login_attempts[k][-1])[:len(login_attempts)-LOGIN_BUCKET_LIMIT+1]: del login_attempts[key]
            login_attempts[bucket]=recent+[now]
    if throttled is not None:
        if throttled: audit_login_event('login throttled',body.username,ip,throttled)
        raise HTTPException(429,'Too many attempts. Try again in five minutes.')
    failure=None
    # Hash outside login_lock so password guesses cannot serialize other sign-ins. Always hash, even for missing accounts.
    for attempt in range(2):
        with Session() as s:
            identity=s.get(User,body.username)
            stored=identity.password if identity and identity.enabled else None
        password_ok=verify(body.password,stored or DUMMY_PASSWORD_HASH) and stored is not None
        upgraded=password_hash(body.password) if password_ok and needs_rehash(stored) else None
        retry=False
        with login_lock, Session() as s:
            identity=s.get(User,body.username)
            if stored is None or not identity or not identity.enabled: failure='unknown or disabled account'
            elif not password_ok: failure='bad password'
            elif identity.password!=stored:
                # A concurrent correct sign-in may have just upgraded this hash: re-verify once against the current value.
                failure='bad password'; retry=attempt==0
            elif identity.otp_secret and not consume_otp(identity,body.otp): failure='bad MFA code'
            else:
                failure=None
                if upgraded: identity.password=upgraded
                token=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(32)
                s.add(Setting(key='session:'+token_hash(token),value={'csrf':csrf,'expires':now+43200,'username':identity.username,'generation':identity.generation}))
                audit(s,'login',identity.username+' '+ip); s.commit()
                login_attempts[bucket]=[x for x in login_attempts.get(bucket,[]) if x!=now]
        if not retry: break
    if failure:
        audit_login_event('login failed',body.username,ip,failure)
        suspicious=False
        with login_lock:
            # Detect, never block: a hard per-account limit would let an attacker lock out a real administrator.
            if body.username in login_account_failures or len(login_account_failures)<LOGIN_BUCKET_LIMIT:
                seen=login_account_failures.setdefault(body.username,{})
                for address,at in list(seen.items()):
                    if now-at>=300: del seen[address]
                # Only the most recent distinct sources are needed to recognize
                # the threshold; never retain an unbounded rotating-IP history.
                if ip not in seen and len(seen)>=LOGIN_SUSPICIOUS_ADDRESSES:
                    del seen[min(seen,key=seen.get)]
                seen[ip]=now
                scope='suspicious:'+body.username
                if len(seen)>=LOGIN_SUSPICIOUS_ADDRESSES and scope not in login_throttle_logged:
                    login_throttle_logged[scope]=now; suspicious=True
        if suspicious: audit_login_event('login suspicious',body.username,ip,'failures from '+str(LOGIN_SUSPICIOUS_ADDRESSES)+' or more addresses')
        raise HTTPException(401,'Invalid credentials or MFA code')
    response.set_cookie('mrpatchy',token,httponly=True,secure=os.getenv('COOKIE_SECURE','true').lower()=='true',samesite='strict',max_age=43200)
    return {'csrf':csrf,'username':identity.username,'role':identity.role}
@app.get('/api/session')
def session(user=Depends(viewer_user)): return {'csrf':user['csrf']}
@app.post('/api/logout')
def logout(request:Request,response:Response,user=Depends(self_user)):
    with Session() as s:
        row=s.get(Setting,'session:'+token_hash(request.cookies['mrpatchy'])); s.delete(row); s.commit()
    response.delete_cookie('mrpatchy'); return {'ok':True}
@app.get('/api/dashboard')
def dashboard(user=Depends(viewer_user)):
    with Session() as s:
        cfg=config(s); now=time.time()
        # Large inventory/telemetry/baseline blobs are never needed for the overview counts.
        hosts=list(s.scalars(select(Host).options(defer(Host.inventory),defer(Host.telemetry),defer(Host.baseline)).where(Host.enabled==True,Host.deleted_at==0)))
        active=Package.host_id.in_(host_lifecycle.active_ids())
        total=s.scalar(select(func.count()).select_from(Package).where(active)) or 0
        update_counts=dict(s.execute(select(Package.priority,func.count()).where(active,Package.candidate!='',Package.candidate.is_not(None)).group_by(Package.priority)).all())
        overdue=0
        for priority,count in update_counts.items():
            # Same rule as before: now > available_since + deadline hours.
            cutoff=now-cfg['deadlines'][priority]*3600
            overdue+=s.scalar(select(func.count()).select_from(Package).where(active,Package.candidate!='',Package.candidate.is_not(None),Package.priority==priority,Package.available_since<cutoff)) or 0
        return {'servers':len(hosts),'online':sum(h.state=='online' and now-h.last_seen<120 for h in hosts),'packages':total,'updates':sum(update_counts.values()),'overdue':overdue,'integrity_alerts':sum(len(h.integrity) for h in hosts),'investigations':s.scalar(select(func.count()).select_from(Behavior).where(Behavior.approved==False,Behavior.host_id.not_in(host_lifecycle.inactive_ids()))),'repo_minutes':cfg['repo_minutes']}

FLEET_UPDATE_PRIORITIES=('critical','high','normal','low')
FLEET_UPDATE_STATUS_FILTERS=('','available','queued','held','ineligible','installable')
def fleet_repo_state(repo_error,last_repo,cfg,now):
    """Repository-check freshness using the same rule worker.validate_patch enforces."""
    if repo_error: return 'failed'
    if not last_repo: return 'unknown'
    return 'stale' if now-last_repo>cfg['repo_minutes']*120 else 'current'
def fleet_installable_state(dpkg_state):
    """Package state the patch worker accepts; mirrored by the SQL status filter."""
    value=dpkg_state or ''
    return value=='installed' or value.endswith(' installed')
def fleet_queued_keys(s,host_ids):
    """(host_id, name, candidate) of every package in an open patch job for these hosts."""
    keys=set()
    for job_host,payload in s.execute(select(Job.host_id,Job.payload).where(Job.host_id.in_(host_ids),Job.action=='patch',Job.state.in_(('queued','running')))):
        packages=payload.get('packages') if isinstance(payload,dict) else None
        for spec in packages if isinstance(packages,list) else ():
            if isinstance(spec,str) and '=' in spec:
                name,candidate=spec.split('=',1); keys.add((job_host,name,candidate))
    return keys
def fleet_queued_relation(s):
    """Distinct (host_id, spec) of every package spec in an open patch job, expanded in the database.

    Mirrors fleet_queued_keys() without binding one parameter per package: only JSON-array
    ``packages`` payloads and their text members count, and specs compare byte-for-byte.
    """
    if s.get_bind().dialect.name=='sqlite':
        sql=("SELECT DISTINCT j.host_id AS host_id, CAST(e.value AS BLOB) AS spec FROM jobs AS j, json_each(j.payload, '$.packages') AS e "
             "WHERE j.action='patch' AND j.state IN ('queued','running') AND json_type(j.payload, '$.packages')='array' AND e.type='text'")
    else:
        sql=("SELECT DISTINCT j.host_id AS host_id, CAST(JSON_UNQUOTE(e.elem) AS BINARY) AS spec FROM jobs AS j, "
             "JSON_TABLE(j.payload, '$.packages[*]' COLUMNS (elem JSON PATH '$')) AS e "
             "WHERE j.action='patch' AND j.state IN ('queued','running') AND JSON_TYPE(JSON_EXTRACT(j.payload, '$.packages'))='ARRAY' AND JSON_TYPE(e.elem)='STRING'")
    return text(sql).columns(host_id=String,spec=LargeBinary).subquery('fleet_queued')
@app.get('/api/fleet/updates')
def fleet_updates(q:str='',host_id:str='',priority:str='',status:str='',scope:str='active',limit:int=50,offset:DatabaseInteger=0,user=Depends(viewer_user)):
    """Read-only, paged list of every available package candidate.

    The default ``active`` scope uses the same active-server scope and candidate predicate
    as /api/dashboard so the Overview count equals the unfiltered total. ``inactive`` lists
    retained candidates on disabled (never deleted) servers separately from active totals.
    No per-host cap; callers page with offset.
    """
    if priority and priority not in FLEET_UPDATE_PRIORITIES: raise HTTPException(400,'Unknown priority')
    if status not in FLEET_UPDATE_STATUS_FILTERS: raise HTTPException(400,'Unknown status')
    if scope not in ('active','inactive'): raise HTTPException(400,'Unknown scope')
    limit=max(1,min(limit,200)); offset=max(0,offset)
    with Session() as s:
        cfg=config(s); deadlines=cfg['deadlines']; now=time.time()
        scope_ids=(host_lifecycle.active_ids() if scope=='active'
            else select(Host.id).where(Host.enabled==False,Host.deleted_at==0))
        conditions=[Package.host_id.in_(scope_ids),Package.candidate!='',Package.candidate.is_not(None)]
        if q: conditions.append(Package.name.contains(q[:200],autoescape=True))
        if host_id: conditions.append(Package.host_id==host_id)
        if priority: conditions.append(Package.priority==priority)
        queued_join=None; queued_page_flag=None
        if status:
            # Filters use exactly the row states returned below (held > ineligible > queued > available).
            installable_state=or_(Package.dpkg_state=='installed',Package.dpkg_state.like('% installed'))
            if status=='held': conditions.append(Package.held==True)
            elif status=='ineligible': conditions.append(Package.held==False); conditions.append(not_(installable_state))
            else:
                conditions+= [Package.held==False,installable_state]
                if status in ('queued','available'):
                    # Database-side membership: a distinct relation outer-joined on exact host and
                    # "name=candidate" bytes, so cost and bind count never grow with the queue size.
                    # Names containing '=' never match, as in fleet_queued_keys()'s first-'=' split.
                    queued_rel=fleet_queued_relation(s)
                    queued_join=(queued_rel,(queued_rel.c.host_id==Package.host_id)&(queued_rel.c.spec==cast(Package.name+'='+Package.candidate,LargeBinary))&~Package.name.contains('=',autoescape=True))
                    queued_page_flag=queued_rel.c.host_id.is_not(None).label('queued_on_page')
                    conditions.append(queued_rel.c.host_id.is_not(None) if status=='queued' else queued_rel.c.host_id.is_(None))
        count_from=Package if queued_join is None else Package.__table__.outerjoin(*queued_join)
        total=s.scalar(select(func.count()).select_from(count_from).where(*conditions)) or 0
        rank=case(*[(Package.priority==name,index) for index,name in enumerate(FLEET_UPDATE_PRIORITIES)],else_=len(FLEET_UPDATE_PRIORITIES))
        # Bounded projection: only the small Host fields the row needs (never inventory/telemetry/baseline/integrity).
        page_columns=[Package,Host.name,Host.last_repo,Host.repo_error,Host.state,Host.last_seen]
        if queued_page_flag is not None: page_columns.append(queued_page_flag)
        page=select(*page_columns).join(Host,Host.id==Package.host_id)
        if queued_join is not None: page=page.outerjoin(*queued_join)
        rows=s.execute(page.where(*conditions)
            .order_by(rank,Package.name,Host.name,Package.id).limit(limit).offset(offset)).all()
        # Page-bounded lookups only: open patch jobs and deferred AI priority scoring for these rows.
        page_hosts={r[0].host_id for r in rows}; page_names={r[0].name for r in rows}; deferred=set()
        # A queued/available filter must render membership from the same statement that
        # selected the page. A later job lookup can observe a transition and contradict
        # the requested filter; unfiltered/installable pages still need live page-bounded state.
        queued=fleet_queued_keys(s,page_hosts) if page_hosts and queued_page_flag is None else set()
        if page_hosts:
            U=update_scores.UpdateScore
            deferred={tuple(r) for r in s.execute(select(U.host_id,U.name,U.installed,U.candidate).where(U.host_id.in_(page_hosts),U.name.in_(page_names),U.state=='deferred'))}
        def candidate_status(p,queued_on_page=None):
            if p.held: return 'held'
            if not fleet_installable_state(p.dpkg_state): return 'ineligible'
            if queued_on_page is not None: return 'queued' if queued_on_page else 'available'
            if (p.host_id,p.name,p.candidate) in queued: return 'queued'
            return 'available'
        items=[{'id':p.id,'host_id':p.host_id,'host_name':h_name,'name':p.name,'installed':p.installed,'candidate':p.candidate,
            'priority':p.priority,'held':bool(p.held),'status':candidate_status(p,membership[0] if membership else None),'dpkg_state':p.dpkg_state,'available_since':p.available_since,
            'priority_deferred':(p.host_id,p.name,p.installed,p.candidate) in deferred,
            'due':p.available_since+deadlines.get(p.priority,deadlines['normal'])*3600,
            'host_active':scope=='active','repo_checked':h_last_repo or 0,'repo_error':h_repo_error or '','repo_state':fleet_repo_state(h_repo_error,h_last_repo,cfg,now),
            'contact_stale':not(h_state=='online' and now-(h_last_seen or 0)<120)} for p,h_name,h_last_repo,h_repo_error,h_state,h_last_seen,*membership in rows]
        return {'items':items,'total':total,'offset':offset,'limit':limit,'scope':scope}

@app.get('/api/notifications')
def notification_list(unread_only:bool=False,include_dismissed:bool=False,
                      severity:str='',source:str='',host_id:str='',
                      lifecycle:str='',limit:int=50,offset:DatabaseInteger=0,user=Depends(self_user)):
    """Return a bounded, current-role-filtered page for the signed-in user."""
    with Session() as s:
        try:
            filters={'severity':severity,'source':source,'host_id':host_id,'lifecycle':lifecycle}
            items=notification_events.list_for_user(
                s,user['username'],unread_only=unread_only,
                include_dismissed=include_dismissed,limit=limit,offset=offset,
                **filters)
            total=notification_events.count_for_user(
                s,user['username'],unread_only=unread_only,
                include_dismissed=include_dismissed,**filters)
        except ValueError as error:
            raise HTTPException(400,str(error))
        return {'items':items,'offset':offset,'limit':limit,'total':total,
                'more':offset+len(items)<total}

@app.get('/api/notifications/arrivals')
def notification_arrivals(after:DatabaseInteger|None=None,limit:int=50,user=Depends(self_user)):
    """Return visible revisions committed after a durable arrival cursor."""
    with Session() as s:
        try:
            result=notification_events.arrivals_for_user(
                s,user['username'],after=after,limit=limit)
        except ValueError as error:
            raise HTTPException(400,str(error))
        return result or {'items':[],'cursor':0,'more':False,'reset':False}

@app.get('/api/notifications/unread-count')
def notification_unread_count(user=Depends(self_user)):
    with Session() as s:
        return {'unread':notification_events.unread_count(s,user['username'])}


def _notification_stream_session(session,session_key,username,generation,role):
    row=session.get(Setting,session_key)
    identity=session.get(User,username)
    return bool(row and row.value.get('expires',0)>=time.time()
                and row.value.get('username')==username
                and row.value.get('generation')==generation
                and identity and identity.enabled
                and identity.generation==generation
                and identity.role==role
                and identity.role in notification_events.ROLES)


def _notification_sse(cursor):
    return f'id: {cursor}\nretry: 3000\nevent: notifications\ndata: {{"cursor":"{cursor}"}}\n\n'


class _NotificationStreamResponse(StreamingResponse):
    _write_timeout = 30

    async def stream_response(self, send):
        async def send_with_deadline(message):
            # Only bound a pending transport write. Idle streams keep their
            # normal heartbeat interval and can remain connected indefinitely.
            async with asyncio.timeout(self._write_timeout):
                await send(message)

        await super().stream_response(send_with_deadline)

    async def __call__(self, scope, receive, send):
        connections = notification_streams
        if not connections.acquire():
            raise HTTPException(429, 'Notification stream capacity reached', headers={'Retry-After': '3'})
        try:
            await super().__call__(scope, receive, send)
        finally:
            # The connection can close before the event iterator starts or
            # while response sending is suspended between yielded events.
            connections.release()


@app.get('/api/notifications/stream')
async def notification_stream(request:Request,user=Depends(self_user)):
    """Stream bounded invalidations; list/count APIs remain authoritative."""
    token=request.cookies.get('mrpatchy','')
    session_key='session:'+token_hash(token)
    username=user['username'];generation=user['generation'];role=user['role']
    supplied=request.headers.get('last-event-id','')
    last=supplied if re.fullmatch(r'[0-9a-f]{64}',supplied) else ''

    async def events():
        nonlocal last
        heartbeat=time.monotonic()
        while not await request.is_disconnected():
            with Session() as s:
                if not _notification_stream_session(
                        s,session_key,username,generation,role):
                    yield 'event: close\ndata: {}\n\n'
                    return
                cursor=notification_events.stream_cursor(s,username)
            if cursor is None:
                yield 'event: close\ndata: {}\n\n'
                return
            if cursor!=last:
                last=cursor
                yield _notification_sse(cursor)
                heartbeat=time.monotonic()
            elif time.monotonic()-heartbeat>=15:
                yield ': heartbeat\n\n'
                heartbeat=time.monotonic()
            await asyncio.sleep(1)

    return _NotificationStreamResponse(events(),media_type='text/event-stream',headers={
        'Cache-Control':'no-store','X-Accel-Buffering':'no','Connection':'keep-alive'})

class NotificationStateInput(BaseModel):
    revision:int=Field(strict=True,ge=1)

def _notification_event_id(event_id):
    if not re.fullmatch(r'[0-9a-f]{64}',event_id):
        raise HTTPException(404,'Notification not found')
    return event_id

def _notification_state(event_id,body,user,mutation):
    event_id=_notification_event_id(event_id)
    with Session() as s:
        try:
            state=mutation(s,user['username'],event_id,body.revision)
        except PermissionError:
            raise HTTPException(404,'Notification not found')
        s.commit()
        return {'id':event_id,'revision':body.revision,
                'read_revision':state.read_revision,
                'dismissed_revision':state.dismissed_revision}

@app.post('/api/notifications/{event_id}/read')
def notification_read(event_id:str,body:NotificationStateInput,user=Depends(self_user)):
    return _notification_state(event_id,body,user,notification_events.mark_read)

class NotificationBatchItem(BaseModel):
    id:str=Field(max_length=64)
    revision:int=Field(strict=True,ge=1)

class NotificationReadBatchInput(BaseModel):
    items:list[NotificationBatchItem]=Field(min_length=1,max_length=notification_events.READ_BATCH_LIMIT)

@app.post('/api/notifications/read-batch')
def notification_read_batch(body:NotificationReadBatchInput,user=Depends(self_user)):
    """Mark exactly the shown revisions read; newer revisions stay unread."""
    with Session() as s:
        try:
            result=notification_events.mark_read_batch(
                s,user['username'],[(item.id,item.revision) for item in body.items])
        except PermissionError:
            raise HTTPException(404,'Notification not found')
        except ValueError as error:
            raise HTTPException(400,str(error))
        s.commit()
        return result

@app.post('/api/notifications/dismiss-all')
def notification_dismiss_all(user=Depends(self_user)):
    with Session() as s:
        try:
            result=notification_events.dismiss_all(s,user['username'])
        except PermissionError:
            raise HTTPException(404,'Notification not found')
        s.commit()
        return result

@app.post('/api/notifications/{event_id}/dismiss')
def notification_dismiss(event_id:str,body:NotificationStateInput,user=Depends(self_user)):
    return _notification_state(event_id,body,user,notification_events.dismiss)

@app.post('/api/notifications/{event_id}/restore')
def notification_restore(event_id:str,body:NotificationStateInput,user=Depends(self_user)):
    """Undo this account's dismissal; never acknowledges or resolves anything."""
    return _notification_state(event_id,body,user,notification_events.restore)

@app.put('/api/hosts/{host_id}/asset')
def host_asset_update(host_id:str,body:host_assets.AssetUpdate,user=Depends(admin_user)):
    with worker.Lock('asset-group-config'),Session() as s:
        result=host_assets.replace(s,host_id,body.expected_revision,body.asset.model_dump(),user['username'])
        s.commit()
        return result


@app.get('/api/asset-groups')
def saved_asset_groups(user=Depends(admin_user)):
    with Session() as s:return asset_group_store.describe(s)

@app.post('/api/asset-groups/review')
def review_asset_groups(body:asset_group_store.Draft,user=Depends(admin_user)):
    with Session() as s:return asset_group_store.describe(s,body)

@app.put('/api/asset-groups')
def save_asset_groups(body:asset_group_store.Save,user=Depends(admin_user)):
    with worker.Lock('asset-group-config'),Session() as s:
        return asset_group_store.describe(s,body,user['username'])

@app.post('/api/asset-groups/preview')
def asset_group_preview_view(body:asset_group_preview.PreviewInput,user=Depends(admin_user)):
    """Read-only draft group membership and effective-policy preview; persists and starts nothing (#2523)."""
    with Session() as s:
        return asset_group_preview.preview(s,body)


@app.get('/api/os-lifecycle/catalog')
def os_lifecycle_catalog_view(user=Depends(viewer_user)):
    """Reviewed lifecycle catalog and its revision history; reads no inventory and changes nothing (#2502)."""
    return os_lifecycle.catalog_report()


@app.get('/api/os-lifecycle/migration-queue')
def os_migration_queue_view(limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0,le=100000),
                            evidence_limit:int=Query(50,ge=1,le=200),evidence_offset:int=Query(0,ge=0,le=100000),
                            group_by:str=Query('release',pattern='^(release|owner|site|criticality)$'),
                            user=Depends(viewer_user)):
    """Report-only migration queue from stored inventory summaries; starts or schedules nothing (#1948)."""
    from . import os_migration_queue
    with Session() as s:
        cfg=config(s)
        return os_migration_queue.build(s,time.time(),cfg['repo_minutes']*120,cfg.get('os_lifecycle_warning_days',0),
                                        limit=limit,offset=offset,evidence_limit=evidence_limit,evidence_offset=evidence_offset,
                                        group_by=group_by)


@app.post('/api/settings/service-tokens',status_code=201)
def issue_service_token(body:service_tokens.IssueToken,user=Depends(admin_user)):
    with Session() as s:
        try:result=service_tokens.issue(s,body,user['username'])
        except ValueError as e:raise HTTPException(400,str(e))
        s.commit()
        return result


@app.get('/api/settings/service-tokens/scope')
def service_token_scope(user=Depends(admin_user)):
    return service_tokens.scope()


@app.post('/api/settings/service-tokens/{token_id}/rotate',status_code=201)
def rotate_service_token(token_id:str,body:service_tokens.RotateToken,user=Depends(admin_user)):
    with Session() as s:
        status,result=service_tokens.rotate(s,token_id,body,user['username'])
        if status==404:raise HTTPException(404,'Service token not found')
        if status==409:raise HTTPException(409,'Service token is revoked, expired or already rotated')
        s.commit()
        return result


@app.get('/api/settings/service-tokens')
def list_service_tokens(limit:int=Query(default=50,ge=1,le=100),
                        offset:int=Query(default=0,ge=0,le=2**31-1),user=Depends(admin_user)):
    with Session() as s:
        return service_tokens.list_tokens(s,limit,offset)


@app.delete('/api/settings/service-tokens/{token_id}')
def revoke_service_token(token_id:str,user=Depends(admin_user)):
    with Session() as s:
        result=service_tokens.revoke(s,token_id,user['username'])
        if result is None:
            raise HTTPException(404,'Service token not found')
        s.commit()
        return result


@app.get('/api/hosts')
def hosts(deleted:bool=False,user=Depends(viewer_user)):
    if deleted and user['role']!='admin':raise HTTPException(403,'Administrator access required')
    with Session() as s:
        keys=('architecture','os','package_manager');cols=[]
        for key in keys:
            path='$."%s"'%key
            kind=func.json_type(Host.inventory if engine.dialect.name=='sqlite' else func.json_extract(Host.inventory,path),*((path,) if engine.dialect.name=='sqlite' else ()))
            cols+=[Host.inventory[key].as_string(),kind]
        # Per-server AI policy is administrator-only (see server_ai_policy), so other roles get no field.
        # It joins the same bounded host query instead of adding a statement (#147 query budget).
        admin=user['role']=='admin';ai=aliased(Setting)
        from . import ai_policy
        extra=(ai.key,ai.value) if admin else ()
        query=select(Host,*cols,Setting.value,*extra).outerjoin(Setting,Setting.key==os_upgrade.PREFIX+Host.id)
        if admin:query=query.outerjoin(ai,ai.key==ai_policy.PREFIX+Host.id)
        allowed=user.get('service_hosts')
        if allowed is not None:query=query.where(Host.id.in_(allowed),Host.enabled.is_(True))
        rows=s.execute(query
            .options(defer(Host.inventory),defer(Host.telemetry),defer(Host.baseline))
            .where(Host.deleted_at>0 if deleted else Host.deleted_at==0).order_by(Host.name)).all()
        def meta(value,kind,default):
            if kind is None:return default
            return None if str(kind).lower()=='null' else value
        return [object_dict(h,('inventory','telemetry','baseline'))|{'architecture':meta(a,ak,''),
            'os':meta(o,ok,''),'package_manager':meta(m,mk,'apt'),'os_upgrade':os_upgrade.status(h,saved=saved)}
            |({'ai_paused':ai_policy.stored_paused(policy[1],policy[0] is not None)} if admin else {})
            for h,a,ak,o,ok,m,mk,saved,*policy in rows if allowed is None or h.id in allowed]

def saved_query_or_404(s,query_id):
    row=s.get(fleet_queries.SavedFleetQuery,query_id)
    if not row:raise HTTPException(404,'Saved fleet query not found')
    return row

@app.get('/api/fleet/queries')
def fleet_query_list(user=Depends(viewer_user)):
    with Session() as s:
        model=fleet_queries.SavedFleetQuery
        query=select(model)
        if user['role']!='admin':
            for key in ('group_id','sha256'):
                query=query.where(func.coalesce(model.definition[key].as_string(),'')=='')
        return [fleet_queries.public(r) for r in s.scalars(query.order_by(model.name).limit(500))]

@app.post('/api/fleet/queries')
def fleet_query_create(body:fleet_queries.SavedQueryInput,user=Depends(admin_user)):
    with worker.Lock('fleet-query-config'),Session() as s:
        if s.scalar(select(func.count()).select_from(fleet_queries.SavedFleetQuery).where(fleet_queries.SavedFleetQuery.name==body.name)):raise HTTPException(409,'A saved fleet query with this name already exists')
        if body.filter.group_id:fleet_queries.group_filter(s,body.filter.group_id)
        row=fleet_queries.SavedFleetQuery(id=fleet_queries.new_id(),name=body.name,definition=fleet_queries.definition(body.filter),created_by=user['username'])
        s.add(row);audit(s,'fleet-query-create',row.id+' '+row.name);s.commit()
        return fleet_queries.public(row)

@app.put('/api/fleet/queries/{query_id}')
def fleet_query_update(query_id:str,body:fleet_queries.SavedQueryInput,user=Depends(admin_user)):
    with worker.Lock('fleet-query-config'),Session() as s:
        row=saved_query_or_404(s,query_id)
        if body.expected_version!=row.version:raise HTTPException(409,'Saved fleet query changed; reload it before editing')
        if s.scalar(select(func.count()).select_from(fleet_queries.SavedFleetQuery).where(fleet_queries.SavedFleetQuery.name==body.name,fleet_queries.SavedFleetQuery.id!=query_id)):raise HTTPException(409,'A saved fleet query with this name already exists')
        if body.filter.group_id:fleet_queries.group_filter(s,body.filter.group_id)
        row.name=body.name;row.definition=fleet_queries.definition(body.filter);row.version+=1;row.updated=time.time()
        audit(s,'fleet-query-update',row.id+' v'+str(row.version)+' '+row.name);s.commit()
        return fleet_queries.public(row)

@app.delete('/api/fleet/queries/{query_id}')
def fleet_query_delete(query_id:str,user=Depends(admin_user)):
    with worker.Lock('fleet-query-config'),Session() as s:
        row=saved_query_or_404(s,query_id)
        s.delete(row);audit(s,'fleet-query-delete',row.id+' '+row.name);s.commit()
        return {'deleted':query_id}

@app.get('/api/fleet/queries/{query_id}/results')
def fleet_query_results(query_id:str,offset:DatabaseInteger=0,limit:int=50,user=Depends(viewer_user)):
    if offset<0 or not 1<=limit<=fleet_queries.PAGE_MAX:raise HTTPException(400,'Invalid fleet query pagination')
    with Session() as s:
        row=saved_query_or_404(s,query_id)
        # CVE exposure is administrator data (as /api/cve-exposure/fleet): refuse before evaluating, so no count leaks.
        if fleet_queries.requires_admin(row.definition) and user['role']!='admin':
            raise HTTPException(403,'Administrator access required to run a saved query that filters by CVE exposure, asset group or file hash')
        return fleet_queries.evaluate(s,fleet_queries.FleetFilter(**row.definition),offset,limit)|{'query':{'id':row.id,'name':row.name,'version':row.version,'filter':row.definition}}

@app.get('/api/fleet/patch-compliance')
def fleet_patch_compliance(user=Depends(viewer_user)):
    with Session() as s:return fleet_queries.compliance_summary(s)


@app.get('/api/fleet/patch-compliance/servers.csv')
def fleet_patch_compliance_servers_csv(user=Depends(viewer_user)):
    """One CSV row per server in the compliance population, consistent with the summary at the same time."""
    with Session() as s:result=fleet_queries.compliance_servers(s)
    stamp=time.strftime('%Y-%m-%d',time.gmtime(result['as_of']))
    if result['truncated']:stamp+='-partial'
    return PlainTextResponse(fleet_queries.compliance_servers_csv(result),media_type='text/csv; charset=utf-8',headers={
        'Content-Disposition':f'attachment; filename="mrpatchy-patch-compliance-servers-{stamp}.csv"',
        'Cache-Control':'no-store','X-MrPatchy-Compliance-Definition-Version':str(result['definition_version']),
        'X-MrPatchy-Compliance-Export-Truncated':'true' if result['truncated'] else 'false',
        'X-MrPatchy-Compliance-Export-Max-Servers':str(result['limit'])})

@app.get('/api/fleet/patch-compliance/servers')
def fleet_patch_compliance_servers(group:str,age:str='',offset:DatabaseInteger=0,limit:int=50,user=Depends(viewer_user)):
    """Drill down to the exact servers behind one compliance count, using the same filter it reports."""
    if offset<0 or not 1<=limit<=fleet_queries.PAGE_MAX:raise HTTPException(400,'Invalid fleet query pagination')
    if group not in {key for key,_l,_d in fleet_queries.COMPLIANCE_GROUPS} or age and (group!='overdue' or age not in {key for key,*_ in fleet_queries.OVERDUE_AGE_BUCKETS}):
        raise HTTPException(400,'Unknown compliance group or overdue-age bucket')
    f=fleet_queries.drilldown_filter(group,age)
    with Session() as s:
        return fleet_queries.evaluate(s,f,offset,limit)|{'filter':fleet_queries.definition(f),'definition_version':fleet_queries.COMPLIANCE_DEFINITION_VERSION}

class HostLifecycleInput(BaseModel):
    enabled:bool
    expected_revision:str=Field(default='',max_length=36)
    reason:str=Field(min_length=10,max_length=4000)

class HostDeletionInput(BaseModel):
    expected_revision:str=Field(default='',max_length=36)
    confirmation:str=Field(max_length=120)
    reason:str=Field(min_length=10,max_length=4000)

@app.put('/api/hosts/{host_id}/lifecycle')
def change_host_lifecycle(host_id:str,body:HostLifecycleInput,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True,allow_inactive=True):
        try:
            with host_lifecycle.changing(host_id),Session() as s:
                host=host_or_404(s,host_id)
                cancelled=host_lifecycle.set_enabled(s,host,body.enabled,body.expected_revision,user['username'],body.reason);s.commit()
                return {'host':object_dict(host,('inventory','telemetry','baseline')),'cancelled_jobs':cancelled}
        except host_lifecycle.Busy as error:raise HTTPException(409,str(error)) from None

@app.delete('/api/hosts/{host_id}')
def delete_host(host_id:str,body:HostDeletionInput,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True,allow_inactive=True):
        try:
            with host_lifecycle.changing(host_id),Session() as s:
                host=host_or_404(s,host_id)
                host_lifecycle.remove(s,host,body.expected_revision,body.confirmation,user['username'],body.reason)
                return {'deleted':True,'history_retained':True,'remote_agent_removed':False,'deleted_at':host.deleted_at}
        except host_lifecycle.Busy as error:raise HTTPException(409,str(error)) from None

class ServerAIInput(BaseModel):
    paused:bool
    concurrency_limit:int|None=Field(default=None,strict=True,ge=1,le=4)
    expected_revision:str=Field(default='',max_length=36)
    reason:str=Field(min_length=10,max_length=4000)

@app.get('/api/hosts/{host_id}/security/ai-policy')
def server_ai_policy(host_id:str,user=Depends(admin_user)):
    from . import ai_policy,ai_claims
    with Session() as s:
        host_or_404(s,host_id)
        return ai_policy.status(s,host_id)|ai_claims.occupancy(s,host_id)|{'workspace_paused':config(s)['ai_integration_paused']}

@app.put('/api/hosts/{host_id}/security/ai-policy')
def save_server_ai_policy(host_id:str,body:ServerAIInput,user=Depends(admin_user)):
    from . import ai_policy,ai_claims
    # Wait briefly, with one shared budget, for the short policy-change and
    # admission sections instead of blocking a request thread indefinitely.
    deadline=time.monotonic()+ai_policy.CHANGE_LOCK_WAIT
    busy='AI settings are being changed or an investigation is being admitted; retry shortly. State has not changed.'
    with ExitStack() as held:
        for name in ('ai-policy-change:'+host_id,'ai-triage'):
            gate=worker.Lock(name)
            if not gate.acquire(wait=max(0,deadline-time.monotonic())):raise HTTPException(409,busy)
            held.callback(gate.release)
        with Session() as s:
            host_or_404(s,host_id);current=ai_policy.status(s,host_id)
            pause_change=body.paused!=current['paused']
            if pause_change and s.scalar(select(ai_claims.Claim.subject).where(
                ai_claims.Claim.host_id==host_id,ai_claims.Claim.expires>time.time()).limit(1)):
                raise HTTPException(409,'AI investigation is active; retry after it finishes. State has not changed.')
        lock=worker.Lock('ai-provider:'+host_id) if pause_change else None
        if lock and not lock.acquire(False):raise HTTPException(409,'AI request is in flight; retry after it finishes. State has not changed.')
        try:
            with Session() as s:
                host=host_or_404(s,host_id)
                occupancy=ai_claims.occupancy(s,host_id)
                return ai_policy.save(s,host,body.paused,body.expected_revision,body.reason,
                    user['username'],body.concurrency_limit)|occupancy
        finally:
            if lock:lock.release()

@app.get('/api/hosts/{host_id}/summary')
def host_summary(host_id:str,user=Depends(viewer_user)):
    from . import health_trends
    with Session() as s:
        h=host_or_404(s,host_id,options=[defer(Host.baseline)]); cfg=config(s); now=time.time()
        has_update = Package.candidate != ''
        cutoff = case({priority: now - hours * 3600 for priority, hours in cfg['deadlines'].items()},
                      value=Package.priority)
        packages, updates, held, overdue = s.execute(select(
            func.count(), func.count(case((has_update, 1))),
            func.count(case((Package.held.is_(True), 1))),
            func.count(case((has_update & (Package.available_since < cutoff), 1))),
        ).select_from(Package).where(Package.host_id == host_id)).one()
        unapproved = Behavior.approved.is_(False)
        investigations, awaiting_review, pending_ai = s.execute(select(
            func.count(), func.count(case((unapproved, 1))),
            func.count(case((unapproved & Behavior.verdict.in_(('pending', 'error')), 1))),
        ).select_from(Behavior).where(Behavior.host_id == host_id)).one()
        jobs=dict(s.execute(select(Job.state,func.count()).where(Job.host_id==host_id).group_by(Job.state)).all())
        last=s.scalar(select(Job).where(Job.host_id==host_id,Job.action=='patch').order_by(Job.created.desc(),Job.id).limit(1))
        lifecycle=os_lifecycle.evaluate(h.inventory,now,cfg['repo_minutes']*120)
        upgrade=s.get(Setting,os_upgrade.PREFIX+host_id)
        reboot=reboot_status.evaluate(h.inventory)
        if reboot['state']=='required' and user['role']=='admin' and host_lifecycle.active(h):
            reboot['health']=health_trends.reboot_review(s,h,now)
        return {'host':object_dict(h,('inventory','telemetry','baseline'))|{'os_upgrade':os_upgrade.status(
                    h,now,saved=upgrade.value if upgrade is not None else None)},
                'system':{k:h.inventory.get(k) for k in ('os','architecture','foreign_architectures','package_manager','machine_id','collected')},
                'cpu_microcode':h.inventory.get('cpu_microcode') if worker.valid_microcode(h.inventory.get('cpu_microcode')) else None,
                'collector':{'collected':h.telemetry.get('collected'), 'hashed_at':h.telemetry.get('hashed_at'),
                             'processes':len(h.telemetry.get('processes',[])), 'managed_files':len(h.telemetry.get('managed',{}))},
                'counts':{'packages':packages,'updates':updates,'held':held,'overdue':overdue,
                          'investigations':investigations,'unapproved':awaiting_review,'pending_ai':pending_ai},
                'jobs':jobs,'last_patch':object_dict(last,('payload',)) if last else None,
                'lifecycle':lifecycle,'reboot':reboot}

@app.get('/api/hosts/{host_id}/integrity-findings')
def host_integrity_findings(host_id: str, user=Depends(viewer_user)):
    """Return current poll findings without running a new inspection."""
    with Session() as s:
        host = host_or_404(s, host_id)
        require_host_read(s, host_id, user)
        result = {
            'items': host.integrity,
            'last_seen': host.last_seen,
            'collected': host.telemetry.get('collected'),
            'hashed_at': host.telemetry.get('hashed_at'),
            'inactive': not host.enabled or bool(host.deleted_at),
        }
        if user['role'] == 'admin':
            alert = s.scalar(select(operations.Alert).where(
                operations.Alert.host_id == host_id,
                operations.Alert.kind == 'integrity',
                operations.Alert.state == 'resolved',
            ).order_by(operations.Alert.created.desc(), operations.Alert.id).limit(1))
            if alert is not None:
                try:
                    recorded = json.loads(alert.message)
                except ValueError:
                    recorded = None
                complete = isinstance(recorded, list) and all(isinstance(item, dict) for item in recorded)
                result['resolved_alert'] = {
                    'opened_at': alert.created,
                    'items': [{'path': row.get('path'), 'issue': row.get('issue')} for row in recorded]
                    if complete else [],
                    'complete': complete,
                }
        return result

@app.get('/api/spool-health')
def fleet_spool_health(user=Depends(viewer_user)):
    with Session() as s:
        # The rollup reads only these columns; load nothing else per server.
        query=select(Host).options(load_only(Host.id,Host.name,Host.enabled,Host.deleted_at,Host.telemetry)).where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
        limits=agent_spool_health.thresholds(config(s))
        rows=s.scalars(readable_host_records(query,Host.id,user).execution_options(yield_per=32))
        return agent_spool_health.fleet(rows,limits=limits)

@app.get('/api/patch-attention')
def fleet_patch_attention(offset:Annotated[DatabaseInteger, Query(ge=0)]=0,user=Depends(viewer_user)):
    """Servers whose newest finished patch attempt failed, was blocked or was missed (#3283). Read-only."""
    from . import patch_attention
    with Session() as s:
        scope=host_lifecycle.active_ids()
        allowed=user.get('service_hosts')
        if allowed is not None:scope=scope.where(Host.id.in_(allowed))
        return patch_attention.current(s,scope,offset=offset)

def workload_coverage_max_age(cfg):
    """Container evidence freshness: collection runs with the repository check, so reuse its rule (#2669)."""
    from . import workload_coverage
    from .db import DEFAULTS
    try:minutes=float(cfg.get('repo_minutes'))
    except (TypeError,ValueError,OverflowError):minutes=float(DEFAULTS['repo_minutes'])
    if not math.isfinite(minutes) or minutes<=0:minutes=float(DEFAULTS['repo_minutes'])
    return min(minutes*120,workload_coverage.MAX_AGE_LIMIT)

@app.get('/api/workload-coverage')
def fleet_workload_coverage(user=Depends(viewer_user)):
    """Read-only fleet container coverage over stored evidence; no probe or write (#2669)."""
    from . import workload_coverage,workload_evidence
    with Session() as s:
        query=select(Host.id).where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
        ids=s.scalars(readable_host_records(query,Host.id,user)).all()
        reports=workload_evidence.reports(s,ids)
        return workload_coverage.summarize(reports,time.time(),workload_coverage_max_age(config(s)))

@app.get('/api/hosts/{host_id}/posture')
def host_posture(host_id:str,user=Depends(viewer_user)):
    from . import posture_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return posture_evidence.report(s,host.id)

@app.get('/api/hosts/{host_id}/workloads')
def host_workloads(host_id:str,user=Depends(viewer_user)):
    from . import workload_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return workload_evidence.report(s,host.id)


@app.get('/api/hosts/{host_id}/python-dependencies')
def host_python_dependencies(host_id:str,user=Depends(viewer_user)):
    from . import python_dependency_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return python_dependency_evidence.report(s,host.id)

def python_dependency_coverage_max_age(cfg):
    """Python evidence freshness: collection runs with the repository check, so reuse its rule (#2672)."""
    from . import python_dependency_coverage
    from .db import DEFAULTS
    try:minutes=float(cfg.get('repo_minutes'))
    except (TypeError,ValueError,OverflowError):minutes=float(DEFAULTS['repo_minutes'])
    if not math.isfinite(minutes) or minutes<=0:minutes=float(DEFAULTS['repo_minutes'])
    return min(minutes*120,python_dependency_coverage.MAX_AGE_LIMIT)

@app.get('/api/python-dependency-coverage')
def fleet_python_dependency_coverage(user=Depends(viewer_user)):
    """Read-only fleet Python dependency coverage over stored evidence; no probe or write (#2672)."""
    from . import python_dependency_coverage,python_dependency_evidence
    with Session() as s:
        query=select(Host.id).where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
        ids=s.scalars(readable_host_records(query,Host.id,user)).all()
        reports=python_dependency_evidence.reports(s,ids)
        max_age=python_dependency_coverage_max_age(config(s))
        return {**python_dependency_coverage.summarize(reports,time.time(),max_age),'max_age':max_age}

@app.get('/api/python-packages')
def python_package_servers(name:str='',version:str='',user=Depends(viewer_user)):
    """Which readable servers have a Python package, from stored evidence only (#2673)."""
    from . import python_dependency_lookup
    with Session() as s:
        try:
            # An empty version matches any version; the rejected value is never echoed back.
            return python_dependency_lookup.lookup(s,name,version or None,lambda query:readable_host_records(query,Host.id,user))
        except python_dependency_lookup.QueryError as error:
            raise HTTPException(400,str(error)) from None


@app.get('/api/hosts/{host_id}/jar-dependencies')
def host_jar_dependencies(host_id:str,user=Depends(viewer_user)):
    from . import jar_dependency_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return jar_dependency_evidence.report(s,host.id)


@app.get('/api/hosts/{host_id}/npm-dependencies')
def host_npm_dependencies(host_id:str,user=Depends(viewer_user)):
    from . import npm_dependency_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return npm_dependency_evidence.report(s,host.id)

@app.get('/api/workload-images')
def workload_image_servers(digest:str='',user=Depends(viewer_user)):
    from . import workload_image_search
    # The rejected value is never echoed back.
    if not workload_image_search.valid_digest(digest):
        raise HTTPException(400,'Enter an image digest as sha256: followed by 64 lowercase hexadecimal characters.')
    with Session() as s:
        return workload_image_search.search(s,digest,lambda query:readable_host_records(query,Host.id,user))


@app.get('/api/posture/coverage')
def fleet_posture_coverage(user=Depends(viewer_user)):
    from . import posture_evidence
    with Session() as s:
        query=select(Host).options(load_only(Host.id,Host.name,Host.enabled,Host.deleted_at)).where(
            Host.deleted_at==0,Host.enabled.is_(True))
        return posture_evidence.fleet_checks(s,s.scalars(readable_host_records(query,Host.id,user)).all())


@app.get('/api/posture/ssh')
def fleet_ssh_posture(user=Depends(viewer_user)):
    from . import posture_evidence
    with Session() as s:
        query=select(Host).options(load_only(Host.id,Host.name,Host.enabled,Host.deleted_at)).where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
        return posture_evidence.fleet(s,s.scalars(readable_host_records(query,Host.id,user)).all())


@app.get('/api/hosts/{host_id}/posture/reviews')
def posture_reviews(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        return posture_review.review(s,h.id,user['username'])


@app.post('/api/hosts/{host_id}/posture/reviews')
def change_posture_review(host_id:str,body:posture_review.Decision,user=Depends(admin_user)):
    with worker.Lock('posture-review'),Session() as s:
        h=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        if h.deleted_at or not h.enabled:raise HTTPException(409,'The server is inactive.')
        return posture_review.review(s,h.id,user['username'],body)


@app.get('/api/hosts/{host_id}/posture/checks')
def host_posture_checks(host_id:str,user=Depends(viewer_user)):
    from . import posture_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return posture_evidence.report_checks(s,host.id)


@app.get('/api/hosts/{host_id}/posture/mac')
def host_mac_posture(host_id:str,user=Depends(viewer_user)):
    from . import posture_evidence
    with Session() as s:
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        require_host_read(s,host.id,user)
        return posture_evidence.report_mac(s,host.id)

@app.get('/api/hosts/{host_id}/spool-health')
def host_spool_health(host_id:str,user=Depends(viewer_user)):
    with Session() as s:
        h=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at,Host.telemetry)])
        require_host_read(s,host_id,user)
        return agent_spool_health.health(h,limits=agent_spool_health.thresholds(config(s)))

RECOVERY_RECEIPTS='recovery-receipts'
@app.get('/api/recovery/readiness')
def recovery_readiness_status(user=Depends(admin_user)):
    with Session() as s:
        row=s.get(Setting,RECOVERY_RECEIPTS)
        return recovery_readiness.readiness((row.value or {}).get('items',[]) if row else [])

@app.post('/api/recovery/receipts')
def record_recovery_receipt(body:dict,user=Depends(admin_user)):
    with worker.Lock('recovery-receipts'),Session() as s:
        row=s.get(Setting,RECOVERY_RECEIPTS)
        try:items,item=recovery_readiness.add((row.value or {}).get('items',[]) if row else [],body)
        except ValueError as e:raise HTTPException(400,str(e))
        s.merge(Setting(key=RECOVERY_RECEIPTS,value={'items':items}))
        audit(s,'record recovery receipt',f"{item['stage']} {item['result']} {item['id']}");s.commit()
        return {'receipt':item,'readiness':recovery_readiness.readiness(items)}

@app.get('/api/hosts/{host_id}/snapshot')
def host_snapshot(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        return {'inventory':h.inventory,'telemetry':h.telemetry,'baseline':h.baseline}

@app.get('/api/hosts/{host_id}/file-status')
def host_file_status(host_id:str,offset:Annotated[DatabaseInteger, Query(ge=0)]=0,
                     q:str=Query(default='',max_length=200),
                     status:str=Query(default='',max_length=40),user=Depends(admin_user)):
    from . import file_status
    with Session() as s:
        h=host_or_404(s,host_id);require_host_read(s,host_id,user)
        return file_status.page(s,h,offset,q,status)

@app.get('/api/hosts/{host_id}/patching')
def host_patching(host_id:str,start:float,end:float,user=Depends(viewer_user)):
    with Session() as s:
        host_or_404(s,host_id)
        events=scheduling.calendar(s,start,end,host_id)
        policies=[scheduling.serialize(r) for r in s.scalars(select(scheduling.PatchSchedule))
                  if r.policy['all_hosts'] or host_id in r.policy['host_ids']]
        # Display this host's policy without exposing other schedule members.
        policies=[{k:v for k,v in p.items() if k not in ('host_ids','all_hosts')} for p in policies]
        window=s.get(Setting,'window:'+host_id)
        return {'events':events,'schedules':policies,'windows':window.value['windows'] if window else [],
                'recovery':operations.recovery_policy(s,host_id)}
class HostInput(BaseModel):
    name:str=Field(min_length=1,max_length=120)
    address:str=Field(min_length=1,max_length=253,pattern=r'^[A-Za-z0-9:.\-]+$')
    port:int=Field(default=22,ge=1,le=65535)
    fingerprint:str=Field(default='',max_length=100)
@app.post('/api/hosts')
def add_host(body:HostInput,user=Depends(admin_user)):
    if body.fingerprint and not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',body.fingerprint): raise HTTPException(400,'Invalid SHA256 SSH fingerprint')
    with Session() as s:
        h=Host(id=str(uuid.uuid4()),**body.model_dump()); ssh.create_key(h.id); s.add(h); audit(s,'add server',h.name); s.commit(); return {'id':h.id}
class ConnectionUpdate(BaseModel):
    connection: connections.Connection
    expected: connections.Connection

@app.get('/api/hosts/{host_id}/connection')
def get_connection(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        return connections.saved(s,h).model_dump()

@app.put('/api/hosts/{host_id}/connection')
def save_connection(host_id:str,body:ConnectionUpdate,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True,allow_inactive=True), Session() as s:
        h=host_or_404(s,host_id)
        if h.deleted_at:raise HTTPException(409,'Deleted server connection is read-only')
        if connections.saved(s,h)!=body.expected:
            raise HTTPException(409,'Connection changed since this page loaded. Reload before saving.')
        h.address=body.connection.address; h.port=body.connection.port
        s.merge(Setting(key='connection:'+host_id,value=body.connection.model_dump(exclude={'address','port'})))
        if host_lifecycle.active(h) and h.state!='enrolling':
            h.state='offline'; h.error='Connection updated; awaiting a successful check'
        audit(s,'update server connection',host_id+' '+body.connection.transport)
        s.commit()
        return body.connection.model_dump()

@app.post('/api/hosts/{host_id}/connection/test')
def test_connection(host_id:str,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True), Session() as s:
        h=host_or_404(s,host_id)
        if not h.fingerprint: raise HTTPException(400,'Pin the verified SSH fingerprint before testing. Use Pinned SSH fingerprint under Server → Connection, and take the value from the target\'s trusted console.')
        try: ssh.call(h,{'action':'snapshot'},timeout=30,lifecycle_blocking=False)
        except host_lifecycle.Busy:raise
        except Exception as error: raise HTTPException(502,str(error)[:2000]) from error
        return {'ok':True,'message':'Pinned SSH identity and bridge response verified. Normal polling checks collector freshness and integrity.'}

class Fingerprint(BaseModel):
    fingerprint:str=Field(pattern=r'^SHA256:[A-Za-z0-9+/]{43}$')
    replace_existing:bool=False
@app.put('/api/hosts/{host_id}/fingerprint')
def set_fingerprint(host_id:str,body:Fingerprint,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True,allow_inactive=True), Session() as s:
        h=host_or_404(s,host_id)
        if h.deleted_at:raise HTTPException(409,'Deleted server identity is read-only')
        previous=h.fingerprint or ''
        if previous and previous!=body.fingerprint:
            if not body.replace_existing:raise HTTPException(409,'A different SSH fingerprint is already pinned. Replace it under Server → Connection after verifying the new key from the target\'s trusted console.')
            audit(s,'replace SSH host key',h.id+' '+previous+' -> '+body.fingerprint)
        else:audit(s,'pin SSH host key',h.id+' '+body.fingerprint)
        h.fingerprint=body.fingerprint; s.commit(); return {'ok':True}
@app.get('/api/hosts/{host_id}/installer')
def installer(host_id:str,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        h=host_or_404(s,host_id)
        return PlainTextResponse(ssh.bootstrap(h),headers={'Content-Disposition':'attachment; filename="mrpatchy-enroll.sh"'})
def enrollment_endpoints(request:Request):
    endpoints=[{'id':'default','label':'Default (PUBLIC_URL)',
                'url':os.getenv('PUBLIC_URL',str(request.base_url)).rstrip('/')}]
    for name, item in tls.public_state()['profiles'].items():
        if not item['enabled']:
            continue
        port=item['effective_https_port']
        origin='https://'+tls.address(tls.hostname(item['domain']))+(f':{port}' if port!=443 else '')
        endpoints.append({'id':name,'label':name.capitalize()+' HTTPS','url':origin})
    return endpoints

@app.get('/api/hosts/{host_id}/enrollment-endpoints')
def get_enrollment_endpoints(host_id:str,request:Request,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id)
    return {'endpoints':enrollment_endpoints(request)}

class EnrollmentLinkInput(BaseModel):
    endpoint:str=Field(default='default',max_length=32)

@app.post('/api/hosts/{host_id}/enrollment-link')
def enrollment_link(host_id:str,request:Request,body:EnrollmentLinkInput|None=None,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host_or_404(s,host_id)
        endpoint=body.endpoint if body else 'default'
        selected=next((item for item in enrollment_endpoints(request) if item['id']==endpoint),None)
        if selected is None:
            raise HTTPException(400,'HTTPS endpoint is unavailable. Select an enabled profile in Settings → HTTPS.')
        token=secrets.token_urlsafe(32)
        s.add(Setting(key='enroll:'+token_hash(token),value={'host_id':host_id,'expires':time.time()+3600})); s.commit()
        url=selected['url']+'/enroll/'+token
        return {'url':url,'endpoint':endpoint,'expires_in':3600,
                'command':f'f=$(mktemp) && curl -fsSL {shlex.quote(url)} -o "$f" && sudo bash "$f"; rm -f "$f"'}
@app.get('/enroll/{token}')
def enroll(token:str,request:Request):
    from . import enrollment_downloads
    source=enrollment_downloads.source_id(request)
    enrollment_downloads.admit(source)
    with Session() as s:
        row=s.get(Setting,'enroll:'+token_hash(token))
        if not row or row.value['expires']<time.time(): raise HTTPException(404,'Enrollment link expired')
        host_id=row.value['host_id']
        h=host_or_404(s,host_id)
        if not host_lifecycle.active(h):raise HTTPException(410,'Server management is disabled or deleted')
        host_id=h.id  # Lock the persisted identity, including case-insensitive DB lookups.
    with host_lifecycle.activity([host_id],'control'),Session() as s:
        # Re-read after the lifecycle fence: concurrent preparations must not
        # lose usage counts, and a revoked/expired link must not be reused.
        row=s.get(Setting,'enroll:'+token_hash(token))
        if not row or row.value['expires']<time.time():raise HTTPException(404,'Enrollment link expired')
        h=host_or_404(s,host_id)
        if not host_lifecycle.active(h):raise HTTPException(410,'Server management is disabled or deleted')
        body=ssh.bootstrap(h)
        enrollment_downloads.prepared(s,row,source,host_id);s.commit()
        return PlainTextResponse(body)
def enqueue_host_action(host_id,action,request=None,user=None,response=None):
    key=request.headers.get(idempotency_store.HEADER) if request is not None else None
    grant=(user or {}).get('refresh_token_id')
    if grant:
        if action!='refresh':raise HTTPException(403,'Invalid service action')
        if len(request.headers.getlist(idempotency_store.HEADER))!=1:
            raise HTTPException(422,'Supply one Idempotency-Key header')
        action='service-refresh'
    def queue(before_commit=None):
        with Session() as s:
            h=host_or_404(s,host_id)
            if not h.fingerprint: raise HTTPException(400,'Pin the host fingerprint first')
            if grant:
                if not service_tokens.refresh_allowed(s,grant,h.id):
                    raise HTTPException(403,'Service token cannot access that route')
                payload={'_service_token':grant,'_actor':user['username'],
                         '_asset_binding':asset_group_store.refresh_binding(s,h,grant)}
                return {'job_id':worker.enqueue(s,h.id,action,payload,before_commit=before_commit)}
            return {'job_id':worker.enqueue(s,host_id,action,before_commit=before_commit)}
    if key is None:return queue()
    # Durable replay (#2478): the record commits with the job, so only accepted work is remembered.
    identity='service:'+grant if grant else 'user:'+user['username']
    keyed=idempotency_store.prepare(identity,key,'host-action:'+action,[host_id])
    result,replayed=idempotency_store.run(keyed,queue)
    if replayed:
        # A receipt is not permission to bypass a later change in server state (#2478).
        with host_lifecycle.activity([host_id],'queue'), Session() as s:
            h=host_or_404(s,host_id)
            if not h.fingerprint:raise HTTPException(400,'Pin the host fingerprint first')
            if grant:
                if not service_tokens.refresh_allowed(s,grant,h.id):
                    raise HTTPException(403,'Service token cannot access that route')
            else:worker.ensure_queue_capacity(s,host_id)
        response.headers[idempotency_store.REPLAYED_HEADER]='true'
    return result
@app.post('/api/hosts/{host_id}/actions/refresh')
def host_refresh(host_id:str,request:Request,response:Response,user=Depends(operator_user),body:dict|None=None):
    if user.get('refresh_token_id') and (body or request.query_params):
        raise HTTPException(422,'Service refresh accepts no parameters')
    return enqueue_host_action(host_id,'refresh',request,user,response)
@app.post('/api/hosts/{host_id}/actions/{action}')
def host_action(host_id:str,action:str,request:Request,response:Response,user=Depends(admin_user)):
    if action not in ['deploy','repair','rotate-key']: raise HTTPException(404,'Unknown action')
    return enqueue_host_action(host_id,action,request,user,response)
@app.get('/api/hosts/{host_id}/packages')
def packages(host_id:str,q:str='',updates:bool=False,user=Depends(viewer_user)):
    with Session() as s:
        h=host_or_404(s,host_id); cfg=config(s)
        versions={}
        for item in h.inventory.get("rpm_packages",[]):versions.setdefault(item["name"]+":"+item["arch"],[]).append(item["evr"])
        stmt=select(Package).where(Package.host_id==host_id).order_by(Package.name)
        if q: stmt=stmt.where(Package.name.contains(q[:200],autoescape=True))
        if updates: stmt=stmt.where(Package.candidate!='')
        planner=install_times.Planner(s,h)
        rows=list(s.scalars(stmt))
        historical_scores=update_scores.historical_cache(s,[(host_id,p.name,v) for p in rows for v in versions.get(p.name,[p.installed])])
        identities={p.id:update_scores.identity(h,p) for p in rows if p.candidate}
        keys=list(identities.values());scores={}
        # Saved assessments outlive candidates; fetch only this view's current identities.
        for start in range(0,len(keys),400):
            scores.update({r.id:r for r in s.scalars(select(update_scores.UpdateScore).where(update_scores.UpdateScore.id.in_(keys[start:start+400])))})
        return [object_dict(p)|{'installed_versions':versions.get(p.name,[p.installed]),'due':p.available_since+cfg['deadlines'][p.priority]*3600 if p.candidate else None,
            'installed_assessment':update_scores.historical(s,host_id,p.name,versions.get(p.name,[p.installed]),observed=h.inventory.get('collected'),cache=historical_scores) if p.candidate else None,
            'installation':planner.for_package(p),'assessment':update_scores.public(scores.get(identities[p.id]),cfg['ai_enabled'] and cfg['ai_updates_enabled']) if p.candidate else update_scores.historical(s,host_id,p.name,versions.get(p.name,[p.installed]),observed=h.inventory.get('collected'),cache=historical_scores)} for p in rows]
class PatchInput(BaseModel):
    packages:list[str]=Field(min_length=1,max_length=500)
    expected_versions:dict[str,str]|None=None
    expected_recovery_policy:dict[str,bool]|None=None

def reviewed_policy(s,host_id,expected,*,packages,policy=None,label=''):
    if policy is None:policy=operations.recovery_policy(s,host_id)
    if expected is None:
        if any(policy.values()):raise HTTPException(409,'Review the current reboot and rollback policy before submitting')
    elif expected!=policy:raise HTTPException(409,'Recovery policy changed; reopen the patch confirmation')
    if operations.host_quarantined(s,host_id):
        # A running patch also holds the host. Explain an exact conflict before
        # returning the general hold, without allowing any work through it.
        candidates=s.execute(select(Package.name,Package.candidate).where(
            Package.host_id==host_id,Package.name.in_(packages),Package.candidate!=''))
        refuse_queued_patch(s,host_id,[name+'='+version for name,version in candidates],label)
        raise HTTPException(409,'Host has a running or unreconciled operation')
    return policy

def refuse_queued_patch(s,host_id,specs,label=''):
    """Refuse a selection already in an open patch operation: the later job would fail once the first installs it (#3357)."""
    queued={name+'='+candidate for _,name,candidate in fleet_queued_keys(s,[host_id])}
    for spec in specs:
        if spec in queued:raise HTTPException(409,'Already in a queued or running patch operation'+label+': '+spec.split('=',1)[0]+'. Wait for it to finish or cancel it in Activity.')

@app.get('/api/hosts/{host_id}/patch-policy')
def patch_policy(host_id:str,user=Depends(viewer_user)):
    with Session() as s:
        host_or_404(s,host_id)
        return operations.recovery_policy(s,host_id)

@app.get('/api/hosts/{host_id}/patch-preflight')
def patch_preflight(host_id:str,user=Depends(operator_user)):
    from . import health_gate
    with Session() as s:
        h=host_or_404(s,host_id)
        if h.deleted_at:raise HTTPException(404,'Server not found')
        try:return health_gate.review(s,h)
        except ValueError as exc:raise HTTPException(409,str(exc))


class PatchHealthInput(BaseModel):
    model_config={'extra':'forbid','strict':True,'str_strip_whitespace':True}
    enabled:bool
    expected_revision:int=Field(ge=0)
    reason:str=Field(min_length=1,max_length=240,pattern=r'^[^\x00-\x1f\x7f]+$')


@app.put('/api/hosts/{host_id}/patch-preflight')
def patch_health_policy(host_id:str,body:PatchHealthInput,user=Depends(admin_user)):
    from . import health_gate
    with host_change(host_id), Session() as s:
        host=host_or_404(s,host_id)
        try:
            health_gate.save(s,host,body,user['username'])
            return health_gate.review(s,host)
        except ValueError as exc:raise HTTPException(409,str(exc))


def selected_patch_packages(s,host_id,names):
    # Keep the rows alive through validation so Session.get reuses this batch.
    package_ids=[host_id+':'+name for name in names]
    return {row.id:row for row in s.scalars(select(Package).where(
        Package.host_id==host_id,Package.id.in_(package_ids)))}


@app.post('/api/hosts/{host_id}/patch')
def patch(host_id:str,body:PatchInput,user=Depends(operator_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        cfg,policy=operations.patch_configuration(s,host_id)
        reviewed_policy(s,host_id,body.expected_recovery_policy,packages=body.packages,policy=policy)
        try: worker.validate_patch(s,h,[],cfg)
        except ValueError as e: raise HTTPException(409,str(e))
        specs=[]
        if len(set(body.packages))!=len(body.packages): raise HTTPException(400,'Duplicate package selections')
        if body.expected_versions is not None and set(body.expected_versions)!=set(body.packages): raise HTTPException(400,'Expected versions must match selected packages')
        packages=selected_patch_packages(s,host_id,body.packages)
        for name in body.packages:
            p=packages.get(host_id+':'+name)
            if not p or not p.candidate: raise HTTPException(400,'Package missing, held, broken, or has no available update: '+name)
            spec=p.name+'='+p.candidate
            if body.expected_versions is not None and body.expected_versions[name]!=p.candidate: raise HTTPException(409,'Candidate changed; reload and review '+name)
            specs.append(spec)
        try: worker.validate_packages(s,h,specs)
        except ValueError as error: raise HTTPException(400,str(error))
        with host_lifecycle.activity([host_id],'queue') as revisions:
            # Check under the queue lock, on a fresh read, so two submissions cannot both pass.
            s.rollback();refuse_queued_patch(s,host_id,specs)
            payload={'packages':specs,'_recovery_policy':policy,'_actor':user['username']}
            if host_id in revisions:payload['_host_revision']=revisions[host_id]
            job_id=worker.stage_job(s,host_id,'patch',payload);s.commit()
        return {'job_id':job_id}
@app.get('/api/hosts/{host_id}/repositories')
def repositories(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        access=worker.repository_access(s,host_id);health=[]
        for path,content in h.inventory.get('files',{}).items():
            if not package_backend.source_path(path,h.inventory): continue
            try:
                active=package_backend.sources(content,path,h.inventory,access)
                state='disabled' if not active else ('check_failed' if h.repo_error else ('checked' if h.last_repo else 'unverified'))
                detail='Central package metadata check includes this source' if active else 'No active repositories'
            except ValueError as e: state='blocked';detail=package_backend.source_rejection(e)
            health.append({'path':path,'state':state,'detail':detail})
        return {'package_manager':h.inventory.get('package_manager','apt'),'editable_paths':[path for path in h.inventory.get('files',{}) if package_backend.source_path(path,h.inventory)],'files':h.inventory.get('files',{}),'keys':list(h.inventory.get('keys',{})),'last_checked':h.last_repo,'error':h.repo_error,'health':health}
class RepoInput(BaseModel):
    path:str=Field(max_length=300)
    content:str=Field(max_length=1_000_000)
@app.put('/api/hosts/{host_id}/repositories')
def repository(host_id:str,body:RepoInput,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        if not package_backend.source_path(body.path,h.inventory): raise HTTPException(400,'Unsupported repository path for this target')
        package_backend.sources(body.content,body.path,h.inventory,worker.repository_access(s,host_id))
        return {'job_id':worker.enqueue(s,host_id,'repository',body.model_dump())}
class KeyInput(BaseModel): name:str=Field(max_length=255); data:str=Field(max_length=3_000_000)
def key_filename(name):
    # Suffix and stem are checked separately so no repeated class competes with a literal suffix.
    stem,dot,suffix=name.rpartition('.')
    return bool(dot) and suffix in ('gpg','asc') and re.fullmatch(r'[A-Za-z0-9_-]+',stem) is not None
@app.put('/api/hosts/{host_id}/keys')
def key_upload(host_id:str,body:KeyInput,user=Depends(admin_user)):
    if not key_filename(body.name): raise HTTPException(400,'Use a .gpg or .asc filename')
    try: base64.b64decode(body.data,validate=True)
    except ValueError: raise HTTPException(400,'Invalid base64 key data')
    with Session() as s:
        host_or_404(s,host_id); return {'job_id':worker.enqueue(s,host_id,'key',body.model_dump())}
# A low-risk or approved finding belongs in Investigation history. Incomplete
# triage and findings that still need a human decision stay in the open queue.
TRIAGE_QUEUE_VERDICTS={
    'pending':('pending',),
    'failed':('error',),
    'review':('high','medium','unknown'),
}
TRIAGE_QUEUE_VERDICTS['open']=tuple(v for values in TRIAGE_QUEUE_VERDICTS.values() for v in values)

@app.get('/api/investigations')
def investigations(host_id:str='',offset:DatabaseInteger=0,limit:int=500,cached:bool=False,id:str='',queue:str='',user=Depends(viewer_user)):
    if offset<0 or not 1<=limit<=500:raise HTTPException(400,'Invalid investigation pagination')
    if queue and (queue not in TRIAGE_QUEUE_VERDICTS or cached or id):
        raise HTTPException(400,'Invalid triage queue filter')
    # id= narrows the same list to one exact finding (notification deep links, #1979).
    # It is always combined with host_id so a link can never cross server scope.
    if id and (not host_id or len(id)>64):raise HTTPException(400,'Invalid investigation identifier')
    with Session() as s:
        stmt=select(Behavior).order_by(Behavior.approved,Behavior.last_seen.desc(),Behavior.id)
        if id:stmt=stmt.where(Behavior.id==id)
        if host_id:
            host_or_404(s,host_id);require_host_read(s,host_id,user)
            stmt=stmt.where(Behavior.host_id==host_id)
        elif not queue:stmt=stmt.where(Behavior.host_id.not_in(host_lifecycle.inactive_ids()))
        if queue:
            stmt=stmt.where(Behavior.host_id.in_(host_lifecycle.active_ids()),
                           Behavior.approved.is_(False),Behavior.verdict.in_(TRIAGE_QUEUE_VERDICTS[queue]))
        from . import ai_retry,ai_policy,ai_claims,ai_assessments
        # cached=true lists only rows whose current state is an exact known-good reuse:
        # the same rows that carry the list badge. Pagination counts filtered rows.
        if cached:rows=ai_assessments.reused_page(s,stmt.where(Behavior.verdict.in_(ai_assessments.COMPLETE)),Behavior.id,offset,limit)
        else:rows=list(s.scalars(stmt.offset(offset).limit(limit)))
        signature=ai_retry.configuration(s);paused=set(s.scalars(ai_policy.paused_ids()))
        retries={r.subject:r for r in s.scalars(select(ai_retry.TriageRetry).where(ai_retry.TriageRetry.subject.in_([x.id for x in rows])))}
        claimed=set(s.scalars(select(ai_claims.Claim.subject).where(ai_claims.Claim.subject.in_([x.id for x in rows]),ai_claims.Claim.expires>time.time())))
        reused={} if queue else ai_assessments.current_reuse(s,rows,include_source=user.get('role')=='admin')
        result=[];now=time.time()
        for row in rows:
            retry=None
            if not row.approved and row.verdict in ('error','pending'):
                retry=ai_retry.summary(retries.get(row.id),signature,now,row.attempted)
                if row.id in claimed:retry={**retry,'state':'running','next_at':0,'reason':'A worker owns this investigation. Its result must still pass ownership and evidence checks.'}
                if row.host_id in paused:retry={**retry,'state':'paused','next_at':0,'reason':'AI integration is paused for this server. Historical results remain available.'}
            if queue:
                executable=row.evidence.get('executable') if isinstance(row.evidence,dict) else None
                result.append({'id':row.id,'host_id':row.host_id,
                    'executable':executable if isinstance(executable,str) else '',
                    'verdict':row.verdict,'last_seen':row.last_seen,
                    'retry_state':retry['state'] if retry else None,
                    'next_at':retry['next_at'] if retry else 0})
            else:
                result.append(object_dict(row)|{'retry':retry,'revision':ai_assessments.revision(row),'known_good_reuse':reused.get(row.id)})
        return result
@app.get('/api/investigations/retriage-candidates')
def retriage_candidates(host_id:str='',cached:bool=False,user=Depends(admin_user)):
    """List the completed investigations in this view that bulk Re-triage would accept now.

    Read-only and bounded by the bulk Re-triage limit. Each item carries its exact
    current revision, so submission stays revision-bound and all-or-nothing.
    """
    from . import ai_assessments
    limit=RETRIAGE_BULK_LIMIT
    with Session() as s:
        stmt=select(Behavior).order_by(Behavior.approved,Behavior.last_seen.desc(),Behavior.id)
        if host_id:
            host_or_404(s,host_id);require_host_read(s,host_id,user)
            stmt=stmt.where(Behavior.host_id==host_id)
        stmt=stmt.where(Behavior.host_id.in_(host_lifecycle.active_ids()))
        rows,more=ai_assessments.retriage_candidates(s,stmt,Behavior.id,limit,cached)
        return {'limit':limit,'more':more,'items':[{'id':row.id,'host_id':row.host_id,'expected_revision':ai_assessments.revision(row),
            'approved':bool(row.approved),'executable':row.evidence.get('executable') if isinstance(row.evidence,dict) and isinstance(row.evidence.get('executable'),str) else row.id}
            for row in rows]}
class ApproveInput(BaseModel):
    approved:bool
    expected_revision:str=Field(pattern=r'^[a-f0-9]{64}$')
@app.put('/api/investigations/{behavior_id}')
def approve(behavior_id:str,body:ApproveInput,user=Depends(admin_user)):
    with Session() as s:
        row=s.get(Behavior,behavior_id)
        if not row: raise HTTPException(404,'Behavior not found')
        with host_lifecycle.activity([row.host_id],'queue'):
            from . import ai_assessments
            # Re-read under the host queue gate so a triage result or approval that landed
            # after the administrator opened the dialog cannot be silently approved.
            s.rollback();row=s.get(Behavior,behavior_id)
            if not row:raise HTTPException(404,'Behavior not found')
            if ai_assessments.revision(row)!=body.expected_revision:raise HTTPException(409,'The assessment changed since you opened it; review the current result and try again')
            from . import triage_notifications
            row.approved=body.approved; triage_notifications.publish_approval(s,row); audit(s,'approve behavior' if body.approved else 'revoke behavior',behavior_id); s.commit(); return {'ok':True}

def _admin_triage_lock(lock):
    """Wait briefly for a worker's short ai-triage section instead of refusing at once."""
    from . import ai_claims
    return lock.acquire(wait=ai_claims.ADMIN_LOCK_WAIT)


class RetriageInput(BaseModel):
    expected_revision:str=Field(pattern=r'^[a-f0-9]{64}$')
    reason:str=Field(min_length=10,max_length=4000)
    withdraw_approval:bool=False


class RetriageItem(BaseModel):
    id:str=Field(min_length=1,max_length=64)
    expected_revision:str=Field(pattern=r'^[a-f0-9]{64}$')


RETRIAGE_BULK_LIMIT=50


class BulkRetriageInput(BaseModel):
    items:list[RetriageItem]=Field(min_length=1,max_length=RETRIAGE_BULK_LIMIT)
    reason:str=Field(min_length=10,max_length=4000)
    withdraw_approval:bool=False


def _retriage_refused(problems):
    shown='; '.join(f'{label}: {problem}' for label,problem in problems[:5])
    more=f'; and {len(problems)-5} more' if len(problems)>5 else ''
    return HTTPException(409,f'Nothing was queued. {len(problems)} selected investigation(s) cannot be re-triaged — {shown}{more}. Refresh the list and select again.')

class RevokeKnownGoodInput(BaseModel):
    expected_version:int=Field(ge=1,le=1_000_000,strict=True)
    reason:str=Field(min_length=10,max_length=1000)


class ReviewKnownGoodInput(BaseModel):
    expected_version:int=Field(ge=1,le=1_000_000,strict=True)
    expected_revoked_at:float=Field(gt=0)
    note:str=Field(min_length=10,max_length=1000)


@app.post('/api/investigations/{behavior_id}/retriage')
def retriage_investigation(behavior_id:str,body:RetriageInput,user=Depends(admin_user)):
    from . import ai_assessments,ai_claims
    reason=body.reason.strip()
    if len(reason)<10:raise HTTPException(400,'Provide a meaningful re-triage reason')
    lock=worker.Lock('ai-triage')
    if not _admin_triage_lock(lock):raise HTTPException(409,'An investigation is running. Reopen Re-triage when it finishes.')
    try:
        with Session() as s:
            claim=s.get(ai_claims.Claim,behavior_id)
            if claim and claim.expires>time.time():raise HTTPException(409,'This investigation is running. Reopen Re-triage when it finishes.')
            row=s.get(Behavior,behavior_id)
            if not row:raise HTTPException(404,'Investigation not found')
            if not host_lifecycle.active(s.get(Host,row.host_id)):raise HTTPException(409,'Server management is unavailable; retained assessments are read-only')
            host_id=row.host_id
            with host_lifecycle.activity([host_id],'queue'):
                # Approval mutations use this host lock. Drop the pre-lock read
                # transaction so MySQL repeatable-read cannot hide a new approval.
                s.rollback();row=s.get(Behavior,behavior_id)
                if not row or row.host_id!=host_id:raise HTTPException(409,'Investigation identity changed; reopen Re-triage')
                try:refresh=ai_assessments.queue(s,row,body.expected_revision,reason,user['username'],body.withdraw_approval)
                except ValueError as error:raise HTTPException(409,str(error)) from None
                s.commit()
    finally:lock.release()
    # Read after commit: this report never refuses or rolls back the queued request (#2785).
    start=retriage_start.read([host_id])
    return {'ok':True,'request_id':refresh.id,'ai_start':start,
        'detail':'Fresh triage queued. Prior assessment retained; AI pause, model settings and admission limits still apply.'+retriage_start.explain(start)}


@app.post('/api/investigations/retriage')
def retriage_investigations(body:BulkRetriageInput,user=Depends(admin_user)):
    """Queue fresh triage for several completed investigations, all or nothing."""
    from . import ai_assessments,ai_claims
    reason=body.reason.strip()
    if len(reason)<10:raise HTTPException(400,'Provide a meaningful re-triage reason')
    ids=[item.id for item in body.items]
    if len(set(ids))!=len(ids):raise HTTPException(400,'Each investigation can be selected only once')
    expected={item.id:item.expected_revision for item in body.items}
    lock=worker.Lock('ai-triage')
    if not _admin_triage_lock(lock):raise HTTPException(409,'An investigation is running. Select again when it finishes.')
    try:
        with Session() as s:
            rows={row.id:row for row in s.scalars(select(Behavior).where(Behavior.id.in_(ids)))}
            missing=[id for id in ids if id not in rows]
            if missing:raise HTTPException(404,f'{len(missing)} selected investigation(s) were not found. Refresh the list and select again.')
            host_ids={id:rows[id].host_id for id in ids}
            hosts={host.id:host for host in s.scalars(select(Host).where(Host.id.in_(set(host_ids.values()))))}
            problems=[]
            for id in ids:
                claim=s.get(ai_claims.Claim,id)
                label=rows[id].evidence.get('executable') or id
                if claim and claim.expires>time.time():problems.append((label,'investigation is running'))
                elif not host_lifecycle.active(hosts.get(host_ids[id])):problems.append((label,'server management is unavailable'))
            if problems:raise _retriage_refused(problems)
            with host_lifecycle.activity(list(host_ids.values()),'queue'):
                # Approval mutations use these host locks. Drop the pre-lock
                # read transaction so MySQL repeatable-read cannot hide them.
                s.rollback()
                rows={row.id:row for row in s.scalars(select(Behavior).where(Behavior.id.in_(ids)))}
                for id in ids:
                    row=rows.get(id)
                    if not row or row.host_id!=host_ids[id]:problems.append((id,'investigation identity changed'))
                    else:
                        problem=ai_assessments.refusal(s,row,expected[id],body.withdraw_approval)
                        if problem:problems.append((row.evidence.get('executable') or id,problem))
                if problems:raise _retriage_refused(problems)
                requests=[ai_assessments.queue(s,rows[id],expected[id],reason,user['username'],body.withdraw_approval) for id in ids]
                audit(s,'request bulk AI re-triage',f"{user['username']} {len(requests)} investigation(s) "+' '.join(request.id for request in requests))
                s.commit()
    finally:lock.release()
    start=retriage_start.read(host_ids.values())
    return {'ok':True,'queued':len(requests),'request_ids':[request.id for request in requests],'ai_start':start,
        'detail':f'Fresh triage queued for {len(requests)} investigation(s). Prior assessments retained; AI pause, model settings and admission limits still apply.'+retriage_start.explain(start)}

@app.get('/api/ai/known-good/summary')
def known_good_summary(user=Depends(admin_user)):
    from . import known_good
    with Session() as s:
        return known_good.summary(s)


@app.get('/api/ai/known-good/lookups')
def known_good_lookups_summary(user=Depends(admin_user)):
    from . import known_good_lookups
    with Session() as s:
        return known_good_lookups.summary(s)


@app.get('/api/ai/known-good/candidates')
def known_good_candidates(state:str='active',offset:DatabaseInteger=0,limit:int=20,user=Depends(admin_user)):
    from . import known_good_candidates as candidates
    if state not in candidates.STATES:
        raise HTTPException(400,'Invalid known-good candidate state')
    if offset<0 or not 1<=limit<=candidates.PAGE_LIMIT:
        raise HTTPException(400,'Invalid known-good candidate pagination')
    with Session() as s:
        return candidates.page(s,state,offset,limit)


@app.post('/api/ai/known-good/{fingerprint}/revoke')
def revoke_known_good(fingerprint:str,body:RevokeKnownGoodInput,user=Depends(admin_user)):
    from . import known_good
    if not re.fullmatch(r'[a-f0-9]{64}',fingerprint):
        raise HTTPException(400,'Invalid known-good fingerprint')
    reason=body.reason.strip()
    if len(reason)<10:raise HTTPException(400,'Provide a meaningful revocation reason')
    lock=worker.Lock('ai-triage')
    if not _admin_triage_lock(lock):
        raise HTTPException(409,'An investigation is updating known-good state. Reopen the assessment when it finishes.')
    try:
        with Session() as s:
            try:result=known_good.revoke(s,fingerprint,body.expected_version,user['username'],reason)
            except LookupError as error:raise HTTPException(404,str(error)) from None
            except ValueError as error:raise HTTPException(409,str(error)) from None
            from . import known_good_notifications
            known_good_notifications.publish_revocation(s,result,user['username'])
            s.commit()
            return {**result,'detail':f'Candidate revoked across the fleet. {result["linked_assessments"]} linked assessment(s) require review.'}
    finally:lock.release()


@app.post('/api/ai/known-good/{fingerprint}/review')
def review_known_good(fingerprint:str,body:ReviewKnownGoodInput,user=Depends(admin_user)):
    """Record review of a revoked candidate's linked assessments; changes no trust or response state."""
    from . import known_good_review
    if not re.fullmatch(r'[a-f0-9]{64}',fingerprint):
        raise HTTPException(400,'Invalid known-good fingerprint')
    note=body.note.strip()
    if len(note)<10:raise HTTPException(400,'Provide a meaningful review note')
    lock=worker.Lock('ai-triage')
    if not _admin_triage_lock(lock):
        raise HTTPException(409,'An investigation is updating known-good state. Reopen the assessment when it finishes.')
    try:
        with Session() as s:
            try:result=known_good_review.record(s,fingerprint,body.expected_version,body.expected_revoked_at,user['username'],note)
            except LookupError as error:raise HTTPException(404,str(error)) from None
            except ValueError as error:raise HTTPException(409,str(error)) from None
            s.commit()
            return {**result,'detail':f'Review recorded for {result["linked_assessments"]} linked assessment(s). The candidate stays revoked.'}
    finally:lock.release()


@app.get('/api/investigations/{behavior_id}/history')
def investigation_history(behavior_id:str,host_id:str='',offset:DatabaseInteger=0,limit:int=20,user=Depends(admin_user)):
    from . import ai_assessments
    if offset<0 or not 1<=limit<=50:raise HTTPException(400,'Invalid assessment pagination')
    with Session() as s:
        row=s.get(Behavior,behavior_id)
        if host_id:host_or_404(s,host_id)
        if not row or (host_id and row.host_id!=host_id):raise HTTPException(404,'Investigation not found in this scope')
        rows=list(s.scalars(ai_assessments.subject_history_query(row.id,row.host_id).offset(offset).limit(limit+1)))
        return {'current':{'id':row.id,'host_id':row.host_id,'executable':row.evidence.get('executable',''),'verdict':row.verdict,'analysis':row.analysis,'approved':row.approved,'revision':ai_assessments.revision(row),'can_retriage':host_lifecycle.active(s.get(Host,row.host_id)) and row.verdict in ai_assessments.COMPLETE and not s.get(ai_assessments.Refresh,row.id),
            'refresh':ai_assessments.refresh_info(s.get(ai_assessments.Refresh,row.id))},
            'items':[{'id':r.id,'source':r.source,'created':r.created,'risk':r.result.get('risk','unknown'),'model':r.model,'run_id':r.run_id} for r in rows[:limit]],'more':len(rows)>limit}


@app.get('/api/investigations/{behavior_id}/history/{assessment_id}')
def investigation_assessment(behavior_id:str,assessment_id:str,host_id:str='',user=Depends(admin_user)):
    from . import ai_assessments, known_good
    with Session() as s:
        behavior=s.get(Behavior,behavior_id);row=s.get(ai_assessments.Assessment,assessment_id)
        if host_id:host_or_404(s,host_id)
        if not behavior or not row or row.subject!=behavior.id or row.host_id!=behavior.host_id or (host_id and row.host_id!=host_id):raise HTTPException(404,'Assessment not found in this scope')
        result=object_dict(row);result['known_good']=known_good.assessment(row,s)
        return result
@app.get('/api/ai/known-good/{fingerprint}/observations')
def known_good_observations(fingerprint:str,offset:DatabaseInteger=0,limit:int=20,user=Depends(admin_user)):
    from . import known_good_links
    if not re.fullmatch(r'[a-f0-9]{64}',fingerprint):
        raise HTTPException(400,'Invalid known-good fingerprint')
    if offset<0 or not 1<=limit<=known_good_links.PAGE_LIMIT:
        raise HTTPException(400,'Invalid linked-assessment pagination')
    with Session() as s:
        try:return known_good_links.page(s,fingerprint,offset,limit)
        except LookupError as error:raise HTTPException(404,str(error)) from None


@app.get('/api/operations/workers')
def registered_workers(offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .worker_registry import page
    from .worker_ai_start import annotate
    return annotate(page(offset))

@app.get('/api/operations/controllers')
def registered_controllers(offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .controller_registry import page
    try:return page(offset)
    except ValueError as error:raise HTTPException(400,str(error))

@app.get('/api/operations/agents')
def endpoint_agent_health(offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .agent_fleet_health import page
    try:return page(offset)
    except ValueError as error:raise HTTPException(400,str(error))

@app.get('/api/operations/deployment-health')
def deployment_health_summary(user=Depends(admin_user)):
    from .deployment_health import summary
    return summary()

class WorkerControlInput(BaseModel):
    worker_id:str=Field(pattern=r'^[A-Za-z0-9_.:-]{1,48}$')
    boot_id:str=Field(pattern=r'^[0-9a-f]{32}$')
    revision:int=Field(ge=0,le=1_000_000_000,strict=True)
    action:str=Field(pattern=r'^(drain|resume)$')
    reason:str=Field(min_length=10,max_length=1000)

class WorkerRemovalInput(BaseModel):
    worker_id:str=Field(pattern=r'^[A-Za-z0-9_.:-]{1,48}$')
    boot_id:str=Field(pattern=r'^([0-9a-f]{32})?$')

@app.post('/api/operations/workers/remove')
def remove_worker_registration(body:WorkerRemovalInput,user=Depends(admin_user)):
    from .worker_registry import remove_registration
    return remove_registration(body.worker_id,body.boot_id,user['username'])

@app.post('/api/operations/workers/control')
def control_worker(body:WorkerControlInput,user=Depends(admin_user)):
    from .worker_registry import request_control
    return request_control(body.worker_id,body.boot_id,body.revision,body.action,body.reason,user['username'])

@app.get('/api/jobs')
def jobs(host_id:str='',offset:DatabaseInteger=0,limit:int=100,user=Depends(viewer_user)):
    if offset<0 or not 1<=limit<=100:raise HTTPException(400,'Invalid operation pagination')
    with Session() as s:
        query=readable_host_records(select(Job),Job.host_id,user)
        if host_id:
            host_or_404(s,host_id);require_host_read(s,host_id,user)
            query=query.where(Job.host_id==host_id)
        # MySQL can choose a competing access path and sort retained history despite LIMIT.
        history_index='ix_jobs_host_history' if host_id else 'ix_jobs_history'
        query=query.with_hint(Job,f'FORCE INDEX FOR ORDER BY ({history_index})',dialect_name='mysql')
        return [public_job(x) for x in s.scalars(query.order_by(Job.created.desc(),Job.id).offset(offset).limit(limit))]
@app.get('/api/audit')
def audit_log(offset:DatabaseInteger=0,limit:int=200,user=Depends(admin_user)):
    if offset<0 or not 1<=limit<=200:raise HTTPException(400,'Invalid audit pagination')
    with Session() as s:return [object_dict(x) for x in s.scalars(select(Audit).order_by(Audit.created.desc(),Audit.id.desc()).offset(offset).limit(limit))]

@app.get('/api/audit/entries/{entry_id}')
def audit_detail(entry_id:DatabaseInteger,user=Depends(admin_user)):
    with Session() as s:
        row=s.get(Audit,entry_id)
        if not row:raise HTTPException(404,'Audit entry not found')
        return object_dict(row)
@app.get('/api/settings')
def settings(user=Depends(admin_user)):
    from . import ai_budget,ai_provider_backoff,scoring_block_notifications
    with Session() as s:
        cfg=configured_settings(s)
        spool_warning,spool_critical=agent_spool_health.thresholds(cfg)
        return cfg|{'spool_warning_percent':spool_warning,'spool_critical_percent':spool_critical,
            'ai_controls_revision':ai_controls_revision(cfg),'api_key_configured':s.get(Setting,'openai_key') is not None,'api_key_revision':ai_key_revision(s.get(Setting,'openai_key')),'tls':tls.public_state(),
            'ai_budget':ai_budget.status(s, settings=cfg),'ai_provider_backoff':ai_provider_backoff.status(s),
            'ai_scoring_blocked':scoring_block_notifications.blocked_count(s,cfg)[0],
            'telemetry_lost_minutes':operations.telemetry_lost_minutes(cfg),
            'resource_attention_percent':resource_attention_notifications.trigger_percent(cfg),
            'integrity_sweep_stalled_minutes':integrity_sweep_notifications.stalled_minutes(cfg)}

@app.get('/api/settings/ai-connections')
def ai_connection_inventory(user=Depends(admin_user)):
    from . import ai_pricing
    with Session() as session:
        credential_saved = session.scalar(select(Setting.key).where(Setting.key == 'openai_key')) is not None
        active = ai_connections.active_routes(session)
        cfg = config(session)
        return ai_connections.inventory(cfg, credential_saved, active) | {
            'ai_integration_paused': cfg['ai_integration_paused'],
            'server_ai_enabled': bool(cfg['ai_enabled']),
            'staged_feature_routes': ai_connections.staged_routes(session),
            'active_feature_routes': active,
            'model_choices': sorted(set(ai_pricing.active_catalog(session=session)['rates']) | set(ai_pricing.ALIASES)),
            'live_routing_features': list(ai_connections.RUNTIME_ROUTED_FEATURES)}


class FeatureSwitchInput(BaseModel):
    model_config = {'extra': 'forbid'}
    expected_revision: int = Field(ge=0, strict=True)
    feature: str
    enabled: bool = Field(strict=True)


@app.put('/api/settings/ai-connections/feature')
def set_ai_feature(body: FeatureSwitchInput, user=Depends(admin_user)):
    if body.feature not in ai_connections.HOST_FEATURES:
        raise HTTPException(400, 'Choose a host AI use case.')
    with worker.Lock('settings-config'), Session() as session:
        active = ai_connections.active_routes(session)
        if body.expected_revision != active['revision']:
            raise HTTPException(409, 'Live AI settings changed. Reload the page before editing.')
        disabled = set(active.get('disabled', []))
        if body.enabled == (body.feature in disabled):
            if body.enabled:
                disabled.remove(body.feature)
            else:
                disabled.add(body.feature)
            active = {**active, 'revision': active['revision'] + 1, 'disabled': sorted(disabled)}
            session.merge(Setting(key=ai_connections.ACTIVE_ROUTES_KEY, value=active))
            action = 'enabled' if body.enabled else 'disabled'
            audit(session, 'change AI use case', f'{user["username"]} {action} {body.feature}')
            session.commit()
        features = ai_connections.inventory(config(session), False, active)['features']
        return {'active_feature_routes': active, 'effective': {f['id']: f['enabled_by_settings'] for f in features}}


class StagedAIModelsInput(BaseModel):
    model_config = {'extra': 'forbid'}
    expected_revision: int = Field(ge=0, strict=True)
    overrides: dict[str, str] = Field(max_length=len(ai_connections.HOST_FEATURES))


@app.put('/api/settings/ai-connections')
def stage_ai_feature_models(body: StagedAIModelsInput, user=Depends(admin_user)):
    with worker.Lock('settings-config'), Session() as session:
        previous = ai_connections.staged_routes(session)
        if body.expected_revision != previous['revision']:
            raise HTTPException(409, 'The staged model overrides changed. Reload the AI connection inventory before editing.')
        try:
            overrides = ai_connections.validated_overrides(body.overrides)
        except ValueError as error:
            raise HTTPException(400, str(error)) from error
        if overrides == previous['overrides']:
            return {'staged_feature_routes': previous}

        proposed = {'revision': previous['revision'] + 1, 'overrides': overrides}
        session.merge(Setting(key=ai_connections.STAGED_ROUTES_KEY, value=proposed))
        before = previous['overrides']
        changes = [f'{feature} ({before.get(feature, "inherit")} → {overrides.get(feature, "inherit")})'
                   for feature in sorted(before.keys() | overrides.keys()) if before.get(feature) != overrides.get(feature)]
        audit(session, 'stage AI feature models',
              user['username'] + ' staged model overrides for ' + ', '.join(changes)
              + f' at revision {proposed["revision"]}. Live routing is unchanged.')
        session.commit()
        return {'staged_feature_routes': proposed}

class ActiveAIModelsInput(BaseModel):
    model_config = {'extra': 'forbid'}
    expected_revision: int = Field(ge=0, strict=True)
    staged_revision: int = Field(ge=0, strict=True)
    features: list[str] = Field(max_length=len(ai_connections.RUNTIME_ROUTED_FEATURES))


@app.put('/api/settings/ai-connections/active')
def activate_ai_feature_models(body: ActiveAIModelsInput, user=Depends(admin_user)):
    with worker.Lock('settings-config'), Session() as session:
        previous = ai_connections.active_routes(session)
        if body.expected_revision != previous['revision']:
            raise HTTPException(409, 'The live model routes changed. Reload the AI connection inventory before activating.')
        staged = ai_connections.staged_routes(session)
        if body.staged_revision != staged['revision']:
            raise HTTPException(409, 'The staged model overrides changed. Review them before activating.')
        try:
            overrides = ai_connections.activated_overrides(staged, body.features)
        except ValueError as error:
            raise HTTPException(400, str(error)) from error
        if overrides == previous['overrides']:
            return {'active_feature_routes': previous}
        proposed = {**previous, 'revision': previous['revision'] + 1, 'overrides': overrides}
        session.merge(Setting(key=ai_connections.ACTIVE_ROUTES_KEY, value=proposed))
        before = previous['overrides']
        changes = [f'{feature} ({before.get(feature, "inherit")} → {overrides.get(feature, "inherit")})'
                   for feature in sorted(before.keys() | overrides.keys()) if before.get(feature) != overrides.get(feature)]
        audit(session, 'activate AI feature models',
              user['username'] + ' set live model routes for ' + ', '.join(changes)
              + f' at revision {proposed["revision"]} from staged revision {staged["revision"]}.')
        session.commit()
        return {'active_feature_routes': proposed}

@app.get('/api/settings/ai-spend-history')
def ai_spend_history(days:int=30,timezone:str|None=None,user=Depends(admin_user)):
    from . import ai_budget
    if not 1<=days<=90:raise HTTPException(400,'AI spend history must cover 1 to 90 days')
    if timezone is not None and not ai_budget.valid_timezone(timezone):
        raise HTTPException(400,'Select a valid IANA budget timezone.')
    with Session() as s:return ai_budget.history(s,days,timezone_name=timezone)

@app.get('/api/settings/ai-spend-history.csv')
def ai_spend_history_csv(days:int=30,timezone:str|None=None,user=Depends(admin_user)):
    from . import ai_budget
    if not 1<=days<=90:raise HTTPException(400,'AI spend history must cover 1 to 90 days')
    if timezone is not None and not ai_budget.valid_timezone(timezone):
        raise HTTPException(400,'Select a valid IANA budget timezone.')
    with Session() as s:result=ai_budget.history(s,days,timezone_name=timezone)
    return PlainTextResponse(ai_budget.history_csv(result),media_type='text/csv; charset=utf-8',headers={
        'Content-Disposition':f'attachment; filename="mrpatchy-ai-spend-{days}d.csv"',
        'Cache-Control':'no-store','X-MrPatchy-Spend-History-Truncated':'true' if result['truncated'] else 'false',
        'X-MrPatchy-Spend-History-Max-Windows':str(result['max_windows'])})

@app.get('/api/settings/ai-spend-by-purpose')
def ai_spend_by_purpose(user=Depends(admin_user)):
    from . import ai_budget
    with Session() as s:return ai_budget.by_purpose(s)

@app.get('/api/settings/ai-spend-by-purpose.csv')
def ai_spend_by_purpose_csv(user=Depends(admin_user)):
    from . import ai_budget
    with Session() as s:result=ai_budget.by_purpose(s)
    return PlainTextResponse(ai_budget.by_purpose_csv(result),media_type='text/csv; charset=utf-8',headers={
        'Content-Disposition':'attachment; filename="mrpatchy-ai-spend-by-activity.csv"',
        'Cache-Control':'no-store','X-MrPatchy-Spend-Cap-Enabled':'true' if result['enabled'] else 'false'})

@app.get('/api/settings/ai-control-status')
def ai_control_status(user=Depends(admin_user)):
    from . import ai_control_status
    with Session() as s:return ai_control_status.snapshot(s)

class ConfigInput(BaseModel):
    repo_minutes:int=Field(ge=5,le=10080)
    deadlines:dict[str,int]
    ai_enabled:bool=False
    ai_model:str=Field(default='',max_length=100)
    ai_hourly_limit:int=Field(default=20,ge=1,le=1000)
    ai_updates_enabled:bool=True
    ai_update_hourly_limit:int=Field(default=20,ge=1,le=1000)
    ai_control_mode:str=Field(default='rate',pattern='^(rate|daily_cap|rate_and_daily|unthrottled)$')
    ai_rate_per_hour:int=Field(default=20,ge=1,le=1000)
    ai_daily_cap_usd:float=Field(default=10.0,gt=0,le=1_000_000,validate_default=True)
    ai_budget_timezone:str=Field(default='UTC',min_length=1,max_length=64)
    # Notification-only advance warning for the daily cap; 0 turns it off (#810).
    ai_daily_cap_warning_percent:int=Field(default=80,ge=0,le=99,strict=True)
    history_days:int=Field(default=30,ge=1,le=3650)
    os_lifecycle_warning_days:int=Field(default=90,ge=0,le=730)
    api_key:str=Field(default='',max_length=1000)
    expected_ai_controls_revision:str|None=Field(default=None,pattern=r'^[0-9a-f]{64}$')
    confirm_ai_expansion:str|None=Field(default=None,pattern=r'^[0-9a-f]{64}$')
@app.put('/api/settings')
def settings_save(body:ConfigInput,user=Depends(admin_user)):
    from . import ai_budget
    if set(body.deadlines)!={'critical','high','normal','low'} or any(v<1 or v>8760 for v in body.deadlines.values()): raise HTTPException(400,'Provide four priority deadlines, 1–8760 hours')
    supplied=set(body.model_fields_set)  # capture before normalizing: assignment would mark omitted fields as sent
    body.ai_model=body.ai_model.strip();body.api_key=body.api_key.strip()
    if body.ai_model and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}',body.ai_model):raise HTTPException(400,'Enter an API model ID without whitespace, not a ChatGPT display label')
    if body.api_key and not re.fullmatch(r'[!-~]+',body.api_key):raise HTTPException(400,'The API key contains whitespace or unsupported characters')
    if not ai_budget.valid_timezone(body.ai_budget_timezone):raise HTTPException(400,'Enter a valid IANA timezone for the daily AI budget reset')
    # Merge only the fields the client sent: omitted history, AI admission or limits must keep their stored values.
    sent=body.model_dump(exclude={'api_key','expected_ai_controls_revision','confirm_ai_expansion'},include=supplied)
    with worker.Lock('settings-config'):
        with Session() as s:
            previous=configured_settings(s);check_ai_controls_revision(previous,body.expected_ai_controls_revision);merged=previous|sent
            check_ai_expansion_confirmed(previous,merged,body.confirm_ai_expansion)
            if merged['ai_enabled'] and (not merged['ai_model'] or not (body.api_key or s.get(Setting,'openai_key'))): raise HTTPException(400,'AI requires a model and an API key')
            raw=s.get(Setting,'config');s.merge(Setting(key='config',value=(dict(raw.value) if raw else {})|sent))
            if body.api_key: s.merge(Setting(key='openai_key',value={'encrypted':seal(body.api_key)}))
            detail='Patch policy, cadence or AI configuration changed ('+(', '.join(sorted(k for k in sent if previous.get(k)!=sent[k])) or 'no stored values changed')+')'
            from . import ai_control_preview;detail+=ai_control_preview.audit_suffix(previous,merged)
            if previous['ai_control_mode']!=merged['ai_control_mode']:detail+='; AI admission changed from '+previous['ai_control_mode']+' to '+merged['ai_control_mode']
            if previous['ai_daily_cap_usd']!=merged['ai_daily_cap_usd']:detail+='; daily AI cap changed from $'+str(previous['ai_daily_cap_usd'])+' to $'+str(merged['ai_daily_cap_usd'])
            if previous['ai_budget_timezone']!=merged['ai_budget_timezone']:detail+='; daily AI reset timezone changed from '+previous['ai_budget_timezone']+' to '+merged['ai_budget_timezone']
            if previous['ai_daily_cap_warning_percent']!=merged['ai_daily_cap_warning_percent']:detail+='; daily AI cap warning changed from '+_warning_text(previous['ai_daily_cap_warning_percent'])+' to '+_warning_text(merged['ai_daily_cap_warning_percent'])
            audit(s,'update settings',detail); s.commit(); return {'ok':True,'ai_controls_revision':ai_controls_revision(merged)}

def _warning_text(percent):
    return 'off' if not percent else str(percent)+'%'

AI_CONTROL_FIELDS=('ai_control_mode','ai_rate_per_hour','ai_daily_cap_usd','ai_budget_timezone',
    'ai_hourly_limit','ai_update_hourly_limit','ai_updates_enabled')

def ai_controls_revision(cfg):
    # Opaque optimistic-concurrency token for the stored AI admission, pacing and spend controls.
    values={key:cfg[key] for key in AI_CONTROL_FIELDS}
    return hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def check_ai_controls_revision(cfg,expected):
    if expected is not None and expected!=ai_controls_revision(cfg):
        raise HTTPException(409,'AI admission or spend controls changed since you loaded Settings. Reload, review the current values and save again.')

def check_ai_expansion_confirmed(previous,proposed,confirmation):
    # No silent spend expansion (#881): an expanding save must carry the confirmation the preview returned
    # for exactly these expansions against the controls stored now. Refusals write nothing.
    from . import ai_control_preview
    expansions=ai_control_preview.compare(previous,proposed)['expansions']
    expected=ai_control_preview.expansion_confirmation(ai_controls_revision(previous),expansions)
    if expected is not None and confirmation!=expected:
        raise HTTPException(409,'These AI settings expand admission or spend and were not confirmed: '+' '.join(expansions)+
            ' Nothing was saved. Preview the change and resend the save with confirm_ai_expansion set to the expansion_confirmation the preview returns.')

def ai_key_revision(secret):
    # An opaque version of randomized ciphertext, not a fingerprint of the key.
    return hashlib.sha256(secret.value['encrypted'].encode()).hexdigest()[:32] if secret else ''

class AISettingsInput(BaseModel):
    resume_ai_revision:str|None=Field(default=None,max_length=36)
    model_config={'extra':'forbid'}
    ai_enabled:bool=False
    ai_model:str=Field(default='',max_length=100)
    ai_hourly_limit:int=Field(default=20,ge=1,le=1000)
    ai_updates_enabled:bool=True
    ai_update_hourly_limit:int=Field(default=20,ge=1,le=1000)
    ai_control_mode:str=Field(default='rate',pattern='^(rate|daily_cap|rate_and_daily|unthrottled)$')
    ai_rate_per_hour:int=Field(default=20,ge=1,le=1000)
    ai_daily_cap_usd:float=Field(default=10.0,gt=0,le=1_000_000,validate_default=True)
    ai_budget_timezone:str=Field(default='UTC',min_length=1,max_length=64)
    # Notification-only advance warning for the daily cap; 0 turns it off (#810).
    ai_daily_cap_warning_percent:int=Field(default=80,ge=0,le=99,strict=True)
    expected_ai_controls_revision:str|None=Field(default=None,pattern=r'^[0-9a-f]{64}$')
    confirm_ai_expansion:str|None=Field(default=None,pattern=r'^[0-9a-f]{64}$')

class AIKeyInput(BaseModel):
    model_config={'extra':'forbid'}
    api_key:str=Field(min_length=1,max_length=1000)


class AIPauseInput(BaseModel):
    model_config={'extra':'forbid'}
    paused:bool=Field(strict=True)
    expected_revision:str=Field(max_length=36)


@app.put('/api/settings/ai-pause')
def ai_pause(body:AIPauseInput,user=Depends(admin_user)):
    with worker.Lock('settings-config'), Session() as s:
        row=s.get(Setting,'config')
        current=configured_settings(s)
        revision=current.get('ai_pause_revision','')
        if revision != body.expected_revision:
            raise HTTPException(409,'The AI pause setting changed. Review its current state and try again.')
        if body.paused != current['ai_integration_paused']:
            revision=str(uuid.uuid4())
            stored=dict(row.value) if row else current
            s.merge(Setting(key='config',value=stored | {
                'ai_integration_paused':body.paused,'ai_pause_revision':revision,
            }))
            audit(s,'global AI paused' if body.paused else 'global AI resumed',user['username'])
            s.commit()
        return {'paused':body.paused,'revision':revision}

class PatchSettingsInput(BaseModel):
    model_config={'extra':'forbid'}
    repo_minutes:int=Field(ge=5,le=10080)
    deadlines:dict[str,int]
    # Optional so older clients that omit it keep the stored window.
    os_lifecycle_warning_days:int|None=Field(default=None,ge=0,le=730)
    # Optional for the same reason; whole minutes before the in-app telemetry-lost notice (#948).
    telemetry_lost_minutes:int|None=Field(default=None,ge=5,le=1440,strict=True)
    # Optional for the same reason; whole percentage of available disk, inodes or memory for the in-app notice (#1297).
    resource_attention_percent:int|None=Field(default=None,ge=1,le=50,strict=True)
    # Optional for the same reason; whole minutes before the in-app hash-sweep stall notice (#1265).
    integrity_sweep_stalled_minutes:int|None=Field(default=None,ge=10,le=1440,strict=True)
    spool_warning_percent:int|None=Field(default=None,ge=1,le=99,strict=True)
    spool_critical_percent:int|None=Field(default=None,ge=2,le=100,strict=True)

class HistorySettingsInput(BaseModel):
    model_config={'extra':'forbid'}
    history_days:int=Field(ge=1,le=3650)

def save_settings_section(values,section,expected_ai_controls_revision=None,confirm_ai_expansion=None,resume_ai_revision=None):
    with worker.Lock('settings-config'):
        with Session() as s:
            previous=configured_settings(s)
            if section=='ai':
                check_ai_controls_revision(previous,expected_ai_controls_revision)
                if resume_ai_revision is not None:
                    if values.get('ai_enabled') is not True or not previous['ai_integration_paused'] or previous.get('ai_pause_revision','')!=resume_ai_revision:
                        raise HTTPException(409,'AI pause state changed. Reload Usage limits before enabling AI.')
                # Omitted AI fields keep their stored values instead of silently reverting to defaults (#708).
                values=previous|values
                values={key:values[key] for key in AISettingsInput.model_fields if key not in ('expected_ai_controls_revision','confirm_ai_expansion','resume_ai_revision')}
                baseline=previous if resume_ai_revision is None else previous|{'ai_enabled':False}
                check_ai_expansion_confirmed(baseline,values,confirm_ai_expansion)
                if resume_ai_revision is not None:
                    values.update(ai_integration_paused=False,ai_pause_revision=str(uuid.uuid4()))
            if section=='ai' and values['ai_enabled'] and (not values['ai_model'] or not s.get(Setting,'openai_key')):
                raise HTTPException(400,'Save an API key and select a model before enabling AI. You can save a key independently above.')
            previous_spool=None
            if section=='patching' and {'spool_warning_percent','spool_critical_percent'}&values.keys():
                previous_spool=agent_spool_health.thresholds(previous)
                warning=values.get('spool_warning_percent',previous_spool[0])
                critical=values.get('spool_critical_percent',previous_spool[1])
                if not agent_spool_health.valid_thresholds(warning,critical):
                    raise HTTPException(400,'Spool warning percentage must be lower than the critical percentage.')
                values=values|{'spool_warning_percent':warning,'spool_critical_percent':critical}
            s.merge(Setting(key='config',value=previous|values))
            detail='Saved '+section+' configuration; no provider test was performed'
            if resume_ai_revision is not None:detail+='; resumed previously paused workspace AI'
            if previous_spool is not None and previous_spool!=(warning,critical):
                detail+=f'; spool warning and critical thresholds changed from {previous_spool[0]}%/{previous_spool[1]}% to {warning}%/{critical}%'
            from . import ai_control_preview;detail+=ai_control_preview.audit_suffix(previous,values) if section=='ai' else ''
            if section=='ai' and previous['ai_control_mode']!=values['ai_control_mode']:
                detail+='; AI admission changed from '+previous['ai_control_mode']+' to '+values['ai_control_mode']
            if section=='ai' and previous['ai_daily_cap_usd']!=values['ai_daily_cap_usd']:
                detail+='; daily AI cap changed from $'+str(previous['ai_daily_cap_usd'])+' to $'+str(values['ai_daily_cap_usd'])
            if section=='patching' and previous['os_lifecycle_warning_days']!=values.get('os_lifecycle_warning_days',previous['os_lifecycle_warning_days']):
                detail+='; OS lifecycle advance warning changed from '+str(previous['os_lifecycle_warning_days'])+' to '+str(values['os_lifecycle_warning_days'])+' days'
            if section=='patching' and 'telemetry_lost_minutes' in values:
                before=operations.telemetry_lost_minutes(previous)
                if before!=values['telemetry_lost_minutes']:
                    detail+='; telemetry-loss notification threshold changed from '+str(before)+' to '+str(values['telemetry_lost_minutes'])+' minutes'
            if section=='patching' and 'resource_attention_percent' in values:
                before=resource_attention_notifications.trigger_percent(previous)
                if before!=values['resource_attention_percent']:
                    detail+='; low-resource notification threshold changed from '+str(before)+'% to '+str(values['resource_attention_percent'])+'% available'
            if section=='patching' and 'integrity_sweep_stalled_minutes' in values:
                before=integrity_sweep_notifications.stalled_minutes(previous)
                if before!=values['integrity_sweep_stalled_minutes']:
                    detail+='; hash-sweep stall notification threshold changed from '+str(before)+' to '+str(values['integrity_sweep_stalled_minutes'])+' minutes'
            if section=='ai' and previous['ai_budget_timezone']!=values['ai_budget_timezone']:
                detail+='; daily AI reset timezone changed from '+previous['ai_budget_timezone']+' to '+values['ai_budget_timezone']
            if section=='ai' and previous['ai_daily_cap_warning_percent']!=values['ai_daily_cap_warning_percent']:
                detail+='; daily AI cap warning changed from '+_warning_text(previous['ai_daily_cap_warning_percent'])+' to '+_warning_text(values['ai_daily_cap_warning_percent'])
            audit(s,'update '+section+' settings',detail)
            s.commit()
            result={'ok':True,**values,'api_key_revision':ai_key_revision(s.get(Setting,'openai_key'))}
            if section=='ai':result['ai_controls_revision']=ai_controls_revision(previous|values)
            return result

@app.put('/api/settings/ai-key')
def ai_key_save(body:AIKeyInput,user=Depends(admin_user)):
    key=body.api_key.strip()
    if not re.fullmatch(r'[!-~]{1,1000}',key):raise HTTPException(400,'Enter an API key without whitespace or unsupported characters')
    with worker.Lock('settings-config'):
        with Session() as s:
            secret=Setting(key='openai_key',value={'encrypted':seal(key)})
            s.merge(secret)
            audit(s,'update AI API key',user['username']+' saved an API key; model unchanged; no provider test was performed')
            s.commit()
            return {'ok':True,'api_key_configured':True,'api_key_revision':ai_key_revision(secret)}

@app.put('/api/settings/ai')
def ai_settings_save(body:AISettingsInput,user=Depends(admin_user)):
    from . import ai_budget
    supplied=set(body.model_fields_set)-{'expected_ai_controls_revision','confirm_ai_expansion'}  # capture before normalizing marks ai_model as sent
    body.ai_model=body.ai_model.strip()
    if body.ai_model and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}',body.ai_model):
        raise HTTPException(400,'Enter an API model ID without whitespace, not a ChatGPT display label')
    if not ai_budget.valid_timezone(body.ai_budget_timezone):raise HTTPException(400,'Enter a valid IANA timezone for the daily AI budget reset')
    return save_settings_section(body.model_dump(include=supplied-{'resume_ai_revision'}),'ai',body.expected_ai_controls_revision,body.confirm_ai_expansion,body.resume_ai_revision)

@app.post('/api/settings/ai/preview')
def ai_settings_preview(body:AISettingsInput,user=Depends(admin_user)):
    # Read-only: compares the posted controls with stored values; no settings, audit or provider call.
    from . import ai_budget,ai_cap_blocks,ai_control_preview
    if not ai_budget.valid_timezone(body.ai_budget_timezone):raise HTTPException(400,'Enter a valid IANA timezone for the daily AI budget reset')
    proposed=body.model_dump(include=set(body.model_fields_set)&set(ai_control_preview.PREVIEW_FIELDS))
    with Session() as s:
        previous=configured_settings(s)
        if body.resume_ai_revision is not None and previous['ai_integration_paused']:
            previous=previous|{'ai_enabled':False}
        result=ai_control_preview.compare(previous,proposed);revision=ai_controls_revision(previous)
        # Concrete window boundaries (#1267) stay outside the expansion texts, so the confirmation never depends on the clock.
        return result|{'ai_controls_revision':revision,'expansion_confirmation':ai_control_preview.expansion_confirmation(revision,result['expansions']),
            'budget_reset':ai_control_preview.budget_reset(previous,proposed,time.time()),
            # Read-only: work the current cap blocks and how much the proposed controls would fit (#2753).
            'cap_blocked':ai_cap_blocks.summary(s,previous,proposed),
            # Read-only: counted spend and headroom the proposed cap and timezone would leave (#2782).
            'budget_after':ai_control_preview.budget_after(s,previous,proposed,time.time())}

@app.put('/api/settings/patching')
def patch_settings_save(body:PatchSettingsInput,user=Depends(admin_user)):
    if set(body.deadlines)!={'critical','high','normal','low'} or any(v<1 or v>8760 for v in body.deadlines.values()):
        raise HTTPException(400,'Provide four priority deadlines, 1–8760 hours')
    return save_settings_section(body.model_dump(exclude_none=True),'patching')

@app.put('/api/settings/history')
def history_settings_save(body:HistorySettingsInput,user=Depends(admin_user)):
    return save_settings_section(body.model_dump(),'history')

@app.get('/api/settings/certificate-watch')
def certificate_watch_view(user=Depends(admin_user)):
    """Stored fleet certificate watch list. Reading it never contacts a server."""
    with Session() as s:return cert_watch.current(s)

@app.put('/api/settings/certificate-watch')
def certificate_watch_save(body:cert_watch.WatchInput,user=Depends(admin_user)):
    with worker.Lock('settings-cert-watch'):
        with Session() as s:
            result=cert_watch.save(s,body,user['username']);s.commit();return result

@app.get('/api/hosts/{host_id}/resource-history')
def host_resource_history(host_id:str,user=Depends(admin_user)):
    from . import health_trends
    with Session() as s:
        h=host_or_404(s,host_id)
        if not host_lifecycle.active(h):raise HTTPException(409,'Server management is disabled or deleted')
        return health_trends.report(s,h)


@app.get('/api/hosts/{host_id}/certificate-watch')
def host_certificate_view(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        if not host_lifecycle.active(h):raise HTTPException(409,'Server management is disabled or deleted')
        watch=cert_watch.current(s)
        return {'watch':watch,'observations':cert_observation.read(s,h,watch)}


@app.post('/api/hosts/{host_id}/certificate-watch/check')
def host_certificate_check(host_id:str,body:cert_observation.Check,user=Depends(admin_user)):
    with host_change(host_id):
        with Session() as s:
            h=host_or_404(s,host_id)
            watch=cert_observation.require_watch(s,body.expected_revision)
            binding=cert_observation.binding(h,watch)
            s.expunge(h)
        try:
            payload=ssh.call(h,{'action':'cert-read','paths':watch['paths']},timeout=15,lifecycle_blocking=False)
        except (host_lifecycle.Busy,host_lifecycle.Inactive):
            raise
        except Exception:
            # Never log or return transport text. A failed read supersedes prior good health.
            payload={'version':1,'certificates':[{'path':p,'status':'collection_failed','collected_at':time.time()}
                                                  for p in watch['paths']]}
        with worker.Lock('settings-cert-watch'),Session() as s:
            h=host_or_404(s,host_id)
            watch=cert_observation.require_watch(s,body.expected_revision)
            if not host_lifecycle.active(h) or binding!=cert_observation.binding(h,watch):
                raise HTTPException(409,'Server changed. Reload before checking again.')
            result=cert_observation.record(s,h,watch,payload,user['username'])
            s.commit()
            return result


class ProviderBackoffClearInput(BaseModel):
    model_config={'extra':'forbid','str_strip_whitespace':True}
    expected_revision:str=Field(min_length=64,max_length=64,pattern=r'^[0-9a-f]{64}$')
    reason:str=Field(min_length=10,max_length=1000)
    confirmation:str=Field(pattern=r'^CLEAR BACKOFF$')

@app.post('/api/ai/provider-backoff/clear')
def clear_provider_backoff(body:ProviderBackoffClearInput,user=Depends(admin_user)):
    from . import ai_provider_backoff
    # The audit row commits with the reset itself (#2206): no unaudited clear.
    detail=user['username']+' cleared reviewed active floor: '+body.reason.strip()
    try:active=ai_provider_backoff.clear(expected_revision=body.expected_revision,
            record=lambda s:audit(s,'clear AI provider backoff',detail))
    except (ai_provider_backoff.ReviewConflict,ai_provider_backoff.Busy) as error:raise HTTPException(409,str(error)) from error
    return {'cleared':active}

class PriceCatalogConfirmInput(BaseModel):
    model_config={'extra':'forbid'}
    expected_revision:str=Field(min_length=64,max_length=64,pattern=r'^[0-9a-f]{64}$')
    rates:dict[str,list[str|None]]=Field(max_length=64)
    days:int=Field(ge=1,le=30,strict=True)
    checked_source:bool=Field(strict=True)
    confirmation:str=Field(pattern=r'^CONFIRM PRICES$')

class PriceRefreshInput(BaseModel):
    enabled:bool=Field(strict=True)

@app.get('/api/settings/ai-price-refresh')
def price_refresh_status(user=Depends(admin_user)):
    from . import price_refresh
    return price_refresh.status()

@app.put('/api/settings/ai-price-refresh')
def price_refresh_toggle(body:PriceRefreshInput,user=Depends(admin_user)):
    from . import price_refresh
    price_refresh.configure(body.enabled,user['username'])
    return price_refresh.status()

@app.post('/api/settings/ai-price-refresh')
def price_refresh_now(user=Depends(admin_user)):
    from . import price_refresh
    if not price_refresh.refresh(user['username']):
        raise HTTPException(409,'Automatic price checks are disabled.')
    return price_refresh.status()

@app.get('/api/settings/ai-price-catalog')
def ai_price_catalog(user=Depends(admin_user)):
    """Effective and bundled public token rates for review (#1487). Read-only."""
    from . import ai_pricing
    return ai_pricing.public_catalog()

@app.post('/api/settings/ai-price-catalog')
def confirm_ai_price_catalog(body:PriceCatalogConfirmInput,user=Depends(admin_user)):
    """Store administrator-confirmed public token rates for a bounded window (#1487).

    This starts a new reviewed validity window without a release. It never
    widens the catalogued model set or tier multipliers, sends no provider
    request and changes no cap, mode or reservation already recorded.
    """
    from . import ai_pricing
    if body.checked_source is not True:
        raise HTTPException(400,"Confirm that you checked these rates against OpenAI's pricing page.")
    with worker.Lock('ai-price-catalog'):
        current=ai_pricing.active_catalog()
        if current['origin']=='unavailable':
            # Never confirm over a catalog whose stored state could not be read (#1488 review).
            raise HTTPException(503,'The stored price catalog could not be read. Nothing was changed; try again.')
        if ai_pricing.revision(current)!=body.expected_revision:
            raise HTTPException(409,'The price catalog changed after you opened it. Review the current rates and confirm again.')
        try:value,changes=ai_pricing.confirmation(body.rates,body.days,user['username'],time.time(),current)
        except ValueError as error:raise HTTPException(400,str(error)) from None
        expiry=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(value['expires_at']))
        detail=(user['username']+' confirmed AI price catalog '+value['version']+' against '+ai_pricing.SOURCE+
            ', valid until '+expiry+' ('+str(body.days)+' days), replacing '+current['version']+'; '+
            ('changed rates (USD per million tokens): '+'; '.join(changes) if changes else 'rates unchanged'))
        with Session() as s:
            s.merge(Setting(key=ai_pricing.STORED_KEY,value=value))
            audit(s,'confirm AI price catalog',detail);s.commit()
    return ai_pricing.public_catalog()

@app.get('/api/update-scores/blocked')
def blocked_update_scores(user=Depends(admin_user)):
    """Count update scores blocked under the current AI configuration (#815).

    Uses the same predicate as the ``ai-scoring``/``configuration-blocked``
    notification and the retry action. Read-only.
    """
    from . import scoring_block_notifications
    with Session() as s:
        return {'blocked':scoring_block_notifications.blocked_count(s,config(s))[0]}

@app.get('/api/update-scores/status')
def update_score_queue_status(host_id:str|None=None,user=Depends(admin_user)):
    """Summarize the update-importance scoring queue (#917). Read-only.

    Counts and timestamps only; shared AI start gates and pause still decide
    when a scoring batch starts.
    """
    from . import scoring_queue_status
    with Session() as s:
        if host_id is None:
            return scoring_queue_status.status(s,config(s))
        host=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        return scoring_queue_status.status(s,config(s),host_id=host.id)|{
            'server_inactive':not host_lifecycle.active(host)}

@app.post('/api/update-scores/blocked/retry')
def retry_blocked_update_scores(user=Depends(admin_user)):
    """Re-queue update scores blocked under the current AI configuration (#815).

    Sends no provider request: the scheduler still applies enablement, pause,
    lifecycle and shared rate/daily-cap admission to the re-queued scores.
    """
    from . import ai_retry_wording,scoring_block_notifications
    with Session() as s:
        cfg=config(s)
        retried=scoring_block_notifications.retry(s,cfg)
        if retried:audit(s,'retry blocked AI update scores',user['username']+' re-queued '+str(retried)+' blocked update score(s)')
        s.commit()
    return {'retried':retried,'detail':(str(retried)+' blocked update score'+('' if retried==1 else 's')+' queued for the next scoring pass. '+ai_retry_wording.still_applies(cfg['ai_control_mode'],data_sharing=False)) if retried else 'No update scores are blocked under the current AI configuration.'}

# The model test supplies no server evidence, so the triage wording for a refusal or
# token-budget exhaustion ("review this observation") does not fit (#1219). Both
# reached the provider and may be billed; a key change does not help.
AI_TEST_MODEL_REFUSAL=('The model declined the compatibility test, so it cannot be used for Mr Patchy\'s structured AI tasks. '
    'The request was sent and may be billed. Changing the API key does not help; select a different model.')
AI_TEST_TOKEN_BUDGET=('The model used its whole response token budget before finishing the compatibility test. '
    'The request was sent and may be billed. Changing the API key does not help; select a model that completes '
    'within Mr Patchy\'s task budget.')
_AI_TEST_FAILURES={ai.MODEL_REFUSAL:AI_TEST_MODEL_REFUSAL,ai.TOKEN_BUDGET:AI_TEST_TOKEN_BUDGET}


def _ai_test_budget_refusal(error,timezone):
    """Explain a daily-cap refusal of the connection test (#2749).

    ``ai_budget.reserve`` refuses a quote above the whole cap and one above the
    remaining headroom with the same wait. A connection test is not deferred, so
    say whether testing again after the reset can help. Returns None otherwise.
    """
    if not error.policy_wait:return None
    exceeded=getattr(error,'cap_exceeded',None)
    if isinstance(exceeded,tuple) and len(exceeded)==2:
        quote,cap=exceeded
        return (f'The daily AI spend cap (${cap:.4f}) is smaller than this connection test\'s conservative reservation '
            f'(${quote:.4f}), so no budget window can admit it. Nothing was reserved. No provider request was sent. '
            'Raise the cap or change the model, then test again.')
    reset=getattr(error,'budget_wait_until',None)
    if not isinstance(reset,(int,float)) or not math.isfinite(reset) or reset<=0:return None
    try:zone=ZoneInfo(timezone or 'UTC')
    except (ZoneInfoNotFoundError,ValueError):zone=ZoneInfo('UTC')
    when=datetime.datetime.fromtimestamp(reset,zone).strftime('%Y-%m-%d %H:%M %Z')
    return (error.diagnostic+_ai_test_headroom_amounts(getattr(error,'headroom_wait',None))
        +f' The budget window resets at {when}; test again after the reset or raise the cap.')


def _ai_test_headroom_amounts(wait):
    """Name the amounts behind a connection-test headroom refusal (#2766).

    ``ai_budget.reserve`` attaches them when the quote fits the whole cap but not the
    headroom left (#2733). Missing or malformed details add nothing.
    """
    from decimal import Decimal
    from . import ai_budget
    if not isinstance(wait,dict):return ''
    try:
        values=[wait[name] for name in ('quote','remaining','cap')]
        zone=wait['timezone']
        if not all(isinstance(value,(Decimal,int)) and not isinstance(value,bool) and Decimal(value).is_finite()
                and value>=0 for value in values):return ''
        if not isinstance(zone,str) or not zone or len(zone)>64 or not zone.isprintable():return ''
        quote,remaining,cap=(ai_budget._money(value) for value in values)
    except (KeyError,TypeError,ValueError,ArithmeticError):
        return ''
    return (f' This connection test needs a conservative reservation of ${quote}, more than the ${remaining} that '
        f'remained of the shared daily AI spend cap of ${cap} ({zone} day) when it was admitted. Nothing was reserved. '
        'Amounts are local estimates, not a provider invoice.')


def _ai_test_investigate(evidence,model,key,timezone='UTC'):
    try:return ai.investigate(evidence,model,key)
    except ai.AIError as error:
        explained=_ai_test_budget_refusal(error,timezone)
        if explained is not None:raise ai.AIError(explained,cause=error.cause) from None
        message=_AI_TEST_FAILURES.get(error.cause)
        if message is None or error.transient or error.policy_wait:raise
        raise ai.AIError(message,retry_after=error.retry_after,cause=error.cause) from None


class AITestInput(BaseModel):
    model_config={'extra':'forbid'}
    expected_model:str|None=Field(default=None,max_length=100)
    expected_key_revision:str|None=Field(default=None,max_length=64)

@app.post('/api/settings/ai-test')
def ai_test(body:AITestInput|None=None,user=Depends(admin_user)):
    lock=worker.Lock('ai-connection-test')
    if not lock.acquire(False):raise HTTPException(409,'An AI connection test is already running')
    try:
        with Session() as s:
            cfg=config(s);secret=s.get(Setting,'openai_key');last=s.get(Setting,'ai-test:last')
            if cfg['ai_integration_paused']:
                from .ai_policy import GLOBAL_PAUSE_MESSAGE
                raise HTTPException(409,GLOBAL_PAUSE_MESSAGE)
            if body and ((body.expected_model is not None and body.expected_model!=cfg['ai_model']) or (body.expected_key_revision is not None and body.expected_key_revision!=ai_key_revision(secret))):
                raise HTTPException(409,'Saved AI configuration changed. Reload the AI section before testing; no provider request was sent.')
            if not cfg['ai_model'] or not secret:raise HTTPException(400,'Save a model ID and API key before testing')
            if last and time.time()-last.value['attempted']<60:raise HTTPException(429,'Wait one minute between AI connection tests')
            encrypted=secret.value['encrypted']
            s.merge(Setting(key='ai-test:last',value={'attempted':time.time()}));s.commit()
        run_id=None
        try:
            with ai_runs.track('connection_test',cfg['ai_model'],subject=user['username']) as run_id:
                key=unseal(encrypted)
                _ai_test_investigate({'diagnostic':'Connection and JSON-schema compatibility test only. No process or server evidence was supplied. Return unknown risk and request no checks.'},cfg['ai_model'],key,cfg.get('ai_budget_timezone') or 'UTC')
        except Exception as error:
            return JSONResponse({'detail':'Test failed for model '+cfg['ai_model']+'. '+ai_runs.safe_error(error)+' Your saved model was not changed.', 'model':cfg['ai_model'],'run_id':run_id},status_code=502)
        return {'ok':True,'model':cfg['ai_model'],'run_id':run_id,'detail':'OpenAI connection and structured-output test passed for model '+cfg['ai_model']+'. No server evidence was sent.'}
    finally:lock.release()

@app.get('/api/settings/ai-models')
def ai_models(user=Depends(admin_user)):
    with Session() as s:
        cfg=config(s)
        if cfg['ai_integration_paused']:
            from .ai_policy import GLOBAL_PAUSE_MESSAGE
            raise HTTPException(409,GLOBAL_PAUSE_MESSAGE)
        secret=s.get(Setting,'openai_key')
        if not secret:raise HTTPException(400,'Save your API key in Settings → AI & models, then refresh models.')
        encrypted=secret.value['encrypted']
        selected=cfg['ai_model']
    try:models=ai.list_models(unseal(encrypted))
    except Exception as error:return JSONResponse({'detail':'Model discovery failed. '+ai_runs.safe_error(error)+' You can still enter and save an exact model ID manually; saving does not call OpenAI.'},status_code=502)
    return {'models':models,'selected':selected,'selected_available':selected in models}

from . import database_config

@app.get('/api/settings/database')
def database_settings(user=Depends(admin_user)):
    return database_config.public_state()

@app.put('/api/settings/database')
def database_settings_save(body:database_config.DatabaseInput,user=Depends(admin_user)):
    result=database_config.stage(body)
    with Session() as s:
        audit(s,'stage database migration',user['username']+' staged '+body.backend+' destination; active database unchanged')
        s.commit()
    return {'ok':True,'target':result}

@app.post('/api/settings/database/test')
def database_settings_test(body:database_config.DatabaseInput,user=Depends(admin_user)):
    try:result=database_config.test_connection(body)
    except ValueError as error:raise HTTPException(400,str(error))
    with Session() as s:
        audit(s,'test database connection',user['username']+' tested MySQL connection: '+result['category']);s.commit()
    return result

class TLSInput(BaseModel):
    domain:str=Field(default='',max_length=253)
    aliases:list[str]=Field(default_factory=list,max_length=20)
    enabled:bool=True
    mode:str=Field(pattern=r'^(internal|uploaded|acme)$')
    acme_url:str=Field(default='',max_length=2000)
    email:str=Field(default='',max_length=320)
    https_port:int|None=Field(default=None,ge=1,le=65535)
    redirect_http:bool=True
    challenge:str=Field(default='auto',pattern=r'^(auto|http|tlsalpn)$')
    certificate:str=Field(default='',max_length=100000)
    private_key:str=Field(default='',max_length=100000)
    ca:str=Field(default='',max_length=100000)
    clear_ca:bool=False
    eab_id:str=Field(default='',max_length=512)
    eab_key:str=Field(default='',max_length=2000)
    clear_eab:bool=False

@app.get('/api/tls')
def tls_settings(user=Depends(admin_user)):
    return tls.public_state()

@app.put('/api/tls')
def tls_save(body:TLSInput,user=Depends(admin_user)):
    return tls_profile_save('internal',body,user)

@app.put('/api/tls/{profile}')
def tls_profile_save(profile:str,body:TLSInput,user=Depends(admin_user)):
    try: result=tls.apply(body.model_dump(),profile)
    except Exception as e: raise HTTPException(400,'TLS configuration rejected: '+str(e)[:1000])
    with Session() as s:
        s.merge(Setting(key='tls',value=result));audit(s,'update TLS',profile+' '+body.domain+' '+body.mode);s.commit()
    return result

class PriorityInput(BaseModel):
    name:str
    priority:str
@app.put('/api/hosts/{host_id}/priority')
def set_priority(host_id:str,body:PriorityInput,user=Depends(admin_user)):
    if body.priority not in ['critical','high','normal','low','auto']: raise HTTPException(400,'Invalid priority')
    with host_change(host_id), Session() as s:
        p=s.get(Package,host_id+':'+body.name)
        if not p: raise HTTPException(404,'Package not found')
        p.priority_manual=body.priority!='auto'
        h=s.get(Host,host_id)
        if p.priority_manual: p.priority=body.priority
        # No outstanding candidate means there is nothing to classify on any backend.
        elif not p.candidate: p.priority='normal'
        # APT classification is derived from the current candidate's origin, never a cache.
        elif not h or (h.inventory or {}).get('package_manager','apt')=='apt': p.priority=apt.auto_priority(p.origin,p.candidate)
        elif p.repository_priority: p.priority=p.repository_priority
        else: h.last_repo=0  # No stored classification: keep the value and force a refresh.
        audit(s,'set package priority',host_id+' '+body.name+' '+body.priority);s.commit();return {'ok':True}

@app.get('/api/jobs/{job_id}')
def job_detail(job_id:str,host_id:str="",user=Depends(viewer_user)):
    with Session() as s:
        job=s.get(Job,job_id)
        if not job or (host_id and job.host_id!=host_id): raise HTTPException(404,'Operation not found')
        require_host_read(s,job.host_id,user)
        return public_job(job)

@app.get('/api/hosts/{host_id}/history')
def history(host_id:str,kind:str='inventory',offset:DatabaseInteger=0,limit:int=50,user=Depends(admin_user)):
    if kind not in ('inventory','observations') or offset<0 or not 1<=limit<=100: raise HTTPException(400,'Invalid history query')
    model=InventoryRevision if kind=='inventory' else Observation
    timestamp=model.created if kind=='inventory' else model.observed
    with Session() as s:
        host_or_404(s,host_id)
        return [object_dict(row,('inventory','evidence')) for row in s.scalars(select(model).where(model.host_id==host_id).order_by(timestamp.desc()).offset(offset).limit(limit))]

@app.get('/api/hosts/{host_id}/backups')
def repository_backups(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        h=host_or_404(s,host_id)
        try: return ssh.call(h,{'action':'backups'},lifecycle_blocking=False)
        except host_lifecycle.Busy:raise
        except Exception as e: raise HTTPException(502,str(e)[:1000])

@app.get('/api/firmware/compliance')
def firmware_compliance_page(offset:Annotated[DatabaseInteger, Query(ge=0)]=0,limit:int=Query(20,ge=1,le=20),user=Depends(admin_user)):
    from . import firmware_evidence
    with Session() as s:
        return firmware_evidence.compliance_page(s,offset,limit)


@app.get('/api/firmware/compliance/fleet')
def firmware_compliance_fleet(user=Depends(admin_user)):
    from . import firmware_evidence
    with Session() as s:
        try:
            return firmware_evidence.compliance_fleet(s)
        except ValueError as error:
            raise HTTPException(422,str(error)) from error


@app.get('/api/firmware/inventory')
def firmware_fleet(offset:Annotated[DatabaseInteger, Query(ge=0)]=0,limit:int=Query(25,ge=1,le=100),user=Depends(admin_user)):
    from . import firmware_evidence
    with Session() as s:
        return firmware_evidence.fleet(s,offset,limit)


@app.get('/api/hosts/{host_id}/firmware/snapshot')
def firmware_snapshot(host_id:str,user=Depends(admin_user)):
    from . import firmware_evidence
    with Session() as s:
        host=host_or_404(s,host_id)
        if not host_lifecycle.active(host):raise HTTPException(409,'Server management is disabled or deleted')
        return firmware_evidence.snapshot(s,host)


class FirmwareDaily(BaseModel):
    enabled:bool=Field(strict=True)
    scope:str=Field(pattern='^[0-9a-f]{64}$')


@app.put('/api/hosts/{host_id}/firmware/daily')
def firmware_daily(host_id:str,body:FirmwareDaily,user=Depends(admin_user)):
    from . import firmware_evidence
    with host_change(host_id,allow_quarantined=not body.enabled):
        with Session() as s:
            host=s.get(Host,host_id,with_for_update=True)
            if not host_lifecycle.active(host) or firmware_evidence.scope(host)!=body.scope:
                raise HTTPException(409,'Server identity changed. Reload firmware inventory.')
            key=firmware_evidence.daily_key(host_id)
            if body.enabled:
                s.merge(Setting(key=key,value=body.model_dump()))
            else:
                entry=s.get(Setting,key)
                if entry:s.delete(entry)
            audit(s,'daily firmware schedule',f"{user['username']} {host_id} enabled={body.enabled}")
            s.commit()
            return {'enabled':body.enabled}


@app.get('/api/hosts/{host_id}/firmware/history')
def firmware_history(host_id:str,observation_id:int|None=Query(None,ge=1,le=2147483647),
                     search:str=Query('',max_length=256),user=Depends(admin_user)):
    from . import firmware_evidence
    with Session() as s:
        host=host_or_404(s,host_id)
        if not host_lifecycle.active(host):raise HTTPException(409,'Server management is disabled or deleted')
        if observation_id is not None and search.strip():
            raise HTTPException(422,'Choose an observation or search history separately.')
        result=firmware_evidence.history(s,host,observation_id,search.strip())
        if result is None:raise HTTPException(404,'Firmware observation unavailable')
        return result


@app.post('/api/hosts/{host_id}/firmware/snapshot')
def firmware_snapshot_refresh(host_id:str,user=Depends(admin_user)):
    from . import firmware_collection,firmware_evidence
    with Session() as s:
        host_id=host_or_404(s,host_id).id
    with host_change(host_id):
        with Session() as s:
            host=host_or_404(s,host_id)
            expected=firmware_evidence.scope(host)
            s.expunge(host)
        started=time.time()
        try:
            report=ssh.call(host,dict(firmware_collection.REQUEST),timeout=firmware_collection.TIMEOUT,lifecycle_blocking=False)
        except (host_lifecycle.Busy,host_lifecycle.Inactive):
            raise
        except Exception:
            result=None
        else:
            result=firmware_collection.summarize(report)
        with Session() as s:
            host=s.get(Host,host_id,with_for_update=True)
            if not host_lifecycle.active(host) or firmware_evidence.scope(host)!=expected:
                raise HTTPException(409,'Server identity changed during firmware collection')
            firmware_evidence.record_attempt(s,host,result,started)
            s.flush()
            snapshot=firmware_evidence.snapshot(s,host)
            audit(s,'firmware snapshot',host_id+' '+snapshot['outcome'])
            s.commit()
            return snapshot


@app.get('/api/hosts/{host_id}/firmware/bios')
def firmware_bios_read(host_id:str,user=Depends(admin_user)):
    from . import firmware_bios_inventory as bios, firmware_evidence
    from target.bridge import firmware_bios_fields
    with Session() as s:
        host=host_or_404(s,host_id)
        if not host_lifecycle.active(host):raise HTTPException(409,'Server management is disabled or deleted')
        scope=firmware_evidence.scope(host)
        try:raw=ssh.call(host,{'action':'firmware-bios'},timeout=50,lifecycle_blocking=False)
        except (host_lifecycle.Busy,host_lifecycle.Inactive):raise
        except Exception:raise HTTPException(502,'BIOS query failed. Check connectivity and the server helper version.') from None
    with Session() as s:
        host=host_or_404(s,host_id)
        if not host_lifecycle.active(host) or firmware_evidence.scope(host)!=scope:
            raise HTTPException(409,'Server identity changed. Read BIOS settings again.')
    if not isinstance(raw,dict) or type(raw.get('version')) is not int or raw['version']!=1:
        raise HTTPException(502,'Unsupported BIOS inventory response. Verify the server helper.')
    report={k:raw.get(k) for k in ('tool_present','permission_denied','observed_at','exit_code')}
    if type(report['observed_at']) not in (int,float) or not 0<report['observed_at']<2**53:
        report['observed_at']=None
    if raw.get('unsupported') is True:report['error']='fwupd does not support firmware settings'
    if raw.get('tool_present') is not True or type(raw.get('exit_code')) is not int:
        report['exit_code']=None
    report['output']=json.dumps(firmware_bios_fields(raw.get('payload')))
    return bios.classify_collection(report,max_age=300)


def firmware_security_capture(host_id):
    from . import firmware_collection, firmware_evidence
    with Session() as s:
        host=host_or_404(s,host_id)
        if not host_lifecycle.active(host):raise HTTPException(409,'Server management is disabled or deleted')
        scope=firmware_evidence.scope(host)
        try:report=ssh.call(host,{'action':'firmware-security'},timeout=50,lifecycle_blocking=False)
        except (host_lifecycle.Busy,host_lifecycle.Inactive):raise
        except Exception:raise HTTPException(502,'Host security query failed. Check connectivity and the server helper version.') from None
    return scope,firmware_collection.security_report(report)


@app.get('/api/hosts/{host_id}/firmware/security')
def firmware_security_read(host_id:str,user=Depends(admin_user)):
    from . import firmware_security_review
    return firmware_security_review.review(host_id,*firmware_security_capture(host_id))


class FirmwareSecurityApproval(BaseModel):
    model_config={'extra':'forbid'}
    review:str=Field(pattern='^[0-9a-f]{64}$')
    reviewed_at:int=Field(strict=True,gt=0,lt=2**53)
    reason:str=Field(min_length=1,max_length=240)


class FirmwareExceptionInput(FirmwareSecurityApproval):
    attribute:str=Field(min_length=1,max_length=256)
    action:str=Field(pattern='^(request|approve|remove)$')
    days:int|None=Field(default=None,strict=True,ge=1,le=180)


@app.post('/api/hosts/{host_id}/firmware/security/exceptions')
def firmware_security_exception(host_id:str,body:FirmwareExceptionInput,user=Depends(admin_user)):
    from . import firmware_security_review
    with host_change(host_id):
        return firmware_security_review.review(host_id,*firmware_security_capture(host_id),body,
                                               user['username'],exception=True)


@app.put('/api/hosts/{host_id}/firmware/security/baseline')
def firmware_security_approve(host_id:str,body:FirmwareSecurityApproval,user=Depends(admin_user)):
    from . import firmware_security_review
    with host_change(host_id):
        return firmware_security_review.review(host_id,*firmware_security_capture(host_id),body,user['username'])


@app.post('/api/hosts/{host_id}/firmware/security/comparisons')
def firmware_security_record(host_id:str,body:FirmwareSecurityApproval,user=Depends(admin_user)):
    from . import firmware_security_review
    with host_change(host_id):
        return firmware_security_review.review(host_id,*firmware_security_capture(host_id),body,
                                               user['username'],record_only=True)


@app.get('/api/hosts/{host_id}/firmware/inventory')
def firmware_inventory_collect(host_id:str,user=Depends(admin_user)):
    """Live read-only fwupd device and update listing; nothing is stored, refreshed or installed."""
    from . import firmware_collection
    with Session() as s:
        h=host_or_404(s,host_id)
        if not host_lifecycle.active(h):raise HTTPException(409,'Server management is disabled or deleted')
        try:report=ssh.call(h,dict(firmware_collection.REQUEST),timeout=firmware_collection.TIMEOUT,lifecycle_blocking=False)
        except (host_lifecycle.Busy,host_lifecycle.Inactive):raise
        except Exception:raise HTTPException(502,'Firmware inventory collection failed. Check the connection and server helper version.') from None
    return firmware_collection.summarize(report,advisories=True)

class RepositoryAccess(BaseModel):
    credentials:list[dict[str,str]]=Field(default_factory=list,max_length=50)
    proxy:str=Field(default='',max_length=2000)
    ca:str=Field(default='',max_length=100000)
    default_release:str=Field(default='',max_length=120)
    mirrors:dict[str,str]=Field(default_factory=dict)
    replace_credentials:bool=False

@app.get('/api/hosts/{host_id}/repository-access')
def get_repository_access(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id);access=worker.repository_access(s,host_id)
        return {k:v for k,v in access.items() if k!='credentials'}|{'credential_scopes':[c['machine'] for c in access.get('credentials',[])]}

@app.put('/api/hosts/{host_id}/repository-access')
def save_repository_access(host_id:str,body:RepositoryAccess,user=Depends(admin_user)):
    from .repository_access import validate
    with host_change(host_id), Session() as s:
        h=host_or_404(s,host_id);value=body.model_dump(exclude={'replace_credentials'})
        if not body.replace_credentials: value['credentials']=worker.repository_access(s,host_id).get('credentials',[])
        try: validate(value)
        except Exception as e: raise HTTPException(400,str(e)[:1000])
        s.merge(Setting(key='repository-access:'+host_id,value={'encrypted':seal(json.dumps(value))}))
        h.last_repo=0;audit(s,'update repository access',host_id);s.commit();return {'ok':True}

@app.get('/api/investigation-status')
def investigation_status(user=Depends(viewer_user)):
    with Session() as s:
        if user.get('role')=='admin':
            return ai_runs.status(s)
        return ai_runs.viewer_status(s)

@app.get('/api/investigation-status/servers')
def investigation_status_servers(user=Depends(admin_user)):
    """Per-server process-triage queue breakdown (#975). Read-only.

    Server IDs/names, counts, limits and timestamps only; shared AI start
    gates, worker capacity and pause still decide when an investigation starts.
    """
    from . import triage_queue_servers
    with Session() as s:
        return triage_queue_servers.status(s)

@app.get('/api/investigation-status/trusted-verification')
def investigation_status_trusted_verification(user=Depends(admin_user)):
    """How many pending process behaviors were verified without AI, and why the rest were not. Read-only."""
    from . import repository_verification
    with Session() as s:
        return repository_verification.status(s)

@app.get('/api/hosts/{host_id}/history/{record_id}')
def history_detail(host_id:str,record_id:str,kind:str='inventory',user=Depends(admin_user)):
    if kind not in ('inventory','observations'): raise HTTPException(400,'Invalid history kind')
    model=InventoryRevision if kind=='inventory' else Observation
    with Session() as s:
        record=s.get(model,record_id)
        if not record or record.host_id!=host_id: raise HTTPException(404,'History record not found')
        return object_dict(record)

@app.get('/api/identity')
def identity_info(user=Depends(self_user)): return {**{k:user[k] for k in ('username','role','mfa')},'version':APP_VERSION}

class UserInput(BaseModel):
    username:str=Field(pattern=r'^[A-Za-z0-9_.-]{1,64}$')
    password:str=Field(default='',max_length=1024)
    role:str=Field(pattern=r'^(admin|operator|viewer)$')
    enabled:bool=True
    create:bool=False

@app.get('/api/users')
def users(user=Depends(admin_user)):
    with Session() as s: return [{'username':u.username,'role':u.role,'enabled':u.enabled,'mfa':bool(u.otp_secret)} for u in s.scalars(select(User))]

@app.put('/api/users')
def save_user(body:UserInput,user=Depends(admin_user)):
    if body.password and len(body.password)<12: raise HTTPException(400,'Password must have at least 12 characters')
    with Session() as s:
        row=s.get(User,body.username)
        if row is None:
            # Case-insensitive backends (MySQL) load the row for a case variant above; elsewhere reject it explicitly.
            row=s.scalars(select(User).where(func.lower(User.username)==body.username.lower())).first()
            if row is not None and row.username!=body.username: raise HTTPException(409,'A user whose name differs only by letter case already exists. Use Edit user.')
        created=row is None
        if not created and body.create: raise HTTPException(409,'User already exists. Use Edit user to change it.')
        if row is not None and row.username!=body.username: raise HTTPException(409,'A user whose name differs only by letter case already exists. Use Edit user.')
        name=body.username if created else row.username
        if name=='admin' and (body.role!='admin' or not body.enabled): raise HTTPException(400,'The bootstrap administrator must remain enabled')
        if name==user['username'] and (not body.enabled or body.role!='admin'): raise HTTPException(400,'Cannot revoke your own administrator access')
        if created:
            if not body.password: raise HTTPException(400,'New users require a password')
            row=User(username=body.username,password=password_hash(body.password));s.add(row);s.flush()
            old_role=old_enabled='new'
        else:
            old_role=row.role;old_enabled=str(bool(row.enabled)).lower()
            if body.password: row.password=password_hash(body.password)
        row.role=body.role;row.enabled=body.enabled;row.generation+=1
        detail=(user['username']+' → '+body.username+'; role '+str(old_role)+' → '+body.role+'; enabled '+old_enabled+' → '+str(bool(body.enabled)).lower()+'; password set: '+('yes' if body.password else 'no'))
        audit(s,'manage user',detail);s.commit()
    return {'ok':True}

class Reauthenticate(BaseModel):
    password:str=Field(max_length=1024)
    otp:str=Field(default='',max_length=16)
    new_password:str=Field(default='',max_length=1024)

def reserve_account_attempt(username):
    # Account-wide across password, MFA setup/confirmation and session revocation.
    # Called under login_lock; these endpoints must not bypass login throttling.
    key='account:'+username;now=time.time()
    attempts=[t for t in login_attempts.get(key,[]) if now-t<300]
    if len(attempts)>=10:raise HTTPException(429,'Too many account verification attempts. Try again in five minutes.')
    login_attempts[key]=attempts+[now]

def check_password(row,body):
    reserve_account_attempt(row.username)
    # One message for either factor: the reason stays out of the response so a password cannot be tested apart from the OTP.
    if not verify(body.password,row.password) or (row.otp_secret and not consume_otp(row,body.otp)): raise HTTPException(403,'Invalid credentials or MFA code')

@app.post('/api/identity/mfa')
def begin_mfa(body:Reauthenticate,user=Depends(self_user)):
    from urllib.parse import quote
    with login_lock, Session() as s:
        row=s.get(User,user['username']);check_password(row,body)
        secret=new_secret();row.otp_pending=seal(secret);s.commit()
        return {'secret':secret,'uri':'otpauth://totp/MrPatchy:'+quote(row.username)+'?secret='+secret+'&issuer=MrPatchy&algorithm=SHA1&digits=6&period=30'}

class OTPInput(BaseModel): otp:str=Field(max_length=16)
@app.post('/api/identity/mfa/confirm')
def confirm_mfa(body:OTPInput,user=Depends(self_user)):
    with login_lock, Session() as s:
        row=s.get(User,user['username'])
        reserve_account_attempt(row.username)
        if not consume_otp(row,body.otp,pending=True): raise HTTPException(400,'Invalid confirmation code')
        row.otp_secret=row.otp_pending;row.otp_pending='';row.generation+=1
        audit(s,'enable MFA',row.username);s.commit()
    return {'ok':True,'sign_in_again':True}

@app.put('/api/identity/password')
def change_password(body:Reauthenticate,user=Depends(self_user)):
    if len(body.new_password)<12: raise HTTPException(400,'Password must have at least 12 characters')
    with login_lock, Session() as s:
        row=s.get(User,user['username']);check_password(row,body)
        row.password=password_hash(body.new_password);row.generation+=1
        audit(s,'change password',row.username);s.commit()
    return {'ok':True,'sign_in_again':True}

@app.delete('/api/identity/sessions')
def revoke_sessions(body:Reauthenticate,user=Depends(self_user)):
    with login_lock, Session() as s:
        row=s.get(User,user['username']);check_password(row,body)
        row.generation+=1;audit(s,'revoke sessions',row.username);s.commit()
    return {'ok':True,'sign_in_again':True}

@app.post('/api/users/{username}/mfa/reset')
def reset_user_mfa(username:str,body:Reauthenticate,user=Depends(admin_user)):
    # The administrator re-authenticates with their own credentials; the target's factors are cleared and sessions revoked via generation.
    with login_lock, Session() as s:
        actor=s.get(User,user['username']);check_password(actor,body)
        row=s.get(User,username)
        if row is None:raise HTTPException(404,'User not found')
        if row.username==actor.username:raise HTTPException(400,'Use Account to manage your own MFA')
        had=bool(row.otp_secret or row.otp_pending)
        row.otp_secret='';row.otp_pending='';row.otp_counter=-1;row.generation+=1
        audit(s,'reset user MFA',actor.username+' → '+row.username+'; MFA was '+('enabled or pending' if had else 'not configured'));s.commit()
    return {'ok':True,'had_mfa':had}

class WindowInput(BaseModel): windows:list[dict]=Field(default_factory=list,max_length=20)
@app.put('/api/operations/{host_id}/window')
def save_window(host_id:str,body:WindowInput,user=Depends(admin_user)):
    for w in body.windows:
        if set(w)!={'days','start','end'} or not isinstance(w['days'],list) or not w['days'] or any(type(d)!=int or d not in range(7) for d in w['days']) or type(w['start'])!=int or type(w['end'])!=int or not 0<=w['start']<w['end']<=1440:
            raise HTTPException(400,'Windows require days 0–6 (Monday first) and start/end UTC minutes within one day')
    with host_change(host_id),Session() as s:
        host_or_404(s,host_id);s.merge(Setting(key='window:'+host_id,value=body.model_dump()));s.commit()
    return {'ok':True}
@app.get('/api/operations/{host_id}/window')
def get_window(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id);row=s.get(Setting,'window:'+host_id)
        return row.value if row else {'windows':[]}

class FreezeInput(BaseModel):
    model_config={'extra':'forbid'}
    freezes:list[dict]=Field(default_factory=list,max_length=50)
    expected_revision:str=Field(default='',pattern=r'^(?:[a-f0-9]{64})?$')
def freeze_live_servers(s,ids):
    """Names of the existing, non-deleted servers among ids (one query per 500)."""
    ids=sorted(set(ids));found={}
    for start in range(0,len(ids),500):
        for host_id,name in s.execute(select(Host.id,Host.name).where(Host.id.in_(ids[start:start+500]),Host.deleted_at==0)):found[host_id]=name
    return found
def freeze_view(s):
    now=time.time()
    base={'revision':freezes.revision(s),
          'precedence':'A change freeze blocks scheduled, manual and urgent patch/repair/release-upgrade dispatch until it ends; maintenance windows and holds apply afterwards. A freeze that lists servers applies only to those servers; one without a server list applies to the whole fleet.'}
    try:
        stored=freezes.load(s);clear_at=freezes.clear_at(s,now)
    except (ValueError,TypeError,OverflowError):
        return {**base,'freezes':[],'ended_by_scope':[],'active':[],'servers':{},'clear_at':None,'blocked':True,'scoped_active':0,'policy_valid':False,
                'error':'Saved change freeze policy or holiday calendar is malformed; dispatch remains blocked until an administrator repairs it.'}
    holiday_rows=freezes.holiday_rows(freezes.load_holidays(s),now)
    servers=freeze_live_servers(s,freezes.named_ids(stored+holiday_rows))
    holiday_rows,_=freezes.resolve(holiday_rows,servers)
    rows,ended=freezes.resolve(stored,servers)
    active=[row for row in rows+holiday_rows if row['start']<=now<row['end']]
    return {**base,'freezes':rows,'ended_by_scope':ended,'active':active,'servers':servers,'clear_at':clear_at,
            'blocked':any(freezes.fleet_wide(row) for row in active),'scoped_active':sum(not freezes.fleet_wide(row) for row in active),'policy_valid':True}
@app.get('/api/operations/freezes')
def get_freezes(user=Depends(admin_user)):
    with Session() as s: return freeze_view(s)
@app.put('/api/operations/freezes')
def save_freezes(body:FreezeInput,user=Depends(admin_user)):
    try: freezes.clean(body.freezes,user['username'],freezes.named_ids(body.freezes))
    except ValueError as error: raise HTTPException(400,str(error))
    with worker.Lock('change-freeze-config'),Session() as s:
        if body.expected_revision!=freezes.revision(s):raise HTTPException(409,'Change freeze policy changed; reload it before editing')
        # Re-validate against servers that exist and are not deleted now, under the policy lock.
        try: rows=freezes.clean(body.freezes,user['username'],set(freeze_live_servers(s,freezes.named_ids(body.freezes))))
        except ValueError as error: raise HTTPException(400,str(error))
        old=s.get(Setting,freezes.KEY)
        before=old.value.get('freezes',[]) if old and isinstance(old.value,dict) else []
        if before!=rows:freeze_reviews.invalidate(s,user['username'])
        s.merge(Setting(key=freezes.KEY,value={'freezes':rows}))
        audit(s,'change freezes',json.dumps({'actor':user['username'],'before':before,'after':rows,'previous_revision':body.expected_revision},sort_keys=True))
        s.commit()
        return freeze_view(s)
class FirmwarePolicyInput(BaseModel):
    model_config={'extra':'forbid'}
    layers:list[dict]=Field(default_factory=list,max_length=firmware_policy_store.MAX_LAYERS)
    expected_revision:str=Field(default='',pattern=r'^(?:[a-f0-9]{64})?$')
def firmware_policy_view(s):
    base={'as_of':time.time(),'revision':firmware_policy_store.revision(s),'precedence':list(firmware_policy_store.SCOPES),
          'note':'Narrower layers win each field: fleet, then device class, then server, then server and device class. Exclusion is sticky; an unattended opt-in counts only on the narrowest matching layer. Package schedules and approvals never grant firmware actions.'}
    try: layers=firmware_policy_store.load(s)
    except ValueError:
        return {**base,'layers':[],'servers':{},'orphaned':[],'policy_valid':False,
                'error':'Saved firmware policy is malformed; previews report a blocking conflict until an administrator replaces it.'}
    servers=freeze_live_servers(s,{layer['host_id'] for layer in layers if 'host_id' in layer})
    orphaned=sorted(firmware_policy_store.layer_key(layer) for layer in layers if 'host_id' in layer and layer['host_id'] not in servers)
    return {**base,'layers':[{**layer,'key':firmware_policy_store.layer_key(layer)} for layer in layers],'servers':servers,'orphaned':orphaned,'policy_valid':True}
def firmware_policy_errors(error):
    return HTTPException(422,{'message':'Firmware policy is invalid','errors':error.errors})
@app.get('/api/firmware/policies')
def get_firmware_policies(user=Depends(admin_user)):
    with Session() as s: return firmware_policy_view(s)
@app.put('/api/firmware/policies')
def save_firmware_policies(body:FirmwarePolicyInput,user=Depends(admin_user)):
    """Create, update and delete firmware policy layers by replacing the revisioned list."""
    named=firmware_policy_store.named_host_ids(body.layers)
    with worker.Lock('firmware-policy-config'),Session() as s:
        if body.expected_revision!=firmware_policy_store.revision(s):raise HTTPException(409,'Firmware policy changed; reload it before editing')
        try: rows=firmware_policy_store.clean_layers(body.layers,user['username'],time.time(),set(freeze_live_servers(s,named)))
        except firmware_policy_store.FieldErrors as error: raise firmware_policy_errors(error)
        old=s.get(Setting,firmware_policy_store.KEY)
        before=old.value.get('layers',[]) if old and isinstance(old.value,dict) and isinstance(old.value.get('layers'),list) else []
        # Measure the complete audit record before any write (#2458): MySQL TEXT holds 65,535 bytes.
        try: detail=firmware_policy_store.audit_detail(user['username'],before,rows,body.expected_revision)
        except firmware_policy_store.FieldErrors as error: raise firmware_policy_errors(error)
        s.merge(Setting(key=firmware_policy_store.KEY,value={'layers':rows}))
        audit(s,'firmware policy',detail)
        s.commit()
        return firmware_policy_view(s)
class FirmwareDeviceClass(BaseModel):
    saved_review:str=Field(min_length=64,max_length=64)
    device_index:int=Field(strict=True,ge=0,lt=512)
    device_class:str|None=Field(...,min_length=1,max_length=64)


@app.put('/api/hosts/{host_id}/firmware/device-class')
def set_firmware_device_class(host_id:str,body:FirmwareDeviceClass,user=Depends(admin_user)):
    """Classify one saved device for compliance reporting only."""
    from . import firmware_evidence as evidence
    with worker.Lock('firmware-policy-config'), Session() as s:
        host = s.get(Host, host_id, with_for_update=True)
        if not host_lifecycle.active(host):
            raise HTTPException(409,'Server is no longer active')
        snapshot = evidence.snapshot(s, host)
        context = snapshot.get('policy_review')
        if not context or context['token'] != body.saved_review:
            raise HTTPException(409,'Inventory, assignments or policy changed. Reopen the saved inventory.')
        index = body.device_index
        rows = context.get('assignments', [])
        if index >= len(rows) or not rows[index]['eligible']:
            raise HTTPException(422,'Select a connected device with a stable identity.')
        if body.device_class is not None and body.device_class not in context['classes']:
            raise HTTPException(422,'Choose a class available on this server.')
        devices = snapshot['evidence']['classification']['devices']
        assignments = {evidence.device_identity(d): assignment['device_class']
                       for d, assignment in zip(devices, rows) if assignment['device_class'] is not None}
        key = evidence.device_identity(devices[index])
        previous = assignments.pop(key, None)
        if body.device_class is not None:
            assignments[key] = body.device_class
        s.merge(Setting(key=evidence.assignment_key(host), value={
            'scope': evidence.scope(host), 'devices': assignments, 'updated': time.time_ns()}))
        audit(s, 'firmware device class', json.dumps({'actor': user['username'], 'host_id': host.id,
              'identity': key, 'before': previous, 'after': body.device_class, 'review': body.saved_review}))
        s.flush()
        result = evidence.snapshot(s, host)
        s.commit()
        return result


@app.get('/api/firmware/policies/preview')
def preview_firmware_policy(host_id:str=Query(max_length=36),device_class:str=Query(default='',max_length=64),
                            installed_version:str|None=Query(default=None,max_length=128),user=Depends(admin_user),
                            saved_review:str|None=Query(default=None,pattern='^[0-9a-f]{64}$'),
                            device_index:int|None=Query(default=None,ge=0,lt=512)):
    """Effective firmware policy for one server and device class; read-only and never authorizing."""
    device_class=device_class.strip().lower() or None
    with Session() as s:
        host=host_or_404(s,host_id)
        if host.deleted_at:raise HTTPException(404,'Server not found')
        try: layers=firmware_policy_store.load(s)
        except ValueError: layers=None
        revision=firmware_policy_store.revision(s)
        now=time.time()
        if saved_review is not None or device_index is not None:
            from . import firmware_evidence,firmware_compliance
            from .db import HostFirmware
            if saved_review is None or device_index is None or installed_version is not None:
                raise HTTPException(422,'Select a saved device without overriding its installed version.')
            row=s.get(HostFirmware,host.id)
            context=firmware_evidence.assignment_context(s,host,row,layers,revision,now)
            if not host_lifecycle.active(host) or not context or context['token']!=saved_review:
                raise HTTPException(409,'The inventory or policy changed or expired. Reopen the saved inventory.')
            devices=row.evidence['classification']['devices']
            if device_index>=len(devices) or (device_class and device_class not in context['classes']):
                raise HTTPException(422,'Select an available device and policy class.')
            device=devices[device_index]
            preview=firmware_policy_store.preview(layers,host.id,device_class,device.get('version'),now)
            policy=preview['effective'] if preview['layers_applied'] else None
            return {'revision':revision,'collected':row.collected,
                    'assessment':firmware_compliance.evaluate_device(device,policy,now),**preview}
        return {'revision':revision,
                **firmware_policy_store.preview(layers,host_id,device_class,installed_version,now)}

class HolidayInput(BaseModel):
    model_config={'extra':'forbid'}
    holidays:list[dict]=Field(default_factory=list,max_length=50)
    expected_revision:str=Field(default='',pattern=r'^(?:[a-f0-9]{64})?$')
def holiday_view(s):
    now=time.time()
    base={'revision':freezes.holiday_revision(s),
          'precedence':'Each holiday recurs every year from local midnight on its start date to local midnight after its last day, in its own timezone. While an occurrence is in force it blocks scheduled, manual and urgent patch/repair/release-upgrade dispatch for its selected servers or the whole fleet unless covered by an approved exception.'}
    try: rows=freezes.load_holidays(s)
    except (ValueError,TypeError,OverflowError):
        return {**base,'holidays':[],'active':False,'policy_valid':False,
                'error':'Saved holiday freeze calendar is malformed; dispatch remains blocked until an administrator repairs it.'}
    items=[]
    servers=freeze_live_servers(s,freezes.named_ids(rows))
    rows,ended=freezes.resolve(rows,servers)
    for row in rows:
        start,end=freezes.next_occurrence(row,now)
        items.append({**row,'next_start':start,'next_end':end,'active':start<=now<end})
    return {**base,'holidays':items,'ended_by_scope':ended,'active':any(item['active'] for item in items),'policy_valid':True}
@app.get('/api/operations/freezes/holidays')
def get_freeze_holidays(user=Depends(admin_user)):
    with Session() as s: return holiday_view(s)
@app.put('/api/operations/freezes/holidays')
def save_freeze_holidays(body:HolidayInput,user=Depends(admin_user)):
    try: rows=freezes.clean_holidays(body.holidays,user['username'])
    except ValueError as error: raise HTTPException(400,str(error))
    with worker.Lock('change-freeze-config'),Session() as s:
        if body.expected_revision!=freezes.holiday_revision(s):raise HTTPException(409,'Holiday freeze calendar changed; reload it before editing')
        ids=freezes.named_ids(rows)
        if ids-set(freeze_live_servers(s,ids)):raise HTTPException(400,'Unknown or deleted server in holiday scope')
        old=s.get(Setting,freezes.HOLIDAY_KEY)
        before=old.value.get('holidays',[]) if old and isinstance(old.value,dict) else []
        if before!=rows:freeze_reviews.invalidate(s,user['username'])
        s.merge(Setting(key=freezes.HOLIDAY_KEY,value={'holidays':rows}))
        audit(s,'change freeze holidays',json.dumps({'actor':user['username'],'before':before,'after':rows,'previous_revision':body.expected_revision},sort_keys=True))
        s.commit()
        return holiday_view(s)
@app.get('/api/operations/{host_id}/freeze')
def get_host_freeze(host_id:str,user=Depends(admin_user)):
    """Whether change freezes block dispatch to this server now, and until when."""
    with Session() as s:
        host_or_404(s,host_id);now=time.time()
        try: active=freezes.active(s,now,host_id);clear_at=freezes.clear_at(s,now,host_id)
        except (ValueError,TypeError,OverflowError):
            return {'host_id':host_id,'frozen':True,'policy_valid':False,'active':[],'clear_at':None,
                    'error':'Saved change freeze policy or holiday calendar is malformed; dispatch remains blocked until an administrator repairs it.'}
        return {'host_id':host_id,'frozen':bool(active),'policy_valid':True,'clear_at':clear_at,
                'active':[{'start':row['start'],'end':row['end'],'reason':row['reason'],'owner':row['owner'],
                           'scope':'holiday' if row.get('holiday') else 'fleet' if freezes.fleet_wide(row) else 'server'} for row in active]}

class FreezeReviewInput(BaseModel):
    model_config={'extra':'forbid'}
    action:str=Field(pattern='^(request|approve|reject|revoke)$')
    digest:str=Field(pattern='^[0-9a-f]{64}$')
    note:str=Field(min_length=1,max_length=500)
    host_id:str|None=Field(default=None,min_length=1,max_length=36)
    operation:str|None=Field(default=None,pattern='^(patch|repair|release_upgrade)$')
    minutes:int|None=Field(default=None,ge=1,le=1440,strict=True)

@app.get('/api/operations/freezes/reviews')
def freeze_requests(user=Depends(admin_user)):
    with Session() as s:return freeze_reviews.snapshot(s,time.time())

@app.post('/api/operations/freezes/reviews')
def edit_freeze_request(body:FreezeReviewInput,user=Depends(admin_user)):
    from .freeze_exceptions import StaleRecord, ExceptionRefused
    with worker.Lock('change-freeze-config'),Session() as s:
        if body.action=='request':
            if not body.host_id or not body.minutes or not body.operation:
                raise HTTPException(400,'Choose one server, operation and duration')
            if not host_lifecycle.active(host_or_404(s,body.host_id)):
                raise HTTPException(409,'Server management is disabled')
        elif any(v is not None for v in (body.host_id,body.operation,body.minutes)):
            raise HTTPException(400,'Scope cannot change during review')
        try:freeze_reviews.change(s,user['username'],body)
        except StaleRecord as error:raise HTTPException(409,str(error)) from None
        except ExceptionRefused as error:raise HTTPException(400,str(error)) from None
        return freeze_reviews.snapshot(s,time.time())

class DeferralCreateInput(BaseModel):
    model_config={'extra':'forbid'}
    package:str=Field(max_length=240)
    version:str|None=Field(default=None,max_length=240)
    server_ids:list[str]=Field(default_factory=list,max_length=500)
    reason:str=Field(max_length=200)
    expires_at:str=Field(max_length=40)
    expected_revision:str=Field(default='',pattern=r'^(?:[a-f0-9]{64})?$')
class DeferralModeInput(BaseModel):
    model_config={'extra':'forbid'}
    enabled:bool=Field(strict=True)
    expected_revision:str=Field(pattern=r'^(?:[a-f0-9]{64})?$')
class DeferralReviseInput(BaseModel):
    model_config={'extra':'forbid'}
    action:str=Field(pattern=r'^(extended|reviewed|revoked)$')
    expires_at:str|None=Field(default=None,max_length=40)
    expected_revision:str=Field(default='',pattern=r'^(?:[a-f0-9]{64})?$')
DEFERRAL_MALFORMED='Saved package deferrals are malformed; an administrator must repair them before they can change.'
def deferral_view(s):
    now=time.time()
    base={'revision':patch_deferral_store.revision(s),'authorizes_dispatch':False,'applied_by_scheduler':False,
          'note':'Deferrals are recorded for review only. Enforcement is disabled, so they do not change what is dispatched.'}
    try:
        if patch_deferral_store.enabled(s):
            base.update(applied_by_scheduler=True,note='Active matching deferrals exclude explicit package selections from scheduled and manual patches. Critical updates require independent review to defer. Dependencies may still change.')
        rows=patch_deferral_store.load(s)
    except ValueError: return {**base,'deferrals':[],'servers':{},'policy_valid':False,'error':DEFERRAL_MALFORMED}
    ids={item for row in rows for item in (row['deferral'].get('server_ids') if isinstance(row['deferral'].get('server_ids'),list) else []) if isinstance(item,str)}
    servers=freeze_live_servers(s,ids)
    return {**base,'deferrals':patch_deferral_store.view(rows,now,servers),'servers':servers,'policy_valid':True}
def deferral_write(s,expected):
    """Current rows under the deferral lock, refusing stale or malformed state."""
    if expected!=patch_deferral_store.revision(s):raise HTTPException(409,'Package deferrals changed; reload them before editing')
    try:
        patch_deferral_store.enabled(s)
        return patch_deferral_store.load(s)
    except ValueError: raise HTTPException(409,DEFERRAL_MALFORMED) from None
def deferral_commit(s,action,user,rows,before,changed,expected):
    patch_deferral_store.save(s,rows)
    audit(s,action,json.dumps({'actor':user['username'],'id':(changed or before)['id'],'before':before,'after':changed,
                               'previous_revision':expected},sort_keys=True))
    s.commit()
@app.get('/api/operations/deferrals')
def get_deferrals(user=Depends(admin_user)):
    with Session() as s: return deferral_view(s)
@app.put('/api/operations/deferrals/enforcement')
def set_deferral_mode(body:DeferralModeInput,user=Depends(admin_user)):
    with worker.Lock('patch-deferral-config'),Session() as s:
        rows=deferral_write(s,body.expected_revision)
        before=patch_deferral_store.enabled(s)
        patch_deferral_store.save(s,rows,body.enabled)
        audit(s,'package deferral enforcement',json.dumps({'actor':user['username'],'before':before,
              'after':body.enabled,'previous_revision':body.expected_revision},sort_keys=True))
        s.commit()
        return deferral_view(s)
@app.post('/api/operations/deferrals')
def create_deferral(body:DeferralCreateInput,user=Depends(admin_user)):
    try: expires=freezes.parse_instant(body.expires_at)
    except (ValueError,OverflowError) as error: raise HTTPException(400,'expires_at: '+str(error))
    with worker.Lock('patch-deferral-config'),Session() as s:
        rows=deferral_write(s,body.expected_revision)
        unknown=sorted(set(body.server_ids)-set(freeze_live_servers(s,[item for item in body.server_ids if isinstance(item,str)])))
        if unknown:raise HTTPException(400,'Unknown or deleted server: '+unknown[0])
        after,row=patch_deferral_store.create(rows,body.package,body.version,body.server_ids,user['username'],body.reason,time.time(),expires)
        if after is None:raise HTTPException(400,row)
        deferral_commit(s,'package deferral created',user,after,None,row,body.expected_revision)
        return {**deferral_view(s),'id':row['id']}
@app.post('/api/operations/deferrals/{deferral_id}/revise')
def revise_deferral(deferral_id:str,body:DeferralReviseInput,user=Depends(admin_user)):
    expires=None
    if body.action=='extended':
        if body.expires_at is None:raise HTTPException(400,'An extension requires expires_at')
        try: expires=freezes.parse_instant(body.expires_at)
        except (ValueError,OverflowError) as error: raise HTTPException(400,'expires_at: '+str(error))
    elif body.expires_at is not None:raise HTTPException(400,'Only an extension takes expires_at')
    with worker.Lock('patch-deferral-config'),Session() as s:
        rows=deferral_write(s,body.expected_revision)
        index=patch_deferral_store.find(rows,deferral_id)
        if index is None:raise HTTPException(404,'Deferral not found')
        before=rows[index]
        after,row=patch_deferral_store.revise(rows,deferral_id,body.action,user['username'],time.time(),expires)
        if after is None:raise HTTPException(400,row)
        deferral_commit(s,'package deferral '+body.action,user,after,before,row,body.expected_revision)
        return deferral_view(s)
@app.delete('/api/operations/deferrals/{deferral_id}')
def delete_deferral(deferral_id:str,expected_revision:str=Query('',pattern=r'^(?:[a-f0-9]{64})?$'),user=Depends(admin_user)):
    with worker.Lock('patch-deferral-config'),Session() as s:
        rows=deferral_write(s,expected_revision)
        after,row=patch_deferral_store.remove(rows,deferral_id,time.time())
        if after is None:raise HTTPException(404 if row is None else 400,row or 'Deferral not found')
        deferral_commit(s,'package deferral deleted',user,after,row,None,expected_revision)
        return deferral_view(s)

class NotificationInput(BaseModel):
    enabled:bool=False
    url:str=Field(default='',max_length=2000)
    token:str=Field(default='',max_length=2000)
    clear_token:bool=False
    mapping:list|None=Field(default=None,max_length=32)

def notification_config(s):
    """Saved alert-delivery settings; ``None`` when a saved value cannot be decrypted or parsed.

    An unreadable value (for example after the encryption key changed) must not lock
    administrators out of viewing or replacing it, so callers treat it as having no
    retained values instead of raising."""
    row=s.get(Setting,'notifications')
    if not row:return {}
    try:value=json.loads(unseal(row.value['encrypted']))
    except Exception:return None  # Any decryption/format failure: never echo the stored text.
    return value if isinstance(value,dict) else None

def retain_notification_secret(previous,value,secret,clear,identity):
    if clear:value[secret]=''
    elif not value.get(secret) and previous.get(secret):
        if any(previous.get(key,'')!=value.get(key,'') for key in identity):
            raise HTTPException(400,'Enter or explicitly clear the '+secret+' when changing the notification destination/account')
        value[secret]=previous[secret]
    return value

@app.get('/api/operations/notifications')
def notification_settings(user=Depends(admin_user)):
    with Session() as s:
        value=notification_config(s);unreadable=value is None;value=value or {}
        return {k:v for k,v in value.items() if k not in ('password','token')}|{
            'channel':value.get('channel','webhook'),'password_configured':bool(value.get('password')),
            'token_configured':bool(value.get('token')),'unreadable':unreadable}

@app.put('/api/operations/notifications')
def notifications(body:NotificationInput,user=Depends(admin_user)):
    from urllib.parse import urlsplit
    url=urlsplit(body.url)
    if body.enabled and (url.scheme!='https' or not url.hostname or url.username or url.password or url.fragment):raise HTTPException(400,'Use an HTTPS webhook URL without embedded credentials')
    if any(c in body.token for c in '\r\n'):raise HTTPException(400,'Invalid token')
    with Session() as s:
        previous=notification_config(s) or {}
        from . import alert_mappings
        value=body.model_dump(exclude={'clear_token','mapping'});value['channel']='webhook'
        mapping=body.mapping if 'mapping' in body.model_fields_set else previous.get('mapping')
        if mapping is not None:
            checked=alert_mappings.validate_mapping(mapping)
            if not checked['ok']:
                raise HTTPException(400,'Invalid webhook mapping. '+', '.join(checked['reasons']))
            if 'mapping' not in body.model_fields_set and previous.get('url')!=body.url:
                raise HTTPException(409,'Review the webhook mapping before changing the destination.')
            value['mapping']=checked['fields']
        if previous.get('mapping')!=mapping:
            audit(s,'webhook mapping changed',user['username']+' fields='+str(len(mapping or [])))
        retain_notification_secret(previous if previous.get('channel','webhook')=='webhook' else {},value,'token',body.clear_token,('url',))
        s.merge(Setting(key='notifications',value={'encrypted':seal(json.dumps(value))}));s.commit()
    return {'ok':True}

class AlertDeliveryThresholdInput(BaseModel):
    failed_attempts:int=Field(strict=True)
    expected_failed_attempts:int=Field(strict=True)

def alert_delivery_threshold_view(s):
    from . import alert_delivery_notifications as delivery
    return {'failed_attempts':delivery.threshold(s),'default':delivery.FAILED_ATTEMPTS,
            'minimum':delivery.MINIMUM_ATTEMPTS,'maximum':delivery.MAXIMUM_ATTEMPTS}

@app.get('/api/operations/alert-delivery-threshold')
def get_alert_delivery_threshold(user=Depends(admin_user)):
    with Session() as s:return alert_delivery_threshold_view(s)

@app.put('/api/operations/alert-delivery-threshold')
def save_alert_delivery_threshold(body:AlertDeliveryThresholdInput,user=Depends(admin_user)):
    """Set when the admin alert-delivery notice fires (#1172). Never sends, retries or acknowledges alerts."""
    from . import alert_delivery_notifications as delivery
    if not delivery.valid_threshold(body.failed_attempts):
        raise HTTPException(400,f'Use a whole number of failed attempts from {delivery.MINIMUM_ATTEMPTS} to {delivery.MAXIMUM_ATTEMPTS}')
    with worker.Lock('alert-delivery-threshold'),Session() as s:
        before=delivery.threshold(s)
        if body.expected_failed_attempts!=before:raise HTTPException(409,'Alert delivery threshold changed; reload it before editing')
        if body.failed_attempts!=before:
            s.merge(Setting(key=delivery.THRESHOLD_KEY,value={'failed_attempts':body.failed_attempts}))
            audit(s,'alert delivery threshold',json.dumps({'actor':user['username'],'before':before,'after':body.failed_attempts},sort_keys=True))
            s.commit()
        return alert_delivery_threshold_view(s)
@app.get('/api/operations/alerts')
def alerts(user=Depends(admin_user)):
    with Session() as s:return [object_dict(a) for a in s.scalars(select(operations.Alert).order_by(operations.Alert.created.desc()).limit(200))]
@app.get('/api/operations/alert-delivery/pending')
def pending_alert_deliveries(offset:int=Query(0,ge=0,le=1_000_000),user=Depends(admin_user)):
    """Open alerts not yet delivered, newest first, paged (#1180). Read-only: never sends, retries or acknowledges."""
    from . import alert_delivery_notifications as delivery
    limit=50
    with Session() as s:
        attempts=delivery.threshold(s)
        query=select(operations.Alert).where(operations.Alert.state=='open',operations.Alert.notified==0)
        rows=s.scalars(query.order_by(operations.Alert.created.desc(),operations.Alert.id).offset(offset).limit(limit)).all()
        return {'items':[object_dict(a,('message',)) for a in rows],'offset':offset,'limit':limit,
                'mapped_attempt_limit':operations.mapping_limit(notification_config(s)),
                'total':delivery.undelivered_count(s),'failing':delivery.failing_count(s,attempts),'failed_attempts':attempts}
@app.post('/api/operations/alerts/{alert_id}/ack')
def acknowledge_alert(alert_id:str,user=Depends(admin_user)):
    with Session() as s:
        alert=s.get(operations.Alert,alert_id)
        if not alert:raise HTTPException(404,'Alert not found')
        alert.state='acknowledged';audit(s,'acknowledge alert',user['username']+' '+alert_id);s.commit()
    return {'ok':True}

@app.post('/api/hosts/{host_id}/preview')
def preview_patch(host_id:str,body:PatchInput,user=Depends(operator_user)):
    with host_change(host_id),Session() as s:
        h=host_or_404(s,host_id);specs=[]
        for name in body.packages:
            p=s.get(Package,host_id+':'+name)
            if not p or not p.candidate:raise HTTPException(400,'Package has no candidate')
            specs.append(name+'='+p.candidate)
        worker.validate_patch(s,h,specs)
        if package_backend.is_rpm(h.inventory):
            return {'plan':'Reviewed RPM candidates:\n'+'\n'.join(specs),'packages':specs,'warning':'Candidate review only. Native DNF resolves dependencies and verifies signatures on the target before installation; removals and downgrades are prohibited.'}
        # Use the persisted identity: the URL text may differ (e.g. case-insensitive collation) and must never reach a filesystem path.
        cfgfile=apt.DATA/'apt'/h.id/'apt.conf'
        if not cfgfile.exists():raise HTTPException(409,'Refresh repositories first')
        result=apt.run(cfgfile,['apt-get','--simulate','--no-remove','--only-upgrade','install','--',*specs])
        return {'plan':result[-48000:],'packages':specs,'warning':'Central simulation; target and repositories are revalidated at execution.'}

@app.post('/api/operations/jobs/{job_id}/cancel')
def cancel_job(job_id:str,user=Depends(admin_user)):
    from . import quarantine
    with Session() as s:
        job=s.get(Job,job_id)
        if not job:raise HTTPException(404,'Job not found')
        host_id=job.host_id
        # Cancelling unstarted response work is local bookkeeping, not a new
        # target operation. Its own (or unrelated) holds must remain reviewable.
        response_cancel=job.action in (*quarantine.ACTIONS,'evidence-prepare','evidence-preserve','evidence-status','evidence-acquire','evidence-archive-status','execution-scan')
    with host_change(host_id,allow_quarantined=response_cancel),Session() as s:
        job=s.get(Job,job_id)
        if not job or job.host_id!=host_id:raise HTTPException(404,'Job not found')
        if job.state!='queued':raise HTTPException(409,'Only queued operations can be cancelled')
        cancelled=s.execute(update(Job).where(Job.id==job_id,Job.host_id==host_id,Job.state=='queued').values(state='cancelled')).rowcount
        if cancelled!=1:raise HTTPException(409,'Only queued operations can be cancelled')
        host_lifecycle.reject_pending_records(s,job,user['username'],'Operation cancelled before execution')
        if job.action=='execution-scan':
            from . import execution_scans
            execution_scans.finish(s,job,'skipped','Operation cancelled before execution')
        if job.action in ('release-plan','release-upgrade'):
            plan=s.get(releases.ReleasePlan,job.payload.get('plan_id'))
            if plan and plan.host_id==host_id and plan.job_id==job.id:
                plan.state='cancelled';plan.error='Operation cancelled; prepare a new release plan'
        audit(s,'cancel job',user['username']+' '+job_id);s.commit()
    return {'ok':True}

def sbom_components(inventory,packages):
    from urllib.parse import quote
    values={}
    for line in (inventory.get('os') or '').splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key,value=line.split('=',1);values[key.strip()]=value.strip().strip('"').strip("'")
    rpm=package_backend.is_rpm(inventory)
    ident=values.get('ID','').lower()
    namespace=quote(ident,safe='')+'/' if re.fullmatch(r'[a-z0-9][a-z0-9._-]*',ident) else ''
    distro=ident+'-'+values['VERSION_ID'] if namespace and re.fullmatch(r'[A-Za-z0-9._-]+',values.get('VERSION_ID','')) else ''
    def component(name,arch,version,epoch=None):
        qualifiers=[('arch',arch)] if arch else []
        if epoch and epoch!='0':qualifiers.append(('epoch',epoch))
        if distro:qualifiers.append(('distro',distro))
        query=('?'+'&'.join(k+'='+quote(v,safe='') for k,v in qualifiers)) if qualifiers else ''
        return {'type':'library','name':name,'version':version,'purl':('pkg:rpm/' if rpm else 'pkg:deb/')+namespace+quote(name,safe='')+'@'+quote(version,safe='')+query}
    if rpm and inventory.get('rpm_packages'):
        # Every installed version is reported, including older install-only kernels.
        entries=sorted({(p['name'],p['arch'],p['evr']) for p in inventory['rpm_packages']})
        result=[]
        for name,arch,evr in entries:
            epoch,sep,version=evr.partition(':')
            if not sep:epoch,version='0',evr
            result.append(component(name,arch,version,epoch))
        return result
    result=[]
    for p in packages:
        name,_,arch=p.name.rpartition(':')
        if not name:name,arch=p.name,''
        if rpm:
            epoch,sep,version=p.installed.partition(':')
            if not sep:epoch,version='0',p.installed
            result.append(component(name,arch,version,epoch))
        else:result.append(component(name,arch,p.installed))
    return result

@app.get('/api/hosts/{host_id}/sbom')
def sbom(host_id:str,user=Depends(viewer_user),workloads:bool=False,applications:bool=False):
    with Session() as s:
        h=host_or_404(s,host_id)
        packages=s.scalars(select(Package).where(Package.host_id==host_id).order_by(Package.name)).all()
        document={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'serialNumber':'urn:uuid:'+str(uuid.uuid4()),
            'components':sbom_components(h.inventory or {},packages)}
        if workloads or applications:
            from . import workload_evidence, workload_sbom
            require_host_read(s,h.id,user)
            report=workload_evidence.report(s,h.id)
            if report['evidence']:
                workload_sbom.include_report(document,report)
            elif workloads:
                raise HTTPException(409,'No stored workload evidence. Use the package-only SBOM.')
            if applications:
                from . import application_sbom
                application_sbom.include_applications(s,h.id,document,report['state'])
        return document

@app.get('/api/hosts/{host_id}/firmware/rpi-eeprom')
def rpi_eeprom_status(host_id:str,user=Depends(admin_user)):
    """Live read-only Raspberry Pi boot-EEPROM status (#1964); nothing is stored, staged, applied or cancelled."""
    from . import rpi_eeprom_collection
    with Session() as s:
        h=host_or_404(s,host_id)
        if not host_lifecycle.active(h):raise HTTPException(409,'Server management is disabled or deleted')
        try:report=ssh.call(h,dict(rpi_eeprom_collection.REQUEST),timeout=rpi_eeprom_collection.TIMEOUT,lifecycle_blocking=False)
        except (host_lifecycle.Busy,host_lifecycle.Inactive):raise
        except Exception:raise HTTPException(502,'Raspberry Pi EEPROM status collection failed. Check the connection and server helper version.') from None
    return rpi_eeprom_collection.summarize(report)

@app.get('/api/audit/export')
def export_audit(after:DatabaseInteger=0,limit:int=1000,user=Depends(admin_user)):
    if after<0 or not 1<=limit<=10000:raise HTTPException(400,'Invalid export bounds')
    with Session() as s:
        rows=[object_dict(row) for row in s.scalars(select(Audit).where(Audit.id>after).order_by(Audit.id).limit(limit))]
        return PlainTextResponse(''.join(json.dumps(row)+'\n' for row in rows),media_type='application/x-ndjson',headers={'Content-Disposition':'attachment; filename="mrpatchy-audit.jsonl"'})

@app.get('/api/metrics')
def metrics(user=Depends(viewer_user)):
    with Session() as s:
        counts={'hosts':s.scalar(select(func.count()).select_from(Host).where(Host.deleted_at==0)),'queued_jobs':s.scalar(select(func.count()).select_from(Job).where(Job.state=='queued')),'open_alerts':s.scalar(select(func.count()).select_from(operations.Alert).where(operations.Alert.state=='open'))}
        return PlainTextResponse(''.join('mrpatchy_'+name+' '+str(value)+'\n' for name,value in counts.items()))

@app.get('/api/operations/rollout-ring-definitions')
def ring_definition_list(limit:int=Query(default=50,ge=1,le=100),
                         offset:int=Query(default=0,ge=0,le=2**31-1),user=Depends(viewer_user)):
    with Session() as s:
        return rollout_ring_store.summaries(s,limit,offset)


@app.get('/api/operations/rollout-ring-definitions/{ring_id}')
def ring_definition_get(ring_id:str,user=Depends(viewer_user)):
    with Session() as s:
        result=rollout_ring_store.get(s,ring_id)
        if result is None:raise HTTPException(404,'Ring definition not found')
        return result


@app.get('/api/operations/rollout-ring-definitions/{ring_id}/preview')
def ring_definition_preview(ring_id:str,user=Depends(viewer_user)):
    """Read-only target and availability preview; never queues, schedules or approves work."""
    with Session() as s:
        record=rollout_ring_store.get(s,ring_id)
        if record is None:raise HTTPException(404,'Ring definition not found')
        query=select(Host.id,Host.name,Host.enabled,Host.deleted_at,Host.asset,Host.state,Host.last_seen,
                     operations.host_hold_exists(Host.id).label('held'))
        servers=[{'id':row.id,'name':row.name,'enabled':bool(row.enabled),'deleted':bool(row.deleted_at),
                  'asset':row.asset or {},'state':row.state,'last_seen':row.last_seen,'held':bool(row.held)}
                 for row in s.execute(query)]
        return rollout_ring_preview.preview(record,servers,now=time.time())


@app.post('/api/operations/rollout-ring-definitions',status_code=201)
def ring_definition_create(body:rollout_ring_store.DefinitionInput,user=Depends(admin_user)):
    with Session() as s:
        result=rollout_ring_store.create(s,body,user['username'])
        try:s.commit()
        except IntegrityError as error:
            raise HTTPException(409,'Ring definition name is already in use') from error
        return result


@app.put('/api/operations/rollout-ring-definitions/{ring_id}')
def ring_definition_replace(ring_id:str,body:rollout_ring_store.RevisionInput,user=Depends(admin_user)):
    with Session() as s:
        try:
            result=rollout_ring_store.replace(s,ring_id,body,user['username'])
            if result is None:raise HTTPException(404,'Ring definition not found')
            s.commit()
        except rollout_ring_store.RevisionConflict as error:
            raise HTTPException(409,str(error)) from error
        except IntegrityError as error:
            raise HTTPException(409,'Ring definition name is already in use') from error
        return result


@app.delete('/api/operations/rollout-ring-definitions/{ring_id}',status_code=204)
def ring_definition_delete(ring_id:str,expected_revision:int=Query(ge=1,le=2**31-1),user=Depends(admin_user)):
    with Session() as s:
        try:
            if not rollout_ring_store.remove(s,ring_id,expected_revision,user['username']):
                raise HTTPException(404,'Ring definition not found')
            s.commit()
        except rollout_ring_store.RevisionConflict as error:
            raise HTTPException(409,str(error)) from error
        return Response(status_code=204)


class RolloutInput(BaseModel):
    hosts:list[str]=Field(min_length=2,max_length=50)
    packages:list[str]=Field(min_length=1,max_length=500)
    expected_recovery_policies:dict[str,dict[str,bool]]|None=None
@app.post('/api/operations/rollouts')
def rollout(body:RolloutInput,user=Depends(admin_user)):
    if len(set(body.hosts))!=len(body.hosts):raise HTTPException(400,'Duplicate servers')
    if len(set(body.packages))!=len(body.packages):raise HTTPException(400,'Duplicate package selections')
    if body.expected_recovery_policies is not None and set(body.expected_recovery_policies)!=set(body.hosts):raise HTTPException(400,'Review recovery policies for every server')
    with Session() as s:
        for host_id in body.hosts:host_or_404(s,host_id)
    with host_lifecycle.activity(body.hosts,'queue'),Session() as s:
        prepared=[]
        for host_id in body.hosts:
            h=host_or_404(s,host_id);specs=[]
            if not host_lifecycle.active(h):raise HTTPException(409,'A selected server is disabled or deleted')
            policy=reviewed_policy(s,host_id,(body.expected_recovery_policies or {}).get(host_id),packages=body.packages,label=' on '+h.name)
            worker.ensure_queue_capacity(s,host_id)
            packages=selected_patch_packages(s,host_id,body.packages)
            for name in body.packages:
                p=packages.get(host_id+':'+name)
                if not p or not p.candidate:raise HTTPException(400,'Missing candidate on '+h.name+': '+name)
                specs.append(name+'='+p.candidate)
            worker.validate_patch(s,h,specs);refuse_queued_patch(s,host_id,specs,' on '+h.name)
            prepared.append((h.id,specs,policy,h.lifecycle_revision))
        # One transaction: no partial rollout submission. The first server is the canary.
        ids=[]
        for host_id,specs,policy,revision in prepared:
            ids.append(worker.stage_job(s,host_id,'patch',{'packages':specs,'_host_revision':revision,'_depends_on':ids[-1:],'_recovery_policy':policy,'_actor':user['username']}))
        audit(s,'create staged rollout',user['username']+' '+','.join(ids));s.commit()
        return {'jobs':ids,'canary':ids[0]}

class AdvisoryInput(BaseModel): packages:list[str]=Field(min_length=1,max_length=100)
@app.post('/api/operations/{host_id}/advisories')
def scan_advisories(host_id:str,body:AdvisoryInput,user=Depends(admin_user)):
    from .advisories import scan,record_history
    with host_change(host_id),Session() as s:
        h=host_or_404(s,host_id)
        result=scan(h.inventory,body.packages)
        if len(json.dumps(result).encode())>2000000:raise HTTPException(413,'Advisory result too large')
        s.merge(Setting(key='advisories:'+host_id,value=result));record_history(s,host_id,result);s.commit()
        return result
@app.get('/api/operations/{host_id}/advisories')
def get_advisories(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id);row=s.get(Setting,'advisories:'+host_id)
        from .advisories import retained,history
        result=retained(row.value) if row else {'results':[],'coverage':'Not checked'}
        return {**result,'exposure_history':history(s,host_id,latest=result)}

@app.post('/api/operations/{host_id}/python-advisories')
def scan_python_advisories(host_id:str,user=Depends(admin_user)):
    # Explicit administrator action like the OS package scan: PyPI names and versions go to
    # OSV.dev; the server is not contacted. No session or host lock is held across the network calls.
    from . import python_advisory_results as results
    from .advisories import osv_querybatch,_fetch_records
    with Session() as s:
        h=host_or_404(s,host_id,options=[load_only(Host.id,Host.enabled,Host.deleted_at)])
        if not host_lifecycle.active(h):raise HTTPException(409,'Server management is disabled or deleted')
        try:stored=results.evidence(s,h.id)
        except results.NoEvidence:
            raise HTTPException(409,'No verified Python dependency evidence is stored for this server yet') from None
    result=results.run(stored,osv_querybatch,_fetch_records)
    with Session() as s:
        host_or_404(s,host_id,options=[load_only(Host.id)])
        results.store(s,host_id,result)
        audit(s,'scan python advisories',f"{user['username']} {host_id} complete={result['complete']} "
              f"affected={(result['counts'] or {}).get('affected',0)}")
        s.commit()
        return results.report(s,host_id)
@app.get('/api/operations/{host_id}/python-advisories')
def get_python_advisories(host_id:str,user=Depends(admin_user)):
    from . import python_advisory_results as results
    with Session() as s:
        host_or_404(s,host_id,options=[load_only(Host.id)])
        return results.report(s,host_id)
@app.get('/api/python-advisories/fleet')
def fleet_python_advisories(user=Depends(admin_user)):
    """Read-only fleet PyPI advisory exposure over stored scans; nothing is sent or written (#2678)."""
    from . import python_advisory_fleet,python_advisory_results as results
    with Session() as s:
        query=select(Host.id).where(Host.deleted_at==0,Host.enabled==True)  # noqa: E712
        ids=s.scalars(readable_host_records(query,Host.id,user)).all()
        max_age=python_dependency_coverage_max_age(config(s))
        entries=results.fleet_entries(s,ids,time.time(),max_age)
        return {**python_advisory_fleet.summarize(entries),'max_age':max_age,'coverage':results.COVERAGE}

@app.get('/api/cve-exposure/timing')
def cve_timing(days:int=Query(30,ge=1,le=365),bucket:str='',offset:int=Query(0,ge=0,le=50000),
               limit:int=Query(50,ge=1,le=100),as_of:float|None=None,
               revision:str=Query('',pattern='^(?:[a-f0-9]{64})?$'),
               inspect_id:str=Query('',max_length=64),user=Depends(admin_user)):
    from .exposure_timing import report
    with Session() as s:return report(s,days,bucket,offset,limit,as_of,revision,inspect_id)

@app.get('/api/cve-exposure/fleet')
def fleet_cve_exposure(user=Depends(admin_user)):
    from .advisories import fleet_open
    with Session() as s:return fleet_open(s)

class SSOBinding(BaseModel):
    subject:str=Field(min_length=1,max_length=500)
    username:str=Field(min_length=1,max_length=64)
    replace_username:str|None=Field(default=None,max_length=64)
def sso_digest(key):return key.removeprefix('oidc:')[:16]
@app.put('/api/operations/sso-binding')
def bind_sso(body:SSOBinding,user=Depends(admin_user)):
    if not sso.issuer:raise HTTPException(409,'Configure OIDC deployment variables first')
    key=sso.binding_key(body.subject)
    with Session() as s:
        if not s.get(User,body.username):raise HTTPException(404,'Create the local account/role first')
        # Take the binding's write lock before reading it (the no-op UPDATE takes SQLite's write lock; the
        # locking read takes the row lock and reads the latest commit on MySQL/PostgreSQL) so the replace
        # confirmation, the write and the audited previous binding are one expected-value step: a concurrent
        # replace that confirmed the same old binding conflicts instead of silently overwriting it.
        s.execute(update(Setting).where(Setting.key==key).values(key=key))
        previous=s.scalar(select(Setting).where(Setting.key==key).with_for_update().execution_options(populate_existing=True))
        old=previous.value.get('username') if previous else None
        if body.replace_username:
            # An explicitly confirmed prior binding must still be the current state, including when the
            # binding was removed meanwhile: a stale confirmation never recreates or overwrites a binding.
            if old!=body.replace_username:
                s.rollback()
                raise HTTPException(409,'This subject binding changed (now '+('bound to '+old if old is not None else 'unbound')+'). Reload the bindings and retry.')
        elif old is not None and old!=body.username:
            s.rollback()
            raise HTTPException(409,'This subject is already bound to '+old+'. Resend with replace_username set to confirm the replacement.')
        if previous:previous.value={'username':body.username}
        else:s.add(Setting(key=key,value={'username':body.username}))
        audit(s,'bind SSO identity',user['username']+' → '+body.username+'; subject '+sso_digest(key)+'; previous '+(old or 'none'))
        try:s.commit()
        except (IntegrityError,OperationalError):
            s.rollback();raise HTTPException(409,'This subject was bound concurrently; reload the bindings and retry.')
    return {'ok':True,'subject_digest':sso_digest(key)}

@app.get('/api/operations/sso-bindings')
def list_sso_bindings(user=Depends(admin_user)):
    with Session() as s:
        rows=s.scalars(select(Setting).where(Setting.key.like('oidc:%')).order_by(Setting.key)).all()
        return [{'subject_digest':sso_digest(r.key),'username':r.value.get('username')} for r in rows]

@app.delete('/api/operations/sso-bindings/{digest}')
def delete_sso_binding(digest:str,user=Depends(admin_user)):
    if not re.fullmatch(r'[0-9a-f]{16}',digest):raise HTTPException(400,'Invalid subject digest')
    with Session() as s:
        # Take the same write/row lock bind_sso() uses before reading, so the read, delete and audited
        # account are one step serialized with a concurrent replacement of this subject.
        matching=Setting.key.like('oidc:'+digest+'%')
        s.execute(update(Setting).where(matching).values(key=Setting.key))
        rows=s.scalars(select(Setting).where(matching).with_for_update().execution_options(populate_existing=True)).all()
        if len(rows)!=1:s.rollback();raise HTTPException(404,'SSO binding not found')
        old=rows[0].value.get('username');s.delete(rows[0])
        audit(s,'remove SSO binding',user['username']+' removed subject '+digest+' → '+str(old))
        try:s.commit()
        except (IntegrityError,OperationalError):
            s.rollback();raise HTTPException(409,'This subject binding changed concurrently; reload the bindings and retry.')
    return {'ok':True}

class SMTPInput(BaseModel):
    enabled:bool=False
    host:str=Field(max_length=253)
    port:int=Field(default=587,ge=1,le=65535)
    mode:str='starttls'
    sender:str=Field(max_length=320)
    recipients:list[str]=Field(min_length=1,max_length=50)
    username:str=Field(default='',max_length=320)
    password:str=Field(default='',max_length=2000)
    ca:str=Field(default='',max_length=100000)
    clear_password:bool=False
@app.put('/api/operations/smtp')
def smtp_save(body:SMTPInput,user=Depends(admin_user)):
    from .mail import validate
    value=validate(body.model_dump(exclude={'clear_password'}));value['channel']='smtp'
    with Session() as s:
        previous=notification_config(s) or {}
        retain_notification_secret(previous if previous.get('channel')=='smtp' else {},value,'password',body.clear_password,('host','port','mode','username'))
        s.merge(Setting(key='notifications',value={'encrypted':seal(json.dumps(value))}));s.commit()
    return {'ok':True}

class RecoveryPolicy(BaseModel):
    reboot:bool=False
    rollback:bool=False
ROLLBACK_ADAPTER_GUIDANCE={
    'missing':'No rollback adapter was found at /etc/mrpatchy/rollback on this server. Install a compatible adapter there.',
    'symlink':'/etc/mrpatchy/rollback is a symlink. Install the adapter itself at that path.',
    'not_regular':'/etc/mrpatchy/rollback must be a regular file. Install the adapter itself at that path.',
    'owner':'/etc/mrpatchy/rollback is not owned by root. Verify the file and install it with root ownership.',
    'writable':'/etc/mrpatchy/rollback is group- or world-writable. Verify the file and remove group and world write permissions.',
    'not_executable':'The owner execute permission is missing on /etc/mrpatchy/rollback. Verify the file and make it executable by root.',
    'unavailable':'The target could not inspect /etc/mrpatchy/rollback. Check the path and access on the managed server.',
}


def _operation_call(host, request):
    try:
        return ssh.call(host, request, lifecycle_blocking=False)
    except ssh.TransportUnavailable:
        raise HTTPException(502, 'The server could not be contacted. Check SSH connectivity and verify the target state before retrying.') from None


@app.put('/api/operations/{host_id}/recovery')
def recovery_policy(host_id:str,body:RecoveryPolicy,user=Depends(admin_user)):
    with host_change(host_id),Session() as s:
        h=host_or_404(s,host_id)
        status=_operation_call(h,{'action':'recovery-status'})
        if body.rollback and status.get('rollback_adapter') is not True:
            reason=status.get('rollback_adapter_error')
            guidance=ROLLBACK_ADAPTER_GUIDANCE.get(reason) if isinstance(reason,str) else None
            raise HTTPException(409,guidance or 'The target did not confirm a rollback adapter at /etc/mrpatchy/rollback. Check that a root-owned executable is installed on this server.')
        if body.reboot and status.get('systemd') is not True:raise HTTPException(409,'Automatic reboot requires systemd')
        s.merge(Setting(key='rollback-check:'+host_id,value={'adapter':status.get('rollback_adapter') is True,'at':time.time()}))
        s.merge(Setting(key='recovery:'+host_id,value=body.model_dump()));audit(s,'set recovery policy',host_id);s.commit()
    return {'ok':True,'capabilities':status}

class ProbeInput(BaseModel): probes:list[dict]
@app.get('/api/operations/{host_id}/probes')
def probe_list(host_id:str,user=Depends(viewer_user)):
    from . import app_probes
    with Session() as s:
        host_or_404(s,host_id)
        row=s.get(Setting,app_probes.key(host_id))
        return {'probes':app_probes.load(s,host_id),'reviewed_by':row.value.get('reviewed_by') if row else None}
@app.put('/api/operations/{host_id}/probes')
def probe_save(host_id:str,body:ProbeInput,user=Depends(admin_user)):
    """Reviewed loopback HTTP/TCP probes that gate rollout stages; definitions only, never commands."""
    from . import app_probes
    try:probes=app_probes.normalize(body.probes)
    except ValueError as error:raise HTTPException(400,str(error))
    with host_change(host_id),Session() as s:
        host_or_404(s,host_id)
        s.merge(Setting(key=app_probes.key(host_id),value={'probes':probes,'reviewed_by':user['username']}))
        audit(s,'set application probes',host_id+' '+', '.join(p['name'] for p in probes)[:500]);s.commit()
    return {'probes':probes}

class ObservabilityInput(BaseModel): ebpf:bool=False
@app.put('/api/operations/{host_id}/observability')
def observability(host_id:str,body:ObservabilityInput,user=Depends(admin_user)):
    with host_change(host_id),Session() as s:
        h=host_or_404(s,host_id);result=_operation_call(h,{'action':'observability','ebpf':body.ebpf})
        from target.bridge import AGENT_DROPIN as path
        baseline=dict(h.baseline)
        if body.ebpf:baseline[path]=hashlib.sha256(b'[Service]\nProtectSystem=false\nNoNewPrivileges=false\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n').hexdigest()
        else:baseline.pop(path,None)
        h.baseline=baseline
        audit(s,'configure eBPF',host_id+' '+str(body.ebpf));s.commit()
    return result

SPOOL_DEFAULT_CAPACITY_BYTES=48_000_000
SPOOL_DEFAULT_RESERVE_BYTES=0
class SpoolBatchInput(BaseModel):
    batch_limit_bytes:int=Field(ge=16*1024,le=1024*1024,strict=True)
    # Omitted capacity/reserve keep the controller's last confirmed value (#1937), so
    # changing only the batch size never silently resets them.
    capacity_bytes:int|None=Field(default=None,ge=8_000_000,le=1_000_000_000,strict=True)
    reserve_bytes:int|None=Field(default=None,ge=0,le=64_000_000_000,strict=True)

def _spool_setting(value):
    stored=value if isinstance(value,dict) else {}
    def pick(key,default):
        item=stored.get(key)
        return item if type(item) is int else default
    return {'capacity_bytes':pick('capacity_bytes',SPOOL_DEFAULT_CAPACITY_BYTES),
            'reserve_bytes':pick('reserve_bytes',SPOOL_DEFAULT_RESERVE_BYTES)}

@app.put('/api/operations/{host_id}/spool')
def configure_spool(host_id:str,body:SpoolBatchInput,user=Depends(admin_user)):
    limit = body.batch_limit_bytes
    with host_change(host_id),Session() as s:
        h = host_or_404(s, host_id)
        current = s.get(Setting, 'spool:'+host_id)
        settings = _spool_setting(current.value if current else None)
        if body.capacity_bytes is not None: settings['capacity_bytes'] = body.capacity_bytes
        if body.reserve_bytes is not None: settings['reserve_bytes'] = body.reserve_bytes
        capacity, reserve = settings['capacity_bytes'], settings['reserve_bytes']
        expected = {'configured': True, 'version': 1, 'batch_limit_bytes': limit, 'capacity_bytes': capacity, 'reserve_bytes': reserve}
        request = {'action': 'spool-config', 'batch_limit_bytes': limit}
        # Defaults are sent implicitly so a bridge from before #1937 can still apply them.
        if capacity != SPOOL_DEFAULT_CAPACITY_BYTES or reserve != SPOOL_DEFAULT_RESERVE_BYTES:
            request.update(capacity_bytes=capacity, reserve_bytes=reserve)
        rejected = False
        try:
            result = ssh.call(h, request, lifecycle_blocking=False)
        except (host_lifecycle.Busy, host_lifecycle.Inactive):
            raise
        except Exception as error:
            if ssh.request_unstarted(error):
                if isinstance(error, ssh.TransportUnavailable):
                    raise HTTPException(502, 'The server could not be contacted. Check SSH connectivity before retrying.') from None
                raise
            rejected = isinstance(error, ssh.RemoteFailure)
            result = None
        if isinstance(result, dict) and 'capacity_bytes' not in result and 'reserve_bytes' not in result:
            # A bridge from before #1937 reports only the batch limit and applies the defaults.
            result = {**result, 'capacity_bytes': SPOOL_DEFAULT_CAPACITY_BYTES, 'reserve_bytes': SPOOL_DEFAULT_RESERVE_BYTES}
        detail = f'{host_id} batch_limit_bytes={limit} capacity_bytes={capacity} reserve_bytes={reserve}'
        if (result != expected or result['configured'] is not True or type(result['version']) is not int
                or any(type(result[key]) is not int for key in ('batch_limit_bytes', 'capacity_bytes', 'reserve_bytes'))):
            # The bridge lock serializes this observation with the original request.
            # A lost receipt must never cause a second configuration mutation.
            try:
                observed = ssh.call(h, {'action': 'spool-config-status'}, timeout=10, lifecycle_blocking=False)
            except Exception:
                observed = None
            if isinstance(observed, dict) and 'capacity_bytes' not in observed and 'reserve_bytes' not in observed:
                observed = {**observed, 'capacity_bytes': SPOOL_DEFAULT_CAPACITY_BYTES, 'reserve_bytes': SPOOL_DEFAULT_RESERVE_BYTES}
            if (isinstance(observed, dict) and type(observed.get('version')) is int and observed['version'] == 1
                    and type(observed.get('batch_limit_bytes')) is int
                    and 16*1024 <= observed['batch_limit_bytes'] <= 1024*1024
                    and type(observed.get('capacity_bytes')) is int and type(observed.get('reserve_bytes')) is int
                    and type(observed.get('active')) is bool):
                detail += (f" observed_batch_limit_bytes={observed['batch_limit_bytes']} observed_capacity_bytes={observed['capacity_bytes']}"
                           f" observed_reserve_bytes={observed['reserve_bytes']} active={observed['active']}")
            else:
                observed = None
                detail += ' target state unverified'
            if (rejected or observed is None or not observed['active'] or observed['batch_limit_bytes'] != limit
                    or observed['capacity_bytes'] != capacity or observed['reserve_bytes'] != reserve):
                audit(s, 'configure agent spool failed', detail)
                s.commit()
                raise HTTPException(502, 'Target did not confirm the requested spool configuration. Check collector state before retrying.')
            detail += ' verified by readback'
        s.merge(Setting(key='spool:'+host_id, value={'version': 1, 'batch_limit_bytes': limit, 'capacity_bytes': capacity, 'reserve_bytes': reserve}))
        audit(s, 'configure agent spool', detail)
        s.commit()
    return expected

class ReconcileInput(BaseModel):
    verified_target_state:bool=False
    verified_ai_receipts:bool=False
@app.post('/api/operations/jobs/{job_id}/reconcile')
def reconcile_job(job_id:str,body:ReconcileInput,user=Depends(admin_user)):
    with Session() as s:
        job=s.get(Job,job_id)
        if not job:raise HTTPException(404,'Job not found')
        host_id=job.host_id;advisory=job.action in worker.ADVISORY_PLAN_ACTIONS
    if advisory:
        if not body.verified_ai_receipts:raise HTTPException(400,'Review the retained AI run, call usage, and spend reservation before reconciling an interrupted advisory plan')
    elif not body.verified_target_state:raise HTTPException(400,'Review the target state before reconciling an interrupted worker')
    with host_change(host_id,allow_quarantined=True),Session() as s:
        job=s.get(Job,job_id);h=host_or_404(s,host_id)
        if job.state not in operations.QUARANTINE_STATES:raise HTTPException(409,'Only running or recovery-required jobs require reconciliation')
        if not advisory and _operation_call(h,{'action':'operation-status'}).get('busy'):raise HTTPException(409,'Target operation is still running')
        if job.action in ('release-plan','release-upgrade'):
            plan=s.get(worker.releases.ReleasePlan,job.payload.get('plan_id'))
            if plan:plan.state='interrupted'
        job.state='interrupted'
        note=('Operator reviewed retained AI run, call usage, and spend reservation after worker interruption; the advisory request was not replayed'
            if advisory else 'Operator reviewed target after worker interruption; operation was not automatically replayed')
        # Preserve the original reason and as much receipt evidence as fits.
        suffix = ('\n' if job.output else '') + note
        job.output = (job.output or '').encode()[:48000-len(suffix.encode())].decode(errors='ignore') + suffix
        audit(s,'reconcile job',user['username']+' '+job_id);s.commit()
    return {'ok':True}


# Administrator-only release plans expose configuration diffs and authorize reboots.
from . import releases

@app.get('/api/hosts/{host_id}/release-blockers')
def release_blockers(host_id:str,user=Depends(admin_user)):
    """Only the fields needed to resolve a release conflict, never job output or payloads."""
    with Session() as s:
        host_or_404(s,host_id)
        jobs=s.scalars(select(Job).where(Job.host_id==host_id,Job.state.in_(('queued','running')))
                      .order_by(Job.state.desc(),Job.created,Job.id).limit(101)).all()
        busy=any(job.state=='running' for job in jobs)
        rows=[]
        waiting=set()
        cfg=config(s)
        reason='workspace_paused' if cfg['ai_integration_paused'] else 'server_ai_off' if not cfg['ai_enabled'] else 'server_paused'
        now=time.time()
        for job in jobs[:100]:
            queued=job.state=='queued'
            paused=queued and worker.ai_plan_waiting(s,job,waiting)
            priority=queued and job.next_at==worker.RUN_NEXT
            rows.append({'id':job.id,'action':job.action,'state':job.state,'created':job.created,
                         'ai_wait':reason if paused else None,'priority':priority,
                         'next_at':job.next_at if queued and job.next_at>now else None,
                         'can_prioritize':queued and not busy and not paused and not priority and job.next_at<=now})
        return {'jobs':rows,'more':len(jobs)>100,'busy':busy}


@app.post('/api/hosts/{host_id}/release-blockers/{job_id}/run-next')
def prioritize_release_blocker(host_id:str,job_id:str,user=Depends(admin_user)):
    """Promote an existing eligible job. Only the regular worker can claim it."""
    with host_change(host_id),Session() as s:
        job=s.get(Job,job_id)
        if not job or job.host_id!=host_id:raise HTTPException(404,'Operation not found on this server')
        if job.state!='queued' or job.next_at>time.time() or worker.ai_plan_waiting(s,job):
            raise HTTPException(409,'This operation is running, finished or waiting for policy. Refresh the queue.')
        changed=s.execute(update(Job).where(Job.host_id==host_id,Job.id==job_id,
                          Job.state=='queued',Job.next_at==job.next_at).values(next_at=worker.RUN_NEXT)).rowcount
        if changed!=1:raise HTTPException(409,'Queue changed. Refresh the queue.')
        audit(s,'prioritize queued operation',user['username']+' '+host_id+' '+job_id)
        s.commit()
    return {'ok':True}


@app.get('/api/hosts/{host_id}/releases')
def release_plans(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id)
        rows=s.scalars(select(releases.ReleasePlan).where(releases.ReleasePlan.host_id==host_id).order_by(releases.ReleasePlan.created.desc()).limit(20))
        return [{'id':r.id,'state':r.state,'created':r.created,'job_id':r.job_id,'error':r.error} for r in rows]

@app.post('/api/hosts/{host_id}/releases')
def plan_release(host_id:str,user=Depends(admin_user)):
    with host_change(host_id),Session() as s:
        h=host_or_404(s,host_id)
        required='/usr/local/lib/mrpatchy/release.py'
        if h.baseline.get(required)!=hashlib.sha256((ssh.TARGET/'release.py').read_bytes()).hexdigest():
            raise HTTPException(409,'Finish / verify installation to install the current release runner first')
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.state.in_(['queued','running'])).limit(1)):
            raise HTTPException(409,'Wait for existing host operations before preparing a release plan')
        row_id=str(uuid.uuid4())
        payload={'plan_id':row_id,'_host_revision':h.lifecycle_revision}
        # Freeze the model route so a later settings change cannot redirect this plan's reviews (#1939).
        try:ai_route=None if package_backend.is_rpm(h.inventory) else releases.frozen_route(s)
        except ValueError as error:raise HTTPException(409,str(error)) from error
        if ai_route:payload['ai_route']=ai_route
        row=releases.ReleasePlan(id=row_id,host_id=host_id)
        job=Job(id=str(uuid.uuid4()),host_id=host_id,action='release-plan',payload=payload)
        row.job_id=job.id;s.add_all([row,job]);audit(s,'plan distribution upgrade',user['username']+' '+host_id);s.commit()
        return {'plan_id':row.id,'job_id':job.id}

@app.get('/api/hosts/{host_id}/releases/{plan_id}')
def release_plan(host_id:str,plan_id:str,user=Depends(admin_user)):
    with Session() as s:
        row=s.get(releases.ReleasePlan,plan_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Release plan not found')
        return releases.public(row)

class ReleaseDecision(BaseModel):
    decision:str=Field(pattern='^(go|no-go)$')
    digest:str=Field(pattern='^[a-f0-9]{64}$')

@app.post('/api/hosts/{host_id}/releases/{plan_id}/decision')
def decide_release(host_id:str,plan_id:str,body:ReleaseDecision,user=Depends(admin_user)):
    with host_change(host_id),Session() as s:
        host_or_404(s,host_id);row=s.get(releases.ReleasePlan,plan_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Release plan not found')
        plan=releases.body(row)
        if body.digest!=row.digest or releases.digest(releases.canonical(plan))!=row.digest:raise HTTPException(409,'Plan changed; review it again')
        if body.decision=='no-go':
            if row.state not in ('ready','blocked'):raise HTTPException(409,'Only an unapproved completed plan can be declined')
            row.state='declined';audit(s,'decline distribution upgrade',user['username']+' '+row.id);s.commit();return {'state':row.state}
        if row.state=='approved':
            job=s.get(Job,row.job_id)
            if not job or job.state not in ('queued','running'):
                raise HTTPException(409,'Approved operation is no longer pending; prepare a new release plan')
            return {'state':row.state,'job_id':row.job_id}
        if row.state!='ready' or plan.get('blockers'):raise HTTPException(409,'Resolve every blocker and regenerate the plan before GO')
        if plan['expires']<time.time():raise HTTPException(409,'Plan expired; regenerate it')
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Wait for existing host operations before GO')
        job=Job(id=str(uuid.uuid4()),host_id=host_id,action='release-upgrade',payload={'_host_revision':s.get(Host,host_id).lifecycle_revision,'plan_id':row.id,'digest':row.digest,'_actor':user['username']})
        row.job_id=job.id;row.state='approved';s.add(job);audit(s,'approve distribution upgrade',user['username']+' '+row.id+' '+row.digest);s.commit()
        return {'state':row.state,'job_id':job.id}


@app.get('/api/schedules/insights')
def patch_insights_view(offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .patch_insights import dashboard
    if not 0<=offset<=2147483647:raise HTTPException(400,'Invalid offset')
    with Session() as s:return dashboard(s,offset)


@app.post('/api/schedules/preview')
def patch_conflicts(body:scheduling.ScheduleInput,exclude:str='',user=Depends(admin_user)):
    from .patch_insights import conflicts
    with Session() as s:return conflicts(s,body.model_dump(),exclude)


@app.get('/api/schedules')
def patch_schedules(user=Depends(admin_user)):
    from .schedule_settings import snapshot
    with Session() as s:
        return {**snapshot(s, time.time()), 'runs': scheduling.recent_results(s)}

@app.get('/api/schedules/{schedule_id}/eligibility')
def schedule_eligibility(schedule_id:str,host_id:str,revision:int=Query(ge=1),user=Depends(admin_user)):
    from .patch_insights import gate_preview
    with Session() as s:
        schedule=s.get(scheduling.PatchSchedule,schedule_id)
        if not schedule:raise HTTPException(404,'Schedule no longer exists')
        if schedule.revision!=revision:raise HTTPException(409,'Schedule changed. Reload Patch schedules.')
        host=host_or_404(s,host_id)
        if host.deleted_at or not (schedule.policy['all_hosts'] or host_id in schedule.policy['host_ids']):
            raise HTTPException(404,'Server outside schedule scope')
        return gate_preview(s,schedule,host,time.time())

@app.get('/api/schedules/calendar')
def patch_calendar(start:float,end:float,user=Depends(admin_user)):
    with Session() as s: return {'events':scheduling.calendar(s,start,end)}

@app.get('/api/schedules/results')
def patch_schedule_results(event_id:str,host_id:str='',offset:DatabaseInteger=0,limit:int=20,user=Depends(viewer_user)):
    if user['role'] != 'admin' and not host_id: raise HTTPException(403,'Select a server to view its scheduled results')
    with Session() as s:
        if host_id:
            host_or_404(s,host_id);require_host_read(s,host_id,user)
        return scheduling.event_results(s,event_id,host_id,offset,limit)

@app.post('/api/schedules')
def create_patch_schedule(body:scheduling.ScheduleInput,user=Depends(admin_user)):
    with scheduling.Lock('patch-schedules'),Session() as s:
        return scheduling.save(s,body,None,user['username'])

@app.put('/api/schedules/{schedule_id}')
def update_patch_schedule(schedule_id:str,body:scheduling.ScheduleInput,user=Depends(admin_user)):
    with scheduling.Lock('patch-schedules'),Session() as s:
        return scheduling.save(s,body,schedule_id,user['username'])

class ScheduleRevision(BaseModel): revision:int=Field(ge=1)

@app.delete('/api/schedules/{schedule_id}')
def delete_patch_schedule(schedule_id:str,body:ScheduleRevision,user=Depends(admin_user)):
    with scheduling.Lock('patch-schedules'),Session() as s:
        row=s.get(scheduling.PatchSchedule,schedule_id)
        if not row: raise HTTPException(404,'Schedule not found')
        if row.revision!=body.revision: raise HTTPException(409,'Schedule changed; reload before deleting')
        scheduling.cancel_pending(s,schedule_id,'Schedule deleted')
        s.delete(row);audit(s,'delete patch schedule',user['username']+' '+schedule_id);s.commit()
    return {'ok':True}

@app.get('/api/ai/triage/timings')
def ai_triage_timings(limit: int = ai_runs.TIMING_SUMMARY_RUN_LIMIT, purpose: str = 'triage',
                      host_id: str | None = None, user=Depends(admin_user)):
    if not 1 <= limit <= ai_runs.TIMING_SUMMARY_RUN_LIMIT:
        raise HTTPException(400, 'Invalid timing sample limit')
    if purpose not in ai_runs.TIMING_SUMMARY_PURPOSES:
        raise HTTPException(400, 'Invalid timing summary activity')
    with Session() as s:
        if host_id is not None:
            host_id = host_or_404(s, host_id, options=[load_only(Host.id)]).id
        return ai_runs.triage_timing_summary(s, limit, purpose, host_id=host_id)


@app.get('/api/ai/runs')
def ai_run_list(purpose:str='',host_id:str='',offset:DatabaseInteger=0,limit:int=50,state:str='',user=Depends(admin_user)):
    if (purpose not in ('','triage','update_scoring','connection_test','release_configuration','security_plan','worker')
            or state not in ('','running','complete','error','deferred','interrupted')
            or offset<0 or not 1<=limit<=100):
        raise HTTPException(400,'Invalid log filter')
    with Session() as s:
        query=select(ai_runs.AIRun)
        if purpose:query=query.where(ai_runs.AIRun.purpose==purpose)
        if state:query=query.where(ai_runs.AIRun.state==state)
        if host_id:
            host_or_404(s,host_id)
            query=query.where(ai_runs.runs_for_host(host_id))
        rows=list(s.scalars(query.order_by(ai_runs.AIRun.started.desc(),ai_runs.AIRun.id).offset(offset).limit(limit+1)))
        receipts=ai_runs.call_receipts(s,[r.id for r in rows[:limit]])
        shared=ai_runs.shared_run_ids(s,[r.id for r in rows[:limit]])
        return {'items':[object_dict(r)|{'cost':ai_runs.cost_summary(r,receipts[r.id]),
            'shared_batch':r.id in shared} for r in rows[:limit]],'more':len(rows)>limit}

@app.get('/api/ai/runs/{run_id}')
def ai_run_detail(run_id:str,host_id:str='',user=Depends(admin_user)):
    with Session() as s:
        row=s.get(ai_runs.AIRun,run_id)
        if host_id:
            host_or_404(s,host_id)
            linked=row and (row.host_id==host_id or s.scalar(select(ai_runs.AIRunHost.run_id).where(ai_runs.AIRunHost.run_id==run_id,ai_runs.AIRunHost.host_id==host_id)) or s.scalar(select(update_scores.UpdateScore.id).where(update_scores.UpdateScore.run_id==run_id,update_scores.UpdateScore.host_id==host_id)))
            if not linked:raise HTTPException(404,'AI run not linked to this server')
        if not row:raise HTTPException(404,'AI run not found')
        receipts=ai_runs.call_receipts(s,[row.id])[row.id]
        return object_dict(row)|{'shared_batch':row.id in ai_runs.shared_run_ids(s,[row.id]),'cost':ai_runs.cost_summary(row,receipts), 'api_calls':[object_dict(r) for r in receipts],
            'events':[object_dict(r) for r in s.scalars(select(ai_runs.AIEvent).where(ai_runs.AIEvent.run_id==run_id).order_by(ai_runs.AIEvent.id))]}

@app.post('/api/investigations/blocked/retry')
def retry_blocked_investigations(user=Depends(admin_user)):
    """Re-queue investigations blocked under the current AI configuration (#934).

    Uses the ``ai-triage``/``configuration-blocked`` notification predicate and
    single-item retry semantics. Sends no provider request: the scheduler still
    applies enablement, pause, lifecycle, data sharing and shared admission.
    """
    return _retry_blocked_investigations(user)

@app.get('/api/hosts/{host_id}/investigations/blocked')
def host_blocked_investigations(host_id:str,user=Depends(admin_user)):
    """Count one server's investigations blocked under the current AI configuration (#946).

    ``admission_mode`` lets the server tab's retry help name only the saved
    mode's usage controls, as the fleet status does (#2789)."""
    from . import triage_block_notifications as blocked
    with Session() as s:
        host_or_404(s,host_id);cfg=config(s)
        return {'blocked':blocked.blocked_count(s,time.time(),host_id)[0] if cfg.get('ai_enabled') else 0,
                'admission_mode':cfg['ai_control_mode']}

@app.post('/api/hosts/{host_id}/investigations/blocked/retry')
def retry_host_blocked_investigations(host_id:str,user=Depends(admin_user)):
    """Re-queue one server's blocked investigations with the fleet action's semantics (#946)."""
    with Session() as s:host_or_404(s,host_id)
    return _retry_blocked_investigations(user,host_id)

def _retry_blocked_investigations(user,host_id=None):
    from . import ai_retry_wording,triage_block_notifications as blocked
    lock=worker.Lock('ai-triage')
    if not _admin_triage_lock(lock):raise HTTPException(409,'An investigation is running. Retry when it finishes.')
    try:
        with Session() as s:
            now=time.time()
            candidates=blocked.retry_candidates(s,now,host_id=host_id) if config(s).get('ai_enabled') else []
            retried=0
            if candidates:
                try:
                    with host_lifecycle.activity([host for _,host in candidates],'queue'):
                        # Drop the pre-lock read transaction so MySQL repeatable-read
                        # cannot hide a concurrent approval or retry.
                        s.rollback()
                        mode=config(s)['ai_control_mode']
                        retried=blocked.retry(s,[row_id for row_id,_ in candidates],time.time(),mode)
                        if retried:audit(s,'retry blocked AI investigations',user['username']+' re-queued '+str(retried)+' blocked investigation(s)'+(' on '+host_id if host_id else ''))
                        s.commit()
                except (host_lifecycle.Busy,host_lifecycle.Inactive) as error:raise HTTPException(409,str(error)) from None
            cfg=config(s)
            remaining=blocked.blocked_count(s,time.time(),host_id)[0] if cfg.get('ai_enabled') else 0
        plural='' if retried==1 else 's'
        detail=(f'{retried} blocked investigation{plural} queued. '+ai_retry_wording.still_applies(cfg['ai_control_mode']) if retried
            else 'No investigation can be retried now under the current AI configuration.')
        if remaining:detail+=f' {remaining} still blocked (running, waiting for provider Retry-After, or beyond this batch).'
        return {'retried':retried,'remaining':remaining,'detail':detail}
    finally:lock.release()

@app.post('/api/investigations/{behavior_id}/retry')
def retry_investigation(behavior_id:str,user=Depends(admin_user)):
    from . import ai_claims
    lock=worker.Lock('ai-triage')
    if not _admin_triage_lock(lock):raise HTTPException(409,'An investigation is running. Retry when it finishes.')
    try:
        with Session() as s:
            claim=s.get(ai_claims.Claim,behavior_id)
            if claim and claim.expires>time.time():raise HTTPException(409,'This investigation is running. Retry when it finishes.')
            row=s.get(Behavior,behavior_id)
            if not row or row.approved or row.verdict not in ('error','pending'):raise HTTPException(409,'Only unapproved failed/pending investigations can be retried')
            with host_lifecycle.activity([row.host_id],'queue'):
                from . import ai_retry
                try:ai_retry.manual(s,row)
                except ValueError as error:raise HTTPException(409,str(error)) from None
                from .ai_retry_wording import still_applies
                from .triage_block_notifications import retry_analysis
                mode=config(s)['ai_control_mode']
                row.attempted=0;row.verdict='pending';row.analysis=retry_analysis(mode)
                audit(s,'retry AI investigation',user['username']+' '+row.id);s.commit()
        return {'ok':True,'detail':'Investigation queued. AI must be enabled and a worker available. '+still_applies(mode)}
    finally:lock.release()

@app.get('/api/package-history')
def package_history_list(host_id:str='',q:str='',offset:DatabaseInteger=0,limit:int=100,user=Depends(viewer_user)):
    if offset<0 or not 1<=limit<=200:raise HTTPException(400,'Invalid history pagination')
    with Session() as s:
        query=readable_host_records(select(package_history.PackageEvent),package_history.PackageEvent.host_id,user)
        if host_id:
            host_or_404(s,host_id);require_host_read(s,host_id,user)
            query=query.where(package_history.PackageEvent.host_id==host_id)
        if q:query=query.where(package_history.PackageEvent.name.contains(q[:200],autoescape=True))
        rows=list(s.scalars(query.order_by(package_history.PackageEvent.recorded.desc(),package_history.PackageEvent.id.desc()).offset(offset).limit(limit+1)))
        saved=update_scores.historical_cache(s,[(r.host_id,r.name,v) for r in rows[:limit] if r.action=='version_changed' for v in r.after])
        return {'items':[object_dict(r)|{'assessment':update_scores.historical(s,r.host_id,r.name,r.after,r.before,r.observed,cache=saved) if r.action=='version_changed' else None} for r in rows[:limit]],'more':len(rows)>limit}


@app.get('/api/security/coverage')
def fleet_security_coverage(offset:DatabaseInteger=0,limit:int=50,q:str='',user=Depends(admin_user)):
    from . import security_coverage
    if offset<0 or not 1<=limit<=100 or len(q)>200:raise HTTPException(400,'Invalid coverage pagination or search')
    with Session() as s:return security_coverage.page(s,offset,limit,q)

class SecurityScanInput(BaseModel):
    paths:list[str]=Field(min_length=1,max_length=16)

@app.get('/api/hosts/{host_id}/security')
def security_status(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id)
        row=s.scalar(select(incidents.Scan).where(incidents.Scan.host_id==host_id).order_by(incidents.Scan.created.desc()).limit(1))
        if row:return {'scan_id':row.id,**row.report}
        legacy=s.get(Setting,'security-scan:'+host_id)
        return legacy.value if legacy else {'state':'not_scanned','findings':[],'gaps':['No security scan has completed']}

def validate_scan_paths(paths):
    from .scan_paths import canonical
    for path in paths:
        if not canonical(path,allow_root=True):raise ValueError('Invalid scan directory')

@app.post('/api/hosts/{host_id}/security')
def security_scan_queue(host_id:str,body:SecurityScanInput,user=Depends(admin_user)):
    validate_scan_paths(body.paths)
    with worker.Lock('security-scan-queue'):
        with Session() as s:
            host_or_404(s,host_id)
            pending=s.scalar(select(Job).where(Job.host_id==host_id,Job.action.in_(['security-scan','yara-scan','execution-scan']),Job.state.in_(['queued','running'])))
            if pending:raise HTTPException(409,'A security scan is already queued or running')
            return {'job_id':worker.enqueue(s,host_id,'security-scan',body.model_dump())}

class YaraScanInput(SecurityScanInput):
    bundle_id:str=Field(pattern=r'^[A-Za-z0-9_-]{1,64}$')

@app.post('/api/hosts/{host_id}/security/yara')
def yara_scan_queue(host_id:str,body:YaraScanInput,user=Depends(admin_user)):
    validate_scan_paths(body.paths)
    with worker.Lock('security-scan-queue'),Session() as s:
        host_or_404(s,host_id)
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['security-scan','yara-scan','execution-scan']),Job.state.in_(['queued','running'])).limit(1)):
            raise HTTPException(409,'A security scan is already queued or running')
        return {'job_id':worker.enqueue(s,host_id,'yara-scan',body.model_dump())}

class ExecutionScanPolicy(SecurityScanInput):
    enabled:bool=False
    debounce_seconds:int=Field(default=30,ge=15,le=300)
    cooldown_minutes:int=Field(default=15,ge=5,le=60)
    max_per_hour:int=Field(default=4,ge=1,le=12)
    expected_revision:str=Field(default='',max_length=36)
    reason:str=Field(min_length=10,max_length=4000)

@app.get('/api/hosts/{host_id}/security/execution-scans')
def execution_scan_status(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from . import execution_scans
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(execution_scans.Trigger).where(execution_scans.Trigger.host_id==host_id).order_by(execution_scans.Trigger.created.desc(),execution_scans.Trigger.id).offset(offset).limit(21)))
        return execution_scans.status(s,host_id)|{'items':[object_dict(row) for row in rows[:20]],'more':len(rows)>20}

@app.put('/api/hosts/{host_id}/security/execution-scans')
def execution_scan_policy_save(host_id:str,body:ExecutionScanPolicy,user=Depends(admin_user)):
    from . import execution_scans
    with host_change(host_id,allow_quarantined=True),worker.Lock('security-scan-queue'),Session() as s:
        host=host_or_404(s,host_id);value=execution_scans.save(s,host,body,user['username']);s.commit()
        return value

class ScannerRecordExport(BaseModel):
    reason:str=Field(min_length=10,max_length=4000)

@app.post('/api/hosts/{host_id}/security/export')
def export_scanner_record(host_id:str,body:ScannerRecordExport,user=Depends(admin_user)):
    from . import scanner_records,response_records
    reason=body.reason.strip()
    if len(reason)<10:raise ValueError('Provide a meaningful export reason')
    with host_change(host_id,allow_quarantined=True,allow_inactive=True),Session() as s:
        host=host_or_404(s,host_id)
        try:identifier,data,digest=scanner_records.build(s,host,user['username'],reason)
        except response_records.ExportLimit as error:raise HTTPException(413,str(error).replace('Response','Scanner')) from None
        audit(s,'scanner record exported',host_id+' '+identifier+' '+digest+' '+user['username']);s.commit()
        return Response(data,media_type='application/json',headers={
            'Content-Disposition':'attachment; filename="mrpatchy-scanner-'+identifier+'.json"',
            'X-Scanner-Record-SHA256':digest,'Cache-Control':'no-store'})

@app.get('/api/hosts/{host_id}/security/history')
def security_history(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(incidents.Scan).where(incidents.Scan.host_id==host_id).order_by(incidents.Scan.created.desc(),incidents.Scan.id).offset(offset).limit(21)))
        return {'items':[object_dict(r) for r in rows[:20]],'more':len(rows)>20}

@app.get('/api/hosts/{host_id}/security/incidents')
def security_incidents(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(incidents.Incident).where(incidents.Incident.host_id==host_id).order_by(incidents.Incident.updated.desc(),incidents.Incident.id).offset(offset).limit(21)))
        return {'items':[object_dict(r)|{'plans':[object_dict(p) for p in s.scalars(select(incidents.Plan).where(incidents.Plan.incident_id==r.id).order_by(incidents.Plan.created.desc()).limit(10))]} for r in rows[:20]],'more':len(rows)>20}

class EvidenceApproval(BaseModel):
    snapshot_digest:str
    reason:str=Field(min_length=10,max_length=4000)
    confirmation:str

@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/preservation')
def prepare_evidence_copy(host_id:str,incident_id:str,user=Depends(admin_user)):
    from . import evidence_vault as vault
    with host_change(host_id),Session() as s:
        row=vault.incident(s,host_id,incident_id)
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['evidence-prepare','evidence-preserve','evidence-status']),Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Evidence work is already pending')
        return {'job_id':worker.enqueue(s,host_id,'evidence-prepare',{'incident_id':row.id,'evidence_digest':incidents.digest(row.evidence)})}

@app.get('/api/hosts/{host_id}/security/evidence-copies')
def evidence_copies(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .evidence_vault import EvidenceCopy
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(EvidenceCopy).where(EvidenceCopy.host_id==host_id).order_by(EvidenceCopy.created.desc(),EvidenceCopy.id).offset(offset).limit(21)))
        return {'items':[object_dict(r)|{'snapshot_digest':incidents.digest(r.snapshot)} for r in rows[:20]],'more':len(rows)>20}

@app.post('/api/hosts/{host_id}/security/evidence-copies/{copy_id}/execute')
def approve_evidence_copy(host_id:str,copy_id:str,body:EvidenceApproval,user=Depends(admin_user)):
    from . import evidence_vault as vault
    if body.confirmation!='PRESERVE':raise ValueError('Type PRESERVE to approve copying evidence; the original remains in place')
    if len(body.reason.strip())<10:raise ValueError('Provide a meaningful preservation reason')
    with host_change(host_id),Session() as s:
        copy=s.get(vault.EvidenceCopy,copy_id)
        if not copy or copy.host_id!=host_id:raise HTTPException(404,'Evidence operation not found')
        row=vault.incident(s,host_id,copy.incident_id)
        if copy.state!='prepared' or time.time()-copy.created>900 or incidents.digest(copy.snapshot)!=body.snapshot_digest or incidents.digest(row.evidence)!=copy.evidence_digest:raise HTTPException(409,'Preparation expired, changed or was already approved')
        copy.state='queued';copy.actor=user['username'];copy.reason=body.reason.strip();copy.expires=time.time()+300
        job_id=worker.enqueue(s,host_id,'evidence-preserve',{'copy_id':copy.id})
        audit(s,'evidence preservation approved',host_id+' '+copy.id+' '+copy.actor+' '+copy.reason);s.commit()
        return {'job_id':job_id,'original_not_removed':True}

@app.post('/api/hosts/{host_id}/security/evidence-copies/{copy_id}/status')
def reconcile_evidence_copy(host_id:str,copy_id:str,user=Depends(admin_user)):
    from .evidence_vault import EvidenceCopy
    with host_change(host_id),Session() as s:
        copy=s.get(EvidenceCopy,copy_id)
        if not copy or copy.host_id!=host_id:raise HTTPException(404,'Evidence operation not found')
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['evidence-preserve','evidence-status']),Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Evidence work is still pending')
        return {'job_id':worker.enqueue(s,host_id,'evidence-status',{'copy_id':copy.id})}

@app.post('/api/hosts/{host_id}/security/evidence-copies/{copy_id}/acquire')
def acquire_evidence_copy(host_id:str,copy_id:str,body:EvidenceApproval,user=Depends(admin_user)):
    from . import evidence_archive as archive
    from .evidence_vault import EvidenceCopy,EvidenceArchive
    if body.confirmation!='ACQUIRE':raise ValueError('Type ACQUIRE to approve transferring preserved file contents to the controller')
    if len(body.reason.strip())<10:raise ValueError('Provide a meaningful acquisition reason')
    with host_change(host_id),Session() as s:
        host=host_or_404(s,host_id);copy=s.get(EvidenceCopy,copy_id)
        if not copy or copy.host_id!=host_id:raise HTTPException(404,'Evidence operation not found')
        if copy.state!='preserved' or incidents.digest(copy.snapshot)!=body.snapshot_digest:raise HTTPException(409,'A matching preserved snapshot is required')
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['evidence-acquire','evidence-archive-status']),Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Evidence acquisition work is already pending')
        now=time.time();row=EvidenceArchive(id=str(uuid.uuid4()),host_id=host_id,copy_id=copy.id,created=now,state='queued',snapshot=copy.snapshot,fingerprint=host.fingerprint,actor=user['username'],reason=body.reason.strip(),expires=now+300)
        s.add(row);archive.observe(s,row,'approved')
        job_id=worker.enqueue(s,host_id,'evidence-acquire',{'archive_id':row.id})
        return {'job_id':job_id,'archive_id':row.id}

@app.get('/api/hosts/{host_id}/security/evidence-archives')
def evidence_archives(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .evidence_vault import EvidenceArchive,ArchiveObservation
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(EvidenceArchive).where(EvidenceArchive.host_id==host_id).order_by(EvidenceArchive.created.desc(),EvidenceArchive.id).offset(offset).limit(21)))
        items=[]
        for row in rows[:20]:
            latest=s.scalar(select(ArchiveObservation).where(ArchiveObservation.archive_id==row.id).order_by(ArchiveObservation.created.desc(),ArchiveObservation.id).limit(1))
            items.append(object_dict(row)|{'last_observation':object_dict(latest) if latest else None})
        return {'items':items,'more':len(rows)>20}

@app.get('/api/hosts/{host_id}/security/evidence-archives/{archive_id}/history')
def evidence_archive_history(host_id:str,archive_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .evidence_vault import EvidenceArchive,ArchiveObservation
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=s.get(EvidenceArchive,archive_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Evidence acquisition not found')
        rows=list(s.scalars(select(ArchiveObservation).where(ArchiveObservation.archive_id==row.id,ArchiveObservation.host_id==host_id).order_by(ArchiveObservation.created.desc(),ArchiveObservation.id).offset(offset).limit(21)))
        return {'items':[object_dict(r) for r in rows[:20]],'more':len(rows)>20}

@app.post('/api/hosts/{host_id}/security/evidence-archives/{archive_id}/status')
def verify_evidence_archive(host_id:str,archive_id:str,user=Depends(admin_user)):
    from .evidence_vault import EvidenceArchive
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=s.get(EvidenceArchive,archive_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Evidence acquisition not found')
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['evidence-acquire','evidence-archive-status']),Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Evidence acquisition work is still pending')
        return {'job_id':worker.enqueue(s,host_id,'evidence-archive-status',{'archive_id':row.id,'_actor':user['username']})}

def response_row(s,host_id,quarantine_id):
    from .quarantine import Quarantine
    row=s.get(Quarantine,quarantine_id)
    if not row or row.host_id!=host_id:raise HTTPException(404,'File response not found')
    return row

class ResponseRecordExport(BaseModel):
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    reason:str=Field(min_length=10,max_length=4000)

class ResponseServiceHealth(BaseModel):
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    units:list[str]=Field(min_length=1,max_length=16)
    reason:str=Field(min_length=10,max_length=4000)
    baseline_id:str=Field(default='',max_length=36)

@app.get('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-health')
def response_service_health_history(host_id:str,quarantine_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .response_health import Observation
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=response_row(s,host_id,quarantine_id)
        rows=list(s.scalars(select(Observation).where(Observation.host_id==host_id,Observation.quarantine_id==row.id).order_by(Observation.created.desc(),Observation.id).offset(offset).limit(21)))
        return {'items':[object_dict(item)|{'report_digest':incidents.digest(item.report)} for item in rows[:20]],'more':len(rows)>20}

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-health')
def observe_response_service_health(host_id:str,quarantine_id:str,body:ResponseServiceHealth,user=Depends(admin_user)):
    from . import response_health,quarantine
    response_health.response_service_units(body.units);reason=body.reason.strip()
    if len(reason)<10:raise ValueError('Provide a meaningful service review reason')
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=response_row(s,host_id,quarantine_id)
        if row.fingerprint!=host.fingerprint or incidents.digest(row.plan)!=body.plan_digest or row.state in ('queued','restore_queued'):raise HTTPException(409,'Response scope changed; refresh before checking services')
        if operations.host_quarantined(s,host_id,response_id=row.id,read_only_response_id=row.id,service_response_id=row.id):raise HTTPException(409,'Another operation or response requires reconciliation')
        deferred=select(Job.id).where(Job.host_id==host_id,Job.action=='response-service-health',Job.state=='queued',Job.payload['_service_watch'].as_boolean()==True)
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(quarantine.ACTIONS),Job.state.in_(['queued','running']),Job.id.not_in(deferred)).limit(1)):raise HTTPException(409,'Response work is pending; wait before checking services')
        previous=response_health.baseline(s,host,row,body.baseline_id,body.units) if body.baseline_id else None
        payload={'quarantine_id':row.id,**response_health.binding(s,host,row),'units':body.units,'reason':reason,'baseline_id':body.baseline_id,
                 'baseline_digest':incidents.digest(previous.report) if previous else '', '_actor':user['username']}
        return {'job_id':worker.enqueue(s,host_id,response_health.ACTION,payload),'read_only':True}

class ServiceWatchInput(BaseModel):
    expected_revision:str=Field(default='',max_length=36)
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    enabled:bool=False
    interval_minutes:int=Field(default=15,ge=5,le=1440)
    pause_on_problem:bool=False
    baseline_id:str=Field(default='',max_length=36)
    report_digest:str=Field(default='',max_length=64)
    reason:str=Field(min_length=10,max_length=4000)

@app.get('/api/hosts/{host_id}/security/service-monitor')
def service_monitor_status(host_id:str,user=Depends(admin_user)):
    from . import service_monitor
    with Session() as s:
        host_or_404(s,host_id);status=service_monitor.assessment(s,host_id);status.pop('eligible')
        pending=s.scalar(select(Job).where(Job.host_id==host_id,Job.action=='response-service-health',Job.payload['_service_watch'].as_boolean()==True,Job.state.in_(['queued','running'])).order_by(Job.created).limit(1))
        return status|{'pending':{'id':pending.id,'state':pending.state} if pending else None,'server_changes_paused':operations.host_quarantined(s,host_id)}

@app.get('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-watch')
def get_service_watch(host_id:str,quarantine_id:str,user=Depends(admin_user)):
    from . import service_monitor
    with Session() as s:
        row=response_row(s,host_id,quarantine_id);host=host_or_404(s,host_id);watch=s.get(service_monitor.Watch,row.id)
        if watch and watch.host_id!=host_id:raise HTTPException(404,'Service watch not found')
        return service_monitor.view(watch)|{'scope_current':service_monitor.current(s,host,row,watch)}

@app.put('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-watch')
def save_service_watch(host_id:str,quarantine_id:str,body:ServiceWatchInput,user=Depends(admin_user)):
    from . import service_monitor
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=response_row(s,host_id,quarantine_id)
        if incidents.digest(row.plan)!=body.plan_digest:raise HTTPException(409,'File response changed; refresh before saving')
        watch=service_monitor.save(s,host,row,body,user['username']);s.commit()
        return service_monitor.view(watch)

class ServicePauseReview(BaseModel):
    expected_revision:str=Field(max_length=36)
    confirmation:str=Field(max_length=40)
    observation_id:str=Field(default='',max_length=36)
    report_digest:str=Field(default='',max_length=64)
    reason:str=Field(min_length=10,max_length=4000)

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/service-watch/release')
def release_service_pause(host_id:str,quarantine_id:str,body:ServicePauseReview,user=Depends(admin_user)):
    from . import service_monitor
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=response_row(s,host_id,quarantine_id)
        service_monitor.release(s,host,row,body,user['username']);s.commit()
        return {'service_hold':False,'server_changes_paused':operations.host_quarantined(s,host_id),'incident_not_resolved':True}

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/export')
def export_response_record(host_id:str,quarantine_id:str,body:ResponseRecordExport,user=Depends(admin_user)):
    from . import response_records
    reason=body.reason.strip()
    if len(reason)<10:raise ValueError('Provide a meaningful export reason')
    # Export is available through response holds, including uncertain/recovered
    # states, but cannot race a cooperating worker changing this host's records.
    with host_change(host_id,allow_quarantined=True,allow_inactive=True),Session() as s:
        host=host_or_404(s,host_id);row=response_row(s,host_id,quarantine_id)
        if incidents.digest(row.plan)!=body.plan_digest:raise HTTPException(409,'Response plan changed; refresh before exporting')
        try:identifier,data,digest=response_records.build(s,host,row,user['username'],reason)
        except response_records.ExportLimit as error:raise HTTPException(413,str(error)) from None
        # The current export event is outside its snapshot to avoid a self hash.
        # Retain its whole-file digest independently in both custody and audit.
        from . import quarantine
        quarantine.event(s,row,'record_exported',user['username'],{'export_id':identifier,'sha256':digest,'bytes':len(data),'reason':reason})
        audit(s,'response record exported',host_id+' '+row.id+' '+identifier+' '+digest+' '+user['username'])
        s.commit()
        return Response(data,media_type='application/json',headers={
            'Content-Disposition':'attachment; filename="mrpatchy-response-'+identifier+'.json"',
            'X-Response-Record-SHA256':digest,'Cache-Control':'no-store'})

def pending_response_work(s,host_id,exclude_audit=True):
    from .quarantine import ACTIONS
    actions=tuple(action for action in ACTIONS if not exclude_audit or action!='quarantine-audit')
    return bool(s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(actions),Job.state.in_(['queued','running'])).limit(1)))

def response_idle(s,host_id,response_id=None):
    if operations.host_quarantined(s,host_id,response_id=response_id):raise HTTPException(409,'Another operation or file response requires reconciliation')
    if pending_response_work(s,host_id,exclude_audit=False):raise HTTPException(409,'File response work is pending; reconcile interrupted running jobs in Activity first')

@app.post('/api/hosts/{host_id}/security/evidence-archives/{archive_id}/quarantine')
def prepare_quarantine(host_id:str,archive_id:str,user=Depends(admin_user)):
    from .evidence_vault import EvidenceArchive,EvidenceCopy,incident
    with host_change(host_id),Session() as s:
        host_or_404(s,host_id);archive=s.get(EvidenceArchive,archive_id)
        if not archive or archive.host_id!=host_id:raise HTTPException(404,'Evidence acquisition not found')
        copy=s.get(EvidenceCopy,archive.copy_id)
        if not copy or copy.host_id!=host_id or archive.state!='verified':raise HTTPException(409,'A verified same-host evidence acquisition is required')
        current=incident(s,host_id,copy.incident_id)
        if incidents.digest(current.evidence)!=copy.evidence_digest:raise HTTPException(409,'Incident evidence changed; acquire and review current evidence')
        response_idle(s,host_id)
        return {'job_id':worker.enqueue(s,host_id,'quarantine-prepare',{'archive_id':archive.id,'evidence_digest':copy.evidence_digest,'_actor':user['username']})}

@app.get('/api/hosts/{host_id}/security/quarantines')
def quarantines(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .quarantine import Quarantine
    from . import response_monitor,response_processes,repair_publication,response_health,service_monitor
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(Quarantine).where(Quarantine.host_id==host_id).order_by(Quarantine.created.desc(),Quarantine.id).offset(offset).limit(21)))
        watches,latest,_=response_monitor.context(s,rows[:20])
        processes=response_processes.latest(s,rows[:20])
        publications=repair_publication.latest(s,rows[:20])
        services=response_health.latest(s,rows[:20])
        service_watches={item.id:item for item in s.scalars(select(service_monitor.Watch).where(service_monitor.Watch.host_id==host_id,service_monitor.Watch.id.in_([row.id for row in rows[:20]])))}
        return {'items':[object_dict(r)|{'plan_digest':incidents.digest(r.plan),'receipt_digest':incidents.digest(r.receipt),
            'publication_id':publications[r.id].id if r.id in publications else None,
            'service_observation':{'id':services[r.id].id,'state':services[r.id].state,'created':services[r.id].created} if r.id in services else None,
            'service_watch':service_monitor.view(service_watches.get(r.id)),
            'process_observation':{'id':processes[r.id].id,'state':processes[r.id].state,'created':processes[r.id].created,'scope_current':processes[r.id].report['scope_current']} if r.id in processes else None,
            'monitor':{'watch':watches[r.id],'eligible':response_monitor.eligible(r),'last_check':object_dict(latest[r.id]) if r.id in latest else None}} for r in rows[:20]],'more':len(rows)>20}

class RepairPreparationInput(BaseModel):
    bundle_id:str=Field(pattern=r'^[A-Za-z0-9_-]{1,64}$')
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/repair-preparations')
def prepare_trusted_replacement(host_id:str,quarantine_id:str,body:RepairPreparationInput,user=Depends(admin_user)):
    from . import repair_preparation
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=response_row(s,host_id,quarantine_id)
        if operations.host_quarantined(s,host_id,response_id=row.id,read_only_response_id=row.id):raise HTTPException(409,'An unrelated response or recovery operation requires reconciliation')
        if pending_response_work(s,host_id):raise HTTPException(409,'Response work is pending')
        preparation=repair_preparation.Preparation(id=str(uuid.uuid4()),host_id=host_id,quarantine_id=row.id,bundle_id=body.bundle_id,
            path=row.plan['file']['path'],actor=user['username'],fingerprint=host.fingerprint,response_plan_digest=body.plan_digest)
        repair_preparation.source(s,host,preparation);s.add(preparation)
        return {'job_id':worker.enqueue(s,host_id,repair_preparation.ACTION,{'preparation_id':preparation.id,'quarantine_id':row.id,'_actor':user['username']}),
                'preparation_id':preparation.id,'read_only':True,'publication':'not_implemented'}

@app.get('/api/hosts/{host_id}/security/repair-preparations')
def trusted_replacement_history(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .repair_preparation import Preparation
    from .repair_staging import Stage
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(Preparation).where(Preparation.host_id==host_id).order_by(Preparation.created.desc(),Preparation.id).offset(offset).limit(21)))
        stages={r.preparation_id:r.id for r in s.scalars(select(Stage).where(Stage.host_id==host_id,Stage.preparation_id.in_([r.id for r in rows[:20]])))}
        return {'items':[object_dict(r)|{'report_digest':incidents.digest(r.report),'stage_id':stages.get(r.id)} for r in rows[:20]],'more':len(rows)>20}

def staging_idle(s,host_id,quarantine_id):
    if operations.host_quarantined(s,host_id,response_id=quarantine_id,staging_response_id=quarantine_id):raise HTTPException(409,'An unrelated response or recovery operation requires reconciliation')
    if pending_response_work(s,host_id):raise HTTPException(409,'Response work is pending; reconcile interrupted work in Activity first')

class RepairStagingApproval(BaseModel):
    report_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    confirmation:str
    reason:str=Field(min_length=10,max_length=4000)

@app.post('/api/hosts/{host_id}/security/repair-preparations/{preparation_id}/stage')
def approve_replacement_staging(host_id:str,preparation_id:str,body:RepairStagingApproval,user=Depends(admin_user)):
    from . import repair_staging,repair_preparation
    if body.confirmation!='STAGE' or len(body.reason.strip())<10:raise ValueError('Type STAGE and provide a meaningful review reason')
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);prepared=s.get(repair_preparation.Preparation,preparation_id)
        if not prepared or prepared.host_id!=host_id:raise HTTPException(404,'Replacement preparation not found')
        staging_idle(s,host_id,prepared.quarantine_id)
        if s.scalar(select(repair_staging.Stage.id).where(repair_staging.Stage.preparation_id==prepared.id).limit(1)):raise HTTPException(409,'This preparation already has a staging approval; review its history')
        row=repair_staging.approve(s,host,prepared.id,body.report_digest,user['username'],body.reason.strip())
        return {'stage_id':row.id,'publication':'not_authorized','job_id':worker.enqueue(s,host_id,'trusted-repair-stage',{'stage_id':row.id,'quarantine_id':row.quarantine_id,'_actor':user['username']})}

def staging_row(s,host_id,stage_id):
    from .repair_staging import Stage
    row=s.get(Stage,stage_id)
    if not row or row.host_id!=host_id:raise HTTPException(404,'Replacement staging not found')
    return row

@app.get('/api/hosts/{host_id}/security/repair-stages')
def replacement_staging_history(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .repair_staging import Stage
    from . import repair_publication
    from .quarantine import Quarantine
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(Stage).where(Stage.host_id==host_id).order_by(Stage.created.desc(),Stage.id).offset(offset).limit(21)))
        original=list(s.scalars(select(Quarantine).where(Quarantine.host_id==host_id,Quarantine.id.in_([r.quarantine_id for r in rows[:20]]))))
        publications=repair_publication.latest(s,original)
        return {'items':[object_dict(r)|{'plan_digest':incidents.digest(r.plan),'report_digest':incidents.digest(r.report),'publication_id':publications[r.quarantine_id].id if r.quarantine_id in publications and publications[r.quarantine_id].stage_id==r.id else None} for r in rows[:20]],'more':len(rows)>20}

@app.post('/api/hosts/{host_id}/security/repair-stages/{stage_id}/status')
def verify_replacement_stage(host_id:str,stage_id:str,user=Depends(admin_user)):
    from . import repair_publication
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host_or_404(s,host_id);row=staging_row(s,host_id,stage_id)
        publication=repair_publication.active(s,row.quarantine_id)
        if publication and publication.stage_id==row.id:
            publication_idle(s,publication)
            return {'job_id':worker.enqueue(s,host_id,'trusted-repair-publish-status',{'publication_id':publication.id,'quarantine_id':publication.quarantine_id,'_actor':user['username']})}
        staging_idle(s,host_id,row.quarantine_id)
        if row.state=='queued':raise HTTPException(409,'Staging is still queued')
        return {'job_id':worker.enqueue(s,host_id,'trusted-repair-stage-status',{'stage_id':row.id,'quarantine_id':row.quarantine_id,'_actor':user['username']})}

@app.get('/api/hosts/{host_id}/security/repair-stages/{stage_id}/history')
def replacement_stage_events(host_id:str,stage_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .repair_staging import Event
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=staging_row(s,host_id,stage_id)
        records=list(s.scalars(select(Event).where(Event.stage_id==row.id,Event.host_id==host_id).order_by(Event.created.desc(),Event.id).offset(offset).limit(21)))
        return {'items':[object_dict(r) for r in records[:20]],'more':len(records)>20}

def publication_row(s,host_id,publication_id):
    from .repair_publication import Publication
    row=s.get(Publication,publication_id)
    if not row or row.host_id!=host_id:raise HTTPException(404,'Replacement publication not found')
    return row

def publication_idle(s,row):
    if operations.host_quarantined(s,row.host_id,response_id=row.quarantine_id,publication_id=row.id,publication_response_id=row.quarantine_id):raise HTTPException(409,'Another operation or response requires reconciliation')
    if pending_response_work(s,row.host_id):raise HTTPException(409,'Response work is pending; reconcile interrupted jobs in Activity first')

@app.post('/api/hosts/{host_id}/security/repair-stages/{stage_id}/publish')
def approve_replacement_publication(host_id:str,stage_id:str,body:RepairStagingApproval,user=Depends(admin_user)):
    from . import repair_publication
    if body.confirmation!='PUBLISH' or len(body.reason.strip())<10:raise ValueError('Type PUBLISH and provide a meaningful reason')
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);staged=staging_row(s,host_id,stage_id)
        # Before a publication exists, use its response scope without bypassing
        # any existing publication hold. Related process pauses remain active.
        if operations.host_quarantined(s,host_id,response_id=staged.quarantine_id,publication_response_id=staged.quarantine_id):raise HTTPException(409,'An unrelated operation or response requires reconciliation')
        if pending_response_work(s,host_id):raise HTTPException(409,'Response work is pending')
        row=repair_publication.approve(s,host,stage_id,body.report_digest,user['username'],body.reason.strip())
        return {'publication_id':row.id,'publication_hold':True,'job_id':worker.enqueue(s,host_id,'trusted-repair-publish',{'publication_id':row.id,'quarantine_id':row.quarantine_id,'_actor':user['username']})}

@app.get('/api/hosts/{host_id}/security/repair-publications')
def replacement_publications(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .repair_publication import Publication
    from .quarantine import Quarantine
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        records=list(s.scalars(select(Publication).where(Publication.host_id==host_id).order_by(Publication.created.desc(),Publication.id).offset(offset).limit(21)))
        originals={r.id:r.hold for r in s.scalars(select(Quarantine).where(Quarantine.host_id==host_id,Quarantine.id.in_([r.quarantine_id for r in records[:20]])))}
        return {'items':[object_dict(r)|{'plan_digest':incidents.digest(r.plan),'receipt_digest':incidents.digest(r.receipt),'file_hold':originals.get(r.quarantine_id,False)} for r in records[:20]],'more':len(records)>20}

@app.post('/api/hosts/{host_id}/security/repair-publications/{publication_id}/status')
def verify_replacement_publication(host_id:str,publication_id:str,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=publication_row(s,host_id,publication_id);publication_idle(s,row)
        if row.state in ('queued','rejected','console_recovered'):raise HTTPException(409,'Publication is queued, unstarted or archived by console review')
        return {'job_id':worker.enqueue(s,host_id,'trusted-repair-publish-status',{'publication_id':row.id,'quarantine_id':row.quarantine_id,'_actor':user['username']})}

@app.get('/api/hosts/{host_id}/security/repair-publications/{publication_id}/history')
def replacement_publication_events(host_id:str,publication_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .repair_publication import Event
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=publication_row(s,host_id,publication_id)
        records=list(s.scalars(select(Event).where(Event.publication_id==row.id,Event.host_id==host_id).order_by(Event.created.desc(),Event.id).offset(offset).limit(21)))
        return {'items':[object_dict(r) for r in records[:20]],'more':len(records)>20}

class PublicationReview(BaseModel):
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    receipt_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    reason:str=Field(min_length=10,max_length=4000)
    confirmation:str

@app.post('/api/hosts/{host_id}/security/repair-publications/{publication_id}/release')
def review_publication_pause(host_id:str,publication_id:str,body:PublicationReview,user=Depends(admin_user)):
    from . import repair_publication,quarantine
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=publication_row(s,host_id,publication_id);publication_idle(s,row)
        if row.state in ('rejected','console_recovered'):raise HTTPException(409,'This rejected or archived publication has no active publication review')
        original=response_row(s,host_id,row.quarantine_id)
        if len(body.reason.strip())<10 or incidents.digest(row.plan)!=body.plan_digest or incidents.digest(row.receipt)!=body.receipt_digest or not (row.hold or original.hold):raise HTTPException(409,'Publication pause or reviewed receipt changed')
        if body.confirmation=='KEEP REPLACEMENT':
            if not repair_publication.bound(s,host,row) or not repair_publication.positive(original,row) or not row.report.get('scope_current') or not row.report.get('trust_current') or not 0<=time.time()-row.observed<=300:raise HTTPException(409,'Fresh verified publication and current vendor trust are required')
            original.hold=False
        elif body.confirmation=='CONSOLE RECOVERED':
            row.state='console_recovered'
            if repair_publication.bound(s,host,row):original.state='console_recovered'
        else:raise ValueError('Type KEEP REPLACEMENT or CONSOLE RECOVERED after service and console review')
        row.hold=False;repair_publication.event(s,row,'hold_released',user['username'],{'reason':body.reason.strip(),'confirmation':body.confirmation,'receipt_digest':body.receipt_digest})
        quarantine.event(s,original,'publication_reviewed',user['username'],{'publication_id':row.id,'confirmation':body.confirmation,'reason':body.reason.strip()});s.commit()
        return {'publication_hold':False,'file_hold':original.hold,'server_changes_paused':operations.host_quarantined(s,host_id),'incident_not_resolved':True}

class ResponseProcessRequest(BaseModel):
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/processes')
def inspect_response_processes(host_id:str,quarantine_id:str,body:ResponseProcessRequest,user=Depends(admin_user)):
    from . import response_processes
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=response_row(s,host_id,quarantine_id)
        response_idle(s,host_id,response_id=row.id)
        if row.state not in response_processes.STATES or row.fingerprint!=host.fingerprint or incidents.digest(row.plan)!=body.plan_digest:raise HTTPException(409,'Retained response evidence or pinned host changed; refresh before inspecting processes')
        return {'job_id':worker.enqueue(s,host_id,'quarantine-processes',{'quarantine_id':row.id,'plan_digest':body.plan_digest,'fingerprint':host.fingerprint,'_actor':user['username']})}

@app.get('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/processes')
def response_process_history(host_id:str,quarantine_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .response_processes import Observation
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=response_row(s,host_id,quarantine_id)
        records=list(s.scalars(select(Observation).where(Observation.host_id==host_id,Observation.quarantine_id==row.id).order_by(Observation.created.desc(),Observation.id).offset(offset).limit(21)))
        return {'items':[object_dict(r) for r in records[:20]],'more':len(records)>20}

class ProcessPreparationRequest(BaseModel):
    observation_id:str
    pid:int=Field(strict=True,gt=1,le=2147483647)
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/process-preparations')
def prepare_process_response(host_id:str,quarantine_id:str,body:ProcessPreparationRequest,user=Depends(admin_user)):
    from . import process_response
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);response_row(s,host_id,quarantine_id);response_idle(s,host_id,response_id=quarantine_id)
        payload={**body.model_dump(),'quarantine_id':quarantine_id,'fingerprint':host.fingerprint,'_actor':user['username']}
        process_response.source(s,host,payload)
        return {'job_id':worker.enqueue(s,host_id,'process-prepare',payload)}

def process_row(s,host_id,process_id):
    from .process_response import ProcessResponse
    row=s.get(ProcessResponse,process_id)
    if not row or row.host_id!=host_id:raise HTTPException(404,'Process response not found')
    return row

def process_idle(s,row):
    from .quarantine import ACTIONS
    if operations.host_quarantined(s,row.host_id,response_id=row.quarantine_id,process_id=row.id):raise HTTPException(409,'Another operation or response requires reconciliation')
    # A scheduler can enqueue a read while approval commits its new hold. That
    # deferred automatic read must not deadlock explicit process recovery.
    actions=tuple(a for a in ACTIONS if not (row.hold and a=='quarantine-audit'))
    if s.scalar(select(Job.id).where(Job.host_id==row.host_id,Job.action.in_(actions),Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Response work is pending; reconcile interrupted jobs in Activity first')

@app.get('/api/hosts/{host_id}/security/process-responses')
def process_responses(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .process_response import ProcessResponse
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(ProcessResponse).where(ProcessResponse.host_id==host_id).order_by(ProcessResponse.created.desc(),ProcessResponse.id).offset(offset).limit(21)))
        return {'items':[object_dict(r)|{'plan_digest':incidents.digest(r.plan),'receipt_digest':incidents.digest(r.receipt)} for r in rows[:20]],'more':len(rows)>20}

class ProcessApprovalRequest(BaseModel):
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    receipt_digest:str=''
    reason:str=Field(min_length=10,max_length=4000)
    confirmation:str

@app.post('/api/hosts/{host_id}/security/process-responses/{process_id}/actions/{action}')
def review_process_response(host_id:str,process_id:str,action:str,body:ProcessApprovalRequest,user=Depends(admin_user)):
    from . import process_response
    if action not in ('suspend','resume','release'):raise HTTPException(404,'Process response action not found')
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host=host_or_404(s,host_id);row=process_row(s,host_id,process_id);reason=body.reason.strip()
        if len(reason)<10:raise ValueError('Provide a meaningful process response review reason')
        if incidents.digest(row.plan)!=body.plan_digest:raise HTTPException(409,'Process plan changed; refresh before reviewing')
        if action=='release':
            if not row.hold or incidents.digest(row.receipt)!=body.receipt_digest:raise HTTPException(409,'Process hold or receipt changed; refresh before reviewing')
            if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.payload['process_id'].as_string()==row.id,Job.state.in_(['queued','running'])).limit(1)):raise HTTPException(409,'Process response work is pending')
            if body.confirmation=='ACCEPT PROCESS EXIT':
                if row.state!='exited' or not 0<=time.time()-row.observed<=300:raise HTTPException(409,'Fresh observed process exit is required')
            elif body.confirmation=='CONSOLE RECOVERED':row.state='console_recovered'
            else:raise ValueError('Type ACCEPT PROCESS EXIT or CONSOLE RECOVERED after console and service review')
            row.hold=False;process_response.event(s,row,'hold_released',user['username'],{'reason':reason,'confirmation':body.confirmation,'receipt_digest':body.receipt_digest});s.commit()
            return {'state':row.state,'process_hold':False,'server_changes_paused':operations.host_quarantined(s,host_id)}
        process_idle(s,row)
        if not process_response.bound(s,host,row):raise HTTPException(409,'Process response or pinned host changed')
        if body.confirmation!=('RESUME' if action=='resume' else 'SUSPEND'):raise ValueError('Type '+('RESUME' if action=='resume' else 'SUSPEND')+' to approve this process action')
        if action=='suspend':
            if row.state!='prepared' or not 0<=time.time()-row.created<=900:raise HTTPException(409,'Process preparation expired or changed')
        elif row.state!='suspended' or not row.receipt.get('resume_ready') or row.receipt.get('resume_attempted') or not 0<=time.time()-row.observed<=300 or incidents.digest(row.receipt)!=body.receipt_digest:raise HTTPException(409,'Fresh verified suspension is required before separate recovery approval')
        approval=process_response.Approval(id=str(uuid.uuid4()),process_id=row.id,action=action,expires=time.time()+300,plan_digest=body.plan_digest,actor=user['username'],reason=reason,before_state=row.state,before_hold=row.hold)
        s.add(approval);row.approval_id=approval.id;row.state='resume_queued' if action=='resume' else 'queued';row.hold=True
        process_response.event(s,row,action+'_approved',user['username'],{'approval_id':approval.id})
        return {'job_id':worker.enqueue(s,host_id,'process-'+action,{'process_id':row.id,'quarantine_id':row.quarantine_id,'_actor':user['username']}),'process_hold':True}

@app.post('/api/hosts/{host_id}/security/process-responses/{process_id}/verify')
def verify_process_response(host_id:str,process_id:str,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=process_row(s,host_id,process_id);process_idle(s,row)
        if row.state in ('prepared','rejected'):raise HTTPException(409,'This preparation has not requested process suspension')
        return {'job_id':worker.enqueue(s,host_id,'process-status',{'process_id':row.id,'quarantine_id':row.quarantine_id,'_actor':user['username']})}

@app.get('/api/hosts/{host_id}/security/process-responses/{process_id}/history')
def process_response_history(host_id:str,process_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .process_response import Approval,Event
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=process_row(s,host_id,process_id)
        events=list(s.scalars(select(Event).where(Event.process_id==row.id).order_by(Event.created.desc(),Event.id).offset(offset).limit(21)))
        approvals=list(s.scalars(select(Approval).where(Approval.process_id==row.id).order_by(Approval.created.desc(),Approval.id).offset(offset).limit(21)))
        return {'events':[object_dict(r) for r in events[:20]],'approvals':[object_dict(r) for r in approvals[:20]],'more':len(events)>20 or len(approvals)>20}

class ResponseMonitorPolicy(BaseModel):
    enabled:bool=False
    interval_minutes:int=Field(default=15,ge=5,le=1440)
    pause_on_problem:bool=False
    expected_revision:str=''

@app.get('/api/hosts/{host_id}/security/response-monitor')
def response_monitor_policy(host_id:str,user=Depends(admin_user)):
    from . import response_monitor
    with Session() as s:
        host_or_404(s,host_id);return response_monitor.assessment(s,host_id)

@app.put('/api/hosts/{host_id}/security/response-monitor')
def save_response_monitor_policy(host_id:str,body:ResponseMonitorPolicy,user=Depends(admin_user)):
    from . import response_monitor
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host_or_404(s,host_id)
        if response_monitor.policy(s,host_id)['revision']!=body.expected_revision:raise HTTPException(409,'Response monitoring policy changed; refresh before saving')
        cfg={**body.model_dump(exclude={'expected_revision'}),'revision':str(uuid.uuid4())}
        s.merge(Setting(key='response-monitor:'+host_id,value=cfg))
        audit(s,'response monitoring policy',host_id+' '+user['username']+' '+json.dumps(cfg));s.commit()
        return cfg

class ResponseWatchReview(BaseModel):
    enabled:bool
    expected_revision:str=''
    plan_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    reason:str=Field(min_length=10,max_length=4000)

@app.put('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/watch')
def review_response_watch(host_id:str,quarantine_id:str,body:ResponseWatchReview,user=Depends(admin_user)):
    from . import response_monitor,quarantine
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=response_row(s,host_id,quarantine_id)
        if row.state in ('prepared','rejected') or (body.enabled and not response_monitor.eligible(row)):raise HTTPException(409,'Only retained or uncertain responses can be watched')
        if incidents.digest(row.plan)!=body.plan_digest or response_monitor.watch(s,row)['revision']!=body.expected_revision:raise HTTPException(409,'Response evidence or watch changed; refresh before reviewing')
        reason=body.reason.strip()
        if len(reason)<10:raise ValueError('Provide a meaningful watch review reason')
        cfg={'enabled':body.enabled,'revision':str(uuid.uuid4())}
        s.merge(Setting(key='response-watch:'+row.id,value=cfg))
        quarantine.event(s,row,'watch_reviewed',user['username'],{**cfg,'reason':reason});s.commit()
        return cfg

@app.get('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/checks')
def response_check_history(host_id:str,quarantine_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .response_monitor import Check
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=response_row(s,host_id,quarantine_id)
        checks=list(s.scalars(select(Check).where(Check.host_id==host_id,Check.quarantine_id==row.id).order_by(Check.created.desc(),Check.id).offset(offset).limit(21)))
        return {'items':[object_dict(r) for r in checks[:20]],'more':len(checks)>20}

@app.get('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/history')
def quarantine_history(host_id:str,quarantine_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    from .quarantine import Event,Approval
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=response_row(s,host_id,quarantine_id)
        events=list(s.scalars(select(Event).where(Event.quarantine_id==row.id).order_by(Event.created.desc(),Event.id).offset(offset).limit(21)))
        approvals=list(s.scalars(select(Approval).where(Approval.quarantine_id==row.id).order_by(Approval.created.desc(),Approval.id).offset(offset).limit(21)))
        return {'events':[object_dict(r) for r in events[:20]],'approvals':[object_dict(r) for r in approvals[:20]],'more':len(events)>20 or len(approvals)>20}

class ResponseApproval(BaseModel):
    plan_digest:str
    receipt_digest:str=''
    reason:str=Field(min_length=10,max_length=4000)
    confirmation:str

def queue_file_response(s,host,row,body,user,restore=False):
    from . import quarantine
    if body.confirmation!=('RESTORE' if restore else 'QUARANTINE') or len(body.reason.strip())<10:raise ValueError('Provide a meaningful reason and type '+('RESTORE' if restore else 'QUARANTINE'))
    if incidents.digest(row.plan)!=body.plan_digest or row.fingerprint!=host.fingerprint:raise HTTPException(409,'Prepared evidence or pinned host changed')
    response_idle(s,host.id,response_id=row.id)
    if restore:
        if row.state not in ('quarantined','uncertain') or not row.receipt.get('restore_ready') or row.receipt.get('restore_attempted') or time.time()-row.observed>300 or incidents.digest(row.receipt)!=body.receipt_digest:raise HTTPException(409,'Fresh verified restoration readiness is required; verify response state first')
    else:
        current=quarantine.incident(s,host.id,row.incident_id)
        if row.state!='prepared' or time.time()-row.created>900 or incidents.digest(current.evidence)!=row.evidence_digest:raise HTTPException(409,'Quarantine preparation expired or incident changed')
    approval=quarantine.Approval(id=str(uuid.uuid4()),quarantine_id=row.id,action='restore' if restore else 'quarantine',expires=time.time()+300,plan_digest=body.plan_digest,actor=user['username'],reason=body.reason.strip(),before_state=row.state,before_hold=row.hold)
    s.add(approval);row.approval_id=approval.id;row.state='restore_queued' if restore else 'queued';row.hold=True
    quarantine.event(s,row,'restore_approved' if restore else 'quarantine_approved',user['username'],{'approval_id':approval.id})
    return {'job_id':worker.enqueue(s,host.id,'quarantine-restore' if restore else 'quarantine-apply',{'quarantine_id':row.id,'_actor':user['username']}),'server_changes_paused':True}

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/execute')
def approve_quarantine(host_id:str,quarantine_id:str,body:ResponseApproval,user=Depends(admin_user)):
    with host_change(host_id),Session() as s:
        return queue_file_response(s,host_or_404(s,host_id),response_row(s,host_id,quarantine_id),body,user)

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/restore')
def approve_quarantine_restore(host_id:str,quarantine_id:str,body:ResponseApproval,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        return queue_file_response(s,host_or_404(s,host_id),response_row(s,host_id,quarantine_id),body,user,restore=True)

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/status')
def reconcile_quarantine(host_id:str,quarantine_id:str,user=Depends(admin_user)):
    from . import repair_publication
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=response_row(s,host_id,quarantine_id)
        publication=repair_publication.active(s,row.id)
        if publication:
            publication_idle(s,publication)
            return {'job_id':worker.enqueue(s,host_id,'trusted-repair-publish-status',{'publication_id':publication.id,'quarantine_id':row.id,'_actor':user['username']})}
        response_idle(s,host_id,response_id=row.id)
        if row.state=='prepared':raise HTTPException(409,'Preparation has not been approved for execution')
        return {'job_id':worker.enqueue(s,host_id,'quarantine-status',{'quarantine_id':row.id,'_actor':user['username']})}

@app.post('/api/hosts/{host_id}/security/quarantines/{quarantine_id}/release')
def release_quarantine_hold(host_id:str,quarantine_id:str,body:ResponseApproval,user=Depends(admin_user)):
    from . import quarantine,repair_publication
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=response_row(s,host_id,quarantine_id)
        if repair_publication.active(s,row.id):raise HTTPException(409,'Review the independent publication pause and receipt in Replacement publications')
        response_idle(s,host_id,response_id=row.id)
        if not row.hold or len(body.reason.strip())<10 or incidents.digest(row.plan)!=body.plan_digest or incidents.digest(row.receipt)!=body.receipt_digest:raise HTTPException(409,'Hold or reviewed evidence changed; provide a meaningful review reason')
        if body.confirmation=='KEEP QUARANTINED':
            if row.state!='quarantined' or time.time()-row.observed>300:raise HTTPException(409,'Verify quarantine state before accepting the operational impact')
        elif body.confirmation=='CONSOLE RECOVERED':row.state='console_recovered'
        else:raise ValueError('Type KEEP QUARANTINED or CONSOLE RECOVERED after reviewing target and service state')
        row.hold=False;quarantine.event(s,row,'hold_released',user['username'],{'reason':body.reason.strip(),'confirmation':body.confirmation,'receipt':row.receipt});s.commit()
        return {'state':row.state,'server_changes_paused':False,'incident_not_resolved':True}

class SecurityPlanInput(BaseModel):
    include_related:bool=False

@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/plan')
def security_plan_queue(host_id:str,incident_id:str,body:SecurityPlanInput|None=None,user=Depends(admin_user)):
    with worker.Lock('security-plan-queue'):
        with Session() as s:
            host_or_404(s,host_id);row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            if row.state not in incidents.PLAN_REVIEWABLE:raise HTTPException(409,'Reopen the incident before requesting a new plan')
            pending=s.scalar(select(Job).where(Job.action.in_(['security-plan','startup-plan']),Job.host_id==host_id,Job.state.in_(['queued','running'])))
            if pending:raise HTTPException(409,'An incident plan is already queued or running for this server')
            payload={'incident_id':row.id,'review_digest':incidents.plan_revision(row)}
            if body and body.include_related:payload['include_related']=True
            # Freeze the model route so a later settings change cannot redirect this job (#1939).
            try:ai_route=incidents.frozen_route(s)
            except ValueError as error:raise HTTPException(409,str(error)) from error
            if ai_route:payload['ai_route']=ai_route
            try:job_id=worker.enqueue(s,host_id,'security-plan',payload)
            except incidents.PlanSuperseded as exc:raise HTTPException(409,str(exc)) from exc
            audit(s,'security AI evidence scope selected',host_id+' '+row.id+' '+user['username']+' related='+str(bool(payload.get('include_related'))));s.commit()
            return {'job_id':job_id}

class SecurityPlanApproval(BaseModel):
    evidence_digest:str

@app.post('/api/hosts/{host_id}/security/plans/{plan_id}/approve')
def security_plan_approve(host_id:str,plan_id:str,body:SecurityPlanApproval,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            plan=s.get(incidents.Plan,plan_id)
            row=s.get(incidents.Incident,plan.incident_id,with_for_update=True) if plan else None
            if not row or row.host_id!=host_id:raise HTTPException(404,'Plan not found')
            if row.state not in incidents.PLAN_REVIEWABLE:raise HTTPException(409,incidents.PLAN_SUPERSEDED)
            from . import plan_evidence
            try:current=incidents.digest(plan_evidence.evidence(s,row,plan.content.get('evidence_scope')))
            except (ValueError,KeyError,TypeError):raise HTTPException(409,'Related evidence is unavailable or changed; generate a new plan')
            if plan.state!='draft' or current!=plan.evidence_digest or body.evidence_digest!=current or time.time()-plan.created>86400:
                raise HTTPException(409,'Plan is stale or already reviewed; generate a new plan')
            plan.state='approved';plan.approved_by=user['username'];plan.expires=time.time()+3600
            incidents.event(s,row.id,user['username'],'plan_approved',{'plan_id':plan.id,'expires':plan.expires,'execution':'manual_only'})
            audit(s,'security plan approved for manual response',plan.id+' '+user['username']);s.commit()
            return {'ok':True,'expires':plan.expires,'execution':'manual_only'}

@app.get('/api/hosts/{host_id}/security/auto-plan-status')
def security_auto_plan_status(host_id:str,user=Depends(admin_user)):
    """Read-only automatic AI plan status and pacing for this server (#922). Counts, codes and times only."""
    from . import auto_plan_status
    with Session() as s:
        host=host_or_404(s,host_id)
        return auto_plan_status.status(s,host.id)

@app.get('/api/security/auto-plan-status')
def fleet_security_auto_plan_status(user=Depends(admin_user)):
    """Read-only automatic AI plan status for opted-in servers (#936). Counts, codes and times only."""
    from . import auto_plan_status
    with Session() as s:
        return auto_plan_status.fleet(s)

@app.get('/api/hosts/{host_id}/security/auto-plan-failed')
def security_auto_plan_failed(host_id:str,user=Depends(admin_user)):
    """Count this server's incidents whose one automatic AI plan attempt failed (#1036). Read-only."""
    from . import auto_plan_retry
    with Session() as s:
        host_or_404(s,host_id)
        return {'failed':auto_plan_retry.failed_count(s,host_id)}

@app.post('/api/hosts/{host_id}/security/auto-plan-failed/retry')
def security_auto_plan_failed_retry(host_id:str,user=Depends(admin_user)):
    """Release failed automatic plan attempts so the automatic tick retries them (#1036). Sends nothing now."""
    from . import auto_plan_retry
    with worker.Lock('security-plan-queue'):
        with Session() as s:
            host_or_404(s,host_id)
            result=auto_plan_retry.release(s,host_id,user['username'])
            s.commit()
            return result

@app.get('/api/security/auto-plan-failed')
def fleet_security_auto_plan_failed(user=Depends(admin_user)):
    """Count failed automatic AI plan attempts across active servers (#1251). Read-only."""
    from . import auto_plan_retry
    with Session() as s:
        return {'failed':auto_plan_retry.fleet_failed_count(s)}

@app.post('/api/security/auto-plan-failed/retry')
def fleet_security_auto_plan_failed_retry(user=Depends(admin_user)):
    """Release failed automatic plan attempts across active servers (#1251). Sends nothing now."""
    from . import auto_plan_retry
    with worker.Lock('security-plan-queue'):
        with Session() as s:
            result=auto_plan_retry.release_fleet(s,user['username'])
            s.commit()
            return result

class SecurityScanPolicy(SecurityScanInput):
    enabled:bool=False
    auto_ai_plan:bool=False
    interval_hours:int=Field(default=24,ge=1,le=720)
    # Hours past the interval before coverage notifications publish overdue or stalled (#1182).
    notify_grace_hours:int=Field(default=1,strict=True,ge=1,le=168)

@app.get('/api/hosts/{host_id}/security/policy')
def security_policy(host_id:str,user=Depends(admin_user)):
    with Session() as s:
        host_or_404(s,host_id);row=s.get(Setting,'security-policy:'+host_id)
        return row.value if row else {'enabled':False,'interval_hours':24,'notify_grace_hours':1,'paths':['/usr/local/bin','/tmp']}

@app.put('/api/hosts/{host_id}/security/policy')
def security_policy_save(host_id:str,body:SecurityScanPolicy,user=Depends(admin_user)):
    validate_scan_paths(body.paths)
    with worker.Lock('security-scan-queue'):
        with Session() as s:
            host_or_404(s,host_id);row=s.get(Setting,'security-policy:'+host_id)
            value=body.model_dump()
            # Server-managed enablement time (#841) lets coverage notifications tell a newly enabled policy
            # from one whose first scheduled scan has never been enqueued. Clients cannot set it.
            previous=row.value if row and isinstance(row.value,dict) else {}
            since=previous.get('enabled_since')
            if value['enabled']:
                kept=previous.get('enabled') is True and type(since) in (int,float) and math.isfinite(since) and since<=time.time()
                # Whole microseconds keep the decimal form at <=16 significant digits (an exact double below 2**53),
                # so MySQL's JSON parser stores the same double the API returns instead of one bit off.
                from .scan_coverage_notifications import whole_microseconds
                value['enabled_since']=since if kept else whole_microseconds(time.time())
            s.merge(Setting(key='security-policy:'+host_id,value=value))
            audit(s,'security scan policy saved',host_id+' '+user['username']);s.commit()
    return value


class IncidentReview(BaseModel):
    state:str=Field(pattern=r'^(open|acknowledged|false_positive|resolved)$')
    reason:str=Field(min_length=10,max_length=4000)
    expected_updated:float=Field(ge=0,allow_inf_nan=False)

@app.put('/api/hosts/{host_id}/security/incidents/{incident_id}')
def security_incident_review(host_id:str,incident_id:str,body:IncidentReview,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            if row.updated!=body.expected_updated:raise HTTPException(409,'Incident changed; refresh before reviewing')
            incidents.review(s,row,body.state,body.reason,user['username'],body.expected_updated)
            s.commit();return object_dict(row)

class IncidentOwner(BaseModel):
    owner:str=Field(max_length=64)
    reason:str=Field(min_length=10,max_length=4000)
    expected_revision:int=Field(ge=0)

class IncidentCasePriority(BaseModel):
    severity:str=Field(pattern=r'^(low|medium|high|critical)$')
    deadline:int|None=Field(gt=0,le=253402300799,strict=True)
    reason:str=Field(min_length=10,max_length=4000)
    expected_revision:int=Field(ge=0)

class IncidentCaseLink(BaseModel):
    kind:str=Field(pattern=r'^(ticket|recovery)$')
    label:str=Field(min_length=1,max_length=200)
    url:str=Field(min_length=1,max_length=2000)
    reason:str=Field(min_length=10,max_length=4000)
    expected_revision:int=Field(ge=0)

class IncidentCaseLinkRemoval(BaseModel):
    reason:str=Field(min_length=10,max_length=4000)
    expected_revision:int=Field(ge=0)

class CaseEvidenceEdit(IncidentCaseLinkRemoval):
    scan_id:str=Field(min_length=1,max_length=36)


class IncidentDetectionLink(CaseEvidenceEdit):
    related_host:str=Field(min_length=1,max_length=36)
    related_id:str=Field(pattern=r'^[a-f0-9]{64}$')
    related_scan:str=Field(min_length=1,max_length=36)


class IncidentProgress(CaseEvidenceEdit):
    expected_updated:float=Field(gt=0,allow_inf_nan=False)
    progress:str=Field(pattern=r'^(investigating|patched|verified_recovered)$')


def save_case_evidence(host_id,incident_id,body,user,write):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=s.get(incidents.Incident,incident_id,with_for_update=True)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
        try:write(s,row,body,user['username'])
        except LookupError as e:raise HTTPException(404,str(e))
        except incidents.CaseRevisionConflict as e:raise HTTPException(409,str(e))
        except ValueError as e:raise HTTPException(422,str(e))
        s.commit()
        return incidents.case_state(s,row)


@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/case/detections')
def security_case_detection(host_id:str,incident_id:str,body:IncidentDetectionLink,user=Depends(admin_user)):
    return save_case_evidence(host_id,incident_id,body,user,incidents.link_detection)


@app.put('/api/hosts/{host_id}/security/incidents/{incident_id}/case/progress')
def security_case_progress(host_id:str,incident_id:str,body:IncidentProgress,user=Depends(admin_user)):
    return save_case_evidence(host_id,incident_id,body,user,incidents.record_progress)


class IncidentNote(BaseModel):
    category:str=Field(default='observation',pattern=r'^(observation|hypothesis|action|verification)$')
    note:str=Field(min_length=1,max_length=4000)

@app.get('/api/hosts/{host_id}/security/incidents/{incident_id}/case')
def security_incident_case(host_id:str,incident_id:str,user=Depends(admin_user)):
    with Session() as s:
        row=s.get(incidents.Incident,incident_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
        return incidents.case_state(s,row)

@app.put('/api/hosts/{host_id}/security/incidents/{incident_id}/case')
def security_incident_case_priority(host_id:str,incident_id:str,body:IncidentCasePriority,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            try:incidents.update_case_priority(s,row,body.severity,body.deadline,body.reason,user['username'],body.expected_revision)
            except incidents.CaseRevisionConflict as e:raise HTTPException(409,str(e))
            except ValueError as e:raise HTTPException(422,str(e))
            s.commit();return incidents.case_state(s,row)

@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/case/links')
def security_incident_case_link(host_id:str,incident_id:str,body:IncidentCaseLink,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            try:incidents.add_case_link(s,row,body.kind,body.label,body.url,body.reason,user['username'],body.expected_revision)
            except incidents.CaseRevisionConflict as e:raise HTTPException(409,str(e))
            except ValueError as e:raise HTTPException(422,str(e))
            s.commit();return incidents.case_state(s,row)

@app.delete('/api/hosts/{host_id}/security/incidents/{incident_id}/case/links/{link_id}')
def security_incident_case_link_removal(host_id:str,incident_id:str,link_id:str,body:IncidentCaseLinkRemoval,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            try:incidents.remove_case_link(s,row,link_id,body.reason,user['username'],body.expected_revision)
            except incidents.CaseRevisionConflict as e:raise HTTPException(409,str(e))
            except LookupError as e:raise HTTPException(404,str(e))
            except ValueError as e:raise HTTPException(422,str(e))
            s.commit();return incidents.case_state(s,row)

@app.put('/api/hosts/{host_id}/security/incidents/{incident_id}/owner')
def security_incident_owner(host_id:str,incident_id:str,body:IncidentOwner,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            try:incidents.assign(s,row,body.owner,body.reason,user['username'],body.expected_revision)
            except ValueError as e:raise HTTPException(409 if 'changed' in str(e) else 422,str(e))
            s.commit();return incidents.case_state(s,row)

def _incident_or_404(s,host_id,incident_id):
    row=s.get(incidents.Incident,incident_id)
    if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
    return row

@app.get('/api/hosts/{host_id}/security/incidents/{incident_id}/suppressions')
def security_incident_suppressions(host_id:str,incident_id:str,user=Depends(admin_user),include_evidence:bool=False):
    with Session() as s:
        row=_incident_or_404(s,host_id,incident_id)
        result={'items':incident_suppression_store.listing(s,row)}
        if include_evidence:
            result['as_of']=int(time.time())
            try:
                result['finding']=incident_suppression.fingerprint(row.evidence)
                result['fingerprint_digest']=incident_suppression.fingerprint_digest(row.evidence)
            except incident_suppression.SuppressionRefused:
                result['finding']=None
        return result

@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/suppressions')
def security_incident_suppression_create(host_id:str,incident_id:str,body:incident_suppression_store.SuppressionInput,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=_incident_or_404(s,host_id,incident_id)
            try:result=incident_suppression_store.create(s,row,body,user['username'],(user['role'],))
            except incident_suppression_store.Conflict as e:raise HTTPException(409,str(e))
            except incident_suppression.SuppressionRefused as e:raise HTTPException(422,str(e))
            s.commit();return result

@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/suppressions/{suppression_id}/revoke')
def security_incident_suppression_revoke(host_id:str,incident_id:str,suppression_id:str,body:incident_suppression_store.RevokeInput,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=_incident_or_404(s,host_id,incident_id)
            try:result=incident_suppression_store.revoke(s,row,suppression_id,body,user['username'],(user['role'],))
            except incident_suppression_store.Conflict as e:raise HTTPException(409,str(e))
            except incident_suppression.SuppressionRefused as e:raise HTTPException(422,str(e))
            if result is None:raise HTTPException(404,'Suppression not found')
            s.commit();return result

@app.post('/api/hosts/{host_id}/security/incidents/{incident_id}/notes')
def security_incident_note(host_id:str,incident_id:str,body:IncidentNote,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True):
        with Session() as s:
            row=s.get(incidents.Incident,incident_id)
            if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
            try:incidents.add_note(s,row,body.note,user['username'],body.category)
            except ValueError as e:raise HTTPException(422,str(e))
            s.commit();return {'recorded':True}

@app.get('/api/hosts/{host_id}/security/incidents/{incident_id}/related')
def security_related_evidence(host_id:str,incident_id:str,offset:DatabaseInteger=0,as_of:float|None=None,expected_digest:str='',user=Depends(admin_user)):
    from . import security_correlation
    if offset<0 or offset>1_000_000 or len(expected_digest)>64:raise ValueError('Invalid evidence page')
    with Session() as s:
        host_or_404(s,host_id)
        row=s.get(incidents.Incident,incident_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
        return security_correlation.page(s,row,offset,as_of,expected_digest)

@app.get('/api/hosts/{host_id}/security/incidents/{incident_id}/timeline')
def security_incident_timeline(host_id:str,incident_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=s.get(incidents.Incident,incident_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Incident not found')
        events=list(s.scalars(select(incidents.IncidentEvent).where(incidents.IncidentEvent.incident_id==row.id).order_by(incidents.IncidentEvent.created.desc(),incidents.IncidentEvent.id).offset(offset).limit(51)))
        return {'items':[object_dict(e) for e in events[:50]],'more':len(events)>50,'note':'Timeline recording begins with this version; older receipts and plans remain available.'}

@app.get('/api/security/indicators/{sha256}')
def security_indicator_matches(sha256:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if not re.fullmatch('[a-f0-9]{64}',sha256) or offset<0:raise ValueError('Invalid hash or offset')
    with Session() as s:
        rows=list(s.scalars(select(incidents.Incident).where(incidents.indicator_condition(sha256)).order_by(incidents.Incident.updated.desc(),incidents.Incident.id).offset(offset).limit(51)))
        return {'items':[{'id':r.id,'host_id':r.host_id,'state':r.state,'path':r.evidence['path'],'updated':r.updated,'scan_id':r.scan_id} for r in rows[:50]],'more':len(rows)>50,'scope':'Recorded detections only; this does not perform a fleet scan.'}


class SecurityInspectionInput(BaseModel):
    custom_paths:list[str]=Field(default_factory=list,max_length=16)
    packages:list[str]=Field(default_factory=list,max_length=16)
    persistence:bool=True

@app.post('/api/hosts/{host_id}/security/inspections')
def queue_security_inspection(host_id:str,body:SecurityInspectionInput,user=Depends(admin_user)):
    from target.agent import validate_inspection
    validate_inspection(body.packages,body.persistence,body.custom_paths)
    with worker.Lock('security-inspection-queue'), Session() as s:
        host_or_404(s,host_id)
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['security-inspect','vendor-inspect']),Job.state.in_(['queued','running'])).limit(1)):
            raise HTTPException(409,'A security inspection is already queued or running for this server')
        return {'job_id':worker.enqueue(s,host_id,'security-inspect',body.model_dump())}

class VendorInspectionInput(BaseModel):
    bundle_id:str=Field(pattern=r'^[A-Za-z0-9_-]{1,64}$')

@app.post('/api/hosts/{host_id}/security/vendor-inspections')
def queue_vendor_inspection(host_id:str,body:VendorInspectionInput,user=Depends(admin_user)):
    # Authentication and archive parsing happen on the worker, outside HTTP requests.
    with worker.Lock('security-inspection-queue'),Session() as s:
        host_or_404(s,host_id)
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['security-inspect','vendor-inspect']),Job.state.in_(['queued','running'])).limit(1)):
            raise HTTPException(409,'An inspection is already queued or running for this server')
        return {'job_id':worker.enqueue(s,host_id,'vendor-inspect',body.model_dump())}

@app.get('/api/hosts/{host_id}/security/inspections')
def security_inspections(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        rows=list(s.scalars(select(incidents.Inspection).where(incidents.Inspection.host_id==host_id).order_by(incidents.Inspection.created.desc(),incidents.Inspection.id).offset(offset).limit(7)))
        return {'items':[object_dict(r) for r in rows[:6]],'more':len(rows)>6}


@app.get('/api/hosts/{host_id}/security/inspections/{inspection_id}/comparison')
def persistence_comparison(host_id:str,inspection_id:str,user=Depends(admin_user)):
    from .persistence import compare
    with Session() as s:
        host_or_404(s,host_id)
        row=s.get(incidents.Inspection,inspection_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Inspection not found')
        # Skip package-only inspections, but never skip an incomplete inventory:
        # doing so would conceal the coverage gap between observations.
        table=incidents.Inspection
        previous=s.scalar(select(table).where(table.host_id==host_id,
            (table.created<row.created)|((table.created==row.created)&(table.id<row.id)),
            table.report['persistence']['state'].as_string().in_(['collected','incomplete']))
            .order_by(table.created.desc(),table.id.desc()).limit(1))
        result=compare(previous.report.get('persistence') if previous else None,row.report.get('persistence'))
        return {**result,'inspection_id':row.id,'previous_id':previous.id if previous else None,
                'created':row.created,'previous_created':previous.created if previous else None}


class AgentPolicyInput(BaseModel):
    # None (or omitted) means "use the global default"; False/True are explicit overrides.
    auto_upgrade:bool|None=None
    auto_repair:bool|None=None
    expected:dict

class AgentGlobalPolicyInput(BaseModel):
    auto_upgrade:bool=False
    auto_repair:bool=False
    expected:dict

@app.get('/api/hosts/{host_id}/security/agent')
def agent_state(host_id:str,user=Depends(admin_user)):
    from . import agent_maintenance
    with Session() as s:return agent_maintenance.public(s,host_or_404(s,host_id))

@app.get('/api/settings/agent-maintenance')
def agent_global_policy(user=Depends(admin_user)):
    from . import agent_maintenance
    with Session() as s:return agent_maintenance.global_policy(s)

@app.put('/api/settings/agent-maintenance')
def agent_global_policy_update(body:AgentGlobalPolicyInput,user=Depends(admin_user)):
    from . import agent_maintenance
    value={'auto_upgrade':body.auto_upgrade,'auto_repair':body.auto_repair}
    try:saved=agent_maintenance.save_global(value,body.expected,lambda s:audit(s,'agent global policy updated',json.dumps(value)))
    except agent_maintenance.StalePolicy:raise HTTPException(409,'Global agent policy changed; refresh before saving')
    if not saved:raise HTTPException(409,'Global agent policy is being changed; refresh and retry')
    return value

class MalwarePolicyInput(BaseModel):
    model_config={'extra':'forbid'}
    policy:dict
    expected_revision:str=Field(pattern=r'^[0-9a-f]{64}$')

@app.get('/api/settings/malware-response')
def malware_policy_read(user=Depends(admin_user)):
    from . import malware_policy
    with Session() as s:return malware_policy.state(s)

@app.get('/api/settings/malware-response/overrides')
def malware_policy_overrides(user=Depends(admin_user)):
    """Read-only fleet list of restrict-only server overrides (#1033); counts only, never paths or hashes."""
    from . import malware_policy
    with Session() as s:return malware_policy.overrides(s)

@app.put('/api/settings/malware-response')
def malware_policy_update(body:MalwarePolicyInput,user=Depends(admin_user)):
    # Stores policy only: no detector, executor, provider call or response authorization runs here.
    from . import malware_policy,malware_response
    try:return malware_policy.save(body.policy,body.expected_revision,user['username'])
    except malware_response.Invalid as exc:raise HTTPException(400,'Invalid malware response policy: '+str(exc))
    except malware_policy.EnforcementUnavailable:raise HTTPException(409,'Enforce mode is unavailable until a containment executor exists; choose Disabled or Monitor only')
    except malware_policy.StalePolicy:raise HTTPException(409,'The malware response policy changed; refresh before saving')
    except malware_policy.Busy:raise HTTPException(409,'The malware response policy is being changed; refresh and retry')

class ServerMalwareOverrideInput(BaseModel):
    model_config={'extra':'forbid'}
    override:dict
    expected_revision:str=Field(pattern=r'^[0-9a-f]{64}$')

@app.get('/api/hosts/{host_id}/malware-response')
def server_malware_policy_read(host_id:str,user=Depends(admin_user)):
    from . import malware_policy
    with Session() as s:
        host_or_404(s,host_id);return malware_policy.server_state(s,host_id)

@app.put('/api/hosts/{host_id}/malware-response')
def server_malware_policy_update(host_id:str,body:ServerMalwareOverrideInput,user=Depends(admin_user)):
    """Save a restrict-only server override (#940); it never adds response authority."""
    from . import malware_policy,malware_response
    with Session() as s:host_or_404(s,host_id)
    try:return malware_policy.save_server(host_id,body.override,body.expected_revision,user['username'])
    except malware_response.Invalid as exc:raise HTTPException(400,'Invalid server malware response override: '+str(exc))
    except malware_policy.StalePolicy:raise HTTPException(409,'The server malware response override changed; refresh before saving')
    except malware_policy.Busy:raise HTTPException(409,'The malware response policy is being changed; refresh and retry')

@app.put('/api/hosts/{host_id}/security/agent')
def agent_policy(host_id:str,body:AgentPolicyInput,user=Depends(admin_user)):
    from . import agent_maintenance
    with host_change(host_id):
        with Session() as s:
            host_or_404(s,host_id)
            if body.expected!=agent_maintenance.policy(s,host_id):raise HTTPException(409,'Agent policy changed; refresh before saving')
            value={k:v for k,v in (('auto_upgrade',body.auto_upgrade),('auto_repair',body.auto_repair)) if v is not None}
            row=s.get(Setting,'agent-policy:'+host_id)
            if row:row.value=value
            else:s.add(Setting(key='agent-policy:'+host_id,value=value))
            audit(s,'agent policy updated',host_id+' overrides '+json.dumps(value));s.commit()
            return agent_maintenance.public(s,host_or_404(s,host_id))['policy']

@app.post('/api/hosts/{host_id}/security/agent/{action}')
def agent_action(host_id:str,action:str,user=Depends(admin_user)):
    from . import agent_maintenance
    if action not in ('check','update'):raise HTTPException(404,'Unknown agent operation')
    with host_change(host_id):
        with Session() as s:
            host=host_or_404(s,host_id)
            if not host.fingerprint:raise HTTPException(409,'Pin the host identity first')
            if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['agent-check','agent-update']),Job.state.in_(['queued','running'])).limit(1)):
                raise HTTPException(409,'Agent maintenance is already queued')
            return {'job_id':worker.enqueue(s,host_id,'agent-'+action,{'release':agent_maintenance.release_id(host),'automatic':False})}


class PersistenceApproval(BaseModel):
    review_digest:str|None=Field(default=None,pattern=r'^[a-f0-9]{64}$')
    inspection_id:str=Field(max_length=36)
    evidence_digest:str=Field(pattern=r'^[a-f0-9]{64}$')
    expected:str=Field(default='',max_length=36)
    reason:str=Field(min_length=10,max_length=4000)

@app.get('/api/hosts/{host_id}/security/baseline')
def get_persistence_baseline(host_id:str,user=Depends(admin_user)):
    from . import persistence
    with Session() as s:
        host_or_404(s,host_id)
        return persistence.review(s,host_id)

@app.post('/api/hosts/{host_id}/security/baseline')
def approve_persistence_baseline(host_id:str,body:PersistenceApproval,user=Depends(admin_user)):
    from . import persistence
    with host_change(host_id,allow_quarantined=True),Session() as s:
        host_or_404(s,host_id)
        try:identifier=persistence.approve(s,host_id,body.inspection_id,body.evidence_digest,body.expected,body.reason,user['username'],body.review_digest)
        except ValueError as error:raise HTTPException(409,str(error)) from None
        s.commit()
        return {'id':identifier}

@app.get('/api/hosts/{host_id}/security/baseline/history')
def persistence_baseline_history(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id)
        table=incidents.PersistenceBaseline
        rows=list(s.scalars(select(table).where(table.host_id==host_id).order_by(table.created.desc(),table.id).offset(offset).limit(21)))
        return {'items':[object_dict(row) for row in rows[:20]],'more':len(rows)>20}


class PersistenceMonitorInput(BaseModel):
    custom_paths:list[str]=Field(default_factory=list,max_length=16)
    enabled:bool=False
    interval_hours:int=Field(default=12,ge=1,le=168)
    link_incidents:bool=False
    expected_revision:str=Field(default='',max_length=36)

@app.get('/api/hosts/{host_id}/security/persistence-monitor')
def get_persistence_monitor(host_id:str,user=Depends(admin_user)):
    from .persistence import monitor_policy
    with Session() as s:
        host_or_404(s,host_id)
        return monitor_policy(s,host_id)

@app.put('/api/hosts/{host_id}/security/persistence-monitor')
def save_persistence_monitor(host_id:str,body:PersistenceMonitorInput,user=Depends(admin_user)):
    from .persistence import monitor_policy
    from target.agent import validate_custom_paths
    validate_custom_paths(body.custom_paths)
    with worker.Lock('security-inspection-queue'),Session() as s:
        host_or_404(s,host_id)
        if monitor_policy(s,host_id)['revision']!=body.expected_revision:raise HTTPException(409,'Monitoring policy changed; refresh before saving')
        value={k:v for k,v in body.model_dump().items() if k!='expected_revision'}
        value['revision']=str(uuid.uuid4())
        s.merge(Setting(key='persistence-monitor:'+host_id,value=value))
        audit(s,'persistence monitoring policy',host_id+' '+user['username']+' '+json.dumps(value));s.commit()
        return value

@app.get('/api/hosts/{host_id}/security/persistence-incidents')
def startup_incidents(host_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        host_or_404(s,host_id);table=incidents.PersistenceIncident
        rows=list(s.scalars(select(table).where(table.host_id==host_id).order_by(table.updated.desc(),table.id).offset(offset).limit(11)))
        from .startup_ai import plans
        return {'items':[object_dict(row)|{'plans':plans(s,row)} for row in rows[:10]],'more':len(rows)>10}

@app.get('/api/hosts/{host_id}/security/persistence-incidents/{incident_id}/history')
def startup_incident_history(host_id:str,incident_id:str,offset:DatabaseInteger=0,user=Depends(admin_user)):
    if offset<0:raise ValueError('Invalid offset')
    with Session() as s:
        row=s.get(incidents.PersistenceIncident,incident_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Startup incident not found')
        detections=list(s.scalars(select(incidents.PersistenceDetection).where(incidents.PersistenceDetection.incident_id==incident_id).order_by(incidents.PersistenceDetection.created.desc(),incidents.PersistenceDetection.inspection_id).offset(offset).limit(21)))
        reviews=list(s.scalars(select(incidents.PersistenceReview).where(incidents.PersistenceReview.incident_id==incident_id).order_by(incidents.PersistenceReview.created.desc(),incidents.PersistenceReview.id).offset(offset).limit(21)))
        return {'baseline_id':row.baseline_id,'detections':[object_dict(r) for r in detections[:20]],'reviews':[object_dict(r) for r in reviews[:20]],'more':len(detections)>20 or len(reviews)>20}

@app.put('/api/hosts/{host_id}/security/persistence-incidents/{incident_id}')
def review_startup_incident(host_id:str,incident_id:str,body:IncidentReview,user=Depends(admin_user)):
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=s.get(incidents.PersistenceIncident,incident_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Startup incident not found')
        if row.updated!=body.expected_updated:raise HTTPException(409,'Startup incident changed; refresh before reviewing')
        reason=body.reason.strip()
        if len(reason)<10:raise ValueError('Provide a review reason of at least 10 characters')
        if row.state==body.state:raise HTTPException(409,'Incident already has this state')
        previous=row.state;row.state=body.state;row.updated=max(time.time(),row.updated+.000001)
        from .persistence import notify_review
        notify_review(s,row,previous)
        s.add(incidents.PersistenceReview(id=str(uuid.uuid4()),incident_id=row.id,actor=user['username'],state=row.state,reason=reason))
        audit(s,'startup incident reviewed',row.id+' '+user['username']+' '+row.state);s.commit()
        return object_dict(row)


class StartupPlanRequest(BaseModel):
    expected_updated:float=Field(ge=0,allow_inf_nan=False)

@app.post('/api/hosts/{host_id}/security/persistence-incidents/{incident_id}/plan')
def queue_startup_plan(host_id:str,incident_id:str,body:StartupPlanRequest,user=Depends(admin_user)):
    from . import startup_ai
    with worker.Lock('security-plan-queue'),host_change(host_id,allow_quarantined=True),Session() as s:
        host_or_404(s,host_id);row=s.get(incidents.PersistenceIncident,incident_id)
        if not row or row.host_id!=host_id:raise HTTPException(404,'Startup incident not found')
        if row.updated!=body.expected_updated:raise HTTPException(409,'Incident changed; refresh before requesting a plan')
        startup_ai.evidence(s,row)
        if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.action.in_(['security-plan','startup-plan']),Job.state.in_(['queued','running'])).limit(1)):
            raise HTTPException(409,'An incident plan is already queued or running for this server')
        payload={'incident_id':row.id,'expected_updated':repr(row.updated)}
        current=ai_connections.resolve(config(s),ai_connections.active_routes(s),'startup_plan')
        if current['ok']:
            # Freeze the model route so a later settings change cannot redirect this job.
            try:payload['ai_route']=startup_ai.route(s)
            except ValueError as error:raise HTTPException(409,str(error)) from error
        # Preserve the exact revision through MySQL's JSON number serialization.
        return {'job_id':worker.enqueue(s,host_id,'startup-plan',payload)}

@app.post('/api/hosts/{host_id}/security/persistence-incidents/{incident_id}/plans/{plan_id}/approve')
def approve_startup_plan(host_id:str,incident_id:str,plan_id:str,body:SecurityPlanApproval,user=Depends(admin_user)):
    from . import startup_ai
    with host_change(host_id,allow_quarantined=True),Session() as s:
        row=s.get(incidents.PersistenceIncident,incident_id);plan=s.get(incidents.Plan,plan_id)
        if not row or row.host_id!=host_id or not plan or plan.incident_id!=row.id:raise HTTPException(404,'Startup plan not found')
        try:current=incidents.digest(startup_ai.evidence(s,row))
        except ValueError as error:raise HTTPException(409,str(error)) from None
        if plan.state!='draft' or plan.evidence_digest!=current or body.evidence_digest!=current or time.time()-plan.created>86400:
            raise HTTPException(409,'Startup plan is stale or already reviewed')
        plan.state='approved';plan.approved_by=user['username'];plan.expires=time.time()+3600
        audit(s,'startup plan approved for manual response',host_id+' '+plan.id+' '+user['username']);s.commit()
        return {'execution':'manual_only','expires':plan.expires}


@app.get('/api/hosts/{host_id}/security/startup-inventory')
def startup_inventory(host_id:str,offset:DatabaseInteger=0,q:str='',expected_digest:str='',user=Depends(admin_user)):
    from . import startup_inventory as inventory
    if offset<0 or offset>256 or len(q)>200 or (expected_digest and not re.fullmatch('[a-f0-9]{64}',expected_digest)):
        raise ValueError('Invalid startup inventory page')
    with Session() as s:
        host_or_404(s,host_id)
        return inventory.page(s,host_id,offset,q,expected_digest)


@app.get('/api/hosts/{host_id}/security/automation-conflicts')
def automation_conflict_findings(host_id:str,user=Depends(admin_user)):
    """Read-only conflict findings from stored inventory and jobs; never a disable plan or action (#1965)."""
    from . import automation_conflict_findings as conflicts
    with Session() as s:
        host=host_or_404(s,host_id)
        if host.deleted_at:raise HTTPException(409,'Deleted servers have no current automation findings')
        return conflicts.findings(s,host_id)
