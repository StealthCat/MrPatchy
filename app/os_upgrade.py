"""Bounded report-only OS upgrade snapshots.

Listing and status reads make no target or provider calls. The only target
call is the read-only Ubuntu offer probe (#1940) that the worker's ``refresh``
job makes through the bridge; this module classifies its raw outcome.

Fedora (#2440) is report-only: a reviewed ``dnf system-upgrade`` path is shown
as ``supported`` because nothing verifies that the target release is offered to
this server, and release plans remain APT-only (``target.release.TRANSITIONS``).
"""
import math
import re
import time
from sqlalchemy import select
from .db import Host, Setting
from target import release

STALE_AFTER=7*86400
PREFIX='os-upgrade:'
_UNSET=object()
TIMESTAMP_LIMIT=2**53   # far beyond any real epoch second; larger values are malformed
OFFER_STALE_AFTER=7*86400
OFFER_OUTPUT_LIMIT=4096   # the bridge returns at most this tail of the check's output
OFFER_STATES=('available','not_offered','unknown')
OFFER_REASONS={
    'missing_tool':'do-release-upgrade is not installed (install update-manager-core)',
    'timeout':'the offer check timed out',
    'output_limit':'the offer check produced too much output',
    'failed':'the offer check did not complete',
    'non_zero_exit':'the offer check exited with an unexpected status',
    'malformed_output':'the offer check output was not recognised',
    'unsupported':'this server does not use APT',
    'probe_failed':'the offer check could not be run on the server',
    'unexpected_version':'Ubuntu offered a release other than the reviewed stable destination',
}
# Reviewed Fedora in-place paths whose target has reached general availability
# (Fedora 45: 2026-11-03). Kept apart from target.release.TRANSITIONS, which the
# APT release planner executes; nothing plans or runs a Fedora upgrade.
FEDORA_TRANSITIONS={'43':'44','44':'45'}
# Explicit standard releases only. No inferred derivative, EUS, SAP or RHUI
# eligibility. See docs/checkpoints/305.md for sources and refresh limits.
LEAPP_PATHS={'rhel':{'8.10':'9.8','9.8':'10.2'},'almalinux':{'8.10':'9','9.8':'10','9.9':'10'}}
# Editions and spins that upgrade with dnf system-upgrade. rpm-ostree variants
# (Silverblue, Kinoite, CoreOS, IoT, atomic desktops), containers and unknown
# variants are never asserted to have that path.
FEDORA_DNF_VARIANTS=frozenset({'','server','workstation','cloud','kde','xfce','lxqt','cinnamon','i3','budgie','sway','matecompiz','soas','lxde'})
OFFERED_VERSION=re.compile(r"^New release '(\d{2}\.\d{2}(?:\.\d{1,3})?)(?: LTS)?' available\.$",re.M)
# ubuntu-release-upgrader-core 1:26.04.27 emits this even without -d
# when Prompt=lts and no new distribution is selected.
LTS_NO_OFFER=(
    'Checking for a new Ubuntu release',
    'There is no development version of an LTS available.',
    'To upgrade to the latest non-LTS development release',
    'set Prompt=normal in /etc/update-manager/release-upgrades.',
)
NOT_OFFERED=re.compile(r'^No new release found\.?$',re.M)


def _timestamp(value):
    """Return a finite, bounded numeric timestamp or None.

    Integers are range-checked before any float conversion, so arbitrarily
    large legacy JSON integers (e.g. 10**400) are malformed rather than raising
    OverflowError.
    """
    if type(value) is int:return value if -TIMESTAMP_LIMIT<=value<=TIMESTAMP_LIMIT else None
    if type(value) is float:return value if math.isfinite(value) and -TIMESTAMP_LIMIT<=value<=TIMESTAMP_LIMIT else None
    return None


def snapshot(inventory):
    inv=inventory if isinstance(inventory,dict) else {}
    result={'version':1,'has_os':bool(inv.get('os')),'valid':False,'collected':0}
    collected=_timestamp(inv.get('collected') or 0);files=inv.get('files',{})
    if (collected is None
            or not isinstance(inv.get('os',''),str) or not isinstance(inv.get('status',''),str)
            or not isinstance(files,dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in files.items())):
        return result
    result.update(valid=True,collected=collected)
    if not result['has_os']:return result
    rpm=_rpm_path(inv['os'])
    if rpm is not None:
        result['detected']=rpm
        return result
    try:target=release.transition(inv)
    except ValueError as error:
        result['detected']={'status':'unsupported','message':str(error)[:512]}
    except Exception:
        result['detected']={'status':'unknown','message':'Upgrade availability could not be determined from this inventory.'}
    else:
        item={'distribution':target['distribution'],'from_version':target['from_version'],'to_version':target['version']}
        if target['distribution']=='debian':
            item.update(status='available',message=f"Debian {target['from_version']} can move to Debian {target['version']} ({target['suite']}) through a reviewed release plan.")
        else:
            item.update(status='supported',message=f"Ubuntu {target['from_version']} to {target['version']} is a supported path. Ubuntu's offer for this server has not been checked yet.")
        result['detected']=item
    return result


def _rpm_path(os_text):
    """Only classify documented routes. Never infer an offered release."""
    try:info=release.os_info(os_text)
    except Exception:return None
    kind=info.get('ID')
    version=info.get('VERSION_ID','');variant=info.get('VARIANT_ID','')
    if kind in LEAPP_PATHS:
        target=LEAPP_PATHS[kind].get(version)
        if not target or variant or info.get('IMAGE_ID') or info.get('OSTREE_VERSION'):
            return {'status':'unsupported','message':'No reviewed Leapp path for this release or variant.'}
        name,tool=('RHEL','Leapp') if kind=='rhel' else ('AlmaLinux','ELevate')
        return {'status':'supported','distribution':kind,'from_version':version,'to_version':target,
                'message':f'{name} documents a {tool} path from {version} to {target}. '
                          'Tooling, architecture, subscription, workload eligibility and an offer for this server are unverified.'}
    if kind!='fedora':return None
    if variant not in FEDORA_DNF_VARIANTS:
        return {'status':'unsupported','message':'This Fedora variant is not upgraded with dnf system-upgrade; no in-place path is asserted.'}
    target=FEDORA_TRANSITIONS.get(version)
    if not target:
        return {'status':'unsupported','message':'No reviewed dnf system-upgrade path for fedora '+str(version)[:32]}
    return {'status':'supported','distribution':'fedora','from_version':version,'to_version':target,
            'message':f"Fedora {version} to {target} is a supported dnf system-upgrade path; Mr Patchy does not verify the offer or run the upgrade."}


def _offer_target(value):
    """Return the Ubuntu (from, to) pair an offer may be bound to, or None."""
    detected=value.get('detected') if isinstance(value,dict) else None
    if (isinstance(detected,dict) and detected.get('distribution')=='ubuntu' and detected.get('status')=='supported'
            and isinstance(detected.get('from_version'),str) and isinstance(detected.get('to_version'),str)):
        return detected['from_version'],detected['to_version']
    return None


def probe_applicable(inventory):
    """True when a server's inventory has a supported Ubuntu path whose offer is worth checking."""
    return _offer_target(snapshot(inventory)) is not None


def classify_offer(raw,now=None):
    """Classify the bridge's raw ``upgrade-offer`` outcome; endpoint text is never stored."""
    now=time.time() if now is None else now
    def unknown(reason):return {'state':'unknown','reason':reason,'probed_at':now}
    if not isinstance(raw,dict):return unknown('malformed_output')
    result=raw.get('result')
    if result in ('missing_tool','timeout','output_limit','failed','unsupported','probe_failed'):return unknown(result)
    code=raw.get('exit');output=raw.get('output')
    if result!='completed' or type(code) is not int or not isinstance(output,str) or len(output)>OFFER_OUTPUT_LIMIT:
        return unknown('malformed_output')
    # Keep every match: duplicate identical lines are malformed, not one offer (#1940).
    if LTS_NO_OFFER[1] in output:
        if code==1 and tuple(line.rstrip(' ') for line in output.splitlines())==LTS_NO_OFFER:
            return {'state':'not_offered','probed_at':now}
        return unknown('malformed_output')
    offered=OFFERED_VERSION.findall(output)
    if offered and NOT_OFFERED.search(output):
        return unknown('malformed_output')
    if code==0:
        return {'state':'available','version':offered[0],'probed_at':now} if len(offered)==1 else unknown('malformed_output')
    if code==1:
        return {'state':'not_offered','probed_at':now} if not offered and NOT_OFFERED.search(output) else unknown('malformed_output')
    return unknown('non_zero_exit')


def store(session,host,inventory):
    value=snapshot(inventory)
    # Agent-sourced inventory refreshes carry no offer; keep the last probe while
    # it still describes the same Ubuntu path (#1940).
    previous=session.get(Setting,PREFIX+host.id)
    old=previous.value if previous is not None and isinstance(previous.value,dict) else {}
    target=_offer_target(value)
    if target and isinstance(old.get('offer'),dict) and _offer_target(old)==target:
        value['offer']=old['offer']
    session.merge(Setting(key=PREFIX+host.id,value=value))


def record_offer(session,host,raw,now=None):
    """Bind a classified offer probe to the server's stored Ubuntu snapshot. Returns the stored offer or None."""
    row=session.get(Setting,PREFIX+host.id)
    target=_offer_target(row.value) if row is not None else None
    if not target:return None
    offer={**classify_offer(raw,now),'from_version':target[0],'to_version':target[1]}
    row.value={**row.value,'offer':offer}
    return offer


def _offer_status(offer,detected,now):
    """Overlay a stored Ubuntu offer onto a validated ``supported`` result; None keeps ``supported``."""
    if offer is None:return None
    label=f"Ubuntu {detected['from_version']} to {detected['to_version']}"
    malformed={'status':'unknown','reason':'malformed_output','message':'Ubuntu upgrade offer summary is malformed.'}
    if not isinstance(offer,dict) or offer.get('state') not in OFFER_STATES:return malformed
    probed=_timestamp(offer.get('probed_at'))
    if (probed is None or offer.get('from_version')!=detected['from_version']
            or offer.get('to_version')!=detected['to_version']):return malformed
    if not probed or now-probed>OFFER_STALE_AFTER or probed>now+3600:
        return {'status':'unknown','reason':'stale','offer_checked':probed or None,
                'message':f"{label}: Ubuntu's offer was last checked more than 7 days ago, so availability is not asserted."}
    result={'offer_checked':probed}
    if offer['state']=='not_offered':
        return {**result,'status':'not_offered','message':f"{label} is a supported path, but Ubuntu is not offering it yet."}
    if offer['state']=='available':
        version=offer.get('version')
        if not isinstance(version,str) or not re.fullmatch(r'\d{2}\.\d{2}(?:\.\d{1,3})?',version):return malformed
        if version!=detected['to_version'] and not version.startswith(detected['to_version']+'.'):
            return {**result,'status':'unknown','reason':'unexpected_version',
                    'message':f"{label}: {OFFER_REASONS['unexpected_version']}; availability is not asserted."}
        return {**result,'status':'available','offered_version':version,
                'message':f"Ubuntu has offered {version} to this Ubuntu {detected['from_version']} server; prepare it through a reviewed release plan."}
    reason=offer.get('reason')
    if reason not in OFFER_REASONS:return malformed
    return {**result,'status':'unknown','reason':reason,
            'message':f"{label}: Ubuntu's offer could not be verified because {OFFER_REASONS[reason]}."}


def backfill(connection):
    """One-time startup work, at most 100 inventories materialized per batch.

    New snapshots are refreshed in the same transaction as inventory ingestion.
    API list requests never perform a fallback full-inventory read.
    """
    while True:
        rows=connection.execute(select(Host.id,Host.inventory).outerjoin(Setting,Setting.key==PREFIX+Host.id)
            .where(Setting.key.is_(None)).order_by(Host.id).limit(100)).all()
        if not rows:return
        connection.execute(Setting.__table__.insert(),[{'key':PREFIX+hid,'value':snapshot(inv)} for hid,inv in rows])


def status(host,now=None,*,saved=_UNSET):
    now=time.time() if now is None else now
    # Explicit missing/corrupt persisted snapshots stay unknown. Only callers
    # that already own an inventory may use the standalone detector path.
    value=snapshot(host.inventory) if saved is _UNSET else saved
    if getattr(host,'deleted_at',0) or not getattr(host,'enabled',True):
        return {'status':'unknown','message':'Management is disabled; upgrade availability is not tracked.'}
    if not isinstance(value,dict) or type(value.get('version')) is not int or value['version']!=1:
        return {'status':'unknown','message':'Upgrade inventory summary is unavailable; await an inventory refresh.'}
    if not value.get('has_os'):
        return {'status':'unknown','message':'No operating-system inventory has been collected yet.'}
    collected=_timestamp(value.get('collected'))
    if value.get('valid') is not True or collected is None:
        return {'status':'unknown','message':'Inventory is malformed; upgrade availability is not asserted.'}
    result={'checked':collected or None}
    if not collected or now-collected>STALE_AFTER or collected>now+3600:
        return {**result,'status':'stale','message':'Inventory is older than 7 days; upgrade availability is not asserted.'}
    if host.state!='online':
        return {**result,'status':'unknown','message':'Server is not online; upgrade availability is not asserted.'}
    detected=value.get('detected')
    if not isinstance(detected,dict) or detected.get('status') not in ('available','supported','unsupported','unknown'):
        return {**result,'status':'unknown','message':'Upgrade inventory summary is malformed.'}
    if not isinstance(detected.get('message'),str) or len(detected['message'])>512:
        return {**result,'status':'unknown','message':'Upgrade inventory summary is malformed.'}
    if detected['status'] in ('available','supported'):
        kind=detected.get('distribution');version=detected.get('from_version')
        if not isinstance(kind,str) or not isinstance(version,str):
            return {**result,'status':'unknown','message':'Upgrade inventory summary is malformed.'}
        if kind=='fedora' or kind in LEAPP_PATHS:
            paths=FEDORA_TRANSITIONS if kind=='fedora' else LEAPP_PATHS[kind]
            target=(paths[version],) if version in paths else None
        else:target=release.TRANSITIONS.get(kind,{}).get(version)
        if (not target or target[0]!=detected.get('to_version') or
                detected['status']!=('available' if kind=='debian' else 'supported')):
            return {**result,'status':'unknown','message':'Upgrade inventory summary is malformed.'}
    result={**result,**{k:detected[k] for k in ('status','message','distribution','from_version','to_version') if k in detected}}
    if detected['status']=='supported' and detected.get('distribution')=='ubuntu':
        # Only Ubuntu has an offer probe; a stray offer never relabels another distribution.
        overlay=_offer_status(value.get('offer'),detected,now)
        if overlay is not None:result.update(overlay)
    return result
