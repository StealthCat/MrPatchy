"""Live firmware collection projection; no persistence or execution permission."""
import time
from . import firmware_inventory

STATUSES=frozenset({'ok','missing_tool','permission_denied','timeout','output_limit',
                   'invalid_json','malformed_output','collection_failed','transport_failed'})


def report(raw,now=None):
    now=time.time() if now is None else now
    status=raw.get('collection_status') if isinstance(raw,dict) else None
    if not isinstance(raw,dict) or type(raw.get('version')) is not int or raw['version']!=1 or not isinstance(status,str) or status not in STATUSES:
        status='malformed_output'
    if status=='ok':
        if raw.get('tool_present') is not True or type(raw.get('exit_code')) is not int or raw['exit_code']!=0:status='malformed_output'
        at=raw.get('observed_at')
        if type(at) not in (int,float) or not 0<at<253402300800:status='malformed_output'
    if status=='ok':
        for key in ('devices','updates'):
            payload=raw.get(key)
            if not isinstance(payload,dict) or not isinstance(payload.get('Devices'),list) or len(payload['Devices'])>512 or any(not isinstance(item,dict) for item in payload['Devices']):status='malformed_output'
    if status!='ok':
        value={'tool_present':status!='missing_tool','exit_code':1,'error':status}
    else:
        value={'tool_present':True,'exit_code':0,'observed_at':at,
               'devices':raw.get('devices'),'updates':raw.get('updates'),
               'catalog_refreshed_at':None}
    try:result=firmware_inventory.classify_collection(value,now=now)
    except (TypeError,ValueError,KeyError,OverflowError):
        status='malformed_output'
        result=firmware_inventory.classify_collection({'exit_code':1,'error':status},now=now)
    if status=='ok' and result['status']=='collection_failed':
        status='malformed_output';result['reason']=status
    # Defense in depth for older/malformed helper payloads: never export URLs or summaries.
    for device in result['devices']:
        for release in device.get('releases',[]):
            release['uri']=None;release['summary']=None
    result['collection_status']=status
    result['observed_at']=value.get('observed_at')
    result['coverage']='Passive fwupd inventory only; catalog freshness is unknown. No metadata refresh, staging or installation. Device IDs and hardware-class GUIDs are retained; serials and instance IDs are omitted.'
    return result
