"""Security incident/scan and inspection pagers share the guarded panel pager (#192).

Each test runs the real ``serverSecurity`` or ``serverIntegrity`` renderer from
server.js in node against a minimal DOM. Only the paged panel requests stay
pending; every other request (policy, monitoring, side panels) never settles,
so the tests observe just the pager's paging, refresh and failure handling.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SERVER = (ROOT / 'app/static/server.js').read_text()
needs_node = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')


def _function(name):
    match = re.search(rf"(?:async )?function {name}\([^)]*\)\{{", SERVER)
    assert match, f'{name} not found'
    depth = 0
    for index in range(match.end() - 1, len(SERVER)):
        if SERVER[index] == '{':
            depth += 1
        elif SERVER[index] == '}':
            depth -= 1
            if depth == 0:
                return SERVER[match.start():index + 1]
    raise AssertionError(f'{name} is incomplete')


PAGED = r'/security/(incidents|history|inspections)\?|/security(/baseline)?$'


def _run(start, steps):
    script = r"""
let alive=true;
const requests=[],messages=[],errors=[];
function toast(message){messages.push(message);}
function api(url,method){if(method||!new RegExp(%s).test(url))return new Promise(()=>{});return new Promise((resolve,reject)=>requests.push({url,resolve,reject}));}
function esc(value){return String(value).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');}
function currentView(){return alive;}
function badge(value){return esc(value);}
function date(value){return esc(value);}
function isAdmin(){return false;}
function scannerRecordControls(){return '';}
function exportResponseRecord(){}
function securitySignatureSummary(){return '';}
function serverIncidentActions(){}
function renderExecutionScans(){return new Promise(()=>{});}
function isolatedPanel(){return new Promise(()=>{});}
const renderEvidenceVault=null,renderEvidenceArchives=null,renderQuarantines=null,renderProcessResponses=null,
 renderRepairPreparations=null,renderRepairStages=null,renderRepairPublications=null;
function vendorInspectionFindings(){return '';}
function packageInspectionFindings(){return '';}
function renderPersistenceBaseline(){}
function renderPersistenceMonitoring(){return new Promise(()=>{});}
function panelError(target,title,error){errors.push(title+': '+error.message);target.innerHTML='<p>'+title+'</p>';}
function make(){return {onclick:null,onsubmit:null,oninput:null,disabled:false,isConnected:true,innerHTML:'',
 elements:new Proxy({},{get:(t,k)=>t[k]||(t[k]={value:'',checked:false})}),querySelector:()=>make(),querySelectorAll:()=>[]};}
const nodes={};let html='';
const root={isConnected:true,
 get innerHTML(){return html;},
 set innerHTML(value){html=value;for(const [,id] of value.matchAll(/ id="([^"]+)"/g))nodes['#'+id]=make();},
 querySelector:selector=>nodes[selector]||(nodes[selector]=make()),querySelectorAll:()=>[]};
%s
%s
%s
const settle=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
 %s
 const click=id=>root.querySelector('#'+id).onclick();
 const disabled=id=>root.querySelector('#'+id).disabled;
 const state={};
 %s
 await settle();
 console.log(JSON.stringify({urls:requests.map(r=>r.url),messages,errors,state,
  incidents:root.querySelector('#security-incidents').innerHTML,history:root.querySelector('#security-history').innerHTML,
  reports:root.querySelector('#inspection-reports').innerHTML}));
})();
""" % (json.dumps(PAGED), _function('panelPager'), _function('serverSecurity'), _function('serverIntegrity'), start, steps)
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


SECURITY = "serverSecurity(1,{root,hostId:'h1'});"
INTEGRITY = "serverIntegrity(1,{root,hostId:'h1'});"


def _security(request_index, incidents, scans, more=True):
    # One security load issues latest, incidents and history requests together.
    return (f"requests[{request_index}].resolve({{state:'complete'}});"
            f"requests[{request_index + 1}].resolve({json.dumps({'items': [{'id': i, 'state': 'open', 'updated': 1, 'evidence': {'path': i}} for i in incidents], 'more': more})});"
            f"requests[{request_index + 2}].resolve({json.dumps({'items': [{'id': s, 'created': 1, 'report': {'state': s}} for s in scans], 'more': more})});await settle();")


def _inspections(request_index, ids, more=True):
    report = {'state': 'complete', 'packages': [], 'trust_basis': 'local'}
    return (f"requests[{request_index}].resolve({json.dumps({'items': [{'id': i, 'created': 'at-' + i, 'report': report} for i in ids], 'more': more})});"
            f"requests[{request_index + 1}].resolve({{}});await settle();")


def test_security_and_inspection_pagers_use_the_shared_guarded_pager():
    security, integrity = _function('serverSecurity'), _function('serverIntegrity')
    assert 'const pager=panelPager(alive);' in security
    assert 'const reload=()=>pager.run(load,error=>toast(error.message));' in security
    assert "const first=()=>pager.run(load,error=>panelError(latest," in security
    assert 'const pager=panelPager(current,6);' in integrity
    assert "pager.bind(root,'inspection',load);" in integrity
    for source in (security, integrity):
        assert 'if(!pager.live(request))return;' in source
        assert 'request===ticket' not in source and 'request!==ticket' not in source
        assert '=load().catch(' not in source


@needs_node
def test_security_pages_incidents_and_scans_independently_and_refreshes():
    result = _run(SECURITY, _security(0, ['i1'], ['s1'])
                  + "click('incident-next');" + _security(3, ['i2'], ['s1'])
                  + "click('scan-next');" + _security(6, ['i2'], ['s2'])
                  + "click('security-refresh');" + _security(9, ['i2'], ['s2'])
                  + "click('incident-prev');" + _security(12, ['i1'], ['s2'], more=False)
                  + "state.incidentPrev=disabled('incident-prev');state.incidentNext=disabled('incident-next');state.scanPrev=disabled('scan-prev');")
    incidents = [u for u in result['urls'] if '/incidents?' in u]
    scans = [u for u in result['urls'] if '/history?' in u]
    assert incidents == ['/hosts/h1/security/incidents?offset=' + str(o) for o in (0, 20, 20, 20, 0)]
    assert scans == ['/hosts/h1/security/history?offset=' + str(o) for o in (0, 0, 20, 20, 20)]
    assert 'i1' in result['incidents'] and 's2' in result['history']
    assert result['state'] == {'incidentPrev': True, 'incidentNext': True, 'scanPrev': False}
    assert result['messages'] == [] and result['errors'] == []


@needs_node
def test_superseded_security_page_failure_does_not_toast_over_the_newer_page():
    # Regression: on main this catch checked only root.isConnected, not its ticket.
    result = _run(SECURITY, _security(0, ['i1'], ['s1'])
                  + "click('incident-next');click('incident-next');"
                  + _security(6, ['i3'], ['s1'])
                  + "requests[4].reject(Error('stale page failed'));await settle();"
                  + "click('scan-next');requests[10].reject(Error('page failed'));await settle();")
    assert result['messages'] == ['page failed']
    assert 'i3' in result['incidents']


@needs_node
def test_superseded_security_page_success_does_not_replace_the_newer_page():
    result = _run(SECURITY, _security(0, ['i1'], ['s1'])
                  + "click('incident-next');click('security-refresh');"
                  + _security(6, ['i2'], ['s1'])
                  + _security(3, ['stale'], ['stale']))
    assert 'i2' in result['incidents'] and 'stale' not in result['incidents'] + result['history']


@needs_node
def test_security_page_failure_after_leaving_the_view_is_ignored():
    # Regression: on main the detached-view check used root.isConnected only.
    result = _run(SECURITY, _security(0, ['i1'], ['s1'])
                  + "click('incident-next');alive=false;requests[4].reject(Error('departed failed'));await settle();")
    assert result['messages'] == []


@needs_node
def test_initial_security_failure_shows_panel_error_only_while_current():
    result = _run(SECURITY, "requests[1].reject(Error('incidents failed'));await settle();")
    assert result['errors'] == ['Latest scan coverage and incidents: incidents failed']
    result = _run(SECURITY, "alive=false;requests[1].reject(Error('departed failed'));await settle();")
    assert result['errors'] == [] and result['messages'] == []


@needs_node
def test_inspections_page_by_six_and_refresh():
    result = _run(INTEGRITY, _inspections(0, ['a'])
                  + "click('inspection-next');" + _inspections(2, ['b'])
                  + "click('inspection-refresh');" + _inspections(4, ['b'], more=False)
                  + "state.next=disabled('inspection-next');state.prev=disabled('inspection-prev');"
                  + "click('inspection-prev');" + _inspections(6, ['a'])
                  + "state.prevAtStart=disabled('inspection-prev');")
    assert [u for u in result['urls'] if 'inspections' in u] == [
        '/hosts/h1/security/inspections?offset=' + str(o) for o in (0, 6, 6, 0)]
    assert result['state'] == {'next': True, 'prev': False, 'prevAtStart': True}
    assert 'at-a' in result['reports'] and result['messages'] == [] and result['errors'] == []


@needs_node
def test_superseded_inspection_failure_does_not_toast_over_the_newer_page():
    # Regression: on main this catch checked only current(), not its ticket.
    result = _run(INTEGRITY, _inspections(0, ['a'])
                  + "click('inspection-next');click('inspection-next');"
                  + _inspections(4, ['c'])
                  + "requests[2].reject(Error('stale page failed'));await settle();"
                  + "click('inspection-next');requests[6].reject(Error('page failed'));await settle();")
    assert result['urls'][-2] == '/hosts/h1/security/inspections?offset=18'
    assert result['messages'] == ['page failed']
    assert 'at-c' in result['reports']


@needs_node
def test_superseded_inspection_success_does_not_replace_the_newer_page():
    result = _run(INTEGRITY, _inspections(0, ['a'])
                  + "click('inspection-next');click('inspection-refresh');"
                  + _inspections(4, ['b']) + _inspections(2, ['stale']))
    assert 'at-b' in result['reports'] and 'stale' not in result['reports']


@needs_node
def test_initial_inspection_failure_shows_panel_error_only_while_current():
    result = _run(INTEGRITY, "requests[0].reject(Error('inspections failed'));await settle();")
    assert result['errors'] == ['Inspection receipts and startup baseline: inspections failed']
    result = _run(INTEGRITY, "alive=false;requests[0].reject(Error('departed failed'));await settle();")
    assert result['errors'] == [] and result['messages'] == []
