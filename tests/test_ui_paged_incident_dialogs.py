"""Incident record dialogs share the guarded panel pager (#192).

Each test runs the real ``serverIncidentActions`` (timeline / matching-hash
``records()`` dialog) or ``incidentRelatedEvidence`` from server.js in node
against a minimal DOM, with every API request left pending until the test
settles it. Regression: on main both dialogs' catch paths ignored their
request ticket, so a superseded failing page overwrote the newer page.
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


def _run(start, steps):
    script = r"""
const requests=[],messages=[];let modalRevision=0;
function toast(message){messages.push(message);}
function api(url){return new Promise((resolve,reject)=>requests.push({url,resolve,reject}));}
function esc(value){return String(value).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');}
function badge(value){return esc(value);}
function date(value){return esc(value);}
function serverLink(){return '#';}
function hostName(id){return id;}
function make(){return {onclick:null,disabled:false,isConnected:true,innerHTML:'',textContent:'',
 replaceChildren(){this.innerHTML='';this.textContent='';},querySelectorAll:()=>[],close(){modalRevision++;}};}
const nodes={};
function $(selector){return nodes[selector]||(nodes[selector]=make());}
function modal(title,html){modalRevision++;for(const [,id] of html.matchAll(/ id="([^"]+)"/g))nodes['#'+id]=make();}
const buttons={'[data-incident-timeline]':[{dataset:{incidentTimeline:'i1'}}]};
const root={isConnected:true,querySelectorAll:selector=>buttons[selector]||[]};
const AdminTools={incidentCase(){}};
%s
%s
%s
const settle=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
 %s
 await settle();
 const click=id=>$('#'+id).onclick();
 const state={};
 %s
 await settle();
 console.log(JSON.stringify({urls:requests.map(r=>r.url),messages,state}));
})();
""" % (_function('panelPager'), _function('serverIncidentActions'), _function('incidentRelatedEvidence'), start, steps)
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


TIMELINE = ("serverIncidentActions(root,'h1',[{id:'i1',state:'open',evidence:{path:'/tmp/x',sha256:'a'}}],()=>{});"
            "buttons['[data-incident-timeline]'][0].onclick();")
RELATED = "incidentRelatedEvidence(root,'h1','i1');"


def _events(*kinds):
    return json.dumps({'items': [{'kind': k, 'created': 1, 'actor': 'admin', 'details': {}} for k in kinds], 'more': True})


def _related(offset, more=True):
    return json.dumps({'as_of': 100, 'evidence_digest': 'd', 'path': '/tmp/x', 'sha256': 'a', 'page_size': 50,
                       'sources': {}, 'items': [], 'more': more, 'offset': offset})


def test_incident_dialogs_use_the_shared_guarded_pager():
    actions, related = _function('serverIncidentActions'), _function('incidentRelatedEvidence')
    guard = 'panelPager(()=>root.isConnected&&target.isConnected&&modalRevision===revision,50)'
    for source in (actions, related):
        assert guard in source
        assert 'if(!pager.live(request))return;' in source
        assert 'if(pager.live(request)){' in source
        assert not re.search(r'\b(ticket|turn)\b', source)
    assert 'finally{if(pager.live(request))retry.disabled=false;}' in related


@needs_node
def test_timeline_dialog_pages_with_fifty_record_offsets():
    result = _run(TIMELINE, f"requests[0].resolve({_events('first')});await settle();"
                  f"click('incident-records-next');requests[1].resolve({_events('second')});await settle();"
                  "state.page=$('#incident-records').innerHTML;state.prev=$('#incident-records-prev').disabled;"
                  f"click('incident-records-prev');requests[2].resolve({_events('first')});await settle();"
                  "state.back=$('#incident-records').innerHTML;state.prevAgain=$('#incident-records-prev').disabled;")
    assert result['urls'] == ['/hosts/h1/security/incidents/i1/timeline?offset=' + o for o in ('0', '50', '0')]
    assert 'second' in result['state']['page'] and result['state']['prev'] is False
    assert 'first' in result['state']['back'] and result['state']['prevAgain'] is True
    assert result['messages'] == []


@needs_node
def test_superseded_timeline_failure_does_not_overwrite_the_newer_page():
    # Regression: on main the records() catch checked only modalRevision.
    result = _run(TIMELINE, f"click('incident-records-next');requests[1].resolve({_events('newer')});await settle();"
                  "requests[0].reject(new Error('stale failure'));await settle();"
                  "state.html=$('#incident-records').innerHTML;state.text=$('#incident-records').textContent;"
                  "state.next=$('#incident-records-next').disabled;")
    assert 'newer' in result['state']['html']
    assert result['state']['text'] == ''
    assert result['state']['next'] is False


@needs_node
def test_timeline_failure_after_closing_the_dialog_is_ignored():
    result = _run(TIMELINE, "modalRevision++;requests[0].reject(new Error('closed failure'));await settle();"
                  "state.text=$('#incident-records').textContent;")
    assert result['state']['text'] == ''


@needs_node
def test_current_timeline_failure_is_shown():
    result = _run(TIMELINE, "requests[0].reject(new Error('current failure'));await settle();"
                  "state.text=$('#incident-records').textContent;")
    assert result['state']['text'] == 'current failure'


@needs_node
def test_related_evidence_pages_and_keeps_its_snapshot_boundary():
    result = _run(RELATED, f"requests[0].resolve({_related(0)});await settle();"
                  f"click('related-next');requests[1].resolve({_related(50)});await settle();"
                  "state.retry=$('#related-retry').disabled;state.prev=$('#related-prev').disabled;")
    assert result['urls'][0] == '/hosts/h1/security/incidents/i1/related?offset=0'
    assert result['urls'][1] == '/hosts/h1/security/incidents/i1/related?offset=50&as_of=100&expected_digest=d'
    assert result['state'] == {'retry': False, 'prev': False}


@needs_node
def test_superseded_related_failure_does_not_overwrite_the_pending_page():
    # Regression: on main this catch ignored its ticket and its finally
    # re-enabled Refresh while the newer request was still loading.
    result = _run(RELATED, f"requests[0].resolve({_related(0)});await settle();"
                  "click('related-next');click('related-retry');"
                  "requests[1].reject(new Error('stale failure'));await settle();"
                  "state.summary=$('#related-summary').textContent;state.retry=$('#related-retry').disabled;"
                  f"requests[2].resolve({_related(50)});await settle();"
                  "state.after=$('#related-retry').disabled;state.html=$('#related-summary').innerHTML;")
    assert result['state']['summary'] == 'Searching stored evidence…'
    assert result['state']['retry'] is True
    assert result['state']['after'] is False
    assert 'Records 51–100' in result['state']['html']


@needs_node
def test_current_related_failure_is_shown_and_retry_reenabled():
    result = _run(RELATED, "requests[0].reject(new Error('current failure'));await settle();"
                  "state.summary=$('#related-summary').textContent;state.retry=$('#related-retry').disabled;")
    assert result['state'] == {'summary': 'current failure', 'retry': False}
