"""Shared stale-response guards for read-only paged history dialogs (#192)."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SERVER = (ROOT / 'app/static/server.js').read_text()
needs_node = pytest.mark.skipif(shutil.which('node') is None, reason='node not installed')

DIALOGS = {
    # body element id: (title, previous button id, next button id)
    'startup-evidence': ('Linked startup evidence', 'startup-evidence-prev', 'startup-evidence-next'),
    'archive-history': ('Acquisition custody history', 'archive-history-prev', 'archive-history-next'),
    'response-process-history': ('Process reference history', 'response-process-prev', 'response-process-next'),
    'response-check-history': ('Verification check history', 'response-check-prev', 'response-check-next'),
    'response-service-history': ('Response service health history', 'response-service-prev', 'response-service-next'),
    'response-history': ('File response history', 'response-history-prev', 'response-history-next'),
    'process-response-history': ('Process response history', 'process-event-prev', 'process-event-next'),
    'repair-stage-history': ('Replacement staging history', 'repair-stage-event-prev', 'repair-stage-event-next'),
    'publication-history': ('Replacement publication history', 'publication-event-prev', 'publication-event-next'),
}


def _function(source, name):
    match = re.search(rf"function {name}\([^)]*\)\{{", source)
    assert match, f'{name} not found'
    depth = 0
    for index in range(match.end() - 1, len(source)):
        if source[index] == '{':
            depth += 1
        elif source[index] == '}':
            depth -= 1
            if depth == 0:
                return source[match.start():index + 1]
    raise AssertionError(f'{name} is incomplete')


def test_every_history_dialog_uses_the_shared_guarded_pager():
    # Hand-copied pagers drifted: their failure paths ignored the request token.
    assert SERVER.count('page=Math.max(0,page-20);history();') == 1
    for body, (title, previous, following) in DIALOGS.items():
        call = re.search(rf"pagedHistoryModal\(\{{title:'{re.escape(title)}'[^\n]*", SERVER)
        assert call, title
        for value in (f"body:'{body}'", f"prev:'{previous}'", f"next:'{following}'", 'current'):
            assert value in call.group(0), (title, value)
    assert SERVER.count("pagedHistoryModal({title:'") == len(DIALOGS)


def _run(steps, render=False):
    script = r"""
let modalRevision=0,alive=true;
const requests=[],messages=[],elements={},renders=[];
const element=()=>({disabled:false,textContent:'',onclick:null});
function $(selector){return elements[selector];}
function esc(value){return String(value).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');}
let html='';
function modal(title,body){modalRevision++;html=body;for(const id of body.match(/id="[^"]+"/g))elements['#'+id.slice(4,-1)]=element();}
function toast(message){messages.push(message);}
function api(url){return new Promise((resolve,reject)=>requests.push({url,resolve,reject}));}
%s
const settle=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
 const revision=pagedHistoryModal({title:'Fixture',intro:'<p>Intro</p>',body:'fixture-body',prev:'fixture-prev',next:'fixture-next',
  prevLabel:'Previous <records>',nextLabel:'Next records',url:page=>'/fixture/history?offset='+page,current:()=>alive,
  render:%s});
 const body=$('#fixture-body'),previous=$('#fixture-prev'),next=$('#fixture-next');
 %s
 await settle();
 console.log(JSON.stringify({html,revision,urls:requests.map(r=>r.url),messages,renders,text:body.textContent,previous:previous.disabled,next:next.disabled}));
})();
""" % (_function(SERVER, 'pagedHistoryModal'),
       "(target,data,revision)=>{renders.push({items:data.items,revision});target.textContent='rendered '+data.items.join(',');}" if render else 'undefined',
       steps)
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


@needs_node
def test_pages_forward_and_back_with_json_rendering():
    result = _run("""
 requests[0].resolve({items:[1],more:true});await settle();
 next.onclick();requests[1].resolve({items:[2],more:false});await settle();
 const firstNext=next.disabled;previous.onclick();requests[2].resolve({items:[1],more:true});await settle();
 messages.push('next-disabled-on-last-page:'+firstNext);
""")
    assert result['urls'] == ['/fixture/history?offset=0', '/fixture/history?offset=20', '/fixture/history?offset=0']
    assert json.loads(result['text']) == {'items': [1], 'more': True}
    assert result['previous'] is True and result['next'] is False
    assert result['messages'] == ['next-disabled-on-last-page:true']
    assert result['html'] == ('<p>Intro</p><pre id="fixture-body"></pre><button id="fixture-prev">Previous &#60;records&#62;</button>'
                              '<button id="fixture-next">Next records</button>')


@needs_node
def test_superseded_failure_does_not_toast_over_the_newer_page():
    # Regression: each hand-copied catch path ignored the request token.
    result = _run("""
 requests[0].resolve({items:[1],more:true});await settle();
 next.onclick();next.onclick();
 requests[2].resolve({items:[3],more:false});await settle();
 requests[1].reject(Error('stale page failed'));await settle();
""")
    assert result['messages'] == []
    assert json.loads(result['text'])['items'] == [3]


@needs_node
def test_superseded_success_does_not_replace_the_newer_page():
    result = _run("""
 next.onclick();
 requests[1].resolve({items:[2],more:true});await settle();
 requests[0].resolve({items:[1],more:true});await settle();
""", render=True)
    assert result['renders'] == [{'items': [2], 'revision': 1}]
    assert result['text'] == 'rendered 2'
    assert result['previous'] is False


@pytest.mark.parametrize('replace', ["modal('Other','<p id=\"other\"></p>');", 'alive=false;'])
@needs_node
def test_replaced_dialog_or_departed_panel_ignores_results_and_failures(replace):
    result = _run(replace + """
 requests[0].reject(Error('closed dialog failed'));await settle();
""")
    assert result['messages'] == []
    result = _run(replace + """
 requests[0].resolve({items:[1],more:false});await settle();
""", render=True)
    assert result['renders'] == []


PANELS = {
    # element id prefix: page step
    'startup': 10,
    'vault': 20,
    'archive': 20,
    'response': 20,
    'process': 20,
    'repair-preparation': 20,
    'repair-stage': 20,
    'publication': 20,
}


def test_every_paged_panel_uses_the_shared_guarded_pager():
    # Hand-copied panel pagers drifted: each catch checked only current(), so a
    # superseded failing page request still toasted over the newer page.
    assert 'const refresh=()=>load().catch(' not in SERVER
    assert SERVER.count('pager.offset=Math.max(0,pager.offset-step)') == 1
    assert SERVER.count('=panelPager(current') == len(PANELS)
    assert SERVER.count('const pager=panelPager(current,10);') == 1
    for prefix in PANELS:
        assert SERVER.count(f"pager.bind(panel,'{prefix}',load);") + SERVER.count(f"pager.bind(container,'{prefix}',load);") == 1, prefix
        for suffix in ('prev', 'next', 'refresh'):
            assert f'id="{prefix}-{suffix}"' in SERVER, (prefix, suffix)
    assert SERVER.count('if(!pager.live(request))return;') == len(PANELS)
    assert "pager.run(load,error=>panelError(container,'Startup-change incidents',error,incidentsLoad))" in SERVER


def _pager(steps, step=20):
    script = r"""
let alive=true;
const requests=[],messages=[],failures=[],renders=[];
const button=()=>({onclick:null});
const buttons={'#fixture-prev':button(),'#fixture-next':button(),'#fixture-refresh':button()};
const scope={querySelector:selector=>buttons[selector]};
function toast(message){messages.push(message);}
function api(url){return new Promise((resolve,reject)=>requests.push({url,resolve,reject}));}
%s
const settle=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
 const pager=panelPager(()=>alive%s);
 const load=async()=>{const request=pager.begin();const data=await api('/fixture?offset='+pager.offset);if(!pager.live(request))return;renders.push(data.items);pager.bind(scope,'fixture',load);};
 const first=pager.run(load,error=>failures.push(error.message));
 const previous=()=>buttons['#fixture-prev'].onclick(),next=()=>buttons['#fixture-next'].onclick(),refresh=()=>buttons['#fixture-refresh'].onclick();
 %s
 await settle();await first;
 console.log(JSON.stringify({urls:requests.map(r=>r.url),messages,failures,renders,offset:pager.offset}));
})();
""" % (_function(SERVER, 'panelPager'), '' if step == 20 else f',{step}', steps)
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


@needs_node
def test_panel_pages_forward_back_and_refreshes_at_its_step():
    result = _pager("""
 requests[0].resolve({items:[1]});await settle();
 next();requests[1].resolve({items:[2]});await settle();
 refresh();requests[2].resolve({items:[2]});await settle();
 previous();requests[3].resolve({items:[1]});await settle();
 previous();requests[4].resolve({items:[1]});await settle();
""", step=10)
    assert result['urls'] == ['/fixture?offset=0', '/fixture?offset=10', '/fixture?offset=10',
                              '/fixture?offset=0', '/fixture?offset=0']
    assert result['renders'] == [[1], [2], [2], [1], [1]]
    assert result['messages'] == [] and result['failures'] == []


@needs_node
def test_superseded_panel_failure_does_not_toast_over_the_newer_page():
    # Regression: on main each panel's catch path ignored its request ticket.
    result = _pager("""
 requests[0].resolve({items:[1]});await settle();
 next();next();
 requests[2].resolve({items:[3]});await settle();
 requests[1].reject(Error('stale page failed'));await settle();
""")
    assert result['messages'] == []
    assert result['renders'] == [[1], [3]]
    assert result['offset'] == 40


@needs_node
def test_superseded_panel_success_does_not_replace_the_newer_page():
    result = _pager("""
 requests[0].resolve({items:[1]});await settle();
 next();refresh();
 requests[2].resolve({items:[2]});await settle();
 requests[1].resolve({items:['stale']});await settle();
""")
    assert result['renders'] == [[1], [2]]


@needs_node
def test_latest_panel_failure_is_still_reported():
    result = _pager("""
 requests[0].resolve({items:[1]});await settle();
 next();requests[1].reject(Error('page failed'));await settle();
""")
    assert result['messages'] == ['page failed']
    assert result['failures'] == []


@needs_node
def test_initial_panel_failure_reaches_its_handler_only_while_current():
    result = _pager("""
 requests[0].reject(Error('panel failed'));await settle();
""")
    assert result['failures'] == ['panel failed']
    result = _pager("""
 alive=false;requests[0].reject(Error('departed panel failed'));await settle();
""")
    assert result['failures'] == [] and result['renders'] == []


@needs_node
def test_departed_panel_ignores_results_and_failures():
    result = _pager("""
 requests[0].resolve({items:[1]});await settle();
 next();alive=false;requests[1].reject(Error('departed page failed'));await settle();
 alive=true;refresh();alive=false;requests[2].resolve({items:['late']});await settle();
""")
    assert result['messages'] == []
    assert result['renders'] == [[1]]
