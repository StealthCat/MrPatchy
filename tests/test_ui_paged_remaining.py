"""The last hand-written stale-response counters share ``panelPager`` (#192).

``pagedHistoryModal`` and the patching calendar run from server.js in node
against a minimal DOM, with every API request left pending until the test
settles it. Regression: on main the calendar's error path skipped the
``currentView`` check its success path applies, so a failure that arrived
after leaving the Servers view still rendered into the detached-view
calendar. A drift guard keeps every request counter inside ``panelPager``.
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


PRELUDE = r"""
const requests=[],messages=[];let modalRevision=0,viewLive=true;
function toast(message){messages.push(message);}
function api(url){return new Promise((resolve,reject)=>requests.push({url,resolve,reject}));}
function esc(value){return String(value).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');}
function make(){return {onclick:null,disabled:false,isConnected:true,innerHTML:'',textContent:''};}
const nodes={};
function $(selector){return nodes[selector]||(nodes[selector]=make());}
function modal(title,html){modalRevision++;for(const [,id] of html.matchAll(/ id="([^"]+)"/g))nodes['#'+id]=make();}
const settle=()=>new Promise(resolve=>setImmediate(resolve));
"""


def _run(functions, steps):
    script = PRELUDE + '\n'.join(_function(name) for name in functions) + r"""
(async()=>{const state={};
 %s
 await settle();
 console.log(JSON.stringify({urls:requests.map(r=>r.url),messages,state}));
})();
""" % steps
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def _modal(steps):
    start = ("pagedHistoryModal({title:'History',body:'h-body',prev:'h-prev',next:'h-next',prevLabel:'Prev',"
             "nextLabel:'Next',url:offset=>'/history?offset='+offset,current:()=>viewLive});await settle();")
    return _run(['panelPager', 'pagedHistoryModal'], start + steps)


@needs_node
def test_history_dialog_pages_and_renders_the_latest_request():
    out = _modal("$('#h-next').onclick();await settle();requests[1].resolve({items:[2],more:false});await settle();"
                 "requests[0].resolve({items:[1],more:true});await settle();"
                 "state.body=$('#h-body').textContent;state.prev=$('#h-prev').disabled;state.next=$('#h-next').disabled;")
    assert out['urls'] == ['/history?offset=0', '/history?offset=20']
    assert json.loads(out['state']['body']) == {'items': [2], 'more': False}
    assert out['state']['prev'] is False and out['state']['next'] is True


@needs_node
def test_history_dialog_ignores_superseded_failure_and_closed_dialog():
    out = _modal("$('#h-next').onclick();await settle();requests[0].reject(Error('old page failed'));await settle();"
                 "modal('Other','');requests[1].resolve({items:[2],more:false});await settle();"
                 "state.body=$('#h-body').textContent;")
    assert out['messages'] == []
    assert out['state']['body'] == ''


@needs_node
def test_history_dialog_reports_failure_of_the_current_page():
    out = _modal("requests[0].reject(Error('current page failed'));await settle();")
    assert out['messages'] == ['current page failed']


CALENDAR_STUBS = r"""
const location={hash:'#servers/h1/patching'};
const PatchyUI={error:(title,detail)=>'ERROR '+title+': '+detail};
function currentView(){return viewLive;}
function isAdmin(){return false;}
function badge(v){return esc(v);} function date(v){return esc(v);} function empty(t){return t;}
function scheduleDescription(){return '';} function serverWindowText(){return '';} function serverLink(){return '#';}
function installationCell(){return '';}
async function activity(){} async function exposureHistory(){} async function pythonAdvisories(){}
const root={isConnected:true,innerHTML:''};
"""


def _calendar(steps):
    start = "serverPatching(1,{root,hostId:'h1'});await settle();"
    script_steps = start + steps
    script = PRELUDE + CALENDAR_STUBS + '\n'.join(_function(n) for n in ['panelPager', 'serverPatching']) + r"""
(async()=>{const state={};
 %s
 await settle();
 console.log(JSON.stringify({urls:requests.map(r=>r.url),messages,state}));
})();
""" % script_steps
    result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


@needs_node
def test_calendar_failure_after_leaving_the_view_is_ignored():
    out = _calendar("viewLive=false;requests[0].reject(Error('late failure'));await settle();"
                    "state.calendar=$('#server-calendar').innerHTML;")
    assert out['urls'][0].startswith('/hosts/h1/patching?start=')
    assert 'late failure' not in out['state']['calendar']


@needs_node
def test_calendar_ignores_superseded_month_failure_and_reports_current_one():
    out = _calendar("$('#server-period-next').onclick();await settle();"
                    "requests[0].reject(Error('old month'));await settle();state.afterOld=$('#server-calendar').innerHTML;"
                    "const month=requests.findIndex((r,i)=>i>0&&r.url.includes('/patching?'));"
                    "requests[month].reject(Error('new month'));await settle();state.afterNew=$('#server-calendar').innerHTML;")
    assert 'old month' not in out['state']['afterOld']
    assert 'new month' in out['state']['afterNew']


def test_every_request_counter_lives_in_panel_pager():
    pager = _function('panelPager')
    rest = SERVER.replace(pager, '')
    assert '++pager.ticket' in pager
    increments = re.findall(r'\+\+[A-Za-z_$][\w$.]*|[A-Za-z_$][\w$.]*\+\+', rest)
    assert increments == [], increments
    counters = re.findall(r'\b(?:let|var)\s[^;]*\b\w*(?:[Tt]icket|[Tt]oken)\s*=\s*0', SERVER)
    assert counters == [], counters
