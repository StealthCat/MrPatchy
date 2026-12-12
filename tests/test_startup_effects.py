"""Static inventory guard: imports no application, database or startup code."""
import ast
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re


ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/'docs/startup_effects.json'
REQUIRED_ROOTS={'app/main.py:lifespan','app/main.py:<module>','app/worker.py:<module>','app/worker.py:main',
                'app/db.py:init','app/db.py:<module>','app/database_config.py:runtime_guard',
                'app/worker_preflight.py:admission','app/tls.py:bootstrap'}
MUTATORS={'create_all','drop_all','create','execute','exec_driver_sql','add','merge','commit','delete',
          'mkdir','write','write_text','write_bytes','replace','unlink','chmod','chown','link',
          'dump','rmtree','generate_key','token_hex','utime'}


def _tree(source):
    return ast.parse(source)


def scope_node(source,name):
    tree=_tree(source)
    bootstrap=name.endswith('@bootstrap')
    name=name.removesuffix('@bootstrap')
    if name=='<module>':
        # Retain decorators, defaults and class bodies, but not function bodies.
        # APP_VERSION is
        # integration metadata, not startup behavior, so a release need not rebaseline.
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                node.body=[ast.Pass()]
        tree.body=[node for node in tree.body
                   if not (isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='APP_VERSION' for t in node.targets))]
        return tree
    nodes=tree.body
    for part in name.split('.'):
        found=next((node for node in ast.walk(ast.Module(body=nodes,type_ignores=[])) if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and node.name==part),None)
        if found is None:raise ValueError('Missing scope '+name)
        nodes=found.body
    if bootstrap:
        class BeforeLoop(ast.NodeTransformer):
            def visit_While(self,node):
                node.body=[ast.Pass()];node.orelse=[]
                return node
        found=BeforeLoop().visit(found)
    return found


def fingerprint(node):
    node=copy.deepcopy(node)
    # Python 3.15 adds is_lazy=0 to ordinary imports. Normalize that
    # representation-only default while retaining true lazy import semantics.
    for item in ast.walk(node):
        if isinstance(item,(ast.Import,ast.ImportFrom)) and not getattr(item,'is_lazy',0):
            item._fields=tuple(field for field in item._fields if field!='is_lazy')
    # Documentation-only edits cannot introduce runtime effects.
    for item in ast.walk(node):
        if isinstance(item,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            item.body=[child for child in item.body if not (isinstance(child,ast.Expr) and isinstance(child.value,ast.Constant) and isinstance(child.value.value,str))]
    return hashlib.sha256(ast.dump(node,include_attributes=False,show_empty=True).encode()).hexdigest()


def write_calls(node):
    calls=[]
    for call in ast.walk(node):
        if not isinstance(call,ast.Call):continue
        name=call.func.attr if isinstance(call.func,ast.Attribute) else call.func.id if isinstance(call.func,ast.Name) else ''
        writing=name in MUTATORS
        if name=='open':
            # Native os.open flags and unknown modes require review too; plain
            # open(path) is a read. Constant modes distinguish read/write calls.
            if isinstance(call.func,ast.Attribute):writing=True
            else:
                mode=call.args[1] if len(call.args)>1 else next((item.value for item in call.keywords if item.arg=='mode'),ast.Constant(value='r'))
                writing=not isinstance(mode,ast.Constant) or not isinstance(mode.value,str) or any(ch in mode.value for ch in 'wax+')
        if writing:calls.append({'line':call.lineno,'call':ast.unparse(call)})
    return sorted(calls,key=lambda value:(value['line'],value['call']))


def sql_prefix(node):
    if isinstance(node,ast.Constant) and isinstance(node.value,str):return node.value
    if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):return sql_prefix(node.left)
    if isinstance(node,ast.JoinedStr):
        return ''.join(value.value if isinstance(value,ast.Constant) else '?' for value in node.values)
    return ''


def ddl_calls(source):
    found=[]
    for node in ast.walk(_tree(source)):
        if not isinstance(node,ast.Call):continue
        name=node.func.attr if isinstance(node.func,ast.Attribute) else ''
        if name in ('create_all','drop_all'):
            found.append(ast.unparse(node));continue
        if name not in ('execute','exec_driver_sql') or not node.args:continue
        sql=node.args[0]
        if isinstance(sql,ast.Call) and isinstance(sql.func,ast.Name) and sql.func.id=='text' and sql.args:sql=sql.args[0]
        # Literal/f-string/concatenated prefix, without executing SQL or Python.
        prefix=sql_prefix(sql)
        if re.match(r'^\s*(CREATE|ALTER|DROP)\b',prefix,re.I):found.append(ast.unparse(node))
    return sorted(found)


def schema_definitions(source):
    result={}
    for node in ast.walk(_tree(source)):
        if isinstance(node,ast.ClassDef) and any(
            isinstance(child,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='__tablename__' for t in child.targets)
            for child in node.body):result[node.name]=fingerprint(node)
        if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='Index':
            result['Index:'+ast.unparse(node)]=fingerprint(node)
    return result


def errors(spec,root=ROOT,overrides=None):
    overrides=overrides or {}
    problems=[]
    names={entry['location'] for entry in spec['scopes']}
    if not REQUIRED_ROOTS<=names:problems.append('missing startup roots')
    for entry in spec['scopes']:
        path,name=entry['location'].split(':',1)
        source=overrides[path] if path in overrides else (root/path).read_text()
        try:node=scope_node(source,name)
        except ValueError:problems.append('missing '+entry['location']);continue
        if fingerprint(node)!=entry['sha256']:problems.append('changed scope '+entry['location'])
        actual=Counter(value['call'] for value in write_calls(node))
        expected=Counter(value['call'] for value in entry['effects'])
        if actual!=expected:problems.append('unlisted/removed effect '+entry['location'])
    for path,expected in spec['support_modules'].items():
        source=overrides.get(path,(root/path).read_text())
        if fingerprint(_tree(source))!=expected:problems.append('changed startup support module '+path)
    definitions={}
    for file in (root/'app').glob('*.py'):
        path='app/'+file.name
        values=schema_definitions(overrides.get(path,file.read_text()))
        if values:definitions[path]=values
    for path,source in overrides.items():
        if path.startswith('app/') and not (root/path).exists() and schema_definitions(source):definitions[path]=schema_definitions(source)
    if definitions!=spec['schema_definitions']:problems.append('metadata schema inventory drift')
    actual_ddl={str(path.relative_to(root)).replace('\\','/'):ddl_calls(overrides.get(str(path.relative_to(root)).replace('\\','/'),path.read_text()))
                for path in (root/'app').glob('*.py')}
    actual_ddl={key:value for key,value in actual_ddl.items() if value}
    # Also cover an entirely new module supplied by the negative guard test.
    for path,source in overrides.items():
        if path.startswith('app/') and path not in actual_ddl and ddl_calls(source):actual_ddl[path]=ddl_calls(source)
    if actual_ddl!=spec['application_ddl']:problems.append('application DDL inventory drift')
    for entry in spec['entrypoints']:
        text=overrides.get(entry['path'],(root/entry['path']).read_text())
        lines=[line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
        if entry.get('instructions'):lines=[line for line in lines if line.split()[0] in entry['instructions']]
        if hashlib.sha256('\n'.join(lines).encode()).hexdigest()!=entry['sha256']:problems.append('entrypoint drift '+entry['path'])
    return problems


def manifest():
    return json.loads(MANIFEST.read_text())


def test_all_recorded_startup_effects_are_current():
    assert errors(manifest())==[]


def test_manifest_entries_have_role_race_backend_and_kind_evidence():
    spec=manifest()
    assert spec['version']==1 and spec['scopes']
    locations=[entry['location'] for entry in spec['scopes']]
    assert len(set(locations))==len(locations)
    kinds={'additive_ddl','destructive_ddl','secret_generation','config_publication','data_write',
           'filesystem_preparation','filesystem_delete','database_configuration','lock_state','read_only'}
    for entry in spec['scopes']:
        assert entry['roles'] and set(entry['roles'])<={'controller','worker'}
        assert entry['backends'] and set(entry['backends'])<={'sqlite','mysql'}
        assert len(entry['race'])>30 and len(entry['purpose'])>20
        for effect in entry['effects']:
            assert effect['kind'] in kinds and effect['line']>0 and effect['call']
    assert any('implicit' in value.lower() for value in spec['backend_notes'].values())


def test_guard_rejects_a_new_bootstrap_call_and_new_ddl_module():
    spec=manifest();path='app/main.py'
    source=(ROOT/path).read_text().replace('async def lifespan(app):','async def lifespan(app):\n    previously_unlisted_bootstrap()')
    assert any('changed scope app/main.py:lifespan' in value for value in errors(spec,overrides={path:source}))
    assert 'application DDL inventory drift' in errors(spec,overrides={'app/new_startup_helper.py':"connection.execute(text('DROP TABLE settings'))"})


def test_guard_rejects_removed_ddl_and_a_stale_manifest_entry():
    spec=manifest();path='app/db.py'
    source=(ROOT/path).read_text().replace('Base.metadata.create_all(connection)','pass')
    failures=errors(spec,overrides={path:source})
    assert any('unlisted/removed effect app/db.py:init' in value for value in failures)
    assert 'application DDL inventory drift' in failures
    spec['scopes'][0]['effects'].append({'line':1,'call':'vanished_bootstrap()','kind':'config_publication'})
    assert any('unlisted/removed effect' in value for value in errors(spec))


def test_guard_rejects_a_changed_shell_bootstrap():
    path='deploy/entrypoint.sh'
    source=(ROOT/path).read_text()+'\nprintf dangerous > /data/new-config\n'
    assert 'entrypoint drift '+path in errors(manifest(),overrides={path:source})


def test_release_version_and_comments_do_not_force_a_rebaseline():
    path='app/main.py'
    source=(ROOT/path).read_text()
    source=re.sub(r"APP_VERSION='[^']+'","APP_VERSION='1.999.999'",source)+'\n# harmless note\n'
    assert errors(manifest(),overrides={path:source})==[]


def test_guard_rejects_new_import_time_registration_and_concatenated_ddl():
    path='app/main.py'
    source=(ROOT/path).read_text()+"\n@app.on_event('startup')\ndef unseen():\n    bootstrap()\n"
    assert 'changed scope app/main.py:<module>' in errors(manifest(),overrides={path:source})
    assert ddl_calls("connection.execute(text('ALTER TABLE ' + table + ' ADD example TEXT'))")


def test_guard_rejects_new_metadata_table_and_keyword_write_mode():
    source="class NewTable(Base):\n    __tablename__='new_table'\n"
    assert 'metadata schema inventory drift' in errors(manifest(),overrides={'app/new_table.py':source})
    assert write_calls(ast.parse("open(path,mode='w')"))
    assert not write_calls(ast.parse("open(path,mode='r')"))


def test_guard_rejects_an_unlisted_write_in_existing_support_helper():
    path='app/tls.py'
    source=(ROOT/path).read_text().replace('def defaults():',"def defaults():\n    open('/tls/unlisted',mode='w')")
    assert 'changed startup support module '+path in errors(manifest(),overrides={path:source})
    path='app/worker.py'
    source=(ROOT/path).read_text().replace('def _loop(reporter):','def _loop(reporter):\n    bootstrap_new_state()')
    assert 'changed scope app/worker.py:_loop@bootstrap' in errors(manifest(),overrides={path:source})


def test_eager_import_fingerprints_match_python_314_and_315_but_lazy_is_distinct():
    source='import example\nfrom package import value\n'
    eager314=ast.parse(source);eager315=ast.parse(source);lazy315=ast.parse(source)
    for tree,lazy in ((eager315,0),(lazy315,1)):
        for node in ast.walk(tree):
            if isinstance(node,(ast.Import,ast.ImportFrom)):
                node._fields=tuple(field for field in node._fields if field!='is_lazy')+('is_lazy',)
                node.is_lazy=lazy
    assert fingerprint(eager314)==fingerprint(eager315)
    assert fingerprint(eager315)!=fingerprint(lazy315)


def test_worker_main_is_a_required_startup_root():
    path='app/worker.py'
    source=(ROOT/path).read_text().replace('def main():','def main():\n    bootstrap_new_state()')
    assert 'changed scope app/worker.py:main' in errors(manifest(),overrides={path:source})
    spec=manifest()
    spec['scopes']=[e for e in spec['scopes'] if e['location']!='app/worker.py:main']
    assert 'missing startup roots' in errors(spec)
