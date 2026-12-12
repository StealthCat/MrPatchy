"""Guard for docs/process_local_state.md (#1973, part of #452).

Every module-level lock, mutated container and ``global``-rebound name in
``app/`` must be listed in the inventory with a classification, and every
listed symbol must still exist. Static analysis only; nothing is imported.
"""
import ast
import pathlib
import re
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
INVENTORY = ROOT / 'docs' / 'process_local_state.md'
CLASSIFICATIONS = {'safe_per_process', 'needs_shared_state', 'correctness_risk'}
KINDS = {'lock', 'dict', 'set', 'list', 'global'}
SYNC = {'Lock', 'RLock', 'Semaphore', 'BoundedSemaphore', 'Condition', 'Event', 'Barrier'}
CONTAINERS = {
    'dict': 'dict', 'OrderedDict': 'dict', 'defaultdict': 'dict', 'Counter': 'dict',
    'WeakValueDictionary': 'dict', 'WeakKeyDictionary': 'dict',
    'set': 'set', 'WeakSet': 'set', 'list': 'list', 'deque': 'list',
}
MUTATORS = {
    'add', 'update', 'pop', 'popitem', 'clear', 'setdefault', 'discard', 'remove',
    'append', 'extend', 'insert', 'appendleft', 'popleft', 'move_to_end',
    'difference_update', 'intersection_update', 'symmetric_difference_update',
}
ROW = re.compile(r'^\| `(app/[^`]+\.py)` \| `([A-Za-z_][A-Za-z0-9_]*)` \| (\w+) \| (\w+) \| ([^|]*) \| ([^|]*) \|$')


def _callee(node):
    func = node.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', None)


def _kind(value):
    if isinstance(value, ast.Call):
        name = _callee(value)
        if name in SYNC:
            return 'lock'
        return CONTAINERS.get(name)
    if isinstance(value, ast.Dict):
        return 'dict'
    if isinstance(value, ast.Set):
        return 'set'
    if isinstance(value, ast.List):
        return 'list'
    return None


def _root_name(node):
    while isinstance(node, (ast.Subscript, ast.Attribute)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def scan(source):
    """Return {symbol: kind} for process-local state defined in one module."""
    tree = ast.parse(source)
    candidates = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        kind = _kind(value)
        if kind is None:
            continue
        for target in targets:
            names = target.elts if isinstance(target, ast.Tuple) else [target]
            for name in names:
                if isinstance(name, ast.Name):
                    candidates[name.id] = kind

    mutated, rebound = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            rebound.update(node.names)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in MUTATORS):
            mutated.add(_root_name(node.func.value))
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
            targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
            for target in targets:
                if isinstance(target, (ast.Subscript, ast.Attribute)):
                    mutated.add(_root_name(target))

    found = {name: kind for name, kind in candidates.items()
             if kind == 'lock' or name in mutated}
    for name in rebound:
        found.setdefault(name, 'global')
    return found


def discovered():
    found = {}
    for path in sorted((ROOT / 'app').rglob('*.py')):
        relative = path.relative_to(ROOT).as_posix()
        for name, kind in scan(path.read_text()).items():
            found[(relative, name)] = kind
    return found


def inventory():
    rows = {}
    for line in INVENTORY.read_text().splitlines():
        if not line.startswith('| `app/'):
            continue
        match = ROW.match(line)
        if not match:
            raise AssertionError('Malformed inventory row: ' + line)
        path, name, kind, classification, protects, reason = match.groups()
        key = (path, name)
        if key in rows:
            raise AssertionError('Duplicate inventory row: %s %s' % key)
        rows[key] = (kind, classification, protects.strip(), reason.strip())
    return rows


class DetectorTests(unittest.TestCase):
    def test_detects_locks_mutated_containers_and_globals(self):
        source = textwrap.dedent('''
            import threading
            from threading import Event
            LOCK = threading.Lock()
            DONE = Event()
            CACHE = {}
            SEEN = set()
            QUEUE = []
            NESTED = {}
            CONSTANT = {'a': 1}
            FROZEN = dict(a=1)
            counter = 0
            def f(key):
                global counter
                counter += 1
                CACHE[key] = 1
                SEEN.add(key)
                QUEUE.append(key)
                NESTED[key]['x'] = 1
                return CONSTANT[key], FROZEN['a']
        ''')
        self.assertEqual(scan(source), {
            'LOCK': 'lock', 'DONE': 'lock', 'CACHE': 'dict', 'SEEN': 'set',
            'QUEUE': 'list', 'NESTED': 'dict', 'counter': 'global',
        })

    def test_ignores_function_locals_and_unmutated_tables(self):
        source = textwrap.dedent('''
            TABLE = {'a': 1}
            NAMES = {'x', 'y'}
            def f():
                cache = {}
                cache['k'] = 1
                return TABLE, NAMES, cache
        ''')
        self.assertEqual(scan(source), {})

    def test_deletion_and_import_time_mutation_count(self):
        source = textwrap.dedent('''
            REGISTRY = {}
            REGISTRY['derived'] = 1
            STALE = {}
            def drop(key):
                del STALE[key]
        ''')
        self.assertEqual(scan(source), {'REGISTRY': 'dict', 'STALE': 'dict'})


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.rows = inventory()
        self.found = discovered()

    def test_every_process_local_symbol_is_listed(self):
        missing = sorted(set(self.found) - set(self.rows))
        self.assertEqual(missing, [], 'Add these to docs/process_local_state.md with a classification')

    def test_every_listed_symbol_still_exists(self):
        stale = sorted(set(self.rows) - set(self.found))
        self.assertEqual(stale, [], 'Remove or correct these docs/process_local_state.md rows')

    def test_rows_match_the_code_and_are_classified(self):
        for key, (kind, classification, protects, reason) in self.rows.items():
            with self.subTest(symbol=key):
                self.assertIn(kind, KINDS)
                self.assertEqual(kind, self.found.get(key, kind))
                self.assertIn(classification, CLASSIFICATIONS)
                self.assertTrue(protects)
                self.assertTrue(reason)

    def test_login_throttle_is_flagged_as_a_correctness_risk(self):
        for name in ('login_attempts', 'login_lock', 'login_throttle_logged', 'login_account_failures'):
            with self.subTest(name=name):
                self.assertEqual(self.rows[('app/main.py', name)][1], 'correctness_risk')


if __name__ == '__main__':
    unittest.main()
