"""Privacy, precedence and native argument handling for GDM login scripts."""
import ctypes
import ctypes.util
import os
import random
import time

import pytest

from app import gdm_scripts, persistence, startup_ai, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_gdm_view import DEBIAN, RPM, regular, inventory


def test_runtime_override_and_private_values(admin):
    custom = agent.gdm_settings(b'[daemon]\nAutomaticLogin=private\nWaylandEnable=true\n'
                                b'PreferredDisplayServer=legacy-xorg\n[xdmcp]\nEnable=1\n')
    assert 'private' not in repr(custom)
    script = RPM+'/Init/Default'
    inv = inventory([regular(script), dict(regular(RPM+'/custom.conf'), gdm_settings=custom)])
    inv['gdm_host'] = {'runtime':agent.gdm_settings(b'[daemon]\nWaylandEnable=0\n[xdmcp]\nEnable=0\n'),
                       'rpm':{script:'a'*64}}
    persistence.validate(inv)
    d = startup_inventory.gdm_view(inv, RPM)['display']
    assert d['init'] is True and d['xdmcp'] is False
    assert d['settings']['daemon/WaylandEnable']['source']=='runtime_conf'
    with Session() as session:
        session.add(Host(id='login', name='login', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='login-new', host_id='login', created=time.time()-1, report={'persistence':inv}))
        session.commit()
        plan = startup_ai.file_review(session,'login',inv)
    item = next(row for row in plan['items'] if row['path']==script)
    assert item['gdm_script']=={'phase':'Init','failure_aborts_login':False,'phase_possible':True}
    assert item['package_origin']['basis']=='rpm_local_match'
    assert 'WaylandEnable' not in repr(plan)
    inv['gdm_host']['runtime'] = None
    assert startup_inventory.gdm_view(inv, RPM)['display']['init'] is None


@pytest.mark.parametrize('data', [b'\xff', b'[daemon]\nFoo=bad\\e', b'[bad', b'\n'*4096])
def test_refuse_uninterpretable_display_config(data):
    assert agent.gdm_settings(data) is None


def test_ambiguous_config_and_unbound_runtime():
    inv = inventory([dict(regular(DEBIAN+'/'+f),gdm_settings={}) for f in ('custom.conf','daemon.conf')])
    inv['gdm_host']={'runtime':{}}
    view = startup_inventory.gdm_view(inv, DEBIAN)
    assert view['display']['ambiguous'] and not view['display']['complete']
    inv['gdm_host']['runtime']={'daemon/AutomaticLogin':'private'}
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_native_glib_argument_differential():
    """Compare the path passed to the spawn boundary without executing a login script."""
    name = os.environ.get('MRPATCHY_TEST_GLIB') or ctypes.util.find_library('glib-2.0')
    if not name:
        pytest.skip('native GLib unavailable')
    lib=ctypes.CDLL(name)
    array=ctypes.POINTER(ctypes.c_char_p)
    parse=lib.g_shell_parse_argv
    parse.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_int),ctypes.POINTER(array),ctypes.c_void_p]
    lib.g_strfreev.argtypes=[array]
    lib.g_strfreev.restype=None
    rng=random.Random(1405)
    names=['Default',':0','remote site','m"issing',"a'b",'host\\name']
    names+=[''.join(rng.choices('azAZ09_+,:@%=-.',k=16)) for _ in range(256)]
    for leaf in names:
        path=DEBIAN+'/PostLogin/'+leaf
        argv=array()
        argc=ctypes.c_int()
        actual=None
        if parse(path.encode(),ctypes.byref(argc),ctypes.byref(argv),None):
            try:
                actual=[argv[i].decode() for i in range(argc.value)]
            finally:
                lib.g_strfreev(argv)
        gaps=[]
        expected=gdm_scripts._command(path,gaps)
        if expected is not None:
            assert expected==actual==[path]
        else:
            assert gaps and actual!=[path]


def test_native_glib_spawn_boundary():
    """Exercise GLib with a fixed interpreter and inert arguments, never a discovered file."""
    import sys
    name = os.environ.get('MRPATCHY_TEST_GLIB') or ctypes.util.find_library('glib-2.0')
    if not name:
        pytest.skip('native GLib unavailable')
    lib = ctypes.CDLL(name)
    spawn = lib.g_spawn_sync
    ptr = ctypes.c_void_p
    spawn.argtypes = [ptr, ctypes.POINTER(ctypes.c_char_p), ptr, ctypes.c_int, ptr, ptr,
                      ptr, ptr, ctypes.POINTER(ctypes.c_int), ptr]
    for leaf in ('Default', ':0', 'example.test'):
        path = '/etc/gdm3/PostLogin/'+leaf
        marker = 'import sys;sys.exit(int(sys.argv[1:]!='+repr([path])+'))'
        args = [getattr(sys, '_base_executable', sys.executable), '-I', '-S', '-c', marker, *gdm_scripts._command(path, [])]
        argv = (ctypes.c_char_p*(len(args)+1))(*(v.encode() for v in args),None)
        status = ctypes.c_int(-1)
        # The Windows library ships without a separate gspawn helper.
        flags = 1 | (1 << 5) if os.name=='nt' else 0
        assert spawn(None,argv,None,flags,None,None,None,None,ctypes.byref(status),None)
        assert status.value==0


def test_noble_update_uses_installed_package_records():
    # All five conffile digests were unchanged in 46.2-1ubuntu1~24.04.11.
    from app import gdm_provenance
    from tests.test_gdm_provenance import STOCK, SEARCH, PACKAGES
    updated = {**PACKAGES, 'stdout':PACKAGES['stdout'].replace('46.0-2ubuntu1', '46.2-1ubuntu1~24.04.11')}
    result = gdm_provenance.evaluate(STOCK, SEARCH, updated)
    assert len(result['records'])==5 and result['complete']
    assert all(row['basis']=='package_db_digest_match' for row in result['records'])
