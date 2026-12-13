"""Offline smoke checks also runnable with python3.8 -m unittest tests.test_target_python38."""
import hashlib
import io
import time
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

from target import agent, release


class TargetCompatibility(unittest.TestCase):
    def test_stream_and_one_shot_package_digests(self):
        for module in (agent,release):
            md5=module.package_md5()
            md5.update(b'abc')
            self.assertEqual(md5.hexdigest(),'900150983cd24fb0d6963f7d28e17f72')
            self.assertEqual(module.package_md5(b'abc').digest(),md5.digest())
            # The older signature accepts only the payload argument.
            with patch.object(module,'sys',SimpleNamespace(version_info=(3,8))), \
                 patch.object(module,'hashlib',SimpleNamespace(md5=lambda data:md5)):
                self.assertIs(module.package_md5(b'abc'),md5)
            with patch.object(module,'hashlib',SimpleNamespace(md5=lambda *a,**kw:None)) as impl:
                with patch.object(impl,'md5',side_effect=ValueError('disabled')) as blocked:
                    with self.assertRaises(ValueError):
                        module.package_md5(b'abc')
                    blocked.assert_called_once_with(b'abc',usedforsecurity=False)

    def test_protected_comparison(self):
        name='/etc/shadow'
        meta=SimpleNamespace(st_mode=0o100600,st_uid=0,st_gid=0)
        status='Package: test\nConffiles:\n /etc/shadow 900150983cd24fb0d6963f7d28e17f72\n'
        for raw in (b'abc',b'different'):
            fake=SimpleNamespace(read_bytes=lambda:raw)
            with patch.object(release,'safe_file',return_value=(fake,meta)), \
                 patch.object(release.Path,'read_text',return_value=status):
                row=release.configurations([name])['configs'][name]
                self.assertNotIn('content',row)
                if raw==b'abc':
                    self.assertTrue(row['vendor_managed'])
                    self.assertEqual(row['sha256'],hashlib.sha256(raw).hexdigest())
                else:
                    self.assertIn('manual migration',row['error'])

    def test_merc_bom(self):
        for prefix in (b'',b'\xef\xbb\xbf'):
            self.assertEqual(agent.hg_reduce(prefix+b'[hooks]\npre=echo hidden\n'),'[hooks]\npre=shell\n')

    def test_deleted_and_running_libwrap_consumers(self):
        for suffix in ('',' (deleted)'):
            proc=SimpleNamespace(scandir=lambda path:nullcontext([SimpleNamespace(name='42')]),
                                 readlink=lambda path:'/usr/sbin/sshd'+suffix)
            with patch.object(agent,'os',proc), patch.object(agent,'open',create=True,
                    return_value=io.BytesIO(b'0 /usr/lib/libwrap.so.0\n')):
                report=agent.tcp_wrapper_consumers(time.monotonic()+5)
                self.assertEqual(report,{'executables':['sshd'],'limited':False})
