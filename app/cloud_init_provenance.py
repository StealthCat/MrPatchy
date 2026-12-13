"""Local package comparisons for captured cloud-init script bytes only."""
import re
from . import dpkg_provenance

MAX_FILES = 512


def script_path(path):
    return (isinstance(path, str) and not dpkg_provenance.has_control(path)
            and bool(re.fullmatch(r'/var/lib/cloud/scripts/(?:per-boot|per-instance|per-once|vendor)/(?!\.{1,2}$)[^/]{1,255}', path)))


def evaluate(files, search, packages):
    return dpkg_provenance.evaluate(
        files, search, packages, schema='cloud_init_provenance', contract_version=1, max_files=MAX_FILES,
        accepts_path=script_path, label='cloud-init', role_key='directory',
        describe=lambda path: path.split('/')[-2])
