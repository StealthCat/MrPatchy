"""Local comparisons for CUPS configuration distributed by packages."""
from . import dpkg_provenance

MAX_FILES = 2


def config_path(path):
    return path in ('/etc/cups/cups-files.conf', '/etc/cups/cupsd.conf')


def evaluate(files, search, packages):
    return dpkg_provenance.evaluate(
        files, search, packages, schema='cups_provenance', contract_version=1, max_files=MAX_FILES,
        accepts_path=config_path, label='CUPS', role_key='file',
        describe=lambda path: path.rpartition('/')[2])
