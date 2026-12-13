"""Restrict package comparisons to the same configuration files as the parsers."""
from . import dpkg_provenance

MAX_FILES = 512


def config_path(path):
    from . import persistence
    return (isinstance(path, str) and len(path) <= 4096 and not dpkg_provenance.has_control(path)
            and persistence.path_ok(path) and "/private/" not in path and (persistence.swanctl_reads(path) or persistence.ipsec_conf_reads(path)))


def evaluate(files, search, packages):
    return dpkg_provenance.evaluate(
        files, search, packages, schema='strongswan_provenance', contract_version=1, max_files=MAX_FILES,
        accepts_path=config_path, label='IPsec', role_key='role', describe=lambda _: 'configuration')
