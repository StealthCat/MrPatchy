"""Local package evidence for system-bus activation files in the default roots."""
from . import dbus_system_activation, dpkg_provenance

MAX_FILES = 384


def service_path(path):
    if not isinstance(path, str) or dpkg_provenance.has_control(path):
        return False
    directory, _, name = path.rpartition('/')
    return (directory in dbus_system_activation.DEFAULT_SERVICE_DIRS and name.endswith('.service')
            and len('.service') < len(name) <= 255)


def evaluate(files, search, packages):
    return dpkg_provenance.evaluate(
        files, search, packages, schema='dbus_provenance', contract_version=1, max_files=MAX_FILES,
        accepts_path=service_path, label='D-Bus', role_key='directory',
        describe=lambda path: path.rpartition('/')[0])
