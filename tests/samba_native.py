"""Run testparm without a Samba installation or host service directories."""
import subprocess


def run_testparm(config, *options):
    directories = ('state', 'cache', 'lock', 'pid', 'private')
    args = ['testparm', '-s', '-v']
    for kind in directories:
        path = config.parent / kind
        path.mkdir(exist_ok=True)
        args.append(f'--option={kind} directory={path}')
    result = subprocess.run([*args, *options, str(config)], capture_output=True, text=True, timeout=30)
    # A malformed fixture is an expected outcome only for the generated cases.
    if options or 'Error loading services' not in result.stderr + result.stdout:
        result.check_returncode()
    return result
