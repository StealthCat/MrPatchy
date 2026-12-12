"""Restore one tagged backup into private temporary storage. Never activate it."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
if __package__:
    from . import recovery
else:
    import recovery


def mysql_drill(dump, directory):
    """Only an ephemeral, local, socket-only MySQL instance, with no client defaults."""
    if os.geteuid()==0:
        raise ValueError('Run restore checks as an unprivileged user')
    socket=directory/'db.sock'
    env={'PATH':os.environ['PATH'],'HOME':str(directory),'MYSQL_TEST_LOGIN_FILE':str(directory/'absent')}
    server=['mysqld','--no-defaults','--datadir='+str(directory/'data'),'--secure-file-priv=NULL',
            '--skip-networking','--mysqlx=OFF','--event-scheduler=OFF','--local-infile=OFF',
            '--socket='+str(socket),'--pid-file='+str(directory/'pid'),'--skip-log-bin']
    client=['mysql','--no-defaults','--protocol=SOCKET','--socket='+str(socket),
            '--user=root','--local-infile=0','--binary-mode','--batch','--skip-column-names']
    quiet=dict(env=env,cwd=directory,stderr=subprocess.DEVNULL)
    subprocess.run(server+['--initialize-insecure'],check=True,timeout=180,**quiet)
    proc=subprocess.Popen(server,**quiet)
    try:
        for _ in range(300):
            if proc.poll() is not None:raise ValueError('Temporary MySQL failed to start')
            if socket.exists() and not subprocess.run(client+['-e','CREATE DATABASE drill'],timeout=5,**quiet).returncode:
                break
            time.sleep(.2)
        else:raise ValueError('Temporary MySQL readiness timeout')
        with dump.open('rb') as stream:
            subprocess.run(client+['drill'],stdin=stream,stdout=subprocess.DEVNULL,check=True,timeout=3600,**quiet)
        tables=subprocess.check_output(client+['drill','-e','SHOW TABLES'],text=True,timeout=30,**quiet)
        if not {'settings','hosts','packages','jobs'}<=set(tables.splitlines()):
            raise ValueError('Restored database is missing application tables')
    finally:
        proc.terminate()
        try:proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def verify(host, max_age_hours=48):
    recovery.remote()
    rows=json.loads(recovery.output(['restic','snapshots','--json','--tag','mrpatchy','--host',host]))
    rows=[r for r in rows if r.get('hostname')==host and 'mrpatchy' in r.get('tags',[])]
    if not rows:raise ValueError('No matching backup')
    def instant(row):return datetime.fromisoformat(row['time'].replace('Z','+00:00')).timestamp()
    latest=max(rows,key=instant)
    snapshot=latest['id']
    if not re.fullmatch('[0-9a-f]{64}',snapshot):raise ValueError('Invalid snapshot identity')
    if not 0<=datetime.now(timezone.utc).timestamp()-instant(latest)<=max_age_hours*3600:
        raise ValueError('Backup outside freshness window')
    with tempfile.TemporaryDirectory(prefix='mp-') as tmp:
        root=Path(tmp)
        bundle,manifest=recovery.restore_bundle(snapshot,root/'restore')
        checked,gaps=recovery.verify_bundle(bundle,manifest)
        if manifest['database']=='mysql':
            scratch=root/'mysql'
            scratch.mkdir(mode=0o700)
            mysql_drill(bundle/'database.sql',scratch)
            checked.append('database')
            gaps.remove('database: MySQL dump not load-tested by restore')
        if manifest['format']!=2 or 'database' not in checked:
            raise ValueError('Incomplete database or legacy backup')
        return {'snapshot':snapshot,'backend':manifest['database'],'verified':checked,'gaps':gaps}


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--host',required=True,help='Exact backup producer hostname')
    parser.add_argument('--max-age-hours',type=int,default=48)
    args=parser.parse_args()
    try:
        print(json.dumps(verify(args.host,args.max_age_hours)))
    except Exception as error:
        raise SystemExit('Restore verification failed: '+type(error).__name__) from None
