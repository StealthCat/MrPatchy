import pytest
from app import replication_probes as rp

NOW=1_800_000_000


def mysql(**extra):
    return rp.normalize({'name':'db','kind':'mysql-replica','max_lag_seconds':30,'reason':'orders replica',**extra})


def pg(**extra):
    return rp.normalize({'name':'pg','kind':'postgres-standby','max_lag_seconds':60,'max_age_seconds':120,'reason':'reporting standby',**extra})


def obs(definition,**extra):
    base={'name':definition['name'],'kind':definition['kind'],'status':'ok','observed_at':NOW-5,'lag_seconds':3}
    if definition['kind']=='mysql-replica':base.update(io_running=True,sql_running=True)
    else:base.update(in_recovery=True,receiver_streaming=True)
    base.update(extra)
    return base


def test_normalize_is_strict_and_canonical():
    assert mysql()=={'name':'db','kind':'mysql-replica','max_lag_seconds':30,'max_age_seconds':60,'required':True,'reason':'orders replica'}
    assert pg(required=False)['max_age_seconds']==120
    for bad in ('x',{'kind':'mysql-replica','max_lag_seconds':1,'reason':'r'},
                {'name':'db','kind':'oracle','max_lag_seconds':1,'reason':'r'},
                {'name':'Bad Name','kind':'mysql-replica','max_lag_seconds':1,'reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':-1,'reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':86401,'reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':True,'reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':'5','reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':5,'max_age_seconds':9,'reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':5,'max_age_seconds':3601,'reason':'r'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':5,'reason':''},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':5,'reason':'a\nb'},
                {'name':'db','kind':'mysql-replica','max_lag_seconds':5,'reason':'r','required':'yes'}):
        with pytest.raises(ValueError):rp.normalize(bad)


@pytest.mark.parametrize('field',['host','port','user','password','query','command','sql'])
def test_definitions_carry_no_targets_credentials_or_commands(field):
    with pytest.raises(ValueError,match='Unsupported'):
        rp.normalize({'name':'db','kind':'mysql-replica','max_lag_seconds':5,'reason':'r',field:'x'})


def test_healthy_replicas_within_bounds():
    for d in (mysql(),pg()):
        v=rp.evaluate(d,obs(d),NOW)
        assert v=={'healthy':True,'reason':'replica healthy','lag_seconds':3}
    assert rp.evaluate(mysql(),obs(mysql(),lag_seconds=30),NOW)['healthy']
    assert rp.evaluate(mysql(),obs(mysql(),lag_seconds=0.5),NOW)['healthy']


def test_running_but_lagging_replica_is_unhealthy():
    v=rp.evaluate(mysql(),obs(mysql(),lag_seconds=31),NOW)
    assert not v['healthy'] and v['lag_seconds']==31 and 'exceeds 30s' in v['reason']
    assert not rp.evaluate(pg(),obs(pg(),lag_seconds=600),NOW)['healthy']


def test_null_lag_is_unknown_not_healthy():
    for d in (mysql(),pg()):
        v=rp.evaluate(d,obs(d,lag_seconds=None),NOW)
        assert v=={'healthy':False,'reason':'replication lag is unknown','lag_seconds':None}


def test_stopped_mysql_threads():
    assert rp.evaluate(mysql(),obs(mysql(),io_running=False),NOW)['reason']=='replication IO thread stopped'
    assert rp.evaluate(mysql(),obs(mysql(),sql_running=False),NOW)['reason']=='replication SQL thread stopped'
    assert rp.evaluate(mysql(),obs(mysql(),io_running=False,sql_running=False),NOW)['reason']=='replication IO and SQL thread stopped'


def test_postgres_receiver_and_promotion():
    assert rp.evaluate(pg(),obs(pg(),receiver_streaming=False),NOW)['reason']=='WAL receiver is not streaming'
    assert rp.evaluate(pg(),obs(pg(),in_recovery=False),NOW)['reason']=='server is not in recovery as a standby'


def test_stale_and_future_results_are_unhealthy():
    d=mysql()
    assert rp.evaluate(d,obs(d,observed_at=NOW-60),NOW)['healthy']
    assert rp.evaluate(d,obs(d,observed_at=NOW-61),NOW)['reason']=='result is stale'
    assert rp.evaluate(d,obs(d,observed_at=NOW+31),NOW)['reason']=='result is dated in the future'
    assert rp.evaluate(d,obs(d,observed_at=NOW+30),NOW)['healthy']


@pytest.mark.parametrize('status,reason',[('timeout','adapter timed out'),('unavailable','replica status unavailable'),('error','adapter error')])
def test_failed_collection_is_unhealthy(status,reason):
    v=rp.evaluate(mysql(),obs(mysql(),status=status),NOW)
    assert v=={'healthy':False,'reason':reason,'lag_seconds':None}


@pytest.mark.parametrize('change',[
    None,'empty',{'name':'other'},{'kind':'postgres-standby'},{'status':'healthy'},{'status':None},
    {'observed_at':None},{'observed_at':'now'},{'observed_at':float('nan')},{'observed_at':True},
    {'io_running':1},{'sql_running':None},{'lag_seconds':-1},{'lag_seconds':'3'},
    {'lag_seconds':True},{'lag_seconds':float('inf')}])
def test_malformed_observations_are_never_healthy(change):
    d=mysql()
    observation={None:None,'empty':{}}[change] if not isinstance(change,dict) else obs(d,**change)
    v=rp.evaluate(d,observation,NOW)
    assert v['healthy'] is False and v['reason']=='no trustworthy result'


def test_errors_are_bounded_and_redacted():
    v=rp.evaluate(mysql(),obs(mysql(),status='error',error='connect mysql://repl:hunter2@127.0.0.1 failed password=hunter2 '+'x'*400),NOW)
    assert 'hunter2' not in v['reason'] and '[redacted]' in v['reason'] and len(v['reason'])<=len('adapter error: ')+200
    assert rp.redact('replicator:s3cret@localhost')=='replicator:[redacted]@localhost'
    assert rp.redact('token: abc def')=='token=[redacted] def'
    assert rp.redact('line\nbreak')=='line break'
