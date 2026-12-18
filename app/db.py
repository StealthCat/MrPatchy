import os
import time
from pathlib import Path
from sqlalchemy import create_engine, String, Text, JSON, Integer, Double, Boolean, event, Index, inspect, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATA = Path(os.getenv('DATA_DIR', '/data'))
DATA.mkdir(parents=True, exist_ok=True)
from .database_config import runtime_url
URL = runtime_url()
engine = create_engine(URL, pool_pre_ping=True, **({'connect_args': {'check_same_thread': False, 'timeout': 30}} if URL.startswith('sqlite') else {}))
if URL.startswith('sqlite'):
    @event.listens_for(engine, 'connect')
    def sqlite_setup(conn, _):
        from .sqlite_money import MoneySum
        conn.create_aggregate('mrpatchy_money_sum', 1, MoneySum)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA foreign_keys=ON')
Session = sessionmaker(engine, expire_on_commit=False)
class Base(DeclarativeBase): pass
class SchedulerOwnership(Base):
    __tablename__ = 'scheduler_ownership'
    role: Mapped[str] = mapped_column(String(32), primary_key=True)
    record: Mapped[dict] = mapped_column(JSON)


class Setting(Base):
    __tablename__ = 'settings'
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)
class Host(Base):
    __tablename__ = 'hosts'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    address: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer, default=22)
    fingerprint: Mapped[str] = mapped_column(String(100))
    state: Mapped[str] = mapped_column(String(40), default='enrolling')
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default='1')
    deleted_at: Mapped[float] = mapped_column(Double, default=0, server_default='0')
    lifecycle_revision: Mapped[str] = mapped_column(String(36), default='', server_default='')
    asset: Mapped[dict] = mapped_column(JSON, default=dict, nullable=True)
    asset_revision: Mapped[str] = mapped_column(String(36), default='', server_default='')
    error: Mapped[str] = mapped_column(Text, default='')
    repo_error: Mapped[str] = mapped_column(Text, default='')
    # Legacy hosts have no known creation time. Preserve their existing alert behavior.
    created_at: Mapped[float] = mapped_column(Double, default=time.time, server_default='0')
    last_seen: Mapped[float] = mapped_column(Double, default=0)
    last_repo: Mapped[float] = mapped_column(Double, default=0)
    inventory: Mapped[dict] = mapped_column(JSON, default=dict)
    telemetry: Mapped[dict] = mapped_column(JSON, default=dict)
    baseline: Mapped[dict] = mapped_column(JSON, default=dict)
    integrity: Mapped[list] = mapped_column(JSON, default=list)
    __table_args__ = (Index('ix_hosts_deleted_name_id', 'deleted_at', 'name', 'id'),)
class Package(Base):
    __tablename__ = 'packages'
    id: Mapped[str] = mapped_column(String(400), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), index=True)
    name: Mapped[str] = mapped_column(String(240))
    installed: Mapped[str] = mapped_column(String(240))
    candidate: Mapped[str] = mapped_column(String(240), default='')
    priority: Mapped[str] = mapped_column(String(20), default='normal')
    priority_manual: Mapped[bool] = mapped_column(Boolean, default=False)
    repository_priority: Mapped[str] = mapped_column(String(20), default='')
    available_since: Mapped[float] = mapped_column(Double, default=0)
    held: Mapped[bool] = mapped_column(Boolean, default=False)
    dpkg_state: Mapped[str] = mapped_column(String(80), default='install ok installed')
    origin: Mapped[str] = mapped_column(Text, default='')
class Behavior(Base):
    __tablename__ = 'behaviors'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), index=True)
    evidence: Mapped[dict] = mapped_column(JSON)
    verdict: Mapped[str] = mapped_column(String(30), default='pending')
    analysis: Mapped[str] = mapped_column(Text, default='Awaiting investigation')
    approved: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[float] = mapped_column(Double, default=time.time)
    last_seen: Mapped[float] = mapped_column(Double, default=time.time)
    attempted: Mapped[float] = mapped_column(Double, default=0)
    # Admission repeatedly filters the small pending/error tail out of retained
    # completed behavior history, then applies retry/policy joins and ordering.
    __table_args__=(
        Index('ix_behaviors_admission','approved','verdict','first_seen','id'),
        Index('ix_behaviors_attempted','attempted'),
    )
class Job(Base):
    __tablename__ = 'jobs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), default='')
    action: Mapped[str] = mapped_column(String(80))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    state: Mapped[str] = mapped_column(String(30), default='queued')
    output: Mapped[str] = mapped_column(Text, default='')
    created: Mapped[float] = mapped_column(Double, default=time.time)
    next_at: Mapped[float] = mapped_column(Double, default=0, server_default='0')
    # Hot scheduler, queue-count, latest-refresh and history paths filter by
    # host/state/action and order by created; history is retained forever.
    __table_args__=(
        Index('ix_jobs_host_state','host_id','state'),
        Index('ix_jobs_host_action_created','host_id','action','created'),
        Index('ix_jobs_host_history',host_id,created.desc(),id.asc()),
        Index('ix_jobs_history',created.desc(),id.asc()),
        Index('ix_jobs_state_created','state','created'),
    )
class Audit(Base):
    __tablename__ = 'audit'
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created: Mapped[float] = mapped_column(Double, default=time.time)
    action: Mapped[str] = mapped_column(String(120))
    detail: Mapped[str] = mapped_column(Text)
class HostPosture(Base):
    __tablename__ = 'host_posture'
    host_id: Mapped[str] = mapped_column(String(36),primary_key=True)
    evidence: Mapped[dict] = mapped_column(JSON)
    rule_version: Mapped[int] = mapped_column(Integer)

class HostFirmware(Base):
    __tablename__ = 'host_firmware'
    host_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scope: Mapped[str] = mapped_column(String(64))
    attempted: Mapped[float] = mapped_column(Double)
    outcome: Mapped[str] = mapped_column(String(40))
    collected: Mapped[float] = mapped_column(Double, default=0)
    evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)


class FirmwareObservation(Base):
    __tablename__ = 'firmware_observation'
    __table_args__ = (Index('ix_firmware_observation_host', 'host_id', 'id'),
                      Index('ix_firmware_observation_age', 'attempted'), {'sqlite_autoincrement': True})
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36))
    scope: Mapped[str] = mapped_column(String(64))
    attempted: Mapped[float] = mapped_column(Double)
    outcome: Mapped[str] = mapped_column(String(40))
    collected: Mapped[float] = mapped_column(Double)
    summary: Mapped[dict] = mapped_column(JSON)
    evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class HostWorkloads(Base):
    # Last verified container workload report plus the latest probe outcome (#2066).
    __tablename__ = 'host_workloads'
    host_id: Mapped[str] = mapped_column(String(36),primary_key=True)
    evidence: Mapped[dict|None] = mapped_column(JSON,nullable=True)
    collected_at: Mapped[float] = mapped_column(Double,default=0)
    last_attempt: Mapped[dict] = mapped_column(JSON)

class HostPythonDependencies(Base):
    # Last verified host Python dependency report plus the latest probe outcome (#2594).
    __tablename__ = 'host_python_dependencies'
    host_id: Mapped[str] = mapped_column(String(36),primary_key=True)
    evidence: Mapped[dict|None] = mapped_column(JSON,nullable=True)
    collected_at: Mapped[float] = mapped_column(Double,default=0)
    last_attempt: Mapped[dict] = mapped_column(JSON)

class HostJarDependencies(Base):
    # Last verified host JAR (Maven) dependency report plus the latest probe outcome (#2689).
    __tablename__ = 'host_jar_dependencies'
    host_id: Mapped[str] = mapped_column(String(36),primary_key=True)
    evidence: Mapped[dict|None] = mapped_column(JSON,nullable=True)
    collected_at: Mapped[float] = mapped_column(Double,default=0)
    last_attempt: Mapped[dict] = mapped_column(JSON)

class HostNpmDependencies(Base):
    # Last verified host npm dependency report plus the latest probe outcome (#2693).
    __tablename__ = 'host_npm_dependencies'
    host_id: Mapped[str] = mapped_column(String(36),primary_key=True)
    evidence: Mapped[dict|None] = mapped_column(JSON,nullable=True)
    collected_at: Mapped[float] = mapped_column(Double,default=0)
    last_attempt: Mapped[dict] = mapped_column(JSON)


class HostPostureFamily(Base):
    """Bounded per-server posture evidence for rule families beyond SSH (#2474), keyed by family."""
    __tablename__ = 'host_posture_families'
    host_id: Mapped[str] = mapped_column(String(36),primary_key=True)
    family: Mapped[str] = mapped_column(String(32),primary_key=True)
    evidence: Mapped[dict] = mapped_column(JSON)
    rule_version: Mapped[int] = mapped_column(Integer)

class InventoryRevision(Base):
    __tablename__ = 'inventory_revisions'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), index=True)
    created: Mapped[float] = mapped_column(Double, default=time.time)
    inventory: Mapped[dict] = mapped_column(JSON)
class Observation(Base):
    __tablename__ = 'observations'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), index=True)
    observed: Mapped[float] = mapped_column(Double)
    received: Mapped[float] = mapped_column(Double, default=time.time)
    evidence: Mapped[dict] = mapped_column(JSON)
DEFAULTS = {'repo_minutes': 60, 'deadlines': {'critical': 24, 'high': 72, 'normal': 168, 'low': 720}, 'ai_enabled': False, 'ai_model': '', 'ai_hourly_limit': 20, 'ai_updates_enabled': True, 'ai_update_hourly_limit': 20, 'ai_control_mode': 'rate', 'ai_rate_per_hour': 20, 'ai_daily_cap_usd': 10.0, 'ai_budget_timezone': 'UTC', 'ai_daily_cap_warning_percent': 80, 'history_days': 30, 'os_lifecycle_warning_days': 90}
def config(s):
    return config_from_setting(s.get(Setting, 'config'))


def configured_settings(s):
    """Saved preferences for editors and migrations, including while AI is paused."""
    return config_from_setting(s.get(Setting, 'config'), apply_pause=False)


def config_from_setting(item, *, apply_pause=True):
    values=item.value if item else {}
    result={**DEFAULTS,**values}
    result['ai_integration_paused'] = values.get('ai_integration_paused', False) is not False
    if apply_pause and result['ai_integration_paused']:
        result['ai_enabled'] = False
    # Both web and worker reads must be safe before the audited startup
    # migration commits, including an explicitly saved old mode.
    if item and values.get('ai_control_mode', 'legacy') == 'legacy':
        limits = [10, result['ai_hourly_limit']]
        if result['ai_updates_enabled']:
            limits.append(result['ai_update_hourly_limit'])
        result['ai_control_mode'] = 'rate'
        result['ai_rate_per_hour'] = max(1, min(limits))
    return result
def audit(s, action, detail): s.add(Audit(action=action, detail=detail))
def register_models():
    # Imports register mappings only; no DDL or web application bootstrap.
    from . import firmware_journal  # noqa: F401
    from . import identity,service_tokens,operations,notifications,scheduling,releases,package_history,incidents,update_scores,ai_runs,ai_retry,ai_assessments,ai_claims,ai_admission,ai_budget,ai_provider_backoff,known_good,known_good_review,file_trust,fleet_queries,advisories,repository_verification  # noqa: F401
    from . import evidence_vault,quarantine,response_monitor,response_processes,process_response,repair_preparation,repair_staging,repair_publication,response_health,service_monitor,execution_scans  # noqa: F401
    from . import rollout_ring_store,incident_suppression_store,idempotency_store  # noqa: F401

def init():
    register_models()
    from .ai_assessments import Assessment
    from .ai_runs import ACTIVE_RUN_INDEX, RECENT_RUN_INDEX
    # Reflection and DDL must share a connection. SQLite PRAGMA reflection can
    # otherwise observe an old per-connection schema after another pooled
    # connection changed it. An actual catalog query refreshes the schema view.
    # This is not cross-process migration fencing; startup still requires one
    # controller/migration owner, and MySQL DDL can commit implicitly.
    with engine.begin() as connection:
        if connection.dialect.name=='sqlite':
            connection.execute(text('SELECT name FROM sqlite_master LIMIT 1')).all()
        Base.metadata.create_all(connection)
        if connection.dialect.name in ('mysql', 'mariadb'):
            from sqlalchemy.dialects.mysql import insert
            from .ha_ownership import new_record
            seed = insert(SchedulerOwnership.__table__).values(role='scheduler', record=new_record())
            connection.execute(seed.on_duplicate_key_update(role=SchedulerOwnership.role))
        host_columns={column['name'] for column in inspect(connection).get_columns('hosts')}
        for name,definition in (('created_at','DOUBLE NOT NULL DEFAULT 0'),('enabled','BOOLEAN NOT NULL DEFAULT 1'),('deleted_at','DOUBLE NOT NULL DEFAULT 0'),('lifecycle_revision',"VARCHAR(36) NOT NULL DEFAULT ''")):
            if name not in host_columns:
                connection.execute(text('ALTER TABLE hosts ADD COLUMN '+name+' '+definition))
        from . import host_assets
        host_assets.migrate(connection)
        columns={c['name'] for c in inspect(connection).get_columns('packages')}
        if 'dpkg_state' not in columns:
            connection.execute(text("ALTER TABLE packages ADD COLUMN dpkg_state VARCHAR(80) NOT NULL DEFAULT 'install ok installed'"))
        if 'repository_priority' not in columns:
            connection.execute(text("ALTER TABLE packages ADD COLUMN repository_priority VARCHAR(20) NOT NULL DEFAULT ''"))
        score_columns={c['name'] for c in inspect(connection).get_columns('update_scores')}
        if 'next_at' not in score_columns:
            connection.execute(text('ALTER TABLE update_scores ADD COLUMN next_at DOUBLE NOT NULL DEFAULT 0'))
        if 'configuration' not in score_columns:
            connection.execute(text("ALTER TABLE update_scores ADD COLUMN configuration VARCHAR(64) NOT NULL DEFAULT ''"))
        job_columns={c['name'] for c in inspect(connection).get_columns('jobs')}
        if 'next_at' not in job_columns:
            connection.execute(text('ALTER TABLE jobs ADD COLUMN next_at DOUBLE NOT NULL DEFAULT 0'))
        # create_all() never adds indexes to a table that already exists.
        for model in (Host, Job, Assessment, Behavior):
            for index in model.__table__.indexes:
                index.create(connection,checkfirst=True)
        ACTIVE_RUN_INDEX.create(connection,checkfirst=True)
        RECENT_RUN_INDEX.create(connection,checkfirst=True)
        from .update_scores import SCORE_HISTORY_INDEX, SCORE_RUN_HOST_INDEX, create_scoring_candidate_index
        SCORE_HISTORY_INDEX.create(connection,checkfirst=True)
        SCORE_RUN_HOST_INDEX.create(connection,checkfirst=True)
        # After create_all(), so the general packages host index already exists.
        create_scoring_candidate_index(connection)
        # MySQL FLOAT is single precision: epoch seconds lose tens of seconds.
        # SQLite already stores these values as 64-bit REAL.
        if connection.dialect.name in ('mysql', 'mariadb'):
            from sqlalchemy.dialects.mysql import FLOAT
            inspector = inspect(connection)
            for model in (Host, Package, Behavior, Job, Audit):
                for column in inspector.get_columns(model.__tablename__):
                    if isinstance(column['type'], FLOAT):
                        table_name = model.__tablename__
                        column_name = column['name']
                        connection.execute(text(f'ALTER TABLE `{table_name}` MODIFY COLUMN `{column_name}` DOUBLE NOT NULL'))
        from . import os_upgrade
        os_upgrade.backfill(connection)
