"""Regression for #666, #972 and #1583: MySQL shards must not be cancelled while still progressing."""
from pathlib import Path
from types import SimpleNamespace

import yaml

from tests.sharding import partition_items

ROOT = Path(__file__).resolve().parents[1]
# The #1583 jobs ran out of time at 45 minutes while pytest was active.
# The smallest whole-minute budget that could have let them finish is 46.
MINIMUM_OBSERVED_BUDGET_MINUTES = 46


def _mysql_job():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    return workflow["jobs"]["mysql"]


def test_mysql_shards_have_headroom_over_observed_runtimes():
    job = _mysql_job()
    # Keep at least ten minutes of headroom over the lower bound from #1583,
    # with a hard one-hour limit for jobs that do stall.
    assert MINIMUM_OBSERVED_BUDGET_MINUTES + 10 <= job["timeout-minutes"] <= 60
    assert job["strategy"]["fail-fast"] is False
    assert job["strategy"]["matrix"]["shard"] == [1, 2, 3, 4]
    assert job["env"]["MRPATCHY_TEST_SHARD"] == "${{ matrix.shard }}/4"


def test_mysql_setup_steps_remain_individually_bounded():
    steps = _mysql_job()["steps"]
    apt = [s for s in steps if "apt-get" in s.get("run", "")]
    assert apt and all(s.get("timeout-minutes", 99) <= 5 for s in apt)


def test_mysql_pytest_reports_slowest_tests_without_deselecting_any():
    runs = [s["run"] for s in _mysql_job()["steps"] if "pytest" in s.get("run", "")]
    assert runs == ["python -m pytest -q --durations=25"]



def test_mysql_service_commit_durability_is_relaxed_before_pytest():
    # The per-test schema rebuild is fsync-bound, so slow runner disks set the
    # shard time (#1583). Only the disposable CI service is changed, before
    # any test runs, and the step proves the settings took effect.
    job = _mysql_job()
    steps = job["steps"]
    names = [s.get("name") for s in steps]
    relax = steps[names.index("Relax disposable MySQL commit durability")]
    pytest_index = next(i for i, s in enumerate(steps) if "pytest" in s.get("run", ""))
    assert names.index("Relax disposable MySQL commit durability") < pytest_index
    assert relax["shell"] == "python" and relax.get("timeout-minutes", 99) <= 2
    script = relax["run"]
    assert "host='127.0.0.1', port=3306" in script
    assert "password='disposable-root-password'" in script
    assert job["services"]["mysql"]["env"]["MYSQL_ROOT_PASSWORD"] == "disposable-root-password"
    for setting in ("innodb_flush_log_at_trx_commit = 0", "sync_binlog = 0"):
        assert f"SET GLOBAL {setting}" in script
    assert "assert (int(flush), int(sync)) == (0, 0)" in script



def _collect_shards(items, *, mysql):
    shards = []
    for index in range(1, 5):
        selected, deselected = partition_items(items, index, 4, mysql=mysql)
        selected_ids = {item.nodeid for item in selected}
        assert [item for item in items if item.nodeid in selected_ids] == selected
        assert [item for item in items if item.nodeid not in selected_ids] == deselected
        shards.append(selected)
    assert sorted(item.nodeid for rows in shards for item in rows) == sorted(item.nodeid for item in items)
    owners = {}
    for index, rows in enumerate(shards):
        for item in rows:
            filename = item.nodeid.split("::", 1)[0]
            assert owners.setdefault(filename, index) == index
    return shards


def test_mysql_shards_distribute_database_bootstraps_before_pure_case_counts():
    # Count-only balances case totals but places both expensive files together.
    sizes = [9, 8, 7, 6, 5, 4, 3, 1]
    items = [SimpleNamespace(nodeid=f"tests/{index}.py::test_{case}",
                             fixturenames=["client"] if index in (2, 5) else [])
             for index, size in enumerate(sizes) for case in range(size)]
    sqlite = _collect_shards(items, mysql=False)
    mysql = _collect_shards(items, mysql=True)
    def database_load(shards):
        return [sum("client" in item.fixturenames for item in shard) for shard in shards]

    assert max(database_load(sqlite)) == 11
    assert sorted(database_load(mysql)) == [0, 0, 4, 7]


def test_mysql_shards_spread_native_benchmark_files_even_without_client_fixtures():
    benchmark_names = ("test_ai_benchmark_mysql.py", "test_ai_benchmark_control_mode.py")
    names = ["pure_0.py", "pure_1.py", benchmark_names[0], "pure_3.py",
             "pure_4.py", benchmark_names[1], "pure_6.py", "pure_7.py"]
    sizes = [9, 8, 7, 6, 5, 4, 3, 1]
    items = [SimpleNamespace(nodeid=f"tests/{name}::test_{case}", fixturenames=[])
             for name, size in zip(names, sizes) for case in range(size)]

    def benchmarks_per_shard(shards):
        return sorted(len({name for name in benchmark_names
                           if any(item.nodeid.startswith(f"tests/{name}::") for item in shard)})
                      for shard in shards)

    assert benchmarks_per_shard(_collect_shards(items, mysql=False)) == [0, 0, 0, 2]
    assert benchmarks_per_shard(_collect_shards(items, mysql=True)) == [0, 0, 1, 1]
