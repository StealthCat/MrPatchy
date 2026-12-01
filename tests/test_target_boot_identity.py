"""One validated boot-identity reader and one bounded RPM reboot-marker check (Refs #190)."""
import os
import re
from pathlib import Path

import pytest

from target import agent, bridge, rpm_support

BOOT = '11111111-2222-3333-4444-555555555555'
TARGET = Path(__file__).resolve().parents[1] / 'target'


def paths(tmp_path):
    return {'flag': tmp_path / 'reboot-required', 'packages': tmp_path / 'reboot-required.pkgs',
            'marker': tmp_path / 'rpm-reboot-required', 'boot': tmp_path / 'boot_id'}


def test_agent_ignores_a_marker_that_matches_a_malformed_boot_identity(tmp_path):
    # Before #190's boot-id slice, the agent compared the marker with an unvalidated read.
    p = paths(tmp_path)
    p['boot'].write_text('not-a-boot-id\n')
    p['marker'].write_text('not-a-boot-id')
    assert agent.reboot_state(**p)['required'] is False


def test_agent_does_not_follow_a_symlinked_marker(tmp_path):
    p = paths(tmp_path)
    p['boot'].write_text(BOOT + '\n')
    (tmp_path / 'elsewhere').write_text(BOOT)
    p['marker'].symlink_to(tmp_path / 'elsewhere')
    assert agent.reboot_state(**p)['required'] is False
    p['marker'].unlink()
    p['marker'].write_text(BOOT + '\n')
    assert agent.reboot_state(**p)['required'] is True


def test_marker_check_rejects_irregular_oversized_and_missing_markers(tmp_path):
    boot = tmp_path / 'boot_id'
    boot.write_text(BOOT + '\n')
    marker = tmp_path / 'marker'
    assert bridge.rpm_reboot_marker_current(marker, boot) is False
    os.mkfifo(marker)  # Would block an unbounded read_text(); the check must return at once.
    assert bridge.rpm_reboot_marker_current(marker, boot) is False
    marker.unlink()
    marker.write_text(BOOT + ' ' * 300)
    assert bridge.rpm_reboot_marker_current(marker, boot) is False
    marker.write_text('00000000-2222-3333-4444-555555555555')
    assert bridge.rpm_reboot_marker_current(marker, boot) is False
    marker.write_text(BOOT)
    assert bridge.rpm_reboot_marker_current(marker, boot) is True


def test_marker_check_keeps_failing_closed_on_a_malformed_current_boot(tmp_path):
    boot, marker = tmp_path / 'boot_id', tmp_path / 'marker'
    boot.write_text('0123ABCD-0123-abcd-0123-0123456789ab\n')
    marker.write_text(BOOT)
    with pytest.raises(ValueError, match='Boot identity'):
        bridge.rpm_reboot_marker_current(marker, boot)


def test_agent_rpm_and_bridge_share_the_validated_reader(tmp_path, monkeypatch):
    boot = tmp_path / 'boot_id'
    boot.write_text(BOOT + '\n')
    assert bridge.boot_id(boot) == rpm_support.validated_boot_id(boot) == BOOT
    monkeypatch.setattr(bridge, 'BOOT_ID_PATH', boot)
    monkeypatch.setattr(bridge.boot_id, '__defaults__', (boot,))
    assert agent.response_service_boot() == BOOT
    boot.write_text('x' * 500)
    for read in (bridge.boot_id, agent.response_service_boot, lambda: rpm_support.validated_boot_id(boot)):
        with pytest.raises(ValueError, match='Boot identity'):
            read()
    with pytest.raises(ValueError, match='Boot identity'):
        rpm_support.write_reboot_marker(tmp_path / 'marker', boot, value='$(reboot)')


def test_boot_identity_format_and_marker_reads_live_only_in_the_bridge():
    pattern = re.escape(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
    for name in ('rpm_support.py', 'release.py'):
        assert not re.search(pattern, (TARGET / name).read_text()), name
    source = (TARGET / 'agent.py').read_text()
    # Only the process-response path keeps its own format checks: one payload validator and two
    # reads through a pinned /proc descriptor. They are outside this slice and stay listed on #190.
    assert len(re.findall(pattern, source)) == 3
    assert "random/boot_id').read_text" not in source
    for name in ('agent.py', 'bridge.py'):
        text = (TARGET / name).read_text()
        assert "'rpm-reboot-required').read_text" not in text and 'marker.read_text' not in text, name
    assert "rpm_backend() and rpm_reboot_marker_current()" in (TARGET / 'bridge.py').read_text()


def test_isolated_collector_finds_the_deployed_bridge(tmp_path):
    # The agent service runs `python3 -I agent.py`, so the script directory is not on sys.path
    # and there is no `target` package. ssh-enrollment and rpm CI caught this on the first head.
    import shutil
    import subprocess
    import sys
    lib = tmp_path / 'lib'
    lib.mkdir()
    for name in ('agent.py', 'bridge.py'):
        shutil.copy(TARGET / name, lib / name)
    (tmp_path / 'boot_id').write_text(BOOT + '\n')
    (tmp_path / 'marker').write_text(BOOT)
    script = ("import sys,json;g={'__name__':'collector','__file__':sys.argv[1]};"
              "exec(compile(open(sys.argv[1]).read(),sys.argv[1],'exec'),g);g['AGENT_LIB']=sys.argv[2];"
              "from pathlib import Path as P;t=P(sys.argv[3]);"
              "print(json.dumps(g['reboot_state'](flag=t/'none',packages=t/'none.pkgs',marker=t/'marker',boot=t/'boot_id')))")
    result = subprocess.run([sys.executable, '-I', '-c', script, str(lib / 'agent.py'), str(lib), str(tmp_path)],
                            cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert '"required": true' in result.stdout
