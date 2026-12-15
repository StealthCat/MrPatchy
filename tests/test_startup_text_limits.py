"""Captured configuration must be representable within each byte budget."""
import pytest

from app import clamav_event_commands as clam, dhcpd_execute as dhcp
from app import lvm_commands as lvm, syslog_ng_programs as syslog


def _dhcp(text):
    return dhcp.assess_config([{'path': dhcp.DEFAULT_CONFIG, 'state': 'regular', 'text': text}],
                              argv=['dhcpd', '-user', 'dhcpd'])


def _lvm(text):
    return lvm.assess([{'path': '/etc/lvm/lvm.conf', 'state': 'regular', 'text': text},
                       {'path': '/etc/lvm/lvmlocal.conf', 'state': 'absent'}])


@pytest.mark.parametrize('reader,limit,large', [
    (_dhcp, dhcp.MAX_TEXT, 'over_limit'),
    (_lvm, lvm.MAX_TEXT, 'file_too_large'),
    (lambda text: syslog.resolve({syslog.DEFAULT_CONFIG: text}), syslog.MAX_TEXT, 'over_limit'),
])
def test_utf8_and_byte_budget(reader, limit, large):
    for text, code in [('#\ud800', 'invalid_utf8'), ('#\udc80', 'invalid_utf8'), ('#' + '\u00e9' * (limit // 2), large)]:
        result = reader(text)
        assert not result['complete']
        assert code in [g.get('reason', g.get('code')) for g in result['gaps']]
    assert reader('#\u00e9')['complete']


@pytest.mark.parametrize('tool', ['clamd', 'freshclam'])
def test_clamav_preserves_byte_input_but_blocks_unencodable_text(tool):
    def assess(value):
        inputs = {'clamd_conf': '', 'freshclam_conf': '', tool + '_conf': value}
        return clam.resolve(**inputs, freshclam_daemon=True)

    assert assess('#\udc80') == assess(b'#\x80')
    for text, kind in [('#\ud800', 'invalid_text'), ('#' + '\u00e9' * (clam.MAX_TEXT // 2), 'over_limit')]:
        result = assess(text)
        assert not result['complete'] and not result['authorizes_response']
        assert result['gaps'][0]['kind'] == kind
