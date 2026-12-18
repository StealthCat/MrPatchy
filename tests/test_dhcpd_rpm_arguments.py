"""Direct unit and sysconfig fixtures. These never start a network service."""
import pytest

from app import dhcpd_command_line as dc
from app import dhcpd_execute as dx

UNIT = ['/usr/sbin/dhcpd', '-f', '-cf', '/etc/dhcp/dhcpd.conf', '-user', 'dhcpd', '-group', 'dhcpd', '$DHCPDARGS']


def assess(text, unit=UNIT):
    return dc.assess_rpm_command_line(unit, {'state': 'regular', 'text': text})


def test_plain_comment_and_overrides():
    stock = assess('# no arguments\n')
    assert stock['config_path'] == '/etc/dhcp/dhcpd.conf' and stock['process_user']['user'] == 'dhcpd'
    result = assess('DHCPDARGS=old\nDHCPDARGS="-user local -group svc -cf /etc/dhcp/branch.conf -t eth0"\n')
    assert result['complete'] and not result['authorizes_response']
    assert result['config_test'] and result['reads_config'] and result['interfaces'] == ['eth0']
    assert result['config_path'] == '/etc/dhcp/branch.conf'
    assert result['process_user']['user'] == 'local' and result['process_user']['group'] == 'svc'
    assert dx.process_user(result['argv'])['user'] == 'local'


@pytest.mark.parametrize('text', ['DHCPDARGS="a*"', 'DHCPDARGS=-cf relative', 'DHCPDARGS=-user',
                                  'DHCPDARGS=-6', 'DHCPDARGS=$OTHER', 'DHCPDARGS=-chroot /root',
                                  'OTHER=value', 'DHCPDARGS=bad\0word', 'DHCPDARGS=\ud800',
                                  'DHCPDARGS=' + 'x ' * 256, 'X' * 65537, 'DHCPDARGS=-play file'])
def test_unresolved_does_not_assume_a_configuration(text):
    result = assess(text)
    assert not result['complete'] and result['gaps'][0]['blocking']
    assert result['config_path'] is result['argv'] is result['process_user'] is None


@pytest.mark.parametrize('argv', [[], UNIT[:-1], ['/bin/sh', '-c', '$DHCPDARGS'],
                                  [*UNIT[:-1], '%i', '$DHCPDARGS'], ['/usr/sbin/dhcpd', '$DHCPDARGS'],
                                  ['/usr/sbin/dhcpd', '-cf', '/etc/demo', '$DHCPDARGS']])
def test_unit_must_be_explicit(argv):
    assert not assess('', argv)['complete']


@pytest.mark.parametrize('report', [None, {}, {'state': 'absent'}, {'state': 'unreadable'}, {'state': 'regular'}])
def test_missing_is_not_a_known_empty_file(report):
    assert dc.assess_rpm_command_line(UNIT, report)['reads_config'] is None


def test_default_parser_rejects_invalid_unicode():
    assert dc.parse_defaults('INTERFACESv4=\ud800') is None


@pytest.mark.parametrize('option', sorted(dc.WITH_VALUE - {'-user', '-group'}))
def test_option_values_do_not_override_accounts(option):
    argv = [*UNIT[:-1], option, '-user', 'eth0']
    assert dx.process_user(argv)['user'] == dc.parse_arguments(argv, 4)['user'] == 'dhcpd'
