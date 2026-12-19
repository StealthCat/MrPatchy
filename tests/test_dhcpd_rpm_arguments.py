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


# AlmaLinux 9.9 dhcp-server-4.4.2-22.b1.el9_9.1, dhcpd6.service.
UNIT6 = ['/usr/sbin/dhcpd', '-f', '-6', '-cf', '/etc/dhcp/dhcpd6.conf', '-user', 'dhcpd',
         '-group', 'dhcpd', '--no-pid', '$DHCPDARGS']


def test_rpm_v6_requires_its_own_service_and_uses_last_config():
    report = {'state': 'regular', 'text': 'DHCPDARGS="-6 -cf /etc/dhcp/custom.conf -t eth0"'}
    result = dc.assess_rpm_command_line(UNIT6, report, family=6)
    assert result['unit'] == 'dhcpd6.service' and result['defaults_path'] == '/etc/sysconfig/dhcpd6'
    assert result['complete'] and result['config_test'] and result['reads_config']
    assert result['process_user']['user'] == 'dhcpd'
    assert result['config_path'] == '/etc/dhcp/custom.conf' and result['interfaces'] == ['eth0']
    assert not result['authorizes_response']
    assert not dc.assess_rpm_command_line(UNIT6, report)['complete']


@pytest.mark.parametrize('unit,text', [(UNIT, ''), (UNIT6, 'DHCPDARGS=-4'), (UNIT6, 'DHCPDARGS=-6x'),
                                        (UNIT6, 'DHCPDARGS=-cf relative'), (UNIT6, 'DHCPDARGS=-chroot /tmp')])
def test_rpm_v6_cannot_infer_family_from_unit_name_or_conflicting_options(unit, text):
    result = dc.assess_rpm_command_line(unit, {'state': 'regular', 'text': text}, family=6)
    assert not result['complete'] and result['gaps'][0]['blocking']
    assert result['config_path'] is result['argv'] is result['process_user'] is None


def test_rpm_v6_unobserved_environment_and_family_validation():
    result = dc.assess_rpm_command_line(UNIT6, {'state': 'absent'}, family=6)
    assert not result['complete'] and result['config_path'] is None
    assert result['defaults_path'] == '/etc/sysconfig/dhcpd6'
    with pytest.raises(ValueError):
        dc.assess_rpm_command_line(UNIT6, None, family=5)


@pytest.mark.parametrize('space', ['\u00a0', '\u2003', '\u202f'])
def test_rpm_preserves_non_shell_whitespace_as_data(space):
    result = assess(f'DHCPDARGS={space}-user admin{space}\n')
    assert not result['complete'] and result['process_user'] is None
    assert result['gaps'][0]['code'] == 'rpm_arguments_unsupported'
    assert assess('DHCPDARGS= \t-user admin \t\r\n')['process_user']['user'] == 'admin'
