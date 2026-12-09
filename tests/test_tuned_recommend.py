from app import tuned_recommend as tr

LIB, ETC = '/usr/lib/tuned/recommend.d', '/etc/tuned/recommend.d'
PACKAGED = """
[atomic-host]
virt=
system=.*atomic.*

[atomic-guest]
virt=.+
system=.*atomic.*

[throughput-performance]
virt=
system=.*(computenode|server).*

[virtual-guest]
virt=.+

[balanced]
"""
FACTS = {'virt_what': '', 'system_release': {'type': 'file', 'text': 'cpe:/o:redhat:enterprise_linux:7.9:ga:server\n'},
         'chassis_type': 'Rack Mount Chassis', 'syspurpose_role': '', 'paths': {}}


def _capture(lib=None, etc=None, conf=None, facts=None, **kw):
    lib = {'50-tuned.conf': PACKAGED} if lib is None else lib
    etc = etc or {}
    files = {f'{LIB}/{n}': {'type': 'file', 'text': t} for n, t in lib.items()}
    files.update({f'{ETC}/{n}': {'type': 'file', 'text': t} for n, t in etc.items()})
    capture = {
        'recommend_command': True,
        'recommend_conf': {'type': 'file', 'text': conf} if conf is not None else {'type': 'absent'},
        'listings': {LIB: sorted(lib), ETC: sorted(etc) if etc else 'absent'},
        'files': files,
        'facts': dict(FACTS if facts is None else facts),
    }
    capture.update(kw)
    return capture


def _gaps(result):
    return {g['kind'] for g in result['gaps']}


def _argv(result):
    return [(tuple(i['argv']), i['conditional']) for i in result['invocations']]


def test_packaged_rules_bare_metal_server():
    result = tr.evaluate(_capture())
    assert result['status'] == 'recommended' and result['complete'] is True
    assert result['recommended_profile'] == 'throughput-performance'
    assert result['authorizes_response'] is False
    # every evaluated virt= option runs virt-what as root, even after a mismatch
    assert _argv(result) == [(('virt-what',), False)] * 3


def test_packaged_rules_virtual_guest():
    facts = dict(FACTS, virt_what='kvm\n')
    result = tr.evaluate(_capture(facts=facts))
    assert result['recommended_profile'] == 'virtual-guest'
    assert [c['outcome'] for c in result['candidates']] == ['mismatch', 'mismatch', 'mismatch', 'match']


def test_hardcoded_when_recommend_command_disabled():
    result = tr.evaluate({'recommend_command': False})
    assert result['status'] == 'hardcoded' and result['recommended_profile'] == 'balanced'
    assert result['complete'] is True and result['invocations'] == []


def test_unobserved_setting_is_blocking():
    result = tr.evaluate({})
    assert result['complete'] is False and _gaps(result) == {'setting_unobserved'}
    assert tr.evaluate('x')['complete'] is False
    assert _gaps(tr.evaluate({'recommend_command': 'yes'})) == {'input_invalid'}


def test_recommend_conf_is_processed_before_recommend_d():
    result = tr.evaluate(_capture(conf='[custom-profile]\n'))
    assert result['recommended_profile'] == 'custom-profile'
    assert result['invocations'] == []


def test_etc_entry_replaces_lib_entry_with_same_name_and_order_is_sorted():
    result = tr.evaluate(_capture(etc={'50-tuned.conf': '[etc-wins]\nvirt=nomatch\n', '10-early.conf': '[early]\nsystem=.*enterprise.*\n'}))
    assert [s['path'] for s in result['sources']] == [f'{ETC}/10-early.conf']
    assert result['recommended_profile'] == 'early'
    result = tr.evaluate(_capture(etc={'50-tuned.conf': '[etc-wins]\nvirt=nomatch\n'}))
    assert [s['path'] for s in result['sources']] == [f'{ETC}/50-tuned.conf']
    assert result['recommended_profile'] == 'balanced'


def test_section_suffix_is_removed_and_default_options_apply():
    text = '[DEFAULT]\nsystem=.*enterprise.*\n[hpc,1]\nvirt=xen\n[hpc-compute,2]\n'
    result = tr.evaluate(_capture(lib={'60-x.conf': text}))
    assert result['recommended_profile'] == 'hpc-compute'
    assert [c['option'] for c in result['candidates'][0]['conditions']] == ['virt', 'system']


def test_unparseable_or_non_regular_files_are_skipped():
    lib = {'10-bad.conf': 'no section header\n', '20-ok.conf': '[ok]\n'}
    capture = _capture(lib=lib)
    result = tr.evaluate(capture)
    assert result['recommended_profile'] == 'ok'
    assert result['sources'][0] == {'path': f'{LIB}/10-bad.conf', 'parsed': False}
    capture['files'][f'{LIB}/20-ok.conf'] = {'type': 'other'}
    assert tr.evaluate(capture)['recommended_profile'] == 'balanced'


def test_path_condition_requires_existence_and_skips_regex_when_absent():
    text = '[by-path]\n/etc/role=^db$\n'
    facts = dict(FACTS, paths={'/etc/role': {'type': 'file', 'text': 'db'}})
    assert tr.evaluate(_capture(lib={'x.conf': text}, facts=facts))['recommended_profile'] == 'by-path'
    facts['paths'] = {'/etc/role': {'type': 'absent'}}
    assert tr.evaluate(_capture(lib={'x.conf': text}, facts=facts))['recommended_profile'] == 'balanced'
    # an invalid regex is never compiled when the path is absent
    bad = '[by-path]\n/etc/role=(\n'
    assert tr.evaluate(_capture(lib={'x.conf': bad}, facts=facts))['status'] == 'recommended'
    # a directory exists but reads as empty text
    facts['paths'] = {'/etc/role': {'type': 'other'}}
    assert tr.evaluate(_capture(lib={'x.conf': '[d]\n/etc/role=\n'}, facts=facts))['recommended_profile'] == 'd'


def test_invalid_regex_reached_for_certain_is_a_recommender_error():
    result = tr.evaluate(_capture(lib={'x.conf': '[bad]\nsystem=(\n[later]\n'}))
    assert result['status'] == 'recommender_error' and result['complete'] is False
    assert 'recommender_error' in _gaps(result)
    assert result['recommended_profile'] is None


def test_process_condition_is_host_dependent_and_lists_possible_profiles():
    text = '[sap]\nprocess=sapstart\n[virtual-guest]\nvirt=.+\n[server]\n'
    result = tr.evaluate(_capture(lib={'x.conf': text}))
    assert result['status'] == 'conditional' and result['complete'] is False
    assert result['recommended_profile'] is None
    assert result['possible_profiles'] == ['sap', 'server']
    assert 'condition_host_dependent' in _gaps(result)
    # virt-what only runs when the process condition does not match
    assert _argv(result) == [(('virt-what',), True)]


def test_invalid_regex_after_undecided_section_is_conditional_error():
    text = '[sap]\nprocess=sapstart\n[bad]\nvirt=(\n'
    result = tr.evaluate(_capture(lib={'x.conf': text}))
    assert result['status'] == 'conditional'
    assert 'recommender_error_conditional' in _gaps(result)


def test_unobserved_fact_is_blocking_and_does_not_guess():
    facts = dict(FACTS)
    del facts['virt_what']
    result = tr.evaluate(_capture(facts=facts))
    assert result['status'] == 'conditional'
    assert 'condition_unobserved' in _gaps(result)
    # atomic-* mismatch on `system`; the rest depend on the missing virt-what output
    assert result['possible_profiles'] == ['throughput-performance', 'virtual-guest', 'balanced']


def test_chassis_and_syspurpose_match_case_insensitively_and_dmidecode_is_conditional():
    text = '[laptop]\nchassis_type=laptop|notebook\n[db]\nsyspurpose_role=red hat enterprise linux server\n'
    facts = dict(FACTS, chassis_type='Notebook')
    result = tr.evaluate(_capture(lib={'x.conf': text}, facts=facts))
    assert result['recommended_profile'] == 'laptop'
    assert _argv(result) == [(('dmidecode', '-s', 'chassis-type'), True)]
    facts = dict(FACTS, syspurpose_role='Red Hat Enterprise Linux Server')
    assert tr.evaluate(_capture(lib={'x.conf': text}, facts=facts))['recommended_profile'] == 'db'


def test_unknown_options_are_ignored_and_empty_value_means_empty_text():
    result = tr.evaluate(_capture(lib={'x.conf': '[p]\nVirt=nomatch\nfoo=bar\nvirt=\n'}))
    assert result['recommended_profile'] == 'p'


def test_missing_listing_file_and_unreadable_entries_are_blocking():
    capture = _capture()
    capture['listings'].pop(LIB)
    assert _gaps(tr.evaluate(capture)) == {'listing_unobserved'}
    capture = _capture()
    capture['files'].pop(f'{LIB}/50-tuned.conf')
    assert _gaps(tr.evaluate(capture)) == {'path_unobserved'}
    capture = _capture()
    capture['recommend_conf'] = {'type': 'unreadable'}
    assert _gaps(tr.evaluate(capture)) == {'file_unreadable'}
    capture = _capture()
    capture['listings'][LIB] = ['../escape']
    assert _gaps(tr.evaluate(capture)) == {'input_invalid'}


def test_over_limit_input_is_blocking():
    capture = _capture(lib={'x.conf': '[a]\n' + '#' * (tr.MAX_TEXT + 1)})
    assert _gaps(tr.evaluate(capture)) == {'input_over_limit'}
    capture = _capture()
    capture['listings'][LIB] = [f'f{i}' for i in range(tr.MAX_LISTING + 1)]
    assert 'input_over_limit' in _gaps(tr.evaluate(capture))
