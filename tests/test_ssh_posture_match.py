"""SSH posture checks values that sshd Match blocks override (#2480, part of #335)."""
import time
from pathlib import Path
import pytest
from app import posture, posture_evidence, worker
from app.db import Host, Session
from target import bridge

GOOD={"permitrootlogin":"prohibit-password","passwordauthentication":"no","permitemptypasswords":"no","pubkeyauthentication":"yes","x11forwarding":"no","maxauthtries":"3"}
NOW=1_800_000_000


@pytest.fixture
def config(tmp_path,monkeypatch):
    root=tmp_path/"ssh"
    root.mkdir()
    monkeypatch.setattr(bridge,"SSHD_CONFIG",str(root/"sshd_config"))
    monkeypatch.setattr(bridge,"SSHD_CONFIG_DIR",str(root))
    def write(name,text):
        path=root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(text)
        return path
    return write


def test_collector_reports_only_checked_keywords_inside_match_blocks(config):
    config("sshd_config","PasswordAuthentication no\nBanner /etc/secret-banner\nMatch User deploy\n  PasswordAuthentication yes\n  ForceCommand /srv/private\n  X11Forwarding=no # trailing comment\n")
    result=bridge.ssh_match_overrides()
    assert result=={"complete":True,"blocks":1,"overrides":{"passwordauthentication":["yes"],"x11forwarding":["no"]}}
    assert "secret" not in str(result) and "private" not in str(result) and "deploy" not in str(result)


def test_global_settings_and_absent_match_blocks_report_no_overrides(config):
    config("sshd_config","# PasswordAuthentication yes\nPasswordAuthentication yes\nPermitRootLogin no\n")
    assert bridge.ssh_match_overrides()=={"complete":True,"blocks":0,"overrides":{}}


def test_includes_follow_sshd_order_and_match_scope(config):
    # A Match inside an included file ends with that file; an Include inside a Match inherits it.
    config("sshd_config","Include sshd_config.d/*.conf\nPasswordAuthentication no\nMatch Address 192.0.2.0/24\n  Include /MATCHDIR/inner.conf\n")
    config("sshd_config.d/20-late.conf","PermitRootLogin yes\n")
    config("sshd_config.d/10-early.conf","Match Group admins\n  MaxAuthTries 10\n")
    inner=config("inner/inner.conf","PermitRootLogin yes\n")
    main=Path(bridge.SSHD_CONFIG)
    # Use SSH path syntax even when the fixture lives on a Windows drive.
    pattern = inner.relative_to(main.parent) if inner.drive else inner
    main.write_text(main.read_text().replace("/MATCHDIR/inner.conf", f'"{pattern.as_posix()}"'))
    result=bridge.ssh_match_overrides()
    assert result["complete"] is True and result["blocks"]==2
    assert result["overrides"]=={"maxauthtries":["10"],"permitrootlogin":["yes"]}


def test_top_level_settings_after_an_included_match_stay_global(config):
    config("sshd_config","Include extra.conf\nPermitRootLogin yes\n")
    config("extra.conf","Match User build\n  X11Forwarding no\n")
    assert bridge.ssh_match_overrides()["overrides"]=={"x11forwarding":["no"]}


@pytest.mark.parametrize("setup",[
    lambda config:None,
    lambda config:config("sshd_config","Match User a\n  PasswordAuthentication \"yes please\"\n"),
    lambda config:config("sshd_config","Match User a\n  PasswordAuthentication 'unterminated\n"),
    lambda config:config("sshd_config","Include\n"),
    lambda config:config("sshd_config","Match User a\n  :odd line\n"),
    lambda config:config("sshd_config","x"*(bridge.SSHD_MATCH_FILE_LIMIT+1)),
    lambda config:(config("sshd_config","Include sshd_config\n")),
])
def test_unreadable_or_unparsable_configuration_is_incomplete(config,setup):
    setup(config)
    assert bridge.ssh_match_overrides()["complete"] is False


def test_file_and_value_limits_are_incomplete(config,monkeypatch):
    monkeypatch.setattr(bridge,"SSHD_MATCH_MAX_FILES",2)
    config("sshd_config","Include a.conf b.conf\n")
    config("a.conf","");config("b.conf","")
    assert bridge.ssh_match_overrides()["complete"] is False
    monkeypatch.setattr(bridge,"SSHD_MATCH_MAX_FILES",64)
    config("sshd_config","Match all\n"+"".join(f"MaxAuthTries {n}\n" for n in range(1,bridge.SSHD_MATCH_MAX_VALUES+2)))
    result=bridge.ssh_match_overrides()
    assert result["complete"] is False and len(result["overrides"]["maxauthtries"])==bridge.SSHD_MATCH_MAX_VALUES


def test_non_default_sshd_location_is_incomplete(config):
    config("sshd_config","")
    assert bridge.ssh_match_overrides("/usr/local/sbin/sshd")["complete"] is False


def test_bridge_action_attaches_match_report(config,monkeypatch):
    config("sshd_config","Match User deploy\n  PasswordAuthentication yes\n")
    monkeypatch.setattr(bridge,"bounded",lambda args,**kw:("\n".join(k+" "+v for k,v in GOOD.items()),"",0))
    monkeypatch.setattr(Path,"is_file",lambda p:p.as_posix()=="/usr/sbin/sshd")
    result=bridge.handle({"action":"ssh-posture"})
    assert result["settings"]==GOOD and result["match"]["overrides"]=={"passwordauthentication":["yes"]}


def evidence(match=None,**settings):
    value={"collected_at":NOW-60,"source":"sshd -T","settings":{**GOOD,**settings}}
    if match is not None:value["match"]=match
    return value


def states(report):return {row["setting"]:row["state"] for row in report["results"]}


def test_failing_match_override_fails_a_passing_global_rule():
    report=posture.evaluate_ssh(evidence({"complete":True,"blocks":1,"overrides":{"passwordauthentication":["yes"]}}),NOW)
    row=next(r for r in report["results"] if r["setting"]=="passwordauthentication")
    assert row["state"]=="fail" and row["measured"]=="no (global); yes in a Match block" and row["remediation"]
    assert report["state"]=="fail" and report["counts"]["fail"]==1


def test_incomplete_match_coverage_withholds_passes_but_keeps_failures():
    report=posture.evaluate_ssh(evidence({"complete":False,"blocks":None,"overrides":{}},x11forwarding="yes"),NOW)
    assert states(report)["x11forwarding"]=="fail"
    assert {s for k,s in states(report).items() if k!="x11forwarding"}=={"unknown"}
    assert report["state"]=="fail"
    report=posture.evaluate_ssh(evidence({"complete":False,"blocks":2,"overrides":{"maxauthtries":["2"]}}),NOW)
    assert report["state"]=="unknown" and report["counts"]["pass"]==0


def test_complete_matching_overrides_and_legacy_evidence_pass():
    report=posture.evaluate_ssh(evidence({"complete":True,"blocks":2,"overrides":{"maxauthtries":["2"],"permitrootlogin":["no"]}}),NOW)
    assert report["state"]=="pass"
    assert next(r for r in report["results"] if r["setting"]=="maxauthtries")["measured"]=="3 (global); 2 in a Match block"
    legacy=posture.evaluate_ssh(evidence(),NOW)
    assert legacy["state"]=="pass" and all(r["measured"]==GOOD[r["setting"]] for r in legacy["results"])


@pytest.mark.parametrize("raw",[
    None,"x",[],{"complete":True,"blocks":0},{"complete":"yes","blocks":0,"overrides":{}},
    {"complete":True,"blocks":-1,"overrides":{}},{"complete":True,"blocks":True,"overrides":{}},
    {"complete":True,"blocks":posture_evidence.MATCH_MAX_BLOCKS+1,"overrides":{}},
    {"complete":True,"blocks":1,"overrides":{"banner":["x"]}},{"complete":True,"blocks":1,"overrides":{"x11forwarding":[]}},
    {"complete":True,"blocks":1,"overrides":{"x11forwarding":"no"}},{"complete":True,"blocks":1,"overrides":{"x11forwarding":["no","no"]}},
    {"complete":True,"blocks":1,"overrides":{"x11forwarding":["No"]}},{"complete":True,"blocks":1,"overrides":{"x11forwarding":["n o"]}},
    {"complete":True,"blocks":0,"overrides":{"x11forwarding":["no"]}},{"complete":True,"blocks":1,"overrides":{},"extra":1},
    {"complete":True,"blocks":1,"overrides":{"passwordauthentication":[[]]}},
    {"complete":True,"blocks":1,"overrides":{"passwordauthentication":[{}]}},
    {"complete":True,"blocks":1,"overrides":{"passwordauthentication":["no",["no"]]}},
    {"complete":True,"blocks":1,"overrides":{"passwordauthentication":[{"no":1},"no"]}},
])
def test_malformed_match_reports_are_incomplete_without_touching_global_settings(raw):
    value=posture_evidence.normalize({"version":1,"collected_at":NOW-60,"settings":GOOD,"match":raw})
    assert value["settings"]==GOOD and "error" not in value
    assert value["match"]["complete"] is False and value["match"]["overrides"]=={}
    assert posture.evaluate_ssh(value,NOW)["state"]=="unknown"


@pytest.mark.parametrize("items",[[[]],[{}],[["no"]],["no",{}]])
def test_unhashable_match_values_keep_global_evidence_and_failures(items):
    # #2480 review: a nested list/dict raised TypeError in the duplicate check before item validation.
    raw={"complete":True,"blocks":1,"overrides":{"passwordauthentication":items}}
    assert posture_evidence.normalize_match(raw)=={"complete":False,"blocks":1,"overrides":{}}
    value=posture_evidence.normalize({"version":1,"collected_at":NOW-60,"settings":GOOD,"match":raw})
    assert value["settings"]==GOOD and value["match"]["complete"] is False
    assert states(posture.evaluate_ssh(value,NOW))["passwordauthentication"]=="unknown"
    failing=posture_evidence.normalize({"version":1,"collected_at":NOW-60,"settings":dict(GOOD,passwordauthentication="yes"),"match":raw})
    assert states(posture.evaluate_ssh(failing,NOW))["passwordauthentication"]=="fail"


def test_unexpected_override_words_are_kept_and_fail():
    value=posture_evidence.normalize({"version":1,"collected_at":NOW-60,"settings":GOOD,"match":{"complete":True,"blocks":1,"overrides":{"permitrootlogin":["maybe"]}}})
    assert value["match"]["overrides"]=={"permitrootlogin":["maybe"]}
    assert states(posture.evaluate_ssh(value,NOW))["permitrootlogin"]=="fail"


def test_projection_reports_match_coverage(admin):
    now=int(time.time())+0.125
    def save(match):
        inv={"status":"","files":{},"keys":{},"collected":now,"ssh_posture":{"version":1,"collected_at":now,"settings":GOOD,**({"match":match} if match is not None else {})}}
        with Session() as s:
            worker.save_inventory(s,s.get(Host,"match-host"),inv);s.commit()
        return admin.get("/api/hosts/match-host/posture").json()
    with Session() as s:
        s.add(Host(id="match-host",name="Host",address="192.0.2.1",fingerprint="test"));s.commit()
    legacy=save(None)
    assert legacy["state"]=="pass" and legacy["match_blocks"] is None and "not evaluated" in legacy["coverage"]
    failing=save({"complete":True,"blocks":1,"overrides":{"passwordauthentication":["yes"]}})
    assert failing["state"]=="fail" and failing["match_blocks"]==1 and "1 Match block" in failing["coverage"]
    withheld=save({"complete":False,"blocks":3,"overrides":{}})
    assert withheld["state"]=="unknown" and "withheld" in withheld["coverage"]
    clean=save({"complete":True,"blocks":0,"overrides":{}})
    assert clean["state"]=="pass" and clean["match_blocks"]==0
