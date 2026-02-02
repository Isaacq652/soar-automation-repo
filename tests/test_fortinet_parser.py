from soar_pipeline.parsers.fortinet_parser import parse_fortinet_log, fortinet_events_to_alerts

def test_parse_fortinet_log_kv():
    lines = open("tests/data/fortinet_sample.log", encoding="utf-8").read().splitlines()
    events = parse_fortinet_log(lines)
    assert len(events) == 2
    assert events[0].kv["devname"] == "FGT60F"
    assert events[1].kv["action"] == "blocked"
    assert events[1].kv["level"] == "critical"

def test_fortinet_events_to_alerts():
    lines = open("tests/data/fortinet_sample.log", encoding="utf-8").read().splitlines()
    events = parse_fortinet_log(lines)
    alerts = fortinet_events_to_alerts(events, default_severity="medium")
    assert len(alerts) == 2
    assert alerts[1].severity == "critical"
    assert alerts[1].ioc["action"] == "blocked"
