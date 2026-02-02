import json
from soar_pipeline.alerts.json_alert import Alert, alerts_to_wazuh_events


def test_wazuh_event_min_fields():
    a = Alert(
        source="nmap",
        category="network_scan",
        severity="high",
        title="Open port",
        description="Nmap detected open port",
        asset={"hostname": "srv-01", "ip": "10.0.0.10"},
        ioc={"port": 22, "protocol": "tcp", "service": "ssh"},
        evidence={"scanner_cmd": "nmap ..."},
    )
    ev = a.to_wazuh_event()
    assert ev["integration"] == "soar_pipeline"
    assert ev["module"] == "nmap"
    assert ev["event_type"] == "network_exposure"
    assert ev["severity"] == "high"
    assert "timestamp" in ev
    assert "event_id" in ev
    assert ev["dstip"] == "10.0.0.10"
    assert ev["dstport"] == 22
    assert ev["protocol"] == "tcp"
    assert ev["service"]["name"] == "ssh"


def test_alerts_to_wazuh_events_list():
    a1 = Alert(source="fortinet", category="firewall_log", severity="critical", title="deny", description="blocked",
               ioc={"srcip":"1.1.1.1","dstip":"2.2.2.2","dstport":3389,"protocol":"tcp","action":"deny"},
               asset={"hostname":"fw-01"})
    events = alerts_to_wazuh_events([a1])
    assert isinstance(events, list)
    assert events[0]["module"] == "fortinet"
    assert events[0]["action"] == "deny"
