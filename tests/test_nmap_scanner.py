from soar_pipeline.scanners.nmap_scanner import parse_nmap_xml, hosts_to_alerts

def test_parse_nmap_xml_extracts_hosts_and_ports():
    xml = open("tests/data/nmap_sample.xml", encoding="utf-8").read()
    hosts = parse_nmap_xml(xml)
    assert len(hosts) == 1
    h = hosts[0]
    assert h.address == "192.168.1.10"
    assert any(p.port == 22 and p.state == "open" for p in h.ports)
    assert any(p.port == 443 and p.state == "open" for p in h.ports)

def test_hosts_to_alerts_only_open_ports():
    xml = open("tests/data/nmap_sample.xml", encoding="utf-8").read()
    hosts = parse_nmap_xml(xml)
    alerts = hosts_to_alerts(hosts, severity="high")
    # 22 and 443 open => 2 alerts
    assert len(alerts) == 2
    assert all(a.source == "nmap" for a in alerts)
    assert all(a.severity == "high" for a in alerts)
