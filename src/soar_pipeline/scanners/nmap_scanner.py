from __future__ import annotations
from dataclasses import dataclass
from typing import List, Optional, Dict, Any
import xml.etree.ElementTree as ET

from soar_pipeline.alerts.json_alert import Alert, normalize_severity
from soar_pipeline.utils.subprocess_runner import run_cmd

@dataclass(frozen=True)
class NmapPort:
    port: int
    proto: str
    state: str
    service: Optional[str] = None

@dataclass(frozen=True)
class NmapHost:
    address: str
    status: str
    ports: List[NmapPort]

def parse_nmap_xml(xml_text: str) -> List[NmapHost]:
    """Parse Nmap XML output (-oX) and return hosts with ports."""
    root = ET.fromstring(xml_text)
    hosts: List[NmapHost] = []
    for h in root.findall("host"):
        status = h.find("status").attrib.get("state", "unknown") if h.find("status") is not None else "unknown"
        addr_el = h.find("address")
        address = addr_el.attrib.get("addr") if addr_el is not None else "unknown"
        ports: List[NmapPort] = []
        ports_el = h.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                proto = p.attrib.get("protocol", "tcp")
                portid = int(p.attrib.get("portid", "0"))
                state_el = p.find("state")
                state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                service_el = p.find("service")
                svc = service_el.attrib.get("name") if service_el is not None else None
                ports.append(NmapPort(port=portid, proto=proto, state=state, service=svc))
        hosts.append(NmapHost(address=address, status=status, ports=ports))
    return hosts

def hosts_to_alerts(hosts: List[NmapHost], severity: str = "medium") -> List[Alert]:
    sev = normalize_severity(severity)
    alerts: List[Alert] = []
    for host in hosts:
        # Generate one alert per open port for better SIEM correlation
        for p in host.ports:
            if p.state != "open":
                continue
            title = f"Nmap detected open port {p.port}/{p.proto} on {host.address}"
            desc = f"Service: {p.service or 'unknown'}; Host status: {host.status}"
            alerts.append(Alert(
                source="nmap",
                category="network_scan",
                severity=sev,
                title=title,
                description=desc,
                asset={"ip": host.address},
                ioc={"port": p.port, "protocol": p.proto, "service": p.service},
                evidence={"scanner": "nmap", "host_status": host.status},
                recommended_actions=[
                    "Confirm if the service is authorized for this asset.",
                    "If unauthorized, disable the service or block the port at firewall.",
                    "Review exposure (internet-facing?) and apply hardening.",
                ],
            ))
    return alerts

def run_nmap(targets: str, ports: str = "1-1024", timing: str = "T3") -> str:
    """Run nmap and return XML output as text."""
    cmd = ["nmap", f"-{timing}", "-sV", "-p", ports, "-oX", "-", targets]
    res = run_cmd(cmd, timeout_s=600)
    if res.returncode != 0:
        raise RuntimeError(f"nmap failed: {res.stderr.strip()}")
    return res.stdout
