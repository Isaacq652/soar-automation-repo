from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Any, Iterable, List, Optional
import re

from soar_pipeline.alerts.json_alert import Alert, normalize_severity

KV_RE = re.compile(r'(\w+)=(("[^"]*")|\S+)')

@dataclass(frozen=True)
class FortinetEvent:
    raw: str
    kv: Dict[str, str]

def parse_kv_line(line: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for m in KV_RE.finditer(line):
        k = m.group(1)
        v = m.group(2)
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        kv[k] = v
    return kv

def parse_fortinet_log(lines: Iterable[str]) -> List[FortinetEvent]:
    events: List[FortinetEvent] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        kv = parse_kv_line(line)
        if kv:
            events.append(FortinetEvent(raw=line, kv=kv))
    return events

def fortinet_events_to_alerts(events: List[FortinetEvent], default_severity: str = "medium") -> List[Alert]:
    alerts: List[Alert] = []
    for e in events:
        # Heuristics for demo: use 'level' or 'severity' if present
        sev = normalize_severity(e.kv.get("severity") or e.kv.get("level") or default_severity)
        subtype = e.kv.get("subtype") or "event"
        action = e.kv.get("action") or "unknown"
        srcip = e.kv.get("srcip") or e.kv.get("src") or None
        dstip = e.kv.get("dstip") or e.kv.get("dst") or None
        dstport = e.kv.get("dstport") or None

        title = f"Fortinet {subtype}: action={action}"
        desc_parts = []
        if e.kv.get("msg"):
            desc_parts.append(e.kv["msg"])
        if srcip and dstip:
            desc_parts.append(f"{srcip} -> {dstip}")
        if dstport:
            desc_parts.append(f"dstport={dstport}")
        description = "; ".join(desc_parts) or "Fortinet log event parsed."

        alerts.append(Alert(
            source="fortinet",
            category="firewall_log",
            severity=sev,
            title=title,
            description=description[:500],
            asset={"device": e.kv.get("devname"), "srcip": srcip, "dstip": dstip},
            ioc={"srcip": srcip, "dstip": dstip, "dstport": dstport, "action": action},
            evidence={"raw": e.raw, "type": e.kv.get("type"), "subtype": subtype},
            recommended_actions=[
                "Correlate with SIEM rules (brute force, port scan, malware).",
                "If malicious, block IOC and open incident case.",
                "Preserve logs for forensic timeline.",
            ],
        ))
    return alerts
