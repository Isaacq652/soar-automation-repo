from __future__ import annotations
from dataclasses import dataclass
from typing import List, Optional, Dict, Any
import xml.etree.ElementTree as ET

from soar_pipeline.alerts.json_alert import Alert, normalize_severity

@dataclass(frozen=True)
class OpenVasFinding:
    host: str
    name: str
    severity: float
    nvt_oid: Optional[str] = None
    description: Optional[str] = None

def parse_openvas_report_xml(xml_text: str) -> List[OpenVasFinding]:
    """Parse a simplified OpenVAS/GVM XML report.

    This parser is tolerant: it extracts common fields if present.
    In a real environment, you would adapt it to your report schema.
    """
    root = ET.fromstring(xml_text)
    findings: List[OpenVasFinding] = []
    # Common pattern: //result elements
    for r in root.findall(".//result"):
        host = (r.findtext("host") or "unknown").strip()
        name = (r.findtext("name") or r.findtext("nvt/name") or "finding").strip()
        sev_txt = (r.findtext("severity") or "0").strip()
        try:
            sev = float(sev_txt)
        except ValueError:
            sev = 0.0
        nvt_oid = (r.findtext("nvt/oid") or r.findtext("oid") or None)
        desc = (r.findtext("description") or r.findtext("nvt/tags") or None)
        findings.append(OpenVasFinding(host=host, name=name, severity=sev, nvt_oid=nvt_oid, description=desc))
    return findings

def cvss_to_label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"

def findings_to_alerts(findings: List[OpenVasFinding]) -> List[Alert]:
    alerts: List[Alert] = []
    for f in findings:
        sev_label = cvss_to_label(f.severity)
        alerts.append(Alert(
            source="openvas",
            category="vulnerability_scan",
            severity=sev_label,
            title=f"OpenVAS finding on {f.host}: {f.name}",
            description=(f.description or "Vulnerability detected by OpenVAS/GVM.")[:500],
            asset={"ip_or_host": f.host},
            ioc={"nvt_oid": f.nvt_oid, "cvss": f.severity},
            evidence={"scanner": "openvas"},
            recommended_actions=[
                "Validate the finding (false positive check).",
                "Prioritize patching/mitigation based on CVSS and asset criticality.",
                "Apply compensating controls if patching is not feasible.",
            ],
        ))
    return alerts
