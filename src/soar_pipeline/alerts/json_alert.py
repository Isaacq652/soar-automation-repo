from __future__ import annotations

from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional
import uuid

from soar_pipeline.utils.time import utc_now_iso


_ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


def normalize_severity(sev: str) -> str:
    s = (sev or "").strip().lower()
    if s in _ALLOWED_SEVERITIES:
        return s
    # fallbacks
    if s in {"info", "informational"}:
        return "low"
    if s in {"warn", "warning"}:
        return "medium"
    if s in {"sev1", "p1"}:
        return "critical"
    if s in {"sev2", "p2"}:
        return "high"
    return "medium"


def _map_category_to_event_type(category: str) -> str:
    """
    Map internal categories to Wazuh-friendly event types.
    Keep these stable so rules can match reliably.
    """
    c = (category or "").strip().lower()
    mapping = {
        "network_scan": "network_exposure",
        "network_exposure": "network_exposure",
        "vulnerability_scan": "vuln_scan",
        "vuln_scan": "vuln_scan",
        "firewall_log": "firewall_event",
        "firewall_event": "firewall_event",
        "allowlist": "policy_violation",
        "policy_violation": "policy_violation",
    }
    return mapping.get(c, c or "event")


@dataclass
class Alert:
    """
    Generic alert model. It can be serialized as:
    - pretty JSON (for reporting / artifacts)
    - Wazuh-compatible JSON (for ingestion / rules)
    """
    source: str                  # e.g., "nmap", "openvas", "fortinet"
    category: str                # e.g., "vulnerability_scan", "network_scan", "firewall_log"
    severity: str                # low|medium|high|critical
    title: str
    description: str

    # optional extras
    rule_id: str = ""            # stable internal rule identifier (optional)
    asset: Dict[str, Any] = field(default_factory=dict)     # host/ip/user
    ioc: Dict[str, Any] = field(default_factory=dict)       # hash/ip/domain/port
    evidence: Dict[str, Any] = field(default_factory=dict)  # raw excerpt, ids
    recommended_actions: List[str] = field(default_factory=list)

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = normalize_severity(d.get("severity", "medium"))
        return d

    def to_wazuh_event(self, integration: str = "soar_pipeline") -> Dict[str, Any]:
        """
        Produce a single-line JSON object intended to be ingested by Wazuh
        using the built-in JSON decoder (<decoded_as>json</decoded_as>).

        Design goals:
        - stable field names for rules: integration/module/event_type/severity
        - include common network fields: srcip/dstip/srcport/dstport/protocol
        - preserve evidence for triage
        """
        module = (self.source or "unknown").strip().lower()
        event_type = _map_category_to_event_type(self.category)
        severity = normalize_severity(self.severity)

        asset = dict(self.asset or {})
        ioc = dict(self.ioc or {})
        evidence = dict(self.evidence or {})

        # Infer common networking fields
        srcip = ioc.get("srcip") or evidence.get("srcip") or asset.get("srcip")
        dstip = ioc.get("dstip") or evidence.get("dstip") or asset.get("dstip") or asset.get("ip")
        srcport = ioc.get("srcport") or evidence.get("srcport")
        dstport = ioc.get("dstport") or evidence.get("dstport") or ioc.get("port")
        protocol = ioc.get("protocol") or evidence.get("protocol") or ioc.get("proto")
        service_name = ioc.get("service") or evidence.get("service")

        # If not provided, create a stable-ish rule_id for grouping
        rid = self.rule_id.strip() if self.rule_id else f"SP-{module.upper()}-000"

        event: Dict[str, Any] = {
            "timestamp": self.timestamp,
            "integration": integration,
            "module": module,
            "event_type": event_type,
            "severity": severity,
            "event_id": self.event_id,
            "rule_id": rid,
            "description": self.description or self.title,
            "asset": asset,
            "ioc": ioc,
            "evidence": evidence,
        }

        # Add flat fields when available (helps rules & dashboards)
        if srcip:
            event["srcip"] = srcip
        if dstip:
            event["dstip"] = dstip
        if srcport is not None:
            event["srcport"] = srcport
        if dstport is not None:
            event["dstport"] = dstport
        if protocol:
            event["protocol"] = protocol
        if service_name:
            event["service"] = {"name": service_name}

        # Optional action field used by firewall logs
        action = ioc.get("action") or evidence.get("action") or asset.get("action")
        if action:
            event["action"] = action

        # Carry recommended actions for SOAR / playbooks
        if self.recommended_actions:
            event["recommended_actions"] = list(self.recommended_actions)

        return event


def alerts_to_wazuh_events(alerts: List[Alert], integration: str = "soar_pipeline") -> List[Dict[str, Any]]:
    return [a.to_wazuh_event(integration=integration) for a in alerts]
