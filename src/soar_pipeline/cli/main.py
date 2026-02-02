from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, List

from soar_pipeline.scanners.nmap_scanner import run_nmap, parse_nmap_xml, hosts_to_alerts
from soar_pipeline.scanners.openvas_scanner import parse_openvas_report_xml, findings_to_alerts
from soar_pipeline.parsers.fortinet_parser import parse_fortinet_log, fortinet_events_to_alerts
from soar_pipeline.alerts.json_alert import alerts_to_wazuh_events, Alert


def write_pretty_json(path: str, payload: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )


def write_ndjson(path: str, events: List[dict]) -> None:
    """
    Wazuh ingestion friendly: one JSON object per line (NDJSON).
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in events]
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _export_alerts(alerts: List[Alert], out_path: str, output_format: str) -> None:
    if output_format == "wazuh":
        events = alerts_to_wazuh_events(alerts)
        write_ndjson(out_path, events)
    else:
        write_pretty_json(out_path, [a.to_dict() for a in alerts])


def cmd_scan_nmap(args: argparse.Namespace) -> int:
    xml_out = run_nmap(args.targets, ports=args.ports, timing=args.timing)
    hosts = parse_nmap_xml(xml_out)
    alerts = hosts_to_alerts(hosts, severity=args.severity)
    _export_alerts(alerts, args.out, args.output_format)
    return 0


def cmd_scan_openvas(args: argparse.Namespace) -> int:
    report_xml = Path(args.report_path).read_text(encoding="utf-8")
    findings = parse_openvas_report_xml(report_xml)
    alerts = findings_to_alerts(findings, severity=args.severity)
    _export_alerts(alerts, args.out, args.output_format)
    return 0


def cmd_parse_fortinet(args: argparse.Namespace) -> int:
    raw = Path(args.logfile).read_text(encoding="utf-8", errors="replace")
    events = parse_fortinet_log(raw)
    alerts = fortinet_events_to_alerts(events, default_severity=args.severity)
    _export_alerts(alerts, args.out, args.output_format)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soar-pipeline", description="SOAR pipeline scripts (sandbox)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--severity", default="medium", help="low|medium|high|critical")
        sp.add_argument("--out", required=True, help="Output file path")
        sp.add_argument(
            "--output-format",
            default="pretty",
            choices=["pretty", "wazuh"],
            help="pretty: human readable JSON list; wazuh: NDJSON 1-event-per-line for Wazuh ingestion",
        )

    p1 = sub.add_parser("scan-nmap", help="Run Nmap scan and output alerts")
    p1.add_argument("--targets", required=True, help="Targets, e.g. 10.0.0.0/24 or 10.0.0.1")
    p1.add_argument("--ports", default="1-1024", help="Port range, e.g. 1-1024")
    p1.add_argument("--timing", default="T3", help="Nmap timing template T0-T5")
    add_common(p1)
    p1.set_defaults(func=cmd_scan_nmap)

    p2 = sub.add_parser("scan-openvas", help="Parse OpenVAS report XML and output alerts")
    p2.add_argument("--report-path", required=True, help="Path to OpenVAS report XML")
    add_common(p2)
    p2.set_defaults(func=cmd_scan_openvas)

    p3 = sub.add_parser("parse-fortinet", help="Parse Fortinet logs and output alerts")
    p3.add_argument("--logfile", required=True, help="Path to Fortinet log file")
    add_common(p3)
    p3.set_defaults(func=cmd_parse_fortinet)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
