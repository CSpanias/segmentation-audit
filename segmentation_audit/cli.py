"""Command-line entry point."""

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich_argparse import RawDescriptionRichHelpFormatter

from segmentation_audit.plan import (
    AuditError,
    load_plan,
    validate_case,
    validate_case_id,
    validate_exclusions,
    validate_expected,
    validate_label,
    validate_ports,
    validate_rate,
    validate_source,
    validate_targets,
)
from segmentation_audit.report import write_report
from segmentation_audit.scan import commands, execute, verify_routes

console = Console()
DEFAULT_TCP_PORTS = "22,80,443,445,1433,3389,8080,8443"
DEFAULT_UDP_PORTS = "53,123,161"


def prompt(label):
    console.print(Text(label, style="bold cyan"))
    value = input("  > ").strip()
    console.print()
    return value


def section(title):
    console.print(Text(f"\n[{title}]\n", style="bold cyan"))


def ask_value(label, parse):
    while True:
        value = prompt(label)
        try:
            return parse(value)
        except AuditError as exc:
            Console(stderr=True).print(Text(f"[-] {exc}", style="red"))
            console.print()


def checked(value, validate, *args):
    validate(value, *args)
    return value


def parse_yes_no(value):
    if value.lower() not in {"y", "n"}:
        raise AuditError("Enter y or n.")
    return value.lower() == "y"


def parse_ports(value, default, protocol, ident):
    value = value or default
    try:
        ports = [] if value.lower() == "none" else [int(port.strip()) for port in value.split(",")]
    except ValueError as exc:
        raise AuditError(f"Enter comma-separated {protocol.upper()} port numbers, or 'none'.") from exc
    validate_ports(ports, ident, protocol)
    return ports


def parse_rate(value, ident):
    try:
        rate = int(value)
    except ValueError as exc:
        raise AuditError("Enter a whole number from 1 to 10000.") from exc
    validate_rate(rate, ident)
    return rate


def parser():
    root = argparse.ArgumentParser(
        prog="segmentation-audit",
        description="Guided, evidence-backed network segmentation testing.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    sub = root.add_subparsers(dest="command", required=True)
    init = sub.add_parser(
        "init", help="Create an assessment plan interactively.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    init.add_argument(
        "plan", nargs="?", default="plan.json", metavar="PLAN_FILE",
        help="Output plan file (default: plan.json)",
    )
    plan = sub.add_parser(
        "plan", help="Validate and display the assessment matrix.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    plan.add_argument(
        "plan", nargs="?", default="plan.json", metavar="PLAN_FILE",
        help="JSON assessment plan (default: plan.json)",
    )
    run = sub.add_parser(
        "run", help="Run one case from the current source segment.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    run.add_argument(
        "plan", nargs="?", default="plan.json", metavar="PLAN_FILE",
        help="JSON assessment plan (default: plan.json)",
    )
    run.add_argument("--case", required=True, help="Case ID to run")
    run.add_argument("--output", default="assessment", help="Evidence directory")
    run.add_argument("--yes", action="store_true", help="Confirm the displayed authorised scan")
    report = sub.add_parser(
        "report", help="Generate offline HTML, JSON and Markdown.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    report.add_argument(
        "plan", nargs="?", default="plan.json", metavar="PLAN_FILE",
        help="JSON assessment plan (default: plan.json)",
    )
    report.add_argument("--output", default="assessment", help="Evidence directory")
    report.add_argument("--csacyber", action="store_true", help=argparse.SUPPRESS)
    report.add_argument("--hostname", help=argparse.SUPPRESS)
    return root


def create_plan(path):
    if not sys.stdin.isatty():
        raise AuditError("Creating a plan requires an interactive terminal.")
    if Path(path).exists():
        raise AuditError(f"Plan already exists: {path}")
    section("Create Assessment Plan")
    console.print(Text("Enter only authorised targets and checks.", style="yellow"))
    console.print()
    try:
        engagement = ask_value(
            "Engagement name", lambda value: checked(value, validate_label, "name", "Engagement")
        )
        section("Networks")
        networks = {}
        while True:
            def parse_network_name(value):
                validate_label(value, "network name", "Network")
                if value.casefold() in networks:
                    raise AuditError(f"Network name already exists: {value}.")
                return value

            name = ask_value("Network name (e.g. site1-data)", parse_network_name)
            cidr = ask_value(
                f"IPv4 address or CIDR for {name}",
                lambda value: checked(value, validate_source, name),
            )
            networks[name.casefold()] = (name, cidr)
            if not ask_value("Add another network? (y/n)", parse_yes_no):
                break
        cases = []
        while True:
            section("New Directed Test")
            table = Table()
            table.add_column("Network", style="cyan")
            table.add_column("IPv4 address / CIDR")
            for name, cidr in networks.values():
                table.add_row(name, cidr)
            console.print(table)
            console.print()

            def select_network(value):
                selected = networks.get(value.casefold())
                if selected is None:
                    raise AuditError("Enter a network name from the list.")
                return selected

            source, source_network = ask_value("Source network name", select_network)

            def select_destination(value):
                selected = select_network(value)
                validate_targets(selected[1], selected[0])
                return selected

            destination, targets = ask_value("Destination network name", select_destination)
            base_id = re.sub(r"[^a-z0-9]+", "-", f"{source}-to-{destination}".lower()).strip("-")
            base_id = base_id or "case"
            case_id = base_id
            number = 2
            while any(previous["id"] == case_id for previous in cases):
                case_id = f"{base_id}-{number}"
                number += 1
            validate_case_id(case_id)
            console.print(Text(f"[*] Case ID: {case_id}", style="cyan"))
            console.print()
            console.print(Text(
                "Exclusions are target addresses not to scan; allowed sources are separate cases.",
                style="yellow",
            ))

            def parse_exclusions(value):
                exclusions = [item.strip() for item in value.split(",") if item.strip()]
                validate_exclusions(exclusions, targets, case_id)
                return exclusions

            exclusions = ask_value(
                "Destination addresses to exclude, comma-separated (optional)", parse_exclusions
            )
            expected = ask_value(
                "Expected access (isolated/allowed/unknown)",
                lambda value: checked(value.lower(), validate_expected, case_id),
            )
            while True:
                section("Checks")
                icmp = ask_value("Run ICMP echo discovery? (y/n)", parse_yes_no)
                tcp_ports = []
                if ask_value("Run TCP checks? (y/n)", parse_yes_no):
                    console.print(Text(f"Default TCP ports: {DEFAULT_TCP_PORTS}", style="yellow"))
                    tcp_ports = ask_value(
                        "TCP ports (Enter for defaults, 'none' to skip)",
                        lambda value: parse_ports(value, DEFAULT_TCP_PORTS, "tcp", case_id),
                    )
                udp_ports = []
                if ask_value("Run UDP checks? (y/n)", parse_yes_no):
                    console.print(Text(f"Suggested UDP ports: {DEFAULT_UDP_PORTS}", style="yellow"))
                    console.print(Text(
                        "UDP scans require privileges, can be slow and often produce inconclusive results."
                    ))
                    udp_ports = ask_value(
                        "UDP ports (Enter for defaults, 'none' to skip)",
                        lambda value: parse_ports(value, DEFAULT_UDP_PORTS, "udp", case_id),
                    )
                if icmp or tcp_ports or udp_ports:
                    break
                Console(stderr=True).print(
                    Text("[-] Select at least one check; configure checks again.", style="red")
                )
            console.print(Text("Confirm all selected ports and protocols are authorised.", style="yellow"))
            console.print()
            rate = ask_value(
                "Approved Nmap maximum rate (packets/s; e.g. 20)",
                lambda value: parse_rate(value, case_id),
            )
            case = {
                "id": case_id, "source": source, "source_network": source_network,
                "destination": destination, "targets": targets, "exclude": exclusions,
                "expected": expected, "icmp": icmp, "tcp_ports": tcp_ports,
                "udp_ports": udp_ports, "max_rate": rate,
                "notes": prompt("Notes or policy context (optional)"),
            }
            validate_case(case)
            cases.append(case)
            if not ask_value("Add another directed test? (y/n)", parse_yes_no):
                break
    except EOFError as exc:
        raise AuditError("Plan creation interrupted; no plan was saved.") from exc
    with Path(path).open("x", encoding="utf-8") as file:
        json.dump({"engagement": engagement, "cases": cases}, file, indent=2, ensure_ascii=False)
        file.write("\n")
    console.print(Text(f"[+] Plan saved: {path}", style="green"))


def show_plan(plan):
    console.print(Text("\n[Assessment Matrix]\n", style="bold cyan"))
    table = Table()
    for name in ("Case", "Source", "Destination", "Expected", "Checks"):
        table.add_column(name, style="cyan" if name == "Case" else None, overflow="fold")
    for case in plan["cases"]:
        checks = []
        if case["icmp"]:
            checks.append("ICMP")
        if case["tcp_ports"]:
            checks.append("TCP " + ",".join(map(str, case["tcp_ports"])))
        if case.get("udp_ports"):
            checks.append("UDP " + ",".join(map(str, case["udp_ports"])))
        table.add_row(
            case["id"], f"{case['source']}\n{case['source_network']}",
            f"{case['destination']}\n{case['targets']}", case["expected"], "; ".join(checks),
        )
    console.print(table)
    console.print(Text(f"Engagement: {plan['engagement']}"))


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "init":
            create_plan(args.plan)
            return 0
        plan = load_plan(args.plan)
        if args.command == "plan":
            show_plan(plan)
        elif args.command == "report":
            if args.hostname and not args.csacyber:
                raise AuditError("--hostname requires --csacyber.")
            hostname = args.hostname
            if args.csacyber and hostname is None:
                if not sys.stdin.isatty():
                    raise AuditError("Provide --hostname for the SureFormat export.")
                try:
                    hostname = prompt("Hostname for SureFormat export")
                except EOFError as exc:
                    raise AuditError("A hostname is required for the SureFormat export.") from exc
            if args.csacyber and not hostname.strip():
                raise AuditError("A non-empty hostname is required for the SureFormat export.")
            report = write_report(plan, args.output, hostname.strip() if hostname else None)
            console.print(Text(f"[+] Report generated: {args.output}/report.html", style="green"))
            console.print(Text(f"    Cases: {len(report['cases'])}; JSON and Markdown also saved."))
            if args.csacyber:
                console.print(Text(f"    SureFormat XML: {args.output}/report.xml"))
            elif (Path(args.output) / "report.xml").exists():
                console.print(Text(
                    "[!] Existing report.xml was not updated and may be stale.", style="yellow"
                ))
        else:
            case = next((item for item in plan["cases"] if item["id"] == args.case), None)
            if case is None:
                raise AuditError(f"Unknown case ID: {args.case}")
            console.print(Text("[*] Checking the route to every non-excluded target...", style="cyan"))
            source, interface = verify_routes(case)
            planned = commands(case, source, interface)
            show_plan({"engagement": plan["engagement"], "cases": [case]})
            console.print(Text(f"\nSource IP: {source}; interface: {interface}"))
            console.print(Text(f"Exclusions: {', '.join(case['exclude']) or 'none'}"))
            console.print(Text(f"Notes: {case.get('notes', '') or 'none'}"))
            console.print(Text("Commands (run in the evidence directory):", style="bold"))
            for _, command in planned:
                console.print(Text("  " + shlex.join(command)))
            console.print(Text(
                "Only proceed if these targets, protocols, ports and rate are authorised.",
                style="yellow",
            ))
            if not args.yes:
                if not sys.stdin.isatty():
                    raise AuditError("Confirmation requires a terminal, or explicitly pass --yes.")
                try:
                    answer = prompt("Type SCAN to continue")
                except EOFError as exc:
                    raise AuditError("Scan confirmation was not provided.") from exc
                if answer != "SCAN":
                    raise AuditError("Scan cancelled; no checks were run.")
            console.print(Text("[*] Running checks. Nmap output is saved as evidence.", style="cyan"))
            directory, result = execute(case, plan["engagement"], args.output, source, interface, planned)
            console.print(Text(f"[+] Run complete: {directory}", style="green"))
            console.print(Text(f"    Checks completed: {len(result['checks'])}"))
            console.print(Text("    Generate an updated report with the report command."))
        return 0
    except (AuditError, OSError) as exc:
        Console(stderr=True).print(Text(f"[-] {exc}", style="red"))
        return 1
    except KeyboardInterrupt:
        Console(stderr=True).print(Text("[-] Interrupted.", style="yellow"))
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
