"""Command-line entry point."""

import argparse
import json
import shlex
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich_argparse import RawDescriptionRichHelpFormatter

from segmentation_audit.plan import AuditError, load_plan, validate_case
from segmentation_audit.report import write_report
from segmentation_audit.scan import commands, execute, verify_routes

console = Console()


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
        "plan", nargs="?", default="plan.json", metavar="PLAN",
        help="Output plan file (default: plan.json)",
    )
    plan = sub.add_parser(
        "plan", help="Validate and display the assessment matrix.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    plan.add_argument("plan", help="JSON assessment plan")
    run = sub.add_parser(
        "run", help="Run one case from the current source segment.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    run.add_argument("plan", help="JSON assessment plan")
    run.add_argument("--case", required=True, help="Case ID to run")
    run.add_argument("--output", default="assessment", help="Evidence directory")
    run.add_argument("--yes", action="store_true", help="Confirm the displayed authorised scan")
    report = sub.add_parser(
        "report", help="Generate offline HTML, JSON and Markdown.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    report.add_argument("plan", help="JSON assessment plan")
    report.add_argument("--output", default="assessment", help="Evidence directory")
    report.add_argument("--csacyber", action="store_true", help=argparse.SUPPRESS)
    report.add_argument("--hostname", help=argparse.SUPPRESS)
    return root


def create_plan(path):
    if not sys.stdin.isatty():
        raise AuditError("Creating a plan requires an interactive terminal.")
    if Path(path).exists():
        raise AuditError(f"Plan already exists: {path}")
    console.print(Text("\n[Create Assessment Plan]\n", style="bold cyan"))
    console.print(Text("Enter only authorised targets and checks. Leave TCP ports blank to skip TCP."))
    try:
        engagement = input("Engagement name: ").strip()
        if not engagement:
            raise AuditError("An engagement name is required.")
        cases = []
        while True:
            console.print(Text("\n[New Directed Test]\n", style="bold cyan"))
            try:
                case = {
                    "id": input("Case ID (letters, digits, - and _): ").strip(),
                    "source": input("Source segment name: ").strip(),
                    "source_network": input("Expected source IPv4 address or CIDR: ").strip(),
                    "destination": input("Destination segment name: ").strip(),
                    "targets": input("Target IPv4 address or CIDR: ").strip(),
                    "exclude": [
                        item.strip()
                        for item in input("Exclusions, comma-separated (optional): ").split(",")
                        if item.strip()
                    ],
                    "expected": input("Expected access (isolated/allowed/unknown): ").strip().lower(),
                }
                icmp = input("Run ICMP echo discovery? (y/n): ").strip().lower()
                if icmp not in {"y", "n"}:
                    raise AuditError("Enter y or n for ICMP.")
                case["icmp"] = icmp == "y"
                ports = input("TCP ports, comma-separated (optional): ").strip()
                case["tcp_ports"] = [int(port.strip()) for port in ports.split(",")] if ports else []
                case["max_rate"] = int(input("Approved Nmap maximum rate (packets/s): ").strip())
                case["notes"] = input("Notes or policy context (optional): ").strip()
                validate_case(case)
                if any(previous["id"] == case["id"] for previous in cases):
                    raise AuditError(f"Duplicate case ID: {case['id']}.")
            except (AuditError, ValueError) as exc:
                Console(stderr=True).print(Text(f"[-] Invalid case: {exc}. Re-enter this case.", style="red"))
                continue
            cases.append(case)
            while True:
                answer = input("Add another directed test? (y/n): ").strip().lower()
                if answer in {"y", "n"}:
                    break
                console.print(Text("[!] Enter y or n.", style="yellow"))
            if answer == "n":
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
                    hostname = input("Hostname for SureFormat export: ")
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
                    answer = input("Type SCAN to continue: ")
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
