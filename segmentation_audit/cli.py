"""Command-line entry point."""

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text
from rich_argparse import RawDescriptionRichHelpFormatter

from segmentation_audit.plan import (
    AuditError,
    load_plan,
    validate_case,
    validate_case_id,
    validate_exclusions,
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
    console.print(Text(f"[{title}]\n", style="bold cyan"))


def ask_value(label, parse):
    while True:
        value = prompt(label)
        try:
            return parse(value)
        except AuditError as exc:
            Console(stderr=True).print(Text(f"[-] {exc}", style="red"))
            console.print()


def ask_choice(label, choices, validate=None):
    console.print(Text(label, style="bold cyan"))
    for number, (name, _) in enumerate(choices, start=1):
        console.print(Text(f"  {number}. {name}"))
    console.print()
    options = {str(number): value for number, (_, value) in enumerate(choices, start=1)}

    def select(value):
        if value not in options:
            raise AuditError("Enter a number from the list.")
        selected = options[value]
        if validate is not None:
            validate(selected)
        return selected

    return ask_value("Select an option", select)


def checked(value, validate, *args):
    validate(value, *args)
    return value


def parse_yes_no(value):
    if value.lower() not in {"y", "n"}:
        raise AuditError("Enter y or n.")
    return value.lower() == "y"


def parse_yes_no_default_yes(value):
    return parse_yes_no(value or "y")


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
    plan = sub.add_parser(
        "plan", help="Create a plan or show an existing assessment matrix.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    plan.add_argument(
        "plan", nargs="?", default="plan.json", metavar="PLAN_FILE",
        help="JSON assessment plan (default: plan.json)",
    )
    plan.add_argument("--show", action="store_true", help="Show an existing plan instead of creating one")
    run = sub.add_parser(
        "run", help="Run one case from the current source segment.",
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    run.add_argument(
        "plan", nargs="?", default="plan.json", metavar="PLAN_FILE",
        help="JSON assessment plan (default: plan.json)",
    )
    run.add_argument("--case", required=True, help="Case number or case ID to run")
    run.add_argument("--output", default="assessment", help="Evidence directory")
    run.add_argument("--csacyber", action="store_true", help="Export SureFormat XML instead of report JSON")
    run.add_argument("--hostname", help="Hostname for SureFormat export")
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
            if not ask_value("Add another network? (Y/n)", parse_yes_no_default_yes):
                break
        cases = []
        while True:
            section("New Directed Test")
            table = Table()
            table.add_column("ID", style="cyan")
            table.add_column("Network", style="cyan")
            table.add_column("IPv4 address / CIDR")
            network_choices = [(name, (name, cidr)) for name, cidr in networks.values()]
            for number, (name, (_, cidr)) in enumerate(network_choices, start=1):
                table.add_row(str(number), name, cidr)
            console.print(table)
            console.print()

            source, source_network = ask_choice("Source network", network_choices)

            def validate_destination(selected):
                validate_targets(selected[1], selected[0])

            destination, targets = ask_choice(
                "Destination network", network_choices, validate_destination
            )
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
            expected = ask_choice(
                "Expected access",
                [("Isolated", "isolated"), ("Allowed", "allowed"), ("Unknown", "unknown")],
            )
            while True:
                section("Checks")
                icmp = ask_value("Run ICMP echo discovery? (Y/n)", parse_yes_no_default_yes)
                tcp_ports = []
                if ask_value("Run TCP checks? (Y/n)", parse_yes_no_default_yes):
                    console.print(Text(f"Default TCP ports: {DEFAULT_TCP_PORTS}", style="yellow"))
                    tcp_ports = ask_value(
                        "TCP ports (Enter for defaults, 'none' to skip)",
                        lambda value: parse_ports(value, DEFAULT_TCP_PORTS, "tcp", case_id),
                    )
                udp_ports = []
                if ask_value("Run UDP checks? (Y/n)", parse_yes_no_default_yes):
                    console.print(Text(f"Suggested UDP ports: {DEFAULT_UDP_PORTS}", style="yellow"))
                    warning = Text("[!] ", style="yellow")
                    warning.append(
                        "UDP scans require privileges, can be slow and often produce inconclusive results."
                    )
                    console.print(warning)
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
                "Approved Nmap maximum rate (packets/s; default 20)",
                lambda value: parse_rate(value or "20", case_id),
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
            if not ask_value("Add another directed test? (Y/n)", parse_yes_no_default_yes):
                break
    except EOFError as exc:
        raise AuditError("Plan creation interrupted; no plan was saved.") from exc
    with Path(path).open("x", encoding="utf-8") as file:
        json.dump({"engagement": engagement, "cases": cases}, file, indent=2, ensure_ascii=False)
        file.write("\n")
    console.print(Text(f"[+] Plan saved: {path}", style="green"))


def numbered_cases(plan):
    # Avoid ambiguity with existing plans whose case IDs are numeric.
    existing_ids = {case["id"] for case in plan["cases"]}
    number = 1
    for case in plan["cases"]:
        while str(number) in existing_ids:
            number += 1
        yield str(number), case
        number += 1


def show_plan(plan, selected_id=None):
    section(f"{plan['engagement']}: Assessment Matrix")
    table = Table()
    for name in ("ID", "Source", "Destination", "Expected", "Checks"):
        table.add_column(name, style="cyan" if name == "ID" else None, overflow="fold")
    case_details = []
    for number, case in numbered_cases(plan):
        if selected_id is not None and case["id"] != selected_id:
            continue
        checks = []
        details = []
        if case["icmp"]:
            checks.append("ICMP")
            details.append("ICMP")
        if case["tcp_ports"]:
            checks.append("TCP")
            details.append("TCP " + ",".join(map(str, case["tcp_ports"])))
        if case.get("udp_ports"):
            checks.append("UDP")
            details.append("UDP " + ",".join(map(str, case["udp_ports"])))
        case_details.append(f"Case {number} ({case['id']}): {'; '.join(details)}")
        table.add_row(
            number, f"{case['source']} ({case['source_network']})",
            f"{case['destination']} ({case['targets']})", case["expected"], "; ".join(checks),
        )
    console.print(table)
    for detail in case_details:
        console.print(Text(detail))


def generate_report(plan, output, hostname):
    report = write_report(plan, output, hostname)
    console.print(Text(f"[+] Report generated: {output}/report.html", style="green"))
    console.print(Text(f"    Cases: {len(report['cases'])}"))
    if hostname:
        console.print(Text(f"    SureFormat XML: {output}/report.xml"))
        unused = "report.json"
    else:
        console.print(Text(f"    JSON: {output}/report.json"))
        unused = "report.xml"
    for name in (unused, "commentary.md"):
        if (Path(output) / name).exists():
            console.print(Text(f"[!] Existing {name} was not updated and may be stale.", style="yellow"))


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "plan":
            if not args.show:
                create_plan(args.plan)
            show_plan(load_plan(args.plan))
            return 0
        plan = load_plan(args.plan)
        if args.command == "run":
            if args.hostname is not None and not args.csacyber:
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
            hostname = hostname.strip() if hostname else None
            case = next((item for number, item in numbered_cases(plan)
                         if args.case in (number, item["id"])), None)
            if case is None:
                raise AuditError(f"Unknown case ID: {args.case}")
            with console.status("Checking route to every non-excluded target..."):
                source, interface = verify_routes(case)
            planned = commands(case, source, interface)
            console.print()
            show_plan(plan, selected_id=case["id"])
            console.print(Text(f"\nSource IP: {source}; interface: {interface}"))
            console.print(Text(f"Exclusions: {', '.join(case['exclude']) or 'none'}"))
            console.print(Text(f"Notes: {case.get('notes', '') or 'none'}"))
            console.print(Text("Commands (run in the evidence directory):", style="bold"))
            for _, command in planned:
                console.print(Text("  " + shlex.join(command)))
            console.print(Text("Running checks. Nmap output is saved as evidence.", style="cyan"))
            labels = {"icmp": "ICMP", "tcp": "TCP", "udp": "UDP"}
            with Progress(
                SpinnerColumn(),
                TextColumn("{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                console=console,
                transient=True,
                disable=not console.is_terminal,
            ) as progress:
                task = progress.add_task("Preparing checks", total=len(planned))

                def on_check(kind, finished):
                    if finished:
                        progress.advance(task)
                    else:
                        progress.update(
                            task,
                            description=f"Running {labels.get(kind, kind)} check with Nmap",
                        )

                try:
                    directory, result = execute(
                        case,
                        plan["engagement"],
                        args.output,
                        source,
                        interface,
                        planned,
                        on_check,
                    )
                except (AuditError, OSError, KeyboardInterrupt) as exc:
                    progress.stop()
                    try:
                        generate_report(plan, args.output, hostname)
                    except (AuditError, OSError) as report_error:
                        raise AuditError(
                            f"Run failed or was interrupted: {exc}; report generation failed: {report_error}"
                        ) from exc
                    raise
            console.print(Text(f"[+] Run complete: {directory}", style="green"))
            console.print(Text(f"    Checks completed: {len(result['checks'])}"))
            generate_report(plan, args.output, hostname)
        return 0
    except (AuditError, OSError) as exc:
        Console(stderr=True).print(Text(f"[-] {exc}", style="red"))
        return 1
    except KeyboardInterrupt:
        Console(stderr=True).print(Text("[-] Interrupted.", style="yellow"))
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
