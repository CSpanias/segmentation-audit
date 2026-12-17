"""Route verification, Nmap execution and evidence collection."""

import ipaddress
import json
import shlex
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from segmentation_audit.plan import AuditError, fingerprint, targets_for


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def route_for(target):
    try:
        result = subprocess.run(
            ["ip", "-j", "-4", "route", "get", target],
            capture_output=True, text=True, check=True,
        )
        routes = json.loads(result.stdout)
        route = routes[0]
        if not isinstance(route, dict):
            raise AuditError(f"Route to {target} is not a JSON object.")
        source = route.get("prefsrc") or route.get("src")
        interface = route.get("dev")
        if not source or not interface:
            raise AuditError(f"Route to {target} does not identify a source IP and interface.")
        return source, interface
    except FileNotFoundError as exc:
        raise AuditError("The Linux ip command is required for route verification.") from exc
    except subprocess.CalledProcessError as exc:
        raise AuditError(f"Cannot resolve route to {target}: {exc.stderr.strip()}") from exc
    except (json.JSONDecodeError, IndexError, KeyError, TypeError) as exc:
        raise AuditError(f"Cannot parse route to {target}: {exc}") from exc


def verify_routes(case):
    expected = ipaddress.ip_network(case["source_network"])
    selected = None
    for target in targets_for(case):
        source, interface = route_for(target)
        try:
            address = ipaddress.ip_address(source)
        except ValueError as exc:
            raise AuditError(f"Route to {target} returned an invalid source IP: {source}") from exc
        if address not in expected:
            raise AuditError(
                f"Route to {target} uses {source} ({interface}), outside {expected}. "
                "Move the VM to the expected source network or correct the plan."
            )
        if selected is not None and selected != (source, interface):
            raise AuditError(
                f"Routes use different sources or interfaces: {selected} and "
                f"{(source, interface)} for {target}. Split this case before scanning."
            )
        selected = (source, interface)
    if selected is None:
        raise AuditError("No targets remain after exclusions.")
    return selected


def commands(case, source, interface):
    common = [
        "nmap", "-n", "--reason", "-e", interface, "-S", source,
        "--max-rate", str(case["max_rate"]),
    ]
    excludes = ["--exclude", ",".join(case["exclude"])] if case["exclude"] else []
    result = []
    if case["icmp"]:
        result.append(("icmp", common + ["-sn", "-PE", "--disable-arp-ping"] + excludes))
    if case["tcp_ports"]:
        ports = ",".join(str(port) for port in case["tcp_ports"])
        result.append(("tcp", common + ["-Pn", "-sT", "--disable-arp-ping", "-p", ports] + excludes))
    if case.get("udp_ports"):
        ports = ",".join(str(port) for port in case["udp_ports"])
        result.append(("udp", common + ["-Pn", "-sU", "--disable-arp-ping", "-p", ports] + excludes))
    return [(kind, args + ["-oX", f"{kind}.xml", case["targets"]]) for kind, args in result]


def parse_nmap(path, kind):
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise AuditError(f"Cannot read Nmap XML evidence {path}: {exc}") from exc
    finished = root.find("./runstats/finished")
    if root.tag != "nmaprun" or finished is None or finished.get("exit") != "success":
        raise AuditError(f"Nmap did not report a successful completed scan in {path}.")
    observations = []
    for host in root.findall("host"):
        address = host.find("address[@addrtype='ipv4']")
        if address is None:
            continue
        ip = address.get("addr", "")
        status = host.find("status")
        if kind == "icmp":
            if status is not None and status.get("state") == "up" and status.get("reason") == "echo-reply":
                observations.append({"host": ip, "protocol": "icmp", "state": "echo-reply"})
            elif status is not None and status.get("state") == "up":
                observations.append({
                    "host": ip, "protocol": "icmp", "state": "unverified",
                    "reason": status.get("reason", "unknown"),
                })
        else:
            for port in host.findall("./ports/port"):
                state = port.find("state")
                interesting = {"open", "closed", "filtered"} if kind == "tcp" else {
                    "open", "closed", "filtered", "open|filtered",
                }
                if state is not None and state.get("state") in interesting:
                    observations.append({
                        "host": ip,
                        "protocol": port.get("protocol", ""),
                        "port": port.get("portid", ""),
                        "state": state.get("state", ""),
                        "reason": state.get("reason", ""),
                    })
            for group in host.findall("./ports/extraports"):
                state = group.get("state")
                if state not in ({"closed"} if kind == "tcp" else {
                    "closed", "filtered", "open|filtered",
                }):
                    continue
                observations.append({
                    "host": ip, "protocol": kind, "state": state,
                    "count": group.get("count", ""),
                    "reason": "aggregated by Nmap; see XML",
                })
    return observations


def save_run(path, result):
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def execute(case, engagement, output, source, interface, scan_commands, on_check=None):
    notify = on_check or (lambda kind, finished: None)
    if not shutil.which("nmap"):
        raise AuditError("Nmap was not found on PATH. Install it on the assessment VM.")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    directory = Path(output) / "runs" / f"{case['id']}-{run_id}"
    directory.mkdir(parents=True, exist_ok=False)
    run_path = directory / "run.json"
    result = {
        "engagement": engagement,
        "case_id": case["id"],
        "case_fingerprint": fingerprint(case),
        "case": case,
        "started_at": timestamp(),
        "source_ip": source,
        "interface": interface,
        "status": "incomplete",
        "checks": [],
    }
    save_run(run_path, result)
    try:
        for kind, args in scan_commands:
            if verify_routes(case) != (source, interface):
                raise AuditError("The route changed after confirmation; move the VM back and retry.")
            check = {
                "kind": kind, "command": shlex.join(args), "started_at": timestamp(),
                "status": "incomplete", "observations": [],
            }
            result["checks"].append(check)
            save_run(run_path, result)
            notify(kind, False)
            completed = subprocess.run(args, cwd=directory, capture_output=True, text=True)
            (directory / f"{kind}.stdout.txt").write_text(completed.stdout, encoding="utf-8")
            (directory / f"{kind}.stderr.txt").write_text(completed.stderr, encoding="utf-8")
            check["exit_code"] = completed.returncode
            check["finished_at"] = timestamp()
            if completed.returncode != 0:
                raise AuditError(
                    f"Nmap {kind} failed with exit code {completed.returncode}. "
                    f"See {directory / (kind + '.stderr.txt')}."
                )
            check["observations"] = parse_nmap(directory / f"{kind}.xml", kind)
            check["status"] = "complete"
            save_run(run_path, result)
            notify(kind, True)
        result["status"] = "complete"
    except (AuditError, OSError) as exc:
        result["error"] = str(exc)
        raise AuditError(f"Run incomplete: {exc} Evidence directory: {directory}") from exc
    finally:
        result["finished_at"] = timestamp()
        save_run(run_path, result)
    return directory, result
