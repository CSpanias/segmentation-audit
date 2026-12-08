"""Load and validate explicitly scoped assessment plans."""

import hashlib
import ipaddress
import json
import re
from pathlib import Path


class AuditError(Exception):
    """An actionable assessment error."""


def _network(value, field):
    if not isinstance(value, str):
        raise AuditError(f"{field} must be an IPv4 address or CIDR.")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise AuditError(f"Invalid {field}: {value!r} ({exc})") from exc
    if network.version != 4:
        raise AuditError(f"{field} must be IPv4.")
    return network


def load_plan(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AuditError(f"Cannot read plan {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise AuditError("The plan must be a JSON object.")
    if not isinstance(data.get("engagement"), str) or not data["engagement"].strip():
        raise AuditError("The plan needs a non-empty engagement name.")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise AuditError("The plan must contain at least one case.")
    seen = set()
    for case in cases:
        validate_case(case)
        if case["id"] in seen:
            raise AuditError(f"Duplicate case ID: {case['id']}")
        seen.add(case["id"])
    return data


def validate_case(case):
    if not isinstance(case, dict):
        raise AuditError("Each case must be an object.")
    ident = case.get("id")
    if not isinstance(ident, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*", ident):
        raise AuditError("Case IDs must contain only letters, digits, hyphens and underscores.")
    for field in ("source", "destination"):
        if not isinstance(case.get(field), str) or not case[field].strip():
            raise AuditError(f"{ident}: {field} must be a non-empty string.")
    _network(case.get("source_network"), f"{ident} source_network")
    targets = _network(case.get("targets"), f"{ident} targets")
    if targets.num_addresses > 4096:
        raise AuditError(f"{ident}: targets exceed the PoC limit of 4096 addresses; split the range.")
    excludes = case.get("exclude")
    if not isinstance(excludes, list):
        raise AuditError(f"{ident}: exclude must be a list of IPv4 addresses or CIDRs.")
    networks = [_network(value, f"{ident} exclusion") for value in excludes]
    if any(not network.subnet_of(targets) for network in networks):
        raise AuditError(f"{ident}: exclusions must be within the target range.")
    if not any(not any(ip in excluded for excluded in networks) for ip in targets):
        raise AuditError(f"{ident}: exclusions cover every target.")
    if not isinstance(case.get("expected"), str) or case["expected"] not in {
        "isolated", "allowed", "unknown",
    }:
        raise AuditError(f"{ident}: expected must be isolated, allowed or unknown.")
    if not isinstance(case.get("icmp"), bool):
        raise AuditError(f"{ident}: icmp must be true or false.")
    ports = case.get("tcp_ports")
    if (not isinstance(ports, list) or any(
        type(port) is not int or not 1 <= port <= 65535 for port in ports
    ) or len(ports) != len(set(ports))):
        raise AuditError(f"{ident}: tcp_ports must contain unique port numbers from 1 to 65535.")
    if not case["icmp"] and not ports:
        raise AuditError(f"{ident}: select ICMP, TCP ports, or both.")
    rate = case.get("max_rate")
    if type(rate) is not int or not 1 <= rate <= 10000:
        raise AuditError(f"{ident}: max_rate must be an integer from 1 to 10000.")
    if not isinstance(case.get("notes", ""), str):
        raise AuditError(f"{ident}: notes must be a string.")


def targets_for(case):
    exclusions = [_network(item, "exclusion") for item in case["exclude"]]
    return (
        str(address)
        for address in _network(case["targets"], "targets")
        if not any(address in excluded for excluded in exclusions)
    )


def fingerprint(case):
    encoded = json.dumps(case, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()
