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


def validate_case_id(ident):
    if not isinstance(ident, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*", ident):
        raise AuditError("Case IDs must contain only letters, digits, hyphens and underscores.")


def validate_label(value, field, ident):
    if not isinstance(value, str) or not value.strip():
        raise AuditError(f"{ident}: {field} must be a non-empty string.")


def validate_source(value, ident):
    _network(value, f"{ident} source_network")


def validate_targets(value, ident):
    targets = _network(value, f"{ident} targets")
    if targets.num_addresses > 4096:
        raise AuditError(f"{ident}: targets exceed the PoC limit of 4096 addresses; split the range.")


def validate_exclusions(excludes, target_value, ident):
    targets = _network(target_value, f"{ident} targets")
    if not isinstance(excludes, list):
        raise AuditError(f"{ident}: exclude must be a list of IPv4 addresses or CIDRs.")
    networks = [_network(value, f"{ident} exclusion") for value in excludes]
    if any(not network.subnet_of(targets) for network in networks):
        raise AuditError(f"{ident}: exclusions must be within the target range.")
    if not any(not any(ip in excluded for excluded in networks) for ip in targets):
        raise AuditError(f"{ident}: exclusions cover every target.")


def validate_expected(value, ident):
    if not isinstance(value, str) or value not in {
        "isolated", "allowed", "unknown",
    }:
        raise AuditError(f"{ident}: expected must be isolated, allowed or unknown.")


def validate_icmp(value, ident):
    if not isinstance(value, bool):
        raise AuditError(f"{ident}: icmp must be true or false.")


def validate_ports(ports, ident, protocol):
    if (not isinstance(ports, list) or any(
        type(port) is not int or not 1 <= port <= 65535 for port in ports
    ) or len(ports) != len(set(ports))):
        raise AuditError(
            f"{ident}: {protocol}_ports must contain unique port numbers from 1 to 65535."
        )


def validate_rate(rate, ident):
    if type(rate) is not int or not 1 <= rate <= 10000:
        raise AuditError(f"{ident}: max_rate must be an integer from 1 to 10000.")


def validate_case(case):
    if not isinstance(case, dict):
        raise AuditError("Each case must be an object.")
    ident = case.get("id")
    validate_case_id(ident)
    for field in ("source", "destination"):
        validate_label(case.get(field), field, ident)
    validate_source(case.get("source_network"), ident)
    validate_targets(case.get("targets"), ident)
    validate_exclusions(case.get("exclude"), case["targets"], ident)
    validate_expected(case.get("expected"), ident)
    validate_icmp(case.get("icmp"), ident)
    validate_ports(case.get("tcp_ports"), ident, "tcp")
    validate_ports(case.get("udp_ports", []), ident, "udp")
    if not case["icmp"] and not case["tcp_ports"] and not case.get("udp_ports", []):
        raise AuditError(f"{ident}: select ICMP, TCP ports, UDP ports, or a combination.")
    validate_rate(case.get("max_rate"), ident)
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
