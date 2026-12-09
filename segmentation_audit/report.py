"""Build assessment matrices and self-contained HTML reports."""

import json
import xml.etree.ElementTree as ET
from collections import Counter
from html import escape
from pathlib import Path
from urllib.parse import quote

from segmentation_audit.plan import AuditError, fingerprint


def collect(plan, output):
    root = Path(output)
    latest = {}
    for path in sorted((root / "runs").glob("*/run.json")):
        try:
            run = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(run, dict) or not isinstance(run.get("started_at"), str):
                raise ValueError("missing run metadata")
            case_id = run["case_id"]
            if not isinstance(case_id, str) or not isinstance(run.get("checks"), list):
                raise ValueError("invalid run metadata")
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, ValueError) as exc:
            raise AuditError(f"Cannot read run evidence {path}: {exc}") from exc
        if run.get("engagement") != plan["engagement"]:
            continue
        if case_id not in latest or run["started_at"] > latest[case_id][0]["started_at"]:
            latest[case_id] = (run, path.parent)

    rows = []
    for case in plan["cases"]:
        entry = latest.get(case["id"])
        if entry and entry[0].get("case_fingerprint") != fingerprint(case):
            entry = None
        run, directory = entry if entry else (None, None)
        if run:
            for check in run["checks"]:
                kind = check.get("kind")
                check["evidence_files"] = [
                    name for name in (f"{kind}.xml", f"{kind}.stdout.txt", f"{kind}.stderr.txt")
                    if kind in {"icmp", "tcp", "udp"} and (directory / name).is_file()
                ]
        observations = [
            item for check in run["checks"] for item in check.get("observations", [])
        ] if run else []
        if not run:
            outcome = "Not tested"
        elif run.get("status") != "complete":
            outcome = "Incomplete"
        elif any(item["state"] in {"open", "echo-reply"} for item in observations):
            outcome = "Connectivity observed"
        elif any(item["state"] == "closed" and item["protocol"] == "tcp" for item in observations):
            outcome = "TCP response observed"
        elif any(item["state"] == "closed" and item["protocol"] == "udp" for item in observations):
            outcome = "UDP response observed"
        elif observations or case.get("udp_ports"):
            outcome = "Inconclusive"
        else:
            outcome = "No connectivity observed"
        rows.append({
            "case": case,
            "outcome": outcome,
            "run": run,
            "evidence_directory": directory.relative_to(root).as_posix() if directory else None,
            "observations": observations,
        })
    return {
        "engagement": plan["engagement"],
        "review": {"id": "SC-1874", "title": "Network Segregation Review"},
        "cases": rows,
    }


def _observation_text(item):
    if item["protocol"] == "icmp":
        if item["state"] == "echo-reply":
            return f"{item['host']}: ICMP echo reply"
        return f"{item['host']}: Nmap host-up reason {item['reason']}, not an ICMP echo reply"
    if item.get("count"):
        return (
            f"{item['host']}: {item['count']} {item['protocol'].upper()} ports "
            f"{item['state']} ({item['reason']})"
        )
    return f"{item['host']}: {item['port']}/{item['protocol']} {item['state']} ({item['reason']})"


def _markdown_cell(value):
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def narrative(report):
    completed = any(row["run"] and row["run"].get("status") == "complete" for row in report["cases"])
    attempted = any(row["run"] for row in report["cases"])
    lines = [
        "## SC-1874 - Network Segregation Review",
        "",
        "### Commentary",
        "",
    ]
    if completed:
        lines.append(
            "Network segregation was assessed through sampled connectivity testing from the "
            "source networks listed below, where completed. Any incomplete or untested cases "
            "remain outstanding."
        )
    elif attempted:
        lines.append(
            "Connectivity testing was attempted, but no planned case completed. "
            "Incomplete and untested cases remain outstanding; the planned access has "
            "not been independently verified."
        )
    else:
        lines.append(
            "The planned connectivity tests were not performed. The expected access has not "
            "been independently verified."
        )
    lines.extend([
        "",
        "The planned paths and expected access are summarised below alongside the test outcomes. "
        "Expected access reflects the assessment plan and is not a verified firewall policy.",
        "",
        "| Source Network | Destination Network | Expected Access | Test Outcome |",
        "| --- | --- | --- | --- |",
    ])
    for row in report["cases"]:
        case = row["case"]
        cells = (
            f"{case['source']} ({case['source_network']})",
            f"{case['destination']} ({case['targets']})",
            case["expected"].capitalize(),
            row["outcome"],
        )
        lines.append("| " + " | ".join(_markdown_cell(value) for value in cells) + " |")
    notes = [(row["case"]["id"], row["case"].get("notes", "").strip())
             for row in report["cases"] if row["case"].get("notes", "").strip()]
    if notes:
        lines.extend(["", "Plan notes provided by the tester, not verified by the tool:", ""])
        for case_id, note in notes:
            lines.append(f"- {case_id}: {' '.join(note.splitlines())}")
    lines.extend([
        "",
        "The observations are limited to the selected targets, protocols, ports, source hosts "
        "and testing times. A lack of response does not prove isolation, as target availability "
        "and host firewalls may affect results. Closed-port responses may originate from an "
        "intermediate device. UDP open|filtered results are inconclusive. The tool does not "
        "review firewall configurations or automatically confirm findings.",
        "",
        "Test details, where available:",
        "",
    ])
    for row in report["cases"]:
        case, run = row["case"], row["run"]
        if not run:
            continue
        lines.append(
            f"- {case['id']}: {row['outcome']}. "
            f"Source IP: {run['source_ip']}; started: {run['started_at']}; "
            f"ICMP: {'selected' if case['icmp'] else 'not selected'}; "
            f"TCP ports: {', '.join(map(str, case['tcp_ports'])) or 'none'}; "
            f"UDP ports: {', '.join(map(str, case.get('udp_ports', []))) or 'none'}; "
            f"exclusions: {', '.join(case['exclude']) or 'none'}."
        )
        for observation in row["observations"]:
            lines.append(f"  - {_observation_text(observation)}")
        if run.get("error"):
            lines.append(f"  Error: {run['error']}")
    if not attempted:
        lines.append("No test evidence is available.")
    lines.extend([
        "",
        "### Remediation",
        "",
        "Review the observations against the agreed segmentation policy and business "
        "requirements. In particular:",
        "",
        "- Document approved communication paths, including direction, source, destination, "
        "protocols and ports.",
        "- Restrict traffic between networks to required services and apply a default-deny "
        "approach where appropriate.",
        "- Investigate responses on paths expected to be isolated and verify whether they "
        "originate from the destination or an intermediate device.",
        "- Document and approve exceptions, review them regularly, and remove obsolete rules.",
        "- Where authorised, retest untested, incomplete, inconclusive or silent paths using "
        "known-live destinations and corroborating evidence.",
        "",
        "### References",
        "",
        "- [OWASP Network Segmentation Cheat Sheet]"
        "(https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html)",
        "- [Nmap Port Scanning Basics](https://nmap.org/book/man-port-scanning-basics.html)",
    ])
    return "\n".join(lines)


def render_html(report):
    counts = Counter(row["outcome"] for row in report["cases"])
    cards = "".join(
        f'<div class="card"><span>{escape(label)}</span><strong>{counts[label]}</strong></div>'
        for label in (
            "Connectivity observed", "TCP response observed", "UDP response observed",
            "No connectivity observed",
            "Inconclusive", "Incomplete", "Not tested",
        )
    )
    rows = []
    details = []
    for row in report["cases"]:
        case, run = row["case"], row["run"]
        cells = (
            case["id"], f"{case['source']} ({case['source_network']})",
            f"{case['destination']} ({case['targets']})", case["expected"], row["outcome"],
        )
        rows.append("<tr>" + "".join(f"<td>{escape(value)}</td>" for value in cells) + "</tr>")
        observations = "".join(f"<li>{escape(_observation_text(item))}</li>" for item in row["observations"])
        if run:
            link = quote(row["evidence_directory"] + "/run.json", safe="/")
            evidence = f'<a href="{link}">Run metadata and evidence directory</a>'
            commands = "".join(
                f"<li><code>{escape(check['command'])}</code> ({escape(check['status'])})</li>"
                for check in run["checks"]
            )
            logs = "".join(
                f'<li><a href="{quote(row["evidence_directory"] + "/" + name, safe="/")}">'
                f'{escape(name)}</a></li>'
                for check in run["checks"] for name in check["evidence_files"]
            )
            info = (
                f"<p>Source: {escape(run['source_ip'])} on {escape(run['interface'])}; "
                f"started: {escape(run['started_at'])}; {evidence}</p>"
                f"<ul>{commands}</ul><ul>{logs}</ul>"
                f"<p>{escape(run.get('error', ''))}</p>"
            )
        else:
            info = "<p>No matching run for the current plan.</p>"
        details.append(
            f"<details><summary>{escape(case['id'])}: {escape(row['outcome'])}</summary>"
            f"<p>ICMP: {'selected' if case['icmp'] else 'not selected'}; "
            f"TCP ports: {escape(', '.join(map(str, case['tcp_ports'])) or 'none')}; "
            f"UDP ports: {escape(', '.join(map(str, case.get('udp_ports', []))) or 'none')}; "
            f"exclusions: {escape(', '.join(case['exclude']) or 'none')}; "
            f"maximum rate: {case['max_rate']} packets/s.</p>"
            f"<p>Notes: {escape(case.get('notes', '') or 'none')}</p>{info}"
            f"<ul>{observations}</ul></details>"
        )
    markdown = escape(narrative(report))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Segmentation Audit Report</title>
<style>
:root {{ color-scheme: light; font-family: system-ui, sans-serif; color: #172033; background: #f3f6fa; }}
body {{ margin: 0; }} header {{ padding: 2rem max(1rem, calc((100% - 1100px) / 2)); background: #10233f; color: white; }}
header h1 {{ margin: 0; }} main {{ max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 1rem; }}
.card, section {{ background: white; border: 1px solid #dce3ed; border-radius: .6rem; padding: 1rem; }}
.card strong {{ display: block; margin-top: .35rem; font-size: 1.6rem; }}
section {{ margin: 1rem 0; line-height: 1.55; overflow-wrap: anywhere; }} .table-container {{ overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; min-width: 800px; }} th, td {{ border: 1px solid #dce3ed; padding: .5rem; text-align: left; }}
details {{ border-top: 1px solid #dce3ed; padding: .75rem 0; }} summary {{ cursor: pointer; font-weight: 650; }}
textarea {{ width: 100%; box-sizing: border-box; min-height: 14rem; padding: .6rem; }}
button {{ padding: .45rem .7rem; border: 1px solid #9aa8bb; border-radius: .35rem; background: #f3f6fa; cursor: pointer; }}
footer {{ color: #53647b; margin: 2rem 0; font-size: .9rem; }}
</style></head><body>
<header><h1>Segmentation Audit Report</h1><p>{escape(report['engagement'])}</p></header>
<main><div class="cards">{cards}</div>
<section><h2>SC-1874 - Network Segregation Review</h2><p>This review entry is included for every assessment. Observations require tester review and are not automatically confirmed vulnerabilities.</p>
<h3>Assessment matrix</h3><div class="table-container"><table>
<thead><tr><th>Case</th><th>Source</th><th>Destination</th><th>Expected</th><th>Observed</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div></section>
<section><h2>Evidence and coverage</h2>{''.join(details)}</section>
<section><h2>Draft technical commentary</h2>
<p>Review and edit this draft before including it in a report.</p>
<button type="button" id="copy">Copy Markdown</button> <span id="copy-status" role="status"></span>
<p><textarea id="draft" aria-label="Draft technical commentary">{markdown}</textarea></p></section>
<footer>Generated by Segmentation Audit. This report works offline and loads no external resources.</footer>
</main><script>
document.getElementById("copy").addEventListener("click", async () => {{
  const draft = document.getElementById("draft");
  const status = document.getElementById("copy-status");
  try {{
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(draft.value);
    else {{ draft.focus(); draft.select(); if (!document.execCommand("copy")) throw new Error("Copy failed"); }}
    status.textContent = "Copied Markdown to clipboard.";
  }} catch (error) {{ status.textContent = "Copy failed. Select and copy the text manually."; }}
}});
</script></body></html>"""


def write_sureformat(report, path, hostname):
    root = ET.Element("items", source="SureFormat", version="1.0.0")
    item = ET.SubElement(root, "item", ipaddress="", hostname=hostname)
    services = ET.SubElement(item, "services")
    service = ET.SubElement(services, "service", name="", port="", protocol="tcp")
    vulnerabilities = ET.SubElement(service, "vulnerabilities")
    vulnerability = ET.SubElement(vulnerabilities, "vulnerability", id="SC-1874")
    ET.SubElement(vulnerability, "information").text = narrative(report)
    tree = ET.ElementTree(root)
    ET.indent(tree, space="    ")
    tree.write(path, encoding="utf-8", xml_declaration=False)


def write_report(plan, output, hostname=None):
    root = Path(output)
    report = collect(plan, root)
    root.mkdir(parents=True, exist_ok=True)
    (root / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (root / "report.html").write_text(render_html(report), encoding="utf-8")
    (root / "commentary.md").write_text(narrative(report) + "\n", encoding="utf-8")
    if hostname is not None:
        write_sureformat(report, root / "report.xml", hostname)
    return report
