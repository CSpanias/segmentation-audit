"""Build assessment matrices and self-contained HTML reports."""

import json
import xml.etree.ElementTree as ET
from collections import Counter
from html import escape
from pathlib import Path
from urllib.parse import quote, urlsplit

import markdown
from markdown.extensions import Extension
from markdown.treeprocessors import Treeprocessor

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
        elif any(item["state"] == "unverified" for item in observations):
            outcome = "Inconclusive"
        else:
            outcome = "Restricted"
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


def _response_summary(observations):
    hosts = {}
    for item in observations:
        protocol, state = item["protocol"], item["state"]
        if (protocol, state) not in {
            ("icmp", "echo-reply"), ("tcp", "open"), ("tcp", "closed"),
            ("udp", "open"), ("udp", "closed"),
        }:
            continue
        groups = hosts.setdefault(item["host"], {})
        values = groups.setdefault((protocol, state), [])
        if protocol != "icmp":
            values.append(
                f"{item['count']} ports (aggregated)" if item.get("count") else str(item["port"])
            )

    def format_group(group, values):
        protocol, state = group
        if protocol == "icmp":
            return "ICMP echo reply"
        shown = ", ".join(values[:10])
        if len(values) > 10:
            shown += ", and others (see evidence)"
        return f"{protocol.upper()} {state}: {shown}"

    ranked = sorted(
        hosts.items(),
        key=lambda entry: not any(state in {"open", "echo-reply"} for _, state in entry[1]),
    )
    return [
        (host, "; ".join(format_group(group, values) for group, values in groups.items()))
        for host, groups in ranked
    ]


def commentary(report):
    completed = any(row["run"] and row["run"].get("status") == "complete" for row in report["cases"])
    attempted = any(row["run"] for row in report["cases"])
    lines = [
        "Network segmentation controls are intended to restrict communication between networks "
        "according to business and security requirements. Connectivity testing samples the "
        "paths available from the assessment host; it does not review firewall configurations "
        "or independently establish the intended policy.",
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
    for row in report["cases"]:
        case, run = row["case"], row["run"]
        lines.extend([
            "",
            f"#### {_markdown_cell(case['source'])} to {_markdown_cell(case['destination'])}",
            "",
        ])
        expected = {
            "isolated": "restricted",
            "allowed": "allowed",
            "unknown": "not specified",
        }[case["expected"]]
        lines.append(
            f"The assessment plan recorded access from {case['source']} "
            f"({case['source_network']}) to {case['destination']} ({case['targets']}) "
            f"as {expected}. This expectation should be confirmed against the agreed policy "
            "and any authorised exceptions."
        )
        if not run:
            lines.extend([
                "",
                "This path was not tested. Its segmentation controls cannot be assessed "
                "from the available evidence.",
            ])
            continue
        protocols = []
        if case["icmp"]:
            protocols.append("Internet Control Message Protocol (ICMP)")
        if case["tcp_ports"]:
            protocols.append("Transmission Control Protocol (TCP)")
        if case.get("udp_ports"):
            protocols.append("User Datagram Protocol (UDP)")
        lines.extend([
            "",
            f"Testing was attempted from {run['source_ip']} within the planned source network "
            f"towards {case['destination']} ({case['targets']}). The selected checks included "
            f"{', '.join(protocols)} against the planned targets and ports. "
            f"Destination exclusions: {', '.join(case['exclude']) or 'none'}.",
            "",
        ])
        responses = _response_summary(row["observations"])
        if run.get("status") != "complete":
            lines.append(
                "The run was incomplete, so the selected checks cannot be treated as fully "
                "performed. Any responses below reflect only the available partial evidence."
            )
        elif row["outcome"] == "Connectivity observed":
            lines.append(
                "Testing identified echo replies or open ports, indicating that traffic from "
                "the assessment host reached selected destinations or services. These responses "
                "should be reviewed against the intended access and any authorised exceptions."
            )
        elif row["outcome"] in {"TCP response observed", "UDP response observed"}:
            lines.append(
                "Testing received closed-port responses. These indicate that responses reached "
                "the assessment host, but do not establish that a service was accessible or "
                "identify the responding device."
            )
        elif row["outcome"] == "Inconclusive":
            lines.append(
                "The available results were inconclusive. UDP services that Nmap classified as "
                "`open|filtered` could not be distinguished as open or blocked, while other "
                "selected services did not produce a result that established connectivity. "
                "Accordingly, these observations do not establish whether the selected services "
                "were accessible or whether the path was isolated."
            )
        elif row["outcome"] == "Restricted":
            lines.append(
                "No connectivity was evidenced from the selected testing position. "
                "This result is consistent with the path being restricted, but it does not prove "
                "that segmentation controls blocked the traffic."
            )
            limitation_states = {
                (item["protocol"], item["state"])
                for item in row["observations"]
                if item["state"] in {"filtered", "open|filtered"}
            }
            if limitation_states:
                lines.append(
                    "The Nmap results included `filtered` or `open|filtered` states. These can "
                    "reflect a filtering device or a silent/non-responsive service and are not "
                    "evidence of an accessible service."
                )
        else:
            lines.append(
                "No connectivity was observed during the selected checks. This is consistent "
                "with restricted access but does not confirm that segmentation controls blocked "
                "the traffic, as destination availability and host firewalls can also affect results."
            )
        if responses:
            lines.extend([
                "",
                "The following responses were recorded:",
                "",
                "| Destination | Observed connectivity |",
                "| --- | --- |",
            ])
            for host, summary in responses[:10]:
                lines.append(f"| {_markdown_cell(host)} | {_markdown_cell(summary)} |")
            if len(responses) > 10:
                lines.extend([
                    "",
                    "Additional responding destinations are listed in the full evidence.",
                ])
        if run.get("error"):
            lines.extend(["", f"Run error: {' '.join(run['error'].splitlines())}"])
    lines.extend([
        "",
        "The assessment is limited to the recorded source hosts, selected targets, protocols, "
        "ports and testing times. Uncompleted and untested paths remain outstanding. "
        "Closed-port responses may originate from an intermediate device, and a lack of "
        "response does not prove isolation. Filtered and UDP open|filtered results can reflect "
        "filtering or unavailable/non-responsive services and are not evidence of accessibility.",
        "",
        "Overall, the observations should be considered alongside the agreed segmentation "
        "requirements, approved exceptions and any corroborating evidence. The tool does not "
        "review firewall configurations or automatically confirm findings.",
    ])
    return "\n".join(lines)


def remediation():
    return "\n".join([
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


def narrative(report):
    return (
        "## SC-1874 - Network Segregation Review\n\n"
        f"### Commentary\n\n{commentary(report)}\n\n"
        f"### Remediation\n\n{remediation()}"
    )


class SafeLinks(Treeprocessor):
    def run(self, root):
        for element in root.iter():
            if element.tag == "a":
                try:
                    url = urlsplit(element.get("href", ""))
                    valid = url.scheme.lower() in {"http", "https"} and bool(url.netloc)
                except ValueError:
                    valid = False
                if not valid:
                    element.attrib.pop("href", None)
            elif element.tag == "img":
                element.tag = "span"
                element.text = element.get("alt", "")
                element.attrib.clear()


class SafeLinksExtension(Extension):
    def extendMarkdown(self, md):
        md.treeprocessors.register(SafeLinks(md), "safe_links", 0)


def render_markdown(text):
    return markdown.markdown(
        escape(text, quote=False), extensions=["tables", SafeLinksExtension()]
    )


def render_html(report):
    counts = Counter(row["outcome"] for row in report["cases"])
    cards = "".join(
        f'<div class="card"><span>{escape(label)}</span><strong>{counts[label]}</strong></div>'
        for label in (
            "Connectivity observed", "TCP response observed", "UDP response observed",
            "Restricted",
            "Inconclusive", "Incomplete", "Not tested",
        )
    )
    details = []
    for row in report["cases"]:
        case, run = row["case"], row["run"]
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
    commentary_text = commentary(report)
    remediation_text = remediation()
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
button:disabled {{ cursor: wait; opacity: .7; }}
.copy-controls {{ display: flex; align-items: center; gap: .75rem; margin: .75rem 0; }}
.copy-status {{ color: #53647b; font-size: .9rem; }}
.copy-buffer {{ position: fixed; left: -9999px; top: 0; }}
.edit-markdown {{ margin-top: 1rem; }}
footer {{ color: #53647b; margin: 2rem 0; font-size: .9rem; }}
</style></head><body>
<header><h1>Segmentation Audit Report</h1><p>{escape(report['engagement'])}</p></header>
<main><div class="cards">{cards}</div>
<div class="copy-controls"><button type="button" class="copy" data-copy="all">Copy All Markdown</button>
<span class="copy-status" role="status" aria-live="polite"></span></div>
<section><h2>Technical Commentary</h2>
<p><strong>SC-1874 - Network Segregation Review</strong></p>
<div class="copy-controls"><button type="button" class="copy" data-copy="commentary"
aria-label="Copy technical commentary Markdown">Copy Markdown</button>
<span class="copy-status" role="status" aria-live="polite"></span></div>
<div class="table-container">{render_markdown(commentary_text)}</div>
<details class="edit-markdown"><summary>Edit commentary Markdown before copying</summary>
<p>Edits are copied but do not update the preview above.</p>
<textarea id="commentary" aria-label="Edit commentary Markdown">{escape(commentary_text)}</textarea></details></section>
<section><h2>Remediation</h2>
<div class="copy-controls"><button type="button" class="copy" data-copy="remediation"
aria-label="Copy remediation Markdown">Copy Markdown</button>
<span class="copy-status" role="status" aria-live="polite"></span></div>
{render_markdown(remediation_text)}
<details class="edit-markdown"><summary>Edit remediation Markdown before copying</summary>
<p>Edits are copied but do not update the preview above.</p>
<textarea id="remediation" aria-label="Edit remediation Markdown">{escape(remediation_text)}</textarea></details></section>
<section><h2>Evidence and coverage</h2>{''.join(details)}</section>
<footer>Generated by Segmentation Audit. This report works offline and loads no external resources.</footer>
</main><script>
async function copyMarkdown(text) {{
  if (navigator.clipboard && navigator.clipboard.writeText && window.isSecureContext) {{
    await navigator.clipboard.writeText(text);
    return;
  }}
  const buffer = document.createElement("textarea");
  buffer.value = text;
  buffer.className = "copy-buffer";
  document.body.append(buffer);
  buffer.select();
  let copied;
  try {{ copied = document.execCommand("copy"); }} finally {{ buffer.remove(); }}
  if (!copied) throw new Error("Clipboard access is unavailable.");
}}
for (const button of document.querySelectorAll(".copy")) {{
  button.addEventListener("click", async () => {{
    const status = button.nextElementSibling;
    const commentary = document.getElementById("commentary").value;
    const remediation = document.getElementById("remediation").value;
    const text = button.dataset.copy === "all"
      ? "## SC-1874 - Network Segregation Review\\n\\n### Commentary\\n\\n" + commentary
        + "\\n\\n### Remediation\\n\\n" + remediation
      : button.dataset.copy === "commentary" ? commentary : remediation;
    button.disabled = true;
    status.textContent = "Copying...";
    try {{
      await copyMarkdown(text);
      status.textContent = "Copied Markdown to clipboard.";
    }} catch (error) {{
      status.textContent = "Copy failed. Open the editing section to select and copy text manually.";
    }} finally {{
      button.disabled = false;
    }}
  }});
}}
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
    (root / "report.html").write_text(render_html(report), encoding="utf-8")
    if hostname is not None:
        write_sureformat(report, root / "report.xml", hostname)
    else:
        (root / "report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return report
