import copy
import html
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rich.console import Console

from segmentation_audit import cli
from segmentation_audit.plan import AuditError, fingerprint, load_plan, targets_for, validate_case
from segmentation_audit.report import (
    collect, commentary, narrative, remediation, render_html, write_report,
)
from segmentation_audit.scan import commands, execute, parse_nmap, verify_routes


ROOT = Path(__file__).resolve().parents[1]
ICMP_XML = """<nmaprun><host><status state="up" reason="echo-reply"/>
<address addr="198.51.100.1" addrtype="ipv4"/></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""
TCP_XML = """<nmaprun><host><status state="up" reason="user-set"/>
<address addr="198.51.100.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port>
<extraports state="closed" count="2"/></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""
NO_RESPONSE_XML = """<nmaprun><host><status state="up" reason="user-set"/>
<address addr="198.51.100.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="filtered" reason="no-response"/></port>
</ports></host><runstats><finished exit="success"/></runstats></nmaprun>"""


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.case = {
            "id": "data-pos", "source": "Data", "source_network": "192.0.2.0/24",
            "destination": "POS", "targets": "198.51.100.0/30",
            "exclude": ["198.51.100.3"], "expected": "isolated",
            "icmp": True, "tcp_ports": [443], "max_rate": 20,
        }
        self.plan = {"engagement": "Example & test", "cases": [self.case]}
        self.plan_path = self.root / "plan.json"
        self.plan_path.write_text(json.dumps(self.plan), encoding="utf-8")

    def test_validate_scope_and_exclusions(self):
        self.assertEqual(load_plan(self.plan_path), self.plan)
        self.assertEqual(list(targets_for(self.case)), [
            "198.51.100.0", "198.51.100.1", "198.51.100.2",
        ])
        for field, value in (
            ("source_network", "192.0.2.5/24"), ("targets", "198.51.0.0/16"),
            ("exclude", ["203.0.113.1"]), ("expected", []),
            ("tcp_ports", [443, 443]), ("icmp", "true"),
        ):
            case = {**self.case, field: value}
            with self.subTest(field=field), self.assertRaises(AuditError):
                validate_case(case)

    def test_route_verification_requires_expected_source_and_single_interface(self):
        with patch("segmentation_audit.scan.route_for", return_value=("192.0.2.8", "eth0")) as route:
            self.assertEqual(verify_routes(self.case), ("192.0.2.8", "eth0"))
            self.assertEqual(route.call_count, 3)
        with patch("segmentation_audit.scan.route_for", return_value=("203.0.113.8", "eth0")):
            with self.assertRaisesRegex(AuditError, "outside"):
                verify_routes(self.case)
        routes = [("192.0.2.8", "eth0"), ("192.0.2.8", "eth1")]
        with patch("segmentation_audit.scan.route_for", side_effect=routes):
            with self.assertRaisesRegex(AuditError, "different sources"):
                verify_routes(self.case)

    def test_commands_are_targeted_and_include_exclusions(self):
        icmp, tcp = commands(self.case, "192.0.2.8", "eth0")
        self.assertIn("-PE", icmp[1])
        self.assertIn("--disable-arp-ping", icmp[1])
        self.assertIn("-Pn", tcp[1])
        self.assertIn("-sT", tcp[1])
        self.assertIn("198.51.100.3", tcp[1])
        self.assertEqual(tcp[1][-1], self.case["targets"])

    def test_udp_checks_preserve_inconclusive_results_and_evidence(self):
        case = {**self.case, "icmp": False, "tcp_ports": [], "udp_ports": [53, 123, 161]}
        validate_case(case)
        planned = commands(case, "192.0.2.8", "eth0")
        self.assertEqual([kind for kind, _ in planned], ["udp"])
        self.assertIn("-sU", planned[0][1])
        xml = """<nmaprun><host><status state="up" reason="user-set"/>
        <address addr="198.51.100.1" addrtype="ipv4"/><ports>
        <port protocol="udp" portid="53"><state state="open|filtered" reason="no-response"/></port>
        <extraports state="open|filtered" count="2"/></ports></host>
        <runstats><finished exit="success"/></runstats></nmaprun>"""

        def fake_nmap(args, cwd, **kwargs):
            (Path(cwd) / "udp.xml").write_text(xml, encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="evidence", stderr="")

        with patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.subprocess.run", side_effect=fake_nmap):
            execute(case, self.plan["engagement"], self.root, "192.0.2.8", "eth0", planned)
        plan = {"engagement": self.plan["engagement"], "cases": [case]}
        report = write_report(plan, self.root, "network.example")
        row = report["cases"][0]
        self.assertEqual(row["outcome"], "Restricted")
        self.assertEqual([item["state"] for item in row["observations"]],
                         ["open|filtered", "open|filtered"])
        self.assertEqual(row["observations"][1]["protocol"], "udp")
        html = (self.root / "report.html").read_text(encoding="utf-8")
        self.assertIn("udp.xml</a>", html)
        self.assertIn("UDP ports: 53, 123, 161", html)
        self.assertIn("open|filtered",
                      ET.parse(self.root / "report.xml").findtext(".//information"))

    def test_udp_only_and_legacy_plans_validate(self):
        validate_case(self.case)
        validate_case({**self.case, "icmp": False, "tcp_ports": [], "udp_ports": [53]})
        with self.assertRaises(AuditError):
            validate_case({**self.case, "icmp": False, "tcp_ports": [], "udp_ports": []})
        with self.assertRaises(AuditError):
            validate_case({**self.case, "udp_ports": [53, 53]})

    def test_udp_port_states_are_reported_without_claiming_isolation(self):
        case = {**self.case, "icmp": False, "tcp_ports": [], "udp_ports": [53]}
        run_dir = self.root / "runs" / "udp-test"
        run_dir.mkdir(parents=True)
        for state, outcome in (
            ("open", "Connectivity observed"),
            ("closed", "UDP response observed"),
            ("filtered", "Restricted"),
            ("open|filtered", "Restricted"),
        ):
            xml = (
                '<nmaprun><host><address addr="198.51.100.1" addrtype="ipv4"/><ports>'
                f'<port protocol="udp" portid="53"><state state="{state}"/></port>'
                '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
            )
            path = run_dir / "udp.xml"
            path.write_text(xml, encoding="utf-8")
            run = {
                "engagement": self.plan["engagement"], "case_id": case["id"],
                "case_fingerprint": fingerprint(case), "started_at": "2026-01-01",
                "status": "complete",
                "checks": [{"kind": "udp", "observations": parse_nmap(path, "udp")}],
            }
            (run_dir / "run.json").write_text(json.dumps(run), encoding="utf-8")
            with self.subTest(state=state):
                self.assertEqual(collect(
                    {"engagement": self.plan["engagement"], "cases": [case]}, self.root
                )["cases"][0]["outcome"], outcome)

    def test_nmap_status_is_not_a_response_and_closed_aggregation_is_recorded(self):
        xml = self.root / "scan.xml"
        xml.write_text(NO_RESPONSE_XML, encoding="utf-8")
        observations = parse_nmap(xml, "tcp")
        self.assertEqual([item["state"] for item in observations], ["filtered"])
        xml.write_text(TCP_XML, encoding="utf-8")
        observations = parse_nmap(xml, "tcp")
        self.assertEqual([item["state"] for item in observations], ["open", "closed"])
        self.assertEqual(observations[1]["count"], "2")
        xml.write_text("<nmaprun><runstats><finished exit='error'/></runstats></nmaprun>", encoding="utf-8")
        with self.assertRaises(AuditError):
            parse_nmap(xml, "tcp")

    def test_icmp_localhost_response_is_inconclusive(self):
        xml = self.root / "icmp.xml"
        xml.write_text(
            '<nmaprun><host><status state="up" reason="localhost-response"/>'
            '<address addr="127.0.0.1" addrtype="ipv4"/></host>'
            '<runstats><finished exit="success"/></runstats></nmaprun>', encoding="utf-8"
        )
        observations = parse_nmap(xml, "icmp")
        self.assertEqual(observations[0]["state"], "unverified")
        run_dir = self.root / "runs" / "sample"
        run_dir.mkdir(parents=True)
        run = {
            "engagement": self.plan["engagement"], "case_id": self.case["id"],
            "case_fingerprint": fingerprint(self.case), "started_at": "2026-01-01",
            "status": "complete", "checks": [{"observations": observations}],
        }
        (run_dir / "run.json").write_text(json.dumps(run), encoding="utf-8")
        self.assertEqual(collect(self.plan, self.root)["cases"][0]["outcome"], "Inconclusive")

    def test_run_preserves_evidence_and_report_only_matches_current_plan(self):
        def fake_nmap(args, cwd, **kwargs):
            kind = "icmp" if "-sn" in args else "tcp"
            (Path(cwd) / f"{kind}.xml").write_text(
                ICMP_XML if kind == "icmp" else TCP_XML, encoding="utf-8"
            )
            return SimpleNamespace(returncode=0, stdout="evidence", stderr="")

        with patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.subprocess.run", side_effect=fake_nmap):
            directory, result = execute(
                self.case, self.plan["engagement"], self.root, "192.0.2.8", "eth0",
                commands(self.case, "192.0.2.8", "eth0"),
            )
        self.assertEqual(result["status"], "complete")
        self.assertTrue((directory / "tcp.stdout.txt").exists())
        report = write_report(self.plan, self.root, "network.example")
        self.assertEqual(report["cases"][0]["outcome"], "Connectivity observed")
        self.assertEqual(len(report["cases"][0]["observations"]), 3)
        xml = ET.parse(self.root / "report.xml")
        self.assertEqual(xml.find(".//item").get("hostname"), "network.example")
        findings = xml.findall(".//vulnerability")
        self.assertEqual([finding.get("id") for finding in findings], ["SC-1874"])
        draft = narrative(report)
        self.assertEqual(findings[0].findtext("information"), draft)
        self.assertIn("| Data (192.0.2.0/24) | POS (198.51.100.0/30) | Isolated | "
                      "Connectivity observed |", draft)
        self.assertIn("TCP open: 443", draft)
        self.assertIn("Connectivity testing was performed from `192.0.2.8`", draft)
        self.assertIn("Excluded targets: 198.51.100.3", draft)
        self.assertIn("### Remediation", draft)
        self.assertIn("### References", draft)
        changed = copy.deepcopy(self.plan)
        changed["cases"][0]["tcp_ports"] = [80]
        self.assertEqual(collect(changed, self.root)["cases"][0]["outcome"], "Not tested")

    def test_failed_or_changed_route_keeps_incomplete_run(self):
        with patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.9", "eth0")):
            with self.assertRaisesRegex(AuditError, "route changed"):
                execute(self.case, self.plan["engagement"], self.root, "192.0.2.8", "eth0",
                        commands(self.case, "192.0.2.8", "eth0"))
        row = collect(self.plan, self.root)["cases"][0]
        self.assertEqual(row["outcome"], "Incomplete")
        self.assertIn("route changed", row["run"]["error"])
        draft = narrative(collect(self.plan, self.root))
        self.assertIn("testing was attempted, but no planned case completed", draft)
        self.assertIn("route changed", draft)
        self.assertNotIn("was assessed through sampled connectivity testing", draft)

    def test_nmap_failure_preserves_errors_and_report_has_no_missing_xml_link(self):
        failure = SimpleNamespace(returncode=1, stdout="", stderr="insufficient privileges")
        with patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.subprocess.run", return_value=failure):
            with self.assertRaisesRegex(AuditError, "Nmap icmp failed"):
                execute(self.case, self.plan["engagement"], self.root, "192.0.2.8", "eth0",
                        commands(self.case, "192.0.2.8", "eth0"))
        report = write_report(self.plan, self.root)
        row = report["cases"][0]
        self.assertEqual(row["outcome"], "Incomplete")
        self.assertEqual(row["run"]["checks"][0]["evidence_files"],
                         ["icmp.stdout.txt", "icmp.stderr.txt"])
        self.assertNotIn("icmp.xml</a>", (self.root / "report.html").read_text(encoding="utf-8"))

    def test_report_contains_review_for_untested_cases_without_claiming_success(self):
        report = write_report(self.plan, self.root, "network.example")
        self.assertEqual(report["cases"][0]["outcome"], "Not tested")
        xml = ET.parse(self.root / "report.xml")
        self.assertEqual(xml.find(".//vulnerability").get("id"), "SC-1874")
        draft = xml.findtext(".//information")
        self.assertIn("connectivity tests were not performed", draft)
        self.assertIn("| Data (192.0.2.0/24) | POS (198.51.100.0/30) | Isolated | Not tested |", draft)
        self.assertIn("Expected access reflects the assessment plan", draft)
        self.assertIn("The tool does not review firewall configurations", draft)
        self.assertIn("### Commentary", draft)
        self.assertIn("### Remediation", draft)
        self.assertIn("### References", draft)
        self.assertIn("[OWASP Network Segmentation Cheat Sheet]", draft)
        self.assertIn("[Nmap Port Scanning Basics]", draft)
        self.assertNotIn("was assessed through sampled connectivity testing", draft)
        self.assertIn("SC-1874 - Network Segregation Review", render_html(report))

    def test_commentary_summarises_responses_and_omits_bulk_inconclusive_results(self):
        case = {
            **self.case, "targets": "198.51.100.0/24", "exclude": [],
            "udp_ports": [53, 123, 161], "notes": "A temporary exception was reported.",
        }
        observations = [
            {"host": "198.51.100.1", "protocol": "icmp", "state": "echo-reply"},
            {"host": "198.51.100.1", "protocol": "tcp", "state": "open", "port": "22", "reason": "syn-ack"},
            {"host": "198.51.100.1", "protocol": "tcp", "state": "open", "port": "80", "reason": "syn-ack"},
            {"host": "198.51.100.1", "protocol": "udp", "state": "open", "port": "161", "reason": "udp-response"},
            {"host": "198.51.100.2", "protocol": "tcp", "state": "closed", "count": "8", "reason": "aggregated"},
        ]
        observations.extend(
            {"host": f"198.51.100.{host}", "protocol": "udp", "state": "open|filtered",
             "port": str(port), "reason": "no-response"}
            for host in range(256) for port in (53, 123, 161)
        )
        run_dir = self.root / "runs" / "sample"
        run_dir.mkdir(parents=True)
        run = {
            "engagement": self.plan["engagement"], "case_id": case["id"],
            "case_fingerprint": fingerprint(case), "started_at": "2026-01-01",
            "source_ip": "192.0.2.8", "interface": "eth0", "status": "complete",
            "checks": [{"kind": "udp", "command": "nmap", "status": "complete",
                        "observations": observations}],
        }
        (run_dir / "run.json").write_text(json.dumps(run), encoding="utf-8")
        report = write_report({"engagement": self.plan["engagement"], "cases": [case]},
                              self.root, "test.example")
        text = commentary(report)
        self.assertIn("| 198.51.100.1 | ICMP echo reply; TCP open: 22, 80; UDP open: 161 |", text)
        self.assertIn("| 198.51.100.2 | TCP closed: 8 ports (aggregated) |", text)
        self.assertIn("Closed-port responses may originate from an intermediate device", text)
        self.assertIn("Plan notes provided by the tester, not verified by the tool:", text)
        self.assertIn("A temporary exception was reported.", text)
        self.assertIn("open|filtered", text)
        self.assertNotIn("198.51.100.255", text)
        self.assertLess(len(text), 4000)
        self.assertEqual(len(report["cases"][0]["observations"]), len(observations))
        self.assertIn(text, ET.parse(self.root / "report.xml").findtext(".//information"))

    def test_commentary_adapts_to_restricted_inconclusive_and_untested_cases(self):
        cases = [
            {**self.case, "id": "restricted"},
            {**self.case, "id": "inconclusive", "expected": "unknown", "udp_ports": [53]},
            {**self.case, "id": "allowed", "expected": "allowed"},
            {**self.case, "id": "incomplete"},
            {**self.case, "id": "untested"},
        ]
        echo = {"host": "198.51.100.1", "protocol": "icmp", "state": "echo-reply"}
        for case, status, observations in (
            (cases[0], "complete", []),
            (cases[1], "complete", [{"host": "127.0.0.1", "protocol": "icmp",
                                     "state": "unverified", "reason": "localhost-response"}]),
            (cases[2], "complete", [echo]),
            (cases[3], "incomplete", [echo]),
        ):
            run_dir = self.root / "runs" / case["id"]
            run_dir.mkdir(parents=True)
            run = {
                "engagement": self.plan["engagement"], "case_id": case["id"],
                "case_fingerprint": fingerprint(case), "started_at": "2026-01-01",
                "source_ip": "192.0.2.8", "status": status,
                "checks": [{"observations": observations}],
            }
            (run_dir / "run.json").write_text(json.dumps(run), encoding="utf-8")
        text = commentary(collect({"engagement": self.plan["engagement"], "cases": cases}, self.root))
        _, remaining = text.split("#### Data to POS", 1)
        restricted, remaining = remaining.split("#### Data to POS", 1)
        inconclusive, remaining = remaining.split("#### Data to POS", 1)
        allowed, remaining = remaining.split("#### Data to POS", 1)
        incomplete, untested = remaining.split("#### Data to POS", 1)
        self.assertIn("did not identify confirmed connectivity", restricted)
        self.assertIn("consistent with the planned restriction", restricted)
        self.assertIn("does not independently establish that traffic was blocked", restricted)
        self.assertIn("available results were inconclusive", inconclusive)
        self.assertIn("did not confirm an ICMP echo reply", inconclusive)
        self.assertIn("whether the selected services were accessible", inconclusive)
        self.assertNotIn("did not identify confirmed connectivity", inconclusive)
        self.assertIn("indicating that traffic", allowed)
        self.assertIn("The run was incomplete", incomplete)
        self.assertIn("ICMP echo reply", incomplete)
        self.assertNotIn("selected checks cannot be treated as fully performed", untested)
        self.assertIn("This path was not tested", untested)

    def test_restricted_commentary_uses_sample_format_and_evidence_limitations(self):
        case = {
            **self.case, "exclude": [], "udp_ports": [53, 123, 161],
            "notes": "The client reported a temporary exception.",
        }
        run = {"status": "complete", "source_ip": "192.0.2.8"}
        observations = [
            {"host": "198.51.100.1", "protocol": "udp", "state": "open|filtered", "port": "53"},
        ]
        report = {"cases": [{"case": case, "run": run, "outcome": "Restricted",
                              "observations": observations}]}
        text = commentary(report)
        self.assertTrue(text.startswith(
            "Representative connectivity testing was undertaken from the assessment host "
            "(`192.0.2.8`), located within the Data network (`192.0.2.0/24`)."
        ))
        self.assertIn("| Data (192.0.2.0/24) | POS (198.51.100.0/30) | Isolated | Restricted |", text)
        self.assertIn("#### Data to POS", text)
        self.assertIn("using ICMP, selected TCP ports and selected UDP ports.", text)
        self.assertIn("consistent with the planned restriction", text)
        self.assertIn("does not independently establish that traffic was blocked by the firewall", text)
        self.assertIn("traffic in the reverse direction, unless separately tested", text)
        self.assertIn("`open|filtered`", text)
        self.assertIn("Plan notes provided by the tester, not verified by the tool:", text)
        self.assertNotIn("Data, Voice or Security", text)

        case["expected"] = "allowed"
        self.assertNotIn("consistent with the planned restriction", commentary(report))

    def test_commentary_identifies_multiple_testing_positions(self):
        second = {**self.case, "id": "second", "source": "Voice",
                  "source_network": "203.0.113.0/24"}
        report = {"cases": [
            {"case": self.case, "run": {"status": "complete", "source_ip": "192.0.2.8"},
             "outcome": "Restricted", "observations": []},
            {"case": second, "run": {"status": "incomplete", "source_ip": "203.0.113.4"},
             "outcome": "Incomplete", "observations": []},
            {"case": {**self.case, "id": "untested", "source": "Security"},
             "run": None, "outcome": "Not tested", "observations": []},
        ]}
        text = commentary(report)
        self.assertIn("`192.0.2.8` in the Data network (`192.0.2.0/24`)", text)
        self.assertIn("`203.0.113.4` in the Voice network (`203.0.113.0/24`)", text)
        self.assertIn("was attempted from `203.0.113.4`", text)
        self.assertIn("#### Security to POS\n\nThis path was not tested", text)

    def test_commentary_limits_response_table_and_prioritises_positive_results(self):
        observations = [
            {"host": f"198.51.100.{host}", "protocol": "tcp", "state": "closed", "port": "80"}
            for host in range(1, 13)
        ]
        observations.append({"host": "198.51.100.13", "protocol": "tcp", "state": "open", "port": "443"})
        report = {
            "cases": [{
                "case": self.case, "outcome": "Connectivity observed",
                "run": {"status": "complete", "source_ip": "192.0.2.8"},
                "observations": observations,
            }],
        }
        text = commentary(report)
        self.assertIn("| 198.51.100.13 | TCP open: 443 |", text)
        self.assertEqual(text.count("| 198.51.100."), 10)
        self.assertIn("Additional responding destinations", text)

        report["cases"][0]["observations"] = [
            {"host": "198.51.100.1", "protocol": "tcp", "state": "open", "port": str(port)}
            for port in range(1, 13)
        ]
        text = commentary(report)
        self.assertIn("TCP open: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, and others (see evidence)", text)
        self.assertNotIn(", 11", text)

    def test_commentary_table_escapes_network_labels(self):
        plan = copy.deepcopy(self.plan)
        plan["cases"][0]["source"] = "Data | Office\nNetwork"
        plan["cases"][0]["notes"] = "Client supplied policy context"
        draft = narrative(collect(plan, self.root))
        self.assertIn(r"Data \| Office Network (192.0.2.0/24)", draft)
        self.assertIn("Plan notes provided by the tester, not verified by the tool:", draft)
        self.assertIn("- data-pos: Client supplied policy context", draft)

    def test_html_escapes_plan_fields(self):
        plan = copy.deepcopy(self.plan)
        plan["engagement"] = "<script>alert(1)</script>"
        plan["cases"][0]["source"] = "</textarea><script>alert(1)</script>"
        plan["cases"][0]["notes"] = "[unsafe](javascript:alert(1)) ![tracker](https://example.test/a.png)"
        report_html = render_html(collect(plan, self.root))
        self.assertNotIn("<script>alert(1)</script>", report_html)
        self.assertIn("&lt;script&gt;", report_html)
        self.assertNotIn('href="javascript:', report_html)
        self.assertNotIn("<img", report_html)

    def test_html_has_separate_copyable_sections_before_evidence(self):
        report = collect(self.plan, self.root)
        report_html = render_html(report)
        self.assertLess(report_html.index("<h2>Technical Commentary</h2>"),
                        report_html.index("<h2>Remediation</h2>"))
        self.assertLess(report_html.index("<h2>Remediation</h2>"),
                        report_html.index("<h2>Evidence and coverage</h2>"))
        for key, expected in (("commentary", commentary(report)), ("remediation", remediation())):
            with self.subTest(section=key):
                self.assertIn(f'data-copy="{key}"', report_html)
                match = re.search(rf'<textarea id="{key}"[^>]*>(.*?)</textarea>', report_html, re.DOTALL)
                self.assertIsNotNone(match)
                self.assertEqual(html.unescape(match.group(1)), expected)
        self.assertIn('data-copy="all"', report_html)
        self.assertEqual(report_html.count("<table>"), 1)
        self.assertNotIn("Review and tailor this draft before including it in a report.", report_html)
        self.assertIn("<h3>References</h3>", report_html)
        self.assertIn('href="https://nmap.org/book/man-port-scanning-basics.html"', report_html)

    def test_run_exports_xml_and_validates_hostname_before_scanning(self):
        output = self.root / "out"
        with patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(cli.main(["run", str(self.plan_path), "--case", "1",
                                       "--output", str(output), "--csacyber"]), 1)
        self.assertFalse(output.exists())
        with patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.cli.commands", return_value=[]), \
             patch("segmentation_audit.cli.execute", return_value=(self.root, {"checks": []})):
            self.assertEqual(cli.main(["run", str(self.plan_path), "--case", "1",
                                       "--output", str(output), "--csacyber",
                                       "--hostname", "test.example"]), 0)
        self.assertEqual(ET.parse(output / "report.xml").find(".//vulnerability").get("id"), "SC-1874")
        self.assertTrue((output / "report.html").exists())
        self.assertFalse((output / "report.json").exists())
        self.assertFalse((output / "commentary.md").exists())
        help_text = cli.parser()._subparsers._group_actions[0].choices["run"].format_help()
        self.assertIn("--csacyber", help_text)
        self.assertIn("--hostname", help_text)

    def test_run_automatically_reports_completed_and_incomplete_evidence(self):
        output = self.root / "out"

        def fake_nmap(args, cwd, **kwargs):
            kind = "icmp" if "-sn" in args else "tcp"
            (Path(cwd) / f"{kind}.xml").write_text(
                ICMP_XML if kind == "icmp" else TCP_XML, encoding="utf-8"
            )
            return SimpleNamespace(returncode=0, stdout="evidence", stderr="")

        args = ["run", str(self.plan_path), "--case", "1", "--output", str(output)]
        with patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.subprocess.run", side_effect=fake_nmap):
            self.assertEqual(cli.main(args), 0)
        report = json.loads((output / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["cases"][0]["outcome"], "Connectivity observed")
        self.assertTrue((output / "report.html").exists())
        self.assertFalse((output / "commentary.md").exists())
        self.assertFalse((output / "report.xml").exists())

        failure = SimpleNamespace(returncode=1, stdout="", stderr="insufficient privileges")
        with patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.subprocess.run", return_value=failure):
            self.assertEqual(cli.main(args), 1)
        report = json.loads((output / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["cases"][0]["outcome"], "Incomplete")
        self.assertIn("Nmap icmp failed", report["cases"][0]["run"]["error"])

    def test_existing_unselected_report_files_are_preserved_and_flagged(self):
        for hostname, unused in (("test.example", "report.json"), (None, "report.xml")):
            output = self.root / ("xml" if hostname else "json")
            output.mkdir()
            for name in ("report.json", "report.xml", "commentary.md"):
                (output / name).write_text("previous report", encoding="utf-8")
            text = io.StringIO()
            with self.subTest(hostname=hostname), \
                 patch("segmentation_audit.cli.console", Console(file=text)):
                cli.generate_report(self.plan, output, hostname)
                self.assertEqual((output / unused).read_text(encoding="utf-8"), "previous report")
                self.assertEqual((output / "commentary.md").read_text(encoding="utf-8"),
                                 "previous report")

    def test_report_failure_is_not_reported_as_success(self):
        with patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.cli.commands", return_value=[]), \
             patch("segmentation_audit.cli.execute", return_value=(self.root, {"checks": []})), \
             patch("segmentation_audit.cli.write_report", side_effect=OSError("disk full")):
            self.assertEqual(cli.main(["run", str(self.plan_path), "--case", "1"]), 1)

    def test_interrupted_run_updates_report(self):
        output = self.root / "out"
        with patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.shutil.which", return_value="nmap"), \
             patch("segmentation_audit.scan.verify_routes", return_value=("192.0.2.8", "eth0")), \
             patch("segmentation_audit.scan.subprocess.run", side_effect=KeyboardInterrupt):
            self.assertEqual(cli.main(["run", str(self.plan_path), "--case", "1",
                                       "--output", str(output)]), 130)
        report = json.loads((output / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["cases"][0]["outcome"], "Incomplete")

    def test_interactive_plan_creation_and_no_overwrite(self):
        destination = self.root / "created.json"
        answers = iter([
            "Engagement", "Data", "192.0.2.0/24", "y", "POS",
            "198.51.100.0/30", "n", "1", "2", "198.51.100.3",
            "1", "y", "y", "443,445", "n", "20", "Example", "n",
        ])
        with patch("sys.stdin.isatty", return_value=True), \
             patch("segmentation_audit.cli.console", Console(file=io.StringIO())) as output, \
             patch("builtins.input", side_effect=lambda _: next(answers)):
            self.assertEqual(cli.main(["plan", str(destination)]), 0)
        self.assertIn("Assessment Matrix", output.file.getvalue())
        self.assertIn("Case 1 (data-to-pos)", output.file.getvalue())
        plan = load_plan(destination)
        self.assertEqual(plan["cases"][0]["tcp_ports"], [443, 445])
        self.assertEqual(plan["cases"][0]["exclude"], ["198.51.100.3"])
        with patch("sys.stdin.isatty", return_value=True):
            self.assertEqual(cli.main(["plan", str(destination)]), 1)
        self.assertEqual(load_plan(destination), plan)
        output = io.StringIO()
        with patch("segmentation_audit.cli.console", Console(file=output)):
            self.assertEqual(cli.main(["plan", "--show", str(destination)]), 0)
        self.assertIn("Case 1 (data-to-pos)", output.getvalue())

    def test_interactive_default_ports_and_icmp_only(self):
        destination = self.root / "created.json"
        answers = iter([
            "Engagement", "Data", "192.0.2.0/24", "y", "POS", "198.51.100.0/30", "n",
            "1", "2", "", "1", "", "", "", "", "", "", "", "",
            "1", "2", "", "1", "y", "n", "n", "20", "", "n",
        ])
        output = io.StringIO()
        styled_console = Console(file=output, force_terminal=True, color_system="standard", width=120)
        with patch("sys.stdin.isatty", return_value=True), \
             patch("segmentation_audit.cli.console", styled_console), \
             patch("builtins.input", side_effect=lambda _: next(answers)):
            self.assertEqual(cli.main(["plan", str(destination)]), 0)
        cases = load_plan(destination)["cases"]
        self.assertTrue(cases[0]["icmp"])
        self.assertEqual(cases[0]["tcp_ports"], [22, 80, 443, 445, 1433, 3389, 8080, 8443])
        self.assertEqual(cases[0]["udp_ports"], [53, 123, 161])
        self.assertEqual(cases[0]["max_rate"], 20)
        self.assertEqual(cases[1]["tcp_ports"], [])
        self.assertEqual(cases[1]["udp_ports"], [])
        self.assertEqual([case["id"] for case in cases], ["data-to-pos", "data-to-pos-2"])
        self.assertIn("\x1b[", output.getvalue())
        self.assertIn("Default TCP ports:", output.getvalue())
        self.assertIn("Run ICMP echo discovery? (Y/n)", output.getvalue())
        self.assertIn("Run TCP checks? (Y/n)", output.getvalue())
        self.assertIn("Run UDP checks? (Y/n)", output.getvalue())
        self.assertIn("Add another directed test? (Y/n)", output.getvalue())
        self.assertIn("[!]", output.getvalue())
        self.assertIn("UDP scans require privileges", output.getvalue())
        self.assertIn("Approved Nmap maximum rate (packets/s; default 20)", output.getvalue())
        self.assertIn("[Networks]", output.getvalue())
        self.assertIn("[Checks]", output.getvalue())
        self.assertIn("\n\n", output.getvalue())

    def test_plan_uses_default_filename(self):
        directory = self.root / "new-engagement"
        directory.mkdir()
        destination = directory / "plan.json"
        answers = iter([
            "Engagement", "Data", "192.0.2.0/24", "y", "POS", "198.51.100.0/30", "n",
            "1", "2", "", "1", "n", "y", "443", "n", "20", "", "n",
        ])
        previous = Path.cwd()
        try:
            os.chdir(directory)
            with patch("sys.stdin.isatty", return_value=True), \
                 patch("builtins.input", side_effect=lambda _: next(answers)):
                self.assertEqual(cli.main(["plan"]), 0)
        finally:
            os.chdir(previous)
        self.assertEqual(load_plan(destination)["cases"][0]["id"], "data-to-pos")

    def test_help_is_coloured_and_retains_options(self):
        env = os.environ.copy()
        env.pop("NO_COLOR", None)
        env["FORCE_COLOR"] = "1"
        env["TERM"] = "xterm"
        for args, expected in ((["--help"], "plan"), (["plan", "--help"], "plan.json"),
                               (["run", "--help"], "--case")):
            with self.subTest(args=args):
                result = subprocess.run(
                    [sys.executable, "-m", "segmentation_audit.cli", *args],
                    cwd=ROOT, env=env, capture_output=True, text=True, check=True,
                )
                self.assertIn("\x1b[", result.stdout)
                self.assertIn(expected, result.stdout)
        env.pop("FORCE_COLOR")
        env["NO_COLOR"] = "1"
        result = subprocess.run(
            [sys.executable, "-m", "segmentation_audit.cli", "--help"],
            cwd=ROOT, env=env, capture_output=True, text=True, check=True,
        )
        self.assertNotIn("\x1b[", result.stdout)
        self.assertIn("plan", result.stdout)

    def test_commands_use_default_or_explicit_plan_file(self):
        parser = cli.parser()
        for command in ("plan", "run"):
            options = ["--case", "data-to-pos"] if command == "run" else []
            with self.subTest(command=command):
                self.assertEqual(parser.parse_args([command, *options]).plan, "plan.json")
                self.assertEqual(parser.parse_args([command, "other.json", *options]).plan, "other.json")
                help_text = parser._subparsers._group_actions[0].choices[command].format_help()
                self.assertIn("PLAN_FILE", help_text)
                self.assertIn("plan.json", help_text)

    def test_run_selects_numbered_case_and_displays_original_number(self):
        second = {**self.case, "id": "second", "destination": "Second"}
        self.plan["cases"].append(second)
        self.plan_path.write_text(json.dumps(self.plan), encoding="utf-8")
        for selection in ("2", "second"):
            output = io.StringIO()
            with self.subTest(selection=selection), \
                 patch("segmentation_audit.cli.console", Console(file=output, width=160)), \
                 patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")) as route, \
                 patch("segmentation_audit.cli.commands", return_value=[]), \
                 patch("segmentation_audit.cli.execute", return_value=(self.root, {"checks": []})):
                self.assertEqual(cli.main(["run", str(self.plan_path), "--case", selection,
                                            "--output", str(self.root)]), 0)
                self.assertEqual(route.call_args.args[0]["id"], "second")
                self.assertRegex(output.getvalue(), r"│ 2\s+│ Data")
                self.assertIn("Case 2 (second): ICMP; TCP 443", output.getvalue())
                self.assertNotRegex(output.getvalue(), r"\n[ \t]*\n[ \t]*\n")
        with patch("segmentation_audit.cli.verify_routes") as route:
            self.assertEqual(cli.main(["run", str(self.plan_path), "--case", "0"]), 1)
            route.assert_not_called()
            self.assertEqual(cli.main(["run", str(self.plan_path), "--case", "3"]), 1)
            route.assert_not_called()

    def test_case_numbers_do_not_collide_with_legacy_numeric_case_ids(self):
        first = {**self.case, "id": "other"}
        second = {**self.case, "id": "1"}
        plan = {"engagement": self.plan["engagement"], "cases": [first, second]}
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        output = io.StringIO()
        with patch("segmentation_audit.cli.console", Console(file=output, width=160)):
            self.assertEqual(cli.main(["plan", str(self.plan_path), "--show"]), 0)
        self.assertIn("2 (other)", output.getvalue())
        self.assertIn("3 (1)", output.getvalue())
        for selection, expected in (("1", "1"), ("2", "other"), ("3", "1")):
            with self.subTest(selection=selection), \
                 patch("segmentation_audit.cli.verify_routes", return_value=("192.0.2.8", "eth0")) as route, \
                 patch("segmentation_audit.cli.commands", return_value=[]), \
                 patch("segmentation_audit.cli.execute", return_value=(self.root, {"checks": []})):
                self.assertEqual(cli.main(["run", str(self.plan_path), "--case", selection,
                                            "--output", str(self.root)]), 0)
                self.assertEqual(route.call_args.args[0]["id"], expected)

    def test_matrix_keeps_typical_cases_on_one_line_and_shows_full_checks(self):
        cases = []
        for name, network in (("data", "192.0.2.0/24"), ("voice", "198.51.100.0/24"),
                              ("security", "203.0.113.0/24")):
            cases.append({
                **self.case, "id": f"{name}-to-pos", "source": name.capitalize(),
                "source_network": network, "destination": "POS", "targets": "198.51.100.1",
                "tcp_ports": [22, 80, 443, 445, 1433, 3389, 8080, 8443],
                "udp_ports": [53, 123, 161],
            })
        output = io.StringIO()
        with patch("segmentation_audit.cli.console", Console(file=output, width=120, legacy_windows=False)):
            cli.show_plan({"engagement": "Example", "cases": cases})
        text = output.getvalue()
        self.assertTrue(text.startswith("[Example: Assessment Matrix]\n"))
        self.assertNotIn("Engagement: Example", text)
        rows = [line for line in text.splitlines() if line.startswith("│")]
        self.assertEqual(len(rows), 3)
        for number, line in enumerate(rows, start=1):
            self.assertRegex(line, rf"│ {number}\s+│")
            self.assertIn("ICMP; TCP; UDP", line)
        for number, name in enumerate(("data", "voice", "security"), start=1):
            self.assertIn(
                f"Case {number} ({name}-to-pos): ICMP; "
                "TCP 22,80,443,445,1433,3389,8080,8443; UDP 53,123,161",
                text,
            )
        output = io.StringIO()
        with patch("segmentation_audit.cli.console", Console(file=output, width=120, legacy_windows=False)):
            cli.show_plan(load_plan(ROOT / "example-plan.json"))
        rows = [line for line in output.getvalue().splitlines() if line.startswith("│")]
        self.assertEqual(len(rows), 2)

    def test_interactive_plan_retries_only_the_invalid_field(self):
        destination = self.root / "retry.json"
        answers = iter([
            "Engagement", "Data", "bad-cidr", "192.0.2.0/24", "y",
            "POS", "198.51.100.0/30", "n",
            "unknown", "0", "3", "1", "", "3", "2", "203.0.113.1", "",
            "maybe", "0", "4", "1", "?", "n", "y", "bad-port", "443",
            "y", "53,53", "53", "bad-rate", "0", "10001", "20", "Example", "n",
        ])
        with patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", side_effect=lambda _: next(answers)):
            self.assertEqual(cli.main(["plan", str(destination)]), 0)
        case = load_plan(destination)["cases"][0]
        self.assertEqual(case["id"], "data-to-pos")
        self.assertEqual(case["source_network"], "192.0.2.0/24")
        self.assertEqual(case["tcp_ports"], [443])
        self.assertEqual(case["udp_ports"], [53])
        self.assertEqual(case["max_rate"], 20)
        self.assertEqual(case["notes"], "Example")

    def test_interactive_numbered_choices_map_to_networks_and_expected_access(self):
        destination = self.root / "choices.json"
        answers = iter([
            "Engagement", "Data VLAN", "192.0.2.0/24", "",
            "POS VLAN", "198.51.100.0/30", "n",
            "0", "1", "2", "", "maybe", "1", "y", "n", "n", "20", "", "y",
            "2", "1", "", "2", "y", "n", "n", "20", "", "y",
            "1", "2", "", "3", "y", "n", "n", "20", "", "n",
        ])
        output = io.StringIO()

        def answer(prompt):
            value = next(answers)
            output.write(prompt + value + "\n")
            return value

        with patch("sys.stdin.isatty", return_value=True), \
             patch("sys.stderr", output), \
             patch("segmentation_audit.cli.console", Console(file=output, width=120, legacy_windows=False)), \
             patch("builtins.input", side_effect=answer):
            self.assertEqual(cli.main(["plan", str(destination)]), 0)
        cases = load_plan(destination)["cases"]
        self.assertEqual([case["expected"] for case in cases], ["isolated", "allowed", "unknown"])
        self.assertEqual((cases[0]["source"], cases[0]["destination"]), ("Data VLAN", "POS VLAN"))
        self.assertEqual((cases[1]["source_network"], cases[1]["targets"]),
                         ("198.51.100.0/30", "192.0.2.0/24"))
        text = output.getvalue()
        self.assertIn("Add another network? (Y/n)", text)
        self.assertRegex(text, r"ID\s+┃ Network\s+┃ IPv4 address / CIDR")
        self.assertRegex(text, r"1\s+│ Data VLAN\s+│ 192\.0\.2\.0/24")
        self.assertRegex(text, r"2\s+│ POS VLAN\s+│ 198\.51\.100\.0/30")
        self.assertIn("  1. Data VLAN\n  2. POS VLAN", text)
        self.assertIn("  1. Isolated\n  2. Allowed\n  3. Unknown", text)
        self.assertNotIn("Expected access (", text)
        self.assertNotRegex(text, r"\n[ \t]*\n[ \t]*\n")

    def test_section_has_one_blank_line_after_prompt(self):
        for label, value, title in (
            ("Engagement name", "Engagement", "Networks"),
            ("Select an option", "1", "Checks"),
        ):
            output = io.StringIO()

            def answer(prompt):
                output.write(prompt + value + "\n")
                return value

            with self.subTest(section=title), \
                 patch("segmentation_audit.cli.console", Console(file=output)), \
                 patch("builtins.input", side_effect=answer):
                cli.prompt(label)
                cli.section(title)
            self.assertIn(f"  > {value}\n\n[{title}]\n\n", output.getvalue())


if __name__ == "__main__":
    unittest.main()
