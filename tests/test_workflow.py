import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from segmentation_audit import cli
from segmentation_audit.plan import AuditError, fingerprint, load_plan, targets_for, validate_case
from segmentation_audit.report import collect, render_html, write_report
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

    def test_nmap_status_is_not_a_response_and_closed_aggregation_is_recorded(self):
        xml = self.root / "scan.xml"
        xml.write_text(NO_RESPONSE_XML, encoding="utf-8")
        self.assertEqual(parse_nmap(xml, "tcp"), [])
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
        self.assertIn("443/tcp open", findings[0].findtext("information"))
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
        self.assertIn("not tested", xml.findtext(".//information"))
        self.assertIn("where completed", xml.findtext(".//information"))
        self.assertIn("SC-1874 - Network Segregation Review", render_html(report))

    def test_html_escapes_plan_fields(self):
        plan = copy.deepcopy(self.plan)
        plan["engagement"] = "<script>alert(1)</script>"
        plan["cases"][0]["source"] = "</textarea><script>alert(1)</script>"
        html = render_html(collect(plan, self.root))
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_csacyber_cli_exports_xml_and_requires_hostname(self):
        output = self.root / "out"
        with patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(cli.main(["report", str(self.plan_path), "--output", str(output),
                                       "--csacyber"]), 1)
        self.assertFalse(output.exists())
        self.assertEqual(cli.main(["report", str(self.plan_path), "--output", str(output),
                                   "--csacyber", "--hostname", "test.example"]), 0)
        self.assertEqual(ET.parse(output / "report.xml").find(".//vulnerability").get("id"), "SC-1874")
        self.assertTrue((output / "report.json").exists())
        self.assertNotIn("--csacyber", cli.parser()._subparsers._group_actions[0].choices["report"].format_help())

    def test_interactive_plan_creation_and_no_overwrite(self):
        destination = self.root / "created.json"
        answers = iter([
            "Engagement", "data-pos", "Data", "192.0.2.0/24", "POS",
            "198.51.100.0/30", "198.51.100.3", "isolated", "y",
            "443,445", "20", "Example", "n",
        ])
        with patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", side_effect=lambda _: next(answers)):
            self.assertEqual(cli.main(["init", str(destination)]), 0)
        plan = load_plan(destination)
        self.assertEqual(plan["cases"][0]["tcp_ports"], [443, 445])
        self.assertEqual(plan["cases"][0]["exclude"], ["198.51.100.3"])
        with patch("sys.stdin.isatty", return_value=True):
            self.assertEqual(cli.main(["init", str(destination)]), 1)
        self.assertEqual(load_plan(destination), plan)

    def test_init_uses_default_filename(self):
        directory = self.root / "new-engagement"
        directory.mkdir()
        destination = directory / "plan.json"
        answers = iter([
            "Engagement", "data-pos", "Data", "192.0.2.0/24", "POS",
            "198.51.100.0/30", "", "isolated", "n", "443", "20", "", "n",
        ])
        previous = Path.cwd()
        try:
            os.chdir(directory)
            with patch("sys.stdin.isatty", return_value=True), \
                 patch("builtins.input", side_effect=lambda _: next(answers)):
                self.assertEqual(cli.main(["init"]), 0)
        finally:
            os.chdir(previous)
        self.assertEqual(load_plan(destination)["cases"][0]["id"], "data-pos")

    def test_help_is_coloured_and_retains_options(self):
        env = os.environ.copy()
        env.pop("NO_COLOR", None)
        env["FORCE_COLOR"] = "1"
        env["TERM"] = "xterm"
        for args, expected in ((["--help"], "init"), (["init", "--help"], "plan.json"),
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
        self.assertIn("init", result.stdout)

    def test_interactive_plan_retries_invalid_case(self):
        destination = self.root / "retry.json"
        answers = iter([
            "Engagement",
            "first", "Data", "192.0.2.0/24", "POS", "198.51.100.0/30",
            "", "isolated", "n", "bad-port",
            "second", "Data", "192.0.2.0/24", "POS", "198.51.100.0/30",
            "", "isolated", "n", "443", "20", "", "n",
        ])
        with patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", side_effect=lambda _: next(answers)):
            self.assertEqual(cli.main(["init", str(destination)]), 0)
        self.assertEqual(load_plan(destination)["cases"][0]["id"], "second")


if __name__ == "__main__":
    unittest.main()
