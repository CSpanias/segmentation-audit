import os
import json
import shutil
import socket
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from segmentation_audit.cli import main


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    os.environ.get("SEGMENTATION_AUDIT_INTEGRATION") == "1"
    and shutil.which("nmap") and shutil.which("ip"),
    "Set SEGMENTATION_AUDIT_INTEGRATION=1 on Linux with Nmap and iproute2.",
)
class KaliIntegrationTests(unittest.TestCase):
    def test_tcp_scan_of_own_local_listener(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as output, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            case = {
                "id": "local", "source": "Loopback", "source_network": "127.0.0.1/32",
                "destination": "Local test listener", "targets": "127.0.0.1/32",
                "exclude": [], "expected": "allowed", "icmp": True, "tcp_ports": [port],
                "max_rate": 20,
            }
            plan_path = Path(output) / "plan.json"
            plan_path.write_text(json.dumps({
                "engagement": "Local integration test", "cases": [case],
            }), encoding="utf-8")
            self.assertEqual(main(["run", str(plan_path), "--case", "local", "--output",
                                   output, "--yes", "--csacyber", "--hostname", "test.example"]), 0)
            self.assertTrue((Path(output) / "report.xml").exists())
            self.assertFalse((Path(output) / "report.json").exists())
            text = ET.parse(Path(output) / "report.xml").findtext(".//information")
            self.assertIn("Connectivity observed", text)
            run = json.loads(next((Path(output) / "runs").glob("*/run.json")).read_text(encoding="utf-8"))
            self.assertIn(str(port), [
                item.get("port") for check in run["checks"] for item in check["observations"]
            ])
            self.assertEqual([check["kind"] for check in run["checks"]], ["icmp", "tcp"])

    @unittest.skipUnless(
        os.environ.get("SEGMENTATION_AUDIT_UDP_INTEGRATION") == "1",
        "Set SEGMENTATION_AUDIT_UDP_INTEGRATION=1 with UDP scan privileges.",
    )
    def test_udp_scan_of_own_local_listener(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as output, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(0.2)
            port = listener.getsockname()[1]
            stop = threading.Event()

            def respond():
                while not stop.is_set():
                    try:
                        _, address = listener.recvfrom(1024)
                    except socket.timeout:
                        continue
                    listener.sendto(b"response", address)

            thread = threading.Thread(target=respond)
            thread.start()
            try:
                case = {
                    "id": "local-udp", "source": "Loopback", "source_network": "127.0.0.1/32",
                    "destination": "Local UDP listener", "targets": "127.0.0.1/32",
                    "exclude": [], "expected": "allowed", "icmp": False, "tcp_ports": [],
                    "udp_ports": [port], "max_rate": 20,
                }
                plan = Path(output) / "plan.json"
                plan.write_text(json.dumps({"engagement": "Local test", "cases": [case]}),
                                encoding="utf-8")
                self.assertEqual(main(["run", str(plan), "--case", "local-udp",
                                       "--output", output, "--yes"]), 0)
                report = json.loads((Path(output) / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(report["cases"][0]["outcome"], "Connectivity observed")
                self.assertEqual(report["cases"][0]["observations"][0]["protocol"], "udp")
            finally:
                stop.set()
                thread.join()
