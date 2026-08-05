"""Unit tests for the Nmap scanner (fake nmap module)."""
import sys
import unittest
from unittest.mock import patch

from pentest_framework.scanner import NmapScanner

from .fakes import fake_nmap_module, open_port


def _sample_hosts():
    return {
        "10.0.0.5": {
            "state": "up",
            "hostnames": ["victim.example.org"],
            "osmatch": [{"name": "Linux 4.15", "accuracy": "89"}],
            "protocols": {
                "tcp": {
                    22: open_port("ssh", "OpenSSH", "7.4"),
                    80: open_port(
                        "http", "nginx", "1.18.0",
                        scripts={
                            "vulners": (
                                "\n  cpe:/a:nginx:nginx:1.18.0:\n"
                                "    CVE-2021-23017\t8.8\thttps://vulners.com/cve/CVE-2021-23017\n"
                            )
                        },
                    ),
                    445: open_port(
                        "microsoft-ds",
                        scripts={
                            "smb-vuln-ms17-010": (
                                "\n  State: VULNERABLE\n"
                                "  IDs:  CVE-2017-0143\n"
                                "  Risk factor: HIGH\n"
                            )
                        },
                    ),
                    23: {"state": "closed", "name": "telnet", "product": "",
                         "version": "", "extrainfo": "", "cpe": "", "script": {}},
                }
            },
        }
    }


class NmapScannerTest(unittest.TestCase):
    def setUp(self):
        self.fake = fake_nmap_module(_sample_hosts())

    def test_scan_parses_hosts_services_and_os(self):
        with patch.dict(sys.modules, {"nmap": self.fake}):
            results = NmapScanner().scan("10.0.0.5")

        self.assertEqual(results.target, "10.0.0.5")
        self.assertEqual(results.host_count, 1)
        host = results.hosts[0]
        self.assertEqual(host.ip, "10.0.0.5")
        self.assertEqual(host.hostnames, ["victim.example.org"])
        self.assertEqual(host.os_name, "Linux 4.15")
        self.assertEqual(host.os_accuracy, 89)
        self.assertEqual(host.open_ports, [22, 80, 445])  # closed 23 excluded

    def test_scan_extracts_vulnerabilities(self):
        with patch.dict(sys.modules, {"nmap": self.fake}):
            results = NmapScanner().scan("10.0.0.5")

        vulns = results.all_vulnerabilities
        self.assertEqual(len(vulns), 2)

        by_source = {v.source: v for v in vulns}
        vulners = by_source["nmap:vulners"]
        self.assertEqual(vulners.severity, "high")  # 8.8
        self.assertEqual(vulners.score, 8.8)
        self.assertIn("CVE-2021-23017", vulners.refs)
        self.assertEqual(vulners.port, 80)

        ms17 = by_source["nmap:smb-vuln-ms17-010"]
        self.assertEqual(ms17.severity, "high")
        self.assertIn("CVE-2017-0143", ms17.refs)
        self.assertEqual(ms17.port, 445)

    def test_scan_arguments_include_vuln_scripts(self):
        with patch.dict(sys.modules, {"nmap": self.fake}):
            results = NmapScanner().scan("10.0.0.5")
        self.assertIn("--script vulners,vuln", results.scan_arguments)

    def test_vuln_scripts_can_be_disabled(self):
        with patch.dict(sys.modules, {"nmap": self.fake}):
            results = NmapScanner(vuln_scripts=False).scan("10.0.0.5")
        self.assertNotIn("--script", results.scan_arguments)

    def test_not_vulnerable_script_is_ignored(self):
        hosts = {
            "10.0.0.6": {
                "state": "up",
                "hostnames": [],
                "protocols": {
                    "tcp": {
                        445: open_port(
                            "microsoft-ds",
                            scripts={"smb-vuln-ms17-010": "\n  State: NOT VULNERABLE\n"},
                        )
                    }
                },
            }
        }
        with patch.dict(sys.modules, {"nmap": fake_nmap_module(hosts)}):
            results = NmapScanner().scan("10.0.0.6")
        self.assertEqual(len(results.all_vulnerabilities), 0)


if __name__ == "__main__":
    unittest.main()
