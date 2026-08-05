"""Unit tests for the report generator."""
import json
import tempfile
import unittest
from pathlib import Path

from pentest_framework.config import ReportConfig
from pentest_framework.exploit_matcher import ExploitCandidate
from pentest_framework.metasploit import AttemptResult
from pentest_framework.models import Host, ScanResults, Service, Vulnerability
from pentest_framework.report import ReportGenerator, safe_filename


def _sample_data():
    host = Host(
        ip="10.0.0.5",
        hostnames=["victim.example.org"],
        os_name="Linux 4.15",
        os_accuracy=89,
        services=[
            Service(host="10.0.0.5", port=22, name="ssh", product="OpenSSH", version="7.4"),
            Service(host="10.0.0.5", port=445, name="microsoft-ds"),
        ],
        vulnerabilities=[
            Vulnerability(
                source="nmap:smb-vuln-ms17-010", title="MS17-010 EternalBlue",
                severity="high", refs=["CVE-2017-0143"], host="10.0.0.5", port=445,
            )
        ],
    )
    scan = ScanResults(target="10.0.0.5", hosts=[host])
    candidates = [
        ExploitCandidate(
            module="exploit/windows/smb/ms17_010_eternalblue", host="10.0.0.5",
            port=445, service="microsoft-ds", match_reason="microsoft-ds on 10.0.0.5:445",
            confidence=5, description="MS17-010 EternalBlue SMB RCE",
        )
    ]
    attempts = [
        AttemptResult(
            module="exploit/windows/smb/ms17_010_eternalblue", module_type="exploit",
            host="10.0.0.5", port=445, status="success", session_id="1",
            detail="Session opened", duration_seconds=12.3,
        )
    ]
    return scan, candidates, attempts


class ReportGeneratorTest(unittest.TestCase):
    def _generate(self, formats):
        tmp = tempfile.mkdtemp()
        cfg = ReportConfig(output_dir=tmp, formats=formats)
        scan, candidates, attempts = _sample_data()
        paths = ReportGenerator(cfg).generate("10.0.0.5", scan, candidates, attempts)
        return tmp, paths

    def test_generates_all_formats(self):
        tmp, paths = self._generate(["html", "json", "markdown"])
        for fmt in ("html", "json", "markdown"):
            self.assertIn(fmt, paths)
            self.assertTrue(Path(paths[fmt]).exists())
        self.assertEqual(Path(paths["html"]).name, "10.0.0.5.html")

    def test_html_contains_key_sections(self):
        _, paths = self._generate(["html"])
        content = Path(paths["html"]).read_text(encoding="utf-8")
        for needle in ("Summary", "Target Information", "Open Ports", "Vulnerabilities Discovered",
                       "Exploitation", "Recommendations", "MS17-010", "ms17_010_eternalblue",
                       "Session opened"):
            self.assertIn(needle, content)

    def test_json_is_structured(self):
        _, paths = self._generate(["json"])
        data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        self.assertEqual(data["summary"]["hosts_up"], 1)
        self.assertEqual(data["summary"]["sessions"], ["1"])
        self.assertEqual(data["summary"]["exploits_successful"], 1)
        self.assertEqual(len(data["vulnerabilities"]), 1)
        self.assertEqual(len(data["recommendations"]), 4)  # compromise + patch + ssh + smb hardening

    def test_recommendations_rank_critical_first(self):
        _, paths = self._generate(["json"])
        data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        self.assertEqual(data["recommendations"][0]["severity"], "critical")  # session compromise
        self.assertIn("Compromise", data["recommendations"][0]["category"])

    def test_markdown_contains_target(self):
        _, paths = self._generate(["markdown"])
        content = Path(paths["markdown"]).read_text(encoding="utf-8")
        self.assertIn("10.0.0.5", content)
        self.assertIn("## Recommendations", content)

    def test_no_attempts_render_gracefully(self):
        tmp = tempfile.mkdtemp()
        scan, candidates, _ = _sample_data()
        cfg = ReportConfig(output_dir=tmp, formats=["html"])
        paths = ReportGenerator(cfg).generate("10.0.0.5", scan, candidates, [])
        content = Path(paths["html"]).read_text(encoding="utf-8")
        self.assertIn("Exploitation was not run", content)


class SafeFilenameTest(unittest.TestCase):
    def test_sanitizes(self):
        self.assertEqual(safe_filename("10.0.0.5"), "10.0.0.5")
        self.assertEqual(safe_filename("https://scanme.example.org:8080"), "https_scanme.example.org_8080")
        self.assertEqual(safe_filename("../..//"), "target")


if __name__ == "__main__":
    unittest.main()
