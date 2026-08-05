"""Unit tests for the assessment pipeline orchestrator."""
import unittest
from unittest.mock import MagicMock, patch

from pentest_framework.config import AppConfig
from pentest_framework.runner import AssessmentRunner


class AssessmentRunnerTest(unittest.TestCase):
    def _config(self):
        config = AppConfig()
        config.exploitation.enabled = True
        return config

    def test_full_pipeline(self):
        fake_scan = MagicMock()
        fake_scan.scan.return_value = MagicMock(open_port_count=3, all_vulnerabilities=[])
        fake_scan.scan.return_value.hosts = []

        fake_matcher = MagicMock()
        fake_matcher.match.return_value = [MagicMock()]  # one candidate

        fake_engine = MagicMock()
        fake_engine.run.return_value = []

        fake_report = MagicMock()
        fake_report.generate.return_value = {"html": "/tmp/r.html"}

        with patch("pentest_framework.runner.NmapScanner", return_value=fake_scan), \
             patch("pentest_framework.runner.ExploitMatcher", return_value=fake_matcher), \
             patch("pentest_framework.runner.ExploitationEngine", return_value=fake_engine), \
             patch("pentest_framework.runner.ReportGenerator", return_value=fake_report):
            result = AssessmentRunner(self._config()).assess_target("10.0.0.5")

        fake_scan.scan.assert_called_once_with("10.0.0.5")
        fake_matcher.match.assert_called_once()
        fake_engine.run.assert_called_once()
        fake_report.generate.assert_called_once()
        self.assertEqual(result["reports"], {"html": "/tmp/r.html"})

    def test_skip_exploits_does_not_touch_msf(self):
        fake_scan = MagicMock()
        fake_scan.scan.return_value = MagicMock(open_port_count=1, all_vulnerabilities=[])
        fake_scan.scan.return_value.hosts = []

        fake_report = MagicMock()
        fake_report.generate.return_value = {}

        with patch("pentest_framework.runner.NmapScanner", return_value=fake_scan), \
             patch("pentest_framework.runner.ExploitationEngine") as engine_cls, \
             patch("pentest_framework.runner.ReportGenerator", return_value=fake_report):
            AssessmentRunner(self._config()).assess_target("10.0.0.5", skip_exploits=True)

        engine_cls.assert_not_called()

    def test_engine_not_called_without_candidates(self):
        fake_scan = MagicMock()
        fake_scan.scan.return_value = MagicMock(open_port_count=0, all_vulnerabilities=[])
        fake_scan.scan.return_value.hosts = []

        fake_matcher = MagicMock()
        fake_matcher.match.return_value = []

        fake_report = MagicMock()
        fake_report.generate.return_value = {}

        with patch("pentest_framework.runner.NmapScanner", return_value=fake_scan), \
             patch("pentest_framework.runner.ExploitMatcher", return_value=fake_matcher), \
             patch("pentest_framework.runner.ExploitationEngine") as engine_cls, \
             patch("pentest_framework.runner.ReportGenerator", return_value=fake_report):
            AssessmentRunner(self._config()).assess_target("10.0.0.5")

        engine_cls.assert_not_called()


if __name__ == "__main__":
    unittest.main()
