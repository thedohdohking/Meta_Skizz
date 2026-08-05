#!/usr/bin/env python3
"""Generate a sample AutoPentest report from synthetic (fake) data.

Run from the project root:

    python3 examples/generate_sample_report.py

Writes reports/sample_report.{html,json,md}. This does NOT scan or exploit
anything — it exists so you can inspect the report format before running a
real assessment.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pentest_framework.config import ReportConfig
from pentest_framework.exploit_matcher import ExploitCandidate, ExploitMatcher
from pentest_framework.metasploit import AttemptResult
from pentest_framework.models import Host, ScanResults, Service, Vulnerability
from pentest_framework.report import ReportGenerator

HOSTS = [
    Host(
        ip="10.10.10.42",
        hostnames=["web-01.corp.example"],
        os_name="Linux 4.15",
        os_accuracy=91,
        services=[
            Service(host="10.10.10.42", port=22, name="ssh", product="OpenSSH", version="7.4"),
            Service(host="10.10.10.42", port=80, name="http", product="Apache Tomcat", version="8.5.5"),
            Service(host="10.10.10.42", port=445, name="microsoft-ds", product="Samba", version="4.3.11"),
            Service(host="10.10.10.42", port=8080, name="http-alt", product="Apache Tomcat", version="8.5.5"),
        ],
        vulnerabilities=[
            Vulnerability(source="nmap:vulners", title="CVE-2017-7494 (microsoft-ds)",
                          severity="critical", score=9.8,
                          refs=["CVE-2017-7494", "https://vulners.com/cve/CVE-2017-7494"],
                          host="10.10.10.42", port=445,
                          description="Samba is_known_pipename RCE."),
            Vulnerability(source="nmap:vulners", title="CVE-2017-12617 (http-alt)",
                          severity="high", score=8.1,
                          refs=["CVE-2017-12617", "https://vulners.com/cve/CVE-2017-12617"],
                          host="10.10.10.42", port=8080,
                          description="Tomcat PUT JSP upload RCE."),
            Vulnerability(source="nmap:smb-vuln-ms17-010", title="MS17-010 EternalBlue",
                          severity="high", refs=["CVE-2017-0143"],
                          host="10.10.10.42", port=445,
                          description="SMBv1 remote code execution."),
        ],
    ),
    Host(
        ip="10.10.10.43",
        hostnames=["db-01.corp.example"],
        os_name="Ubuntu 18.04",
        os_accuracy=87,
        services=[
            Service(host="10.10.10.43", port=3306, name="mysql", product="MySQL", version="5.5.62"),
        ],
        vulnerabilities=[],
    ),
]

TARGET = "10.10.10.42"


def main() -> None:
    scan = ScanResults(target=TARGET, scan_arguments="-sV -Pn --version-light -T4 --script vulners,vuln")
    scan.hosts = HOSTS

    matcher = ExploitMatcher()
    candidates = matcher.match(scan, include_auxiliary=True)
    print(f"Matched {len(candidates)} module(s) for sample data")

    # Simulated outcomes: samba + tomcat exploits "succeed", bluekeep times out.
    attempts = [
        AttemptResult(
            module="exploit/linux/samba/is_known_pipename", module_type="exploit",
            host="10.10.10.42", port=445, status="success", session_id="2",
            job_id="15", detail="Session opened", duration_seconds=8.4,
        ),
        AttemptResult(
            module="exploit/multi/http/tomcat_mgr_upload", module_type="exploit",
            host="10.10.10.42", port=8080, status="success", session_id="3",
            job_id="16", detail="Session opened", duration_seconds=11.2,
        ),
        AttemptResult(
            module="exploit/windows/smb/ms17_010_eternalblue", module_type="exploit",
            host="10.10.10.42", port=445, status="timeout", job_id="17",
            detail="No session within 45s (job_id=17)", duration_seconds=45.0,
        ),
        AttemptResult(
            module="auxiliary/scanner/ssh/ssh_login", module_type="auxiliary",
            host="10.10.10.42", port=22, status="completed", job_id="18",
            detail="Auxiliary module completed without error", duration_seconds=30.1,
        ),
    ]

    config = ReportConfig(
        output_dir="reports",
        company_name="Acme Security",
        pentester="AutoPentest Demo",
    )
    paths = ReportGenerator(config).generate(TARGET, scan, candidates, attempts)
    for fmt, path in paths.items():
        print(f"Report ({fmt}): {path}")


if __name__ == "__main__":
    main()
