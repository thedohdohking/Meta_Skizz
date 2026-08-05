"""Unit tests for the Metasploit RPC client and exploitation engine."""
import sys
import unittest
from unittest.mock import patch

from pentest_framework.config import ExploitationConfig, MetasploitConfig
from pentest_framework.exploit_matcher import ExploitCandidate
from pentest_framework.metasploit import ExploitationEngine, MetasploitClient, MetasploitError

from .fakes import fake_msfrpc_module

MSF = MetasploitConfig()


class MetasploitClientTest(unittest.TestCase):
    def test_connect_logs_in_and_verifies(self):
        fake, state = fake_msfrpc_module()
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
        self.assertTrue(client.connected)
        self.assertEqual(state["login_count"], 1)
        self.assertEqual(state["connect_opts"]["host"], MSF.rpc_host)
        self.assertEqual(state["connect_opts"]["port"], MSF.rpc_port)

    def test_login_failure_raises(self):
        fake, _ = fake_msfrpc_module(login_ok=False)
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            with self.assertRaises(MetasploitError):
                client.connect()

    def test_exploit_success_returns_session(self):
        fake, _ = fake_msfrpc_module(sessions_after=2)  # session on 2nd session.list poll
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            outcome = client.run_module(
                "exploit/windows/smb/ms17_010_eternalblue", "exploit",
                {"RHOSTS": "10.0.0.5", "RPORT": "445", "PAYLOAD": "meterpreter/reverse_tcp"},
                session_wait=30, poll_interval=0.01,
            )
        self.assertEqual(outcome["status"], "success")
        self.assertEqual(outcome["session_id"], "1")

    def test_exploit_timeout_when_no_session(self):
        fake, state = fake_msfrpc_module(sessions_after=None)  # never a session
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            outcome = client.run_module(
                "exploit/windows/smb/ms17_010_eternalblue", "exploit",
                {"RHOSTS": "10.0.0.5"},
                session_wait=1, poll_interval=0.05,
            )
        self.assertEqual(outcome["status"], "timeout")
        # the leftover job must be stopped, not left running against the target
        self.assertIn(("job.stop", ["JOB1"]), state["calls"])

    def test_module_execute_receives_bare_module_name(self):
        fake, state = fake_msfrpc_module(sessions_after=2)
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            client.run_module(
                "exploit/windows/smb/ms17_010_eternalblue", "exploit",
                {"RHOSTS": "10.0.0.5", "RPORT": "445"},
                session_wait=30, poll_interval=0.01,
            )
        self.assertEqual(len(state["executes"]), 1)
        method, opts = state["executes"][0]
        self.assertEqual(opts[0], "exploit")
        # msgrpc expects the bare name WITHOUT the "exploit/" prefix
        self.assertEqual(opts[1], "windows/smb/ms17_010_eternalblue")
        self.assertEqual(opts[2]["RHOSTS"], "10.0.0.5")
        self.assertEqual(opts[2]["RPORT"], "445")

    def test_auxiliary_execute_receives_bare_module_name(self):
        fake, state = fake_msfrpc_module()
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            client.run_module(
                "auxiliary/scanner/ssh/ssh_login", "auxiliary",
                {"RHOSTS": "10.0.0.5"},
            )
        method, opts = state["executes"][0]
        self.assertEqual(opts[0], "auxiliary")
        self.assertEqual(opts[1], "scanner/ssh/ssh_login")

    def test_auxiliary_returns_completed(self):
        fake, state = fake_msfrpc_module()
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            outcome = client.run_module(
                "auxiliary/scanner/ssh/ssh_login", "auxiliary",
                {"RHOSTS": "10.0.0.5", "RPORT": "22"},
            )
        self.assertEqual(outcome["status"], "completed")
        # Exactly one snapshot call; no session polling loop for auxiliary modules.
        self.assertEqual(state["session_list_calls"], 1)

    def test_list_exploits_reads_modules_key(self):
        fake, _ = fake_msfrpc_module(module_present=True)
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            exploits = client.list_exploits()
        self.assertEqual(exploits, {"exploit/linux/ftp/vsftpd_234_backdoor"})

    def test_rpc_error_is_translated(self):
        fake, _ = fake_msfrpc_module(fail_execute=True)
        with patch.dict(sys.modules, {"msfrpc": fake}):
            client = MetasploitClient(MSF)
            client.connect()
            with self.assertRaises(MetasploitError):
                client.run_module("exploit/x", "exploit", {"RHOSTS": "10.0.0.5"})


class ExploitationEngineTest(unittest.TestCase):
    def _candidate(self, module, port=22, module_type="exploit"):
        return ExploitCandidate(
            module=module, module_type=module_type, host="10.0.0.5",
            port=port, service="ssh", match_reason="test", confidence=5,
        )

    def test_engine_runs_candidates_concurrently(self):
        fake, _ = fake_msfrpc_module(sessions_after=2)
        cfg = ExploitationConfig(max_parallel=2)
        engine = ExploitationEngine(MSF, cfg)
        candidates = [
            self._candidate("exploit/a/b"),
            self._candidate("exploit/c/d"),
        ]
        with patch.dict(sys.modules, {"msfrpc": fake}):
            results = engine.run(candidates, max_workers=2)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.status == "success" for r in results))

    def test_engine_skips_missing_module(self):
        fake, _ = fake_msfrpc_module(module_present=False)
        engine = ExploitationEngine(MSF, ExploitationConfig())
        with patch.dict(sys.modules, {"msfrpc": fake}):
            results = engine.run([self._candidate("exploit/a/b")])
        self.assertEqual(results[0].status, "skipped")

    def test_datastore_includes_payload_for_exploits(self):
        engine = ExploitationEngine(MSF, ExploitationConfig())
        ds = engine._build_datastore(self._candidate("exploit/a/b", port=8080))
        self.assertEqual(ds["RHOSTS"], "10.0.0.5")
        self.assertEqual(ds["RPORT"], "8080")
        self.assertEqual(ds["PAYLOAD"], MSF.payload)
        self.assertEqual(ds["LHOST"], MSF.callback_host)
        self.assertEqual(ds["LPORT"], str(MSF.callback_port))

    def test_datastore_omits_payload_for_aux(self):
        engine = ExploitationEngine(MSF, ExploitationConfig())
        ds = engine._build_datastore(self._candidate("auxiliary/scanner/ssh/ssh_login", module_type="auxiliary"))
        self.assertNotIn("PAYLOAD", ds)
        self.assertNotIn("LHOST", ds)


if __name__ == "__main__":
    unittest.main()
