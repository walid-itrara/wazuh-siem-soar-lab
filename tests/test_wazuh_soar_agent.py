import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "server"))

import wazuh_soar_agent as agent  # noqa: E402


class _StopMonitor(Exception):
    pass


class FakeNft:
    """Simulates Linux nftables commands without requiring root or kernel privileges."""

    def __init__(self):
        self.blocked = []
        self.commands = []

    def run(self, cmd, **kwargs):
        self.commands.append(list(cmd))
        if cmd[:4] == ["nft", "add", "element", "inet"]:
            ip = cmd[-1].strip("{} ").strip()
            if ip not in self.blocked:
                self.blocked.append(ip)
            return unittest.mock.Mock(returncode=0, stdout="", stderr="")
        if cmd[:3] == ["nft", "list", "table"]:
            elems = ", ".join(self.blocked)
            ruleset = (
                "table inet wazuh_active_response {\n"
                "    set attacker_blacklist {\n"
                "        type ipv4_addr\n"
                f"        elements = {{ {elems} }}\n" if elems else ""
                "    }\n"
                "}\n"
            )
            return unittest.mock.Mock(returncode=0, stdout=ruleset, stderr="")
        raise AssertionError(f"Unexpected subprocess command: {cmd}")


class TestWazuhSoarAgent(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.auth_log = tmp / "auth.log"
        self.access_log = tmp / "access.log"
        self.alerts_file = tmp / "wazuh_alerts.json"
        self.report_file = tmp / "soc_incident_report.txt"
        self.nft_export = tmp / "firewall_blocklist.nft"
        self.auth_log.write_text("", encoding="utf-8")
        self.access_log.write_text("", encoding="utf-8")

        agent.AUTH_LOG = self.auth_log
        agent.ACCESS_LOG = self.access_log
        agent.ALERTS_FILE = self.alerts_file
        agent.REPORT_FILE = self.report_file
        agent.NFT_EXPORT = self.nft_export
        agent.failed_ssh.clear()
        agent.blocked_ips.clear()
        agent.alerts.clear()

        self.fake_nft = FakeNft()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_monitor(self, auth_lines=None, web_lines=None, time_fn=None, on_sleep=None):
        if auth_lines:
            self.auth_log.write_text("\n".join(auth_lines) + "\n", encoding="utf-8")
        if web_lines:
            self.access_log.write_text("\n".join(web_lines) + "\n", encoding="utf-8")

        def default_sleep(_):
            raise _StopMonitor()

        sleep_fn = on_sleep or default_sleep
        buf = io.StringIO()
        with patch("wazuh_soar_agent.subprocess.run", side_effect=self.fake_nft.run), \
             patch("wazuh_soar_agent.time.sleep", side_effect=sleep_fn):
            if time_fn is not None:
                with patch("wazuh_soar_agent.time.time", side_effect=time_fn):
                    try:
                        with redirect_stdout(buf):
                            agent.monitor()
                    except _StopMonitor:
                        pass
            else:
                try:
                    with redirect_stdout(buf):
                        agent.monitor()
                except _StopMonitor:
                    pass
        return buf.getvalue()

    def _read_alerts(self):
        if not self.alerts_file.exists():
            return []
        return json.loads(self.alerts_file.read_text(encoding="utf-8"))

    # --- A1: URL decoding + control char escaping ---
    def test_a1_url_encoded_sqli_is_decoded_and_detected_alert_only(self):
        web_lines = [
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET /login.php?id=1%27%20or%201%3D1 HTTP/1.1" 200 100 "-" "curl/8.0"'
        ]
        self._run_monitor(web_lines=web_lines)
        alerts = self._read_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"]["id"], "100002")
        self.assertEqual(alerts[0]["rule"]["level"], 12)
        self.assertEqual(alerts[0]["rule"]["mitre"]["id"], ["T1190"])
        self.assertEqual(self.fake_nft.blocked, [])
        self.assertEqual(agent.blocked_ips, set())

    def test_a1_url_encoded_path_traversal_is_decoded_and_blocked(self):
        web_lines = [
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1" 404 100 "-" "curl/8.0"'
        ]
        self._run_monitor(web_lines=web_lines)
        alerts = self._read_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"]["id"], "100003")
        self.assertEqual(self.fake_nft.blocked, ["172.28.10.20"])

    def test_a1_decoded_control_chars_are_escaped_in_console_and_reports(self):
        web_lines = [
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET /search?q=union%20select%0aFAKE_LINE%0dCR_INJECT HTTP/1.1" 200 100 "-" "curl/8.0"'
        ]
        stdout = self._run_monitor(web_lines=web_lines)
        alerts = self._read_alerts()
        self.assertEqual(len(alerts), 1)

        desc = alerts[0]["rule"]["description"]
        self.assertNotIn("\n", desc)
        self.assertNotIn("\r", desc)
        self.assertIn("\\n", desc)
        self.assertIn("\\r", desc)

        http_lines = [line for line in stdout.splitlines() if line.startswith("[HTTP LOG]")]
        self.assertEqual(len(http_lines), 1)
        self.assertIn("\\nFAKE_LINE\\rCR_INJECT", http_lines[0])
        self.assertFalse(any(line.startswith("FAKE_LINE") for line in stdout.splitlines()))

        report_text = self.report_file.read_text(encoding="utf-8")
        self.assertIn("\\nFAKE_LINE\\rCR_INJECT", report_text)
        self.assertFalse(any(line.startswith("FAKE_LINE") for line in report_text.splitlines()))

    def test_a1_normal_url_with_percent_encoding_does_not_trigger(self):
        web_lines = [
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET /hello%20world/index.html?page=1 HTTP/1.1" 200 100 "-" "curl/8.0"'
        ]
        self._run_monitor(web_lines=web_lines)
        self.assertEqual(self._read_alerts(), [])
        self.assertEqual(self.fake_nft.blocked, [])

    # --- A2: Path Traversal rule 100003 ---
    def test_a2_path_traversal_variants_trigger_100003_and_block(self):
        cases = [
            ("172.28.10.21", "/../../etc/passwd"),
            ("172.28.10.22", "/..\\windows\\win.ini"),
            ("172.28.10.23", "/etc/passwd"),
            ("172.28.10.24", "/etc/shadow"),
        ]
        web_lines = [
            f'{ip} - - [03/Oct/2026:13:04:19 +0000] "GET {path} HTTP/1.1" 404 100 "-" "curl/8.0"'
            for ip, path in cases
        ]
        self._run_monitor(web_lines=web_lines)
        alerts = self._read_alerts()
        self.assertEqual(len(alerts), 4)
        for alert, (ip, _) in zip(alerts, cases):
            self.assertEqual(alert["rule"]["id"], "100003")
            self.assertEqual(alert["rule"]["level"], 12)
            self.assertEqual(alert["rule"]["mitre"]["id"], ["T1083"])
            self.assertEqual(alert["data"]["srcip"], ip)
        self.assertEqual(set(self.fake_nft.blocked), {ip for ip, _ in cases})

    def test_a2_benign_paths_do_not_trigger_100003(self):
        web_lines = [
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET / HTTP/1.1" 200 100 "-" "curl/8.0"',
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET /assets/app.v1.2.js HTTP/1.1" 200 100 "-" "curl/8.0"',
            '172.28.10.20 - - [03/Oct/2026:13:04:19 +0000] "GET /docs/etc/readme.html HTTP/1.1" 200 100 "-" "curl/8.0"',
        ]
        self._run_monitor(web_lines=web_lines)
        self.assertEqual(self._read_alerts(), [])
        self.assertEqual(self.fake_nft.blocked, [])

    # --- A3: SSH log injection ---
    def test_a3_ssh_username_log_injection_does_not_block_forged_ip(self):
        auth_lines = [
            "Failed password for invalid user x from 10.0.0.1 from 172.28.10.20 port 44924 ssh2"
            for _ in range(5)
        ]
        self._run_monitor(auth_lines=auth_lines)
        self.assertNotIn("10.0.0.1", self.fake_nft.blocked)
        self.assertNotIn("10.0.0.1", agent.blocked_ips)
        self.assertEqual(self.fake_nft.blocked, ["172.28.10.20"])
        alerts = self._read_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"]["id"], "100001")
        self.assertEqual(alerts[0]["data"]["srcip"], "172.28.10.20")

    def test_a3_ssh_username_spoofing_port_ssh2_still_extracts_real_ip(self):
        auth_lines = [
            "Failed password for invalid user x from 10.0.0.1 port 2222 ssh2 from 172.28.10.20 port 44924 ssh2"
            for _ in range(5)
        ]
        self._run_monitor(auth_lines=auth_lines)
        self.assertNotIn("10.0.0.1", self.fake_nft.blocked)
        self.assertEqual(self.fake_nft.blocked, ["172.28.10.20"])

    def test_a3_unanchored_ssh_lines_do_not_trigger(self):
        auth_lines = [
            "Failed password for x from 10.0.0.1",
            "Failed password for x from 10.0.0.1",
            "Failed password for x from 10.0.0.1",
            "Failed password for x from 10.0.0.1",
            "Failed password for x from 10.0.0.1",
            "Failed password for root from 10.0.0.2 port 22 ssh2 trailing",
            "Failed password for root from 10.0.0.2 port 22 ssh2 trailing",
            "Failed password for root from 10.0.0.2 port 22 ssh2 trailing",
            "Failed password for root from 10.0.0.2 port 22 ssh2 trailing",
            "Failed password for root from 10.0.0.2 port 22 ssh2 trailing",
        ]
        self._run_monitor(auth_lines=auth_lines)
        self.assertEqual(self._read_alerts(), [])
        self.assertEqual(self.fake_nft.blocked, [])

    # --- A4: Brute-force 5 failures in 60 seconds per IP ---
    def test_a4_five_failures_spread_over_more_than_60s_do_not_trigger(self):
        initial_lines = [
            "Failed password for root from 172.28.10.20 port 44924 ssh2"
            for _ in range(4)
        ]
        current_time = [1000.0]
        step = [0]

        def fake_time():
            return current_time[0]

        def fake_sleep(_):
            step[0] += 1
            if step[0] == 1:
                current_time[0] = 1065.0
                with open(self.auth_log, "a", encoding="utf-8") as f:
                    f.write("Failed password for root from 172.28.10.20 port 44925 ssh2\n")
            else:
                raise _StopMonitor()

        self._run_monitor(auth_lines=initial_lines, time_fn=fake_time, on_sleep=fake_sleep)
        self.assertEqual(self._read_alerts(), [])
        self.assertEqual(self.fake_nft.blocked, [])

    def test_a4_five_failures_within_60s_after_expired_attempt_do_trigger(self):
        initial_lines = [
            "Failed password for root from 172.28.10.20 port 44924 ssh2"
            for _ in range(4)
        ]
        current_time = [1000.0]
        step = [0]

        def fake_time():
            return current_time[0]

        def fake_sleep(_):
            step[0] += 1
            if step[0] == 1:
                current_time[0] = 1065.0
                with open(self.auth_log, "a", encoding="utf-8") as f:
                    for p in range(44925, 44930):
                        f.write(f"Failed password for root from 172.28.10.20 port {p} ssh2\n")
            else:
                raise _StopMonitor()

        self._run_monitor(auth_lines=initial_lines, time_fn=fake_time, on_sleep=fake_sleep)
        alerts = self._read_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"]["id"], "100001")
        self.assertEqual(self.fake_nft.blocked, ["172.28.10.20"])

    def test_a4_failures_across_different_ips_do_not_aggregate(self):
        auth_lines = [
            "Failed password for root from 172.28.10.20 port 44924 ssh2",
            "Failed password for root from 172.28.10.20 port 44925 ssh2",
            "Failed password for root from 172.28.10.20 port 44926 ssh2",
            "Failed password for root from 172.28.10.21 port 44927 ssh2",
            "Failed password for root from 172.28.10.21 port 44928 ssh2",
            "Failed password for root from 172.28.10.21 port 44929 ssh2",
        ]
        self._run_monitor(auth_lines=auth_lines, time_fn=lambda: 1000.0)
        self.assertEqual(self._read_alerts(), [])
        self.assertEqual(self.fake_nft.blocked, [])


if __name__ == "__main__":
    unittest.main()
