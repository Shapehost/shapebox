"""CI coverage for the loopback fixtures, without installing monitoring services."""
from http.client import HTTPConnection
from http.server import HTTPServer
from io import BytesIO
import json
from pathlib import Path
import re
import smtplib
import socketserver
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import alertmanager_delivery_smoke as am
import prometheus_delivery_smoke as prom


class MonitoringDelivery(unittest.TestCase):
    def test_route_script_checks_every_shipped_label_pair(self):
        # Record the amtool arguments. Actual route evaluation requires the
        # native binary and is covered separately in the operator runbook.
        script = am.EXAMPLE.parents[2] / "scripts/ci/check-alert-routes.sh"
        command = 'amtool() { printf "%s\\n" "$*" >&2; }; source "$0"'
        result = subprocess.run(["bash", "-c", command, str(script)], check=True,
                                capture_output=True, text=True, timeout=15)
        config = "packaging/alertmanager/beta.example.yml"
        expected = [f"check-config {config}"]
        prefix = f"config routes test --config.file={config} --verify.receivers="
        for path in prom.RULES.glob("*-alerts.yml"):
            blocks = re.split(r"^\s*- alert: ", path.read_text(), flags=re.MULTILINE)[1:]
            self.assertTrue(blocks)
            for block in blocks:
                name = block.splitlines()[0].strip()
                severity, = re.findall(r"^\s*severity: (\w+)$", block, flags=re.MULTILINE)
                receiver = {"critical": "beta-owner", "warning": "no-page"}[severity]
                expected.append(f"{prefix}{receiver} alertname={name} severity={severity}")
        expected += [prefix+"no-page alertname=MissingSeverity",
                     prefix+"no-page alertname=UnknownSeverity severity=other"]
        self.assertCountEqual(result.stderr.splitlines(), expected)

    def test_reviewed_config_only_and_no_external_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            smtp = SimpleNamespace(server_address=("127.0.0.1", 19101))
            push = SimpleNamespace(server_port=19102)
            altered = root / "changed.yml"
            altered.write_bytes(am.EXAMPLE.read_bytes() + b"\n")
            with patch.object(am, "EXAMPLE", altered), self.assertRaises(RuntimeError):
                am.configure(root, smtp, push)
            self.assertFalse((root / "test.yml").exists())
            am.configure(root, smtp, push)
            config = (root / "test.yml").read_text()
            self.assertIn("smarthost: 127.0.0.1:19101", config)
            self.assertIn("url: http://127.0.0.1:19102/alertmanager", config)
            self.assertNotIn("smtp.example.invalid", config)
            self.assertNotIn("push.example.invalid", config)
            rules = prom.configure(root, 19103, 19104)
            self.assertTrue({prom.WARNING, prom.CRITICAL} <= rules.keys())
            config = json.loads((root / "test.yml").read_text())
            self.assertCountEqual(config["rule_files"], set(rules.values()))
            for path in config["rule_files"]:
                self.assertEqual((root / path).read_bytes(), (prom.RULES / path).read_bytes())
            self.assertEqual(config["alerting"]["alertmanagers"],
                             [{"static_configs": [{"targets": ["127.0.0.1:19103"]}]}])
            for scrape in config["scrape_configs"]:
                self.assertEqual(scrape["static_configs"], [{"targets": ["127.0.0.1:19104"]}])

    def test_duplicate_source_rule_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "rules"
            source.mkdir()
            (source / "fixture-alerts.yml").write_text(
                f"- alert: {prom.CRITICAL}\n- alert: {prom.WARNING}\n- alert: {prom.WARNING}\n")
            with patch.object(prom, "RULES", source), self.assertRaisesRegex(RuntimeError, "Duplicate"):
                prom.configure(root, 19103, 19104)
            self.assertFalse((root / "test.yml").exists())

    def test_forwarding_needs_exactly_one_of_each_alert(self):
        def alert(name, severity, receiver):
            return {"labels": {"alertname": name, "severity": severity},
                    "receivers": [{"name": receiver}], "status": {"state": "active"}}

        critical = alert(prom.CRITICAL, "critical", "beta-owner")
        warning = alert(prom.WARNING, "warning", "no-page")
        wrong = alert(prom.WARNING, "warning", "beta-owner")
        with patch.object(prom, "fetch", return_value=[critical, warning]):
            prom.check_forwarding(1234)
        for alerts in ([critical], [critical, wrong], [critical, warning, warning]):
            with self.subTest(alerts=alerts), patch.object(prom, "fetch", return_value=alerts), \
                    patch.object(prom.time, "monotonic", side_effect=[0, 1, 16]), \
                    patch.object(prom.time, "sleep"), self.assertRaises(RuntimeError):
                prom.check_forwarding(1234)

    def test_duplicate_rule_cannot_hide_failed_evaluation(self):
        expected = {prom.WARNING: "rules.yml", prom.CRITICAL: "rules.yml"}
        healthy = [{"name": name, "health": "ok", "state": "firing"} for name in expected]
        failed = dict(healthy[0], health="err")
        group = {"file": "rules.yml", "rules": [failed, *healthy]}
        with patch.object(prom, "fetch", return_value={"data": {"groups": [group]}}), \
                patch.object(prom.time, "monotonic", side_effect=[0, 1, 16]), \
                patch.object(prom.time, "sleep"), self.assertRaises(RuntimeError):
            prom.wait_for(1234, expected, "firing", 15)

    @staticmethod
    def receive_mail(smtp, wire):
        # Feed SMTP bytes directly to the sink. No listener or mail server.
        handler = SimpleNamespace(server=smtp, connection=SimpleNamespace(settimeout=lambda _: None),
                                  rfile=BytesIO(wire.encode()), wfile=BytesIO())
        am.Mail.handle(handler)

    def test_smtp_requires_one_owner_and_the_exact_critical_alert(self):
        owner = "RCPT TO:<owner@example.invalid>"
        other = "RCPT TO:<other@example.invalid>"
        subject = f"Subject: [FIRING:1] {prom.CRITICAL} fixture shapebox-control-plane (critical)"
        push = SimpleNamespace(receipts=[("/alertmanager", "beta-owner", "firing",
                                          [(prom.CRITICAL, "firing")])])

        def deliver(commands, headers=subject):
            lines = ["MAIL FROM:<alerts@example.invalid>", *commands,
                     "DATA", headers, "", "fixture", ".", "QUIT", ""]
            smtp = SimpleNamespace(receipts=[])
            self.receive_mail(smtp, "\r\n".join(lines))
            self.assertEqual(len(smtp.receipts), 1)
            am.verify_delivery(smtp, push, prom.CRITICAL, "firing")

        deliver([owner])
        deliver([other, "RSET", "MAIL FROM:<alerts@example.invalid>", owner])
        for commands, headers in (
            ([other, owner], subject),
            ([owner, owner], subject),
            ([owner, "RSET"], subject),
            ([owner], subject.replace(prom.CRITICAL, prom.CRITICAL + "Extra")),
            ([owner], f"Subject: [FIRING:1] {prom.WARNING} {prom.CRITICAL}"),
            ([owner], subject + "\r\nSubject: second"),
        ):
            with self.subTest(commands=commands, headers=headers), self.assertRaises(RuntimeError):
                deliver(commands, headers)

    def test_smtp_resolution_cannot_reuse_firing_envelope(self):
        smtp = SimpleNamespace(receipts=[])
        push = SimpleNamespace(receipts=[("/alertmanager", "beta-owner", state, [(am.NAME, state)])
                                         for state in ("firing", "resolved")])
        envelope = "MAIL FROM:<alerts@example.invalid>\r\nRCPT TO:<owner@example.invalid>\r\n"
        for second in ("", envelope):
            smtp.receipts.clear()
            wire = (f"{envelope}DATA\r\nSubject: [FIRING:1] {am.NAME}\r\n\r\n.\r\n"
                    f"{second}DATA\r\nSubject: [RESOLVED] {am.NAME}\r\n\r\n.\r\nQUIT\r\n")
            with self.subTest(fresh_envelope=bool(second)), patch.object(am.time, "sleep"):
                self.receive_mail(smtp, wire)
                self.assertEqual(len(smtp.receipts), 2)
                if second:
                    am.verify_delivery(smtp, push, am.NAME, "resolved")
                else:
                    with self.assertRaises(RuntimeError):
                        am.verify_delivery(smtp, push, am.NAME, "resolved")

    def test_webhook_requires_complete_critical_delivery(self):
        def receive(payload):
            body = json.dumps(payload).encode()
            server = SimpleNamespace(receipts=[])
            handler = SimpleNamespace(server=server, path="/alertmanager", rfile=BytesIO(body),
                                      headers={"Content-Length": str(len(body))},
                                      send_response=lambda status: self.assertEqual(status, 200),
                                      end_headers=lambda: None)
            am.Push.do_POST(handler)
            self.assertEqual(len(server.receipts), 1)
            return server

        smtp = SimpleNamespace(receipts=[(b"FROM:<alerts@example.invalid>", (b"TO:<owner@example.invalid>",),
                                          f"[FIRING:1] {am.NAME}")])
        labels = {"alertname": am.NAME, "severity": "critical", "instance": "fixture"}
        alert = {"labels": labels, "status": "firing"}
        payload = {"receiver": "beta-owner", "status": "firing", "truncatedAlerts": 0, "alerts": [alert]}
        am.verify_delivery(smtp, receive(payload), am.NAME, "firing")
        for changed in (
            dict(payload, truncatedAlerts=1),
            dict(payload, truncatedAlerts=False),
            {k: v for k, v in payload.items() if k != "truncatedAlerts"},
            dict(payload, alerts=[dict(alert, labels=dict(labels, severity="warning"))]),
            dict(payload, alerts=[dict(alert, labels={"alertname": am.NAME})]),
            dict(payload, alerts=[alert, alert]),
            dict(payload, alerts=[dict(alert, status="resolved")]),
        ):
            with self.subTest(payload=changed), self.assertRaises(RuntimeError):
                am.verify_delivery(smtp, receive(changed), am.NAME, "firing")

        resolved = dict(payload, status="resolved", alerts=[dict(alert, status="resolved")])
        both = receive(payload)
        both.receipts.extend(receive(resolved).receipts)
        smtp.receipts.append((*smtp.receipts[0][:2], f"[RESOLVED] {am.NAME}"))
        with patch.object(am.time, "sleep"):
            am.verify_delivery(smtp, both, am.NAME, "resolved")

    def test_failed_webhook_read_cannot_be_hidden_by_retry(self):
        alert = {"labels": {"alertname": am.NAME, "severity": "critical"}, "status": "firing"}
        body = json.dumps({"receiver": "beta-owner", "status": "firing",
                           "truncatedAlerts": 0, "alerts": [alert]}).encode()
        smtp = SimpleNamespace(receipts=[(b"FROM:<alerts@example.invalid>", (b"TO:<owner@example.invalid>",),
                                          f"[FIRING:1] {am.NAME}")])
        for failure in (None, TimeoutError, ConnectionResetError):
            with self.subTest(failure=failure):
                push = SimpleNamespace(receipts=[])

                def read(size):
                    self.assertEqual(push.receipts, [], "published an unfinished receipt")
                    if failure:
                        raise failure()
                    # Complete JSON, but one byte short of the declared length.
                    return body

                handler = SimpleNamespace(server=push, path="/alertmanager", rfile=SimpleNamespace(read=read),
                                          headers={"Content-Length": str(len(body) + 1)},
                                          send_response=lambda status: None, end_headers=lambda: None)
                am.Push.do_POST(handler)
                self.assertEqual(push.receipts, [None])
                handler.rfile = BytesIO(body)
                handler.headers["Content-Length"] = str(len(body))
                am.Push.do_POST(handler)
                self.assertEqual(len(push.receipts), 2)
                self.assertIsNotNone(push.receipts[1])
                with self.assertRaises(RuntimeError):
                    am.verify_delivery(smtp, push, am.NAME, "firing")

    def test_local_receivers_require_both_channels_and_no_warning_page(self):
        self.assertEqual(am.HOST, "127.0.0.1")
        with am.sink(socketserver.TCPServer, am.Mail) as smtp, am.sink(HTTPServer, am.Push) as push:
            def webhook(name, state):
                severity = "critical" if name == prom.CRITICAL else "warning"
                payload = {"receiver": "beta-owner", "status": state, "truncatedAlerts": 0,
                           "alerts": [{"labels": {"alertname": name, "severity": severity}, "status": state}]}
                conn = HTTPConnection(am.HOST, push.server_port, timeout=3)
                try:
                    conn.request("POST", "/alertmanager", json.dumps(payload))
                    with conn.getresponse() as response:
                        self.assertEqual(response.status, 200)
                finally:
                    conn.close()

            for state, subject in (("firing", "[FIRING:1]"), ("resolved", "[RESOLVED]")):
                webhook(prom.CRITICAL, state)
                with patch.object(am.time, "monotonic", side_effect=[0, 16]), \
                        patch.object(am.time, "sleep"), self.assertRaises(RuntimeError):
                    am.verify_delivery(smtp, push, prom.CRITICAL, state)
                with smtplib.SMTP(am.HOST, smtp.server_address[1], local_hostname="localhost", timeout=3) as client:
                    client.ehlo()
                    client.docmd("MAIL", "FROM:<alerts@example.invalid>")
                    client.docmd("RCPT", "TO:<owner@example.invalid>")
                    code, _ = client.data(f"Subject: {subject} {prom.CRITICAL}\r\n\r\nfixture")
                    self.assertEqual(code, 250)
                am.verify_delivery(smtp, push, prom.CRITICAL, state)
            webhook(prom.WARNING, "firing")
            with patch.object(am.time, "sleep"), self.assertRaises(RuntimeError):
                am.verify_delivery(smtp, push, prom.CRITICAL, "resolved")


if __name__ == "__main__":
    unittest.main()
