"""Exercise the reviewed beta receiver offline with synthetic API v2 alerts."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"
EXAMPLE = Path(__file__).resolve().parents[2] / "packaging/alertmanager/beta.example.yml"
# Refuse to launch if a changed example could introduce another destination.
REVIEWED = "3d7dc3eca6e8489fe9e3f5b43c278f0e94da699832ff1df759cf89c11193d968"
NAME = "ShapeboxNodeAgentDown"


class Push(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def do_POST(self):
        # Record even an invalid page so a later valid notification cannot
        # hide it. The reviewed webhook must contain the entire critical group.
        receipt = None
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= 1 << 20:
                raise ValueError("unexpected webhook length")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("incomplete webhook body")
            data = json.loads(body)
            truncated = data["truncatedAlerts"]
            alerts = data["alerts"]
            if (type(truncated) is int and truncated == 0 and isinstance(alerts, list)
                    and len(alerts) == 1 and alerts[0]["labels"]["severity"] == "critical"):
                alert = alerts[0]
                receipt = (self.path, data["receiver"], data["status"],
                           [(alert["labels"]["alertname"], alert["status"])])
        except OSError:
            self.close_connection = True
            return
        except (KeyError, TypeError, ValueError):
            pass
        finally:
            # Delivery verification polls this list. Publish only the final
            # result of each attempt, including a failed read before a retry.
            self.server.receipts.append(receipt)
        self.send_response(200)
        self.end_headers()


class Mail(socketserver.StreamRequestHandler):
    """Minimal SMTP sink. Never relay or store the message body."""
    def handle(self):
        self.connection.settimeout(5)
        self.wfile.write(b"220 localhost\r\n")
        sender, recipients = None, []
        for line in self.rfile:
            command = line.split()[0].upper()
            if command == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            if command == b"MAIL":
                sender, recipients = line.split()[1], []
            elif command == b"RSET":
                sender, recipients = None, []
            elif command == b"RCPT":
                recipients.append(line.split()[1])
            elif command == b"DATA":
                self.wfile.write(b"354 end with dot\r\n")
                headers = bytearray()
                body = False
                for chunk in self.rfile:
                    if chunk == b".\r\n":
                        break
                    if chunk == b"\r\n":
                        body = True
                    elif not body:
                        headers.extend(chunk)
                else:
                    return
                message = BytesParser(policy=policy.default).parsebytes(bytes(headers), headersonly=True)
                subjects = message.get_all("Subject", [])
                subject = str(subjects[0]) if len(subjects) == 1 else ""
                self.server.receipts.append((sender, tuple(recipients), subject))
                sender, recipients = None, []
            elif command not in (b"EHLO", b"HELO"):
                self.wfile.write(b"502 unsupported\r\n")
                return
            self.wfile.write(b"250 localhost\r\n")


@contextmanager
def sink(server, handler):
    with server((HOST, 0), handler) as listener:
        listener.receipts = []
        thread = threading.Thread(target=listener.serve_forever)
        thread.start()
        try:
            yield listener
        finally:
            listener.shutdown()
            thread.join()


def configure(root, smtp, push):
    raw = EXAMPLE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REVIEWED:
        raise RuntimeError("Review example and loopback substitutions before updating the digest")
    config = raw.decode().replace("smtp.example.invalid:587", f"{HOST}:{smtp.server_address[1]}")
    config = config.replace("https://push.example.invalid", f"http://{HOST}:{push.server_port}")
    config = config.replace("require_tls: true", "require_tls: false")
    config = config.replace("group_wait: 30s", "group_wait: 1s").replace("group_interval: 5m", "group_interval: 1s")
    (root / "test.yml").write_text(config)


def request(port, alerts=None):
    connection = HTTPConnection(HOST, port, timeout=3)
    try:
        if alerts is None:
            connection.request("GET", "/-/ready")
        else:
            connection.request("POST", "/api/v2/alerts", json.dumps(alerts), {"Content-Type": "application/json"})
        return connection.getresponse().status
    finally:
        connection.close()


def ready(process, log):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and process.poll() is None:
        for line in log.read_bytes().splitlines(keepends=True):
            if line.endswith(b"\n"):
                row = json.loads(line)
                if row.get("msg") == "Listening on":
                    host, port = row["address"].split(":")
                    if host == HOST and request(int(port)) == 200:
                        return int(port)
        time.sleep(0.1)
    raise RuntimeError("Service did not become ready on loopback")


def exercise(port, smtp, push):
    start = datetime.now(timezone.utc) - timedelta(seconds=10)
    labels = [{"alertname": NAME, "severity": "critical"},
              {"alertname": "SyntheticWarning", "severity": "warning"},
              {"alertname": "SyntheticUnclassified"}]
    for state, offset in (("firing", 120), ("resolved", -1)):
        end = datetime.now(timezone.utc) + timedelta(seconds=offset)
        alerts = [dict(labels=dict(label, instance="fixture", job="shapebox-node-agent"),
                       startsAt=start.isoformat(), endsAt=end.isoformat()) for label in labels]
        if request(port, alerts) != 200:
            raise RuntimeError("Alertmanager rejected the synthetic alerts")
        verify_delivery(smtp, push, NAME, state)


def verify_delivery(smtp, push, name, state):
    states = ["firing"] if state == "firing" else ["firing", "resolved"]
    expected_push = [("/alertmanager", "beta-owner", status, [(name, status)]) for status in states]
    subjects = ["[FIRING:1]", "[RESOLVED]"][:len(states)]
    deadline = time.monotonic() + 15
    while min(len(push.receipts), len(smtp.receipts)) < len(subjects) and time.monotonic() < deadline:
        time.sleep(0.1)
    if state == "resolved":
        time.sleep(2)  # Two more group intervals for unexpected deliveries.
    if push.receipts != expected_push or len(smtp.receipts) != len(subjects):
        raise RuntimeError(f"{state}: unexpected webhook or SMTP delivery count or status")
    # The reviewed template starts with the notification state and
    # alertname. Later grouping labels cannot identify the alert.
    for (sender, recipients, subject), prefix in zip(smtp.receipts, subjects):
        if (sender != b"FROM:<alerts@example.invalid>" or recipients != (b"TO:<owner@example.invalid>",)
                or subject.split()[:2] != [prefix, name]):
            raise RuntimeError(f"{state}: unexpected email envelope or subject")
    print(f"{state} verified on loopback SMTP and webhook")


@contextmanager
def service(binary, root, *options):
    log = root / "log"
    with log.open("wb") as stream:
        process = subprocess.Popen([binary, "--config.file=test.yml", *options,
                                    f"--web.listen-address={HOST}:0", f"--web.external-url=http://{HOST}",
                                    "--log.format=json"], cwd=root, env={}, stdout=stream, stderr=subprocess.STDOUT)
        try:
            yield ready(process, log)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.returncode:
            raise RuntimeError(f"{binary.name} did not exit cleanly")


@contextmanager
def receivers(binary):
    with tempfile.TemporaryDirectory() as directory, sink(socketserver.TCPServer, Mail) as smtp, sink(HTTPServer, Push) as push:
        root = Path(directory)
        configure(root, smtp, push)
        with service(binary, root, "--cluster.listen-address=", "--storage.path=data") as port:
            yield port, smtp, push


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alertmanager", type=Path, help="verified Alertmanager 0.35.1 executable")
    with receivers(parser.parse_args().alertmanager.resolve(strict=True)) as endpoints:
        exercise(*endpoints)


if __name__ == "__main__":
    main()
