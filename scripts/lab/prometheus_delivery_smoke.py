"""Load shipped rules and forward real rule transitions with synthetic loopback metrics."""
import argparse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import tempfile
import threading
import time

from alertmanager_delivery_smoke import HOST, receivers, service, sink, verify_delivery

RULES = Path(__file__).resolve().parents[2] / "packaging/prometheus"
CRITICAL = "ShapeboxNodeCACannotIssue"
WARNING = "ShapeboxCheckpointResumeFailed"


class Metrics(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        healthy = int(self.server.recovered.is_set())
        body = (f"shapebox_node_ca_can_issue_node_certificate {healthy}\n"
                f"shapebox_checkpoint_resume_failures_recent {1-healthy}\n").encode() if self.path == "/metrics" else b""
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def configure(root, alertmanager, metrics):
    rules = {}
    files = []
    for path in sorted(RULES.glob("*-alerts.yml")):
        data = path.read_bytes()
        (root / path.name).write_bytes(data)
        files.append(path.name)
        for name in re.findall(r"^\s*- alert: (\w+)\s*$", data.decode(), re.MULTILINE):
            if name in rules:
                raise RuntimeError(f"Duplicate alert definition: {name}")
            rules[name] = path.name
    if not {CRITICAL, WARNING}.issubset(rules) or len(set(rules.values())) != len(files):
        raise RuntimeError("Missing alert definitions in shipped rules")
    target = [{"targets": [f"{HOST}:{metrics}"]}]
    config = {
        "global": {"scrape_interval": "1s", "scrape_timeout": "900ms", "evaluation_interval": "1s"},
        "rule_files": files,
        "scrape_configs": [
            {"job_name": "shapebox-control-plane", "static_configs": target},
            {"job_name": "shapebox-node-agent", "metrics_path": "/empty", "static_configs": target},
        ],
        "alerting": {"alertmanagers": [{"static_configs": [{"targets": [f"{HOST}:{alertmanager}"]}]}]},
    }
    (root / "test.yml").write_text(json.dumps(config))
    return rules


def fetch(port, path):
    connection = HTTPConnection(HOST, port, timeout=5)
    try:
        connection.request("GET", path)
        return json.load(connection.getresponse())
    finally:
        connection.close()


def check_forwarding(port):
    # The lack of a warning notification alone would also be consistent
    # with a dropped warning between Prometheus and Alertmanager.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        alerts = fetch(port, "/api/v2/alerts")
        active = [a for a in alerts if a["status"]["state"] == "active"]
        routed = {(a["labels"]["alertname"], a["labels"].get("severity"),
                   tuple(r["name"] for r in a["receivers"])) for a in active}
        if len(active) == 2 and routed == {(CRITICAL, "critical", ("beta-owner",)), (WARNING, "warning", ("no-page",))}:
            print("Both alerts active in Alertmanager with the expected receivers", flush=True)
            return
        time.sleep(0.5)
    raise RuntimeError("Both alerts must reach the expected Alertmanager routes")


def wait_for(port, expected, state, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        groups = fetch(port, "/api/v1/rules?type=alert")["data"]["groups"]
        observed = {rule["name"]: (Path(group["file"]).name, rule["health"], rule["state"])
                    for group in groups for rule in group["rules"]}
        if (sum(len(group["rules"]) for group in groups) == len(expected)
                and {name: filename for name, (filename, _, _) in observed.items()} == expected
                and all(health == "ok" for _, health, _ in observed.values())
                and all(observed[name][2] == state for name in (CRITICAL, WARNING))):
            print(f"{len(expected)} healthy rules, critical and warning both {state}", flush=True)
            return
        time.sleep(0.5)
    raise RuntimeError(f"Rule evaluation failed to reach {state}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prometheus", type=Path, help="verified Prometheus 3.7.3 executable")
    parser.add_argument("alertmanager", type=Path, help="verified Alertmanager 0.35.1 executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory, sink(HTTPServer, Metrics) as metrics:
        root = Path(directory)
        metrics.recovered = threading.Event()
        with receivers(args.alertmanager.resolve(strict=True)) as (alertmanager, mail, push):
            rules = configure(root, alertmanager, metrics.server_port)
            with service(args.prometheus.resolve(strict=True), root, "--storage.tsdb.path=data") as port:
                wait_for(port, rules, "pending", 20)
                wait_for(port, rules, "firing", 80)
                check_forwarding(alertmanager)
                verify_delivery(mail, push, CRITICAL, "firing")
                metrics.recovered.set()
                wait_for(port, rules, "inactive", 20)
                verify_delivery(mail, push, CRITICAL, "resolved")


if __name__ == "__main__":
    main()
