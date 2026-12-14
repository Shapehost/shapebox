"""Provision packaged dashboards with temporary native Grafana and Prometheus."""
import argparse
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from alertmanager_delivery_smoke import HOST, service, sink

DASHBOARDS = Path(__file__).resolve().parents[2] / "packaging/grafana"
JOBS = ("control-plane", "node-agent", "backup")


def metrics(job):
    dashboard = json.loads((DASHBOARDS / (job + ".json")).read_text())
    names = {name for panel in dashboard["panels"] for target in panel.get("targets", [])
             for name in re.findall(r"(shapebox_\w+)\{", target["expr"])}
    # Supply just the selector labels needed for data to reach every
    # panel. Registry-to-dashboard drift is checked by the Go tests.
    labels = {"shapebox_http_requests_total": '{status_class="5xx"}',
              "shapebox_operation_step_duration_seconds_count": '{step="total"}',
              "shapebox_node_helper_call_duration_seconds_count": '{outcome="failure"}'}
    tick = int(time.monotonic())
    for name in sorted(names):
        if name.endswith("_bucket"):
            for bound in ("0.1", "1", "+Inf"):
                yield f'{name}{{le="{bound}"}} {tick}'
        else:
            value = tick if name.endswith(("_total", "_count")) else 1
            if name.endswith("_timestamp_seconds"):
                value = int(time.time()) - 60
            yield f"{name}{labels.get(name, '')} {value}"


class Synthetic(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        job = self.path.lstrip("/")
        if job not in JOBS:
            self.send_error(404)
            return
        body = ("\n".join(metrics(job)) + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def grafana(home, root, prom):
    for subdir in ("datasources", "dashboards", "plugins", "alerting", "access-control"):
        (root / "provisioning" / subdir).mkdir(parents=True)
    source = {"name": "Synthetic", "type": "prometheus", "uid": "fixture",
              "access": "proxy", "url": f"http://{HOST}:{prom}", "isDefault": True,
              "jsonData": {"timeInterval": "1s", "prometheusType": "Prometheus", "prometheusVersion": "3.7.3"}}
    provider = {"name": "Shapebox", "type": "file", "allowUiUpdates": False,
                "options": {"path": str(DASHBOARDS)}}
    for kind, key, spec in (("datasources", "datasources", source), ("dashboards", "providers", provider)):
        (root / "provisioning" / kind / "test.yml").write_text(json.dumps({"apiVersion": 1, key: [spec]}))
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    settings = {
        "paths": {"data": root / "data", "logs": root / "logs", "plugins": root / "plugins",
                  "provisioning": root / "provisioning"},
        "server": {"http_addr": HOST, "http_port": port, "root_url": f"http://{HOST}:{port}/"},
        "analytics": {"reporting_enabled": "false", "check_for_updates": "false", "check_for_plugin_updates": "false"},
        "plugins": {"preinstall_disabled": "true", "public_key_retrieval_disabled": "true", "plugin_admin_enabled": "false"},
        "snapshots": {"external_enabled": "false"},
        "security": {"disable_gravatar": "true", "disable_initial_admin_creation": "true"},
        "auth.anonymous": {"enabled": "true", "org_role": "Viewer"},
        "live": {"max_connections": 0},
        "unified_alerting": {"enabled": "false"},
    }
    config = root / "test.ini"
    config.write_text("".join(f"[{section}]\n" + "".join(f"{key} = {value}\n" for key, value in values.items())
                              for section, values in settings.items()))
    with (root / "grafana.log").open("wb") as stream:
        process = subprocess.Popen([home / "bin/grafana", "server", "--homepath", home, "--config", config],
                                   env={"HOME": str(root)}, cwd=root, stdout=stream, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 40
            while process.poll() is None and time.monotonic() < deadline:
                conn = HTTPConnection(HOST, port, timeout=3)
                try:
                    conn.request("GET", "/api/health")
                    if json.load(conn.getresponse())["database"] == "ok":
                        break
                except ConnectionRefusedError:
                    pass
                finally:
                    conn.close()
                time.sleep(0.25)
            else:
                raise RuntimeError("Grafana startup failed")
            yield port
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("grafana_home", type=Path)
    parser.add_argument("prometheus", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory, sink(HTTPServer, Synthetic) as endpoint:
        root = Path(directory)
        jobs = [{"job_name": "shapebox-" + job, "metrics_path": "/" + job,
                 "static_configs": [{"targets": [f"{HOST}:{endpoint.server_port}"]}]} for job in JOBS]
        (root / "test.yml").write_text(json.dumps({"global": {"scrape_interval": "1s", "scrape_timeout": "900ms"},
                                                   "scrape_configs": jobs}))
        with service(args.prometheus.resolve(strict=True), root, "--storage.tsdb.path=tsdb") as prom:
            with grafana(args.grafana_home.resolve(strict=True), root, prom) as port:
                # Allow multiple one-second scrapes before requesting rate panels.
                time.sleep(6)
                subprocess.run(["node", Path(__file__).with_suffix(".mjs"), str(port)], check=True, timeout=180)


if __name__ == "__main__":
    main()
