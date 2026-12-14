#!/usr/bin/env python3
"""Opt-in native development Compose acceptance; never adopts a deployment.

Uses local, explicitly selected images and a new random project. Failures preserve
private evidence and attempt no automatic cleanup. Successful runs stop containers and retain
volumes unless --destroy-on-success explicitly requests owned-volume removal.
Browser setup requires --browser. No KVM, upgrade, production-trust or clean-host qualification is implied.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
import time


class Refused(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def require_tls13():
    # The dashboard requires TLS 1.3. Curl and Python may use different
    # TLS libraries, and the served-leaf check uses Python directly.
    require(ssl.HAS_TLSv1_3, "Python ssl with TLS 1.3 support required")


def native_arch(value):
    names = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    require(value in names, "unsupported Docker host architecture")
    return names[value]


def elf_arch(data):
    require(len(data) >= 20 and data[:6] == b"\x7fELF\x02\x01", "not a little-endian ELF64 executable")
    machine = struct.unpack_from("<H", data, 18)[0]
    require(machine in (62, 183), "unsupported executable architecture")
    return {62: "amd64", 183: "arm64"}[machine]


def assert_owned(inventory, project, compose_file):
    """Validate names and Compose provenance before any stop/removal command."""
    for kind, objects in inventory.items():
        expected = {"containers": {"postgres", "control-plane"},
                    "volumes": {"config", "database-secret", "database"},
                    "networks": {"backend", "frontend"}}[kind]
        seen = set()
        for item in objects:
            labels = (item.get("Config", {}).get("Labels") if kind == "containers" else item.get("Labels")) or {}
            require(labels.get("com.docker.compose.project") == project, "foreign project resource")
            key = {"containers": "service", "volumes": "volume", "networks": "network"}[kind]
            role = labels.get("com.docker.compose." + key)
            require(role in expected and role not in seen, "unexpected or duplicate project resource")
            seen.add(role)
            if kind == "containers":
                require(labels.get("com.docker.compose.project.config_files") == str(compose_file), "foreign Compose configuration")
                require(labels.get("com.docker.compose.oneoff", "").lower() == "false", "unexpected one-shot container")
            else:
                require(item["Name"] == project + "_" + role, "foreign resource name")


class Acceptance:
    def __init__(self, args):
        self.args = args
        self.project = "ac-accept-" + secrets.token_hex(8)
        self.file = Path(__file__).resolve().parents[2] / "packaging/compose.yaml"
        self.compose_sha = hashlib.sha256(self.file.read_bytes()).hexdigest()
        self.state = Path(args.state_dir).absolute() if args.state_dir else None
        self.env = os.environ.copy()
        # Ambient Compose overrides must never select additional services/files.
        for key in list(self.env):
            if key.startswith("COMPOSE_") or key == "DOCKER_DEFAULT_PLATFORM":
                del self.env[key]
        self.env.update(COMPOSE_PROJECT_NAME=self.project, SHAPEBOX_HTTPS_PORT=str(args.port))
        self.report = {"version": 1, "project": self.project, "accepted": False,
                       "scope": "native development Compose API and restart persistence",
                       "stage": "preflight", "destroy_on_success": args.destroy_on_success,
                       "browser_verified": False, "runtime_node_verified": False}
        self.serial = 0

    def command(self, argv, check=True, timeout=120, **kwargs):
        # Never include subprocess output or argv in errors: bootstrap/auth data
        # can occur in tool output. Structured evidence contains only allowlisted fields.
        result = subprocess.run(argv, env=self.env, capture_output=True, timeout=timeout, **kwargs)
        require(not check or result.returncode == 0, "command failed during " + self.report["stage"])
        return result

    def docker(self, *args, **kwargs):
        return self.command(["docker", "--context", self.args.docker_context, *args], **kwargs)

    def compose(self, *args, **kwargs):
        require(hashlib.sha256(self.file.read_bytes()).hexdigest() == self.compose_sha, "Compose file changed during acceptance")
        return self.docker("compose", "--project-name", self.project, "--file", str(self.file), *args, **kwargs)

    def save(self):
        temporary = self.state / "result.next.json"
        temporary.write_text(json.dumps(self.report, indent=2) + "\n")
        temporary.chmod(0o600)
        temporary.replace(self.state / "result.json")

    def stage(self, name):
        self.report["stage"] = name
        self.save()

    def inventory(self):
        result = {}
        for kind, noun in (("containers", "container"), ("volumes", "volume"), ("networks", "network")):
            ids = self.docker(noun, "ls", *(["-a"] if noun == "container" else []), "-q", "--filter", "label=com.docker.compose.project=" + self.project).stdout.split()
            result[kind] = json.loads(self.docker(noun, "inspect", *[x.decode() for x in ids]).stdout) if ids else []
        return result

    def service_ids(self, inventory):
        """Check what Docker actually started against the inspected native images."""
        assert_owned(inventory, self.project, self.file)
        images = {"control-plane": self.report["control_plane_image"], "postgres": self.report["postgres_image"]}
        ids = set()
        for item in inventory["containers"]:
            role = item["Config"]["Labels"]["com.docker.compose.service"]
            require(item.get("Image") == images[role], "service image differs from inspected image")
            ids.add(item["Id"])
        require(len(ids) == len(images), "expected both service containers")
        return ids

    def running_baseline(self):
        return set(self.docker("ps", "--format", "{{.ID}} {{.Names}}").stdout.decode().splitlines())

    def inspect_image(self, ref, arch, role):
        result = self.docker("image", "inspect", ref, check=False)
        require(result.returncode == 0, "cannot inspect local " + role + " image")
        item = json.loads(result.stdout)[0]
        require(item["Os"] == "linux" and native_arch(item["Architecture"]) == arch, "image platform does not match native Docker host")
        return item

    def verify_executables(self, image, arch):
        container = self.docker("create", "--network", "none", "--read-only", "--label",
                                "agents-cloud.acceptance=" + self.project, image).stdout.decode().strip()
        try:
            result = {}
            for name in ("control-plane", "shapebox", "dev-compose-init"):
                path = self.state / (name + ".elf")
                self.docker("cp", container + ":/usr/local/bin/" + name, str(path))
                data = path.read_bytes()
                require(elf_arch(data) == arch, "image executable is not native")
                result[name] = {"sha256": hashlib.sha256(data).hexdigest(), "architecture": arch}
                path.unlink()
            return result
        finally:
            item = json.loads(self.docker("inspect", container).stdout)[0]
            require(item["Config"]["Labels"].get("agents-cloud.acceptance") == self.project, "inspection container identity changed")
            self.docker("rm", container)
            require(item.get("Image") == image, "executable inspection used a different image")

    def api(self, path, body=None, *, timeout=25):
        self.serial += 1
        output = self.state / ("response-%03d.json" % self.serial)
        request = self.state / ("request-%03d.json" % self.serial)
        argv = ["curl", "--disable", "--noproxy", "*", "--silent", "--show-error", "--max-time", "20", "--cacert", str(self.state / "tls.crt"),
                "--cookie", str(self.state / "cookies"), "--cookie-jar", str(self.state / "cookies"),
                "--output", str(output), "--write-out", "%{http_code}",
                "--header", "Origin: https://localhost:" + str(self.args.port)]
        if body is not None:
            with request.open("x") as f:
                json.dump(body, f)
            request.chmod(0o600)
            argv += ["--header", "Content-Type: application/json", "--data-binary", "@" + str(request)]
        result = self.command(argv + ["https://localhost:" + str(self.args.port) + path], check=False, timeout=timeout)
        # Payloads/cookies stay inside the private state directory, never report/stdout.
        code = int(result.stdout) if result.returncode == 0 and result.stdout.isdigit() else 0
        try:
            value = json.loads(output.read_text())
        except (ValueError, OSError):
            value = None
        return code, value

    def verify_served_leaf(self):
        path = self.state / "tls.crt"
        expected = ssl.PEM_cert_to_DER_cert(path.read_text())
        context = ssl.create_default_context(cafile=str(path))
        with socket.create_connection(("127.0.0.1", self.args.port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as conn:
                require(conn.getpeercert(binary_form=True) == expected, "dashboard served a different TLS certificate")

    def browser_setup(self, credentials, token):
        self.stage("browser_setup")
        self.verify_served_leaf()
        replacement = secrets.token_urlsafe(32)
        fixture = self.file.parents[1] / "cmd/shapebox/testdata/standalone_admin.mjs"
        payload = dict(origin="https://localhost:" + str(self.args.port),
                       certificate=(self.state / "tls.crt").read_text(),
                       token=token, email=credentials["email"], project=self.project,
                       initial=credentials["password"], replacement=replacement)
        result = self.command(["node", str(fixture)], input=json.dumps(payload).encode(),
                              check=False, timeout=90)
        require(result.returncode == 0, "Chromium administrator exercise failed")
        try:
            proof = json.loads(result.stdout)
        except ValueError:
            raise Refused("invalid browser report") from None
        require(isinstance(proof, dict) and proof.get("passed") is True
                and proof.get("stage") == "logout" and isinstance(proof.get("version"), str)
                and re.fullmatch(r"[0-9]+(?:[.][0-9]+){3}", proof["version"]),
                "missing browser completion evidence")
        self.report.update(browser_verified=True, chromium_version=proof["version"])
        credentials["password"] = replacement

    def renew_tls(self):
        self.stage("renew_tls")
        self.verify_served_leaf()
        self.compose("--profile", "tools", "run", "--pull", "never", "--rm", "--no-deps", "renew-tls")
        current = self.state / "tls.crt"
        renewed = self.state / "renewed.crt"
        self.compose("cp", "control-plane:/run/shapebox/tls.crt", str(renewed))
        require(ssl.PEM_cert_to_DER_cert(current.read_text()) != ssl.PEM_cert_to_DER_cert(renewed.read_text()),
                "renewal retained the previous TLS certificate")
        # A running dashboard loads its leaf only at startup.
        self.verify_served_leaf()
        current.rename(self.state / "previous.crt")
        renewed.rename(current)

    def restart_dashboard(self, before):
        def services(inventory):
            assert_owned(inventory, self.project, self.file)
            result = {}
            for item in inventory["containers"]:
                role = item["Config"]["Labels"]["com.docker.compose.service"]
                require(item["State"]["Running"] and item["State"]["StartedAt"], "service not running")
                result[role] = (item["Id"], item["State"]["StartedAt"])
            require(set(result) == {"control-plane", "postgres"}, "missing service")
            return result

        self.stage("restart_dashboard")
        previous = services(before)
        self.compose("restart", "--no-deps", "control-plane")
        self.ready()
        self.verify_served_leaf()
        code, session = self.api("/v1/session")
        require(code == 200 and session["user"]["id"] == self.user, "session lost during dashboard restart")
        require(self.api("/v1/projects") == (200, self.projects), "project lost during dashboard restart")
        after = self.inventory()
        current = services(after)
        require(current["postgres"] == previous["postgres"], "database restarted or replaced")
        require(current["control-plane"][0] == previous["control-plane"][0]
                and current["control-plane"][1] != previous["control-plane"][1],
                "expected in-place dashboard restart")
        require(sorted(after["volumes"], key=lambda x: x["Name"]) == sorted(before["volumes"], key=lambda x: x["Name"]),
                "volume identity changed during dashboard restart")
        self.report["dashboard_only_renewal_passed"] = True

    def ready(self):
        # /v1/session can return 401 without a writable database. Require
        # the same readiness contract before bootstrap and after recreation.
        deadline = time.monotonic() + 90
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            code, reply = self.api("/readyz", timeout=min(25, remaining))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if code == 200 and reply == {"status": "ready"}:
                return
            require(code == 0 or (code == 503 and reply == {"error": "database_unavailable"}),
                    "unexpected HTTPS readiness response")
            time.sleep(min(1, remaining))
        raise Refused("HTTPS readiness deadline expired")

    def check_images(self):
        require(re.fullmatch(r"[0-9a-f]{40}", self.args.revision), "exact source revision required")
        require(re.fullmatch(r".+@sha256:[0-9a-f]{64}", self.args.postgres_image), "PostgreSQL image must be digest-pinned")
        arch = native_arch(self.docker("info", "--format", "{{.Architecture}}").stdout.decode().strip())
        pg = self.inspect_image(self.args.postgres_image, arch, "PostgreSQL")
        require("PG_MAJOR=16" in pg["Config"].get("Env", []), "PostgreSQL16 image required")
        cp = self.inspect_image(self.args.image, arch, "control-plane")
        require((cp["Config"].get("Labels") or {}).get("org.opencontainers.image.revision") == self.args.revision, "image revision label mismatch")
        self.report.update(architecture=arch, declared_image_revision=self.args.revision, control_plane_image=cp["Id"], postgres_image=pg["Id"], compose_sha256=self.compose_sha)
        # PostgreSQL inherits the Docker platform, unlike the explicit application platform.
        self.env.update(DOCKER_DEFAULT_PLATFORM="linux/" + arch, SHAPEBOX_PLATFORM="linux/" + arch,
                        SHAPEBOX_CONTROL_PLANE_IMAGE=cp["Id"], SHAPEBOX_POSTGRES_IMAGE=pg["Id"])

    def preflight(self):
        require_tls13()
        # Resolve context metadata locally before any contact with the daemon.
        host = self.docker("context", "inspect", self.args.docker_context, "--format",
                           "{{.Endpoints.docker.Host}}").stdout.decode().strip()
        require(host.startswith("unix:///"), "preflight requires a local Docker Unix socket")
        self.check_images()
        self.compose("--profile", "tools", "config", "--quiet")
        self.report.update(stage="preflight_only", scope="local image metadata and Compose configuration",
                           preflight_passed=True)

    def run(self):
        require(not self.state.exists(), "state directory must be new")
        parent = self.state.parent
        require(parent.resolve() == parent and parent.is_dir() and parent.stat().st_uid == os.geteuid()
                and parent.stat().st_mode & 0o077 == 0, "state parent must be a private owned real directory")
        require_tls13()
        self.state.mkdir(mode=0o700, parents=False)
        os.umask(0o077)
        self.save()
        try:
            self.check_images()
            self.report["executables"] = self.verify_executables(self.report["control_plane_image"], self.report["architecture"])
            require(not any(self.inventory().values()), "project resources already exist")
            # A conflicting volume/network with no Compose label is also foreign.
            for noun, roles in (("volume", ("config", "database-secret", "database")), ("network", ("backend", "frontend"))):
                for role in roles:
                    require(self.docker(noun, "inspect", self.project + "_" + role, check=False).returncode != 0, "resource name already exists")
            self.before = self.running_baseline()
            self.compose("config", "--quiet")
            self.stage("initialize")
            self.compose("--profile", "tools", "run", "--pull", "never", "--rm", "--no-deps", "initialize")
            repeat = self.compose("--profile", "tools", "run", "--pull", "never", "--rm", "--no-deps", "initialize", check=False)
            require(repeat.returncode != 0 and b"fresh empty named volumes required" in repeat.stderr, "initializer replay did not refuse existing state")
            self.report["initializer_replay_refused"] = True
            self.stage("start_and_bootstrap")
            self.compose("up", "--pull", "never", "-d", "postgres", "control-plane")
            first = self.service_ids(self.inventory())
            self.compose("cp", "control-plane:/run/shapebox/tls.crt", str(self.state / "tls.crt"))
            self.ready()
            self.report["initial_readiness_passed"] = True
            self.compose("--profile", "tools", "run", "--pull", "never", "--rm", "bootstrap")
            self.compose("cp", "control-plane:/run/shapebox/bootstrap/token", str(self.state / "bootstrap-token"))
            password = secrets.token_urlsafe(32)
            credentials = {"email": self.project + "@example.test", "password": password}
            token = (self.state / "bootstrap-token").read_text().strip()
            if self.args.browser:
                self.browser_setup(credentials, token)
            else:
                code, session = self.api("/v1/bootstrap", dict(credentials, token=token, project=self.project))
                require(code == 200 and session.get("user", {}).get("platform_admin") is True, "bootstrap failed")
                self.user = session["user"]["id"]
            code, session = self.api("/v1/login", credentials)
            require(code == 200 and session.get("user", {}).get("platform_admin") is True, "login failed")
            if self.args.browser:
                self.user = session["user"]["id"]
            require(session["user"]["id"] == self.user, "login identity changed")
            code, projects = self.api("/v1/projects")
            require(code == 200 and len(projects["projects"]) == 1 and projects["projects"][0]["name"] == self.project, "project state mismatch")
            self.projects = projects
            self.report["bootstrap_login_project_passed"] = True
            owned = self.inventory()
            require(self.service_ids(owned) == first, "container identity changed during setup")
            volume_pins = owned["volumes"]
            require(len(volume_pins) == 3, "expected three owned volumes")
            for item in owned["containers"]:
                cfg = item["HostConfig"]
                require(cfg["Memory"] == 512 * 1024 * 1024 and cfg["NanoCpus"] == 1000000000, "service limits mismatch")
                require(not cfg["Privileged"], "privileged service refused")
                service = item["Config"]["Labels"]["com.docker.compose.service"]
                if service == "postgres":
                    require(not cfg.get("PortBindings"), "database port exposed")
                else:
                    require(cfg["ReadonlyRootfs"] and item["Config"]["User"] == "61003:61003", "control-plane identity mismatch")
                    require([x.lower() for x in cfg["CapDrop"]] == ["all"] and "no-new-privileges:true" in cfg["SecurityOpt"], "control-plane capability policy mismatch")
                    require(cfg["PortBindings"] == {"8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(self.args.port)}]}, "control-plane port exposure mismatch")
            self.renew_tls()
            retained = self.inventory()
            assert_owned(retained, self.project, self.file)
            require({x["Id"] for x in retained["containers"]} == first, "container identity changed during renewal")
            require(sorted(retained["volumes"], key=lambda x: x["Name"]) == sorted(volume_pins, key=lambda x: x["Name"]),
                    "volume identity changed during renewal")
            self.restart_dashboard(retained)
            self.stage("restart_retaining_volumes")
            self.compose("down")
            require(sorted(self.inventory()["volumes"], key=lambda x: x["Name"]) == sorted(volume_pins, key=lambda x: x["Name"]), "retained volume identity changed")
            self.compose("up", "--pull", "never", "-d", "postgres", "control-plane")
            second = self.service_ids(self.inventory())
            require(first.isdisjoint(second), "service containers were not recreated")
            self.ready()
            self.report["restart_readiness_passed"] = True
            self.verify_served_leaf()
            self.report["tls_renewal_reload_passed"] = True
            code, session = self.api("/v1/session")
            require(code == 200 and session["user"]["id"] == self.user, "session did not survive restart")
            require(self.api("/v1/projects") == (200, self.projects), "project did not survive restart")
            self.report["session_project_restart_passed"] = True
            self.stage("scoped_stop")
            final_owned = self.inventory()
            require(sorted(final_owned["volumes"], key=lambda x: x["Name"]) == sorted(volume_pins, key=lambda x: x["Name"]), "volume identity changed before cleanup")
            require(self.service_ids(final_owned) == second, "container identity changed before cleanup")
            self.compose("down", *(["--volumes"] if self.args.destroy_on_success else []))
            final = self.inventory()
            require(not final["containers"] and not final["networks"], "project services remain")
            require(len(final["volumes"]) == (0 if self.args.destroy_on_success else 3), "volume retention result mismatch")
            after = self.running_baseline()
            self.report["existing_running_containers_preserved"] = self.before <= after
            self.report["concurrent_added_containers"] = sorted(after - self.before)
            require(self.before <= after, "pre-existing running container set changed")
            self.report.update(accepted=True, stage="complete", volumes_retained=not self.args.destroy_on_success)
            self.save()
        except Exception:
            self.report["accepted"] = False
            self.report["failure"] = "acceptance stopped; inspect the recorded stage and private evidence; no automatic failure cleanup attempted"
            self.save()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-context", required=True)
    parser.add_argument("--image", required=True, help="already-local reviewed control-plane image")
    parser.add_argument("--postgres-image", required=True, help="already-local PostgreSQL16 image@sha256:digest")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--preflight-only", action="store_true", help="inspect local image metadata and validate Compose without creating resources")
    parser.add_argument("--state-dir", help="new directory under an existing private parent; retains credentials")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--browser", action="store_true", help="use Chromium forms for setup and password rotation")
    parser.add_argument("--destroy-on-success", action="store_true", help="remove only this new disposable project's volumes after all checks")
    args = parser.parse_args()
    require(1024 <= args.port <= 65535, "nonprivileged TCP port required")
    if args.preflight_only:
        if args.destroy_on_success or args.state_dir or args.browser:
            parser.error("--preflight-only does not take --destroy-on-success, --browser or --state-dir")
    elif not args.state_dir:
        parser.error("--state-dir is required for acceptance")
    run = Acceptance(args)
    if args.preflight_only:
        try:
            run.preflight()
        except Refused as exc:
            print("Compose preflight refused:", exc)
            return 1
        except Exception:
            print("Compose preflight failed while inspecting local prerequisites.")
            return 1
        print(json.dumps(run.report, indent=2))
        return 0
    try:
        run.run()
    except Exception:
        print("Compose acceptance failed; inspect private result.json and any remaining project resources.")
        return 1
    print(json.dumps(run.report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
