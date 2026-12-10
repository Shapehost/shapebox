#!/usr/bin/env python3
"""Opt-in native development Compose acceptance; never adopts a deployment.

Uses local, explicitly selected images and a new random project. Failures preserve
private evidence and attempt no automatic cleanup. Successful runs stop containers and retain
volumes unless --destroy-on-success explicitly requests owned-volume removal.
No browser, KVM, upgrade, production-trust or clean-host qualification is implied.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import time


class Refused(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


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
        self.state = Path(args.state_dir).absolute()
        self.env = os.environ.copy()
        # Ambient Compose overrides must never select additional services/files.
        for key in list(self.env):
            if key.startswith("COMPOSE_"):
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

    def container_ids(self):
        return {x["Id"] for x in self.inventory()["containers"]}

    def running_baseline(self):
        return set(self.docker("ps", "--format", "{{.ID}} {{.Names}}").stdout.decode().splitlines())

    def inspect_image(self, ref, arch):
        item = json.loads(self.docker("image", "inspect", ref).stdout)[0]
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

    def api(self, path, body=None):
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
        result = self.command(argv + ["https://localhost:" + str(self.args.port) + path], check=False, timeout=25)
        # Payloads/cookies stay inside the private state directory, never report/stdout.
        code = int(result.stdout) if result.returncode == 0 and result.stdout.isdigit() else 0
        try:
            value = json.loads(output.read_text())
        except (ValueError, OSError):
            value = None
        return code, value

    def ready(self):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            code, _ = self.api("/v1/session")
            if code in (200, 401):
                return
            time.sleep(1)
        raise Refused("HTTPS readiness deadline expired")

    def run(self):
        require(not self.state.exists(), "state directory must be new")
        parent = self.state.parent
        require(parent.resolve() == parent and parent.is_dir() and parent.stat().st_uid == os.geteuid()
                and parent.stat().st_mode & 0o077 == 0, "state parent must be a private owned real directory")
        self.state.mkdir(mode=0o700, parents=False)
        os.umask(0o077)
        self.save()
        try:
            require(re.fullmatch(r"[0-9a-f]{40}", self.args.revision), "exact source revision required")
            require(re.fullmatch(r".+@sha256:[0-9a-f]{64}", self.args.postgres_image), "PostgreSQL image must be digest-pinned")
            arch = native_arch(self.docker("info", "--format", "{{.Architecture}}").stdout.decode().strip())
            cp = self.inspect_image(self.args.image, arch)
            pg = self.inspect_image(self.args.postgres_image, arch)
            require(cp["Config"].get("Labels", {}).get("org.opencontainers.image.revision") == self.args.revision, "image revision label mismatch")
            require("PG_MAJOR=16" in pg["Config"].get("Env", []), "PostgreSQL16 image required")
            self.report.update(architecture=arch, declared_image_revision=self.args.revision, control_plane_image=cp["Id"], postgres_image=pg["Id"], compose_sha256=self.compose_sha)
            self.report["executables"] = self.verify_executables(cp["Id"], arch)
            self.env.update(SHAPEBOX_PLATFORM="linux/" + arch, SHAPEBOX_CONTROL_PLANE_IMAGE=cp["Id"], SHAPEBOX_POSTGRES_IMAGE=pg["Id"])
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
            self.compose("cp", "control-plane:/run/shapebox/tls.crt", str(self.state / "tls.crt"))
            self.ready()
            self.compose("--profile", "tools", "run", "--pull", "never", "--rm", "bootstrap")
            self.compose("cp", "control-plane:/run/shapebox/bootstrap/token", str(self.state / "bootstrap-token"))
            password = secrets.token_urlsafe(32)
            credentials = {"email": self.project + "@example.test", "password": password}
            code, session = self.api("/v1/bootstrap", dict(credentials, token=(self.state / "bootstrap-token").read_text().strip(), project=self.project))
            require(code == 200 and session.get("user", {}).get("platform_admin") is True, "bootstrap failed")
            self.user = session["user"]["id"]
            code, session = self.api("/v1/login", credentials)
            require(code == 200 and session["user"]["id"] == self.user, "login failed")
            code, projects = self.api("/v1/projects")
            require(code == 200 and len(projects["projects"]) == 1 and projects["projects"][0]["name"] == self.project, "project state mismatch")
            self.projects = projects
            self.report["bootstrap_login_project_passed"] = True
            first = self.container_ids()
            owned = self.inventory()
            assert_owned(owned, self.project, self.file)
            volume_pins = owned["volumes"]
            require(len(volume_pins) == 3, "expected three owned volumes")
            require(len(first) == 2, "expected two service containers")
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
            self.stage("restart_retaining_volumes")
            self.compose("down")
            require(sorted(self.inventory()["volumes"], key=lambda x: x["Name"]) == sorted(volume_pins, key=lambda x: x["Name"]), "retained volume identity changed")
            self.compose("up", "--pull", "never", "-d", "postgres", "control-plane")
            self.ready()
            code, session = self.api("/v1/session")
            require(code == 200 and session["user"]["id"] == self.user, "session did not survive restart")
            require(self.api("/v1/projects") == (200, self.projects), "project did not survive restart")
            second = self.container_ids()
            require(len(second) == 2 and first.isdisjoint(second), "service containers were not recreated")
            self.report["session_project_restart_passed"] = True
            self.stage("scoped_stop")
            final_owned = self.inventory()
            assert_owned(final_owned, self.project, self.file)
            require(sorted(final_owned["volumes"], key=lambda x: x["Name"]) == sorted(volume_pins, key=lambda x: x["Name"]), "volume identity changed before cleanup")
            require({x["Id"] for x in final_owned["containers"]} == second, "container identity changed before cleanup")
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
    parser.add_argument("--state-dir", required=True, help="new directory under an existing private parent; retains credentials")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--destroy-on-success", action="store_true", help="remove only this new disposable project's volumes after all checks")
    args = parser.parse_args()
    require(1024 <= args.port <= 65535, "nonprivileged TCP port required")
    run = Acceptance(args)
    try:
        run.run()
    except Exception:
        print("Compose acceptance failed; inspect private result.json and any remaining project resources.")
        return 1
    print(json.dumps(run.report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
