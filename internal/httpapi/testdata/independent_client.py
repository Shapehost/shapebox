"""Independent v1 loopback consumer. Receive only synthetic fixture data on stdin."""
import base64
import http.client
import ipaddress
import json
import sys
import urllib.parse


def operation_events(response, *, strict=False):
    assert response.getheader("Content-Type") == "text/event-stream"
    # Each fixture sends an initial comment and at most three event frames.
    for frame_index in range(4):
        frame = bytearray()
        while True:
            line = response.readline(2049 - len(frame))
            if not line:
                assert frame_index > 0 and not frame
                return
            frame.extend(line)
            assert len(frame) <= 2048
            if line == b"\n":
                break
        if strict:
            if frame_index == 0:
                assert frame == b": operation lifecycle notifications; refresh the operation snapshot\n\n"
                continue
            assert frame.startswith(b"id: ") and frame.count(b"\n") == 4
            assert b"\nevent: operation\ndata: " in frame
        lines = [line for line in frame.decode().split("\n") if line and not line.startswith(":")]
        if not lines:
            continue
        fields = dict(line.split(": ", 1) for line in lines)
        assert len(lines) == 3 and fields["event"] == "operation"
        yield fields["id"], json.loads(fields["data"])
    assert response.read(1) == b""


def read_events(response):
    return list(operation_events(response))


def event_scope(f):
    return ":".join(base64.urlsafe_b64encode(f[key].encode()).decode().rstrip("=")
                    for key in ("project", "operation"))


def check_history(f, history, start, stop=3):
    scope = event_scope(f)
    assert len(history) == stop - start
    for revision, (cursor, event) in enumerate(history, start):
        assert cursor == f"v1:{scope}:{revision}"
        assert set(event) == {"operation_id", "type", "revision", "created_at"}
        assert type(event["revision"]) is int
        assert event["operation_id"] == f["operation"] and event["revision"] == revision
        assert event["type"] == ("operation.requested" if revision == 0 else "operation.transitioned")
        assert isinstance(event["created_at"], str) and event["created_at"]


def restart_probe(f, get, cookie, logout):
    phase = f["restart_phase"]
    assert phase in ("initial", "resume_logout", "resume", "gap", "revoked")
    operation = "/v1/projects/" + f["project"] + "/operations/" + f["operation"]
    path = operation + "/events"
    headers = cookie.copy()
    if phase != "initial":
        assert f["cursor"] == f"v1:{event_scope(f)}:0"
        headers["Last-Event-ID"] = f["cursor"]

    def refusal(response):
        assert response.getheader("Content-Type") == "application/json"
        return json.load(response)

    def check_snapshot(revision, status):
        snapshot = get(operation)
        assert snapshot["ID"] == f["operation"] and snapshot["ProjectID"] == f["project"]
        assert type(snapshot["Revision"]) is int and snapshot["Revision"] == revision
        assert snapshot["Status"] == status

    if phase == "initial":
        # Disconnect after the first complete frame without waiting for terminal EOF.
        initial = get(path, decode=lambda r: next(operation_events(r, strict=True)))
        check_history(f, [initial], 0, stop=1)
        check_snapshot(0, "pending")
        return {"cursor": initial[0]}
    if phase == "revoked":
        assert get("/v1/session", 401, decode=refusal) == {"error": "unauthorized"}
        assert get(path, 401, headers, refusal) == {"error": "unauthorized"}
        assert get(operation, 401, decode=refusal) == {"error": "unauthorized"}
        return
    if phase == "gap":
        assert get(path, 409, headers, refusal) == {"error": "event_history_unavailable"}
    else:
        history = get(path, headers=headers, decode=lambda r: list(operation_events(r, strict=True)))
        check_history(f, history, 1)
    check_snapshot(2, "succeeded")
    if phase == "resume_logout":
        logout(get("/v1/session"))
    elif phase == "resume":
        assert get("/v1/session")["csrf"]


def create_probe(f, url, cookie, session):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    owner = session["user"]["id"]
    headers = {**cookie, "Origin": f["address"], "Content-Type": "application/json",
               "X-CSRF-Token": session["csrf"]}

    def create(name, status=200, barrier=None):
        body = json.dumps({"key": f["key"], "spec": {"name": name, "owner_id": owner}})
        client = http.client.HTTPConnection(url.hostname, url.port, timeout=4)
        try:
            if barrier:
                barrier.wait(timeout=4)
            client.request("POST", "/v1/admin/projects", body=body, headers=headers)
            if f["create_phase"] == "disconnect":
                try:
                    client.getresponse()
                except http.client.RemoteDisconnected:
                    return
                raise AssertionError("unexpected project response headers")
            with client.getresponse() as response:
                assert response.status == status
                assert response.getheader("Cache-Control") == "no-store"
                assert response.getheader("Content-Type") == "application/json"
                if f["create_phase"] == "retry":
                    return json.load(response)
        finally:
            client.close()

    if f["create_phase"] in ("discard", "disconnect"):
        return create(f["name"])
    assert f["create_phase"] == "retry"
    receipt = json.loads(f["receipt"])
    assert set(receipt) == {"id", "action", "project_id", "user_id", "role", "created_at"}
    assert receipt["action"] == "project.create" and receipt["role"] == "owner"
    assert receipt["user_id"] == owner and receipt["created_at"]
    barrier = Barrier(2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        retries = [pool.submit(create, f["name"], 200, barrier) for _ in range(2)]
        for retry in retries:
            assert retry.result() == receipt
    assert create(f["name"] + " changed", 409) == {"error": "provisioning_conflict"}


def inventory_probe(f, get):
    phase = f["inventory_phase"]
    assert phase in ("first", "continued", "removed", "owner")
    projects = get("/v1/projects")["projects"]
    cursor = f["cursor"]
    if phase == "removed":
        assert projects == [] and cursor == "hist-2"
        query = urllib.parse.urlencode({"view": "history", "limit": 2, "after": cursor})
        path = "/v1/projects/" + f["project"] + "/machines?" + query
        assert get(path, 403) == {"error": "unauthorized"}
        return

    role = "owner" if phase == "owner" else "viewer"
    assert len(projects) == 1
    project = projects[0]
    assert project["id"] == f["project"] and project["role"] == role
    path = "/v1/projects/" + project["id"] + "/machines"

    def page(query, expected, next_after=None):
        data = get(path + ("?" + urllib.parse.urlencode(query) if query else ""))
        assert all(m["project_id"] == project["id"] for m in data["machines"])
        assert [m["id"] for m in data["machines"]] == expected
        if next_after is None:
            assert "next_after" not in data
        else:
            assert data["next_after"] == next_after
            return data["next_after"]

    if phase == "first":
        first = page({"view": "history", "limit": 1}, ["hist-2"], "hist-2")
        return {"next_after": first}

    assert cursor == "hist-2"
    after = page({"view": "history", "limit": 2, "after": cursor}, ["hist-4", "hist-5"], "hist-5")
    page({"view": "history", "limit": 2, "after": after}, ["hist-6"])
    # The insertion behind the cursor becomes visible only on a fresh walk.
    history = ["hist-1", "hist-2", "hist-4", "hist-5", "hist-6"]
    after = page({"view": "history", "limit": 3}, history[:3], "hist-4")
    page({"view": "history", "limit": 3, "after": after}, history[3:])
    page({"view": "active"}, [f["machine"]])
    page({}, sorted([f["machine"], *history]))


def main():
    f = json.load(sys.stdin)
    url = urllib.parse.urlsplit(f["address"])
    assert url.scheme == "http" and ipaddress.ip_address(url.hostname).is_loopback
    cookie = {"Cookie": f["cookie"]}
    bearer = {"Authorization": "Bearer " + f["cookie"].split("=", 1)[1]}

    def get(path, status=200, headers=cookie, decode=json.load):
        client = http.client.HTTPConnection(url.hostname, url.port, timeout=4)
        try:
            client.request("GET", path, headers=headers)
            response = client.getresponse()
            assert response.status == status, (response.status, status)
            assert response.getheader("Cache-Control") == "no-store"
            return decode(response)
        finally:
            client.close()

    def logout(session):
        client = http.client.HTTPConnection(url.hostname, url.port, timeout=4)
        try:
            headers = {**cookie, "Origin": f["address"], "Content-Type": "application/json",
                       "X-CSRF-Token": session["csrf"]}
            client.request("POST", "/v1/logout", body=b"{}", headers=headers)
            with client.getresponse() as result:
                assert result.status == 204 and result.read() == b""
        finally:
            client.close()

    if "restart_phase" in f:
        return restart_probe(f, get, cookie, logout)

    session = get("/v1/session")
    if "inventory_phase" in f:
        return inventory_probe(f, get)
    if "create_phase" in f:
        return create_probe(f, url, cookie, session)
    assert session["terminal_relay_enabled"] is f["terminal"]
    assert session["preview_enabled"] is f["preview"]
    assert session["desktop_relay_enabled"] is False and session["file_stream_enabled"] is False
    assert get("/v1/session", 401, bearer)["error"] == "unauthorized"
    base = "/v1/projects/" + f["project"]
    other = "/v1/projects/" + f["other"]
    assert get("/v1/version", 404)["error"] == "not_found"
    assert get(base + "/machines?limit=1&limit=2", 400)["error"] == "query_not_supported"
    machines = get(base + "/machines")["machines"]
    assert sorted(m["id"] for m in machines) == sorted([f["machine"], *f["history"]])
    assert all(m["project_id"] == f["project"] for m in machines)
    assert get(other + "/machines")["machines"] == []

    def check_pages(view, expected):
        query = {"view": view, "limit": 1}
        for index, machine_id in enumerate(expected):
            page = get(base + "/machines?" + urllib.parse.urlencode(query))
            assert len(page["machines"]) == 1
            machine = page["machines"][0]
            assert machine["id"] == machine_id and machine["project_id"] == f["project"]
            if index + 1 == len(expected):
                assert "next_after" not in page
            else:
                assert page["next_after"] == machine_id
                query["after"] = page["next_after"]

    check_pages("active", [f["machine"]])
    check_pages("history", f["history"])
    operation = "/operations/" + f["operation"]
    record = get(base + operation)
    assert record["ID"] == f["operation"] and record["ProjectID"] == f["project"]
    assert {"Revision", "Status", "DesiredState", "ObservedState"} <= record.keys()
    assert get(other + operation, 404)["error"] == "not_found"
    assert get("/v1/projects/foreign" + operation, 404)["error"] == "not_found"

    path = base + operation + "/events"
    history = get(path, decode=read_events)
    scope = event_scope(f)
    check_history(f, history, 0)

    def resume(cursor):
        return {**cookie, "Last-Event-ID": cursor}

    for index in (0, 0, 1, 2):
        assert get(path, headers=resume(history[index][0]), decode=read_events) == history[index + 1:]
    assert get(path, 400, resume(f"v1:{scope}:01"))["error"] == "invalid_event_cursor"
    assert get(other + operation + "/events", 400, resume(history[0][0]))["error"] == "invalid_event_cursor"
    assert get(path, 409, resume(f"v1:{scope}:3"))["error"] == "event_cursor_ahead"
    snapshot = get(base + operation)
    assert snapshot["Revision"] == history[-1][1]["revision"] and snapshot["Status"] == "succeeded"

    route = "/machines/" + f["machine"] + "/previews/" + f["route"]
    assert get(base + route, 401, bearer)["error"] == "unauthorized"
    if f["preview"]:
        result = get(base + route)
        assert result["id"] == f["route"] and result["expected_host"] == f["host"]
        assert result["discovery"]["machine_id"] == f["machine"]
        assert result["discovery"]["project_id"] == f["project"]
        assert result["phase"] == "pending_discovery" and "auth_session_id" not in result
        assert get(other + route, 403)["error"] == "unauthorized"
    else:
        assert get(base + route, 404)["error"] == "not_found"
        assert get(other + route, 404)["error"] == "not_found"

    def sign_out_with_open_feed(response):
        events = operation_events(response)
        _, initial = next(events)
        assert initial["operation_id"] == f["pending"] and initial["revision"] == 0
        assert initial["type"] == "operation.requested"
        logout(session)
        # The pending operation cannot end the stream. Wait for server-side EOF.
        assert list(events) == []

    get(base + "/operations/" + f["pending"] + "/events", decode=sign_out_with_open_feed)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("probe requires assertions")
    try:
        result = main()
    except Exception as error:
        # Keep all response bodies, request headers and fixture values out of CI logs.
        trace = error.__traceback__
        while trace.tb_next is not None and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        raise SystemExit(f"{type(error).__name__} at probe line {trace.tb_lineno}") from None
    print("ok" if result is None else json.dumps(result, separators=(",", ":")))
