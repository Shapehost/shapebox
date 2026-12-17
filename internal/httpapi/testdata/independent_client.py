"""Independent v1 loopback consumer. Receive only synthetic fixture data on stdin."""
import http.client
import ipaddress
import json
import sys
import urllib.parse


def main():
    f = json.load(sys.stdin)
    url = urllib.parse.urlsplit(f["address"])
    assert url.scheme == "http" and ipaddress.ip_address(url.hostname).is_loopback
    cookie = {"Cookie": f["cookie"]}
    bearer = {"Authorization": "Bearer " + f["cookie"].split("=", 1)[1]}

    def get(path, status=200, headers=cookie):
        client = http.client.HTTPConnection(url.hostname, url.port, timeout=4)
        try:
            client.request("GET", path, headers=headers)
            response = client.getresponse()
            assert response.status == status, (response.status, status)
            assert response.getheader("Cache-Control") == "no-store"
            return json.load(response)
        finally:
            client.close()

    session = get("/v1/session")
    assert session["terminal_relay_enabled"] is f["terminal"]
    assert session["preview_enabled"] is f["preview"]
    assert session["desktop_relay_enabled"] is False and session["file_stream_enabled"] is False
    assert get("/v1/session", 401, bearer)["error"] == "unauthorized"
    base = "/v1/projects/" + f["project"]
    other = "/v1/projects/" + f["other"]
    assert get("/v1/version", 404)["error"] == "not_found"
    assert get(base + "/machines?limit=1&limit=2", 400)["error"] == "query_not_supported"
    machines = get(base + "/machines")["machines"]
    assert len(machines) == 1
    assert machines[0]["id"] == f["machine"] and machines[0]["project_id"] == f["project"]
    assert get(other + "/machines")["machines"] == []
    operation = "/operations/" + f["operation"]
    record = get(base + operation)
    assert record["ID"] == f["operation"] and record["ProjectID"] == f["project"]
    assert {"Revision", "Status", "DesiredState", "ObservedState"} <= record.keys()
    assert get(other + operation, 404)["error"] == "not_found"
    assert get("/v1/projects/foreign" + operation, 404)["error"] == "not_found"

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


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("probe requires assertions")
    try:
        main()
    except Exception as error:
        # Keep all response bodies, request headers and fixture values out of CI logs.
        trace = error.__traceback__
        while trace.tb_next is not None and trace.tb_next.tb_frame.f_code.co_filename == __file__:
            trace = trace.tb_next
        raise SystemExit(f"{type(error).__name__} at probe line {trace.tb_lineno}") from None
    print("ok")
