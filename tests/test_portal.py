"""The demo portal can act on the OT side, so its web interface is tested as hostile territory."""
import http.client
import json
import threading
from pathlib import Path

import pytest

from guard import rx
from portal import server
from sim.samples import all_samples

STATIC = Path(server.__file__).parent / "static"


@pytest.fixture
def portal(policy, tmp_path):
    httpd = server.make_server(0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def call(httpd, method, path, body=None, headers=None, host=None):
    port = httpd.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    send = {"Host": host or f"127.0.0.1:{port}", **(headers or {})}
    if body is not None:
        send.setdefault("Content-Length", str(len(body)))
    connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for key, value in send.items():
        connection.putheader(key, value)
    connection.endheaders(body)
    response = connection.getresponse()
    out = response.status, dict(response.getheaders()), response.read()
    connection.close()
    return out


def post(httpd, path, body=b"", **headers):
    return call(httpd, "POST", path, body, {"X-Demo-Portal": "1", **headers})


def dropped(tmp_path):
    folder = tmp_path / "ot" / "drop"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def test_listens_on_this_computer_only(portal):
    assert portal.server_address[0] == "127.0.0.1"


def test_pages_have_security_headers(portal):
    for path in server.PAGES:
        status, headers, _ = call(portal, "GET", path)
        assert status == 200
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert "default-src 'self'" in headers["Content-Security-Policy"]


def test_page_never_inserts_data_as_html():
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert risky not in script


@pytest.mark.parametrize("host", ["attacker.example", "attacker.example:8502", "127.0.0.1", "0.0.0.0:1"])
def test_other_host_names_are_refused(portal, tmp_path, host):
    assert call(portal, "GET", "/api/state", host=host)[0] == 403
    assert call(portal, "POST", "/api/sample/csv", b"", {"X-Demo-Portal": "1"}, host=host)[0] == 403
    assert dropped(tmp_path) == []


def test_post_from_another_web_page_is_refused(portal, tmp_path):
    assert call(portal, "POST", "/api/sample/csv", b"")[0] == 403
    assert post(portal, "/api/sample/csv", Origin="http://attacker.example")[0] == 403
    assert dropped(tmp_path) == []


def test_no_permission_is_given_to_other_origins(portal):
    status, headers, _ = call(portal, "OPTIONS", "/api/sample/csv")
    assert status >= 400
    assert not any(k.lower().startswith("access-control-") for k in headers)


@pytest.mark.parametrize("path", ["/../guard/rx.py", "/static/../server.py", "/server.py", "/%2e%2e/run_local.py",
                                  "/api/file?id=../../../../etc/passwd", "/api/file", "/api/unknown"])
def test_only_listed_pages_and_known_files_are_served(portal, path):
    assert call(portal, "GET", path)[0] == 404


@pytest.mark.parametrize("path", ["/api/sample/other", "/api/modbus/other", "/api/delete", "/api/abnormal/x"])
def test_unknown_actions_are_refused(portal, tmp_path, path):
    assert post(portal, path)[0] == 404
    assert dropped(tmp_path) == []


@pytest.mark.parametrize("name", ["..%2F..%2Fevil.csv", "..%5C..%5Cevil.csv", ".hidden.csv", "%2Fetc%2Fpasswd",
                                  "", "a" * 10 + "." + "b" * 119, "%00%0A.csv"])
def test_upload_stays_in_the_drop_folder_and_is_never_hidden(portal, tmp_path, name):
    status, _, body = post(portal, "/api/upload", b"a,b\n1,2\n", **{"X-Filename": name})
    assert status == 200
    stored = json.loads(body)["file"]
    assert dropped(tmp_path) == [stored]
    assert not stored.startswith(".") and "/" not in stored and "\\" not in stored
    assert rx.safe_name(stored) == stored  # the guard keeps the same name, so the page finds the result


def test_upload_size_limit(portal, tmp_path, policy):
    limit = policy["files"]["max_input_bytes"]
    status, _, _ = call(portal, "POST", "/api/upload", None,
                        {"X-Demo-Portal": "1", "X-Filename": "big.txt", "Content-Length": str(limit + 1)})
    assert status == 413
    for length in ("-1", "abc"):
        assert call(portal, "POST", "/api/upload", None,
                    {"X-Demo-Portal": "1", "Content-Length": length})[0] in (411, 413)
    assert dropped(tmp_path) == []


def test_modbus_reports_when_the_gate_is_down(portal, monkeypatch):
    monkeypatch.setenv("GATE_PORT", "1")
    assert post(portal, "/api/modbus/write")[0] == 502


def test_results_and_before_after_views(portal, tmp_path, policy):
    inbox = rx.folders()["inbox"]
    for number, (name, data) in enumerate(all_samples().items()):
        path = inbox / f"{number}__{name}"
        path.write_bytes(data)
        rx.handle_file(path, policy)
    state = json.loads(call(portal, "GET", "/api/state")[2])
    assert state["counts"]["files_released"] == 3 and state["counts"]["files_blocked"] == 4
    views = {f["file"]: json.loads(call(portal, "GET", "/api/file?id=" + f["id"])[2]) for f in state["files"]}
    assert views["02_maintenance_report.pdf"]["image"].startswith("data:image/png;base64,")
    locked = views["04_password_protected.zip"]
    assert locked["after"] is None and locked["image"] is None


def test_counters_keep_counting_in_a_long_demo(portal, tmp_path):
    log = tmp_path / "it" / "telemetry.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text('{"tag": "turbine_rpm", "value": 1}\n' * 6000)
    assert json.loads(call(portal, "GET", "/api/state")[2])["counts"]["delivered"] == 6000
