"""The Dependency-Track client (tools/dtrack.py) uploads, waits and reports.

Pinned against a local stand-in for the server (http.server on a free port)
that answers the endpoints the client uses as Dependency-Track 5.2 does:
multipart uploads returning a token and the project's UUID, a token that
stays processing for a few polls, findings paged by pageSize and pageNumber
with X-Total-Count, and current metrics. The tests pin the order (the VEX
after the SBOM's processing ends), the paging, the fallback to metrics when
the key lacks VIEW_VULNERABILITY, that errors fail loudly, that settings come
from the environment, and that the key reaches only the X-Api-Key header of
the configured server: never output, never an error, never a redirect.
"""

import email.parser
import email.policy
import http.server
import json
import threading
import urllib.parse

import pytest

import dtrack

KEY = "odt_TESTKEY_d0n0tPr1ntM3"
PROJECT = "3f1b7a52-1d0c-4d6e-9a41-6f2d0c1e5b77"
TOKENS = {"bom": "8d1c3f0e-2b7a-4c11-9e55-0a6b3c2d1e4f", "vex": "c0ffee00-1111-4222-8333-444455556666"}


class Server:
    """A Dependency-Track stand-in recording what it was asked."""

    def __init__(self):
        self.requests = []
        self.polls = {token: 2 for token in TOKENS.values()}
        self.status = {}
        self.forbidden = set()
        self.fail = {}
        self.redirect = None
        self.page_cap, self.ignore_page, self.total = 1000, False, None
        kernel = [{"name": "kernel", "version": "6.12.120"}] * 230
        curl = [{"name": "curl", "version": "8.23.0"}] * 20
        states = ["NOT_AFFECTED"] * 150 + ["IN_TRIAGE"] * 60 + [None] * 20 + ["EXPLOITABLE"] * 2 + [None] * 18
        self.findings = [
            {"matrix": f"{PROJECT}:{component['name']}:{index}", "component": component,
             "vulnerability": {"vulnId": f"CVE-2026-{index}", "source": "NVD", "severity": "HIGH"},
             "analysis": ({"state": state, "isSuppressed": state == "NOT_AFFECTED"} if state
                          else {"isSuppressed": False})}
            for index, (component, state) in enumerate(zip(kernel + curl, states, strict=True))]
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                server.answer(self, "GET")

            def do_POST(self):
                server.answer(self, "POST")

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self):
        return [f"{method} {path}" for method, path, *_ in self.requests]

    def answer(self, handler, method):
        parsed = urllib.parse.urlsplit(handler.path)
        query = dict(urllib.parse.parse_qsl(parsed.query))
        body = handler.rfile.read(int(handler.headers.get("Content-Length") or 0))
        self.requests.append((method, parsed.path, query, dict(handler.headers), body))
        path = parsed.path
        if self.redirect:
            return self.send(handler, 302, b"", {"Location": self.redirect})
        if handler.headers.get("X-Api-Key") != KEY:
            # A server that echoes what it got: the client must still not show it.
            return self.send(handler, 401, json.dumps(
                {"title": "Unauthorized", "detail": f"no such key {handler.headers.get('X-Api-Key')}"}).encode())
        for prefix, (status, text) in self.fail.items():
            if path.startswith(prefix):
                return self.send(handler, status, text.encode())
        if method == "POST" and path in ("/api/v1/bom", "/api/v1/vex"):
            kind = path.rsplit("/", 1)[1]
            return self.json(handler, {"token": TOKENS[kind], "projectUuid": PROJECT})
        if path.startswith("/api/v1/event/token/"):
            token = path.rsplit("/", 1)[1]
            if self.polls.get(token, 0) > 0:
                self.polls[token] -= 1
                return self.json(handler, {"processing": True, "status": "RUNNING"})
            return self.json(handler, {"processing": False, "status": self.status.get(token, "COMPLETED")})
        if path == "/api/v1/project/lookup":
            if query.get("name") == "openwrt-gateway":
                return self.json(handler, {"uuid": PROJECT, "name": query["name"], "version": query.get("version")})
            return self.send(handler, 404, b"The project could not be found.")
        if path == f"/api/v1/finding/project/{PROJECT}":
            if "findings" in self.forbidden:
                return self.send(handler, 403, json.dumps({"title": "Forbidden", "status": 403,
                                                           "detail": "Access forbidden"}).encode())
            size = min(int(query.get("pageSize", 100)), self.page_cap)
            number = 1 if self.ignore_page else int(query.get("pageNumber", 1))
            page = self.findings[(number - 1) * size:number * size]
            return self.json(handler, page, {"X-Total-Count": str(self.total or len(self.findings))})
        if path == f"/api/v1/metrics/project/{PROJECT}/current":
            return self.json(handler, {"components": 340, "vulnerableComponents": 2, "findingsTotal": 250,
                                       "findingsAudited": 212, "findingsUnaudited": 38, "suppressed": 150,
                                       "critical": 1, "high": 99, "medium": 0, "low": 0, "unassigned": 0,
                                       "inheritedRiskScore": 409.0, "lastOccurrence": 1798545600000})
        return self.send(handler, 404, b"")

    def json(self, handler, value, headers=None):
        self.send(handler, 200, json.dumps(value).encode(), {"Content-Type": "application/json", **(headers or {})})

    @staticmethod
    def send(handler, status, body, headers=None):
        handler.send_response(status)
        for name, value in (headers or {}).items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


@pytest.fixture
def server(monkeypatch, tmp_path):
    fake = Server()
    key = tmp_path / "dtrack-api-key"
    key.write_text(KEY + "\n")
    key.chmod(0o600)
    for name in ("ASK_DTRACK_URL", "ASK_DTRACK_API_KEY", "ASK_DTRACK_API_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ASK_DTRACK_URL", fake.url)
    monkeypatch.setenv("ASK_DTRACK_API_KEY_FILE", str(key))
    monkeypatch.setattr(dtrack, "POLL", 0.01)
    yield fake
    fake.close()


@pytest.fixture
def documents(tmp_path):
    sbom, vex = tmp_path / "gateway.cdx.json", tmp_path / "kernel.vex.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4", "components": []}))
    vex.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4", "vulnerabilities": []}))
    return sbom, vex


def no_key(capsys, *errors):
    out = capsys.readouterr()
    for text in (out.out, out.err, *map(str, errors)):
        assert KEY not in text
    return out.out


def form(body, headers):
    """A multipart/form-data body's fields, by name: (filename, content)."""
    message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        f"Content-Type: {headers['Content-Type']}\r\n\r\n".encode() + body)
    return {part.get_param("name", header="content-disposition"): (part.get_filename(), part.get_content())
            for part in message.iter_parts()}


def test_the_sbom_goes_first_and_the_vex_once_its_processing_ends(server, documents, capsys):
    sbom, vex = documents
    assert dtrack.main(["upload", "--sbom", str(sbom), "--vex", str(vex), "--project", "openwrt-gateway",
                        "--version", "1.7.2"]) == 0
    paths = server.paths()
    bom_poll, vex_poll = f"GET /api/v1/event/token/{TOKENS['bom']}", f"GET /api/v1/event/token/{TOKENS['vex']}"
    assert paths[0] == "POST /api/v1/bom" and paths[1:4] == [bom_poll] * 3
    assert paths[4] == "POST /api/v1/vex" and paths[5:8] == [vex_poll] * 3
    method, path, query, headers, body = server.requests[0]
    fields = form(body, headers)
    assert {name: value for name, (_, value) in fields.items() if name != "bom"} == {
        "autoCreate": "true", "projectName": "openwrt-gateway", "projectVersion": "1.7.2"}
    assert fields["bom"] == ("gateway.cdx.json", sbom.read_bytes())
    vex_fields = form(server.requests[4][4], server.requests[4][3])
    assert vex_fields["project"] == (None, PROJECT) and vex_fields["vex"][1] == vex.read_bytes()
    assert all(request[3]["X-Api-Key"] == KEY for request in server.requests)
    out = no_key(capsys)
    assert "kernel 6.12.120: 230 findings: 150 not_affected, 60 in_triage, 20 no analysis" in out
    assert "curl 8.23.0: 20 findings: 2 exploitable, 18 no analysis" in out


def test_findings_are_read_page_by_page_up_to_the_total(server):
    client = dtrack.Client(server.url, KEY)
    assert len(client.findings(PROJECT)) == 250
    pages = [request[2] for request in server.requests if request[1].startswith("/api/v1/finding/")]
    assert [page["pageNumber"] for page in pages] == ["1", "2", "3"]
    assert {page["pageSize"] for page in pages} == {str(dtrack.PAGE)} and {page["suppressed"] for page in pages} \
        == {"true"}


def test_findings_are_read_up_to_the_total_however_the_server_sizes_its_pages(server):
    server.page_cap = 40
    assert len(dtrack.Client(server.url, KEY).findings(PROJECT)) == 250


def test_a_page_that_ends_before_the_total_is_refused(server):
    server.total = 300
    with pytest.raises(SystemExit, match="X-Total-Count"):
        dtrack.Client(server.url, KEY).findings(PROJECT)


@pytest.mark.parametrize("content", [KEY + "\nsecond-line-secret\n", KEY + " second-line-secret\n",
                                     KEY + "\x01second-line-secret\n"])
def test_a_key_holding_whitespace_or_control_characters_is_refused_unshown(server, tmp_path, capsys, content):
    (tmp_path / "dtrack-api-key").write_text(content)
    with pytest.raises(SystemExit, match="ASK_DTRACK_API_KEY_FILE") as raised:
        dtrack.settings()
    assert "second-line-secret" not in str(raised.value)
    no_key(capsys, raised.value)


def test_a_key_from_the_environment_is_held_to_the_same(server, monkeypatch, capsys):
    monkeypatch.delenv("ASK_DTRACK_API_KEY_FILE")
    monkeypatch.setenv("ASK_DTRACK_API_KEY", KEY + "\nsecond-line-secret")
    with pytest.raises(SystemExit, match="ASK_DTRACK_API_KEY") as raised:
        dtrack.settings()
    assert "second-line-secret" not in str(raised.value)
    no_key(capsys, raised.value)


def test_a_request_the_client_cannot_send_fails_without_showing_the_key(server, capsys):
    client = dtrack.Client(server.url, KEY + "\nsecond-line-secret")
    with pytest.raises(SystemExit) as raised:
        client.metrics(PROJECT)
    assert "second-line-secret" not in str(raised.value)
    no_key(capsys, raised.value)


def test_a_server_that_ignores_the_page_number_is_refused(server):
    server.ignore_page = True
    with pytest.raises(SystemExit, match="pageNumber"):
        dtrack.Client(server.url, KEY).findings(PROJECT)


def test_without_view_vulnerability_the_summary_shows_metrics_and_says_why(server, capsys):
    server.forbidden.add("findings")
    assert dtrack.main(["summary", "--project", "openwrt-gateway", "--version", "1.7.2"]) == 0
    out = no_key(capsys)
    assert "VIEW_VULNERABILITY" in out and "250 findings" in out and "150 suppressed" in out


def test_the_findings_command_lists_one_row_per_finding(server, capsys):
    assert dtrack.main(["findings", "--project", "openwrt-gateway", "--version", "1.7.2",
                        "--component", "curl"]) == 0
    rows = no_key(capsys).splitlines()
    assert rows[0].split("\t") == ["component", "version", "vulnerability", "source", "severity", "state",
                                   "suppressed"]
    assert len(rows) == 21 and rows[1].split("\t")[:3] == ["curl", "8.23.0", "CVE-2026-230"]


@pytest.mark.parametrize("prefix, status", [("/api/v1/bom", 500), ("/api/v1/vex", 400), ("/api/v1/event", 503)])
def test_an_http_error_fails_loudly(server, documents, capsys, prefix, status):
    server.fail[prefix] = (status, json.dumps({"title": "Bad", "detail": f"echoed {KEY}", "errors": ["schema"]}))
    sbom, vex = documents
    with pytest.raises(SystemExit) as raised:
        dtrack.main(["upload", "--sbom", str(sbom), "--vex", str(vex), "--project", "openwrt-gateway",
                     "--version", "1.7.2"])
    message = str(raised.value)
    assert f"HTTP {status}" in message and prefix in message and "schema" in message
    no_key(capsys, raised.value)


def test_a_refused_key_fails_loudly_without_showing_it(server, documents, capsys, tmp_path):
    (tmp_path / "dtrack-api-key").write_text("odt_WRONG_but_also_secret\n")
    with pytest.raises(SystemExit) as raised:
        dtrack.main(["upload", "--sbom", str(documents[0]), "--project", "openwrt-gateway", "--version", "1.7.2"])
    assert "HTTP 401" in str(raised.value) and "odt_WRONG_but_also_secret" not in str(raised.value)
    no_key(capsys, raised.value)


def test_processing_that_fails_fails_loudly(server, documents, capsys):
    server.status[TOKENS["bom"]] = "FAILED"
    with pytest.raises(SystemExit, match="FAILED"):
        dtrack.main(["upload", "--sbom", str(documents[0]), "--project", "openwrt-gateway", "--version", "1.7.2"])
    assert "POST /api/v1/vex" not in server.paths()


def test_processing_that_does_not_end_times_out(server, documents):
    server.polls[TOKENS["bom"]] = 10 ** 6
    with pytest.raises(SystemExit, match="still processing"):
        dtrack.main(["upload", "--sbom", str(documents[0]), "--project", "openwrt-gateway", "--version", "1.7.2",
                     "--wait", "0.2"])


def test_a_vex_alone_names_the_project(server, documents, capsys):
    assert dtrack.main(["upload", "--vex", str(documents[1]), "--project", "openwrt-gateway",
                        "--version", "1.7.2"]) == 0
    fields = form(server.requests[0][4], server.requests[0][3])
    assert (fields["projectName"][1], fields["projectVersion"][1]) == ("openwrt-gateway", "1.7.2")
    no_key(capsys)


def test_a_redirect_is_not_followed(server, documents, capsys):
    elsewhere = Server()
    try:
        server.redirect = elsewhere.url + "/api/v1/bom"
        with pytest.raises(SystemExit, match="HTTP 302"):
            dtrack.main(["upload", "--sbom", str(documents[0]), "--project", "openwrt-gateway",
                         "--version", "1.7.2"])
        assert elsewhere.requests == []
    finally:
        elsewhere.close()
    no_key(capsys)


def test_an_unreachable_server_fails_loudly(server, documents, capsys, monkeypatch):
    url = server.url
    server.close()
    monkeypatch.setenv("ASK_DTRACK_URL", url)
    with pytest.raises(SystemExit, match="POST") as raised:
        dtrack.main(["upload", "--sbom", str(documents[0]), "--project", "openwrt-gateway", "--version", "1.7.2"])
    no_key(capsys, raised.value)
    server.close = lambda: None


def test_settings_come_from_the_environment(server, monkeypatch, tmp_path):
    assert dtrack.settings() == (server.url, KEY)
    monkeypatch.setenv("ASK_DTRACK_URL", server.url + "/api/")
    assert dtrack.settings()[0] == server.url
    monkeypatch.setenv("ASK_DTRACK_API_KEY", KEY)
    with pytest.raises(SystemExit, match="not both"):
        dtrack.settings()
    monkeypatch.delenv("ASK_DTRACK_API_KEY_FILE")
    assert dtrack.settings() == (server.url, KEY)
    monkeypatch.delenv("ASK_DTRACK_API_KEY")
    with pytest.raises(SystemExit, match="ASK_DTRACK_API_KEY_FILE"):
        dtrack.settings()
    monkeypatch.setenv("ASK_DTRACK_API_KEY_FILE", str(tmp_path / "absent"))
    with pytest.raises(SystemExit, match="ASK_DTRACK_API_KEY_FILE"):
        dtrack.settings()
    monkeypatch.delenv("ASK_DTRACK_URL")
    with pytest.raises(SystemExit, match="ASK_DTRACK_URL"):
        dtrack.settings()
    monkeypatch.setenv("ASK_DTRACK_URL", "dtrack.example.com:8080")
    with pytest.raises(SystemExit, match="http"):
        dtrack.settings()
