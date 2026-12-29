"""Upload an SBOM, and a VEX, to Dependency-Track and report the project.

  upload    POST /api/v1/bom, multipart, autoCreate: the project PROJECT at
            VERSION is made on its first upload. The returned token is polled
            (GET /api/v1/event/token/<token>) until processing ends; on
            Dependency-Track 5 it follows the vulnerability analysis the
            import starts. Then the VEX, POST /api/v1/vex, polled the same
            way. The VEX goes after the analysis because 5.2's import skips
            a VEX whole while the project has no vulnerability yet; once it
            has one, it stores an analysis for every statement it matches to
            a component, a finding or not. Then the summary.
  summary   the project's findings per component and analysis state (GET
            /api/v1/finding/project/<uuid>, suppressed ones included, read
            page by page up to X-Total-Count; needs VIEW_VULNERABILITY) and
            its current metrics (GET /api/v1/metrics/project/<uuid>/current;
            VIEW_PORTFOLIO). A key without VIEW_VULNERABILITY gets the
            metrics alone, with the permission it lacks named.
  findings  each finding as a tab-separated row.

Projects are named by product (openwrt-gateway, ask-kernel-6.18) and
versioned by release. The settings come from the environment, none from the
code: ASK_DTRACK_URL, the server's base URL (https://host:port, without
/api), and the API key, read from the file ASK_DTRACK_API_KEY_FILE names or,
for CI, taken from ASK_DTRACK_API_KEY. The key travels only in the X-Api-Key
header to that server: redirects are not followed (urllib would carry the
header to another host), a key holding whitespace or control characters (a
key file's second line) is refused unshown, and errors name the method, path
and status, with the key masked in anything the server sends back. Standard
library only.
"""

import argparse
import collections
import datetime
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

URL, KEY_FILE, KEY = "ASK_DTRACK_URL", "ASK_DTRACK_API_KEY_FILE", "ASK_DTRACK_API_KEY"
PAGE = 100
POLL = 3.0
WAIT = 900.0
TIMEOUT = 120
LIMIT = 64 << 20
# Analysis states as Dependency-Track names them, settled ones first.
STATES = ("NOT_AFFECTED", "RESOLVED", "FALSE_POSITIVE", "IN_TRIAGE", "EXPLOITABLE")


def settings():
    """The server's base URL and the API key, from the environment."""
    url = os.environ.get(URL, "").strip().rstrip("/")
    if not url:
        raise SystemExit(f"{URL} is not set: the Dependency-Track server's base URL (https://host:port)")
    if not url.startswith(("https://", "http://")):
        raise SystemExit(f"{URL} must be an http:// or https:// URL")
    url = url.removesuffix("/api")
    path, given = os.environ.get(KEY_FILE, "").strip(), os.environ.get(KEY, "").strip()
    if path and given:
        raise SystemExit(f"set {KEY_FILE} or {KEY}, not both")
    if given:
        return url, checked(given, KEY)
    if not path:
        raise SystemExit(f"no API key: set {KEY_FILE} to a file holding it, or {KEY} (CI)")
    try:
        key = Path(path).expanduser().read_text().strip()
        mode = Path(path).expanduser().stat().st_mode
    except OSError as error:
        raise SystemExit(f"{KEY_FILE}={path}: {error.strerror}")
    if not key:
        raise SystemExit(f"{KEY_FILE}={path}: empty")
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        print(f"warning: {KEY_FILE}={path} is open to other users; chmod 600 it", file=sys.stderr)
    return url, checked(key, f"{KEY_FILE}={path}")


def checked(key, where):
    """The key, if a header can carry it as one token: printable ASCII, no
    whitespace. Anything else (a second line, a stray byte) is refused
    without the key in the message, as http.client would raise with it."""
    if any(not 0x21 <= ord(char) <= 0x7e for char in key):
        raise SystemExit(f"{where}: the key holds whitespace or control characters (a second line?); it must "
                         "be one line holding the key alone")
    return key


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Answer a redirect with its HTTPError rather than following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Refused(SystemExit):
    """An HTTP error status, with the status kept for the caller."""

    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


class Client:
    def __init__(self, url, key, timeout=TIMEOUT):
        self.url, self.key, self.timeout = url, key, timeout
        self.opener = urllib.request.build_opener(NoRedirect)

    def mask(self, text):
        return text.replace(self.key, "***") if self.key else text

    def call(self, method, path, query=None, body=None, content_type=None):
        """One request: (headers, body) of a 2xx answer; an error status
        raises Refused, an unreachable server SystemExit."""
        shown = "/api/v1" + path
        url = self.url + shown + ("?" + urllib.parse.urlencode(query) if query else "")
        headers = {"X-Api-Key": self.key, "Accept": "application/json", "User-Agent": "ask-dtrack"}
        if content_type:
            headers["Content-Type"] = content_type
        request = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                data = response.read(LIMIT + 1)
                if response.headers.get("X-API-Deprecated", "").lower() == "true":
                    print(f"warning: {method} {shown} is deprecated on this server", file=sys.stderr)
                answer = response.headers
        except urllib.error.HTTPError as error:
            raise Refused(self.mask(f"{method} {shown}: HTTP {error.code} {error.reason}{problem(error)}"),
                          error.code)
        except (urllib.error.URLError, OSError) as error:
            raise SystemExit(self.mask(f"{method} {self.url}{shown}: {getattr(error, 'reason', error)}"))
        except ValueError as error:
            # http.client refuses a header value it cannot send with the
            # value in its message, perhaps the key: name only the kind.
            raise SystemExit(f"{method} {shown}: the request could not be sent ({type(error).__name__}: a header "
                             "value holds characters a header cannot carry)")
        if len(data) > LIMIT:
            raise SystemExit(f"{method} {shown}: answer exceeds {LIMIT} bytes")
        return answer, data

    def json(self, method, path, query=None, body=None, content_type=None):
        headers, data = self.call(method, path, query, body, content_type)
        try:
            return headers, json.loads(data)
        except ValueError:
            raise SystemExit(f"{method} /api/v1{path}: answer is not JSON")

    def upload(self, kind, path, fields):
        """POST a document (kind: bom or vex) as multipart: its token and the
        project's UUID."""
        try:
            content = Path(path).read_bytes()
        except OSError as error:
            raise SystemExit(f"{path}: {error.strerror}")
        body, content_type = multipart(fields, kind, Path(path).name, content)
        _, answer = self.json("POST", f"/{kind}", body=body, content_type=content_type)
        if not isinstance(answer, dict) or not answer.get("token") or not answer.get("projectUuid"):
            raise SystemExit(f"POST /api/v1/{kind}: no token or projectUuid in the answer")
        return answer["token"], answer["projectUuid"]

    def wait(self, token, what, limit=WAIT):
        """Poll a token until its processing ends; its final status."""
        start = time.monotonic()
        while True:
            _, answer = self.json("GET", f"/event/token/{token}")
            status = answer.get("status") if isinstance(answer, dict) else None
            if status == "FAILED":
                raise SystemExit(f"{what}: processing FAILED (token {token}); the server's log says why")
            if isinstance(answer, dict) and answer.get("processing") is False:
                return status or "no processing left"
            if time.monotonic() - start > limit:
                raise SystemExit(f"{what}: still processing after {limit:g} s (token {token})")
            time.sleep(POLL)

    def project(self, name, version):
        _, answer = self.json("GET", "/project/lookup", {"name": name, "version": version})
        if not isinstance(answer, dict) or not answer.get("uuid"):
            raise SystemExit(f"no project {name} {version}")
        return answer["uuid"]

    def findings(self, project):
        """Every finding of the project, suppressed ones included, read a
        page at a time until X-Total-Count are in. A page holding no finding
        not read before (by its matrix, project:component:vulnerability)
        means the server ignores pageNumber: refused, not looped on."""
        found, seen, number = [], set(), 1
        while True:
            headers, page = self.json("GET", f"/finding/project/{project}",
                                      {"suppressed": "true", "pageSize": PAGE, "pageNumber": number})
            if not isinstance(page, list):
                raise SystemExit(f"GET /api/v1/finding/project/{project}: not a list of findings")
            fresh = [item for item in page if identity(item) not in seen]
            if page and not fresh:
                raise SystemExit(f"findings of {project}: page {number} repeats findings already read; the "
                                 "server ignores pageNumber")
            seen.update(identity(item) for item in fresh)
            found += fresh
            total = headers.get("X-Total-Count")
            total = int(total) if total and total.isdigit() else None
            if total is not None and len(found) >= total:
                return found
            if not page and total is not None:
                raise SystemExit(f"findings of {project}: page {number} is empty after {len(found)}, but "
                                 f"X-Total-Count says {total}")
            if not page or (total is None and len(page) < PAGE):
                return found
            number += 1

    def metrics(self, project):
        return self.json("GET", f"/metrics/project/{project}/current")[1]


def problem(error):
    """What an error answer says: an RFC 9457 problem's title, detail and
    schema errors, else the start of its text."""
    try:
        text = error.read(1 << 16).decode(errors="replace")
    except OSError:
        return ""
    try:
        value = json.loads(text)
    except ValueError:
        return f": {text.strip()[:300]}" if text.strip() else ""
    if not isinstance(value, dict):
        return f": {text.strip()[:300]}"
    parts = [str(value[key]) for key in ("title", "detail") if value.get(key)]
    errors = value.get("errors")
    if isinstance(errors, list) and errors:
        parts.append("; ".join(map(str, errors[:10])))
    return ": " + " - ".join(parts) if parts else ""


def multipart(fields, name, filename, content):
    """A multipart/form-data body: the fields, then the document as a file."""
    boundary = uuid.uuid4().hex
    safe = filename.replace('"', "_").replace("\r", "_").replace("\n", "_")
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
             for key, value in fields.items()]
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{safe}"\r\n'
                 "Content-Type: application/json\r\n\r\n".encode() + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def identity(finding):
    if isinstance(finding, dict) and finding.get("matrix"):
        return str(finding["matrix"])
    return json.dumps(finding, sort_keys=True)


def state(finding):
    analysis = finding.get("analysis") if isinstance(finding.get("analysis"), dict) else {}
    value = analysis.get("state")
    return value if value in STATES else None


def component(finding):
    item = finding.get("component") if isinstance(finding.get("component"), dict) else {}
    return str(item.get("name", "?")), str(item.get("version", ""))


def per_component(findings):
    """One line per component: its findings by analysis state."""
    counts = collections.defaultdict(collections.Counter)
    for finding in findings:
        counts[component(finding)][state(finding)] += 1
    lines = []
    for (name, version), found in sorted(counts.items(), key=lambda item: (-sum(item[1].values()), item[0])):
        cells = [f"{found[value]} {value.lower()}" for value in STATES if found[value]]
        if found[None]:
            cells.append(f"{found[None]} no analysis")
        lines.append(f"  {name} {version}: {sum(found.values())} findings: {', '.join(cells)}")
    return lines


def metrics_line(value):
    if not isinstance(value, dict):
        return "  metrics: none yet"
    when = value.get("lastOccurrence")
    if isinstance(when, (int, float)):
        when = datetime.datetime.fromtimestamp(when / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    severities = ", ".join(f"{value.get(level, 0)} {level}" for level in ("critical", "high", "medium", "low",
                                                                          "unassigned"))
    return (f"  metrics ({when or 'not computed yet'}): {value.get('components', 0)} components, "
            f"{value.get('vulnerableComponents', 0)} vulnerable; {value.get('findingsTotal', 0)} findings, "
            f"{value.get('findingsAudited', 0)} audited, {value.get('suppressed', 0)} suppressed; {severities}; "
            f"inherited risk score {value.get('inheritedRiskScore', 0)}")


def summary(client, project, name, version):
    print(f"{name} {version} ({project}):")
    try:
        findings = client.findings(project)
    except Refused as error:
        if error.status != 403:
            raise
        print("  findings: the API key lacks VIEW_VULNERABILITY (HTTP 403); the metrics alone follow")
    else:
        settled = sum(1 for finding in findings if state(finding) in STATES[:3])
        print(f"  {len(findings)} findings, {settled} settled (not_affected, resolved or false_positive)")
        print("\n".join(per_component(findings)))
    try:
        print(metrics_line(client.metrics(project)))
    except Refused as error:
        if error.status != 403:
            raise
        print("  metrics: the API key lacks VIEW_PORTFOLIO (HTTP 403)")


def upload(client, args):
    project = None
    if args.sbom:
        token, project = client.upload("bom", args.sbom, {
            "autoCreate": "true", "projectName": args.project, "projectVersion": args.version,
            **({"isLatest": "true"} if args.latest else {})})
        print(f"SBOM {args.sbom}: uploaded to {args.project} {args.version} ({project}); processing")
        print(f"  {client.wait(token, 'SBOM', args.wait)}")
    if args.vex:
        fields = {"project": project} if project else {"projectName": args.project, "projectVersion": args.version}
        token, project = client.upload("vex", args.vex, fields)
        print(f"VEX {args.vex}: uploaded to {args.project} {args.version} ({project}); processing")
        print(f"  {client.wait(token, 'VEX', args.wait)}")
    summary(client, project, args.project, args.version)


def findings_rows(client, args):
    project = client.project(args.project, args.version)
    print("\t".join(("component", "version", "vulnerability", "source", "severity", "state", "suppressed")))
    for finding in client.findings(project):
        name, version = component(finding)
        if args.component and name != args.component:
            continue
        vuln = finding.get("vulnerability") if isinstance(finding.get("vulnerability"), dict) else {}
        analysis = finding.get("analysis") if isinstance(finding.get("analysis"), dict) else {}
        print("\t".join(str(cell) for cell in (name, version, vuln.get("vulnId", "?"), vuln.get("source", "?"),
                                               vuln.get("severity", "?"), (state(finding) or "-").lower(),
                                               "yes" if analysis.get("isSuppressed") else "no")))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("upload", "upload an SBOM and/or a VEX, wait, then summarize"),
                       ("summary", "findings per component and state, and metrics"),
                       ("findings", "each finding as a tab-separated row")):
        command = commands.add_parser(name, help=text)
        command.add_argument("--project", required=True, help="the project, by product (openwrt-gateway)")
        command.add_argument("--version", required=True, help="the project's version, the release")
        if name == "upload":
            command.add_argument("--sbom", help="a CycloneDX SBOM")
            command.add_argument("--vex", help="a CycloneDX VEX, applied after the SBOM's analysis")
            command.add_argument("--latest", action="store_true", help="mark this version the project's latest")
            command.add_argument("--wait", type=float, default=WAIT,
                                 help=f"seconds to wait for each document's processing (default {WAIT:g})")
        if name == "findings":
            command.add_argument("--component", help="only this component's findings (by name)")
    args = parser.parse_args(argv)
    if args.command == "upload" and not (args.sbom or args.vex):
        parser.error("upload needs --sbom, --vex or both")
    client = Client(*settings())
    if args.command == "upload":
        upload(client, args)
    elif args.command == "summary":
        summary(client, client.project(args.project, args.version), args.project, args.version)
    else:
        findings_rows(client, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
