"""The CVE-tracking tooling carries no local setup.

Its server, API key, OpenWrt tree and the images it reads come from the
caller (arguments, the environment, or the gitignored .ask-test.mk the
Makefile reads), never from a committed file. Every committed file of the
tooling, its tests, fixtures and docs is searched for what a local setup
leaves behind: an absolute home path, a home-relative one, a tailnet host
name, a carrier-grade NAT address (the range tailnets assign). This file is
searched too.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = ["tools/sbom_openwrt.py", "tools/sbom_deb.py", "tools/sbom_ask.py", "tools/kernel_vex.py", "tools/dtrack.py",
         "tools/kernel_cve_triage.py", "tools/host_tests/openwrt_sbom.py", "tools/host_tests/deb_sbom.py",
         "tools/host_tests/ask_sbom.py", "tools/host_tests/kernel_vex_export.py",
         "tools/host_tests/dtrack_upload.py", "tools/host_tests/cve_triage.py", "tools/host_tests/_cve_records.py",
         "docs/cve-tracking.md", "docs/versioning.md", ".ask-test.mk.example", "Makefile"]
FILES.append("tools/host_tests/cve_tooling_hygiene.py")
FIXTURES = ["tools/host_tests/fixtures/openwrt_sbom", "tools/host_tests/fixtures/deb_sbom"]
LEFTOVERS = {
    "an absolute home path": re.compile(r"/(?:home|Users)/[A-Za-z_][\w.-]*"),
    "a home-relative path": re.compile(r"(?<![\w$)])~/"),
    "a tailnet host name": re.compile(r"\.ts\.net\b|\btail[0-9a-f]{6}\b"),
    "a carrier-grade NAT address": re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
}


def files():
    found = [ROOT / name for name in FILES]
    for directory in FIXTURES:
        found += sorted(path for path in (ROOT / directory).rglob("*") if path.is_file())
    return found


def test_the_tooling_files_are_all_there():
    missing = [str(path.relative_to(ROOT)) for path in files() if not path.is_file()]
    assert missing == []
    for directory in FIXTURES:
        assert any(path.is_file() for path in (ROOT / directory).rglob("*")), f"{directory} holds no fixture"


@pytest.mark.parametrize("what", sorted(LEFTOVERS))
def test_no_committed_file_of_the_tooling_carries_local_setup(what):
    hits = [f"{path.relative_to(ROOT)}:{number}: {line.strip()}"
            for path in files()
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1)
            if LEFTOVERS[what].search(line)]
    assert hits == [], f"{what} in a committed file"


# The samples are put together here so that this file, too, holds none.
@pytest.mark.parametrize("text, what", [
    ("key = Path('/" + "home/someone/.config/dtrack-api-key')", "an absolute home path"),
    ("default='~" + "/.config/dtrack-api-key'", "a home-relative path"),
    ("http://server." + "tail" + "0a1b2c." + ".".join(("ts", "net")) + ":8080", "a tailnet host name"),
    ("http://server." + "tail" + "0a1b2c:8080", "a tailnet host name"),
    ("ASK_DTRACK_URL = http://" + ".".join(("100", "101", "102", "103")) + ":8080", "a carrier-grade NAT address"),
])
def test_each_pattern_catches_what_it_names(text, what):
    assert LEFTOVERS[what].search(text)
    assert not any(pattern.search("ASK_DTRACK_API_KEY_FILE ?= $(HOME)/.config/key; https://dtrack.example.com:8080")
                   for pattern in LEFTOVERS.values())
