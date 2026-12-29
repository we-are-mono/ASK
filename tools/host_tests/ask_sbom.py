"""An ASK release's SBOM (tools/sbom_ask.py), read from the repository at its tag.

Pinned against a synthetic repository: two kernel recipes and their series
(a backport naming its upstream commit, ASK's own patches, a patch file no
SRC_URI lists), RELEASED_LINES, the cdx and ask-flowtable recipes, tagged
as a release, with commits and uncommitted changes after the tag. The tests
pin one kernel per released line with its CPE, purl and pedigree, ASK's
components at the release's purl, the release as the document's subject,
that tools/kernel_vex.py picks each line's kernel, that everything is read
from the commit rather than the checkout, and that an untagged commit is
described as no release.
"""

import json

import pytest

import kernel_vex
import sbom_ask as sbom
from _cve_records import git

BACKPORT = "c2213d9b61c1d6e99645a636630ee767c7542f78"
OTHER = "787268686c64be60023743b527645a907e38ccca"
PURL = "pkg:github/we-are-mono/ASK@mono-1.2.3"


def recipe(line, version, patches):
    return (f'ASK_KERNEL_LINE = "{line}"\n\nLINUX_VERSION = "{version}"\nKERNEL_BRANCH = "linux-{line}.y"\n'
            f'KERNEL_SRCREV = "{"ab" * 20}"\n\nrequire linux-ask.inc\n\nSRC_URI += "\\\n'
            + "".join(f"           file://{name} \\\n" for name in patches) + '          "\n')


def patch(subject, upstream=None):
    """A format-patch file; a long subject folded at a space, as git folds it."""
    body = f"commit {upstream} upstream.\n\n" if upstream else ""
    if len(subject) > 40:
        cut = subject.rfind(" ", 0, 40)
        subject = subject[:cut] + "\n " + subject[cut + 1:]
    return (f"From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\nFrom: A Developer "
            f"<dev@example.org>\nSubject: [PATCH] {subject}\n\n{body}The change.\n---\n"
            " net/core/dev.c | 1 +\n\ndiff --git a/net/core/dev.c b/net/core/dev.c\n--- a/net/core/dev.c\n"
            "+++ b/net/core/dev.c\n@@ -1 +1,2 @@\n context\n+added\n-- \n2.43.0\n")


def write(repo, files):
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def commit_all(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


RELEASE = {
    "RELEASED_LINES": "# Released once its full suite is green.\n6.12\n\n6.18\n",
    "meta-ask/recipes-kernel/linux/linux-ask.inc": 'SUMMARY = "Linux kernel"\nLICENSE = "GPL-2.0-only"\n',
    "meta-ask/recipes-kernel/linux/linux-ask_6.12.bb": recipe(
        "6.12", "6.12.121", ["004-tcp-rate-limit-receive-queue-collapsing.patch", "010-ask-fast-path-core.patch",
                             "140-ask-flowtable-context.patch"]),
    "meta-ask/recipes-kernel/linux/linux-ask_6.18.bb": recipe(
        "6.18", "6.18.67", ["001-ipmr-ip6mr-queue-netlink-route-queries-out-of-band.patch",
                            "010-ask-fast-path-core.patch"]),
    "patches/kernel/6.12/004-tcp-rate-limit-receive-queue-collapsing.patch": patch(
        "tcp: rate limit receive queue collapsing, a long subject folded", BACKPORT),
    "patches/kernel/6.12/010-ask-fast-path-core.patch": patch("net: ASK fast path core"),
    "patches/kernel/6.12/140-ask-flowtable-context.patch": patch("netfilter: flowtable: ASK context"),
    "patches/kernel/6.12/199-not-in-the-series.patch": patch("not applied", OTHER),
    "patches/kernel/6.18/001-ipmr-ip6mr-queue-netlink-route-queries-out-of-band.patch": patch(
        "ipmr, ip6mr: queue netlink route queries out of band", OTHER),
    "patches/kernel/6.18/010-ask-fast-path-core.patch": patch("net: ASK fast path core"),
    "meta-ask/recipes-ask/cdx/cdx_1.0.bb": 'SUMMARY = "ASK modules"\nLICENSE = "GPL-2.0-only"\n',
    "meta-ask/recipes-ask/flowtable/ask-flowtable_1.0.bb": 'SUMMARY = "ask-flowtable"\nLICENSE = "GPL-2.0-only"\n',
    "cdx/Kbuild": "obj-m += cdx.o ask_flowtable.o\n",
    "flowtable/src/main.c": "int main(void) { return 0; }\n",
    "sdk/linux/drivers/net/ethernet/freescale/sdk_dpaa/Makefile": "obj-y += dpaa.o\n",
}


@pytest.fixture
def repo(tmp_path):
    repo = tmp_path / "ask"
    repo.mkdir()
    git(repo, "init", "-q")
    write(repo, RELEASE)
    commit_all(repo, "the release")
    git(repo, "tag", "-a", "mono-1.2.3", "-m", "ASK 1.2.3 (lines: 6.12, 6.18)")
    return repo


def built(repo, rev="mono-1.2.3"):
    return sbom.build(repo, rev)


def by_ref(bom):
    return {item["bom-ref"]: item for item in bom["components"]}


def test_each_released_line_has_its_kernel(repo):
    bom, _ = built(repo)
    kernels = [item for item in bom["components"] if item["name"] == "linux"]
    assert [item["bom-ref"] for item in kernels] == ["linux@6.12.121", "linux@6.18.67"]
    kernel = by_ref(bom)["linux@6.12.121"]
    assert kernel["cpe"] == "cpe:2.3:o:linux:linux_kernel:6.12.121:*:*:*:*:*:*:*"
    assert (kernel["type"], kernel["version"], kernel["purl"]) == ("operating-system", "6.12.121",
                                                                   "pkg:generic/linux@6.12.121")
    assert kernel["licenses"] == [{"license": {"id": "GPL-2.0-only"}}]


def test_kernel_vex_picks_each_lines_kernel(repo):
    bom, _ = built(repo)
    for line, ref in (("6.12", "linux@6.12.121"), ("6.18", "linux@6.18.67")):
        assert kernel_vex.kernel_component(bom, line)["bom-ref"] == ref


def test_a_lines_series_is_its_kernels_pedigree_in_the_recipes_order(repo):
    bom, _ = built(repo)
    pedigree = by_ref(bom)["linux@6.12.121"]["pedigree"]
    blob = "https://github.com/we-are-mono/ASK/blob/mono-1.2.3/patches/kernel/6.12/"
    assert pedigree["patches"] == [
        {"type": "backport", "diff": {"url": blob + "004-tcp-rate-limit-receive-queue-collapsing.patch"},
         "resolves": [{"type": "defect", "name": "tcp: rate limit receive queue collapsing, a long subject folded",
                       "references": [f"https://git.kernel.org/linus/{BACKPORT}"]}]},
        {"type": "unofficial", "diff": {"url": blob + "010-ask-fast-path-core.patch"}},
        {"type": "unofficial", "diff": {"url": blob + "140-ask-flowtable-context.patch"}},
    ]
    assert "ab" * 20 in pedigree["notes"] and "sdk/linux" in pedigree["notes"]
    assert "3 patches, 1 of them a backport" in pedigree["notes"]
    other = by_ref(bom)["linux@6.18.67"]["pedigree"]["patches"]
    assert [entry["type"] for entry in other] == ["backport", "unofficial"]
    assert other[0]["resolves"][0]["references"] == [f"https://git.kernel.org/linus/{OTHER}"]


def test_asks_own_components_are_the_release_at_its_tag(repo):
    bom, _ = built(repo)
    found = by_ref(bom)
    assert [(found[ref]["type"], found[ref]["name"]) for ref in ("cdx@1.2.3", "ask_flowtable@1.2.3",
                                                                 "ask-flowtable@1.2.3")] \
        == [("library", "cdx"), ("library", "ask_flowtable"), ("application", "ask-flowtable")]
    # The purl's subpath is the directory each is built from: both modules
    # are cdx/'s (one Kbuild), the daemon flowtable/'s.
    for ref, subpath in (("cdx@1.2.3", "cdx"), ("ask_flowtable@1.2.3", "cdx"), ("ask-flowtable@1.2.3", "flowtable")):
        assert (found[ref]["version"], found[ref]["purl"]) == ("1.2.3", f"{PURL}#{subpath}")
        assert found[ref]["licenses"] == [{"license": {"id": "GPL-2.0-only"}}] and found[ref]["description"]
    assert len(bom["components"]) == 5


def test_the_release_is_the_documents_subject(repo):
    bom, release = built(repo)
    subject = bom["metadata"]["component"]
    assert (subject["name"], subject["version"], subject["bom-ref"], subject["purl"]) == ("ask", "1.2.3", "ask@1.2.3",
                                                                                         PURL)
    assert {"name": "ask:released-lines", "value": "6.12 6.18"} in subject["properties"]
    assert (bom["bomFormat"], bom["specVersion"]) == ("CycloneDX", "1.4")
    assert release["tag"] == "mono-1.2.3" and release["commit"] == git(repo, "rev-parse", "mono-1.2.3^{commit}")


def test_the_commit_is_read_not_the_checkout(repo):
    write(repo, {"RELEASED_LINES": "6.18\n", "meta-ask/recipes-kernel/linux/linux-ask_6.18.bb":
                 recipe("6.18", "6.18.99", ["010-ask-fast-path-core.patch"])})
    bom, _ = built(repo)
    assert {item["bom-ref"] for item in bom["components"] if item["name"] == "linux"} \
        == {"linux@6.12.121", "linux@6.18.67"}


def test_the_tag_on_the_commit_names_the_release(repo):
    bom, release = built(repo, "HEAD")
    assert release["tag"] == "mono-1.2.3" and bom["metadata"]["component"]["version"] == "1.2.3"


def test_an_untagged_commit_is_described_from_the_last_release_and_names_its_commit(repo):
    write(repo, {"RELEASED_LINES": "6.18\n"})
    head = commit_all(repo, "drop 6.12")
    bom, release = built(repo, "HEAD")
    version = f"1.2.3-1-g{head[:12]}"
    assert release["tag"] is None and bom["metadata"]["component"]["version"] == version
    assert {item["bom-ref"] for item in bom["components"] if item["name"] == "linux"} == {"linux@6.18.67"}
    assert by_ref(bom)[f"cdx@{version}"]["purl"] == f"pkg:github/we-are-mono/ASK@{head}#cdx"
    assert f"/blob/{head}/patches/kernel/6.18/" in by_ref(bom)["linux@6.18.67"]["pedigree"]["patches"][0]["diff"]["url"]


@pytest.mark.parametrize("change, message", [
    ({"RELEASED_LINES": "6.12\n7.1\n"}, "RELEASED_LINES names 7.1, which .* has no kernel recipe for"),
    ({"meta-ask/recipes-kernel/linux/linux-ask_6.18.bb": recipe("6.18", "6.18.67", ["002-gone.patch"])},
     "6.18 series lists 002-gone.patch, which .* lacks"),
    ({"meta-ask/recipes-kernel/linux/linux-ask_6.18.bb": "SRC_URI = \"\"\n"}, "linux-ask_6.18.bb.*LINUX_VERSION"),
])
def test_a_release_that_does_not_hold_together_is_refused(repo, change, message):
    write(repo, change)
    commit_all(repo, "break it")
    with pytest.raises(SystemExit, match=message):
        built(repo, "HEAD")


def test_a_commit_from_before_the_trunk_is_refused(tmp_path):
    repo = tmp_path / "old"
    repo.mkdir()
    git(repo, "init", "-q")
    write(repo, {"cmm/src/cmm.c": "int cmm;\n"})
    commit_all(repo, "a CMM release")
    git(repo, "tag", "-a", "mono-1.0.7", "-m", "ASK 1.0.7")
    with pytest.raises(SystemExit, match="no RELEASED_LINES"):
        built(repo, "mono-1.0.7")
    with pytest.raises(SystemExit, match="no-such-tag"):
        built(repo, "no-such-tag")


def test_the_tool_writes_the_sbom_and_reports_the_release(repo, tmp_path, capsys):
    out = tmp_path / "sbom" / "ask.cdx.json"
    assert sbom.main(["--repo", str(repo), "--rev", "mono-1.2.3", "--output", str(out)]) == 0
    assert len(json.loads(out.read_text())["components"]) == 5
    report = capsys.readouterr().out
    assert "ask 1.2.3 (mono-1.2.3" in report and "6.12: linux 6.12.121, 3 patches, 1 of them a backport" in report
    assert str(out) in report
