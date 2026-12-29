"""A kernel's VEX (tools/kernel_vex.py) states the triage's verdict per CVE.

Pinned against a synthetic world, nothing fetched: the kernel CNA's records
for CVEs around 6.12.120, a Kbuild tree that compiles some of their files
(one only into a module the image does not install) and holds others, a
stable history with the line's tags and backports, a patch series carrying
two fixes of which the build's sources hold one, an external module build
(OpenWrt's backports), and an image SBOM whose kernel component the VEX
points at. Each CVE the records put on 6.12.120 is stated once: resolved when
the build holds a series patch carrying its fix, not_affected
(code_not_present) only when the tree holds the fix's files and compiles none
of them, in_triage otherwise, naming the compiled files, the files the tree
lacks, or the build outside the kernel tree that compiles them; never
exploitable and never code_not_reachable. A tracker's findings outside the
range are resolved only when the version's history holds the fix.
"""

import json

import pytest

import kernel_cve_triage as triage
import kernel_vex as vex
from _cve_records import commit, git, kbuild, record

LINE = (6, 12)
KERNEL_CPE = "cpe:/o:linux:linux_kernel:6.12.120"
CARRIED = "c1" * 20
UNAPPLIED = "c2" * 20
KERNEL = {"type": "operating-system", "name": "kernel", "version": "6.12.120", "cpe": KERNEL_CPE,
          "bom-ref": "kernel@6.12.120", "licenses": [{"license": {"name": "GPL-2.0"}}]}
BACKPORTS = "backports-6.18.55"


@pytest.fixture
def world(tmp_path):
    work = tmp_path / "kernel-series"
    work.mkdir()
    git(work, "init", "-q")
    commit(work, ["Makefile", "crypto/rsa-pkcs1pad.c", "crypto/ecdsa.c"], "base")
    fixed = commit(work, ["net/core/gro.c"], "net: gro: a fix the line took before 6.12.120")
    git(work, "tag", "v6.12.120")
    compiled = commit(work, ["crypto/rsa-pkcs1pad.c"], "crypto: the line's backport, under the line's path")
    uncompiled = commit(work, ["crypto/ecdsa.c"], "crypto: another line backport, to a file not compiled")
    git(work, "tag", "v6.12.122")
    vulns = tmp_path / "data" / "vulns"
    for cid, files, pairs in [
        ("CVE-2026-10", ["net/core/gro.c"], [("6.10", "7.0", "a0" * 20)]),
        ("CVE-2026-11", ["fs/ext4/inode.c", "fs/ext4/inode.h"], [("6.10", "7.0", "a1" * 20)]),
        ("CVE-2026-13", ["include/net/dst.h"], [("6.10", "7.0", "a3" * 20)]),
        ("CVE-2026-14", ["include/net/other.h"], [("6.10", "7.0", "a4" * 20)]),
        ("CVE-2026-15", ["net/core/gro.c"], [("6.10", "6.12.100", fixed), ("6.10", "7.0", "b5" * 20)]),
        ("CVE-2026-16", ["net/core/gro.c"], [("6.13", "7.0", "a6" * 20)]),
        ("CVE-2026-17", ["net/kcm/kcmsock.c"], [("6.10", "7.0", "a7" * 20)]),
        ("CVE-2026-18", [], [("6.10", "7.0", "a8" * 20)]),
        ("CVE-2026-19", ["net/ipv4/tcp_input.c"], [("6.10", "6.12.130", "a9" * 20), ("6.10", "7.0", "b9" * 20)]),
        ("CVE-2026-20", ["fs/ext4/super.c", "include/net/dst.h"], [("6.10", "7.0", "b0" * 20)]),
        ("CVE-2026-22", ["net/core/gro.c"], [("6.10", "6.12.110", "d2" * 20), ("6.10", "7.0", "e2" * 20)]),
        # Mainline paths the 6.12 tree lacks: judged by the line's backport
        # where the history holds one, else left to a person.
        ("CVE-2026-23", ["crypto/rsassa-pkcs1.c"], [("6.10", "6.12.122", compiled), ("6.10", "7.0", "c3" * 20)]),
        ("CVE-2026-24", ["crypto/sig.c"], [("6.10", "6.12.122", uncompiled), ("6.10", "7.0", "c4" * 20)]),
        ("CVE-2026-25", ["kernel/bpf/fixups.c"], [("5.15", "7.0", "c5" * 20)]),
        ("CVE-2026-26", ["crypto/gone.c"], [("6.10", "6.12.130", "c6" * 20), ("6.10", "7.0", "d6" * 20)]),
    ]:
        record(vulns, cid, files, pairs)
    record(vulns, "CVE-2026-12", ["net/ipv6/ip6_offload.c"], [("6.10", "7.0", CARRIED)], sha1=[CARRIED])
    record(vulns, "CVE-2026-21", ["net/ipv4/tcp_input.c"], [("6.10", "7.0", UNAPPLIED)], sha1=[UNAPPLIED])
    build = tmp_path / "build"
    kbuild(build, {"net/core/gro.o": ["include/net/dst.h"], "net/ipv4/tcp_input.o": [],
                   "net/ipv6/ip6_offload.o": [], "net/kcm/kcmsock.o": [], "net/ipv4/ip_tunnel.o": [],
                   "crypto/rsa-pkcs1pad.o": []},
           "6.12.120", {"net/kcm/kcm.mod": ["net/kcm/kcmsock.o"], "net/ipv4/ip_tunnel.mod": ["net/ipv4/ip_tunnel.o"]},
           sources=["fs/ext4/inode.c", "fs/ext4/inode.h", "fs/ext4/super.c", "include/net/dst.h",
                    "include/net/other.h", "crypto/ecdsa.c", "include/linux/skbuff.h"])
    # The build's sources: the first backport applied, the second not.
    (build / "net" / "ipv6" / "ip6_offload.c").write_text("/* ipv6 */\nstatic int ipv6_gro(void)\n{\n"
                                                         "\tlimit();\n\treturn 0;\n}\n")
    (build / "net" / "ipv4" / "tcp_input.c").write_text("static int tcp_collapse(void)\n{\n\treturn 0;\n}\n")
    root = tmp_path / "root"
    (root / "lib" / "modules" / "6.12.120").mkdir(parents=True)
    (root / "lib" / "modules" / "6.12.120" / "ip_tunnel.ko").write_text("")
    patches = tmp_path / "patches"
    patches.mkdir()
    for name, sha, path, function, added in [
            ("001-ipv6-offload-fix.patch", CARRIED, "net/ipv6/ip6_offload.c", "ipv6_gro", "limit"),
            ("002-tcp-collapse-fix.patch", UNAPPLIED, "net/ipv4/tcp_input.c", "tcp_collapse", "rate_limit")]:
        (patches / name).write_text(
            "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
            f"Subject: [PATCH] a fix\n\ncommit {sha} upstream.\n\nThe fix.\n---\n {path} | 1 +\n\n"
            f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,3 +1,4 @@\n static int {function}(void)\n {{\n+\t{added}();\n \treturn 0;\n-- \n2.43.0\n")
    sbom = tmp_path / "gateway.cdx.json"
    sbom.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1,
        "metadata": {"component": {"type": "firmware", "name": "gateway", "version": "1.7.2",
                                   "bom-ref": "gateway@1.7.2"}},
        "components": [KERNEL, {"type": "application", "name": "kmod-ppp", "version": "6.12.120",
                                "bom-ref": "kmod-ppp@6.12.120"}]}))
    return {"vulns": vulns, "data": tmp_path / "data", "build": build, "root": root, "patches": patches,
            "sbom": sbom, "tmp": tmp_path, "work": work, "fixed": fixed}


@pytest.fixture
def wifi(world):
    """OpenWrt's way with Wi-Fi: cfg80211 and compat from a backports tree,
    installed beside the kernel's own modules and an out-of-tree one."""
    tree = world["tmp"] / BACKPORTS
    kbuild(tree, {"net/wireless/core.o": [f"{tree}/include/net/cfg80211.h",
                                         f"{world['build']}/include/linux/skbuff.h"],
                  "compat/main.o": []},
           modules={"net/wireless/cfg80211.mod": ["net/wireless/core.o"], "compat/compat.mod": ["compat/main.o"]},
           sources=["include/net/cfg80211.h"], external=tree)
    root = world["tmp"] / "root-wifi"
    (root / "lib" / "modules" / "6.12.120").mkdir(parents=True)
    for name in ("ip_tunnel.ko", "cfg80211.ko", "compat.ko", "cdx.ko"):
        (root / "lib" / "modules" / "6.12.120" / name).write_text("")
    for cid, files, pairs in [
        ("CVE-2026-30", ["net/wireless/core.c"], [("2.6.34", "6.12.123", "e0" * 20), ("2.6.34", "7.4", "e1" * 20)]),
        ("CVE-2026-31", ["include/net/cfg80211.h"], [("6.10", "7.0", "e3" * 20)]),
        ("CVE-2026-32", ["include/linux/skbuff.h"], [("6.10", "7.0", "e4" * 20)]),
        ("CVE-2026-33", ["net/wireless/core.c"], [("6.10", "6.12.100", world["fixed"]), ("6.10", "7.0", "e5" * 20)]),
    ]:
        record(world["vulns"], cid, files, pairs)
    return tree, root


def document(world, modules=False, listed=(), build=None):
    build = build or triage.Build(world["build"], "6.12", modules=world["root"] if modules else None)
    bom = json.loads(world["sbom"].read_text())
    return vex.document(triage.Vulns(world["vulns"]), build, "6.12", "6.12.120", world["patches"],
                        vex.kernel_component(bom), bom, listed, vex.History(world["work"], cached=True))


def analyses(doc):
    return {entry["id"]: entry["analysis"] for entry in doc["vulnerabilities"]}


def test_every_cve_the_records_put_on_the_version_is_stated_once(world):
    ids = [entry["id"] for entry in document(world)["vulnerabilities"]]
    assert ids == sorted(set(ids))
    assert set(ids) == {"CVE-2026-10", "CVE-2026-11", "CVE-2026-12", "CVE-2026-13", "CVE-2026-14",
                        "CVE-2026-17", "CVE-2026-18", "CVE-2026-19", "CVE-2026-20", "CVE-2026-21",
                        "CVE-2026-23", "CVE-2026-24", "CVE-2026-25", "CVE-2026-26"}
    # not 15 or 22, fixed before 6.12.120, nor 16, introduced after


def test_compiled_code_is_in_triage_naming_the_compiled_files(world):
    found = analyses(document(world))
    assert found["CVE-2026-10"]["state"] == "in_triage" and "justification" not in found["CVE-2026-10"]
    assert "net/core/gro.c" in found["CVE-2026-10"]["detail"]
    assert "network: candidate remote" in found["CVE-2026-10"]["detail"]
    assert found["CVE-2026-19"]["state"] == "in_triage"  # fixed on the line only after 6.12.120


def test_code_the_tree_holds_and_does_not_compile_is_not_present(world):
    found = analyses(document(world))
    for cid, name in [("CVE-2026-11", "fs/ext4/inode.c"), ("CVE-2026-14", "include/net/other.h")]:
        assert (found[cid]["state"], found[cid]["justification"]) == ("not_affected", "code_not_present")
        assert name in found[cid]["detail"] and "6.12.120" in found[cid]["detail"]


def test_a_fix_whose_files_the_tree_lacks_is_in_triage(world):
    found = analyses(document(world))
    assert found["CVE-2026-25"]["state"] == "in_triage"
    assert "kernel/bpf/fixups.c" in found["CVE-2026-25"]["detail"] and "absent" in found["CVE-2026-25"]["detail"]
    assert found["CVE-2026-26"]["state"] == "in_triage"  # its 6.12 backport is not in the history
    assert "6.12.130" in found["CVE-2026-26"]["detail"] and "kernel-series" in found["CVE-2026-26"]["detail"]


def test_the_lines_own_backport_judges_a_fix_whose_files_the_tree_lacks(world):
    found = analyses(document(world))
    assert found["CVE-2026-23"]["state"] == "in_triage"
    assert "crypto/rsa-pkcs1pad.c" in found["CVE-2026-23"]["detail"] and "6.12.122" in found["CVE-2026-23"]["detail"]
    assert (found["CVE-2026-24"]["state"], found["CVE-2026-24"]["justification"]) == ("not_affected",
                                                                                     "code_not_present")
    assert "crypto/ecdsa.c" in found["CVE-2026-24"]["detail"] and "backport" in found["CVE-2026-24"]["detail"]


def test_a_fix_the_series_carries_is_resolved(world):
    found = analyses(document(world))["CVE-2026-12"]
    assert found["state"] == "resolved" and "justification" not in found
    assert "001-ipv6-offload-fix.patch" in found["detail"] and CARRIED[:12] in found["detail"]


def test_a_fix_the_series_carries_but_the_builds_sources_lack_is_not_resolved(world):
    found = analyses(document(world))["CVE-2026-21"]
    assert found["state"] == "in_triage"
    assert "002-tcp-collapse-fix.patch" in found["detail"] and "lack" in found["detail"]


@pytest.mark.parametrize("files, patch, held", [
    ({"a.c": "one\ntwo\nthree\n"}, "--- a/a.c\n+++ b/a.c\n@@ -1,2 +1,3 @@\n one\n+two\n three\n", True),
    ({"a.c": "one\nthree\n"}, "--- a/a.c\n+++ b/a.c\n@@ -1,2 +1,3 @@\n one\n+two\n three\n", False),
    ({"a.c": "one\n\nthree\n"}, "--- a/a.c\n+++ b/a.c\n@@ -1,2 +1,3 @@\n one\n+\n three\n", True),
    ({}, "--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-one\n+two\n", False),                  # no such file
    ({"new.c": "int x;\n"}, "--- /dev/null\n+++ b/new.c\n@@ -0,0 +1 @@\n+int x;\n", True),
    ({}, "--- a/gone.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-int x;\n", True),              # a deletion, done
    ({"gone.c": "int x;\n"}, "--- a/gone.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-int x;\n", False),
    ({"a.c": "one\n"}, "Subject: [PATCH] prose only\n---\n a.c | 1 +\n", False),           # no hunk to check
])
def test_a_patch_is_applied_when_the_tree_holds_its_result(tmp_path, files, patch, held):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    (tmp_path / "fix.patch").write_text(patch)
    assert vex.applied(tmp_path / "fix.patch", tmp_path) is held


def test_a_header_only_fix_compiled_code_includes_is_in_triage(world):
    found = analyses(document(world))["CVE-2026-13"]
    assert found["state"] == "in_triage" and "include/net/dst.h" in found["detail"]


def test_a_fix_to_an_uncompiled_file_and_an_included_header_is_in_triage(world):
    found = analyses(document(world))["CVE-2026-20"]
    assert found["state"] == "in_triage" and "include/net/dst.h" in found["detail"]
    assert "fs/ext4/super.c" in found["detail"]


def test_a_record_naming_no_source_file_is_in_triage(world):
    assert analyses(document(world))["CVE-2026-18"]["state"] == "in_triage"


def test_a_module_the_image_does_not_install_is_code_not_present(world):
    assert analyses(document(world))["CVE-2026-17"]["state"] == "in_triage"
    found = analyses(document(world, modules=True))["CVE-2026-17"]
    assert (found["state"], found["justification"]) == ("not_affected", "code_not_present")
    assert "kcm.ko" in found["detail"]


def test_code_built_outside_the_kernel_tree_is_in_triage_naming_its_build(world, wifi):
    tree, root = wifi
    build = triage.Build(world["build"], "6.12", modules=root, trees=[tree], out_of_tree=["cdx"])
    found = analyses(document(world, build=build, listed={"CVE-2026-33"}))
    for cid in ("CVE-2026-30", "CVE-2026-31", "CVE-2026-33"):  # 33: fixed before 6.12.120, but not there
        assert found[cid]["state"] == "in_triage" and BACKPORTS in found[cid]["detail"]
    assert found["CVE-2026-32"]["state"] == "in_triage"  # the kernel's header, which the build compiles
    assert str(world["tmp"]) not in json.dumps(found)  # the tree by its name, never its path


def test_nothing_is_claimed_exploitable_or_unreachable(world):
    for doc in (document(world), document(world, modules=True)):
        for analysis in analyses(doc).values():
            assert analysis["state"] in {"resolved", "not_affected", "in_triage"}
            assert analysis.get("justification") in {None, "code_not_present"}
            assert analysis["detail"]


def test_each_statement_affects_the_sboms_kernel_component(world):
    doc = document(world)
    assert doc["components"] == [{key: KERNEL[key] for key in ("bom-ref", "type", "name", "version", "cpe")}]
    for entry in doc["vulnerabilities"]:
        assert entry["affects"] == [{"ref": "kernel@6.12.120"}]
        assert entry["source"] == {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{entry['id']}"}
    assert doc["metadata"]["component"]["bom-ref"] == "gateway@1.7.2"
    assert (doc["bomFormat"], doc["specVersion"]) == ("CycloneDX", "1.4")


def test_the_kernel_component_is_the_one_carrying_the_kernels_cpe():
    raw = {"components": [{"name": "kmod-ppp", "cpe": KERNEL_CPE, "bom-ref": "a"}, dict(KERNEL)]}
    assert vex.kernel_component(raw)["bom-ref"] == "kernel@6.12.120"
    with pytest.raises(SystemExit, match="bom-ref"):
        vex.kernel_component({"components": [{"name": "kernel", "version": "6.12.120", "cpe": KERNEL_CPE}]})
    with pytest.raises(SystemExit, match="no kernel component"):
        vex.kernel_component({"components": [{"name": "curl", "version": "8.23.0"}]})


def kernel(version, name="linux"):
    return {"type": "operating-system", "name": name, "version": version, "bom-ref": f"{name}@{version}",
            "cpe": f"cpe:2.3:o:linux:linux_kernel:{version}:*:*:*:*:*:*:*"}


def test_each_lines_kernel_is_picked_from_an_sbom_holding_several():
    bom = {"components": [kernel("6.12.121"), kernel("6.18.67")]}
    assert vex.kernel_component(bom, "6.12")["bom-ref"] == "linux@6.12.121"
    assert vex.kernel_component(bom, "6.18")["bom-ref"] == "linux@6.18.67"
    with pytest.raises(SystemExit, match="no 6.1 kernel component"):
        vex.kernel_component(bom, "6.1")
    with pytest.raises(SystemExit, match="several"):
        vex.kernel_component(bom)


def test_a_kernel_package_versioned_otherwise_is_known_by_its_cpes_version():
    # A Debian-family image's kernel package carries its distribution's
    # version; the kernel's is its CPE's.
    package = dict(kernel("6.12.120"), name="linux-image-current-board", version="27.02.0-trunk",
                   **{"bom-ref": "linux-image-current-board@27.02.0-trunk"})
    bom = {"components": [package, {"name": "linux-headers-current-board", "version": "27.02.0-trunk",
                                    "bom-ref": "linux-headers-current-board@27.02.0-trunk"}]}
    assert vex.kernel_component(bom, "6.12") is package
    assert vex.kernel_version(package) == "6.12.120"
    assert vex.kernel_version(KERNEL) == "6.12.120"


def sbom_with(world, *components):
    bom = json.loads(world["sbom"].read_text())
    bom["components"] = list(components)
    path = world["tmp"] / "with.cdx.json"
    path.write_text(json.dumps(bom))
    return path


def test_the_tool_states_its_lines_kernel_among_several(world, monkeypatch):
    sbom = sbom_with(world, kernel("6.12.120"), kernel("6.18.67"))
    code, out = run(world, monkeypatch, "--sbom", str(sbom))
    doc = json.loads(out.read_text())
    assert code == 0 and {entry["affects"][0]["ref"] for entry in doc["vulnerabilities"]} == {"linux@6.12.120"}
    assert doc["components"][0]["version"] == "6.12.120"


def test_the_tool_states_a_kernel_package_by_its_cpes_version(world, monkeypatch):
    package = dict(kernel("6.12.120"), name="linux-image-current-board", version="27.02.0-trunk",
                   **{"bom-ref": "linux-image-current-board@27.02.0-trunk"})
    code, out = run(world, monkeypatch, "--sbom", str(sbom_with(world, package)))
    doc = json.loads(out.read_text())
    assert {entry["affects"][0]["ref"] for entry in doc["vulnerabilities"]} \
        == {"linux-image-current-board@27.02.0-trunk"}
    with pytest.raises(SystemExit, match="6.12.119"):
        run(world, monkeypatch, "--sbom", str(sbom_with(world, package)), "--version", "6.12.119")


def test_a_trackers_findings_on_the_sboms_other_kernel_are_not_this_ones(world, monkeypatch, capsys, tmp_path):
    # dtrack.py findings lists both kernels of a release SBOM under one name.
    sbom = sbom_with(world, kernel("6.12.120"), kernel("6.18.67"))
    listing = tmp_path / "linux.findings.tsv"
    listing.write_text("component\tversion\tvulnerability\tsource\tseverity\tstate\tsuppressed\n"
                       "linux\t6.12.120\tCVE-2026-15\tNVD\tHIGH\tNOT_SET\tfalse\n"
                       "linux\t6.18.67\tCVE-2026-16\tNVD\tHIGH\tNOT_SET\tfalse\n")
    code, out = run(world, monkeypatch, "--sbom", str(sbom), "--findings", str(listing))
    found = analyses(json.loads(out.read_text()))
    assert found["CVE-2026-15"]["state"] == "resolved" and "CVE-2026-16" not in found
    assert "1 findings listed" in capsys.readouterr().out


def test_a_kernel_among_several_of_one_line_is_named_by_its_bom_ref():
    bom = {"components": [kernel("6.12.120"), kernel("6.12.121")]}
    with pytest.raises(SystemExit, match="several"):
        vex.kernel_component(bom, "6.12")
    assert vex.kernel_component(bom, "6.12", ref="linux@6.12.121")["version"] == "6.12.121"
    with pytest.raises(SystemExit, match="linux@6.12.9"):
        vex.kernel_component(bom, "6.12", ref="linux@6.12.9")


def test_a_debian_kernel_package_needs_the_modules_its_image_installs(world, monkeypatch, tmp_path):
    package = dict(kernel("6.12.120"), name="linux-image-current-board", version="27.02.0-trunk",
                   purl="pkg:deb/mono/linux-image-current-board@27.02.0-trunk?arch=arm64&distro=trixie",
                   **{"bom-ref": "linux-image-current-board@27.02.0-trunk"})
    sbom = sbom_with(world, package)
    with pytest.raises(SystemExit, match="--modules"):
        run(world, monkeypatch, "--sbom", str(sbom))
    listing = tmp_path / "board.modules.txt"
    listing.write_text("/lib/modules/6.12.120/kernel/net/ipv4/ip_tunnel.ko\n")
    assert run(world, monkeypatch, "--sbom", str(sbom), "--modules", str(listing))[0] == 0


@pytest.fixture
def consumer(world):
    """Another consumer's build of the line, a stable release before:
    it compiles ext4, which the first build holds and does not compile."""
    other = world["tmp"] / "consumer-build"
    kbuild(other, {"fs/ext4/inode.o": [], "net/core/gro.o": []}, "6.12.119",
           sources=["fs/ext4/inode.h", "fs/ext4/super.c"])
    return other


def test_code_any_build_given_compiles_counts_as_compiled(world, consumer, monkeypatch):
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]))
    assert analyses(json.loads(out.read_text()))["CVE-2026-11"]["state"] == "not_affected"
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]),
                    "--build", str(consumer))
    found = analyses(json.loads(out.read_text()))["CVE-2026-11"]
    assert found["state"] == "in_triage" and "fs/ext4/inode.c" in found["detail"] and "6.12.119" in found["detail"]
    # The first build is the one the version and the series are judged by.
    assert analyses(json.loads(out.read_text()))["CVE-2026-12"]["state"] == "resolved"


def test_a_build_of_another_line_cannot_join(world, monkeypatch, tmp_path):
    other = tmp_path / "other-line"
    kbuild(other, {"fs/ext4/inode.o": []}, "6.18.67")
    with pytest.raises(SystemExit, match="not 6.12"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]), "--build", str(other))


def release_sbom(world):
    """An ASK release's SBOM (sbom_ask.py): its kernel, no image of its own."""
    bom = json.loads(world["sbom"].read_text())
    bom["metadata"] = {"component": {"type": "application", "name": "ask", "version": "1.7.5", "bom-ref": "ask@1.7.5"},
                       "tools": [{"vendor": "ASK", "name": "sbom_ask.py"}]}
    bom["components"] = [kernel("6.12.120")]
    path = world["tmp"] / "ask.cdx.json"
    path.write_text(json.dumps(bom))
    return path


def kernel_alone_sbom(world, monkeypatch):
    """The kernel-only SBOM kernel_vex.py writes beside a VEX run without
    one, as the ask-kernel-<line> project's upload carries it."""
    _, out = run(world, monkeypatch, "--version", "6.12.120")
    return out.parent / "kernel.bom.cdx.json"


@pytest.mark.parametrize("scope", ["release", "kernel alone", "kernel alone's SBOM"])
def test_a_kernel_no_one_image_holds_is_not_affected_only_with_every_consumer_build(world, monkeypatch, scope):
    extra = {"release": lambda: ("--sbom", str(release_sbom(world))),
             "kernel alone": lambda: ("--version", "6.12.120"),
             "kernel alone's SBOM": lambda: ("--sbom", str(kernel_alone_sbom(world, monkeypatch)))}[scope]()
    code, out = run(world, monkeypatch, *extra)
    found = analyses(json.loads(out.read_text()))
    assert found["CVE-2026-11"]["state"] == "in_triage" and "--consumer-builds-complete" in found["CVE-2026-11"]["detail"]
    assert not [cid for cid, entry in found.items() if entry["state"] == "not_affected"
                and entry["detail"].startswith(("None of", "The fix changes only headers"))]
    code, out = run(world, monkeypatch, *extra, "--consumer-builds-complete")
    assert analyses(json.loads(out.read_text()))["CVE-2026-11"]["state"] == "not_affected"


def test_an_images_own_build_states_not_affected_as_before(world, monkeypatch):
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]))
    assert analyses(json.loads(out.read_text()))["CVE-2026-11"]["state"] == "not_affected"


def run(world, monkeypatch, *extra):
    monkeypatch.setattr(triage, "line_series", lambda line: ((), world["patches"]))
    out = world["tmp"] / "out" / "kernel.vex.cdx.json"
    code = vex.main(["--line", "6.12", "--build", str(world["build"]), "--data", str(world["data"]), "--cached",
                     "--work", str(world["work"]), "--output", str(out), *extra])
    return code, out


def test_a_trackers_finding_the_records_place_outside_the_range_is_stated_from_them(world):
    found = analyses(document(world, listed={"CVE-2026-15", "CVE-2026-16", "CVE-2026-10", "CVE-2026-22",
                                             "CVE-2099-1"}))
    assert found["CVE-2026-15"]["state"] == "resolved" and "6.12.100" in found["CVE-2026-15"]["detail"]
    assert (found["CVE-2026-16"]["state"], found["CVE-2026-16"]["justification"]) == ("not_affected",
                                                                                     "code_not_present")
    assert "6.13" in found["CVE-2026-16"]["detail"]
    # The records say 6.12.110 fixed it, but v6.12.120's history lacks the fix.
    assert found["CVE-2026-22"]["state"] == "in_triage" and "v6.12.120" in found["CVE-2026-22"]["detail"]
    assert [entry["id"] for entry in document(world, listed={"CVE-2026-10"})["vulnerabilities"]].count(
        "CVE-2026-10") == 1
    assert "CVE-2099-1" not in found


def test_the_tool_reads_the_trackers_findings_from_a_file(world, monkeypatch, capsys, tmp_path):
    listing = tmp_path / "kernel.findings.tsv"
    listing.write_text("component\tversion\tvulnerability\nkernel\t6.12.120\tCVE-2026-15\n"
                       "kernel\t6.12.120\tCVE-2099-1\n")
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]),
                    "--findings", str(listing))
    assert analyses(json.loads(out.read_text()))["CVE-2026-15"]["state"] == "resolved"
    report = capsys.readouterr().out
    assert "2 findings listed" in report and "1 outside the affected range" in report \
        and "1 without a kernel CNA record" in report


def test_the_tool_writes_the_vex_for_the_sboms_kernel(world, monkeypatch, capsys):
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]))
    assert code == 0
    doc = json.loads(out.read_text())
    assert analyses(doc)["CVE-2026-17"]["state"] == "not_affected"
    report = capsys.readouterr().out
    assert "14 CVEs stated" in report and "1 resolved" in report and "4 not_affected" in report
    assert "9 in_triage" in report
    assert "names no packages" in report  # a module list cannot be checked against the SBOM
    assert str(out) in report
    assert not (out.parent / "kernel.bom.cdx.json").exists()


def test_an_sbom_listing_kernel_modules_needs_what_the_image_installs(world, monkeypatch):
    with pytest.raises(SystemExit, match="--modules"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]))


def test_every_installed_module_needs_its_tree_or_a_declaration(world, wifi, monkeypatch):
    tree, root = wifi
    with pytest.raises(SystemExit, match="cdx, cfg80211, compat"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(root))
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(root),
                    "--tree", str(tree), "--out-of-tree", "cdx")
    assert BACKPORTS in analyses(json.loads(out.read_text()))["CVE-2026-30"]["detail"]


def apk_database(root, packages):
    database = root / "lib" / "apk" / "db" / "installed"
    database.parent.mkdir(parents=True, exist_ok=True)
    database.write_text("".join(f"P:{name}\no:{origin}\nF:lib/modules/6.12.120\n" + "".join(f"R:{f}\n" for f in files)
                                + "\n" for name, (origin, files) in packages.items()))


def test_an_sbom_kernel_module_the_image_lacks_is_refused(world, monkeypatch):
    apk_database(world["root"], {"kernel": ("feeds/base/kernel/linux", []),
                                 "kmod-pppoe": ("feeds/base/kernel/linux", ["pppoe.ko"])})
    with pytest.raises(SystemExit, match="kmod-ppp"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]))


def test_image_modules_the_sbom_lacks_are_only_warned_of(world, monkeypatch, capsys):
    apk_database(world["root"], {"kmod-ppp": ("feeds/base/kernel/linux", ["ppp_generic.ko"]),
                                 "kmod-pppoe": ("feeds/base/kernel/linux", ["pppoe.ko"])})
    assert run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(world["root"]))[0] == 0
    report = capsys.readouterr().out
    assert "warning" in report and "kmod-pppoe" in report


def test_a_fix_with_several_line_backports_needs_each_of_them(world):
    compiled = world["work"]  # the history's 6.12.122 backport under the line's path, held
    sha = git(compiled, "log", "--format=%H", "-1", "--", "crypto/rsa-pkcs1pad.c")
    record(world["vulns"], "CVE-2026-27", ["crypto/split.c"],
           [("6.10", "6.12.122", sha), ("6.10", "6.12.140", "c7" * 20), ("6.10", "7.0", "d7" * 20)])
    found = analyses(document(world))["CVE-2026-27"]
    assert found["state"] == "in_triage" and ("c7" * 6) in found["detail"] and "6.12.140" in found["detail"]


def test_a_reason_given_for_an_out_of_tree_module_the_kernel_names_is_recorded(world, wifi, monkeypatch):
    tree, root = wifi
    (world["build"] / "drivers" / "cdx").mkdir(parents=True)
    (world["build"] / "drivers" / "cdx" / "Makefile").write_text("obj-$(CONFIG_CDX_BUS) += cdx.o\n")
    (world["build"] / "drivers" / "cdx" / "cdx.c").write_text("/* the AMD CDX bus */\n")
    record(world["vulns"], "CVE-2026-34", ["drivers/cdx/cdx.c"], [("6.10", "7.0", "f4" * 20)])
    with pytest.raises(SystemExit, match="drivers/cdx"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(root), "--tree", str(tree),
            "--out-of-tree", "cdx")
    code, out = run(world, monkeypatch, "--sbom", str(world["sbom"]), "--modules", str(root), "--tree", str(tree),
                    "--out-of-tree-override", "cdx=ASK's cdx, not the AMD CDX bus")
    found = analyses(json.loads(out.read_text()))["CVE-2026-34"]
    assert (found["state"], found["justification"]) == ("not_affected", "code_not_present")
    assert "ASK's cdx, not the AMD CDX bus" in found["detail"]


def test_without_an_sbom_the_tool_writes_a_kernel_only_one(world, monkeypatch):
    code, out = run(world, monkeypatch, "--version", "6.12.120")
    sbom = json.loads((out.parent / "kernel.bom.cdx.json").read_text())
    (kernel,) = sbom["components"]
    assert (kernel["name"], kernel["version"], kernel["cpe"]) == ("kernel", "6.12.120", KERNEL_CPE)
    assert {entry["affects"][0]["ref"] for entry in json.loads(out.read_text())["vulnerabilities"]} \
        == {kernel["bom-ref"]}


def test_versions_that_disagree_are_refused(world, monkeypatch):
    with pytest.raises(SystemExit, match="6.12.119"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]), "--version", "6.12.119")
    (world["build"] / "include" / "config" / "kernel.release").write_text("6.12.121\n")
    with pytest.raises(SystemExit, match="6.12.121"):
        run(world, monkeypatch, "--sbom", str(world["sbom"]))


def test_a_line_built_elsewhere_needs_its_build(world, monkeypatch):
    monkeypatch.setattr(triage, "line_series", lambda line: ((), world["patches"]))
    with pytest.raises(SystemExit, match="--build"):
        vex.main(["--line", "6.12", "--sbom", str(world["sbom"]), "--data", str(world["data"]), "--cached",
                  "--output", str(world["tmp"] / "out.json")])
