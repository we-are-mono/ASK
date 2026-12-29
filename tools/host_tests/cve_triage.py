"""A stable range's CVE triage (tools/kernel_cve_triage.py) sorts what it must.

Each test pins one piece against a small synthetic world, nothing fetched: a
git repository holding a two-tag stable range, the kernel CNA's records for
it (JSON, .sha1, .dyad, .cvss), a Kbuild tree of .o.cmd files, a KEV feed and
a patch series. A commit maps to a CVE by its own SHA and by the upstream
commit it names; a fix applies when the build compiled a .c file it touches,
and a header-only fix is flagged for a check; packet paths are candidate
remote; files the series patches are flagged; a fix the line lacks is found
from the records' .dyad pairs, and checked when the build's tree lacks the
files its record names (a record names the mainline fix's paths); and the
verdict and its exit code follow. The query a VEX is built on lists every
CVE a stable release carries, and a build read with the modules an image
installs counts no other module's code and accounts for every installed one.
"""

import json
import os
import subprocess

import pytest

import kernel_cve_triage as triage
from _cve_records import ENV, commit, git, kbuild, record

LINE = (6, 12)
GRO_UPSTREAM = "a1" * 20
HEADER_UPSTREAM = "c3" * 20
EXT4_UPSTREAM = "d4" * 20
FILTER_UPSTREAM = "e5" * 20
PENDING_UPSTREAM = "f6" * 20
CARRIED_UPSTREAM = "9a" * 20


@pytest.fixture
def stable(tmp_path):
    """v6.12.1..v6.12.2: a gro fix naming its upstream commit, a tcp fix only
    its stable SHA identifies, a header-only fix, an ext4 fix, a BPF fix and
    a fix with no CVE yet."""
    repo = tmp_path / "stable"
    repo.mkdir()
    git(repo, "init", "-q")
    commit(repo, ["Makefile"], "base", "2026-01-01T00:00:00+00:00")
    git(repo, "tag", "v6.12.1")
    shas = {
        "gro": commit(repo, ["net/core/gro.c"], f"net: gro: fix\n\ncommit {GRO_UPSTREAM} upstream.",
                      "2026-01-02T00:00:00+00:00"),
        "tcp": commit(repo, ["net/ipv4/tcp_input.c"], "tcp: fix", "2026-01-03T00:00:00+00:00"),
        "header": commit(repo, ["include/net/dst.h"], f"net: dst\n\n[ Upstream commit {HEADER_UPSTREAM[:12]} ]",
                         "2026-01-04T00:00:00+00:00"),
        "ext4": commit(repo, ["fs/ext4/inode.c"], f"ext4: fix\n\ncommit {EXT4_UPSTREAM} upstream.",
                       "2026-01-05T00:00:00+00:00"),
        "filter": commit(repo, ["net/core/filter.c"], f"bpf: fix\n\ncommit {FILTER_UPSTREAM} upstream.",
                         "2026-01-06T00:00:00+00:00"),
        "pending": commit(repo, ["net/core/dev.c"], f"net: no cve yet\n\ncommit {PENDING_UPSTREAM} upstream.",
                          "2026-01-07T00:00:00+00:00"),
    }
    git(repo, "tag", "v6.12.2")
    return repo, shas


@pytest.fixture
def world(tmp_path, stable):
    """The CNA's records for the range, a build, a KEV feed and a series."""
    repo, shas = stable
    vulns = tmp_path / "data" / "vulns"
    record(vulns, "CVE-2026-1", ["net/core/gro.c"], [("6.10", "6.12.2", "1" * 40), ("6.10", "7.0", GRO_UPSTREAM)],
           sha1=[GRO_UPSTREAM], vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score=9.8)
    record(vulns, "CVE-2026-2", ["net/ipv4/tcp_input.c"], [("6.10", "6.12.2", shas["tcp"])])
    for cid, name, upstream in [("CVE-2026-3", "include/net/dst.h", HEADER_UPSTREAM),
                                ("CVE-2026-4", "fs/ext4/inode.c", EXT4_UPSTREAM),
                                ("CVE-2026-5", "net/core/filter.c", FILTER_UPSTREAM)]:
        record(vulns, cid, [name], [("6.10", "6.12.2", cid[-1] * 40), ("6.10", "7.0", upstream)], sha1=[upstream])
    proposed = vulns / "cve" / "review" / "proposed"
    proposed.mkdir(parents=True)
    (proposed / "v7.0.1-reviewer").write_text(f'{PENDING_UPSTREAM[:12]} ("net: no cve yet")\n')
    kev = tmp_path / "data" / "kev.json"
    kev.write_text(json.dumps({"catalogVersion": "test", "vulnerabilities": [{"cveID": "CVE-2000-1"}]}))
    build = tmp_path / "build"
    kbuild(build, {"net/core/gro.o": ["include/net/dst.h"], "net/ipv4/tcp_input.o": [],
                   "net/core/filter.o": [], "net/core/dev.o": []}, "6.12.1",
           sources=["include/net/dst.h", "include/net/other.h", "fs/ext4/inode.c", "net/ipv6/ip6_offload.c"])
    patches = tmp_path / "patches"
    patches.mkdir()
    (patches / "010-gro.patch").write_text(
        "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
        "Subject: [PATCH] net: carry a fix\n\nBackport of upstream commit:\n\n"
        f'{CARRIED_UPSTREAM[:12]} ("net: a carried fix")\n---\n'
        "diff --git a/net/core/gro.c b/net/core/gro.c\nindex 1111111..2222222 100644\n")
    return {"repo": repo, "shas": shas, "vulns": vulns, "kev": kev, "build": build, "patches": patches,
            "data": tmp_path / "data"}


def run(world, build=True, published=None, overlay=()):
    commits = triage.stable_commits(world["repo"], "v6.12.1", "v6.12.2")
    vulns = triage.Vulns(world["vulns"])
    kev, _ = triage.load_kev(world["kev"])
    return triage.triage(commits, vulns, kev, triage.Build(world["build"], "6.12") if build else None, LINE, 2,
                         triage.series_files(world["patches"]), overlay,
                         triage.series_backports(world["patches"]), published)


def mapped(result):
    return {row["cve"]: row for row in result["mapped"]}


def test_a_commit_maps_by_the_upstream_commit_it_names(world):
    rows = mapped(run(world))
    assert rows["CVE-2026-1"]["commits"] == [world["shas"]["gro"]]
    assert rows["CVE-2026-3"]["commits"] == [world["shas"]["header"]]
    assert triage.upstream_commits(f"commit {GRO_UPSTREAM} upstream.\n[ Upstream commit {HEADER_UPSTREAM} ]\n"
                                   f"(cherry picked from commit {EXT4_UPSTREAM[:12]})") \
        == [GRO_UPSTREAM, HEADER_UPSTREAM, EXT4_UPSTREAM[:12]]


def test_a_commit_maps_by_its_own_stable_sha(world):
    rows = mapped(run(world))
    assert rows["CVE-2026-2"]["commits"] == [world["shas"]["tcp"]]
    commits = {c["sha"]: c for c in run(world)["commits"]}
    assert commits[world["shas"]["tcp"]]["match"] == ["stable"]


def test_each_cve_records_its_first_fix_per_branch(world):
    assert mapped(run(world))["CVE-2026-1"]["fixed_in"] == {"6.12": "6.12.2", "mainline": "7.0"}


def test_only_code_the_build_compiled_applies(world):
    rows = mapped(run(world))
    assert (rows["CVE-2026-1"]["verdict"], rows["CVE-2026-1"]["applicable"]) == ("compiled", True)
    assert (rows["CVE-2026-4"]["verdict"], rows["CVE-2026-4"]["applicable"]) == ("not compiled", False)
    unfiltered = mapped(run(world, build=False))
    assert unfiltered["CVE-2026-4"]["applicable"] and unfiltered["CVE-2026-4"]["verdict"].startswith("unfiltered")


@pytest.fixture
def consumer(tmp_path):
    """Another consumer's build of the line: it compiles ext4, which the
    first build holds without compiling."""
    other = tmp_path / "consumer-build"
    kbuild(other, {"fs/ext4/inode.o": [], "net/core/gro.o": []}, "6.12.3")
    return other


def test_code_any_consumer_build_compiles_applies(world, consumer):
    both = triage.resolve_build("6.12", [world["build"], consumer])
    rows = mapped(triage.triage(triage.stable_commits(world["repo"], "v6.12.1", "v6.12.2"), triage.Vulns(world["vulns"]),
                                triage.load_kev(world["kev"])[0], both, LINE, 2, triage.series_files(world["patches"]),
                                (), triage.series_backports(world["patches"]), None))
    assert (rows["CVE-2026-4"]["verdict"], rows["CVE-2026-4"]["applicable"]) == ("compiled", True)
    assert both.release == "6.12.1" and both.releases == ["6.12.1", "6.12.3"]
    assert "fs/ext4/inode.c" in both.sources and both.present("fs/ext4/inode.c")


def test_the_triage_takes_every_consumer_build(world, consumer, monkeypatch, capsys):
    monkeypatch.setattr(triage, "line_series", lambda line: ((), world["patches"]))
    argv = ["--line", "6.12", "--from", "v6.12.1", "--to", "v6.12.2", "--build", str(world["build"]),
            "--build", str(consumer), "--work", str(world["repo"]), "--data", str(world["data"]), "--cached"]
    triage.main(argv)
    report = capsys.readouterr().out
    assert str(world["build"].name) in report and "consumer-build" in report
    context = json.loads((world["data"] / "6.12-v6.12.2" / "triage.json").read_text())["context"]
    assert [build["release"] for build in context["builds"]] == ["6.12.1", "6.12.3"]


def test_an_out_of_tree_build_names_its_sources_by_absolute_path(world, tmp_path):
    source = tmp_path / "kernel-source"
    command = world["build"] / "net" / "core" / ".gro.o.cmd"
    command.write_text(f"source_net/core/gro.o := {source}/net/core/gro.c\n\ndeps_net/core/gro.o := \\\n"
                       f"  {source}/include/net/dst.h \\\n  include/generated/autoconf.h \\\n\n")
    build = triage.Build(world["build"], "6.12")
    assert "net/core/gro.c" in build.sources and "include/net/dst.h" in build.headers
    assert build.source == world["build"]  # the named tree is gone: the build directory stands in
    (source / "net" / "core").mkdir(parents=True)
    (source / "Kconfig").write_text("")
    assert triage.Build(world["build"], "6.12").source == source


def test_a_build_whose_sources_are_gone_is_refused(world):
    (world["build"] / "Kconfig").unlink()
    with pytest.raises(SystemExit, match="sources"):
        triage.Build(world["build"], "6.12")


def test_a_fix_whose_files_the_tree_lacks_is_checked_not_taken_for_uncompiled(world):
    build = triage.Build(world["build"], "6.12")
    assert triage.applicability({"fs/ext4/inode.c": "M"}, build)[:2] == ("not compiled", False)
    assert triage.applicability({"crypto/renamed.c": "M"}, build)[:2] == ("absent from the tree: check", True)
    assert triage.applicability({"fs/ext4/inode.c": "M", "fs/ext4/split.c": "M"}, build)[:2] \
        == ("absent from the tree: check", True)
    assert triage.applicability({"include/net/gone.h": "M"}, build)[:2] == ("absent from the tree: check", True)
    assert triage.applicability({"fs/ext4/gone.c": "D"}, build)[:2] == ("not compiled", False)  # deleting it
    record(world["vulns"], "CVE-2026-9", ["net/ipv4/renamed.c"], [("6.10", "7.0", "7" * 40)])
    row = {row["cve"]: row for row in run(world)["missing"]}["CVE-2026-9"]
    assert (row["verdict"], row["class"]) == ("absent from the tree: check", triage.REMOTE)
    assert "absent" in triage.flags(row).split()


def test_an_unfinished_build_is_refused(world):
    (world["build"] / "vmlinux").unlink()
    with pytest.raises(SystemExit, match="unfinished"):
        triage.Build(world["build"], "6.12")


def test_a_header_only_fix_is_flagged_for_a_check(world):
    row = mapped(run(world))["CVE-2026-3"]
    assert row["applicable"] and row["verdict"].startswith("header-only: check")
    verdict, applies, _ = triage.applicability({"include/net/other.h": "M"}, triage.Build(world["build"], "6.12"))
    assert (verdict, applies) == ("header-only: not included", False)


@pytest.mark.parametrize("files, vector, expected", [
    (["net/ipv6/ip6_offload.c"], None, triage.REMOTE),
    (["drivers/net/wireguard/receive.c"], None, triage.REMOTE),
    (["net/core/filter.c"], None, triage.LOCAL),
    (["net/netfilter/nfnetlink_queue.c"], None, triage.LOCAL),
    (["net/bluetooth/l2cap_core.c"], None, triage.ADJACENT),
    (["fs/ext4/inode.c"], None, triage.OTHER),
    (["net/core/filter.c", "net/ipv4/tcp_input.c"], None, triage.REMOTE),
    (["net/ipv4/af_inet.c"], "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", triage.LOCAL),
    (["net/ipv4/tcp_input.c"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", triage.REMOTE),
])
def test_packet_paths_are_candidate_remote(files, vector, expected):
    assert triage.classify(files, vector)[0] == expected


def test_the_triage_classes_by_the_compiled_files(world):
    rows = mapped(run(world))
    assert rows["CVE-2026-1"]["class"] == triage.REMOTE
    assert rows["CVE-2026-5"]["class"] == triage.LOCAL


def test_files_the_series_patches_and_the_sdk_overlay_are_flagged(world):
    rows = mapped(run(world, overlay=["net/ipv4"]))
    assert rows["CVE-2026-1"]["ask_patched"] == {"net/core/gro.c": ["010-gro.patch"]}
    assert rows["CVE-2026-2"]["ask_patched"] == {}
    assert rows["CVE-2026-2"]["sdk_overlay"] == ["net/ipv4/tcp_input.c"]
    assert rows["CVE-2026-1"]["sdk_overlay"] == []


@pytest.mark.parametrize("pairs, missing, later", [
    ([("6.10", "6.18.5"), ("6.10", "7.0")], True, []),        # fixed on other branches only
    ([("5.10", "6.6.2"), ("5.10", "7.0")], True, []),         # an older branch's fix is not the line's
    ([("0", "7.0")], True, []),                               # affected since history began
    ([("6.10", "6.12.9"), ("6.10", "7.0")], True, ["6.12.9"]),  # fixed on the line, after TO
    ([("6.13", "7.0")], False, []),                           # introduced after the line branched
    ([("6.10", "6.12.2"), ("6.10", "7.0")], False, []),       # fixed on the line at TO
    ([("5.4", "6.11")], False, []),                           # fixed in mainline before the line
    ([("6.6.50", "6.6.60"), ("6.13", "7.0")], False, []),     # a backport bug of another branch
    ([("6.12.2", "0"), ("6.13", "7.0")], True, []),           # a backport bug of this line, unfixed on it
])
def test_a_fix_the_line_lacks_is_missing(world, pairs, missing, later):
    record(world["vulns"], "CVE-2026-9", ["net/ipv6/ip6_offload.c"],
           [(vuln, fixed, "0" * 40 if fixed == "0" else "7" * 40) for vuln, fixed in pairs])
    rows = {row["cve"]: row for row in run(world, build=False)["missing_all"]}
    assert ("CVE-2026-9" in rows) == missing
    if missing:
        assert rows["CVE-2026-9"]["later"] == later


def test_a_fix_the_series_carries_is_not_missing(world):
    record(world["vulns"], "CVE-2026-9", ["net/ipv6/ip6_offload.c"], [("6.10", "7.0", CARRIED_UPSTREAM)],
           sha1=[CARRIED_UPSTREAM])
    result = run(world, build=False)
    assert "CVE-2026-9" not in {row["cve"] for row in result["missing_all"]}
    assert [row["carried_by"] for row in result["carried"] if row["cve"] == "CVE-2026-9"] == [["010-gro.patch"]]


def test_a_fix_a_patch_only_cites_is_still_missing(world):
    (world["patches"] / "020-cites.patch").write_text(
        "Subject: [PATCH] net: something else\n\nThe same shape as upstream's 7c7c7c7c7c7c\n"
        "(\"net: a fix\").\n\nFixes: 7c7c7c7c7c7c (\"net: a fix\")\n---\n")
    record(world["vulns"], "CVE-2026-9", ["net/ipv6/ip6_offload.c"], [("6.10", "7.0", "7c" * 20)], sha1=["7c" * 20])
    assert "CVE-2026-9" in {row["cve"] for row in run(world, build=False)["missing_all"]}


def test_every_cve_a_stable_release_carries_is_listed_with_the_patches_carrying_its_fix(world):
    for cid, pairs in {"CVE-2026-7": [("6.10", "7.0", "7" * 40)],                       # fixed elsewhere only
                       "CVE-2026-8": [("6.10", "6.12.9", "8" * 40), ("6.10", "7.0", "8a" * 20)],  # fixed after
                       "CVE-2026-9": [("6.10", "0", "0" * 40)]}.items():                 # fixed nowhere yet
        record(world["vulns"], cid, ["net/ipv4/tcp_input.c"], pairs)
    record(world["vulns"], "CVE-2026-6", ["net/core/gro.c"], [("6.10", "7.0", CARRIED_UPSTREAM)],
           sha1=[CARRIED_UPSTREAM])
    vulns = triage.Vulns(world["vulns"])
    found = {cid: carried for cid, _, carried in
             triage.affected(vulns, LINE, 2, triage.series_backports(world["patches"]))}
    assert found == {"CVE-2026-6": {CARRIED_UPSTREAM[:12]: ["010-gro.patch"]},
                     "CVE-2026-7": {}, "CVE-2026-8": {}, "CVE-2026-9": {}}
    assert "CVE-2026-8" not in {cid for cid, _, _ in triage.affected(vulns, LINE, 9, {})}


def test_a_build_read_with_an_images_modules_counts_no_other_modules_code(world, tmp_path):
    kbuild(world["build"], {"net/kcm/kcmsock.o": ["include/net/kcm.h"], "net/ipv4/ip_tunnel.o": [],
                            "net/ipv4/shared.o": []}, "6.12.1",
           {"net/kcm/kcm.mod": ["net/kcm/kcmsock.o", "net/ipv4/shared.o"],
            "net/ipv4/ip_tunnel.mod": ["net/ipv4/ip_tunnel.o", "net/ipv4/shared.o"]})
    root = tmp_path / "root"
    (root / "lib" / "modules" / "6.12.1").mkdir(parents=True)
    (root / "lib" / "modules" / "6.12.1" / "ip_tunnel.ko").write_text("")
    every = triage.Build(world["build"], "6.12")
    assert {"net/kcm/kcmsock.c", "net/ipv4/ip_tunnel.c"} <= set(every.sources)
    image = triage.Build(world["build"], "6.12", modules=root)
    assert "net/kcm/kcmsock.c" not in image.sources and "include/net/kcm.h" not in image.headers
    assert image.uninstalled == {"net/kcm/kcmsock.c": "kcm"}
    assert {"net/ipv4/ip_tunnel.c", "net/core/gro.c"} <= set(image.sources)  # installed, built in
    assert "net/ipv4/shared.c" in image.sources  # linked into an installed module as well
    listing = tmp_path / "modules.txt"  # find /lib/modules/<release> -name '*.ko*'
    listing.write_text("/lib/modules/6.12.1/ip_tunnel.ko\n")
    assert triage.Build(world["build"], "6.12", modules=listing).uninstalled == {"net/kcm/kcmsock.c": "kcm"}


@pytest.mark.parametrize("installed, refusal", [([], "no modules"), (["unrelated.ko"], "unrelated")])
def test_modules_that_match_nothing_built_are_refused(world, tmp_path, installed, refusal):
    kbuild(world["build"], {"net/kcm/kcmsock.o": []}, "6.12.1", {"net/kcm/kcm.mod": ["net/kcm/kcmsock.o"]})
    modules = tmp_path / "modules"
    modules.mkdir()
    for name in installed:
        (modules / name).write_text("")
    with pytest.raises(SystemExit, match=refusal):
        triage.Build(world["build"], "6.12", modules=modules)


@pytest.fixture
def backports(world, tmp_path):
    """An external module build (OpenWrt's backports): cfg80211 and compat,
    their paths absolute, reading a header of their own and one of the
    kernel's."""
    tree = tmp_path / "backports-6.18.55"
    kbuild(tree, {"net/wireless/core.o": [f"{tree}/include/net/cfg80211.h",
                                         f"{world['build']}/include/linux/skbuff.h"],
                  "compat/main.o": []},
           modules={"net/wireless/cfg80211.mod": ["net/wireless/core.o"], "compat/compat.mod": ["compat/main.o"]},
           sources=["include/net/cfg80211.h"], external=tree)
    kbuild(world["build"], {"net/ipv4/ip_tunnel.o": []}, "6.12.1",
           {"net/ipv4/ip_tunnel.mod": ["net/ipv4/ip_tunnel.o"]}, sources=["include/linux/skbuff.h"])
    root = tmp_path / "root-wifi"
    (root / "lib" / "modules" / "6.12.1").mkdir(parents=True)
    for name in ("ip_tunnel.ko", "cfg80211.ko", "compat.ko", "cdx.ko"):
        (root / "lib" / "modules" / "6.12.1" / name).write_text("")
    return tree, root


def test_code_an_external_module_build_compiled_is_told_apart(world, backports):
    tree, _ = backports
    build = triage.Build(world["build"], "6.12", trees=[tree])
    assert build.elsewhere == {"net/wireless/core.c": tree.name, "include/net/cfg80211.h": tree.name,
                               "compat/main.c": tree.name}
    assert "net/wireless/core.c" not in build.sources
    assert "include/linux/skbuff.h" in build.headers  # the kernel's own header, compiled into a module
    with pytest.raises(SystemExit, match="no Kbuild"):
        triage.Build(world["build"], "6.12", trees=[world["patches"]])


def kernel_makefiles(world):
    """The kernel's own Kbuild for cfg80211 and for the AMD CDX bus, whose
    module shares its name with ASK's cdx."""
    for directory, text in {
            "net/wireless": "obj-$(CONFIG_CFG80211) += cfg80211.o\ncfg80211-y += core.o \\\n\tsysfs.o\n",
            "drivers/cdx": "obj-$(CONFIG_CDX_BUS) += cdx.o controller/\n"}.items():
        (world["build"] / directory).mkdir(parents=True, exist_ok=True)
        (world["build"] / directory / "Makefile").write_text(text)


def apk_database(root, release, packages):
    """An image root's apk database: package: (origin, its module files)."""
    database = root / "lib" / "apk" / "db" / "installed"
    database.parent.mkdir(parents=True, exist_ok=True)
    database.write_text("".join(f"P:{name}\no:{origin}\nF:lib/modules/{release}\n"
                                + "".join(f"R:{file}\n" for file in files) + "\n"
                                for name, (origin, files) in packages.items()))


def test_a_module_the_kernels_kbuild_defines_cannot_be_declared_out_of_tree(world, backports):
    tree, root = backports
    kernel_makefiles(world)
    with pytest.raises(SystemExit, match=r"cfg80211.*net/wireless"):
        triage.Build(world["build"], "6.12", modules=root, out_of_tree=["cdx", "cfg80211", "compat"])
    with pytest.raises(SystemExit, match=r"cdx.*drivers/cdx"):
        triage.Build(world["build"], "6.12", modules=root, trees=[tree], out_of_tree=["cdx"])
    # ASK's feed packages cdx: its name is ASK's, not the CDX bus's.
    apk_database(root, "6.12.1", {"kmod-ask-cdx": ("feeds/base/ask/ask-modules", ["cdx.ko"])})
    build = triage.Build(world["build"], "6.12", modules=root, trees=[tree], out_of_tree=["cdx"])
    assert build.overrides["cdx"][1] == ["drivers/cdx"] and "feeds/base/ask" in build.overrides["cdx"][0]
    # Elsewhere, only a reason named for it lets it through.
    apk_database(root, "6.12.1", {"kmod-cdx": ("feeds/vendor/cdx", ["cdx.ko"])})
    with pytest.raises(SystemExit, match="cdx"):
        triage.Build(world["build"], "6.12", modules=root, trees=[tree], out_of_tree=["cdx"])
    build = triage.Build(world["build"], "6.12", modules=root, trees=[tree],
                         overrides={"cdx": "a vendor's cdx, not the AMD CDX bus"})
    assert build.overrides["cdx"] == ("a vendor's cdx, not the AMD CDX bus", ["drivers/cdx"])


def test_a_flat_external_tree_needs_the_kernel_path_it_belongs_under(world, tmp_path):
    tree = tmp_path / "mt76"
    kbuild(tree, {"dma.o": [f"{tree}/mt76.h"]}, modules={"mt76.mod": ["dma.o"]}, sources=["mt76.h"], external=tree)
    (world["build"] / "drivers").mkdir(exist_ok=True)
    with pytest.raises(SystemExit, match=r"dma\.c.*=<kernel path>"):
        triage.Build(world["build"], "6.12", trees=[tree])
    build = triage.Build(world["build"], "6.12", trees=[f"{tree}=drivers/net/wireless/mediatek/mt76"])
    assert build.elsewhere == {"drivers/net/wireless/mediatek/mt76/dma.c": "mt76",
                               "drivers/net/wireless/mediatek/mt76/mt76.h": "mt76"}
    with pytest.raises(SystemExit, match="nowhere"):
        triage.Build(world["build"], "6.12", trees=[f"{tree}=nowhere/mt76"])


def test_any_command_file_naming_a_source_counts_it_compiled(world):
    directory = world["build"] / "arch" / "arm64" / "kernel"
    directory.mkdir(parents=True)
    (directory / ".vmlinux.lds.cmd").write_text(
        "savedcmd_arch/arm64/kernel/vmlinux.lds := gcc -E\n\n"
        "source_arch/arm64/kernel/vmlinux.lds := arch/arm64/kernel/vmlinux.lds.S\n\n"
        "deps_arch/arm64/kernel/vmlinux.lds := \\\n  include/asm-generic/vmlinux.lds.h \\\n\n")
    (directory / ".Image.cmd").write_text("savedcmd_arch/arm64/kernel/Image := objcopy\n")
    build = triage.Build(world["build"], "6.12")
    assert "arch/arm64/kernel/vmlinux.lds.S" in build.sources
    assert "include/asm-generic/vmlinux.lds.h" in build.headers


def test_every_installed_module_is_built_in_a_given_tree_or_declared(world, backports):
    tree, root = backports
    with pytest.raises(SystemExit, match="cdx, cfg80211, compat"):
        triage.Build(world["build"], "6.12", modules=root)
    with pytest.raises(SystemExit, match=r"built in none of the trees given: cdx\b"):
        triage.Build(world["build"], "6.12", modules=root, trees=[tree])
    build = triage.Build(world["build"], "6.12", modules=root, trees=[tree], out_of_tree=["cdx"])
    assert build.elsewhere["net/wireless/core.c"] == tree.name


def test_missing_fixes_shown_are_compiled_network_ones(world):
    for cid, name in [("CVE-2026-8", "fs/ext4/inode.c"), ("CVE-2026-9", "net/ipv4/tcp_input.c")]:
        record(world["vulns"], cid, [name], [("6.10", "7.0", "7" * 40)])
    shown = {row["cve"] for row in run(world)["missing"]}
    assert "CVE-2026-9" in shown and "CVE-2026-8" not in shown


def test_commits_without_a_cve_yet_are_counted_with_their_review(world):
    pending = run(world)["pending"]
    assert [(row["sha"], row["proposed"]) for row in pending] == [(world["shas"]["pending"], ["v7.0.1"])]


def test_records_published_after_a_date_are_new(tmp_path):
    vulns = tmp_path / "vulns"
    vulns.mkdir()
    git(vulns, "init", "-q")
    record(vulns, "CVE-2026-1", ["a.c"], [("6.10", "7.0", "1" * 40)])
    git(vulns, "add", "-A")
    git(vulns, "commit", "-qm", "old", date="2026-01-01T00:00:00+00:00")
    record(vulns, "CVE-2026-2", ["a.c"], [("6.10", "7.0", "2" * 40)])
    git(vulns, "add", "-A")
    git(vulns, "commit", "-qm", "new", date="2026-03-01T00:00:00+00:00")
    since = triage.datetime.datetime(2026, 2, 1, tzinfo=triage.datetime.timezone.utc)
    assert triage.published_since(vulns, since) == {"CVE-2026-2"}
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{vulns}", str(shallow)], check=True,
                   env={**os.environ, **ENV}, capture_output=True)
    assert triage.published_since(shallow, since) is None


def drop(world, *cids):
    for cid in cids:
        for path in (world["vulns"] / "cve" / "published" / "2026").glob(f"{cid}.*"):
            path.unlink()


def drivers(result):
    return result["verdict"], sorted(result["drivers"])


REMOTE_FIXES = ("CVE-2026-1", "CVE-2026-2", "CVE-2026-3")


def test_a_compiled_candidate_remote_fix_is_release_now(world):
    result = run(world)
    assert drivers(result) == (triage.RELEASE_NOW, ["fixed in range, candidate remote"])
    assert result["drivers"]["fixed in range, candidate remote"] == list(REMOTE_FIXES)


def test_local_fixes_alone_batch(world):
    drop(world, *REMOTE_FIXES)
    assert drivers(run(world)) == (triage.BATCH, [])


def test_nothing_compiled_skips(world):
    drop(world, *REMOTE_FIXES, "CVE-2026-5")
    assert drivers(run(world)) == (triage.SKIP, [])


def test_a_kev_entry_is_release_now(world):
    drop(world, *REMOTE_FIXES)
    world["kev"].write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-5"}]}))
    assert drivers(run(world)) == (triage.RELEASE_NOW, ["KEV"])


def test_a_new_missing_remote_fix_is_release_now_and_a_known_one_is_not(world):
    drop(world, *REMOTE_FIXES)
    record(world["vulns"], "CVE-2026-9", ["net/ipv4/tcp_input.c"], [("6.10", "7.0", "7" * 40)])
    assert drivers(run(world, published={"CVE-2026-9"})) == (triage.RELEASE_NOW, ["missing, new, candidate remote"])
    assert drivers(run(world, published=set())) == (triage.BATCH, [])


def test_the_exit_code_follows_the_verdict(world, monkeypatch, capsys):
    monkeypatch.setattr(triage, "line_series", lambda line: ((), world["patches"]))
    argv = ["--line", "6.12", "--from", "v6.12.1", "--to", "v6.12.2", "--build", str(world["build"]),
            "--work", str(world["repo"]), "--data", str(world["data"]), "--cached"]
    assert triage.main(argv) == triage.EXIT_RELEASE_NOW
    assert "verdict: RELEASE NOW (exit 10)" in capsys.readouterr().out
    out = world["data"] / "6.12-v6.12.2"
    assert {path.name for path in out.iterdir()} == {"triage.json", "cves.tsv", "missing.tsv", "pending.tsv"}
    drop(world, *REMOTE_FIXES)
    assert triage.main(argv) == 0
    report = capsys.readouterr().out
    assert "verdict: BATCH (exit 0)" in report and "since the last run" in report
    drop(world, "CVE-2026-5")
    assert triage.main(argv) == 0
    assert "verdict: SKIP (exit 0)" in capsys.readouterr().out
