"""An OpenWrt image's SBOM (tools/sbom_openwrt.py) names each product once.

Pinned against a trimmed image: its build manifest, the same packages as a
running system's `apk list --installed --manifest --quiet` prints them, the
tree's .packageinfo stanzas for its ABI-versioned libraries, and what
OpenWrt's generator prints for them. A stand-in generator (a Perl script
where the tree keeps package-metadata.pl) prints the packages it knows of the
manifest it is given and drops the rest, as the real one does. The tests pin
that both lists read alike, that an ABI-named library reaches the generator
by its package's name, that one component per product keeps its CPE (the
kernel's on `kernel`, the others on the closest name) while every component
stays, and that the image is named and each component referable.
"""

import json
import shutil
from pathlib import Path

import pytest

import sbom_openwrt as sbom

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "openwrt_sbom"
KERNEL_CPE = "cpe:/o:linux:linux_kernel:6.12.120"

STAND_IN = r"""
use strict;
use JSON::PP;
my ($command, $info, $manifest) = @ARGV;
$command eq "imgcyclonedxsbom" or die "unexpected command $command\n";
-r $info or exit 1;
exit(int($ENV{STAND_IN_EXIT})) if $ENV{STAND_IN_EXIT};
my (%want, $seen);
open my $in, "<", $manifest or exit 1;
while (<$in>) { $seen .= $_; /^(.+?) - (.+)$/ and $want{$1} = 1; }
open my $copy, ">", "@SEEN@" or die; print $copy $seen; close $copy;
local $/;
open my $fixture, "<", "@FIXTURE@" or die;
my $bom = decode_json(<$fixture>);
$bom->{components} = [grep { $want{$_->{name}} } @{$bom->{components}}];
print encode_json($bom);
"""


@pytest.fixture
def tree(tmp_path):
    """An OpenWrt tree: its generator stand-in, tmp/.packageinfo and one
    image's build manifest under bin/targets."""
    root = tmp_path / "openwrt"
    (root / "scripts").mkdir(parents=True)
    (root / "scripts" / "package-metadata.pl").write_text(
        STAND_IN.replace("@SEEN@", str(tmp_path / "seen.manifest"))
        .replace("@FIXTURE@", str(FIXTURES / "gateway.bom.cdx.json")))
    (root / "tmp").mkdir()
    shutil.copy(FIXTURES / "packageinfo", root / "tmp" / ".packageinfo")
    images = root / "bin" / "targets" / "layerscape" / "armv8_64b"
    images.mkdir(parents=True)
    shutil.copy(FIXTURES / "gateway.manifest", images / "openwrt-layerscape-armv8_64b-gateway.manifest")
    return root


def components(bom):
    return {component["name"]: component for component in bom["components"]}


def holders(bom):
    """Each CPE's product, (vendor, product), and the components carrying it."""
    found = {}
    for component in bom["components"]:
        if component.get("cpe"):
            found.setdefault(sbom.cpe_fields(component["cpe"])[1:3], []).append(component["name"])
    return found


@pytest.fixture
def built(tree):
    entries = sbom.entries((FIXTURES / "gateway.installed").read_text())
    bom, report = sbom.build(tree, tree / "tmp" / ".packageinfo", entries, "gateway", "1.7.2")
    return bom, report


def test_both_package_lists_read_alike():
    manifest = sbom.entries((FIXTURES / "gateway.manifest").read_text())
    installed = sbom.entries((FIXTURES / "gateway.installed").read_text())
    assert manifest == installed and len(manifest) == 34
    assert ("kernel", "6.12.120~dd50d53e8f9acd3780a6fb6477057cd0-r1") in installed


def test_an_installed_list_becomes_manifest_lines_as_image_mk_writes_them():
    installed = sbom.entries((FIXTURES / "gateway.installed").read_text())
    assert sbom.manifest_text(installed) == (FIXTURES / "gateway.manifest").read_text()


@pytest.mark.parametrize("text", ["base-files\n", "curl - \n", "curl 8.23.0-r1 extra\n"])
def test_a_line_that_names_no_package_and_version_is_refused(text):
    with pytest.raises(SystemExit, match="line 2"):
        sbom.entries("dropbear 2025.89-r3\n" + text)


def test_abi_named_packages_reach_the_generator_by_their_package_name():
    packages, aliases = sbom.packageinfo((FIXTURES / "packageinfo").read_text())
    assert "a description line, not a package" not in packages
    installed = sbom.entries((FIXTURES / "gateway.installed").read_text())
    names = dict(sbom.own_names(installed, packages, aliases))
    for apk, package in [("libbz2-1.0", "libbz2"), ("libsqlite3-0", "libsqlite3"), ("libcurl4", "libcurl"),
                         ("libxtables12", "libxtables"), ("libopenssl3", "libopenssl")]:
        assert package in names and apk not in names
    assert {"curl", "kernel", "kmod-ppp", "strongswan-mod-aes"} <= set(names)


def test_the_kernel_keeps_its_cpe_and_every_kmod_loses_it(built):
    bom, report = built
    found = components(bom)
    assert found["kernel"]["cpe"] == KERNEL_CPE
    assert [name for name in found if name.startswith("kmod-") and "cpe" in found[name]] == []
    assert holders(bom)[("linux", "linux_kernel")] == ["kernel"]
    assert report["kmods"] == 3


@pytest.mark.parametrize("product, owner", [
    (("strongswan", "strongswan"), "strongswan"),           # the product's own name
    (("haxx", "libcurl"), "libcurl"),                        # over the curl tool
    (("netfilter", "iptables"), "iptables-nft"),             # containing it, most alike
    (("lm_sensors", "lm_sensors"), "lm-sensors"),            # punctuation aside
    (("gnu", "ncurses"), "libncurses"),                      # over terminfo
    (("openssl", "openssl"), "libopenssl"),
    (("iproute2_project", "iproute2"), "ip-full"),           # none contains it: most alike
    (("e2fsprogs_project", "e2fsprogs"), "e2fsprogs"),
    (("point-to-point_protocol_project", "point-to-point_protocol"), "ppp"),
    (("dropbear_ssh_project", "dropbear_ssh"), "dropbear"),  # the only holder keeps it
])
def test_each_product_keeps_its_cpe_on_the_closest_component(built, product, owner):
    bom, _ = built
    assert holders(bom)[product] == [owner]


def test_every_component_stays(built, tree):
    bom, report = built
    assert len(bom["components"]) == 34
    assert {"libbz2", "libsqlite3", "kmod-nft-offload", "strongswan-mod-gmp", "base-files"} <= set(components(bom))
    # kmods 3, strongSwan 3, iproute2 2, iptables 2, e2fsprogs 2; curl, ncurses,
    # OpenSSL, lm-sensors and ppp 1 each
    assert report["dropped"] == 3 + 3 + 2 + 2 + 2 + 5
    assert report["unknown"] == []


def test_the_image_is_named_and_every_component_has_a_ref(built):
    bom, _ = built
    assert bom["metadata"]["component"] == {"type": "firmware", "name": "gateway", "version": "1.7.2",
                                            "bom-ref": "gateway@1.7.2"}
    refs = [component["bom-ref"] for component in bom["components"]]
    assert len(set(refs)) == len(refs)
    assert components(bom)["kernel"]["bom-ref"] == "kernel@6.12.120"
    assert bom["specVersion"] == "1.4" and bom["serialNumber"].startswith("urn:uuid:")


def test_a_package_the_tree_does_not_know_stays_bare(tree):
    entries = sbom.entries((FIXTURES / "gateway.installed").read_text() + "feed-only-app 1.0.0-r1\n")
    bom, report = sbom.build(tree, tree / "tmp" / ".packageinfo", entries, "gateway", "1.7.2")
    assert components(bom)["feed-only-app"] == {"type": "application", "name": "feed-only-app",
                                                "version": "1.0.0", "bom-ref": "feed-only-app@1.0.0"}
    assert report["unknown"] == ["feed-only-app"]


def test_kernel_modules_without_a_kernel_component_are_refused():
    bom = json.loads((FIXTURES / "gateway.bom.cdx.json").read_text())
    bom["components"] = [component for component in bom["components"] if component["name"] != "kernel"]
    with pytest.raises(SystemExit, match="no kernel component"):
        sbom.dedup(bom["components"])


def test_the_tool_runs_the_trees_generator_on_its_build_manifest(tree, tmp_path, capsys):
    out = tmp_path / "gateway.cdx.json"
    assert sbom.main(["--openwrt", str(tree), "--name", "gateway", "--version", "1.7.2", "--output", str(out)]) == 0
    seen = (tmp_path / "seen.manifest").read_text().splitlines()
    assert "libbz2 - 1.0.8-r1" in seen and "libbz2-1.0 - 1.0.8-r1" not in seen
    bom = json.loads(out.read_text())
    assert holders(bom)[("linux", "linux_kernel")] == ["kernel"]
    report = capsys.readouterr().out
    assert "34 components" in report and str(out) in report


def test_an_installed_list_replaces_the_build_manifest(tree, tmp_path):
    out = tmp_path / "gateway.cdx.json"
    installed = tmp_path / "installed.txt"
    installed.write_text("kernel 6.12.120~dd50d53e8f9acd3780a6fb6477057cd0-r1\nkmod-ppp 6.12.120-r1\n")
    sbom.main(["--openwrt", str(tree), "--installed", str(installed), "--name", "gateway", "--version", "1.7.2",
               "--output", str(out)])
    assert set(components(json.loads(out.read_text()))) == {"kernel", "kmod-ppp"}


def test_the_tree_comes_from_openwrt_dir(tree, tmp_path, monkeypatch):
    out = tmp_path / "gateway.cdx.json"
    monkeypatch.setenv("OPENWRT_DIR", str(tree))
    assert sbom.main(["--name", "gateway", "--version", "1.7.2", "--output", str(out)]) == 0
    monkeypatch.delenv("OPENWRT_DIR")
    with pytest.raises(SystemExit, match="OPENWRT_DIR"):
        sbom.main(["--name", "gateway", "--version", "1.7.2", "--output", str(out)])


def test_several_build_manifests_must_be_chosen_between(tree, tmp_path):
    other = tree / "bin" / "targets" / "layerscape" / "armv8_64b" / "openwrt-other.manifest"
    other.write_text("kernel - 6.12.120-r1\n")
    with pytest.raises(SystemExit, match="--manifest"):
        sbom.main(["--openwrt", str(tree), "--name", "gateway", "--version", "1.7.2",
                   "--output", str(tmp_path / "out.json")])


def test_a_failing_generator_fails_loudly(tree, tmp_path, monkeypatch):
    monkeypatch.setenv("STAND_IN_EXIT", "3")
    with pytest.raises(SystemExit, match="package-metadata.pl.*exit 3"):
        sbom.main(["--openwrt", str(tree), "--name", "gateway", "--version", "1.7.2",
                   "--output", str(tmp_path / "out.json")])
    assert not (tmp_path / "out.json").exists()
