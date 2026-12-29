"""A Debian-family system's SBOM (tools/sbom_deb.py) from its dpkg database.

Pinned against a small system: a dpkg status mixing Debian's packages
(one installed for two architectures, one only unpacked, one removed with
its configuration kept), an Armbian-style distribution's, a VyOS-style
one's, the gateway's own and its kernel, with apt lists from Debian, a
configurator's repository and a vendor's. The tests pin the purl form, each
package's namespace and what decided it, the source package properties, the
kernel's CPE on its image package alone (which tools/kernel_vex.py then
picks for its line), and the identity of image and components. The same
system is then read the ways an image holds it: a status file in a root, a
root, raw disk images with an MBR, a GPT or none, compressed or not (debugfs,
no mount), and a live-build ISO (unsquashfs, 7z, or its package list alone).
Images are built in the test from the tools that make them, skipped where
those are not installed.
"""

import gzip
import json
import lzma
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

import kernel_vex
import sbom_deb as sbom

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "deb_sbom"
KERNEL_CPE = "cpe:2.3:o:linux:linux_kernel:6.12.120:*:*:*:*:*:*:*"
# The status's packages, less the one removed with its configuration kept.
PACKAGES = 23
RELEASE = "6.12.120-current-ls1046a-ask"
MODULES = ["kernel/net/ipv4/ip_tunnel.ko", "kernel/drivers/net/ppp/ppp_generic.ko.xz", "extra/cdx.ko"]


def make_root(root, status=None, lists=True, os_release=True, modules=True):
    """A root: its dpkg status, Debian's os-release behind the /etc link,
    the apt lists, and the kernel's modules under /usr/lib, /lib linking
    there as on a merged-/usr system."""
    (root / "var" / "lib" / "dpkg").mkdir(parents=True)
    (root / "var" / "lib" / "dpkg" / "status").write_text(status or (FIXTURES / "status").read_text())
    (root / "usr" / "lib").mkdir(parents=True)
    (root / "lib").symlink_to("usr/lib")
    if os_release:
        shutil.copy(FIXTURES / "os-release", root / "usr" / "lib" / "os-release")
        (root / "etc").mkdir()
        (root / "etc" / "os-release").symlink_to("../usr/lib/os-release")
    if lists:
        shutil.copytree(FIXTURES / "lists", root / "var" / "lib" / "apt" / "lists")
    if modules:
        for name in MODULES:
            path = root / "usr" / "lib" / "modules" / RELEASE / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")
        (root / "usr" / "lib" / "modules" / RELEASE / "modules.dep").write_text("")
    return root


def packages(bom):
    return [item for item in bom["components"] if "arch=source" not in item.get("purl", "")]


def parsed(purl):
    """A purl's (type, namespace, name, version, qualifiers)."""
    rest, _, query = purl.removeprefix("pkg:").partition("?")
    rest, _, version = rest.partition("@")
    parts = rest.split("/")
    qualifiers = dict(pair.split("=", 1) for pair in query.split("&") if pair)
    return parts[0], "/".join(parts[1:-1]) or None, parts[-1], version or None, qualifiers


def matched(bom, advisory):
    """The components Dependency-Track 5.2.3's internal analyzer compares an
    OSV advisory's purl with: a versioned purl of the same type, namespace
    and name (InternalVulnAnalyzer.matchesPurl), and a distro qualifier the
    same as the advisory's (matchesDistro)."""
    kind, namespace, name, _, qualifiers = parsed(advisory)
    found = []
    for item in bom["components"]:
        if not item.get("purl"):
            continue
        other = parsed(item["purl"])
        if other[:3] == (kind, namespace, name) and other[3] and other[4].get("distro") == qualifiers["distro"]:
            found.append(item)
    return found


def osv(name, namespace="debian", distro="trixie"):
    """An OSV Debian advisory's affected package, as DEBIAN-CVE-* records
    name it: the source package, arch=source, the suite's codename."""
    return f"pkg:deb/{namespace}/{name}?arch=source&distro={distro}"


@pytest.fixture
def root(tmp_path):
    return make_root(tmp_path / "root")


def build(path, **options):
    with sbom.opened(path, options.pop("partition", None)) as system:
        return sbom.build(system, "gateway", "27.02.0", **options)


def found(bom, name, arch=None):
    matches = [item for item in bom["components"] if item["name"] == name
               and (arch is None or f"arch={arch}&" in item["purl"])]
    assert len(matches) == 1, f"{name}: {len(matches)} components"
    return matches[0]


def properties(item):
    return {entry["name"]: entry["value"] for entry in item.get("properties", [])}


def test_only_packages_dpkg_unpacked_are_components(root):
    bom, report = build(root)
    names = [item["name"] for item in packages(bom)]
    assert "nano" not in names and "tzdata" in names  # config-files left out, unpacked kept
    assert len(names) == PACKAGES and report["dropped"] == 1


@pytest.mark.parametrize("source, version", [
    ("glibc", "2.41-12"),               # libc6, for two architectures
    ("openssl", "3.5.4-1~deb13u1"),     # libssl3t64 alone
    ("curl", "8.14.1-2"),               # a binary-only rebuild's source version
    ("acpid", "1:2.0.34-1+b1"),         # a binary of the source's own name stands for it
    ("tzdata", "2025b-4+deb13u1"),
    ("chrony", "4.6.1-3+deb13u1"),
])
def test_each_source_package_an_advisory_names_is_matched_once(root, source, version):
    bom, _ = build(root)
    (item,) = matched(bom, osv(source))
    assert parsed(item["purl"])[3] == version


def test_a_source_package_no_binary_is_named_after_is_a_component_of_its_own(root):
    bom, _ = build(root)
    glibc = found(bom, "glibc")
    assert glibc["purl"] == "pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie"
    assert (glibc["bom-ref"], glibc["version"]) == ("glibc:source@2.41-12", "2.41-12")
    assert properties(glibc)["ask:deb:binaries"] == "libc6:arm64@2.41-12 libc6:armhf@2.41-12"
    assert properties(found(bom, "libc6", "arm64"))["ask:deb:source-ref"] == "glibc:source@2.41-12"
    assert properties(found(bom, "acpid"))["ask:deb:source-ref"] == "acpid@1:2.0.34-1+b1"
    assert {item["name"] for item in bom["components"] if "arch=source" in item["purl"]} \
        == {"glibc", "openssl", "curl"}


def test_the_kernels_debian_source_is_left_to_its_cpe(root):
    # linux-libc-dev comes from Debian's linux; its advisories are the
    # kernel's, which the board's kernel image states through its CPE.
    bom, _ = build(root)
    assert matched(bom, osv("linux")) == []


def test_each_purl_names_namespace_version_architecture_and_distribution(root):
    bom, _ = build(root)
    assert found(bom, "libc6", "arm64")["purl"] == "pkg:deb/debian/libc6@2.41-12?arch=arm64&distro=trixie"
    assert found(bom, "acpid")["purl"] == "pkg:deb/debian/acpid@1:2.0.34-1+b1?arch=arm64&distro=trixie"
    assert found(bom, "tzdata")["purl"] == "pkg:deb/debian/tzdata@2025b-4+deb13u1?arch=all&distro=trixie"
    assert found(bom, "gateway-dk-ask")["purl"].startswith("pkg:deb/mono/gateway-dk-ask@6.12.120-current-")


@pytest.mark.parametrize("name, namespace, basis", [
    ("libc6", "debian", "apt list (Origin Debian)"),
    ("acpid", "debian", "apt list (Origin Debian)"),          # the list decides; the maintainer could not
    ("libssl3t64", "debian", "apt list (Origin Debian)"),     # the security suite's version
    ("tzdata", "debian", "apt list (Origin Debian)"),         # architecture all
    ("libcurl4t64", "debian", "Debian maintainer address"),   # no list holds its version
    ("chrony", "debian", "Debian version"),                   # a stable update's suffix
    ("armbian-config", "armbian", "apt list (Origin armbian.example/configurator)"),
    ("vendor-tool", "example-vendor", "apt list (Origin Example Vendor)"),
    ("armbian-firmware", "armbian", "armbian in its fields"),
    ("base-files", "armbian", "armbian in its fields"),      # an Armbian-* field alone
    ("strongswan-libcharon", "vyos", "vyos in its fields"),  # Debian's packaging, not trixie's version
    ("radvd", "vyos", "vyos in its fields"),
    ("vyos-1x", "vyos", "vyos in its fields"),
    ("vpp", "vyos", "vyos in its fields"),                   # ~vyos rebuild of no Debian package
    ("frr", None, "upstream product, origin unknown"),       # no positive origin, a known product
    ("gateway-dk-ask", "mono", "own package"),
    ("linux-image-current-ls1046a-ask", "mono", "own package"),
    ("accel-ppp-ng", "mono", "own rebuild (+mono version)"),
    ("local-tool", "debian", "no other origin"),
])
def test_each_package_takes_the_namespace_of_its_origin(root, name, namespace, basis):
    bom, _ = build(root)
    item = found(bom, name, "arm64" if name == "libc6" else None)
    assert item["purl"].startswith(f"pkg:deb/{namespace}/{name}@" if namespace else f"pkg:deb/{name}@")
    assert properties(item)["ask:deb:origin"] == basis


REBUILDS = {
    "bookworm": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nID=debian\n',
    "trixie": (FIXTURES / "os-release").read_text(),
}


@pytest.mark.parametrize("suite, version, namespace, compared", [
    # Debian's own update of the suite, rebuilt: compared at Debian's version.
    ("bookworm", "3.0.22-1~deb12u2+vyos1", "debian", "3.0.22-1~deb12u2"),
    ("bookworm", "4.8.8-1+deb12u1+vyos0", "debian", "4.8.8-1+deb12u1"),
    ("trixie", "6.0.1-6~bpo13+1+vyos1", "debian", "6.0.1-6~bpo13+1"),
    # Another suite's update, or a version Debian's packaging carries but no
    # suite of the image ships (openvpn 2.7.8-1 on bookworm, which has
    # 2.6.3): bookworm's advisories end at bookworm's fixes, and 2.7.8-1
    # sorts above them whatever it lacks.
    ("trixie", "3.0.22-1~deb12u2+vyos1", "vyos", None),
    ("bookworm", "2.7.8-1+vyos1", "vyos", None),
])
def test_a_rebuild_is_debians_only_at_the_suites_own_version(tmp_path, suite, version, namespace, compared):
    status = (f"Package: openvpn\nStatus: install ok installed\nArchitecture: arm64\nVersion: {version}\n"
              "Maintainer: OpenVPN Maintainers <openvpn@packages.debian.org>\n\n")
    root = make_root(tmp_path / "root", status=status, lists=False, modules=False)
    (root / "usr" / "lib" / "os-release").write_text(REBUILDS[suite])
    bom, _ = build(root)
    item = found(bom, "openvpn")
    assert item["version"] == version and item["purl"].startswith(f"pkg:deb/{namespace}/openvpn@")
    if compared:
        assert parsed(item["purl"])[3] == compared and properties(item)["ask:deb:rebuild"].endswith("vyos" + version[-1])
        assert "cpe" not in item
    else:
        # Outside Debian's namespace, the product's CPE tracks it.
        assert item["cpe"].startswith("cpe:2.3:a:openvpn:openvpn:")


def test_a_rebuild_of_a_version_the_suites_lists_hold_is_debians(root):
    # acpid 1:2.0.34-1+b1 is in the trixie lists; a derivative's rebuild of
    # it carries no update marker.
    status = (root / "var" / "lib" / "dpkg" / "status").read_text().replace(
        "Version: 1:2.0.34-1+b1", "Version: 1:2.0.34-1+b1+vyos2")
    (root / "var" / "lib" / "dpkg" / "status").write_text(status)
    bom, _ = build(root)
    item = found(bom, "acpid")
    assert item["purl"] == "pkg:deb/debian/acpid@1:2.0.34-1+b1?arch=arm64&distro=trixie"


def test_an_upstream_product_built_outside_debian_carries_its_cpe_once(root):
    bom, _ = build(root)
    assert found(bom, "frr")["cpe"] == "cpe:2.3:a:frrouting:frrouting:10.7.1:*:*:*:*:*:*:*"
    assert "cpe" not in found(bom, "frr-pythontools")
    assert found(bom, "accel-ppp-ng")["cpe"] == "cpe:2.3:a:accel-ppp:accel-ppp:1.13.0:*:*:*:*:*:*:*"
    # strongswan-libcharon 6.0.7-1+vyos0 rebuilds no trixie version: its
    # product's CPE tracks it.
    assert found(bom, "strongswan-libcharon")["cpe"] == "cpe:2.3:a:strongswan:strongswan:6.0.7:*:*:*:*:*:*:*"
    # A Debian purl is tracked by Debian's advisories, so no CPE doubles it.
    assert "cpe" not in found(bom, "libc6", "arm64")


@pytest.mark.parametrize("version, namespace", [
    ("0.3-1", "debian"),  # a Debian revision: Debian ships igmpproxy, and this may be its build
    ("0.3-0", None),      # revision 0, which Debian never gives: its upstream's packaging
    ("0.3", None),        # no revision, and Debian's has one
])
def test_a_known_product_leaves_debians_namespace_only_at_a_version_debian_never_gives(tmp_path, version,
                                                                                         namespace):
    status = (f"Package: igmpproxy\nStatus: install ok installed\nArchitecture: arm64\nVersion: {version}\n"
              "Maintainer: Packager <packager@example.org>\n\n")
    bom, _ = build(make_root(tmp_path / "root", status=status, lists=False, modules=False))
    item = found(bom, "igmpproxy")
    assert item["purl"].startswith(f"pkg:deb/{namespace}/igmpproxy@" if namespace else "pkg:deb/igmpproxy@")
    assert ("cpe" in item) == (namespace is None)


def test_every_package_no_tracker_covers_is_named(root):
    bom, report = build(root)
    # vpp: no CPE in the NVD's dictionary; radvd has one.
    untracked = ["armbian-config", "armbian-firmware", "base-files", "gateway-dk-ask",
                 "linux-headers-current-ls1046a-ask", "vendor-tool", "vpp", "vyos-1x"]
    assert found(bom, "radvd")["cpe"] == "cpe:2.3:a:radvd.litech:radvd:2.20:*:*:*:*:*:*:*"
    assert report["untracked"] == untracked
    subject = properties(bom["metadata"]["component"])
    assert subject["ask:deb:untracked"] == " ".join(untracked)
    assert properties(found(bom, "vyos-1x"))["ask:deb:tracked"] == "no: no debian or ubuntu purl and no CPE"
    assert "ask:deb:tracked" not in properties(found(bom, "frr-pythontools"))  # its source's frr has the CPE
    assert "ask:deb:tracked" not in properties(found(bom, "libc6", "arm64"))


@pytest.mark.parametrize("stanza, namespace", [
    ("Package: tool\nVersion: 2.4-1ubuntu2\n", "ubuntu"),
    ("Package: tool\nVersion: 2.4-1\nOriginal-Maintainer: Someone <someone@example.org>\n", "ubuntu"),
    # Debian's own packages may have a maintainer at ubuntu.com: not Ubuntu's.
    ("Package: tool\nVersion: 2.4-1\nMaintainer: Packager <packager@ubuntu.com>\n", "debian"),
])
def test_ubuntus_packages_are_told_by_their_version_or_original_maintainer(tmp_path, stanza, namespace):
    status = stanza + "Status: install ok installed\nArchitecture: arm64\n\n"
    bom, _ = build(make_root(tmp_path / "root", status=status, lists=False, modules=False))
    assert found(bom, "tool")["purl"].startswith(f"pkg:deb/{namespace}/tool@")


def test_the_kernel_a_derivative_builds_for_the_board_is_the_gateways(tmp_path):
    status = ("Package: linux-image-6.18.66-1-vyos\nStatus: install ok installed\nArchitecture: arm64\n"
              "Maintainer: builder <builder@vyos-build>\nSource: linux-upstream\nVersion: 6.18.66-1\n\n")
    bom, _ = build(make_root(tmp_path / "root", status=status, lists=False, modules=False))
    assert found(bom, "linux-image-6.18.66-1-vyos")["purl"].startswith("pkg:deb/mono/")


def test_without_apt_lists_the_fields_decide(tmp_path):
    bom, report = build(make_root(tmp_path / "root", lists=False))
    assert properties(found(bom, "acpid"))["ask:deb:origin"] == "Debian version"  # a binary-only rebuild's +b1
    assert properties(found(bom, "libc6", "arm64"))["ask:deb:origin"] == "Debian maintainer address"
    assert found(bom, "armbian-config")["purl"].startswith("pkg:deb/armbian/")  # its name
    assert found(bom, "vendor-tool")["purl"].startswith("pkg:deb/debian/")
    assert report["defaulted"] == ["local-tool", "vendor-tool"]


def test_a_package_the_lists_hold_under_two_origins_is_placed_by_its_fields(root):
    lists = root / "var" / "lib" / "apt" / "lists"
    shutil.copy(lists / "mirror.example.org_debian_dists_trixie_main_binary-arm64_Packages",
                lists / "pkgs.example.com_repo_dists_trixie_main_binary-arm64_Packages")
    bom, _ = build(root)
    assert found(bom, "libc6", "arm64")["purl"].startswith("pkg:deb/debian/")
    assert properties(found(bom, "libc6", "arm64"))["ask:deb:origin"].startswith("apt lists of several origins")


def test_the_source_package_is_a_property(root):
    bom, _ = build(root)
    assert properties(found(bom, "libssl3t64"))["ask:deb:source"] == "openssl"
    assert "ask:deb:source-version" not in properties(found(bom, "libssl3t64"))
    curl = properties(found(bom, "libcurl4t64"))  # a binNMU: the source's version is another
    assert (curl["ask:deb:source"], curl["ask:deb:source-version"]) == ("curl", "8.14.1-2")
    assert properties(found(bom, "acpid"))["ask:deb:source"] == "acpid"  # no Source: the binary's own
    assert properties(found(bom, "vyos-1x"))["ask:deb:source-version"] == "999.0"


def test_a_package_installed_for_two_architectures_is_referred_to_by_each(root):
    bom, _ = build(root)
    assert found(bom, "libc6", "arm64")["bom-ref"] == "libc6:arm64@2.41-12"
    assert found(bom, "libc6", "armhf")["bom-ref"] == "libc6:armhf@2.41-12"
    assert found(bom, "acpid")["bom-ref"] == "acpid@1:2.0.34-1+b1"
    refs = [item["bom-ref"] for item in bom["components"]]
    assert len(set(refs)) == len(refs)


def test_the_kernels_cpe_is_on_its_image_package_alone(root):
    bom, report = build(root)
    image = found(bom, "linux-image-current-ls1046a-ask")
    assert (image["cpe"], image["type"]) == (KERNEL_CPE, "operating-system")
    assert [item["name"] for item in bom["components"] if item.get("cpe", "").startswith("cpe:2.3:o:linux:")] \
        == ["linux-image-current-ls1046a-ask"]
    assert report["kernels"] == {"6.12.120": ("linux-image-current-ls1046a-ask", [])}
    # tools/kernel_vex.py picks it for its line, by its CPE's version.
    assert kernel_vex.kernel_component(bom, "6.12") is image
    assert kernel_vex.kernel_version(image) == "6.12.120"


STANZA = "Package: {name}\nStatus: install ok installed\nArchitecture: arm64\nVersion: {version}\n\n"


@pytest.mark.parametrize("packages, kernels", [
    # Debian's: the name carries the ABI, the version the kernel's release.
    ([("linux-image-6.1.0-28-arm64", "6.1.119-1"), ("linux-image-arm64", "6.1.119-1"),
      ("linux-image-6.1.0-28-arm64-dbg", "6.1.119-1")], {"6.1.119": ("linux-image-6.1.0-28-arm64", [])}),
    # A kernel tree's bindeb-pkg, as VyOS builds it.
    ([("linux-image-6.18.66-1-vyos", "6.18.66-1"), ("linux-headers-6.18.66-1-vyos", "6.18.66-1")],
     {"6.18.66": ("linux-image-6.18.66-1-vyos", [])}),
    # Signed and unsigned images of one kernel: one keeps the CPE.
    ([("linux-image-6.12.38+deb13-arm64", "6.12.38-1"), ("linux-image-6.12.38+deb13-arm64-unsigned", "6.12.38-1")],
     {"6.12.38": ("linux-image-6.12.38+deb13-arm64", ["linux-image-6.12.38+deb13-arm64-unsigned"])}),
])
def test_a_kernel_image_package_carries_its_kernels_version(tmp_path, packages, kernels):
    status = "".join(STANZA.format(name=name, version=version) for name, version in packages)
    bom, report = build(make_root(tmp_path / "root", status=status, lists=False))
    assert report["kernels"] == kernels
    (version, (owner, _)), = kernels.items()
    assert [item["name"] for item in bom["components"] if item.get("cpe")] == [owner]
    assert found(bom, owner)["cpe"] == f"cpe:2.3:o:linux:linux_kernel:{version}:*:*:*:*:*:*:*"


def test_the_image_is_named_and_the_document_is_cyclonedx_1_4(root):
    bom, _ = build(root)
    subject = bom["metadata"]["component"]
    assert {key: subject[key] for key in ("type", "name", "version", "bom-ref", "description")} == {
        "type": "operating-system", "name": "gateway", "version": "27.02.0", "bom-ref": "gateway@27.02.0",
        "description": "Example 27.02.0 trixie"}
    assert properties(subject)["ask:deb:distro"] == "trixie"
    assert (bom["bomFormat"], bom["specVersion"]) == ("CycloneDX", "1.4")
    assert uuid.UUID(bom["serialNumber"].removeprefix("urn:uuid:"))


def test_the_distribution_is_os_releases_or_given(tmp_path):
    status = tmp_path / "status"
    shutil.copy(FIXTURES / "status", status)
    with pytest.raises(SystemExit, match="--distro"):
        build(status)
    bom, report = build(status, distro="bookworm")
    assert found(bom, "acpid")["purl"].endswith("distro=bookworm") and report["lists"] == 0


VYOS_OS_RELEASE = 'PRETTY_NAME="VyOS 2026.12.04 (rolling)"\nNAME="VyOS"\nVERSION_CODENAME=rolling\nID=vyos\n'


def test_the_suite_is_the_archives_and_the_description_the_derivatives(tmp_path):
    root = make_root(tmp_path / "root")
    (root / "etc" / "os-release").unlink()
    (root / "etc" / "os-release").write_text(VYOS_OS_RELEASE)
    bom, report = build(root)
    assert report["distro"] == "trixie" and bom["metadata"]["component"]["description"] == "VyOS 2026.12.04 (rolling)"
    (root / "usr" / "lib" / "os-release").unlink()
    with pytest.raises(SystemExit, match="names the Debian or Ubuntu suite"):
        build(root)


def test_a_status_file_in_a_root_reads_that_roots_lists(root):
    bom, report = build(root / "var" / "lib" / "dpkg" / "status")
    assert properties(found(bom, "acpid"))["ask:deb:origin"] == "apt list (Origin Debian)"
    assert report["distro"] == "trixie" and report["lists"] == 4


def test_compressed_apt_lists_are_read(root):
    lists = root / "var" / "lib" / "apt" / "lists"
    name = "mirror.example.org_debian_dists_trixie_main_binary-arm64_Packages"
    (lists / (name + ".gz")).write_bytes(gzip.compress((lists / name).read_bytes()))
    (lists / name).unlink()
    (lists / "other.example.org_dists_trixie_main_binary-arm64_Packages.lz4").write_bytes(b"\x04\x22\x4d\x18")
    with sbom.opened(root) as system:
        assert any("lz4" in note for note in system.notes)
        bom, _ = sbom.build(system, "gateway", "27.02.0")
    assert properties(found(bom, "acpid"))["ask:deb:origin"] == "apt list (Origin Debian)"


def link_out(path, target):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
    path.symlink_to(target)


@pytest.mark.parametrize("link", ["var/lib/dpkg/status", "var"])
def test_a_link_to_this_hosts_status_reads_the_images_own_path(root, tmp_path, link):
    # An extracted squashfs keeps its links: an absolute one is the image's
    # path, resolved inside it, never this host's file.
    host = make_root(tmp_path / "host", status=STANZA.format(name="host-only", version="1"))
    link_out(root / link, host / link)
    with pytest.raises(SystemExit, match="no /var/lib/dpkg/status in it"):
        build(root)
    # The same link to the image's own path is followed.
    (root / "srv").mkdir()
    shutil.copy(FIXTURES / "status", root / "srv" / "status")
    if link == "var":
        (root / "srv" / "var" / "lib" / "dpkg").mkdir(parents=True)
        shutil.copy(FIXTURES / "status", root / "srv" / "var" / "lib" / "dpkg" / "status")
    link_out(root / link, "/srv/var" if link == "var" else "../../../srv/status")
    bom, _ = build(root)
    assert len(packages(bom)) == PACKAGES


def test_a_link_to_this_hosts_lists_or_os_release_reads_none_of_them(root, tmp_path):
    host = make_root(tmp_path / "host")
    (host / "usr" / "lib" / "os-release").write_text('PRETTY_NAME="Host"\nID=debian\nVERSION_CODENAME=forky\n')
    link_out(root / "var" / "lib" / "apt" / "lists", host / "var" / "lib" / "apt" / "lists")
    shutil.rmtree(root / "etc")
    link_out(root / "etc", host / "etc")
    (root / "usr" / "lib" / "os-release").unlink()
    with pytest.raises(SystemExit, match="--distro"):
        build(root)
    _, report = build(root, distro="trixie")
    assert report["lists"] == 0


def test_the_kernels_modules_are_listed_for_the_vex(root):
    bom, report = build(root)
    assert report["modules"] == (RELEASE, [f"/lib/modules/{RELEASE}/{name}" for name in sorted(MODULES)])
    image = found(bom, "linux-image-current-ls1046a-ask")
    assert properties(image)["ask:deb:modules"] == RELEASE
    assert not any("modules" in note for note in report["notes"])


def test_a_kernel_package_without_its_modules_directory_is_reported(tmp_path):
    root = make_root(tmp_path / "root")
    (root / "usr" / "lib" / "modules" / RELEASE).rename(root / "usr" / "lib" / "modules" / "6.12.1-other")
    _, report = build(root)
    assert report["modules"] == ("6.12.1-other", [f"/lib/modules/6.12.1-other/{name}" for name in sorted(MODULES)])
    assert f"linux-image-current-ls1046a-ask is kernel {RELEASE}, which /lib/modules lacks" in report["notes"]


def test_the_tool_writes_the_sbom_and_reports_how_it_placed_each(root, tmp_path, capsys):
    out = tmp_path / "out" / "gateway.cdx.json"
    assert sbom.main([str(root), "--name", "gateway", "--version", "27.02.0", "--output", str(out)]) == 0
    assert len(packages(json.loads(out.read_text()))) == PACKAGES
    assert (out.parent / "gateway.modules.txt").read_text().splitlines() \
        == [f"/lib/modules/{RELEASE}/{name}" for name in sorted(MODULES)]
    report = capsys.readouterr().out
    assert f"{PACKAGES} packages, 3 source packages" in report and "debian: 9" in report and "mono: 4" in report
    assert "armbian: 3" in report and "vyos: 4" in report and "example-vendor: 1" in report
    assert "no namespace: 2" in report
    assert "kernel 6.12.120: its CPE on linux-image-current-ls1046a-ask" in report
    assert "1 debian by default" in report and "local-tool" in report and str(out) in report
    assert "8 no tracker covers" in report and "vyos-1x" in report
    assert f"MODULES={out.parent / 'gateway.modules.txt'}" in report


def test_more_own_packages_can_be_named(root):
    bom, _ = build(root, own=("local-*",))
    assert found(bom, "local-tool")["purl"].startswith("pkg:deb/mono/")


# Disk images ----------------------------------------------------------------

E2FS = sbom.tool("mke2fs") and sbom.tool("debugfs")
needs_e2fs = pytest.mark.skipif(not E2FS, reason="mke2fs and debugfs (e2fsprogs) are not installed")
MIB = 1 << 20


def ext_image(path, tree, size=8 * MIB):
    """An ext4 filesystem image holding a directory tree, built unprivileged."""
    with path.open("wb") as image:
        image.truncate(size)
    subprocess.run([sbom.tool("mke2fs"), "-q", "-F", "-t", "ext4", "-d", str(tree), str(path)], check=True,
                   capture_output=True)
    return path


def disk_image(path, filesystems, table="mbr"):
    """A disk image with an MBR or a GPT naming each filesystem image as a
    partition, the first at 1 MiB."""
    offsets, start = [], MIB
    for filesystem in filesystems:
        offsets.append(start)
        start += filesystem.stat().st_size
    with path.open("wb") as disk:
        disk.truncate(start + MIB)
        if table == "mbr":
            entries = b"".join(bytes(4) + bytes([0x83]) + bytes(3) + (offset // 512).to_bytes(4, "little")
                               + (filesystem.stat().st_size // 512).to_bytes(4, "little")
                               for offset, filesystem in zip(offsets, filesystems))
            disk.seek(446)
            disk.write(entries.ljust(64, b"\0") + b"\x55\xaa")
        else:
            disk.seek(510)
            disk.write(b"\x55\xaa")
            header = bytearray(92)
            header[0:8] = b"EFI PART"
            header[72:80] = (2).to_bytes(8, "little")
            header[80:84] = (128).to_bytes(4, "little")
            header[84:88] = (128).to_bytes(4, "little")
            disk.seek(512)
            disk.write(header)
            disk.seek(1024)
            for offset, filesystem in zip(offsets, filesystems):
                entry = bytearray(128)
                entry[0:16] = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
                entry[32:40] = (offset // 512).to_bytes(8, "little")
                entry[40:48] = ((offset + filesystem.stat().st_size) // 512 - 1).to_bytes(8, "little")
                disk.write(entry)
        for offset, filesystem in zip(offsets, filesystems):
            disk.seek(offset)
            disk.write(filesystem.read_bytes())
    return path


@pytest.fixture
def filesystems(tmp_path):
    """A boot filesystem without a dpkg status and a root one with it."""
    boot = tmp_path / "boot-tree"
    (boot / "extlinux").mkdir(parents=True)
    (boot / "extlinux" / "extlinux.conf").write_text("label linux\n")
    tree = make_root(tmp_path / "root-tree")
    (tree / "etc" / "os-release").unlink()  # the root's own, a regular file
    shutil.copy(FIXTURES / "os-release", tree / "etc" / "os-release")
    return ext_image(tmp_path / "boot.ext4", boot, 4 * MIB), ext_image(tmp_path / "root.ext4", tree)


@needs_e2fs
@pytest.mark.parametrize("table", ["mbr", "gpt"])
def test_a_disk_images_root_partition_is_found_and_read(tmp_path, filesystems, table):
    image = disk_image(tmp_path / "gateway.img", filesystems, table)
    with sbom.opened(image) as system:
        assert system.where == f"{image}, partition 2"
        bom, report = sbom.build(system, "gateway", "27.02.0")
    assert len(packages(bom)) == PACKAGES and report["distro"] == "trixie" and report["lists"] == 4
    assert properties(found(bom, "acpid"))["ask:deb:origin"] == "apt list (Origin Debian)"


@needs_e2fs
@pytest.mark.parametrize("compress", [lzma.compress, gzip.compress])
def test_a_compressed_disk_image_is_read_from_a_temporary_copy(tmp_path, filesystems, compress, monkeypatch):
    image = disk_image(tmp_path / "gateway.img", filesystems)
    packed = tmp_path / "gateway.img.packed"
    packed.write_bytes(compress(image.read_bytes()))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setenv("TMPDIR", str(scratch))
    monkeypatch.setattr(sbom.tempfile, "tempdir", None)
    bom, _ = build(packed)
    assert len(packages(bom)) == PACKAGES
    assert list(scratch.iterdir()) == []


@needs_e2fs
def test_a_bare_filesystem_image_is_read(filesystems):
    bom, _ = build(filesystems[1])
    assert len(packages(bom)) == PACKAGES


@needs_e2fs
def test_several_roots_must_be_chosen_between(tmp_path, filesystems):
    image = disk_image(tmp_path / "gateway.img", [filesystems[1], filesystems[1]])
    with pytest.raises(SystemExit, match="partitions 1, 2 each hold.*--partition"):
        build(image)
    bom, _ = build(image, partition=2)
    assert len(packages(bom)) == PACKAGES
    with pytest.raises(SystemExit, match="no partition 3"):
        build(image, partition=3)


@needs_e2fs
def test_an_image_without_a_dpkg_status_is_refused(tmp_path, filesystems):
    image = disk_image(tmp_path / "gateway.img", [filesystems[0]])
    with pytest.raises(SystemExit, match=r"no ext2/3/4 partition holds /var/lib/dpkg/status \(partitions: 1 \(ext\)"):
        build(image)


def test_a_disk_image_needs_debugfs(tmp_path, monkeypatch):
    image = tmp_path / "gateway.img"
    with image.open("wb") as disk:
        disk.truncate(2 * MIB)
        disk.seek(1024 + 56)
        disk.write(b"\x53\xef")
    monkeypatch.setattr(sbom, "tool", lambda name: None)
    with pytest.raises(SystemExit, match="debugfs"):
        build(image)


# Live ISOs ------------------------------------------------------------------

ISO_MAKER = next(filter(sbom.tool, ("xorriso", "genisoimage", "mkisofs")), None)
needs_iso = pytest.mark.skipif(not (ISO_MAKER and sbom.tool("mksquashfs")),
                               reason="mksquashfs and xorriso, genisoimage or mkisofs are not installed")
VYOS_RELEASE = "6.18.66-1-vyos"
VYOS_STATUS = (STANZA.format(name="vyos-1x", version="999.0-15520-gdcc7f48de")
               + STANZA.format(name="linux-image-6.18.66-1-vyos", version="6.18.66-1")
               + STANZA.format(name="ask-flowtable", version="1.7.2~0123456789ab")
               + STANZA.format(name="libssl3", version="3.0.22-1~deb12u2+vyos1")
               + STANZA.format(name="bash", version="5.2.15-2+b13"))
LISTING = ("vyos-1x\t999.0-15520-gdcc7f48de\nlinux-image-6.18.66-1-vyos\t6.18.66-1\n"
           "ask-flowtable\t1.7.2~0123456789ab\nlibssl3:arm64\t3.0.22-1~deb12u2+vyos1\nbash\t5.2.15-2+b13\n")


def live_iso(tmp_path, status=VYOS_STATUS, listing=LISTING, squashfs=True, own_release=True, status_link=None):
    """A live-build ISO: live/filesystem.squashfs holding a root, VyOS's
    /etc/os-release over Debian's (else Debian's link to /usr/lib's), its
    kernel's modules, and live/filesystem.packages beside it; the dpkg
    status a link to status_link where given."""
    tree = tmp_path / "iso-tree"
    (tree / "live").mkdir(parents=True)
    if squashfs:
        rootfs = make_root(tmp_path / "squashfs-tree", status=status, lists=False, modules=False)
        (rootfs / "usr" / "lib" / "os-release").write_text('VERSION_ID="12"\nVERSION_CODENAME=bookworm\nID=debian\n')
        module = rootfs / "usr" / "lib" / "modules" / VYOS_RELEASE / "kernel" / "net" / "sched" / "sch_cake.ko"
        module.parent.mkdir(parents=True)
        module.write_text("")
        if own_release:
            (rootfs / "etc" / "os-release").unlink()
            (rootfs / "etc" / "os-release").write_text(VYOS_OS_RELEASE)
        if status_link:
            link_out(rootfs / "var" / "lib" / "dpkg" / "status", status_link)
        subprocess.run([sbom.tool("mksquashfs"), str(rootfs), str(tree / "live" / "filesystem.squashfs"),
                        "-quiet", "-noappend", "-no-progress"], check=True, capture_output=True)
    if listing is not None:
        (tree / "live" / "filesystem.packages").write_text(listing)
    (tree / "version.json").write_text('{"version": "2026.12.04"}\n')
    iso = tmp_path / "vyos.iso"
    argv = [sbom.tool(ISO_MAKER)] + (["-as", "mkisofs"] if ISO_MAKER == "xorriso" else [])
    subprocess.run(argv + ["-quiet", "-R", "-J", "-V", "VyOS", "-o", str(iso), str(tree)], check=True,
                   capture_output=True)
    return iso


def hide(monkeypatch, *names):
    real = sbom.tool
    monkeypatch.setattr(sbom, "tool", lambda name: None if name in names else real(name))


@needs_iso
def test_an_isos_names_are_its_rock_ridge_ones(tmp_path):
    iso = sbom.Iso(live_iso(tmp_path))
    offset, size = iso.find("live/filesystem.packages")
    assert iso.read(offset, size).decode() == LISTING
    assert iso.find("live/filesystem.squashfs")[0] % sbom.SECTOR == 0
    assert iso.find("live/missing") is None and iso.find("live") is None


@needs_iso
@pytest.mark.skipif(not sbom.tool("unsquashfs"), reason="unsquashfs (squashfs-tools) is not installed")
def test_a_live_isos_dpkg_status_is_read_with_unsquashfs(tmp_path):
    with sbom.opened(live_iso(tmp_path)) as system:
        assert system.where.endswith("live/filesystem.squashfs") and system.notes == []
        bom, report = sbom.build(system, "vyos-gateway", "2026.12.04")
    assert report["distro"] == "bookworm" and bom["metadata"]["component"]["description"] == "VyOS 2026.12.04 (rolling)"
    # A derivative's rebuild of Debian's version (its ~deb12u2 suffix).
    assert found(bom, "libssl3")["purl"] == "pkg:deb/debian/libssl3@3.0.22-1~deb12u2?arch=arm64&distro=bookworm"
    assert found(bom, "ask-flowtable")["purl"].startswith("pkg:deb/mono/")
    assert report["modules"] == (VYOS_RELEASE, [f"/lib/modules/{VYOS_RELEASE}/kernel/net/sched/sch_cake.ko"])
    assert report["kernels"] == {"6.18.66": ("linux-image-6.18.66-1-vyos", [])}
    assert kernel_vex.kernel_component(bom, "6.18")["name"] == "linux-image-6.18.66-1-vyos"


@needs_iso
@pytest.mark.skipif(not any(map(sbom.tool, sbom.SEVEN_ZIP)), reason="7z is not installed")
def test_without_unsquashfs_7z_reads_the_squashfs(tmp_path, monkeypatch):
    hide(monkeypatch, "unsquashfs")
    # Debian's /etc/os-release, a link 7z will not extract.
    with sbom.opened(live_iso(tmp_path, own_release=False)) as system:
        bom, report = sbom.build(system, "vyos-gateway", "2026.12.04")
    assert report["distro"] == "bookworm" and len(packages(bom)) == 5
    assert report["modules"] == (VYOS_RELEASE, [f"/lib/modules/{VYOS_RELEASE}/kernel/net/sched/sch_cake.ko"])
    assert properties(found(bom, "bash"))["ask:deb:source"] == "bash"


@needs_iso
def test_without_a_squashfs_reader_the_package_list_is_read_and_said_to_be(tmp_path, monkeypatch):
    hide(monkeypatch, "unsquashfs", *sbom.SEVEN_ZIP)
    with sbom.opened(live_iso(tmp_path)) as system:
        assert system.where.endswith("live/filesystem.packages")
        assert "names no source, maintainer or architecture" in system.notes[0]
        with pytest.raises(SystemExit, match="--distro"):
            sbom.build(system, "vyos-gateway", "2026.12.04")
        bom, report = sbom.build(system, "vyos-gateway", "2026.12.04", distro="bookworm")
    assert found(bom, "libssl3")["purl"] == "pkg:deb/debian/libssl3@3.0.22-1~deb12u2?arch=arm64&distro=bookworm"
    assert found(bom, "bash")["purl"] == "pkg:deb/debian/bash@5.2.15-2+b13?distro=bookworm"
    assert "ask:deb:source" not in properties(found(bom, "bash"))
    assert report["kernels"] == {"6.18.66": ("linux-image-6.18.66-1-vyos", [])}
    hide(monkeypatch, "unsquashfs", *sbom.SEVEN_ZIP)
    with pytest.raises(SystemExit, match="neither of which is installed"):
        build(live_iso(tmp_path / "bare", listing=None))


@needs_iso
@pytest.mark.skipif(not sbom.tool("unsquashfs"), reason="unsquashfs (squashfs-tools) is not installed")
def test_a_package_list_that_disagrees_with_the_status_is_reported(tmp_path):
    with sbom.opened(live_iso(tmp_path, listing=LISTING + "acpid\t1:2.0.33-2+b1\n")) as system:
        assert system.notes == ["live/filesystem.packages lists but the dpkg status lacks: acpid 1:2.0.33-2+b1"]


def test_a_gpt_claiming_more_entries_than_a_table_holds_is_refused(tmp_path):
    image = bytearray(4 * 512)
    image[510:512] = b"\x55\xaa"
    image[512:520] = b"EFI PART"
    image[512 + 72:512 + 80] = (2).to_bytes(8, "little")
    image[512 + 80:512 + 84] = (1 << 24).to_bytes(4, "little")  # 16 million entries
    image[512 + 84:512 + 88] = (128).to_bytes(4, "little")
    path = tmp_path / "huge-gpt.img"
    path.write_bytes(image)
    with pytest.raises(SystemExit, match="a GPT of 16777216 entries"):
        build(path)


def test_an_iso_directory_larger_than_this_reads_is_refused(tmp_path):
    image = bytearray(18 * sbom.SECTOR)
    descriptor = 16 * sbom.SECTOR
    image[descriptor:descriptor + 6] = b"\x01CD001"
    image[descriptor + 158:descriptor + 162] = (17).to_bytes(4, "little")
    image[descriptor + 166:descriptor + 170] = (1 << 30).to_bytes(4, "little")  # a 1 GiB root directory
    image[17 * sbom.SECTOR:17 * sbom.SECTOR + 34] = bytes([34]) + bytes(32) + b"\x00"
    path = tmp_path / "huge-directory.iso"
    path.write_bytes(image)
    with pytest.raises(SystemExit, match="a directory of 1073741824 bytes"):
        build(path)


def test_a_malformed_iso_is_refused(tmp_path):
    image = bytearray(18 * sbom.SECTOR)
    descriptor = 16 * sbom.SECTOR
    image[descriptor:descriptor + 6] = b"\x01CD001"
    image[descriptor + 158:descriptor + 162] = (17).to_bytes(4, "little")       # the root's extent
    image[descriptor + 166:descriptor + 170] = sbom.SECTOR.to_bytes(4, "little")
    image[17 * sbom.SECTOR] = 5                                                 # a record shorter than any
    path = tmp_path / "broken.iso"
    path.write_bytes(image)
    with pytest.raises(SystemExit, match="malformed"):
        build(path)


@needs_iso
@pytest.mark.parametrize("hidden", [(), ("unsquashfs",)])
def test_an_isos_status_linking_to_this_host_is_not_read(tmp_path, monkeypatch, hidden):
    # A crafted squashfs whose dpkg status is an absolute link: unsquashfs
    # (or 7z) keeps the link, and this host's status must not be read.
    if hidden and not any(map(sbom.tool, sbom.SEVEN_ZIP)):
        pytest.skip("7z is not installed")
    host = tmp_path / "host"
    host.mkdir()
    (host / "status").write_text(STANZA.format(name="host-only", version="1"))
    iso = live_iso(tmp_path, status_link=host / "status")
    hide(monkeypatch, *hidden)
    with pytest.raises(SystemExit, match="no /var/lib/dpkg/status"):
        build(iso)


@needs_iso
def test_an_iso_that_is_no_live_image_is_refused(tmp_path):
    with pytest.raises(SystemExit, match="no live-build image"):
        build(live_iso(tmp_path, listing=None, squashfs=False))
