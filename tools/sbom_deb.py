"""Write a Debian-family system's CycloneDX SBOM from its dpkg database.

A tracker matches a Debian package by its purl against the advisories of
the distribution its namespace names, and only Debian's and Ubuntu's are
held (Dependency-Track's OsDistribution): it compares purl type, namespace
and name, then the distro qualifier, then the purl's version. This writes:

  a package   per package dpkg has unpacked (any Status but not-installed
              and config-files): pkg:deb/<namespace>/<name>@<version>?arch=
              <arch>&distro=<codename>, its source as ask:deb:source and
              ask:deb:source-version (where the source's version is
              another), its maintainer as publisher, and a bom-ref,
              name@version, or name:arch@version where it is installed for
              several architectures
  a source    per source package of debian's or ubuntu's namespace that no
              installed binary of the source's own name stands for:
              pkg:deb/<namespace>/<source>@<source version>?arch=source&
              distro=<codename>, as OSV's Debian advisories name what they
              affect (pkg:deb/debian/glibc?arch=source&distro=trixie, its
              ranges in source versions); a tracker matching libc6 by name
              finds none of glibc's. Bom-ref <source>:source@<version>,
              ask:deb:binaries naming its binaries; each binary's
              ask:deb:source-ref names what stands for its source, so every
              source matches once. The kernel's (Debian's linux) are left to
              the kernel image's CPE.

The namespace is the package's origin, the first of these that holds:

  own        the gateway's own packages: those OWN_PACKAGES globs name (--own
             adds more), ASK's, the board's support packages and its kernel
             as Armbian and the VyOS build name them; and other
             distributions' packages rebuilt with a +mono<n> version suffix.
             Namespace mono: no advisory database holds it
  rebuild    a derivative's +vyos<n>/+mono<n> (or ~vyos...) rebuild of a
             version of the image's own Debian suite: an update marker of
             that release in the version it rebuilds (~deb12u2, ~bpo12 on
             bookworm, the os-release's VERSION_ID), or the suite's apt
             lists holding that version: debian, its purl at the version it
             rebuilds, ask:deb:rebuild naming the suffix. The suite's
             advisories name that version; a rebuild that adds patches is
             affected by what affects it, so comparing that version claims
             no fix the rebuild lacks. A Debian maintainer address proves
             Debian's packaging, not the suite's version (VyOS's strongswan
             6.0.7-1+vyos0 on bookworm, which ships 5.9.8, would sort above
             every bookworm fix): such a rebuild stays its derivative's,
             tracked by its product's CPE or listed as untracked.
  apt list   the system's apt lists hold the package at its version and
             architecture: their Release file's Origin, as vyos, armbian or
             debian where it names one (Debian Backports, an Armbian
             configurator's), else lowercased
  vyos       vyos in its name, version, source or maintainer
  armbian    armbian in them, or an Armbian-* field, which Armbian's build
             framework writes into each package it builds
  ubuntu     ubuntu in its version (1.2-3ubuntu1), or an Original-Maintainer
             field, which Ubuntu adds to Debian packages it changes; a
             maintainer at ubuntu.com is no sign: Debian's own have some
  debian     a maintainer address under debian.org or debian.net, or a
             version suffix only Debian's archive gives: a stable or security
             update (+deb12u3), a binary-only rebuild (+b2), a backport
             (~bpo12+1)
  product    nothing positive, but a known upstream product (PRODUCTS): its
             upstream's or a derivative's build at a version Debian never
             shipped, no namespace, tracked by its CPE
  default    debian: what is left of a Debian-family system is mostly
             Debian's, but nothing positive says so; counted and named in the
             report

Each component's ask:deb:origin property says which held.

A package outside debian's and ubuntu's namespaces is tracked only by a
CPE: a known upstream product (PRODUCTS, by source package, the NVD's CPE
dictionary's vendor and product) gets the NVD's CPE at its upstream
version, on the one component closest to the product's name, as
sbom_openwrt.py keeps each product's. Every other one no tracker covers:
the report names them, and so does the SBOM, ask:deb:tracked on each and
ask:deb:untracked on metadata.component.

The kernel's CPE, cpe:2.3:o:linux:linux_kernel:<version>, goes on its image
package: no distribution's advisories cover a board's own kernel, so only a
CPE finds its CVEs, and tools/kernel_vex.py states them against that
component. A kernel image package is a linux-image-* package with an
Armbian-Kernel-Version field (its own version is the distribution's), or
one whose name starts with a version (linux-image-6.12.38+deb13-arm64,
linux-image-6.18.66-1-vyos), the kernel's version then the package
version's upstream part; debug images aside. One package per kernel version
keeps the CPE, as sbom_openwrt.py keeps the kernel's on one component;
headers, device trees and linux-libc-dev never carry it. The modules under
the lib/modules/<release> it installs into (ask:deb:modules) are listed in
<output>.modules.txt, the MODULES kernel_vex.py takes; a kernel package
whose directory the image lacks is reported.

INPUT is told by its content:

  dpkg status  /var/lib/dpkg/status; in a root's layout (<root>/var/lib/dpkg/
               status), with that root's apt lists, os-release and modules
  root         a system's root directory
  disk image   a raw image (.img), or one xz or gzip compresses, decompressed
               to a sparse temporary file in TMPDIR: the partition holding
               /var/lib/dpkg/status, found from the MBR or GPT (or a bare
               filesystem image), read with e2fsprogs' debugfs at the
               partition's offset, read-only and in catastrophic mode (no
               bitmaps): no root, no mount. Ext2/3/4 only.
  ISO          a live-build image (VyOS): its live/filesystem.squashfs's dpkg
               status, apt lists and os-release, read with unsquashfs at the
               squashfs's offset in the ISO, else with 7z from a temporary
               copy in TMPDIR, its modules listed. live/filesystem.packages,
               dpkg-query's names and versions, is read in their stead only
               when neither tool is installed: it names no source, maintainer
               or architecture, so namespaces then come from names and
               versions alone. Where the ISO holds both, packages one lists
               and the other lacks are reported.

A path in an image is resolved as the image resolves it: an extraction
keeps the image's links, and an absolute one resolved by this host would
read the host's own status as the image's. Reads an image's own tables
make (a GPT's entries, an ISO directory, an ISO file read whole) are
bounded.

The purls' distro is --distro, else the archive suite os-release names: the
VERSION_CODENAME of the os-release whose ID is debian or ubuntu, or a
DEBIAN_CODENAME, the codename OSV's advisories carry. A derivative's own
os-release (VyOS's /etc/os-release, ID vyos, VERSION_CODENAME rolling)
names no suite; its PRETTY_NAME describes the image where it has one.
"""

import argparse
import collections
import contextlib
import dataclasses
import fnmatch
import gzip
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import uuid
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kernel_vex  # noqa: E402
import sbom_openwrt  # noqa: E402

# The namespace of the gateway's own packages, and the packages it ships on
# every distribution: ASK's (ask-flowtable, ask-modules, gateway-dk-ask,
# gateway-dk-wifi), the board support packages, and the board's kernel and
# U-Boot as Armbian's build framework and the VyOS build name them.
OWN = "mono"
OWN_PACKAGES = ("ask-*", "gateway-dk-*", "mono-gateway-*", "armbian-bsp-*-gateway-dk*", "linux-*-ls1046a-ask",
                "linux-u-boot-gateway-dk*", "linux-image-*-vyos", "linux-headers-*-vyos")
OWN_REBUILD = re.compile(r"\+mono\d+$")
# A derivative's rebuild of a packaged version: the version it rebuilds (a
# Debian revision in it), then the derivative's suffix.
REBUILD = re.compile(r"^(?P<base>.+-[^-]+?)(?P<suffix>[+~](?:vyos|mono)[0-9A-Za-z.]*)$")
# The version suffixes only Debian's archive gives: a stable or security
# update (+deb12u3), a binary-only rebuild (+b2), a backport (~bpo12+1).
DEBIAN_BUILD = re.compile(r"[+~]deb\d+u\d+|\+b\d+$|~bpo\d+\+\d+$")
# Debian's releases by codename, for a suite --distro names without an
# os-release giving its VERSION_ID.
DEBIAN_RELEASES = {"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
                   "duke": "15"}
# The namespaces whose advisories a tracker holds (Dependency-Track's
# OsDistribution: Debian's and Ubuntu's), and the os-release IDs whose
# VERSION_CODENAME names their suite.
ARCHIVES = ("debian", "ubuntu")
# Debian's kernel sources: their advisories are the kernel's, which its
# image package's CPE states; linux-libc-dev's headers would count them
# again at the headers' version.
KERNEL_SOURCE = re.compile(r"^linux(?:-signed-.+)?$")
# Upstream products a derivative builds outside Debian's archive, by source
# package: the CPE vendor and product the NVD's dictionary names them by.
# A package outside an archive's namespace is tracked by such a CPE alone.
PRODUCTS = {
    "accel-ppp": ("accel-ppp", "accel-ppp"), "accel-ppp-ng": ("accel-ppp", "accel-ppp"),
    "blackbox-exporter": ("prometheus", "blackbox_exporter"),
    "frr": ("frrouting", "frrouting"),
    "igmpproxy": ("pali", "igmpproxy"),
    "isc-dhcp": ("isc", "dhcp"), "isc-kea": ("isc", "kea"),
    "jool": ("jool", "jool"),
    "openssl": ("openssl", "openssl"),
    "openvpn": ("openvpn", "openvpn"),
    "pdns-recursor": ("powerdns", "recursor"),
    "podman": ("podman_project", "podman"),
    "radvd": ("radvd.litech", "radvd"),
    "strongswan": ("strongswan", "strongswan"),
}
MODULE = re.compile(r"\.ko(?:\.(?:xz|gz|zst))?$")
# Distributions an apt Origin may name, the more specific first.
DISTRIBUTIONS = ("vyos", "armbian", "debian")
NOT_UNPACKED = ("not-installed", "config-files")
STATUS = "var/lib/dpkg/status"
LISTS = "var/lib/apt/lists"
OS_RELEASE = ("etc/os-release", "usr/lib/os-release")
SQUASHFS = "live/filesystem.squashfs"
PACKAGES_LIST = "live/filesystem.packages"
SEVEN_ZIP = ("7z", "7zz")
XZ, GZIP = b"\xfd7zXZ\x00", b"\x1f\x8b"
SECTOR, DISK_SECTOR = 2048, 512
# An ISO 9660 directory record's least length: 33 bytes and a 1-byte name.
RECORD = 34
EXTENDED = {0x05, 0x0F, 0x85}
# Bounds on what an image's own tables make this read: a GPT's entry array,
# an ISO directory, and an ISO file read whole (filesystem.packages).
GPT_TABLE_MAX, ISO_DIRECTORY_MAX, ISO_FILE_MAX = 1 << 20, 16 << 20, 64 << 20
LIB_MODULES = ("lib/modules", "usr/lib/modules")


@dataclasses.dataclass
class System:
    """What was read of a system: its dpkg status, or live-build's package
    list in its stead, its os-release files (/etc's, then /usr/lib's), its
    apt lists ({file name: text}), and where they came from."""
    where: str
    status: str = None
    listing: str = None
    os_releases: list = dataclasses.field(default_factory=list)
    lists: dict = dataclasses.field(default_factory=dict)
    # {kernel release: its module files, relative to lib/modules/<release>}
    modules: dict = dataclasses.field(default_factory=dict)
    notes: list = dataclasses.field(default_factory=list)


def tool(name):
    """A host tool's path, the sbin directories searched too: e2fsprogs
    installs debugfs there, outside a user's PATH."""
    path = os.pathsep.join(part for part in (os.environ.get("PATH", os.defpath), "/usr/sbin", "/sbin") if part)
    return shutil.which(name, path=path)


def text(path):
    return Path(path).read_bytes().decode("utf-8", "replace")


# Control files --------------------------------------------------------------

def stanzas(content):
    """A control file's stanzas: each field's first line, by field name."""
    for block in re.split(r"\n[ \t]*\n", content):
        fields = {}
        for line in block.splitlines():
            if line and line[0] not in " \t":
                key, sep, value = line.partition(":")
                if sep:
                    fields[key.strip()] = value.strip()
        if fields:
            yield fields


def unpacked(records):
    """The packages dpkg has unpacked, and how many it has not."""
    kept, dropped = [], 0
    for record in records:
        state = (record.get("Status") or "install ok installed").split()[-1]
        if state in NOT_UNPACKED or not record.get("Package") or not record.get("Version"):
            dropped += 1
        else:
            kept.append(record)
    return kept, dropped


def listed_packages(content):
    """live-build's filesystem.packages, `name[:arch] version` lines, as
    records."""
    records = []
    for number, line in enumerate(content.splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            raise SystemExit(f"{PACKAGES_LIST} line {number}: {line!r} is not 'name version'")
        name, _, arch = parts[0].partition(":")
        records.append({"Package": name, "Version": parts[1], **({"Architecture": arch} if arch else {})})
    return records


def os_field(content, name):
    match = re.search(r"^" + name + r"""=["']?(.*?)["']?\s*$""", content or "", re.M)
    return match.group(1) if match and match.group(1) else None


def codename(os_releases):
    """The archive's suite the purls name: the codename of the first
    os-release whose ID is Debian's or Ubuntu's, or that names a
    DEBIAN_CODENAME or UBUNTU_CODENAME. A derivative's own (VyOS's
    /etc/os-release says rolling) names no suite."""
    for content in os_releases:
        named = os_field(content, "DEBIAN_CODENAME") or os_field(content, "UBUNTU_CODENAME")
        if named:
            return named
        if os_field(content, "ID") in ARCHIVES and os_field(content, "VERSION_CODENAME"):
            return os_field(content, "VERSION_CODENAME")
    return None


def debian_release(os_releases, distro):
    """The Debian release of the image's suite (12 for bookworm): the
    VERSION_ID of Debian's os-release, else the release `distro` names."""
    for content in os_releases:
        version = os_field(content, "VERSION_ID")
        if os_field(content, "ID") == "debian" and version:
            return version.split(".")[0]
    return DEBIAN_RELEASES.get(distro)


def pretty_name(os_releases):
    """The system's name: the first os-release's, /etc's before
    /usr/lib's, so a derivative's own."""
    return next(filter(None, (os_field(content, "PRETTY_NAME") for content in os_releases)), None)


# Apt lists ------------------------------------------------------------------

def read_lists(directory):
    """The Packages and Release files of an apt lists directory, gzip and xz
    ones decompressed, by name; names of those not read. A list that is a
    link is not read: it would resolve against this host."""
    found, unread = {}, []
    if directory is None or not Path(directory).is_dir():
        return found, unread
    directory = Path(directory)
    for path in sorted(directory.iterdir()):
        if path.is_symlink() or not path.is_file():
            continue
        name = path.name
        if name.endswith("Release"):
            found[name] = text(path)
        elif "_Packages" in name:
            stem, _, suffix = name.partition("_Packages")
            raw = path.read_bytes()
            try:
                if suffix == ".gz":
                    raw = gzip.decompress(raw)
                elif suffix == ".xz":
                    raw = lzma.decompress(raw)
                elif suffix:
                    unread.append(name)
                    continue
            except (OSError, EOFError, lzma.LZMAError, zlib.error) as error:
                raise SystemExit(f"{path}: {error}")
            found[stem + "_Packages"] = raw.decode("utf-8", "replace")
    return found, unread


def distribution(origin):
    """The namespace an apt Release's Origin names."""
    low = origin.lower()
    for name in DISTRIBUTIONS:
        if name in low:
            return name
    return re.sub(r"[^a-z0-9]+", "-", low).strip("-") or "unknown"


def apt_index(lists):
    """Each (package, version, architecture) the apt lists hold, with the
    Origins of the Release files above them; the Packages files no Release
    file names an Origin for. A Packages file belongs to the Release file
    whose name, less InRelease or Release, is its name's longest prefix."""
    releases = {}
    for name, content in lists.items():
        for suffix in ("_InRelease", "_Release"):
            if name.endswith(suffix):
                match = re.search(r"^Origin:[ \t]*(.+?)[ \t]*$", content, re.M)
                releases[name[:len(name) - len(suffix) + 1]] = match.group(1) if match else None
    index, orphans = {}, []
    for name, content in sorted(lists.items()):
        if not name.endswith("_Packages"):
            continue
        prefix = max((prefix for prefix in releases if name.startswith(prefix)), key=len, default=None)
        origin = releases.get(prefix)
        if not origin:
            orphans.append(name)
            continue
        for fields in stanzas(content):
            key = (fields.get("Package"), fields.get("Version"), fields.get("Architecture"))
            index.setdefault(key, set()).add(origin)
    return index, orphans


# Origins --------------------------------------------------------------------

def debian_maintainer(record):
    return bool(re.search(r"@(?:[\w-]+\.)*debian\.(?:org|net)>", record.get("Maintainer", ""), re.I))


def by_fields(record):
    """A package's namespace from its own fields."""
    words = " ".join(record.get(key, "") for key in ("Package", "Version", "Source", "Maintainer")).lower()
    if "vyos" in words:
        return "vyos", "vyos in its fields"
    if "armbian" in words or any(key.startswith("Armbian-") for key in record):
        return "armbian", "armbian in its fields"
    # Ubuntu marks its own versions (1.2-3ubuntu1) and the Debian packages it
    # changes (Original-Maintainer); a maintainer at ubuntu.com is no sign,
    # as Debian's own packages have some.
    if "ubuntu" in record.get("Version", "").lower() or "Original-Maintainer" in record:
        return "ubuntu", "Ubuntu's version or Original-Maintainer"
    if debian_maintainer(record):
        return "debian", "Debian maintainer address"
    if DEBIAN_BUILD.search(record.get("Version", "")):
        return "debian", "Debian version"
    return "debian", "no other origin"


def suite_rebuild(record, index, release):
    """Whether a derivative's rebuild rebuilds a version of the image's own
    Debian suite: an update marker of that release in the version it
    rebuilds (3.0.22-1~deb12u2 on bookworm, 12), or the suite's apt lists
    holding that version. A Debian maintainer proves Debian's packaging,
    not the suite's version: VyOS's strongswan 6.0.7-1+vyos0 on bookworm,
    which has 5.9.8, would read fixed by every bookworm fix, which ends
    below 6.0.7-1, and a 6.0-only bug has no bookworm entry at all."""
    rebuilt = REBUILD.match(record["Version"])
    if not rebuilt:
        return False
    base = rebuilt.group("base")
    marker = re.search(r"[+~]deb(\d+)u\d+|~bpo(\d+)", base)
    if marker and release and (marker.group(1) or marker.group(2)) == release:
        return True
    origins = index.get((record["Package"], base, record.get("Architecture")), ())
    return any(distribution(origin) == "debian" for origin in origins)


def origin(record, index, own, release):
    """A package's namespace, and what decided it: its kind, then any
    detail in parentheses. `release` is the Debian release of the image's
    suite (12 for bookworm)."""
    name, version = record["Package"], record["Version"]
    if any(fnmatch.fnmatchcase(name, glob) for glob in own):
        return OWN, "own package"
    if suite_rebuild(record, index, release):
        return "debian", f"rebuild of a Debian package ({REBUILD.match(version).group('suffix')})"
    if OWN_REBUILD.search(version):
        return OWN, "own rebuild (+mono version)"
    origins = index.get((name, version, record.get("Architecture")), set())
    names = {distribution(found) for found in origins}
    if len(names) == 1:
        return names.pop(), f"apt list (Origin {', '.join(sorted(origins))})"
    fields = by_fields(record)
    if names:
        chosen = fields[0] if fields[0] in names else sorted(names)[0]
        return chosen, f"apt lists of several origins ({', '.join(sorted(origins))}; {chosen} by {fields[1]})"
    if fields[1] == "no other origin" and source(record)[0] in PRODUCTS and not debian_revision(version):
        # A known product nothing places in Debian's archive, at a version
        # Debian never gives (FRR's own 10.7.1-0), is its upstream's or a
        # derivative's build: Debian's advisories would be compared with a
        # version Debian never shipped.
        return None, "upstream product, origin unknown"
    return fields


def debian_revision(version):
    """Whether a version carries a revision Debian's archive gives: any
    but none (a native package, which none of PRODUCTS is in Debian) and
    0, which upstreams' own packaging uses and Debian never does."""
    revision = version.rsplit("-", 1)[1] if "-" in version else None
    return revision is not None and revision != "0"


def kind(basis):
    return basis.split(" (", 1)[0]


# Components -----------------------------------------------------------------

def quote(value):
    return urllib.parse.quote(value, safe="+:~")


def purl(namespace, name, version, arch, distro):
    """A Debian purl; no namespace where the origin is not known."""
    qualifiers = ([f"arch={quote(arch)}"] if arch else []) + [f"distro={quote(distro)}"]
    where = f"{namespace}/" if namespace else ""
    return f"pkg:deb/{where}{quote(name)}@{quote(version)}?" + "&".join(qualifiers)


def compared(version, basis):
    """The version a package's purl carries: for a rebuild of a Debian
    package, the version it rebuilds, which Debian's advisories name."""
    rebuilt = REBUILD.match(version)
    return rebuilt.group("base") if rebuilt and kind(basis) == "rebuild of a Debian package" else version


def source(record):
    """A package's source package and its version, None where the binary's
    (dpkg's Source: name (version))."""
    match = re.fullmatch(r"(\S+)(?:\s+\((\S+)\))?", record.get("Source") or record["Package"])
    return (match.group(1), match.group(2)) if match else (record["Package"], None)


def upstream(version):
    """A Debian version's upstream part: no epoch, no revision."""
    version = version.split(":", 1)[-1]
    return version.rsplit("-", 1)[0] if "-" in version else version


def kernel_release(record):
    """The kernel version a kernel image package carries, else None."""
    name = record["Package"]
    if not name.startswith("linux-image-") or name.endswith("-dbg"):
        return None
    version = record.get("Armbian-Kernel-Version")
    if not version:
        if not re.match(r"linux-image-\d", name):
            return None
        version = upstream(record["Version"])
    match = re.match(r"\d+\.\d+(?:\.\d+)?", version)
    return match.group(0) if match else None


def kernel_directory(record):
    """The /lib/modules/<release> a kernel image package installs into:
    Armbian names it, Debian's and a kernel tree's bindeb-pkg put it in
    the package's name."""
    return record.get("Armbian-Kernel-Version-Family") or record["Package"].removeprefix("linux-image-")


def setting(item, name, value):
    item.setdefault("properties", []).append({"name": name, "value": value})


def get(item, name):
    return next((entry["value"] for entry in item.get("properties", []) if entry["name"] == name), None)


def component(record, namespace, basis, distro, sourced):
    """A package's component, without its bom-ref."""
    section = record.get("Section", "")
    version = record["Version"]
    item = {"type": "library" if section.split("/")[-1] in ("libs", "oldlibs", "libdevel") else "application",
            "name": record["Package"], "version": version,
            "purl": purl(namespace, record["Package"], compared(version, basis), record.get("Architecture"), distro)}
    if record.get("Maintainer"):
        item["publisher"] = record["Maintainer"]
    if sourced:
        name, source_version = source(record)
        setting(item, "ask:deb:source", name)
        if source_version and source_version != version:
            setting(item, "ask:deb:source-version", source_version)
    if compared(version, basis) != version:
        setting(item, "ask:deb:rebuild", REBUILD.match(version).group("suffix"))
    setting(item, "ask:deb:origin", basis)
    return item


def sources(pairs, distro):
    """A component per source package of an archive's namespace that no
    installed binary of its own name stands for: Debian's and Ubuntu's
    advisories name the source package (pkg:deb/debian/glibc?arch=source),
    and a tracker matches purls by name, so libc6 alone matches none. Each
    binary's ask:deb:source-ref names what stands for its source, each
    source component's ask:deb:binaries its binaries; a source a binary of
    its own name stands for has no component, so every source matches once.
    The kernel's sources are left to its image package's CPE."""
    groups = {}
    for record, item in pairs:
        namespace = parsed_namespace(item["purl"])
        if namespace not in ARCHIVES or "ask:deb:source" not in {entry["name"] for entry in item["properties"]}:
            continue
        name, version = source(record)
        version = version or record["Version"]
        rebuilt = REBUILD.match(version)
        if rebuilt and get(item, "ask:deb:rebuild"):
            version = rebuilt.group("base")
        if not KERNEL_SOURCE.match(name):
            groups.setdefault((namespace, name, version), []).append(item)
    found = []
    for (namespace, name, version), items in sorted(groups.items()):
        own = next((item for item in items if item["name"] == name), None)
        if own is None:
            own = {"type": "library", "name": name, "version": version, "bom-ref": f"{name}:source@{version}",
                   "purl": purl(namespace, name, version, "source", distro)}
            setting(own, "ask:deb:binaries", " ".join(item["bom-ref"] for item in items))
            found.append(own)
        for item in items:
            setting(item, "ask:deb:source-ref", own["bom-ref"])
    return found


def parsed_namespace(value):
    path = value.removeprefix("pkg:deb/").split("@", 1)[0].split("/")
    return path[0] if len(path) > 1 else None


def products(pairs):
    """An upstream product's CPE on a package outside the archives'
    namespaces, which no distribution's advisories cover: the NVD's CPE at
    the package's upstream version, kept on the one component whose name is
    closest to the product (as sbom_openwrt.py keeps each product's)."""
    holders = []
    for record, item in pairs:
        named = PRODUCTS.get(source(record)[0]) or PRODUCTS.get(record["Package"])
        if not named or item.get("cpe") or parsed_namespace(item["purl"]) in ARCHIVES:
            continue
        number = re.match(r"\d+(?:\.\d+)*", upstream(record["Version"]))
        if number:
            item["cpe"] = f"cpe:2.3:a:{named[0]}:{named[1]}:{number.group(0)}:*:*:*:*:*:*:*"
            holders.append(item)
    sbom_openwrt.dedup(holders)


def untracked(pairs):
    """The packages no tracker covers: outside the archives' namespaces,
    without a CPE, and no package of their source carrying one."""
    covered = {(parsed_namespace(item["purl"]), source(record)[0]) for record, item in pairs if item.get("cpe")}
    found = []
    for record, item in pairs:
        namespace = parsed_namespace(item["purl"])
        if namespace in ARCHIVES or item.get("cpe") or (namespace, source(record)[0]) in covered:
            continue
        setting(item, "ask:deb:tracked", "no: no debian or ubuntu purl and no CPE")
        found.append(item["name"])
    return sorted(found)


def modules_for(pairs, system):
    """The module list of the kernel the image boots: the lib/modules
    directory its image package installs into, the only one there where it
    lacks that; and notes on what does not agree."""
    images = [(record, item) for record, item in pairs if item.get("cpe", "").startswith("cpe:2.3:o:linux:")]
    notes = []
    for record, item in images:
        directory = kernel_directory(record)
        if directory in system.modules:
            setting(item, "ask:deb:modules", directory)
        else:
            notes.append(f"{item['name']} is kernel {directory}, which /lib/modules lacks")
    chosen = [get(item, "ask:deb:modules") for _, item in images if get(item, "ask:deb:modules")]
    if not chosen and len(system.modules) == 1 and len(images) == 1:
        chosen = list(system.modules)
        setting(images[0][1], "ask:deb:modules", chosen[0])
    if len(chosen) != 1:
        if system.modules or images:
            notes.append(f"no one kernel's modules to list: /lib/modules holds {', '.join(sorted(system.modules)) or 'none'}")
        return None, notes
    release = chosen[0]
    return (release, [f"/lib/modules/{release}/{name}" for name in sorted(system.modules[release])]), notes


def kernels(pairs):
    """The kernel's CPE on one image package per kernel version; returns
    {version: (package keeping it, packages that do not)}."""
    groups = {}
    for record, item in pairs:
        version = kernel_release(record)
        if version:
            groups.setdefault(version, []).append(item)
    chosen = {}
    for version, items in sorted(groups.items()):
        owner = min(items, key=lambda item: (len(item["name"]), item["name"]))
        owner["cpe"] = kernel_vex.kernel_cpe(version)
        owner["type"] = "operating-system"
        chosen[version] = (owner["name"], sorted(item["name"] for item in items if item is not owner))
    return chosen


def identify(pairs):
    """A bom-ref on every component: name@version, name:arch@version where
    the name and version are installed for several architectures."""
    counts = collections.Counter((item["name"], item["version"]) for _, item in pairs)
    refs = set()
    for record, item in pairs:
        ref = (f"{item['name']}@{item['version']}" if counts[(item["name"], item["version"])] == 1
               else f"{item['name']}:{record.get('Architecture', '')}@{item['version']}")
        if ref in refs:
            raise SystemExit(f"two packages are {ref}: a bom-ref would not name one")
        refs.add(ref)
        item["bom-ref"] = ref


def build(system, name, version, distro=None, own=()):
    """The system's SBOM, and a report of how its namespaces were decided."""
    distro = distro or codename(system.os_releases)
    if not distro:
        raise SystemExit(f"{system.where}: no os-release names the Debian or Ubuntu suite (an ID of debian or "
                         "ubuntu with a VERSION_CODENAME, or a DEBIAN_CODENAME); pass --distro")
    sourced = system.status is not None
    if sourced:
        records, dropped = unpacked(stanzas(system.status))
    else:
        records, dropped = listed_packages(system.listing or ""), 0
    if not records:
        raise SystemExit(f"{system.where}: no installed packages")
    index, orphans = apt_index(system.lists)
    globs = tuple(OWN_PACKAGES) + tuple(own)
    release = debian_release(system.os_releases, distro)
    pairs, bases = [], collections.Counter()
    for record in records:
        namespace, basis = origin(record, index, globs, release)
        bases[(namespace, kind(basis))] += 1
        pairs.append((record, component(record, namespace, basis, distro, sourced)))
    chosen = kernels(pairs)
    identify(pairs)
    source_items = sources(pairs, distro)
    refs = {item["bom-ref"] for _, item in pairs}
    if clash := sorted(refs & {item["bom-ref"] for item in source_items}):
        raise SystemExit(f"a source package and a package are both {clash[0]}: a bom-ref would not name one")
    products(pairs)
    missed = untracked(pairs)
    listed_modules, notes = modules_for(pairs, system)
    subject = {"type": "operating-system", "name": name, "version": version, "bom-ref": f"{name}@{version}"}
    if pretty_name(system.os_releases):
        subject["description"] = pretty_name(system.os_releases)
    setting(subject, "ask:deb:distro", distro)
    if missed:
        setting(subject, "ask:deb:untracked", " ".join(missed))
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.4", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": kernel_vex.stamp(), "tools": [{"vendor": "ASK", "name": "sbom_deb.py"}],
                        "component": subject},
           "components": [item for _, item in pairs] + source_items}
    defaulted = sorted(item["name"] for record, item in pairs if get(item, "ask:deb:origin") == "no other origin")
    return bom, {"distro": distro, "bases": bases, "kernels": chosen, "dropped": dropped, "orphans": orphans,
                 "defaulted": defaulted, "lists": sum(1 for name in system.lists if name.endswith("_Packages")),
                 "packages": len(pairs), "sources": len(source_items), "untracked": missed,
                 "modules": listed_modules, "notes": notes}


# Inputs ---------------------------------------------------------------------

def within(root, relative):
    """root/relative resolved as the image resolves it: each link on the
    way followed inside the root, an absolute one from the root, `..`
    stopping at it. An extraction keeps the image's links, and resolved by
    this host they would read its files as the image's. None for a loop."""
    root = Path(root)
    parts, resolved, hops = list(Path(relative).parts), [], 0
    while parts:
        part = parts.pop(0)
        if part in ("", ".", "/"):
            continue
        if part == "..":
            resolved = resolved[:-1]
            continue
        candidate = root.joinpath(*resolved, part)
        if candidate.is_symlink():
            hops += 1
            if hops > 40:
                return None
            target = os.readlink(candidate)
            if target.startswith("/"):
                resolved = []
            parts = [piece for piece in Path(target).parts if piece != "/"] + parts
            continue
        resolved.append(part)
    return root.joinpath(*resolved)


def os_releases_in(root):
    """A root's os-release files, /etc's before /usr/lib's, each read where
    the image resolves it (Debian's /etc/os-release links to /usr/lib's,
    read once)."""
    found, seen = [], set()
    for name in OS_RELEASE:
        path = within(root, name)
        if path is not None and path.is_file() and path not in seen:
            seen.add(path)
            content = text(path)
            if "=" in content:
                found.append(content)
    return found


def modules_in(root):
    """The module files under each lib/modules/<release> of a root (merged
    /usr links lib to usr/lib), relative to that directory."""
    found = {}
    for name in LIB_MODULES:
        base = within(root, name)
        if base is None or not base.is_dir():
            continue
        for release in sorted(base.iterdir()):
            if release.is_symlink() or not release.is_dir():
                continue
            files = found.setdefault(release.name, set())
            for directory, _, names in os.walk(release):
                files.update(str((Path(directory) / entry).relative_to(release)) for entry in names
                             if MODULE.search(entry))
    return {release: sorted(files) for release, files in found.items()}


def from_root(root, where=None, status=None):
    """The system a root directory holds (its status as given), every path
    resolved inside it."""
    root = Path(root)
    status = Path(status) if status else within(root, STATUS)
    if status is None or not status.is_file():
        raise SystemExit(f"{where or root}: no /{STATUS} in it, where the image's links lead")
    lists, unread = read_lists(within(root, LISTS))
    notes = [f"apt lists not read (compressed in a form not read): {', '.join(unread)}"] if unread else []
    return System(where=where or str(root), status=text(status), os_releases=os_releases_in(root), lists=lists,
                  modules=modules_in(root), notes=notes)


def from_status(path):
    """A dpkg status file; in a root's layout, that root's system."""
    path = Path(path)
    if path.resolve().parts[-4:] == tuple(STATUS.split("/")):
        return from_root(path.resolve().parents[3], where=str(path), status=path)
    return System(where=str(path), status=text(path))


def ext_magic(image, offset):
    with open(image, "rb") as disk:
        disk.seek(offset + 1080)
        return disk.read(2) == b"\x53\xef"


def le(data, start, size):
    return int.from_bytes(data[start:start + size], "little")


def partitions(image):
    """An image's partitions, (number, byte offset): its GPT's or MBR's
    primary ones, or the whole image, number 0, when it is a bare
    filesystem; and the extended partitions an MBR names, not read."""
    with open(image, "rb") as disk:
        head = disk.read(DISK_SECTOR * 2)
        if head[DISK_SECTOR:DISK_SECTOR + 8] == b"EFI PART":
            header = head[DISK_SECTOR:]
            first, count, size = le(header, 72, 8), le(header, 80, 4), le(header, 84, 4)
            if size < 128 or count * size > GPT_TABLE_MAX:
                raise SystemExit(f"{image}: a GPT of {count} entries of {size} bytes, not one this reads")
            disk.seek(first * DISK_SECTOR)
            table = disk.read(count * size)
            found = []
            for number in range(count):
                entry = table[number * size:(number + 1) * size]
                if len(entry) == size and any(entry[:16]):
                    found.append((number + 1, le(entry, 32, 8) * DISK_SECTOR))
            return found, []
    if head[510:512] == b"\x55\xaa" and not ext_magic(image, 0):
        entries = [(number + 1, head[446 + 16 * number:462 + 16 * number]) for number in range(4)]
        found = [(number, le(entry, 8, 4) * DISK_SECTOR) for number, entry in entries
                 if entry[4] and entry[4] not in EXTENDED]
        return found, [number for number, entry in entries if entry[4] in EXTENDED]
    return ([(0, 0)] if ext_magic(image, 0) else []), []


class Ext:
    """An ext2/3/4 filesystem in an image file, read with debugfs: read-only,
    in catastrophic mode (no bitmaps read), at the partition's offset."""

    def __init__(self, image, offset):
        self.program = tool("debugfs")
        if not self.program:
            raise SystemExit("reading a disk image needs debugfs (e2fsprogs), which is not installed")
        if "?" in str(image):
            raise SystemExit(f"{image}: debugfs reads what follows a '?' in a file name as its options; rename it")
        self.device = f"{image}?offset={offset}" if offset else str(image)

    def run(self, *argv):
        result = subprocess.run([self.program, "-c", *argv, self.device], capture_output=True, check=False)
        if result.returncode:
            raise SystemExit(f"debugfs {self.device}: exit {result.returncode}: "
                             f"{result.stderr.decode(errors='replace').strip()}")
        return result

    def is_file(self, path):
        return b"Type: regular" in self.run("-R", f'stat "/{path}"').stdout

    @staticmethod
    def entries(listing):
        """`ls -p` lines (/inode/mode/uid/gid/name/size/) as (name, is a
        directory, is a regular file), . and .. aside."""
        for line in listing.splitlines():
            fields = line.split("/")
            if len(fields) >= 7 and fields[5] not in (".", ".."):
                yield fields[5], fields[2].startswith("04"), fields[2].startswith("10")

    def files(self, path):
        """The regular files of a directory."""
        listing = self.run("-R", f'ls -p "/{path}"').stdout.decode(errors="replace")
        return [name for name, _, regular in self.entries(listing) if regular]

    def script(self, commands, scratch):
        """Several debugfs commands in one run; its output, each command's
        echoed as `debugfs: <command>` before what it prints."""
        with tempfile.NamedTemporaryFile("w", suffix=".debugfs", dir=scratch) as script:
            script.write("".join(f"{command}\n" for command in commands))
            script.flush()
            return self.run("-f", script.name).stdout.decode(errors="replace")

    def modules(self, scratch):
        """The module files under each lib/modules/<release>, a directory
        level per debugfs run (debugfs follows the image's own links)."""
        found, level = {}, []
        for base in LIB_MODULES:
            for release, directory, _ in self.entries(self.run("-R", f'ls -p "/{base}"').stdout.decode(errors="replace")):
                if directory and release not in found:
                    found[release] = set()
                    level.append((release, f"/{base}/{release}", ""))
        while level:
            output = self.script([f'ls -p "{path}"' for _, path, _ in level], scratch)
            listed = {}
            current = None
            for line in output.splitlines():
                if line.startswith("debugfs: ls -p "):
                    current = line[len("debugfs: ls -p "):].strip('"')
                    listed[current] = []
                elif current is not None:
                    listed[current].append(line)
            following = []
            for release, path, relative in level:
                for name, directory, regular in self.entries("\n".join(listed.get(path, []))):
                    if directory:
                        following.append((release, f"{path}/{name}", f"{relative}{name}/"))
                    elif regular and MODULE.search(name):
                        found[release].add(f"{relative}{name}")
            level = following
        return {release: sorted(files) for release, files in found.items()}

    def system(self, scratch, where):
        """The system the filesystem holds: its status, os-release and apt
        lists dumped into scratch, then read as a root, and its modules."""
        root = Path(scratch) / "root"
        wanted = [STATUS, *OS_RELEASE] + [f"{LISTS}/{name}" for name in self.files(LISTS)
                                          if name.endswith("Release") or "_Packages" in name]
        for path in wanted:
            (root / path).parent.mkdir(parents=True, exist_ok=True)
        self.script([f'dump "/{path}" "{root / path}"' for path in wanted], scratch)
        system = from_root(root, where=where)
        system.modules = self.modules(scratch)
        return system


def disk(image, partition, scratch, where):
    """The system on a disk image's partition holding the dpkg status."""
    found, extended = partitions(image)
    if partition is not None:
        chosen = [(number, offset) for number, offset in found if number == partition]
        if not chosen:
            raise SystemExit(f"{where}: no partition {partition} (partitions: "
                             f"{', '.join(str(number) for number, _ in found) or 'none'})")
        if not ext_magic(image, chosen[0][1]):
            raise SystemExit(f"{where}: partition {partition} is no ext2/3/4 filesystem, which debugfs reads")
    else:
        chosen = [(number, offset) for number, offset in found
                  if ext_magic(image, offset) and Ext(image, offset).is_file(STATUS)]
        if not chosen:
            kinds = ", ".join(f"{number} ({'ext' if ext_magic(image, offset) else 'not ext'})"
                              for number, offset in found)
            raise SystemExit(f"{where}: no ext2/3/4 partition holds /{STATUS} (partitions: {kinds or 'none'}"
                             + (f"; extended partitions {extended} are not read" if extended else "") + ")")
        if len(chosen) > 1:
            raise SystemExit(f"{where}: partitions {', '.join(str(number) for number, _ in chosen)} each hold "
                             f"/{STATUS}: pass --partition")
    number, offset = chosen[0]
    return Ext(image, offset).system(scratch, f"{where}, partition {number}" if number else where)


class Iso:
    """An ISO 9660 image's files, by their Rock Ridge names (live-build's
    xorriso writes them), else by their ISO 9660 names, lowercased, the ;1
    version dropped."""

    def __init__(self, path):
        self.path = Path(path)
        descriptor = self.read(16 * SECTOR, SECTOR)
        if descriptor[0] != 1 or descriptor[1:6] != b"CD001":
            raise SystemExit(f"{path}: no ISO 9660 primary volume descriptor")
        self.root = (le(descriptor, 156 + 2, 4), le(descriptor, 156 + 10, 4))
        self.skip = 0
        first = self.read(self.root[0] * SECTOR, 255)
        if len(first) < RECORD or first[0] < RECORD:
            raise SystemExit(f"{path}: the root directory's first record is malformed")
        system_use = self.record(first[:first[0]])[4]
        if system_use[:2] == b"SP" and system_use[4:6] == b"\xbe\xef":
            self.skip = system_use[6]

    def read(self, offset, size):
        with self.path.open("rb") as image:
            image.seek(offset)
            return image.read(size)

    @staticmethod
    def record(raw):
        """A directory record: extent, size, flags, ISO name, system use area."""
        length = raw[32]
        return (le(raw, 2, 4), le(raw, 10, 4), raw[25], raw[33:33 + length],
                raw[33 + length + (0 if length % 2 else 1):])

    def rock_ridge(self, area):
        """The Rock Ridge name (NM entries, continuation areas followed) in a
        system use area, else None."""
        name, found, hops = b"", False, 0
        area = area[self.skip:]
        while area is not None and hops < 16:
            index, following = 0, None
            while index + 4 <= len(area):
                signature, length = area[index:index + 2], area[index + 2]
                if length < 4:
                    break
                if signature == b"NM":
                    found, name = True, name + area[index + 5:index + length]
                elif signature == b"CE":
                    following = (le(area, index + 4, 4) * SECTOR + le(area, index + 12, 4), le(area, index + 20, 4))
                    if following[1] > SECTOR:
                        raise SystemExit(f"{self.path}: a Rock Ridge continuation area of {following[1]} bytes")
                elif signature == b"ST":
                    break
                index += length
            area = self.read(*following) if following else None
            hops += 1
        return name.decode("utf-8", "replace") if found else None

    def entries(self, extent, size):
        if size > ISO_DIRECTORY_MAX:
            raise SystemExit(f"{self.path}: a directory of {size} bytes, more than one this reads")
        data = self.read(extent * SECTOR, size)
        offset = 0
        while offset < len(data):
            length = data[offset]
            if not length:
                offset = (offset // SECTOR + 1) * SECTOR
                continue
            if length < RECORD or offset + length > len(data):
                raise SystemExit(f"{self.path}: a malformed directory record at byte {extent * SECTOR + offset}")
            found, found_size, flags, iso_name, area = self.record(data[offset:offset + length])
            offset += length
            if iso_name in (b"\x00", b"\x01"):
                continue
            name = self.rock_ridge(area) or iso_name.decode("ascii", "replace").split(";")[0].rstrip(".").lower()
            yield name, found, found_size, flags

    def find(self, path):
        """A file's (byte offset, size), None where the image lacks it."""
        extent, size, flags = *self.root, 0x02
        for part in path.split("/"):
            if not flags & 0x02:
                return None
            for name, found, found_size, found_flags in self.entries(extent, size):
                if name == part:
                    extent, size, flags = found, found_size, found_flags
                    break
            else:
                return None
        if flags & 0x02:
            return None
        if flags & 0x80:
            raise SystemExit(f"{self.path}: {path} spans several extents, which this does not read")
        return extent * SECTOR, size


def listed_modules(paths):
    """Module files among a squashfs listing's paths, by the
    lib/modules/<release> they are under."""
    found = {}
    for path in paths:
        match = re.search(r"(?:^|/)lib/modules/([^/]+)/(.+)$", path.strip())
        if match and MODULE.search(match.group(2)):
            found.setdefault(match.group(1), set()).add(match.group(2))
    return {release: sorted(files) for release, files in found.items()}


def squashfs_root(image, offset, size, scratch):
    """The squashfs's status, os-release and apt lists, extracted into
    scratch, and its module files, listed: with unsquashfs at its offset in
    the image, else with 7z from a temporary copy; None without either
    tool."""
    out = Path(scratch) / "squashfs"
    program = tool("unsquashfs")
    if program:
        result = subprocess.run([program, "-n", "-d", str(out), "-o", str(offset), str(image), STATUS, *OS_RELEASE,
                                 LISTS], capture_output=True, check=False)
        if result.returncode:
            raise SystemExit(f"unsquashfs {SQUASHFS} of {image}: exit {result.returncode}: "
                             f"{result.stderr.decode(errors='replace').strip()}")
        listing = subprocess.run([program, "-n", "-l", "-o", str(offset), str(image), *LIB_MODULES],
                                 capture_output=True, check=False)
        return out, listed_modules(listing.stdout.decode(errors="replace").splitlines())
    program = next(filter(None, map(tool, SEVEN_ZIP)), None)
    if not program:
        return None, {}
    copy = Path(scratch) / "filesystem.squashfs"
    with open(image, "rb") as source, copy.open("wb") as target:
        source.seek(offset)
        left = size
        while left:
            chunk = source.read(min(left, 1 << 20))
            if not chunk:
                raise SystemExit(f"{image}: {SQUASHFS} ends early")
            target.write(chunk)
            left -= len(chunk)
    # 7z refuses a link pointing out of its directory (etc/os-release ->
    # ../usr/lib/os-release) with an error exit and extracts the rest:
    # what it extracted is what counts.
    result = subprocess.run([program, "x", "-y", f"-o{out}", str(copy), STATUS, *OS_RELEASE, f"{LISTS}/*"],
                            capture_output=True, check=False)
    listing = subprocess.run([program, "l", "-ba", "-slt", str(copy)], capture_output=True, check=False)
    copy.unlink()
    if not (out / STATUS).is_file():
        raise SystemExit(f"7z extracted no /{STATUS} from {SQUASHFS} of {image}: exit {result.returncode}: "
                         f"{result.stdout.decode(errors='replace').strip()[-400:]}")
    paths = [line[len("Path = "):] for line in listing.stdout.decode(errors="replace").splitlines()
             if line.startswith("Path = ")]
    return out, listed_modules(paths)


def compare(listing, status):
    """What live-build's package list and the dpkg status disagree on."""
    listed = {(record["Package"], record["Version"]) for record in listed_packages(listing)}
    installed = {(record["Package"], record["Version"]) for record in unpacked(stanzas(status))[0]}
    notes = []
    for what, names in (("lists but the dpkg status lacks", listed - installed),
                        ("lacks but the dpkg status holds", installed - listed)):
        if names:
            shown = ", ".join(f"{name} {version}" for name, version in sorted(names)[:8])
            notes.append(f"{PACKAGES_LIST} {what}: {shown}" + (f" and {len(names) - 8} more" if len(names) > 8 else ""))
    return notes


def iso(path, scratch, where):
    """The system a live-build ISO holds."""
    image = Iso(path)
    squashfs, listing = image.find(SQUASHFS), image.find(PACKAGES_LIST)
    if listing and listing[1] > ISO_FILE_MAX:
        raise SystemExit(f"{where}: {PACKAGES_LIST} of {listing[1]} bytes, more than one this reads")
    listing = image.read(*listing).decode("utf-8", "replace") if listing else None
    if squashfs:
        root, modules = squashfs_root(path, *squashfs, scratch)
        if root is not None:
            system = from_root(root, where=f"{where}, {SQUASHFS}")
            system.modules = modules
            if listing:
                system.notes += compare(listing, system.status)
            return system
        if not listing:
            raise SystemExit(f"{where}: reading {SQUASHFS} needs unsquashfs (squashfs-tools) or 7z (7zip), neither "
                             f"of which is installed, and the ISO has no {PACKAGES_LIST}")
        why = (f"neither unsquashfs (squashfs-tools) nor 7z (7zip) is installed to read {SQUASHFS}'s dpkg status; "
               f"read {PACKAGES_LIST}")
    elif listing:
        why = f"the ISO has no {SQUASHFS}; read {PACKAGES_LIST}"
    else:
        raise SystemExit(f"{where}: an ISO without {SQUASHFS} or {PACKAGES_LIST}, so no live-build image")
    return System(where=f"{where}, {PACKAGES_LIST}", listing=listing,
                  notes=[why + ", which names no source, maintainer or architecture: namespaces come from names "
                               "and versions alone"])


def decompress(path, head, scratch):
    """An xz or gzip compressed image, decompressed into a sparse file."""
    out = Path(scratch) / "image"
    opener = lzma.open if head.startswith(XZ) else gzip.open
    try:
        with opener(path, "rb") as source, out.open("wb") as target:
            while chunk := source.read(1 << 20):
                if chunk.strip(b"\0"):
                    target.write(chunk)
                else:
                    target.seek(len(chunk), os.SEEK_CUR)
            target.truncate()
    except (OSError, EOFError, lzma.LZMAError, zlib.error) as error:
        raise SystemExit(f"{path}: {error}")
    return out


def sniff(path):
    with open(path, "rb") as source:
        return source.read(32774)


def is_iso(head):
    return head[32769:32774] == b"CD001"


def is_disk(head):
    return head[510:512] == b"\x55\xaa" or head[1080:1082] == b"\x53\xef"


@contextlib.contextmanager
def opened(path, partition=None):
    """The system INPUT holds; temporary files go when the block ends."""
    path = Path(path)
    if path.is_dir():
        yield from_root(path)
        return
    if not path.is_file():
        raise SystemExit(f"{path}: no such file or directory")
    with tempfile.TemporaryDirectory(prefix="sbom-deb-") as scratch:
        image, head, where = path, sniff(path), str(path)
        if head.startswith((XZ, GZIP)):
            image = decompress(path, head, scratch)
            head = sniff(image)
        if is_iso(head):
            yield iso(image, scratch, where)
        elif is_disk(head):
            yield disk(image, partition, scratch, where)
        elif image is path:
            yield from_status(path)
        else:
            raise SystemExit(f"{path}: decompressed, neither a disk image nor an ISO")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", help="a dpkg status file, a root directory, a disk image (.img, .img.xz, "
                                      ".img.gz) or a live-build ISO")
    parser.add_argument("--name", required=True, help="the image's name, for metadata.component")
    parser.add_argument("--version", required=True, help="the image's version, for metadata.component")
    parser.add_argument("--output", required=True, help="where to write the SBOM")
    parser.add_argument("--distro", help="the distribution's codename for the purls (default: os-release's)")
    parser.add_argument("--partition", type=int, help="the disk image's partition holding the root (default: "
                                                      "the one holding the dpkg status)")
    parser.add_argument("--own", action="append", default=[], metavar="GLOB",
                        help=f"more packages that are the gateway's own (namespace {OWN}); repeatable")
    args = parser.parse_args(argv)
    with opened(args.input, args.partition) as system:
        bom, report = build(system, args.name, args.version, args.distro, args.own)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=1) + "\n")
    namespaces = collections.Counter()
    for (namespace, _), count in report["bases"].items():
        namespaces[namespace] += count
    print(f"{args.name} {args.version}: {report['packages']} packages, {report['sources']} source packages, from "
          f"{system.where} (distro {report['distro']}, {report['lists']} apt Packages lists"
          + (f", {report['dropped']} packages not unpacked left out" if report["dropped"] else "") + ")")
    for namespace, count in namespaces.most_common():
        bases = ", ".join(f"{basis} {number}" for (name, basis), number in report["bases"].most_common()
                          if name == namespace)
        print(f"  {namespace or 'no namespace'}: {count} ({bases})")
    for version, (owner, others) in report["kernels"].items():
        print(f"  kernel {version}: its CPE on {owner}" + (f", not on {', '.join(others)}" if others else ""))
    if not report["kernels"]:
        print("  no kernel image package: no component carries the kernel's CPE")
    if report["defaulted"]:
        shown = ", ".join(report["defaulted"][:12])
        more = len(report["defaulted"]) - 12
        print(f"  {len(report['defaulted'])} debian by default, no list or field placing them: {shown}"
              + (f" and {more} more" if more > 0 else ""))
    if report["untracked"]:
        print(f"  {len(report['untracked'])} no tracker covers (no debian or ubuntu purl, no CPE): "
              + ", ".join(report["untracked"]))
    if report["orphans"]:
        print(f"  apt lists without a Release Origin, not read: {', '.join(report['orphans'])}")
    if report["modules"]:
        release, files = report["modules"]
        listing = out.with_name(out.name.removesuffix(".json").removesuffix(".cdx") + ".modules.txt")
        listing.write_text("".join(f"{name}\n" for name in files))
        print(f"  {len(files)} modules of kernel {release} listed for tools/kernel_vex.py: MODULES={listing}")
    for note in system.notes + report["notes"]:
        print(f"  note: {note}")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
