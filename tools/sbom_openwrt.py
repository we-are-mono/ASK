"""Write an OpenWrt image's CycloneDX SBOM with each product's CPE once.

OpenWrt's generator, scripts/package-metadata.pl imgcyclonedxsbom, makes a
CycloneDX 1.4 document from an image's package manifest and the tree's
tmp/.packageinfo. This runs it and corrects what keeps that document from
serving a vulnerability tracker:

  one CPE, many    every package built from one source carries the source's
                   CPE: each kmod-* the kernel's, each strongswan-mod-* the
                   strongSwan one, so a tracker matching by CPE counts one
                   product's CVEs once per package. The kernel's stays on
                   `kernel` alone; any other product's on the component whose
                   name is closest to the CPE's product: equal to it, then
                   containing it, then most alike (difflib's ratio), case and
                   punctuation aside, a tie to the shorter name. Every
                   component stays, the others without the CPE, so the
                   inventory is complete.
  ABI names        apk names a library by its package and ABI version
                   (libcurl4), with a dash between them when the package name
                   ends in a digit (libbz2-1.0: include/feeds.mk,
                   FormatABISuffix). The generator maps only the first form
                   back to its package and drops the second, so the manifest
                   it gets names each such library by its package.
  unknown packages a package .packageinfo does not describe (one installed
                   from another feed) the generator drops; it is kept as a
                   bare component, its name and version, and reported.
  no identity      the generator's components have no bom-ref for a VEX to
                   point at, and the document names no subject: each component
                   gets a bom-ref (name@version), and metadata.component names
                   the image at its version.

The packages come from the image's build manifest (bin/targets/<target>/
<subtarget>/*.manifest, "name - version" lines as include/image.mk writes
them; the default when the tree has one) or from a running system's
`apk list --installed --manifest --quiet` ("name version" lines).
"""

import argparse
import difflib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

GENERATOR = Path("scripts") / "package-metadata.pl"
PACKAGEINFO = Path("tmp") / ".packageinfo"
# The kernel's CPE: (part, vendor, product).
KERNEL = ("o", "linux", "linux_kernel")


def entries(text):
    """A package list as (name, version) pairs: a build manifest's
    "name - version" lines or an installed list's "name version" ones."""
    found = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        match = re.fullmatch(r"(\S+)(?: - | )(\S+)", line)
        if not match or match.group(2) == "-":
            raise SystemExit(f"line {number}: {line!r} is not 'name - version' or 'name version'")
        found.append((match.group(1), match.group(2)))
    return found


def manifest_text(pairs):
    return "".join(f"{name} - {version}\n" for name, version in pairs)


def packageinfo(text):
    """The packages .packageinfo describes, and the apk name of each one
    with an ABI version: (packages, {apk name: package})."""
    packages, aliases = set(), {}
    name, multiline = None, False
    for line in text.splitlines():
        if multiline:
            multiline = line != "@@"
            continue
        if re.match(r"(Description|Config):", line):
            multiline = True
        elif line.startswith("Package:"):
            name = line.split(":", 1)[1].strip()
            packages.add(name)
        elif line.startswith("ABI-Version:") and name and not name.startswith("kmod-"):
            abi = line.split(":", 1)[1].strip()
            aliases[name + abi] = name
            if name[-1:].isdigit():
                aliases[f"{name}-{abi}"] = name
    return packages, aliases


def own_names(pairs, packages, aliases):
    """The package list with each ABI-named library under its package's
    name, as the generator looks packages up."""
    return [(name if name in packages else aliases.get(name, name), version) for name, version in pairs]


def generate(openwrt, info, pairs):
    """The generator's document for the packages, from the tree's script."""
    script = Path(openwrt) / GENERATOR
    if not script.is_file():
        raise SystemExit(f"{openwrt}: no {GENERATOR}, not an OpenWrt tree")
    with tempfile.NamedTemporaryFile("w", suffix=".manifest") as manifest:
        manifest.write(manifest_text(pairs))
        manifest.flush()
        result = subprocess.run(["perl", str(script), "imgcyclonedxsbom", str(info), manifest.name],
                                capture_output=True, check=False)
    if result.returncode:
        raise SystemExit(f"{script} imgcyclonedxsbom: exit {result.returncode}: "
                         f"{result.stderr.decode(errors='replace').strip()}")
    try:
        bom = json.loads(result.stdout)
    except ValueError as error:
        raise SystemExit(f"{script} imgcyclonedxsbom printed no JSON: {error}")
    if not isinstance(bom, dict) or not isinstance(bom.get("components"), list):
        raise SystemExit(f"{script} imgcyclonedxsbom printed no CycloneDX components")
    return bom


def cpe_fields(cpe):
    """A CPE's (part, vendor, product, version), from its 2.2 URI form
    (cpe:/a:vendor:product:version) or its 2.3 string; None for neither."""
    if not isinstance(cpe, str):
        return None
    if cpe.startswith("cpe:/"):
        parts = cpe[5:].split(":")
    elif cpe.startswith("cpe:2.3:"):
        parts = cpe[8:].split(":")
    else:
        return None
    if len(parts) < 3:
        return None
    return parts[0], parts[1], parts[2], parts[3] if len(parts) > 3 else ""


def bare(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def closeness(name, product):
    """How close a component's name is to a CPE's product; lower is closer."""
    plain, wanted = bare(name), bare(product)
    return (plain != wanted, wanted not in plain,
            -difflib.SequenceMatcher(None, wanted, plain).ratio(), len(name), name)


def dedup(components):
    """Keep each CPE on one component; returns the count of CPEs removed in
    all, and from kmods."""
    holders = {}
    for component in components:
        fields = cpe_fields(component.get("cpe"))
        if fields:
            holders.setdefault(fields, []).append(component)
    dropped = kmods = 0
    for fields, group in holders.items():
        if fields[:3] == KERNEL:
            owners = [component for component in group if component.get("name") == "kernel"]
            if not owners:
                raise SystemExit(f"{group[0].get('name')} carries the kernel's CPE but the image has no kernel "
                                 "component to keep it: the kernel's CVEs would be lost")
            owner = owners[0]
        else:
            owner = min(group, key=lambda component: closeness(str(component.get("name", "")), fields[2]))
        for component in group:
            if component is not owner:
                del component["cpe"]
                dropped += 1
                kmods += str(component.get("name", "")).startswith("kmod-")
    return {"dropped": dropped, "kmods": kmods, "products": len(holders)}


def complete(bom, pairs):
    """Add each listed package the generator dropped as a bare component."""
    present = {component.get("name") for component in bom["components"]}
    unknown = []
    for name, version in pairs:
        if name not in present:
            bom["components"].append({"type": "application", "name": name,
                                      "version": re.sub(r"-r\d+$", "", version)})
            present.add(name)
            unknown.append(name)
    return unknown


def identify(bom, image, version):
    """A bom-ref on every component and the image as the document's subject."""
    refs = set()
    for component in bom["components"]:
        ref = f"{component.get('name')}@{component.get('version', '')}"
        if ref in refs:
            raise SystemExit(f"two components are {ref}: a bom-ref would not name one")
        refs.add(ref)
        component["bom-ref"] = ref
    metadata = bom.setdefault("metadata", {})
    metadata["component"] = {"type": "firmware", "name": image, "version": version, "bom-ref": f"{image}@{version}"}
    metadata["tools"] = [{"vendor": "ASK", "name": "sbom_openwrt.py"}]


def build(openwrt, info, pairs, image, version):
    """The image's corrected document, and what the corrections did."""
    info = Path(info)
    if not info.is_file():
        raise SystemExit(f"{info}: no such file (the tree's {PACKAGEINFO} is written by its build)")
    packages, aliases = packageinfo(info.read_text(errors="replace"))
    pairs = own_names(pairs, packages, aliases)
    bom = generate(openwrt, info, pairs)
    unknown = complete(bom, pairs)
    report = dedup(bom["components"])
    identify(bom, image, version)
    report["unknown"] = unknown
    return bom, report


def build_manifest(openwrt):
    found = sorted((Path(openwrt) / "bin" / "targets").glob("*/*/*.manifest"))
    if len(found) != 1:
        raise SystemExit(f"{openwrt}: {len(found) or 'no'} image manifests under bin/targets"
                         + (f" ({', '.join(path.name for path in found)})" if found else "")
                         + "; pass --manifest or --installed")
    return found[0]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--openwrt", help="the OpenWrt tree (default: OPENWRT_DIR)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--manifest", help="the image's build manifest (default: the tree's only one)")
    source.add_argument("--installed", help="a system's `apk list --installed --manifest --quiet` output")
    parser.add_argument("--packageinfo", help=f"package metadata (default: the tree's {PACKAGEINFO})")
    parser.add_argument("--name", required=True, help="the image's name, for metadata.component")
    parser.add_argument("--version", required=True, help="the image's version, for metadata.component")
    parser.add_argument("--output", required=True, help="where to write the SBOM")
    args = parser.parse_args(argv)
    openwrt = args.openwrt or os.environ.get("OPENWRT_DIR")
    if not openwrt:
        raise SystemExit("no OpenWrt tree: pass --openwrt or set OPENWRT_DIR")
    listing = Path(args.installed or args.manifest or build_manifest(openwrt))
    try:
        pairs = entries(listing.read_text(errors="replace"))
    except FileNotFoundError:
        raise SystemExit(f"{listing}: no such file")
    if not pairs:
        raise SystemExit(f"{listing}: no packages")
    bom, report = build(openwrt, args.packageinfo or Path(openwrt) / PACKAGEINFO, pairs, args.name, args.version)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=1) + "\n")
    carrying = sum(1 for component in bom["components"] if component.get("cpe"))
    print(f"{args.name} {args.version}: {len(bom['components'])} components from {listing}, {carrying} with a CPE "
          f"({report['products']} products); {report['dropped']} duplicate CPEs removed, {report['kmods']} of them "
          "the kernel's from kmod-*")
    if report["unknown"]:
        print(f"  {len(report['unknown'])} packages .packageinfo does not describe, kept bare: "
              + ", ".join(report["unknown"]))
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
