"""Export the kernel CVE triage's verdicts as a CycloneDX VEX document.

A tracker matching an SBOM's kernel component by its CPE lists every CVE
whose NVD ranges hold the kernel's version, whatever the build compiles.
This states a verdict for each CVE whose kernel CNA records put the version
in its affected range (kernel_cve_triage.affected: a vulnerable version in
the release's tree, no fixed version in it), from what BUILD compiled and
the fixes the line's series carries. Dependency-Track suppresses what is
resolved or not_affected, so either is claimed only on a positive basis:

  resolved       a patch of the line's series carries the fix (its
                 `commit <sha> upstream.` line, as the triage reads it) and
                 BUILD's sources hold that patch: every hunk's result (its
                 context and added lines, in order) is in the file, so a
                 build from another ASK release, whose series lacks the
                 patch, is not credited with it
  not_affected   code_not_present: BUILD's tree holds the .c files the fix
                 changes and compiles none, and no compiled object includes a
                 header it changes; or the fix changes only headers the tree
                 holds and none includes; with MODULES, code built only into
                 a module the image does not install counts as absent
  in_triage      anything else, the detail naming the compiled files that
                 make it applicable and the triage's first-pass path class

BUILD may be several: each consumer compiles a line with its own
configuration, none a superset of another, and code any of them compiles
counts as compiled. The first is the build the version and the series are
judged by; the others may be other stable releases of the line. A
not_affected verdict from what they compiled holds only for the systems
they are of: for an image's SBOM, its own build; for an ASK release's SBOM
(sbom_ask.py) or a kernel alone (no SBOM, or the kernel-only one this
writes, given back), every consumer's, which only --consumer-builds-complete
claims. Without it such a verdict is in_triage, the detail saying why.

A record names the mainline fix's files. One the tree lacks may have been
renamed or split since the line's release, its code compiled under another
name: the CVE is judged by the files of the line's own backports of the fix,
where the records name them and the kernel-series repository holds every
one (its tag fetched unless --cached), else left in_triage.

Kernel code an image ships is not all built in BUILD: OpenWrt builds
cfg80211 from backports, beside the kernel. A TREE (an external module
build, its .o.cmd and .mod files) is read with BUILD, and a CVE touching a
file it compiles is in_triage, naming the build: the kernel's version says
nothing of that code. A TREE not laid out as the kernel is (mt76's sources
at its root) names the kernel path it belongs under, DIR=<kernel path>. With
MODULES, every installed module must be built in BUILD or a TREE, or be
declared OUT_OF_TREE (modules that hold no upstream kernel code: ASK's, a
vendor Wi-Fi driver), or the VEX is refused. A declared name the kernel's
own Kbuild lists an object of is refused as well (cfg80211 must come as its
TREE), unless the image root's apk database has ASK's feed install it (cdx,
not the AMD CDX bus's drivers/cdx) or an override gives the reason it is
another module; the reason goes into the detail of each statement on that
directory. An SBOM listing kmod-* packages needs MODULES, and an image
root's apk database lacking one of them is refused: the two must describe
the same system. So does a Debian kernel package's (sbom_deb.py writes its
image's module list beside the SBOM).

Never code_not_reachable: the path classes are a first pass a person
confirms, not a reachability proof. Never exploitable: a person decides it.

A tracker also lists CVEs the NVD's ranges put on the version that the
CNA's records do not: most are fixed in the version already. FINDINGS, the
CVE ids a tracker reports for the kernel (`dtrack.py findings --component
kernel` writes them), adds a statement for each such one from the records:
resolved when they fix it at or before the version and v<version>'s history
in the kernel-series repository holds the fix commit they name (else
in_triage), not_affected (code_not_present) when no vulnerable version is in
its tree. Only listed ones: Dependency-Track keeps an analysis for every
statement it matches, finding or not, so stating every record outside the
range would store thousands per project version.

What counts as compiled is what a Kbuild command file names (kernel_cve_triage
Build: every .o.cmd, and any other .cmd with a source_ line, as a linker
script's): code a build reads otherwise never counts. A patch is credited from
BUILD's source tree; for an out-of-tree build (Yocto's work-shared source)
that tree must be the one the objects were compiled from, as a source
re-prepared after the compile can credit a patch the objects lack.

Each statement affects the SBOM's kernel component by its bom-ref, and the
document carries that component's identity: Dependency-Track resolves an
affects ref against the VEX's own components, then matches the project's
components by identity (purl, CPE, or name and version). The source is the
NVD, whose CPE ranges a tracker matches the kernel against. The kernel
component is the one carrying the kernel's CPE at a version of the line: an
ASK release's SBOM (sbom_ask.py) holds one per released line. Its kernel
version is its CPE's, as a Debian-family image's kernel package
(sbom_deb.py) carries its distribution's version; FINDINGS in `dtrack.py
findings` form counts only that component's rows at its version, the
release SBOM's kernels sharing one name.

VERSION defaults to the SBOM kernel's, else to BUILD's; BUILD's release and
the SBOM must agree with it. Without an SBOM a kernel-only one is written
beside the VEX, for a project tracking the kernel alone. The records come
from the triage's vulns.git checkout, updated unless --cached.
"""

import argparse
import collections
import datetime
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kernel_cve_triage as triage  # noqa: E402
import kernel_series  # noqa: E402
import sbom_openwrt  # noqa: E402
from ask_orch import kernel_line  # noqa: E402

# What identifies a component to Dependency-Track's VEX import, besides the
# bom-ref the statements point at.
IDENTITY = ("bom-ref", "type", "group", "name", "version", "purl", "cpe", "swid")
# The mark compiled() puts on a not_affected verdict that rests on what the
# builds given compiled, for document() to keep or withhold.
BUILDS = "_from_builds"
SHOWN = 6
NVD = "https://nvd.nist.gov/vuln/detail/"


def kernel_version(component):
    """A kernel component's kernel version: its CPE's, which a Debian-family
    image's kernel package carries beside the package's own version, else
    the component's."""
    fields = sbom_openwrt.cpe_fields(component.get("cpe"))
    if fields and fields[3] not in ("", "*", "-"):
        return fields[3]
    return component.get("version")


def on_line(version, line):
    return isinstance(version, str) and (version == line or version.startswith(line + "."))


def kernel_component(bom, line=None, ref=None):
    """The SBOM's kernel: the component carrying the kernel's CPE, at a
    version of `line` when given (an ASK release's SBOM holds one kernel per
    line), the one whose bom-ref is `ref` when given (several kernels of one
    line), `kernel` among several (as in an SBOM sbom_openwrt.py did not
    write)."""
    components = [item for item in (bom.get("components") or []) if isinstance(item, dict)] \
        if isinstance(bom, dict) else []
    carrying = [item for item in components
                if (sbom_openwrt.cpe_fields(item.get("cpe")) or ())[:3] == sbom_openwrt.KERNEL]
    if line:
        carrying = [item for item in carrying if on_line(kernel_version(item), line)]
    if ref:
        named = [item for item in carrying if item.get("bom-ref") == ref]
        if not named:
            raise SystemExit(f"--kernel {ref}: no component carrying the kernel's CPE"
                             + (f" at a {line} version" if line else "") + " has that bom-ref ("
                             + (", ".join(str(item.get("bom-ref")) for item in carrying) or "none") + ")")
        carrying = named
    if len(carrying) > 1:
        carrying = [item for item in carrying if item.get("name") == "kernel"]
    if len(carrying) != 1:
        which = f"no {line} kernel component" if line else "no kernel component"
        raise SystemExit(f"the SBOM has {which}: none carries the kernel's CPE (cpe:/o:linux:linux_kernel)"
                         + (f" at a {line} version" if line else "") + ", or several do and none is `kernel`")
    kernel = carrying[0]
    if not kernel.get("bom-ref") or not kernel.get("version"):
        raise SystemExit(f"the SBOM's kernel component has no bom-ref or version for a VEX to point at "
                         f"({kernel.get('name')}); write the SBOM with tools/sbom_openwrt.py")
    return kernel


def shared_sbom(bom):
    """Whether an SBOM is of a kernel no one image's build describes, every
    consumer building it with its own configuration: an ASK release's
    (sbom_ask.py), or a kernel alone, the one this writes without an SBOM
    (kernel_sbom), uploaded again with a later VEX."""
    metadata = (bom or {}).get("metadata") or {}
    tools = metadata.get("tools") if isinstance(metadata.get("tools"), list) else []
    return any(isinstance(entry, dict) and entry.get("name") in ("sbom_ask.py", "kernel_vex.py") for entry in tools)


def kernel_cpe(version):
    """The kernel's CPE, in the 2.3 form the SBOMs ASK writes carry."""
    return f"cpe:2.3:o:linux:linux_kernel:{version}:*:*:*:*:*:*:*"


def listed_findings(text, kernel):
    """The CVE ids a tracker's findings name for the kernel component: in
    `dtrack.py findings` output, the rows of that component at its version
    (an ASK release's SBOM holds one kernel per line, under one name); in
    any other text, every id."""
    rows = text.splitlines()
    header = rows[0].split("\t") if rows else []
    if header[:3] != ["component", "version", "vulnerability"]:
        return set(re.findall(r"\bCVE-\d{4}-\d+\b", text))
    return {fields[2] for fields in (row.split("\t") for row in rows[1:])
            if len(fields) > 2 and (fields[0], fields[1]) == (kernel.get("name"), kernel.get("version"))
            and re.fullmatch(r"CVE-\d{4}-\d+", fields[2])}


def kernel_sbom(version):
    """A CycloneDX document holding the kernel alone."""
    return {"bomFormat": "CycloneDX", "specVersion": "1.4", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1, "metadata": {"timestamp": stamp(), "tools": [{"vendor": "ASK", "name": "kernel_vex.py"}]},
            "components": [{"type": "operating-system", "name": "kernel", "version": version,
                            "cpe": f"cpe:/o:linux:linux_kernel:{version}", "bom-ref": f"kernel@{version}",
                            "licenses": [{"license": {"id": "GPL-2.0-only"}}]}]}


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shown(names):
    names = list(names)
    return ", ".join(names[:SHOWN]) + (f" and {len(names) - SHOWN} more" if len(names) > SHOWN else "")


HUNK = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def patch_path(text):
    name = text.split("\t", 1)[0].strip()
    if name == "/dev/null":
        return None
    return name[2:] if name.startswith(("a/", "b/")) else name


def file_changes(text):
    """A patch's files: (old path, new path, each hunk's resulting lines),
    a path None for a file created or deleted. Hunks are read by their
    line counts, so a hunk's own lines never read as headers."""
    lines, changes, index = text.split("\n"), [], 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("--- ") and index + 1 < len(lines) and lines[index + 1].startswith("+++ "):
            changes.append((patch_path(line[4:]), patch_path(lines[index + 1][4:]), []))
            index += 2
            continue
        match = HUNK.match(line)
        index += 1
        if not match or not changes:
            continue
        old = int(match.group(1)) if match.group(1) is not None else 1
        new = int(match.group(2)) if match.group(2) is not None else 1
        result = []
        while (old > 0 or new > 0) and index < len(lines):
            body = lines[index]
            if body.startswith("\\"):
                index += 1
                continue
            if body[:1] not in (" ", "+", "-", ""):
                break
            if body[:1] != "+":
                old -= 1
            if body[:1] != "-":
                new -= 1
                result.append(body[1:])
            index += 1
        changes[-1][2].append(result)
    return changes


def holds(content, lines):
    width = len(lines)
    return any(content[start:start + width] == lines for start in range(len(content) - width + 1)
               if content[start] == lines[0])


def applied(patch, source):
    """Whether a source tree holds a patch: each hunk's result found in its
    file, each file the patch deletes gone. A patch with nothing to check
    is not held."""
    checked = False
    for old, new, hunks in file_changes(triage.read(patch)):
        if new is None:
            if old is None or (Path(source) / old).exists():
                return False
            checked = True
            continue
        try:
            content = (Path(source) / new).read_text(errors="replace").split("\n")
        except OSError:
            return False
        for lines in hunks:
            if lines:
                if not holds(content, lines):
                    return False
                checked = True
    return checked


def backports(build, patch_dir):
    """The upstream fixes the line's series carries, split by whether
    BUILD's sources hold the patch carrying each: (held, lacking), each
    {upstream commit's 12-character prefix: patch names}."""
    carried = triage.series_backports(patch_dir)
    names = {name for patches in carried.values() for name in patches}
    held = {name: applied(Path(patch_dir) / name, build.source) for name in names}
    split = ({}, {})
    for sha, patches in carried.items():
        for name in patches:
            split[0 if held[name] else 1].setdefault(sha, set()).add(name)
    return split


def path_class(deciding, rec):
    found, note = triage.classify(deciding, rec["cvss"]["vector"])
    return f" First-pass path class: {found}" + (f" ({note})" if note else "") + "."


class History:
    """The stable history the kernel-series work repository holds
    (tools/kernel_series.py), a tag it lacks fetched unless cached."""

    def __init__(self, repo, cached):
        self.repo, self.cached, self.tags = Path(repo), cached, {}

    def has(self, rev):
        return (self.repo / ".git").exists() and kernel_series.has(self.repo, rev)

    def tag(self, name):
        if name not in self.tags:
            if not self.has(name) and not self.cached:
                try:
                    triage.fetch(kernel_series.repository(self.repo), name)
                except SystemExit as error:
                    print(f"warning: {error}", file=sys.stderr)
            self.tags[name] = self.has(name)
        return self.tags[name]

    def commit(self, sha, tag):
        """Whether the history holds a commit, fetching the tag that brings it."""
        return self.has(sha) or (self.tag(tag) and self.has(sha))

    def files(self, sha):
        """The files a commit changes, each with its status."""
        out = triage.git(self.repo, "show", "--no-renames", "--name-status", "--format=", sha)
        return {parts[-1]: parts[0][:1] for line in out.splitlines() if len(parts := line.split("\t")) >= 2}

    def ancestor(self, sha, tag):
        """Whether a tag's history holds a commit."""
        return self.tag(tag) and self.has(sha) and subprocess.run(
            ["git", "-C", str(self.repo), "merge-base", "--is-ancestor", sha, tag],
            capture_output=True, check=False).returncode == 0

    def hint(self):
        return "; run without --cached to fetch it" if self.cached else ""


def built_elsewhere(files, build, version):
    """In triage when a fix's files are compiled outside the kernel tree, by
    an external module build: the kernel's version says nothing of that
    code. The build is named by its directory's name, never its path."""
    trees = {}
    for name in files:
        if name in build.elsewhere:
            trees.setdefault(build.elsewhere[name], []).append(name)
    if not trees:
        return None
    return {"state": "in_triage",
            "detail": "Built outside the kernel tree: " + "; ".join(f"{shown(names)} by {tree}"
                                                                     for tree, names in sorted(trees.items()))
                      + f". The kernel's version ({version}) says nothing of that code: check the fix against "
                        "what that build carries."}


def analysis(rec, carrying, lacking, build, line, version, history):
    """A CVE's CycloneDX analysis, from where its code is built, the series
    patches BUILD's sources hold (carrying) or lack, and what BUILD
    compiled."""
    elsewhere = built_elsewhere(rec["files"], build, version)
    if elsewhere:
        return elsewhere
    if carrying:
        patches = sorted({name for names in carrying.values() for name in names})
        return {"state": "resolved", "detail": f"Fixed by {shown(patches)} of ASK's {line} kernel series, "
                                               f"which carries upstream {shown(sorted(carrying))} and which "
                                               f"the {build.release} build's sources hold."}
    found = judged(rec, build, line, version, history)
    if lacking:
        found["detail"] += (f" ASK's {line} series carries the fix in {shown(lacking)}, which the build's "
                            "sources lack.")
    return found


def declared_note(files, build):
    """Why a module the kernel's Kbuild names in the fix's directory is
    declared out of tree, for a CVE whose files lie there: the verdict
    rests on that module being another."""
    notes = []
    for name, (reason, directories) in sorted(build.overrides.items()):
        if any(file.startswith(directory + "/") for file in files for directory in directories):
            notes.append(f" {name}.ko is installed and declared out of tree although "
                         f"{shown(f'{directory}/Makefile' for directory in directories)} lists a {name} object: "
                         f"{reason}.")
    return "".join(notes)


def line_backports(rec, line):
    """The record's fixes on the line's own branch: (fixed version, sha)."""
    return [(pair[2], pair[3]) for pair in rec["dyad"]
            if triage.branch(pair[2]) == line and triage.SHA.fullmatch(pair[3])]


def judged(rec, build, line, version, history):
    """A CVE's analysis from what BUILD compiled: of the files the record
    names, or, where the tree lacks those (a record names the mainline fix's
    paths, which may have been renamed or split since the line's release),
    of the line's own backport of the fix, as the stable history holds it."""
    files = {name: "M" for name in rec["files"]}
    verdict, applies, deciding = triage.applicability(files, build)
    if not verdict.startswith("absent"):
        return compiled(files, verdict, applies, deciding, build, rec)
    # Every distinct backport is needed: one held alone may change other
    # files than those that carry the vulnerable code on this line.
    backports = sorted(set(line_backports(rec, line)))
    held = [(fixed, sha) for fixed, sha in backports if history and history.commit(sha, "v" + fixed)]
    missing = [backport for backport in backports if backport not in held]
    if not backports or missing:
        why = (f" Its {line} backport{'s' if len(missing) > 1 else ''} "
               f"{shown(f'{sha[:12]} in {fixed}' for fixed, sha in missing)} "
               f"{'are' if len(missing) > 1 else 'is'} not in the kernel-series repository"
               + (f", beside {shown(f'{sha[:12]} in {fixed}' for fixed, sha in held)}," if held else "")
               + f" to judge by{history.hint() if history else ''}." if missing else "")
        return {"state": "in_triage",
                "detail": f"The fix's files are absent from the {build.release} tree, renamed or split since: "
                          f"{shown(deciding)}; its code may be compiled under another name.{why} Check by hand."
                          + path_class(deciding, rec)}
    files = {}
    for _, sha in held:
        files.update(history.files(sha))
    basis = (f" Judged by the files of its {line} backport ({shown(f'{sha[:12]} in {fixed}' for fixed, sha in held)}), "
             "the fix's own being absent from this tree.")
    found = built_elsewhere(files, build, version)
    if found is None:
        verdict, applies, deciding = triage.applicability(files, build)
        if verdict.startswith("absent"):
            found = {"state": "in_triage",
                     "detail": f"The files of the fix and of its {line} backport are absent from the "
                               f"{build.release} tree: {shown(deciding)}. Check by hand." + path_class(deciding, rec)}
        else:
            found = compiled(files, verdict, applies, deciding, build, rec)
    found["detail"] += basis
    return found


def compiled(files, verdict, applies, deciding, build, rec):
    """A CVE's analysis from what BUILD compiled of files its tree holds.
    A not_affected verdict rests on the builds given being every one that
    ships the code; document() keeps it only where they are (BUILDS)."""
    where = build.described
    headers = [name for name in files if name.endswith(".h") and name in build.headers]
    if applies and verdict.startswith("header-only"):
        count = max(build.headers[name] for name in deciding)
        return {"state": "in_triage",
                "detail": f"The fix changes only headers, which {count} objects compiled in {where} include: "
                          f"{shown(deciding)}; check whether the changed code is used." + path_class(deciding, rec)}
    if applies:
        return {"state": "in_triage",
                "detail": f"Applicable: {where} compiles {shown(deciding)}." + path_class(deciding, rec)}
    if verdict == "not compiled" and headers:
        return {"state": "in_triage",
                "detail": f"{where} compiles none of {shown(deciding)}, but its objects include headers the "
                          f"fix changes: {shown(headers)}; check whether the changed code is used."
                          + path_class(headers, rec)}
    if verdict in ("not compiled", "header-only: not included"):
        detail = (f"None of the source files the fix changes is compiled in {where}: {shown(deciding)}."
                  if verdict == "not compiled" else
                  f"The fix changes only headers, which no object compiled in {where} includes: "
                  f"{shown(deciding)}.")
        modules = sorted({f"{build.uninstalled[name]}.ko" for name in deciding if name in build.uninstalled})
        if modules:
            detail += f" Built only into modules the image does not install: {shown(modules)}."
        return {"state": "not_affected", "justification": "code_not_present", "detail": detail, BUILDS: True}
    return {"state": "in_triage", "detail": "The record names no source file to check the build against "
                                            f"({shown(files) or 'none'}); check by hand."}


def outside(rec, build, version, release, number, history):
    """The analysis of a listed CVE whose records place `version` outside
    its affected range: resolved only where the version's history holds the
    fix the records name, and neither where its code is built outside the
    kernel tree."""
    elsewhere = built_elsewhere(rec["files"], build, version)
    if elsewhere:
        return elsewhere
    standing, versions = triage.standing(rec, release, number)
    if standing == "unreached":
        return {"state": "not_affected", "justification": "code_not_present",
                "detail": f"The kernel CNA's records put no vulnerable version in {version}'s tree: the vulnerable "
                          f"code came with {shown(versions)}, after {version} or on other branches only."}
    reaching = sorted({(pair[2], pair[3]) for pair in rec["dyad"] if pair[2] != "0" and triage.SHA.fullmatch(pair[3])
                       and triage.reaches(pair[2], release, number)}, key=lambda pair: triage.order(pair[0]))
    held = [sha for _, sha in reaching if history and history.ancestor(sha, "v" + version)]
    if held:
        commits = shown(sha[:12] for sha in held)
        return {"state": "resolved", "detail": f"The kernel CNA's records fix it in {shown(versions)}, and "
                                               f"v{version}'s history holds the fix ({commits})."}
    return {"state": "in_triage",
            "detail": f"The kernel CNA's records fix it in {shown(versions)}, at or before {version}, but the "
                      f"kernel-series repository does not show the fix "
                      f"({shown(sha[:12] for _, sha in reaching) or 'no commit named'}) in v{version}'s history"
                      f"{history.hint() if history else ''}. Check by hand."}


def withheld(analysis_, build):
    """A not_affected verdict from what the builds compiled, as in_triage:
    the builds given may not be every one that ships the code."""
    return {"state": "in_triage",
            "detail": analysis_["detail"] + f" Not stated not_affected: {build.described} may not be every consumer "
                                            "build of the line, and code another compiles would be hidden; pass "
                                            "each (--build) and --consumer-builds-complete to state it."}


def document(vulns, build, line, version, patch_dir, kernel, sbom=None, listed=(), history=None, complete=True):
    """The VEX: one statement per CVE whose records put `version` of the
    line in its affected range, and per listed CVE they place outside it,
    each affecting the kernel component. Not `complete`, the builds given
    may not be every consumer's, so no not_affected verdict rests on what
    they compiled."""
    release = tuple(int(part) for part in line.split("."))
    number = triage.stable_tag("v" + version, release)
    held, lacking = backports(build, patch_dir)
    found = {}
    for cid, rec, carrying in triage.affected(vulns, release, number, held):
        missing = sorted({name for sha in rec["fixes"] for name in lacking.get(sha[:12], ())})
        found[cid] = analysis(rec, carrying, missing, build, line, version, history)
    for cid in set(listed) - set(found):
        if cid in vulns.records:
            found[cid] = outside(vulns.records[cid], build, version, release, number, history)
    for cid, analysis_ in list(found.items()):
        analysis_["detail"] += declared_note(vulns.records[cid]["files"], build)
        if analysis_.pop(BUILDS, False) and not complete:
            found[cid] = withheld(analysis_, build)
    statements = [{"id": cid, "source": {"name": "NVD", "url": NVD + cid}, "analysis": found[cid],
                   "affects": [{"ref": kernel["bom-ref"]}]} for cid in sorted(found)]
    metadata = {"timestamp": stamp(), "tools": [{"vendor": "ASK", "name": "kernel_vex.py"}]}
    subject = (sbom.get("metadata") or {}).get("component") if isinstance(sbom, dict) else None
    if isinstance(subject, dict):
        metadata["component"] = subject
    return {"bomFormat": "CycloneDX", "specVersion": "1.4", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1, "metadata": metadata,
            "components": [{key: kernel[key] for key in IDENTITY if key in kernel}],
            "vulnerabilities": statements}


def build_tree(line, given, modules, trees, out_of_tree, overrides):
    if not given and line in triage.PRODUCTION_BUILD:
        raise SystemExit(f"pass --build: production {line} is {triage.PRODUCTION_BUILD[line]}, "
                         "not built here")
    build = triage.resolve_build(line, given, modules, trees, out_of_tree, overrides)
    if build is None:
        raise SystemExit(f"pass --build: no {line} Yocto build under {kernel_line.tmpdir(line)}")
    return build


def image_packages(modules):
    """The kmod-* packages an image root's apk database records, or None
    for MODULES that names no packages (a module directory or list)."""
    database = Path(modules) / "lib" / "apk" / "db" / "installed"
    if not database.is_file():
        return None
    return {line[2:].strip() for line in triage.read(database).splitlines() if line.startswith("P:kmod-")}


def same_system(sbom, modules):
    """Warn where MODULES and the SBOM's kmod-* components tell of different
    systems: the VEX judges the modules MODULES lists against the SBOM."""
    kmods = {str(item.get("name")) for item in sbom.get("components") or []
             if isinstance(item, dict) and str(item.get("name", "")).startswith("kmod-")}
    packages = image_packages(modules)
    if packages is None:
        print(f"note: --modules names no packages, so it cannot be checked against the SBOM's {len(kmods)} kmod-* "
              "components: it must list the modules of the system the SBOM describes")
        return
    only_sbom, only_image = sorted(kmods - packages), sorted(packages - kmods)
    if only_sbom:
        raise SystemExit(f"the SBOM lists {len(only_sbom)} kmod-* packages the image root's apk database lacks: "
                         f"{', '.join(only_sbom)}. --modules must describe the system the SBOM does, or the "
                         "code those modules ship would be judged as not installed")
    if only_image:
        print(f"warning: the image installs {len(only_image)} kmod-* packages the SBOM does not list: "
              f"{shown(only_image)}; their code is judged as installed")


def kernel_modules(sbom):
    return sorted(str(item.get("name")) for item in (sbom or {}).get("components") or []
                  if isinstance(item, dict) and str(item.get("name", "")).startswith("kmod-"))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--line", help="kernel line (default: ASK_LINE, else the newest)")
    parser.add_argument("--version", help="the kernel version, <line>.<n> (default: the SBOM kernel's, "
                                          "else BUILD's)")
    parser.add_argument("--build", action="append", default=[],
                        help="a built kernel tree (default: the line's Yocto build, where production is built "
                             "here); repeatable: the first is the one the version and series are judged by, and "
                             "code any of them compiles counts as compiled")
    parser.add_argument("--consumer-builds-complete", action="store_true",
                        help="the builds given are every consumer build of the line: state not_affected from what "
                             "they compile for an SBOM no one image's build describes (an ASK release's, a kernel "
                             "alone)")
    parser.add_argument("--kernel", metavar="BOM-REF", help="the kernel component, where the SBOM holds several of "
                                                            "the line")
    parser.add_argument("--modules", help="the modules the image installs: its root, a lib/modules/<release> "
                                          "directory or a list (find /lib/modules/<release> -name '*.ko*' on the "
                                          "system, or the .modules.txt sbom_deb.py writes); required with an SBOM "
                                          "listing kmod-* packages or a Debian kernel package")
    parser.add_argument("--tree", action="append", default=[], metavar="DIR[=KERNEL-PATH]",
                        help="an external module build whose modules the image installs (OpenWrt's backports); "
                             "a tree not laid out as the kernel is (mt76) names the kernel path it belongs under; "
                             "repeatable")
    parser.add_argument("--out-of-tree", action="append", default=[],
                        help="installed modules that hold no upstream kernel code (cdx,ask_flowtable,...); "
                             "repeatable, comma-separated")
    parser.add_argument("--out-of-tree-override", action="append", default=[], metavar="NAME=WHY",
                        help="an installed module declared out of tree although the kernel's Kbuild lists an object "
                             "of its name, with why it is another module (recorded in the VEX); repeatable")
    parser.add_argument("--work", default=str(triage.ROOT / "meta-ask" / "build" / "kernel-series"),
                        help="the git repository holding the line's stable history")
    parser.add_argument("--sbom", help="the SBOM whose kernel component the VEX affects (default: a "
                                       "kernel-only one, written beside the VEX)")
    parser.add_argument("--findings", help="the CVE ids a tracker reports for the kernel, in any text "
                                           "(`dtrack.py findings --component kernel` output)")
    parser.add_argument("--data", default=str(triage.DATA), help="where the triage's vulns.git lives")
    parser.add_argument("--cached", action="store_true", help="use the vulns.git checkout in --data as it is")
    parser.add_argument("--output", help="where to write the VEX (default: --data/<line>-v<version>/"
                                         "kernel.vex.cdx.json)")
    args = parser.parse_args(argv)
    line = args.line or kernel_line.current()
    if line not in kernel_line.lines():
        raise SystemExit(f"{line}: not a kernel line of this checkout ({', '.join(kernel_line.lines())})")
    sbom = kernel = None
    if args.sbom:
        try:
            sbom = json.loads(Path(args.sbom).read_text())
        except (OSError, ValueError) as error:
            raise SystemExit(f"{args.sbom}: {error}")
        kernel = kernel_component(sbom, line, args.kernel)
    if kernel and str(kernel.get("purl", "")).startswith("pkg:deb/") and not args.modules:
        raise SystemExit(f"the SBOM's kernel is the Debian package {kernel['name']}: pass --modules, what the image "
                         "installs (the .modules.txt sbom_deb.py writes beside the SBOM), so code built only into "
                         "modules the image lacks, or outside the kernel tree, is told apart")
    # A not_affected verdict from compiled code holds for the systems the
    # builds given are of. An image's SBOM is of the system its build made;
    # a release's or a kernel alone is of every consumer's build of the line.
    shared = sbom is None or shared_sbom(sbom)
    complete = args.consumer_builds_complete or not shared
    out_of_tree = [name for value in args.out_of_tree for name in re.split(r"[\s,]+", value) if name]
    overrides = {}
    for value in args.out_of_tree_override:
        name, _, reason = value.partition("=")
        if not name.strip() or not reason.strip():
            raise SystemExit(f"--out-of-tree-override {value}: give NAME=<why it is another module>")
        overrides[name.strip()] = reason.strip()
    build = build_tree(line, args.build, args.modules, args.tree, out_of_tree, overrides)
    built = (re.match(r"\d+\.\d+\.\d+", build.release) or [None])[0]
    version = args.version or (kernel_version(kernel) if kernel else None) or built
    triage.stable_tag("v" + version, tuple(int(part) for part in line.split(".")))
    if kernel and kernel_version(kernel) != version:
        raise SystemExit(f"the SBOM's kernel is {kernel_version(kernel)}, not {version}")
    if built != version:
        raise SystemExit(f"BUILD={build.path} is a {build.release} kernel, not {version}")
    kmods = kernel_modules(sbom)
    if kmods and not args.modules:
        raise SystemExit(f"the SBOM lists {len(kmods)} kmod-* packages: pass --modules, what the image installs "
                         "(its root, or `find /lib/modules/<release> -name '*.ko*'` run on the system), so code "
                         "built only into modules the image lacks, or outside the kernel tree, is told apart")
    if kmods:
        same_system(sbom, args.modules)
    data = Path(args.data)
    if not args.cached:
        triage.update_vulns(data / "vulns")
    vulns = triage.Vulns(data / "vulns")
    _, patch_dir = triage.line_series(line)
    out = Path(args.output) if args.output else data / f"{line}-v{version}" / "kernel.vex.cdx.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    if sbom is None:
        sbom = kernel_sbom(version)
        kernel = sbom["components"][0]
        (out.parent / "kernel.bom.cdx.json").write_text(json.dumps(sbom, indent=1) + "\n")
        print(f"wrote {out.parent / 'kernel.bom.cdx.json'} (the kernel alone)")
    listed = set()
    if args.findings:
        listed = listed_findings(triage.read(args.findings), kernel)
        if not listed:
            raise SystemExit(f"--findings {args.findings}: no CVE ids in it for {kernel['bom-ref']}")
    doc = document(vulns, build, line, version, patch_dir, kernel, sbom, listed, History(args.work, args.cached),
                   complete=complete)
    out.write_text(json.dumps(doc, indent=1) + "\n")
    states = collections.Counter(entry["analysis"]["state"] for entry in doc["vulnerabilities"])
    release = tuple(int(part) for part in line.split("."))
    number = triage.stable_tag("v" + version, release)
    beyond = [cid for cid in listed if cid in vulns.records
              and triage.standing(vulns.records[cid], release, number)[0] != "affected"]
    outside_tree = sum(1 for entry in doc["vulnerabilities"]
                       if entry["analysis"]["detail"].startswith("Built outside the kernel tree"))
    held_back = sum(1 for entry in doc["vulnerabilities"] if "Not stated not_affected" in entry["analysis"]["detail"])
    print(f"kernel {version} ({', '.join(f'{each.release} build at {triage.shown_path(each.path)}' for each in build.builds)}"
          + (f", {len(build.uninstalled)} sources only in modules the image lacks" if args.modules else "")
          + (f", {len(build.elsewhere)} files from {len(args.tree)} external builds" if args.tree else "")
          + f"): {len(doc['vulnerabilities'])} CVEs stated: "
          + ", ".join(f"{states[state]} {state}" for state in ("resolved", "not_affected", "in_triage"))
          + (f" ({outside_tree} built outside the kernel tree)" if outside_tree else ""))
    if held_back:
        print(f"  {held_back} not stated not_affected, but in_triage: an SBOM no one image's build describes, "
              "and --consumer-builds-complete not given (pass every consumer build of the line with it)")
    if listed:
        print(f"  {len(listed)} findings listed: {len(beyond)} outside the affected range, stated from the "
              f"records; {sum(1 for cid in listed if cid not in vulns.records)} without a kernel CNA record, "
              "left to a person")
    print(f"wrote {out}, affecting {kernel['bom-ref']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
