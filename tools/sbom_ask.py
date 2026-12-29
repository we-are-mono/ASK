"""Write one ASK release's CycloneDX SBOM, from the repository at its tag.

Everything is read from the commit with git (show, ls-tree), so any tag or
commit, whatever the checkout holds:

  linux             one component per line RELEASED_LINES names: the line's
                    recipe's LINUX_VERSION, the kernel's CPE
                    (cpe:2.3:o:linux:linux_kernel:<version>), purl
                    pkg:generic/linux@<version>, bom-ref linux@<version>,
                    licensed as linux-ask.inc says
  its pedigree      the line's series in its recipe's SRC_URI order, as the
                    patches CycloneDX models a component's changes to its
                    upstream with: of type backport where the patch's
                    message names the upstream commit it carries (`commit
                    <sha> upstream.`, read as kernel_cve_triage reads it),
                    resolving the defect that commit fixes, linked; of type
                    unofficial, ASK's own, otherwise. Each links to its file
                    at the release. The notes name the stable commit and
                    ASK's copy of NXP's SDK drivers, laid over it before the
                    series.
  cdx, ask_flowtable  the kernel modules (library), and
  ask-flowtable     the service that maintains ASK's flowtable (application),
                    each at the release's version, with purl
                    pkg:github/we-are-mono/ASK@<tag>#<directory>, the
                    repository at the release and the directory it is built
                    from (cdx for both modules, one Kbuild; flowtable),
                    licensed as its recipe says
  metadata.component  ask at the release's version, its released lines and
                    commit as properties

tools/kernel_vex.py states a line's kernel CVEs against this SBOM: it takes
the component carrying the kernel's CPE at a version of its line, so each
line's VEX affects that line's kernel (make kernel-vex LINE=<line>
SBOM=<this>).

The version is the release tag's, mono-<version>: --rev names the tag, or
the commit carries one. A commit carrying none is described from the newest
release tag before it (git describe: 1.7.5-6-g<abbrev>), and its purls and
links name the commit: such an SBOM is no release's, and says so.
"""

import argparse
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kernel_cve_triage as triage  # noqa: E402
import kernel_series  # noqa: E402
import kernel_vex  # noqa: E402
from ask_orch import kernel_line  # noqa: E402

REPOSITORY = "https://github.com/we-are-mono/ASK"
PURL = "pkg:github/we-are-mono/ASK@{}"
TAG = "mono-"
UPSTREAM = "https://git.kernel.org/linus/{}"
RECIPES = kernel_line.RECIPES
SHARED = f"{RECIPES}/linux-ask.inc"
SDK = "sdk/linux"
# ASK's own components: name, type, description, the directory of the
# recipe that builds it and the recipe's name, the source directory.
COMPONENTS = (
    ("cdx", "library", "ASK's DPAA1/FMan classifier and hardware offload backend (cdx.ko)",
     "meta-ask/recipes-ask/cdx", "cdx_*.bb", "cdx"),
    ("ask_flowtable", "library", "ASK's Linux flowtable adapter on the cdx backend (ask_flowtable.ko)",
     "meta-ask/recipes-ask/cdx", "cdx_*.bb", "cdx"),
    ("ask-flowtable", "application", "the service that installs and maintains the flowtable ASK offloads",
     "meta-ask/recipes-ask/flowtable", "ask-flowtable_*.bb", "flowtable"),
)


class Commit:
    """The repository at one commit, read with git."""

    def __init__(self, repo, rev):
        self.repo = Path(repo)
        result = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
                                capture_output=True, text=True, check=False)
        if result.returncode:
            raise SystemExit(f"{rev}: no such commit in {self.repo}")
        self.sha = result.stdout.strip()

    def git(self, *args):
        return kernel_series.git(self.repo, *args)

    def show(self, path):
        """A file's text at the commit, None where it has none."""
        result = subprocess.run(["git", "-C", str(self.repo), "show", f"{self.sha}:{path}"], capture_output=True,
                                check=False)
        return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else None

    def names(self, directory):
        """The names a directory holds at the commit."""
        listing = self.git("ls-tree", "--name-only", self.sha, *([f"{directory.rstrip('/')}/"] if directory else []))
        return [Path(line).name for line in listing.splitlines()]


def release(commit, rev):
    """The release a commit is: (version, its tag or None)."""
    tags = commit.git("tag", "--points-at", commit.sha, "--list", f"{TAG}*").split()
    named = rev.removeprefix("refs/tags/")
    if named in tags:
        return named[len(TAG):], named
    if len(tags) > 1:
        raise SystemExit(f"{commit.sha[:12]} carries the release tags {', '.join(tags)}: pass one")
    if tags:
        return tags[0][len(TAG):], tags[0]
    result = subprocess.run(["git", "-C", str(commit.repo), "describe", "--tags", "--match", f"{TAG}*", "--abbrev=12",
                             commit.sha], capture_output=True, text=True, check=False)
    if result.returncode:
        raise SystemExit(f"{commit.sha[:12]}: no release tag ({TAG}<version>) on it or before it to describe it from")
    return result.stdout.strip()[len(TAG):], None


def licenses(text):
    """A recipe's LICENSE as CycloneDX licenses: an SPDX id, or an
    expression with BitBake's & and | spelled AND and OR."""
    try:
        value = kernel_series.assignment(text or "", "LICENSE")
    except SystemExit:
        return None
    if re.fullmatch(r"[A-Za-z0-9.+-]+", value):
        return [{"license": {"id": value}}]
    return [{"expression": re.sub(r"\s*&\s*", " AND ", re.sub(r"\s*\|\s*", " OR ", value)).strip()}]


def subject(message):
    """A format-patch message's subject, unfolded, [PATCH] dropped."""
    match = re.search(r"^Subject:[ \t]*(.*(?:\n[ \t]+.*)*)", message, re.M)
    if not match:
        return None
    return re.sub(r"^\[PATCH[^\]]*\]\s*", "", re.sub(r"\n[ \t]+", " ", match.group(1))).strip()


def kernel(commit, line, ref):
    """A released line's kernel component, its series as its pedigree."""
    name = f"linux-ask_{line}.bb"
    recipe = commit.show(f"{RECIPES}/{name}")
    try:
        version = kernel_series.assignment(recipe, "LINUX_VERSION")
        stable = kernel_series.assignment(recipe, "KERNEL_SRCREV")
    except SystemExit as error:
        raise SystemExit(f"{name} at {commit.sha[:12]}: {error}")
    series = kernel_series.series(recipe)
    directory = f"patches/kernel/{line}"
    held = set(commit.names(directory))
    if missing := [patch for patch in series if patch not in held]:
        raise SystemExit(f"the {line} series lists {', '.join(missing)}, which {directory} at {commit.sha[:12]} lacks")
    patches = []
    for patch in series:
        message = commit.show(f"{directory}/{patch}").split("\n---\n", 1)[0]
        entry = {"type": "unofficial", "diff": {"url": f"{REPOSITORY}/blob/{ref}/{directory}/{patch}"}}
        if upstream := triage.upstream_commits(message):
            entry["type"] = "backport"
            entry["resolves"] = [{"type": "defect", "name": subject(message) or patch,
                                  "references": [UPSTREAM.format(sha) for sha in upstream]}]
        patches.append(entry)
    backports = sum(1 for entry in patches if entry["type"] == "backport")
    item = {"type": "operating-system", "name": "linux", "version": version, "bom-ref": f"linux@{version}",
            "cpe": kernel_vex.kernel_cpe(version), "purl": f"pkg:generic/linux@{version}"}
    if found := licenses(commit.show(SHARED)):
        item["licenses"] = found
    item["pedigree"] = {
        "patches": patches,
        "notes": (f"Linux {version}, stable commit {stable}, with ASK's copy of NXP's SDK drivers laid over it "
                  f"({SDK}, {REPOSITORY}/tree/{ref}/{SDK}), then ASK's {line} series: {len(patches)} patches, "
                  f"{backports} of them {'a backport' if backports == 1 else 'backports'} of upstream commits, "
                  "in the order the recipe applies them.")}
    return item


def own(commit, version, ref):
    """ASK's own components at the release."""
    found, top = [], set(commit.names(""))
    for name, kind, description, directory, recipe, source in COMPONENTS:
        if source not in top:
            raise SystemExit(f"{commit.sha[:12]} has no {source}/: no flowtable-era ASK release")
        item = {"type": kind, "name": name, "version": version, "bom-ref": f"{name}@{version}",
                "description": description, "purl": f"{PURL.format(ref)}#{source}"}
        recipes = sorted(entry for entry in commit.names(directory) if Path(entry).match(recipe))
        if recipes and (license_ := licenses(commit.show(f"{directory}/{recipes[-1]}"))):
            item["licenses"] = license_
        found.append(item)
    return found


def build(repo, rev):
    """The release's SBOM, and what it was built from."""
    commit = Commit(repo, rev)
    version, tag = release(commit, rev)
    ref = tag or commit.sha
    listed = commit.show("RELEASED_LINES")
    if listed is None:
        raise SystemExit(f"{rev} ({commit.sha[:12]}) has no RELEASED_LINES: a tag from before the trunk "
                         "(mono-1.0.0 to mono-1.3.1, 6.12 releases) or no ASK commit")
    lines = kernel_line.listed(listed)
    recipes = {name[len("linux-ask_"):-len(".bb")] for name in commit.names(RECIPES)
               if re.fullmatch(r"linux-ask_.+\.bb", name)}
    if unknown := sorted(set(lines) - recipes):
        raise SystemExit(f"RELEASED_LINES names {', '.join(unknown)}, which {commit.sha[:12]} has no kernel recipe for "
                         f"({', '.join(sorted(recipes)) or 'none'})")
    if not lines:
        raise SystemExit(f"RELEASED_LINES at {commit.sha[:12]} names no line")
    kernels = [kernel(commit, line, ref) for line in lines]
    components = kernels + own(commit, version, ref)
    subject_ = {"type": "application", "name": "ask", "version": version, "bom-ref": f"ask@{version}",
                "purl": PURL.format(ref), "externalReferences": [{"type": "vcs", "url": REPOSITORY}],
                "properties": [{"name": "ask:released-lines", "value": " ".join(lines)},
                               {"name": "ask:commit", "value": commit.sha}]}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.4", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": kernel_vex.stamp(), "tools": [{"vendor": "ASK", "name": "sbom_ask.py"}],
                        "component": subject_},
           "components": components}
    for line, item in zip(lines, kernels):
        if kernel_vex.kernel_component(bom, line) is not item:
            raise SystemExit(f"tools/kernel_vex.py would not pick the {line} kernel, {item['bom-ref']}")
    return bom, {"version": version, "tag": tag, "commit": commit.sha, "lines": lines}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=str(kernel_line.ROOT), help="the ASK repository (default: this one)")
    parser.add_argument("--rev", default="HEAD", help="the release tag, mono-<version>, or a commit (default: HEAD)")
    parser.add_argument("--output", help="where to write the SBOM (default: meta-ask/build/sbom/ask-<version>.cdx.json)")
    args = parser.parse_args(argv)
    bom, built = build(args.repo, args.rev)
    out = Path(args.output) if args.output else \
        kernel_line.ROOT / "meta-ask" / "build" / "sbom" / f"ask-{built['version']}.cdx.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=1) + "\n")
    what = built["tag"] or f"no release: {built['commit'][:12]} carries no release tag"
    print(f"ask {built['version']} ({what}, commit {built['commit'][:12]}): lines {', '.join(built['lines'])}")
    for line, item in zip(built["lines"], bom["components"]):
        patches = item["pedigree"]["patches"]
        backports = sum(1 for entry in patches if entry["type"] == "backport")
        print(f"  {line}: linux {item['version']}, {len(patches)} patches, {backports} of them "
              f"{'a backport' if backports == 1 else 'backports'}; bom-ref {item['bom-ref']}")
    print(f"  {', '.join(item['name'] for item in bom['components'][len(built['lines']):])} at "
          f"{bom['metadata']['component']['purl']}")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
