"""Triage a stable kernel range's CVEs against what a build compiles.

A stable bump and the ASK release it brings cost a long rig qualification, so
the order of work must keep a late CVE finding from forcing a rebuild after
it. Only one finding does: a network-reachable CVE whose fix is not in the
tree being qualified. A CVE id assigned late to a fix already in it changes
nothing. This sorts a line's stable range FROM..TO by the kernel CNA's records:

  mapped      every non-merge commit in FROM..TO, by its own SHA and by the
              upstream commit it names, against each record's git ranges and
              .dyad pairs; with each CVE's first fixed version per branch
  applicable  with BUILD (a built kernel tree, its .o and .*.o.cmd files): a
              fix touching a .c file the build compiled; a header-only fix
              that compiled code includes is flagged "header-only: check";
              a fix naming a file BUILD's tree lacks (a record names the
              mainline fix's paths, renamed or split since the line's
              release) is flagged "absent from the tree: check", not taken
              for uncompiled
  class       network: candidate remote, adjacent or local-config, or other,
              by the fixed files' paths (PATH_CLASSES): a first pass that a
              person confirms from each CVE's description and fix
  missing     CVEs whose records say TO is affected (introduced at or before
              it on this line) and that are fixed on another branch but not on
              this line at or before TO, nor by a backport the line's series
              carries; "new" when vulns.git published the record after FROM
              was tagged
  flags       CISA's KEV catalogue; files the line's series patches; files
              the SDK overlay replaces (NXP_SDK_PATHS: an upstream fix to
              them reaches the build only by hand, in sdk/linux)

Verdict: RELEASE NOW (exit 10) on an applicable candidate-remote CVE fixed in
the range, an applicable KEV entry, or a new applicable candidate-remote
missing fix; BATCH (exit 0) when the range fixes applicable CVEs that are none
of those; SKIP (exit 0) when it fixes none. Severity decides nothing: nearly
every stable release fixes some CVE the CNA rates High or Critical.

The CNA assigns a release's CVEs over days of review (vulns.git cve/review/),
so commits that touch compiled code without a CVE yet are counted: a range
triaged soon after its tag gets a provisional verdict.

Data lives under meta-ask/build/kernel-cve (ignored by git): vulns.git, a
shallow clone updated on every run with history back to FROM's tag; CISA's KEV
feed; and per run <line>-<TO>/ with the full TSV and JSON. Downloaded data is
parsed, never executed. The stable commits come from the kernel-series work
repository (tools/kernel_series.py), tags fetched into it as needed.

tools/kernel_vex.py reuses the records, the build filter and the series'
backports: affected() lists every CVE whose records put one stable release
in its affected range, and the VEX states a verdict for each.
"""

import argparse
import collections
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kernel_series  # noqa: E402
from ask_orch import kernel_line  # noqa: E402

ROOT = kernel_line.ROOT
DATA = ROOT / "meta-ask" / "build" / "kernel-cve"
VULNS_URL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_LIMIT = 64 << 20
EXIT_RELEASE_NOW = 10
RELEASE_NOW, BATCH, SKIP = "RELEASE NOW", "BATCH", "SKIP"
# How long the CNA's review of a stable release's commits takes, about.
CNA_LAG = datetime.timedelta(days=7)

# The kernel builds each line ships in. Every consumer compiles the line with
# its own configuration, none a superset of another (OpenWrt's 6.12 compiles
# bonding, dpaa2 and mptcp, which ASK's test image does not), so a triage
# filters against every one available, each a --build: code any of them
# compiles applies. A line listed here has no default build; the others
# default to their Yocto build, ASK's KASAN test image alone, which the
# report says is not every consumer's.
CONSUMER_BUILDS = {
    "6.12": "OpenWrt's build_dir/target-aarch64_generic_musl/linux-layerscape_armv8_64b/linux-6.12.<n> and "
            "Armbian's cache/sources/linux-kernel-worktree/6.12__<family>__arm64",
    "6.18": "VyOS's kernel tree as its build leaves it (include/config/kernel.release <version>-vyos), "
            "beside the Yocto build",
}
PRODUCTION_BUILD = {"6.12": CONSUMER_BUILDS["6.12"]}
YOCTO_BUILD = "work/*/linux-ask/*/build"

REMOTE = "network: candidate remote"
ADJACENT = "network: adjacent"
LOCAL = "network: local-config"
OTHER = "other"
RANK = {OTHER: 0, LOCAL: 1, ADJACENT: 2, REMOTE: 3}

# Who reaches a fixed file, by its path; the longest matching prefix wins.
#   remote        the packet receive, forward and transmit paths a router
#                 runs: the stack (IP tunnels, GRO and the ESP/UDP offloads
#                 live in net/ipv4 and net/ipv6), netfilter, bridge, VLAN,
#                 IPsec, qdiscs, PPP, WireGuard, the board's DPAA/FMan drivers
#   adjacent      the radio stacks, reached from radio range
#   local-config  what only local configuration reaches: netlink, socket
#                 options, BPF, tc's configuration API, sysctl and diag dumps,
#                 NFQUEUE, tun/tap, packet/unix/XDP sockets, kTLS, Bluetooth
#                 management
# Anything else is "other". Packet-path files carry socket and setup code too,
# so "remote" overcounts by design: it holds every CVE a hand reading finds
# remote, and some it finds local. The CNA's own CVSS vector, where it has
# one, moves an AV:L or AV:P fix to local-config.
PATH_CLASSES = {
    "net/core/": REMOTE,
    "net/ethernet/": REMOTE,
    "net/ipv4/": REMOTE,
    "net/ipv6/": REMOTE,
    "net/netfilter/": REMOTE,
    "net/bridge/": REMOTE,
    "net/8021q/": REMOTE,
    "net/xfrm/": REMOTE,
    "net/sched/": REMOTE,
    "net/llc/": REMOTE,
    "net/802/": REMOTE,
    "drivers/net/ppp/": REMOTE,
    "drivers/net/wireguard/": REMOTE,
    "drivers/net/ethernet/freescale/dpaa/": REMOTE,
    "drivers/net/ethernet/freescale/fman/": REMOTE,
    "drivers/net/ethernet/freescale/sdk_dpaa/": REMOTE,
    "drivers/net/ethernet/freescale/sdk_fman/": REMOTE,
    "drivers/staging/fsl_qbman/": REMOTE,
    "drivers/soc/fsl/qbman/": REMOTE,
    "include/net/": REMOTE,
    "include/linux/skbuff.h": REMOTE,
    "include/linux/netdevice.h": REMOTE,
    "include/linux/netfilter": REMOTE,
    "include/uapi/linux/netfilter": REMOTE,
    "include/linux/if_vlan.h": REMOTE,
    "include/linux/if_pppox.h": REMOTE,
    "include/linux/ip.h": REMOTE,
    "include/linux/ipv6.h": REMOTE,
    "include/linux/tcp.h": REMOTE,
    "include/linux/udp.h": REMOTE,
    "net/bluetooth/": ADJACENT,
    "net/wireless/": ADJACENT,
    "net/mac80211/": ADJACENT,
    "drivers/bluetooth/": ADJACENT,
    "drivers/net/wireless/": ADJACENT,
    "include/net/bluetooth/": ADJACENT,
    "include/net/cfg80211.h": ADJACENT,
    "include/net/mac80211.h": ADJACENT,
    "net/core/bpf_sk_storage.c": LOCAL,
    "net/core/dev_ioctl.c": LOCAL,
    "net/core/drop_monitor.c": LOCAL,
    "net/core/filter.c": LOCAL,
    "net/core/lwt_bpf.c": LOCAL,
    "net/core/net-sysfs.c": LOCAL,
    "net/core/net_namespace.c": LOCAL,
    "net/core/netdev-genl": LOCAL,
    "net/core/netpoll.c": LOCAL,
    "net/core/pktgen.c": LOCAL,
    "net/core/rtnetlink.c": LOCAL,
    "net/core/scm.c": LOCAL,
    "net/core/skmsg.c": LOCAL,
    "net/core/sock_diag.c": LOCAL,
    "net/core/sock_map.c": LOCAL,
    "net/core/sock_reuseport.c": LOCAL,
    "net/core/sysctl_net_core.c": LOCAL,
    "net/core/xdp.c": LOCAL,
    "net/ipv4/bpf_tcp_ca.c": LOCAL,
    "net/ipv4/inet_diag.c": LOCAL,
    "net/ipv4/ip_sockglue.c": LOCAL,
    "net/ipv4/raw_diag.c": LOCAL,
    "net/ipv4/sysctl_net_ipv4.c": LOCAL,
    "net/ipv4/tcp_bpf.c": LOCAL,
    "net/ipv4/tcp_diag.c": LOCAL,
    "net/ipv4/udp_bpf.c": LOCAL,
    "net/ipv4/udp_diag.c": LOCAL,
    "net/ipv6/ipv6_sockglue.c": LOCAL,
    "net/ipv6/sysctl_net_ipv6.c": LOCAL,
    "net/netfilter/ipvs/ip_vs_ctl.c": LOCAL,
    "net/netfilter/nf_conntrack_netlink.c": LOCAL,
    "net/netfilter/nf_queue.c": LOCAL,
    "net/netfilter/nf_sockopt.c": LOCAL,
    "net/netfilter/nf_tables_api.c": LOCAL,
    "net/netfilter/nfnetlink": LOCAL,
    "net/netfilter/x_tables.c": LOCAL,
    "net/bridge/br_ioctl.c": LOCAL,
    "net/bridge/br_mdb.c": LOCAL,
    "net/bridge/br_netlink": LOCAL,
    "net/bridge/br_sysfs": LOCAL,
    "net/8021q/vlan_netlink.c": LOCAL,
    "net/xfrm/xfrm_compat.c": LOCAL,
    "net/xfrm/xfrm_user.c": LOCAL,
    "net/sched/act_api.c": LOCAL,
    "net/sched/cls_api.c": LOCAL,
    "net/sched/sch_api.c": LOCAL,
    "drivers/net/wireguard/netlink.c": LOCAL,
    "net/bluetooth/hci_debugfs.c": LOCAL,
    "net/bluetooth/hci_sock.c": LOCAL,
    "net/bluetooth/mgmt": LOCAL,
    "drivers/net/tap.c": LOCAL,
    "drivers/net/tun.c": LOCAL,
    "net/bpf/": LOCAL,
    "net/compat.c": LOCAL,
    "net/devlink/": LOCAL,
    "net/ethtool/": LOCAL,
    "net/key/": LOCAL,
    "net/netlink/": LOCAL,
    "net/packet/": LOCAL,
    "net/socket.c": LOCAL,
    "net/tls/": LOCAL,
    "net/unix/": LOCAL,
    "net/xdp/": LOCAL,
    "include/linux/bpf": LOCAL,
    "include/linux/filter.h": LOCAL,
    "include/linux/skmsg.h": LOCAL,
    "include/net/genetlink.h": LOCAL,
    "include/net/netlink.h": LOCAL,
    "include/net/sock_reuseport.h": LOCAL,
    "include/net/xdp": LOCAL,
}

CODE = (".c", ".S", ".rs")
# Kbuild objects that are host programs or the initramfs, not the kernel.
HOST_OBJECTS = ("scripts/", "tools/", "usr/", "samples/")
# How a backport names the upstream commit it carries: stable's "commit <sha>
# upstream." and "[ Upstream commit <sha> ]", a cherry-pick's trailer, and
# "Backport of upstream commit: <sha>". A commit cited in prose is not one.
UPSTREAM = (
    re.compile(r"^\s*commit ([0-9a-f]{40}) upstream", re.I | re.M),
    re.compile(r"\[\s*upstream commit ([0-9a-f]{12,40})\s*\]", re.I),
    re.compile(r"\(cherry[ -]picked from commit ([0-9a-f]{12,40})\)", re.I),
    re.compile(r"^\s*(?:backport of )?upstream commit:?\s+([0-9a-f]{12,40})\b", re.I | re.M),
)
SHA = re.compile(r"[0-9a-f]{40}")
RS, FS = "\x1e", "\x1f"


def git(repo, *args, check=True):
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if check and result.returncode:
        raise SystemExit(f"git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode(errors="replace")


def read(path):
    try:
        return Path(path).read_text(errors="replace")
    except (FileNotFoundError, NotADirectoryError):
        return ""


def listed(value):
    return value if isinstance(value, list) else []


# Versions --------------------------------------------------------------------

def version(text):
    """A kernel version as (mainline release, stable number or None, rc or
    None): 6.12.121 is ((6, 12), 121, None), 7.4-rc4 ((7, 4), None, 4).
    None for anything else, the .dyad's "0" among them."""
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-rc(\d+))?", text)
    if not match:
        return None
    numbers = [int(group) for group in match.groups()[:4] if group is not None]
    rc = int(match.group(5)) if match.group(5) else None
    split = 3 if numbers[:2] == [2, 6] else 2  # 2.6.N was a mainline release
    rest = numbers[split:]
    return tuple(numbers[:split]), (rest[0] if rest else None), rc


def order(text):
    parsed = version(text)
    if parsed is None:
        return ((), -1, -1)
    release, stable, rc = parsed
    return release, -1 if stable is None else stable, 1 << 30 if rc is None else rc


def branch(text):
    parsed = version(text)
    if parsed is None:
        return None
    return "mainline" if parsed[1] is None else ".".join(map(str, parsed[0]))


def reaches(text, line, number):
    """Whether a version is in the tree of line's stable release `number`: a
    mainline release up to the line's own, or a stable release of the line up
    to `number`. A .dyad's "0" (the start of history) is in every tree."""
    if text == "0":
        return True
    parsed = version(text)
    if parsed is None:
        return False
    release, stable, _ = parsed
    if stable is None:
        return release <= line
    return release == line and stable <= number


def fixed_in(pairs):
    """Each branch's first fixed version, from a record's .dyad pairs."""
    first = {}
    for _, _, fixed, _ in pairs:
        name = branch(fixed)
        if name and (name not in first or order(fixed) < order(first[name])):
            first[name] = fixed
    return first


def stable_tag(tag, line):
    """The stable number of a tag of the line (v6.12.121 is 121)."""
    parsed = version(tag[1:]) if tag.startswith("v") else None
    if not parsed or parsed[0] != line or parsed[1] is None:
        raise SystemExit(f"{tag}: not a stable tag of {'.'.join(map(str, line))} (v<line>.<n>)")
    return parsed[1]


# The kernel CNA's records ----------------------------------------------------

def dyad_pairs(text):
    """A .dyad's vulnerable:fixed pairs as (version, sha, version, sha)."""
    pairs = []
    for raw in text.splitlines():
        entry = raw.strip()
        if entry and not entry.startswith("#"):
            parts = entry.split(":")
            if len(parts) == 4:
                pairs.append(tuple(parts))
    return pairs


def cvss(text, cna):
    """The CNA's CVSS vector and score: vulns.git's .cvss file first, the
    record's metrics after; the score only where both name one vector."""
    first = text.split("\n", 1)[0].split()
    vector = first[1] if len(first) >= 2 and first[1].startswith("CVSS:") else None
    score = None
    for metric in listed(cna.get("metrics")):
        for key, value in (metric.items() if isinstance(metric, dict) else ()):
            if key.startswith("cvss") and isinstance(value, dict):
                vector = vector or value.get("vectorString")
                if value.get("vectorString") == vector:
                    score = value.get("baseScore")
    return {"vector": vector, "score": score}


def record(directory, cid):
    """One published CVE: what the triage needs of its JSON record and its
    .sha1, .dyad and .cvss files; None if the record does not parse."""
    try:
        data = json.loads(read(directory / f"{cid}.json"))
    except ValueError:
        return None
    containers = data.get("containers") if isinstance(data, dict) else None
    cna = containers.get("cna") if isinstance(containers, dict) else None
    if not isinstance(cna, dict):
        return None
    description = next((entry.get("value", "") for entry in listed(cna.get("descriptions"))
                        if isinstance(entry, dict) and str(entry.get("lang", "")).startswith("en")), "")
    files, fixes = set(), set()
    for affected in listed(cna.get("affected")):
        if not isinstance(affected, dict):
            continue
        files.update(name for name in listed(affected.get("programFiles")) if isinstance(name, str))
        for entry in listed(affected.get("versions")):
            if isinstance(entry, dict) and entry.get("versionType") == "git" \
                    and SHA.fullmatch(str(entry.get("lessThan", ""))):
                fixes.add(entry["lessThan"])
    fixes.update(sha for sha in read(directory / f"{cid}.sha1").split() if SHA.fullmatch(sha))
    pairs = dyad_pairs(read(directory / f"{cid}.dyad"))
    fixes.update(pair[3] for pair in pairs if SHA.fullmatch(pair[3]))
    fixes.discard("0" * 40)
    return {"title": str(cna.get("title", "")), "description": str(description)[:600],
            "files": sorted(files), "fixes": sorted(fixes), "dyad": pairs,
            "cvss": cvss(read(directory / f"{cid}.cvss"), cna)}


class Vulns:
    """The kernel CNA's published records, indexed by every commit they name;
    the rejected ones' commits; and the commits proposed in open reviews."""

    def __init__(self, root):
        self.root = Path(root)
        published = self.root / "cve" / "published"
        if not published.is_dir():
            raise SystemExit(f"{self.root}: no cve/published, not a vulns.git checkout")
        self.records, self.by_sha, self.by_prefix = {}, {}, {}
        for year in sorted(path for path in published.iterdir() if path.is_dir()):
            for path in sorted(year.glob("CVE-*.json")):
                entry = record(year, path.stem)
                if entry is None:
                    print(f"warning: {path}: unreadable record, skipped", file=sys.stderr)
                    continue
                self.records[path.stem] = entry
                for sha in entry["fixes"]:
                    self.by_sha.setdefault(sha, set()).add(path.stem)
                    self.by_prefix.setdefault(sha[:12], set()).add(path.stem)
        self.rejected = {sha[:12] for path in (self.root / "cve" / "rejected").glob("*/*.sha1")
                         for sha in read(path).split() if SHA.fullmatch(sha)}
        self.proposed = {}
        review = self.root / "cve" / "review" / "proposed"
        for path in sorted(review.iterdir()) if review.is_dir() else ():
            for line in read(path).splitlines():
                match = re.match(r"\s*([0-9a-f]{12,40})\b", line)
                if match:
                    self.proposed.setdefault(match.group(1)[:12], set()).add(path.name.split("-")[0])
        self.batches = sorted({name for names in self.proposed.values() for name in names}, key=order_batch)

    def cves(self, sha):
        if len(sha) == 40 and sha in self.by_sha:
            return self.by_sha[sha]
        return self.by_prefix.get(sha[:12], set())


def order_batch(name):
    return order(name[1:] if name.startswith("v") else name)


def update_vulns(path, since=None):
    """vulns.git, shallow: with its history back to `since`; without a date,
    a new clone holds the last commit only and an update keeps the history
    the checkout has (a fetch without a depth moves no shallow boundary)."""
    depth = [f"--shallow-since={since:%Y-%m-%d}"] if since else []
    reach = f"history since {since:%Y-%m-%d}" if since else "current records"
    if not (path / ".git").exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"cloning {VULNS_URL} ({reach})")
        result = subprocess.run(["git", "clone", "-q", "--single-branch", "--no-tags",
                                 *(depth or ["--depth=1"]), VULNS_URL, str(path)], check=False)
        if result.returncode:
            raise SystemExit(f"cloning {VULNS_URL} failed; nothing to triage against")
        return
    print(f"updating {path} ({reach})")
    git(path, "fetch", "-q", "--no-tags", *depth, VULNS_URL, "HEAD")
    git(path, "reset", "-q", "--hard", "FETCH_HEAD")


def published_since(path, since):
    """The CVE ids whose records vulns.git added after `since`; None when its
    history does not reach back that far."""
    if not (Path(path) / ".git").exists():
        return None
    boundary = read(Path(path) / git(path, "rev-parse", "--git-path", "shallow").strip()).split()
    for commit in boundary:
        if int(git(path, "log", "-1", "--format=%ct", commit).strip()) >= since.timestamp():
            return None
    names = git(path, "log", f"--since={since.isoformat()}", "--no-renames", "--diff-filter=A",
                "--name-only", "--format=", "HEAD", "--not", *boundary, "--", "cve/published")
    return {Path(name).stem for name in names.split() if name.endswith(".json")}


def update_kev(path):
    """CISA's KEV feed, replaced only by a download that parses."""
    print(f"downloading {KEV_URL}")
    request = urllib.request.Request(KEV_URL, headers={"User-Agent": "kernel-cve-triage"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            body = response.read(KEV_LIMIT + 1)
    except OSError as error:
        raise SystemExit(f"KEV download failed: {error}")
    if len(body) > KEV_LIMIT:
        raise SystemExit(f"KEV download exceeds {KEV_LIMIT} bytes; refused")
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_bytes(body)
    load_kev(partial)
    partial.replace(path)


def load_kev(path):
    """The CVE ids in CISA's KEV catalogue, and its version."""
    try:
        feed = json.loads(Path(path).read_bytes())
    except (OSError, ValueError) as error:
        raise SystemExit(f"{path}: {error}")
    entries = feed.get("vulnerabilities") if isinstance(feed, dict) else None
    if not isinstance(entries, list):
        raise SystemExit(f"{path}: not CISA's KEV feed")
    ids = {entry["cveID"] for entry in entries
           if isinstance(entry, dict) and isinstance(entry.get("cveID"), str)}
    return ids, str(feed.get("catalogVersion", "?"))


# The stable range ------------------------------------------------------------

def fetch(repo, tag):
    """A stable tag into the work repository: from the kas download cache's
    mirror when it has it, else from kernel.org."""
    if kernel_series.has(repo, tag):
        return
    sources = []
    mirror = kernel_series.download_dir()
    if mirror and (mirror / kernel_series.STABLE_MIRROR).is_dir():
        sources.append(str(mirror / kernel_series.STABLE_MIRROR))
    sources.append(kernel_series.STABLE_URL)
    for source in sources:
        print(f"fetching {tag} from {source}")
        git(repo, "-c", "gc.auto=0", "-c", "maintenance.auto=false", "fetch", "-q", "--no-tags",
            source, f"refs/tags/{tag}:refs/tags/{tag}", check=False)
        if kernel_series.has(repo, tag):
            return
    raise SystemExit(f"{tag}: not found in {' or '.join(sources)}")


def upstream_commits(message):
    """The upstream commits a stable commit's message names, in order."""
    found = []
    for pattern in UPSTREAM:
        for sha in pattern.findall(message):
            if sha.lower() not in found:
                found.append(sha.lower())
    return found


def stable_commits(repo, start, end):
    """Each non-merge commit of start..end: its SHA, subject, the upstream
    commits it names and the files it changes, each with its status."""
    raw = git(repo, "log", "--no-merges", "--no-renames", "--name-status",
              f"--format={RS}%H{FS}%B{FS}", f"{start}..{end}")
    commits = []
    for chunk in raw.split(RS)[1:]:
        sha, message, names = chunk.split(FS, 2)
        files = {}
        for line in names.strip().splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                files[parts[-1]] = parts[0][:1]
        commits.append({"sha": sha, "subject": message.split("\n", 1)[0],
                        "upstream": upstream_commits(message), "files": files})
    return commits


def tag_date(repo, tag):
    stamp = git(repo, "log", "-1", "--format=%ct", f"{tag}^{{commit}}").strip()
    return datetime.datetime.fromtimestamp(int(stamp), datetime.timezone.utc)


# What a build compiled -------------------------------------------------------

MODULE_FILE = re.compile(r"\.(?:ko(?:\.(?:gz|xz|zst))?|mod)$")
SOURCE_LINE = re.compile(r"^source_\S+\s*:=\s*(\S+)", re.M)
DEPS_LINE = re.compile(r"^deps_\S+\s*:=\s*\\?\n((?:.*\\\n)*.*)", re.M)


def module_name(name):
    """A module's name from its file (.ko, compressed or not, or Kbuild's
    .mod), a dash read as an underscore as modprobe reads it."""
    return MODULE_FILE.sub("", os.path.basename(name)).replace("-", "_")


def dependencies(text):
    """The files a .o.cmd's deps_ line says its object read."""
    match = DEPS_LINE.search(text)
    return [token for token in (match.group(1).replace("\\\n", " ").split() if match else ())
            if not token.startswith("$(") and not token.endswith(")")]


def kbuild_files(path, modules):
    """A Kbuild tree's command files, as (target, text): every object's, and
    any other naming a source it was made from (a linker script's .lds.S);
    and with `modules` its module lists, {module: the objects its .mod
    names}."""
    entries, found = [], {}
    for directory, subdirs, names in os.walk(path):
        subdirs[:] = [name for name in subdirs if name != ".git"]
        relative = os.path.relpath(directory, path)
        relative = "" if relative == "." else relative + "/"
        for name in names:
            if (relative + name).startswith(HOST_OBJECTS):
                continue
            if name.startswith(".") and name.endswith(".cmd"):
                text = read(os.path.join(directory, name))
                if name.endswith(".o.cmd") or SOURCE_LINE.search(text):
                    entries.append((relative + name[1:-4], text))
            elif modules and name.endswith(".mod") and not name.startswith("."):
                found[module_name(name)] = read(os.path.join(directory, name)).split()
    return entries, found


OBJ_LINE = re.compile(r"^[ \t]*obj-[^\s:+?=]*[ \t]*[:+?]?=(.*)$", re.M)


def kbuild_modules(source):
    """Every object the kernel's own Kbuild files list (obj-... += name.o),
    by module name: the directories listing it."""
    defined = {}
    for directory, subdirs, names in os.walk(source):
        relative = os.path.relpath(directory, source)
        subdirs[:] = [name for name in subdirs if name != ".git"
                      and not (name if relative == "." else f"{relative}/{name}").startswith(
                          ("scripts", "tools", "Documentation", "samples", "usr"))]
        for name in names:
            if name in ("Makefile", "Kbuild"):
                text = read(os.path.join(directory, name)).replace("\\\n", " ")
                for match in OBJ_LINE.finditer(text):
                    for token in match.group(1).split():
                        if token.endswith(".o"):
                            defined.setdefault(module_name(token[:-2]), set()).add(os.path.normpath(relative))
    return {name: sorted(dirs) for name, dirs in defined.items()}


def apk_origins(modules, release):
    """The module files an image root's apk database records, by module
    name: the origin of the package installing each ({} without one)."""
    database = Path(modules) / "lib" / "apk" / "db" / "installed"
    origins, origin, folder = {}, "", ""
    for line in read(database).splitlines() if database.is_file() else ():
        if line.startswith("P:"):
            origin, folder = "", ""
        elif line.startswith("o:"):
            origin = line[2:].strip()
        elif line.startswith("F:"):
            folder = line[2:].strip()
        elif line.startswith("R:") and folder.startswith(f"lib/modules/{release}") and MODULE_FILE.search(line):
            origins[module_name(line[2:].strip())] = origin
    return origins


def installed_modules(path, release):
    """The modules an image installs: from its root (lib/modules/<release>
    in it), a module directory, or a file of module paths or names, one per
    line (`find /lib/modules/<release> -name '*.ko*'` on the system). They
    must be the ones the system the SBOM describes installs; lsmod will not
    do, as it lists only the modules loaded."""
    path = Path(path)
    if path.is_dir():
        base = path
        if (path / "lib" / "modules").is_dir():
            base = path / "lib" / "modules" / release
            if not base.is_dir():
                raise SystemExit(f"MODULES={path}: no lib/modules/{release}, the BUILD kernel's")
        names = [module_name(file.name) for file in base.rglob("*") if MODULE_FILE.search(file.name)
                 and not file.name.endswith(".mod")]
    elif path.is_file():
        names = [module_name(line.split()[0]) for line in read(path).splitlines() if line.strip()]
    else:
        raise SystemExit(f"MODULES={path}: no such file or directory")
    found = {name for name in names if name}
    if not found:
        raise SystemExit(f"MODULES={path}: no modules in it")
    return found


class Build:
    """What a built kernel tree compiled, from its Kbuild .*.cmd files: the
    sources, and every file (header or #included .c) their targets read.
    Only what a command file names counts: code a build reads otherwise (a
    firmware blob, a host program under scripts/) never counts as compiled.
    `source` is the tree the sources were compiled from; it must still hold
    them, so a file the tree lacks is told from one it does not compile.

    `trees` are external module builds (M=, such as OpenWrt's backports),
    each "DIR" or "DIR=<kernel path>": what they compile is kernel code from
    outside the kernel tree, so `elsewhere` maps each file of theirs a target
    read (source or header of their own) to the tree's name, under the
    kernel path given. A tree laid out as the kernel is (backports) needs
    none; one with none of its sources under a top-level directory of the
    kernel's tree (mt76, flat) is refused without one, as its paths would
    match no kernel path. The kernel's headers their objects read count as
    read.

    With `modules` (what installed_modules reads), the objects of a module
    the image does not install count as not compiled: Kbuild's <module>.mod
    files name each module's objects, an object in none is built in, and
    one an installed module lists too stays. Every installed module must be
    built in the kernel tree or a given tree, or be declared in `out_of_tree`
    (modules that hold no upstream kernel code), or the build is refused.
    A declared name the kernel's own Kbuild lists an object of (cfg80211,
    built from backports) is refused too, unless the image root's apk
    database says ASK's feed installs it (cdx, beside the AMD CDX bus's) or
    `overrides` gives the reason it is another module; `self.overrides`
    keeps each such reason with the directories listing the name.
    `uninstalled` maps each kernel source left out to its module."""

    def __init__(self, path, line, modules=None, trees=(), out_of_tree=(), overrides=None):
        self.path = Path(path)
        if not self.path.is_dir():
            raise SystemExit(f"BUILD={path}: no such directory")
        if not (self.path / "vmlinux").is_file():
            raise SystemExit(f"BUILD={path}: no vmlinux, so the build is unfinished or cleaned "
                             "and what it compiled would be undercounted")
        self.release = read(self.path / "include" / "config" / "kernel.release").strip()
        if not self.release.startswith(line + "."):
            raise SystemExit(f"BUILD={path} is a {self.release or 'unknown'} kernel, not {line}")
        self.kasan = "CONFIG_KASAN=y" in read(self.path / ".config").splitlines()
        self.sources, self.headers, self.uninstalled, self.elsewhere = {}, {}, {}, {}
        entries, mods = kbuild_files(self.path, modules is not None)
        roots = self.roots(entries)
        prefixes = self.prefixes(self.path, roots)
        # The sources as the build compiled them: the tree an out-of-tree
        # build names most, else (an in-tree build) the build directory.
        self.source = next((Path(root) for root, _ in roots.most_common() if os.path.isdir(root)), self.path)
        if not (self.source / "Kconfig").is_file():
            raise SystemExit(f"BUILD={path}: its sources are not at {self.source} (no Kconfig there), so a file "
                             "the tree lacks could not be told from one it does not compile")
        top = {entry.name for entry in self.source.iterdir() if entry.is_dir()}
        external = []
        for given in map(str, trees):
            location, _, place = given.partition("=")
            tree, place = Path(location), os.path.normpath(place) if place else ""
            if not tree.is_dir():
                raise SystemExit(f"--tree {tree}: no such directory")
            found, tree_mods = kbuild_files(tree, modules is not None)
            if not found:
                raise SystemExit(f"--tree {tree}: no Kbuild .*.o.cmd files, not a module build")
            tree_prefixes = self.prefixes(tree, self.roots(found))
            own = []
            for _, text in found:
                source = SOURCE_LINE.search(text)
                name = self.within(source.group(1), tree_prefixes) if source else None
                if name:
                    own.append(name)
            own.sort()
            if place and place.split("/")[0] not in top:
                raise SystemExit(f"--tree {given}: {place} is under no top-level directory of the kernel's tree")
            if not place and own and not any(name.split("/")[0] in top for name in own):
                raise SystemExit(f"--tree {tree}: none of its sources ({', '.join(own[:4])}) is under a top-level "
                                 "directory of the kernel's tree, so their paths would match no kernel path: give "
                                 f"the one they belong under, --tree {tree}=<kernel path>")
            external.append((tree, found, tree_mods, tree_prefixes, place))
        overrides = {module_name(name): reason for name, reason in (overrides or {}).items()}
        declared = {module_name(name) for name in out_of_tree} | set(overrides)
        self.overrides = {}
        if declared:
            defined = kbuild_modules(self.source)
            origins = apk_origins(modules, self.release) if modules is not None else {}
            refused = []
            for name in sorted(declared & set(defined)):
                origin = origins.get(name, "")
                if name in overrides:
                    self.overrides[name] = (overrides[name], defined[name])
                elif origin.startswith("feeds/base/ask/"):
                    self.overrides[name] = (f"its package comes from ASK's feed ({origin})", defined[name])
                else:
                    refused.append(f"{name} ({', '.join(f'{directory}/Makefile' for directory in defined[name])})")
            if refused:
                raise SystemExit(f"--out-of-tree {', '.join(refused)}: the kernel's own Kbuild lists an object of "
                                 "that name, so the module may be upstream code built outside BUILD. Pass the tree "
                                 "that built it (--tree), or, where it is another module of the same name, "
                                 "--out-of-tree-override <name>=<why>")
        if modules is not None:
            installed = installed_modules(modules, self.release)
            built = set(mods).union(*(tree_mods for _, _, tree_mods, _, _ in external))
            unbuilt = sorted(installed - built - declared)
            if unbuilt:
                raise SystemExit(f"{len(unbuilt)} installed modules were built in none of the trees given: "
                                 f"{', '.join(unbuilt)}. Pass the external build of each (--tree), or declare "
                                 "those that hold no upstream kernel code (--out-of-tree)")
            entries = self.installed_only(entries, mods, installed, prefixes, record=True)
            external = [(tree, self.installed_only(found, tree_mods, installed, tree_prefixes), tree_mods,
                         tree_prefixes, place) for tree, found, tree_mods, tree_prefixes, place in external]
        for obj, text in entries:
            source = SOURCE_LINE.search(text)
            if source:
                self.sources.setdefault(self.normal(source.group(1), prefixes), []).append(obj)
            for token in dependencies(text):
                name = self.normal(token, prefixes)
                self.headers[name] = self.headers.get(name, 0) + 1
        if not self.sources:
            raise SystemExit(f"BUILD={path}: no Kbuild .*.o.cmd files")
        for tree, found, _, tree_prefixes, place in external:
            for obj, text in found:
                source = SOURCE_LINE.search(text)
                for token, compiled in ([(source.group(1), True)] if source else []) \
                        + [(token, False) for token in dependencies(text)]:
                    own = self.within(token, tree_prefixes)
                    if own is not None or (compiled and not token.startswith("/")):
                        own = own or os.path.normpath(token)
                        self.elsewhere[os.path.normpath(f"{place}/{own}") if place else own] = tree.name
                        continue
                    # A relative path an external build read is the kernel
                    # build's, as make -C <kernel> M=<tree> runs from there.
                    name = self.within(token, prefixes) or (None if token.startswith("/") else os.path.normpath(token))
                    if name and compiled:
                        self.sources.setdefault(name, []).append(f"{tree.name}:{obj}")
                    elif name:
                        self.headers[name] = self.headers.get(name, 0) + 1
        self.dirs = {os.path.dirname(name) for name in self.sources}
        self.uninstalled = {name: module for name, module in self.uninstalled.items() if name not in self.sources}
        self.builds, self.releases, self.described = [self], [self.release], f"the {self.release} build"

    def present(self, name):
        """Whether the kernel's source tree holds a file."""
        return (self.source / name).exists()

    def installed_only(self, entries, mods, installed, prefixes, record=False):
        """The entries less the objects of modules not installed, an object
        an installed module also lists kept."""
        keep = {self.normal(obj, prefixes) for name, objects in mods.items() if name in installed for obj in objects}
        owner = {self.normal(obj, prefixes): name for name, objects in mods.items() if name not in installed
                 for obj in objects}
        kept = []
        for obj, text in entries:
            if obj in owner and obj not in keep:
                source = SOURCE_LINE.search(text)
                if record and source:
                    self.uninstalled[self.normal(source.group(1), prefixes)] = owner[obj]
            else:
                kept.append((obj, text))
        return kept

    @staticmethod
    def roots(entries):
        """The absolute source trees an out-of-tree build's .cmd files name,
        each with the count of sources it holds."""
        found = collections.Counter()
        for obj, text in entries:
            source = re.search(r"^source_\S+\s*:=\s*(/\S+)", text, re.M)
            if source:
                tail = os.path.join(os.path.dirname(obj), os.path.basename(source.group(1)))
                if source.group(1).endswith("/" + tail):
                    found[source.group(1)[:-len(tail)]] += 1
        return found

    @staticmethod
    def prefixes(base, roots):
        """Where a build found its sources: its directory, and for an
        out-of-tree build the source trees its .cmd files name."""
        found = {os.path.realpath(base) + "/", str(base).rstrip("/") + "/", *roots}
        return sorted(found, key=len, reverse=True)

    @staticmethod
    def within(name, prefixes):
        for prefix in prefixes:
            if name.startswith(prefix):
                return os.path.normpath(name[len(prefix):])
        return None

    @classmethod
    def normal(cls, name, prefixes):
        inside = cls.within(name, prefixes)
        if inside is not None:
            return inside
        return name if name.startswith("/") else os.path.normpath(name)


class Builds:
    """Several builds of one line, read as one: each consumer compiles the
    line with its own configuration, so code any of them compiles (a
    source, an #included file, a directory a new file would join) counts as
    compiled, and a file is present where any tree holds it. The first is
    the build the version and the series are judged against: its release,
    the sources a series patch is credited from, the modules and external
    trees it was read with; the others, of any stable release of the line,
    count for what they compile. Code only in modules the first's image
    leaves out stays out unless another build compiles it."""

    def __init__(self, builds):
        self.builds = list(builds)
        first = self.builds[0]
        self.path, self.release, self.source, self.kasan = first.path, first.release, first.source, first.kasan
        self.sources, self.headers, self.elsewhere, self.overrides = {}, {}, {}, {}
        for build in self.builds:
            for name, objects in build.sources.items():
                self.sources.setdefault(name, []).extend(objects)
            for name, count in build.headers.items():
                self.headers[name] = self.headers.get(name, 0) + count
            for name, tree in build.elsewhere.items():
                self.elsewhere.setdefault(name, tree)
            self.overrides.update(build.overrides)
        self.dirs = set().union(*(build.dirs for build in self.builds))
        self.uninstalled = {name: module for name, module in first.uninstalled.items() if name not in self.sources}
        self.releases = [build.release for build in self.builds]
        self.described = (f"the {first.release} build and the {', '.join(self.releases[1:])} "
                          f"build{'s' if len(self.builds) > 2 else ''} beside it")

    def present(self, name):
        return any(build.present(name) for build in self.builds)


def applicability(files, build):
    """How a fix's files (path: git status) meet the build: its verdict,
    whether it applies, and the files that decide its class."""
    code = [name for name in files if name.endswith(CODE)]
    headers = [name for name in files if name.endswith(".h")]
    if build is None:
        if code:
            return "unfiltered (no BUILD)", True, code
        if headers:
            return "header-only: check (no BUILD)", True, headers
        return "no code", False, []
    hits = [name for name in code if name in build.sources]
    if hits:
        return "compiled", True, hits
    hits = [name for name in code if name in build.headers]
    if hits:
        return "compiled (#included .c)", True, hits
    hits = [name for name in code if files[name] == "A" and os.path.dirname(name) in build.dirs]
    if hits:
        return "compiled (new file in a compiled directory)", True, hits
    # A record names the mainline fix's files: one the tree lacks may have
    # been renamed or split since the tree's release, its code compiled under
    # another name, so it is checked rather than taken for uncompiled. A
    # file a commit modifies ("M") must exist; one it deletes need not.
    absent = [name for name in code + headers if files[name] == "M" and not build.present(name)]
    if code:
        if absent:
            return "absent from the tree: check", True, absent
        return "not compiled", False, code
    hits = [name for name in headers if name in build.headers]
    if hits:
        return f"header-only: check (included by {max(build.headers[h] for h in hits)} objects)", True, hits
    if headers:
        if absent:
            return "absent from the tree: check", True, absent
        return "header-only: not included", False, headers
    return "no code", False, []


# Classification and flags ----------------------------------------------------

def path_class(name):
    best = max((prefix for prefix in PATH_CLASSES if name.startswith(prefix)), key=len, default=None)
    return PATH_CLASSES[best] if best else OTHER


def classify(files, vector):
    """A fix's class from the files that decide it, and why it moved, if it did."""
    found = max((path_class(name) for name in files), key=RANK.get, default=OTHER)
    access = re.search(r"/AV:([NALP])", vector or "")
    if found == REMOTE and access and access.group(1) in "LP":
        return LOCAL, f"CNA AV:{access.group(1)}"
    return found, ""


def series_files(patch_dir):
    """Each file the line's series changes, with the patches changing it."""
    files = {}
    for patch in sorted(Path(patch_dir).glob("*.patch")):
        for pair in re.findall(r"^diff --git a/(\S+) b/(\S+)$", read(patch), re.M):
            for name in set(pair):
                files.setdefault(name, [])
                if patch.name not in files[name]:
                    files[name].append(patch.name)
    return files


def series_backports(patch_dir):
    """The upstream commits the line's series carries, as its messages name
    them (12-character prefix: patch names)."""
    carried = {}
    for patch in sorted(Path(patch_dir).glob("*.patch")):
        for sha in upstream_commits(read(patch).split("\n---\n", 1)[0]):
            carried.setdefault(sha[:12], set()).add(patch.name)
    return carried


def in_overlay(name, overlay):
    return any(name == entry or name.startswith(entry + "/") for entry in overlay)


def line_series(line):
    """The line's SDK overlay paths and its patch directory."""
    series = kernel_series.Line(line)
    return series.overlay, series.dir


# The triage ------------------------------------------------------------------

def entry(cid, rec, files, build, kev, ask_files, overlay):
    verdict, applies, deciding = applicability(files, build)
    cls, note = classify(deciding, rec["cvss"]["vector"])
    return {"cve": cid, "title": rec["title"], "description": rec["description"],
            "files": files, "verdict": verdict, "applicable": applies, "class": cls,
            "class_note": note, "cvss": rec["cvss"], "fixed_in": fixed_in(rec["dyad"]),
            "kev": cid in kev,
            "ask_patched": {name: ask_files[name] for name in files if name in ask_files},
            "sdk_overlay": [name for name in files if in_overlay(name, overlay)]}


def standing(rec, line, number):
    """Where a record puts the line's stable release `number`: "affected"
    (a vulnerable version in that release's tree, no fixed version in it),
    "fixed" (with the fixed versions in its tree) or "unreached" (with the
    vulnerable versions: none in its tree)."""
    pairs = rec["dyad"]
    if not any(reaches(pair[0], line, number) for pair in pairs):
        return "unreached", sorted({pair[0] for pair in pairs}, key=order)
    fixed = sorted({pair[2] for pair in pairs if pair[2] != "0" and reaches(pair[2], line, number)}, key=order)
    return ("fixed", fixed) if fixed else ("affected", [])


def affected(vulns, line, number, carried):
    """Each CVE whose records put the line's stable release `number` in its
    affected range, as (id, record, {upstream fix: the series patches
    carrying it}); the missing fixes are those fixed somewhere, and a VEX
    states one verdict for each."""
    for cid, rec in sorted(vulns.records.items()):
        if standing(rec, line, number)[0] == "affected":
            yield cid, rec, {sha[:12]: sorted(carried[sha[:12]]) for sha in rec["fixes"] if sha[:12] in carried}


def triage(commits, vulns, kev, build, line, number, ask_files, overlay, carried, published):
    """The range's CVEs, the line's missing fixes, the commits without a CVE
    yet, and the verdict they make."""
    hits = {}
    for commit in commits:
        ids, how = set(), []
        if commit["sha"] in vulns.by_sha:
            ids |= vulns.by_sha[commit["sha"]]
            how.append("stable")
        for sha in commit["upstream"]:
            if vulns.cves(sha):
                ids |= vulns.cves(sha)
                how.append("upstream")
        commit["cves"], commit["match"] = sorted(ids), how
        for cid in ids:
            hit = hits.setdefault(cid, {"commits": [], "files": {}})
            hit["commits"].append(commit["sha"])
            hit["files"].update(commit["files"])
    mapped = []
    for cid, hit in sorted(hits.items()):
        row = entry(cid, vulns.records[cid], hit["files"], build, kev, ask_files, overlay)
        row["commits"] = hit["commits"]
        mapped.append(row)

    missing, carried_rows = [], []
    for cid, rec, carrying in affected(vulns, line, number, carried):
        fixes = [pair[2] for pair in rec["dyad"] if pair[2] != "0"]
        if not fixes:
            continue
        row = entry(cid, rec, {name: "M" for name in rec["files"]}, build, kev, ask_files, overlay)
        row["later"] = sorted((fixed for fixed in fixes if (version(fixed) or ((),))[0] == line), key=order)
        row["new"] = None if published is None else cid in published
        patches = sorted({name for names in carrying.values() for name in names})
        if patches:
            row["carried_by"] = patches
            carried_rows.append(row)
        else:
            missing.append(row)

    pending = []
    for commit in commits:
        if commit["cves"]:
            continue
        shas = [commit["sha"], *commit["upstream"]]
        if any(sha[:12] in vulns.rejected for sha in shas):
            continue
        verdict, applies, _ = applicability(commit["files"], build)
        if applies:
            pending.append({"sha": commit["sha"], "subject": commit["subject"],
                            "upstream": commit["upstream"], "files": list(commit["files"]),
                            "verdict": verdict,
                            "proposed": sorted({batch for sha in shas
                                                for batch in vulns.proposed.get(sha[:12], ())})})

    applicable = [row for row in mapped if row["applicable"]]
    network = (REMOTE, ADJACENT, LOCAL)
    shown = [row for row in missing if build is None or (row["applicable"] and row["class"] in network)]
    drivers = {
        "fixed in range, candidate remote": [r["cve"] for r in applicable if r["class"] == REMOTE],
        "KEV": [r["cve"] for r in applicable + missing if r["applicable"] and r["kev"]],
        "missing, new, candidate remote": [r["cve"] for r in shown if r["class"] == REMOTE
                                           and r["applicable"] and r["new"] is not False],
    }
    verdict = RELEASE_NOW if any(drivers.values()) else BATCH if applicable else SKIP
    return {"verdict": verdict, "drivers": {k: v for k, v in drivers.items() if v},
            "commits": commits, "mapped": mapped, "missing": shown, "missing_all": missing,
            "carried": carried_rows, "pending": pending}


# Reporting -------------------------------------------------------------------

def shown_path(path):
    path = Path(path)
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def score(row):
    vector = row["cvss"]["vector"] or ""
    access = re.search(r"/(AV:[NALP])", vector)
    if row["cvss"]["score"] is None and not access:
        return "-"
    return f"{row['cvss']['score'] or '?'} {access.group(1) if access else ''}".strip()


def flags(row):
    out = []
    if row["kev"]:
        out.append("KEV")
    patches = sorted({name.split("-", 1)[0] for names in row["ask_patched"].values() for name in names})
    if patches:
        out.append("ASK:" + ",".join(patches))
    if row["sdk_overlay"]:
        out.append("SDK")
    if row["verdict"].startswith("header-only"):
        out.append("header-only")
    if row["verdict"].startswith("absent"):
        out.append("absent")
    if row.get("new") is True:
        out.append("new")
    return " ".join(out) or "-"


def files_cell(row):
    names = [name for name in row["files"] if name.endswith(CODE)] or list(row["files"])
    return (names[0] if names else "-") + (f" +{len(row['files']) - 1}" if len(row["files"]) > 1 else "")


def table(rows, fixed=False):
    lines = []
    for row in rows:
        cells = [row["cve"].ljust(16), score(row).ljust(8), flags(row).ljust(20), files_cell(row).ljust(34)]
        if fixed:
            others = [value for name, value in sorted(row["fixed_in"].items(), key=lambda kv: order(kv[1]))]
            cells.append(" ".join(others[:3]).ljust(24))
        cells.append(row["title"][:70])
        lines.append("  " + " ".join(cells).rstrip())
    return lines


def report(result, context):
    mapped, missing, pending = result["mapped"], result["missing"], result["pending"]
    applicable = [row for row in mapped if row["applicable"]]
    header_only = [row for row in applicable if row["verdict"].startswith("header-only")]
    absent = [row for row in applicable if row["verdict"].startswith("absent")]
    missing_absent = [row for row in missing if row["verdict"].startswith("absent")]
    checks = ([f"{len(header_only)} header-only: check"] if header_only else []) \
        + ([f"{len(absent)} naming files the tree lacks: check"] if absent else [])
    remote = [row for row in applicable if row["class"] == REMOTE]
    kev = result["drivers"].get("KEV", [])
    with_cve = sum(1 for commit in result["commits"] if commit["cves"])
    out = [f"{context['line']} {context['from']}..{context['to']}"]
    builds = context.get("builds") or ([context["build"]] if context["build"] else [])
    for build in builds:
        out.append(f"  build      {build['path']} ({build['release']}, {build['sources']} compiled sources)"
                   + (": KASAN/debug" if build["kasan"] else ""))
    if len(builds) > 1:
        out.append(f"             code any of these {len(builds)} builds compiles applies, "
                   f"{context['build']['sources']} sources in all")
    elif builds and context["line"] in CONSUMER_BUILDS:
        out.append(f"             one build only: the line's consumers build it otherwise ({CONSUMER_BUILDS[context['line']]}); "
                   "pass each with --build")
    if not builds:
        out.append("  build      none: no compiled-file filter, every mapped CVE counts as applicable"
                   + (f"; production {context['line']} is {PRODUCTION_BUILD[context['line']]}, pass BUILD"
                      if context["line"] in PRODUCTION_BUILD else ""))
    out.append(f"  data       vulns.git {context['vulns']}; KEV {context['kev']}")
    new = sum(1 for row in missing if row["new"] is True)
    out += ["funnel",
            f"  commits            {len(result['commits'])} non-merge, {with_cve} mapped to a CVE",
            f"  mapped CVEs        {len(mapped)}",
            f"  applicable         {len(applicable)}" + (f" ({'; '.join(checks)})" if checks else ""),
            f"  candidate remote   {len(remote)}",
            f"  KEV                {len(kev)}",
            f"  missing fixes      {len(missing)}" + (" applicable network" if build else "")
            + (f" ({new} published since {context['from']})" if context["published"] else
               f" (vulns.git history does not reach back to {context['from']}: all count as new)")
            + (f", {len(missing_absent)} naming files the tree lacks: check" if missing_absent else "")
            + (f"; {len(result['carried'])} more carried by the series" if result["carried"] else "")]
    proposed = sum(1 for row in pending if row["proposed"])
    out.append(f"  no CVE yet         {len(pending)} commits touch {'compiled code' if build else 'code'}"
               + (f", {proposed} proposed in open reviews ({', '.join(context['batches'])})"
                  if context["batches"] else ""))
    if context["age_days"] < CNA_LAG.days:
        out.append(f"  note               {context['to']} is {context['age_days']} days old: the CNA is still "
                   "reviewing its commits, so this verdict is provisional")
    exit_code = EXIT_RELEASE_NOW if result["verdict"] == RELEASE_NOW else 0
    out.append(f"verdict: {result['verdict']} (exit {exit_code})")
    for reason, ids in result["drivers"].items():
        out.append(f"  {reason}: {', '.join(ids)}")
    if remote:
        out.append(f"candidate-remote CVEs fixed in {context['from']}..{context['to']} (confirm each)")
        out += table(sorted(remote, key=lambda row: row["cve"]))
    if missing:
        out.append(f"missing fixes: {context['to']} affected, fixed elsewhere (confirm each)")
        ranked = sorted(missing, key=lambda row: (row["new"] is False, -RANK[row["class"]], row["cve"]))
        shown = [row for row in ranked if row["class"] == REMOTE] or ranked
        out += table(shown, fixed=True)
        if len(shown) < len(ranked):
            out.append(f"  ... and {len(ranked) - len(shown)} not candidate remote, in missing.tsv")
    if context.get("since_last"):
        out.append(context["since_last"])
    out.append(f"full results: {context['out']}")
    print("\n".join(out))
    return exit_code


def write(result, context, out):
    out.mkdir(parents=True, exist_ok=True)
    (out / "triage.json").write_text(json.dumps({"context": context, **result}, indent=1, sort_keys=True))
    columns = ["cve", "verdict", "class", "class_note", "score", "vector", "kev", "ask_patched",
               "sdk_overlay", "fixed_in", "files", "title"]

    def cells(row):
        return [row["cve"], row["verdict"], row["class"], row["class_note"] or "-",
                str(row["cvss"]["score"] or "-"), row["cvss"]["vector"] or "-", "KEV" if row["kev"] else "-",
                ",".join(f"{k}[{'+'.join(v)}]" for k, v in row["ask_patched"].items()) or "-",
                ",".join(row["sdk_overlay"]) or "-",
                ",".join(f"{k}:{v}" for k, v in sorted(row["fixed_in"].items())) or "-",
                ",".join(row["files"]) or "-", row["title"]]

    def tsv(name, head, rows):
        with (out / name).open("w") as handle:
            handle.write("\t".join(head) + "\n")
            for row in rows:
                handle.write("\t".join(str(cell).replace("\t", " ").replace("\n", " ") for cell in row) + "\n")

    tsv("cves.tsv", columns, (cells(row) for row in result["mapped"]))
    tsv("missing.tsv", columns + ["new", "later_on_line"],
        (cells(row) + [str(row["new"]), ",".join(row["later"]) or "-"] for row in result["missing"]))
    tsv("pending.tsv", ["sha", "verdict", "proposed", "upstream", "files", "subject"],
        ([row["sha"], row["verdict"], ",".join(row["proposed"]) or "-", ",".join(row["upstream"]) or "-",
          ",".join(row["files"]), row["subject"]] for row in result["pending"]))


def since_last(out, result):
    """What the previous run of this range missed that this one finds: only a
    new applicable candidate-remote missing fix reopens the backport set."""
    try:
        previous = json.loads((out / "triage.json").read_text())
    except (OSError, ValueError):
        return None

    def remote(rows):
        return {row["cve"] for row in rows if row["applicable"] and row["class"] == REMOTE}

    added = sorted(remote(result["missing"]) - remote(previous.get("missing", [])))
    when = previous.get("context", {}).get("generated", "?")
    return (f"since the last run ({when}): " +
            (f"new candidate-remote missing fixes {', '.join(added)}" if added else "no new candidate-remote missing fix"))


def resolve_build(line, given, modules=None, trees=(), out_of_tree=(), overrides=None):
    """The builds given (a path or several), read as one where several: the
    first with the modules and trees given, the others for what they
    compile; else the line's Yocto build; none for a line whose production
    kernel is built elsewhere (PRODUCTION_BUILD)."""
    paths = [given] if isinstance(given, (str, os.PathLike)) else list(given or ())
    if paths:
        first = Build(paths[0], line, modules, trees, out_of_tree, overrides)
        return Builds([first] + [Build(path, line) for path in paths[1:]]) if len(paths) > 1 else first
    if line in PRODUCTION_BUILD:
        return None
    found = sorted(kernel_line.tmpdir(line).glob(YOCTO_BUILD))
    if not found:
        return None
    if len(found) > 1:
        raise SystemExit(f"several {line} Yocto builds, pass BUILD: {', '.join(map(str, found))}")
    return Build(found[0], line, modules, trees, out_of_tree, overrides)


def main(argv=None):
    consumers = "\n".join(f"  {line}: {where}" for line, where in CONSUMER_BUILDS.items())
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Pass every consumer build of the line available, each a --build: code any of them compiles "
        "applies. The consumers' builds:\n" + consumers + "\nWithout --build, the line's Yocto build, "
        "meta-ask/build/tmp-<line>/" + YOCTO_BUILD + " (ASK's KASAN test image alone), except for "
        + ", ".join(PRODUCTION_BUILD) + ", which has no default.\n"
        "Exit: 0 SKIP or BATCH, 10 RELEASE NOW, anything else an error.")
    parser.add_argument("--line", default=None, help="kernel line (default: ASK_LINE, else the newest)")
    parser.add_argument("--to", required=True, help="the stable tag to triage up to (v<line>.<n>)")
    parser.add_argument("--from", dest="start", help="the stable tag to triage from (default: the line's pin)")
    parser.add_argument("--build", action="append", default=[],
                        help="a built kernel tree to filter against; repeatable, one per consumer build")
    parser.add_argument("--work", default=str(ROOT / "meta-ask" / "build" / "kernel-series"),
                        help="the git repository holding the stable tags")
    parser.add_argument("--data", default=str(DATA), help="where vulns.git, the KEV feed and results live")
    parser.add_argument("--cached", action="store_true",
                        help="use the vulns.git checkout and KEV feed already in --data; download nothing")
    args = parser.parse_args(argv)
    line = args.line or kernel_line.current()
    if line not in kernel_line.lines():
        raise SystemExit(f"{line}: not a kernel line of this checkout ({', '.join(kernel_line.lines())})")
    release = tuple(int(part) for part in line.split("."))
    start = args.start or "v" + kernel_series.assignment(kernel_line.recipe(line).read_text(), "LINUX_VERSION")
    first, number = stable_tag(start, release), stable_tag(args.to, release)
    if first >= number:
        raise SystemExit(f"{start}..{args.to}: an empty range")
    build = resolve_build(line, args.build)
    repo = kernel_series.repository(args.work)
    fetch(repo, start)
    fetch(repo, args.to)
    commits = stable_commits(repo, start, args.to)
    since = tag_date(repo, start)
    data = Path(args.data)
    if not args.cached:
        update_vulns(data / "vulns", since - datetime.timedelta(days=7))
        update_kev(data / "kev.json")
    vulns = Vulns(data / "vulns")
    kev, catalogue = load_kev(data / "kev.json")
    published = published_since(data / "vulns", since)
    overlay, patch_dir = line_series(line)
    result = triage(commits, vulns, kev, build, release, number, series_files(patch_dir), overlay,
                    series_backports(patch_dir), published)
    head = git(data / "vulns", "log", "-1", "--format=%h %cs", check=False).strip() \
        if (data / "vulns" / ".git").exists() else "(not a git checkout)"
    now = datetime.datetime.now(datetime.timezone.utc)
    out = data / f"{line}-{args.to}"
    context = {
        "line": line, "from": start, "to": args.to, "generated": now.isoformat(timespec="seconds"),
        "build": build and {"path": shown_path(build.path), "release": build.release,
                            "kasan": build.kasan, "sources": len(build.sources)},
        "builds": [{"path": shown_path(each.path), "release": each.release, "kasan": each.kasan,
                    "sources": len(each.sources)} for each in (build.builds if build else [])],
        "vulns": head or "?", "kev": catalogue, "published": published is not None,
        "batches": vulns.batches, "age_days": (now - tag_date(repo, args.to)).days, "out": shown_path(out),
    }
    context["since_last"] = since_last(out, result)
    write(result, context, out)
    return report(result, context)


if __name__ == "__main__":
    sys.exit(main())
