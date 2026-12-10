"""A VRF device made and removed in init_net while something is offloaded, and
what it leaves behind.

The namespace's first VRF adds an l3mdev rule to each family, unicast and
multicast (`vrf_add_fib_rules()`, priority 1000), and nothing removes them
when the last VRF goes: they outlive the case unless it takes them away. Once
taken away they are not added again for a later VRF -- the namespace has had
its first -- so a case that needs them while its VRF stands puts back the ones
the kernel would have added. The adapter's routed multicast learner must not
count them as policy rules, or every routed group stays in software until a
reboot; `mroute_policy_rules` in the status says whether it does.
"""
from __future__ import annotations

import json
import re

from ask_orch.commands import command, read

# The VRF device the cases make and remove, routing in a table nothing else
# uses, and what cdx's log says, once, as the first VRF holds the fast path
# and as the last goes (cdx_l3mdev_count()).
VRF, VRF_TABLE = "ask_vrf_hold", "4087"
VRF_ADDED = re.compile(rf"cdx: VRF {VRF} added: ")
VRF_REMOVED = re.compile(rf"cdx: last VRF {VRF} removed: ")
# The rule lists a VRF adds an l3mdev rule to, as `ip` names them, and the
# priority it gives each.
L3MDEV_LISTS = ("rule", "-6 rule", "mrule", "-6 mrule")
MULTICAST_LISTS = ("mrule", "-6 mrule")
L3MDEV_PREF = "1000"


def _ip(rules, *argv):
    """`ip` for rule list `rules` ("-6 mrule"), with `argv` after the list."""
    *family, kind = rules.split()
    return ["ip", *family, kind, *argv]


async def vrf_add(r):
    await command(r.target, r.session, "ip", "link", "add", VRF, "type", "vrf",
                  "table", VRF_TABLE)


async def vrf_gone(r):
    """The case's VRF deleted, whether or not it was there, and proven gone."""
    await command(r.target, r.session, "ip", "link", "del", VRF, check=False)
    left = await command(r.target, r.session, "ip", "link", "show", VRF, check=False)
    assert left["rc"], ("the VRF outlived the case", left)


async def vrf_lines(r):
    """How often cdx's log has said the case's VRF came and went."""
    log = (await command(r.target, r.session, "dmesg"))["stdout"]
    return len(VRF_ADDED.findall(log)), len(VRF_REMOVED.findall(log))


async def l3mdev_rules(r):
    """The rule lists (L3MDEV_LISTS) that hold an l3mdev rule now, sorted."""
    held = []
    for rules in L3MDEV_LISTS:
        *family, kind = rules.split()
        out = (await command(r.target, r.session, "ip", *family, "-j", kind, "show"))["stdout"]
        if any("l3mdev" in rule for rule in json.loads(out or "[]")):
            held.append(rules)
    return held


async def l3mdev_mrules_present(r):
    """The multicast l3mdev rules a VRF's creation adds, there while the
    case's VRF stands: put back as the kernel adds them when an earlier case
    took them away. The lists it had to put them in."""
    held = await l3mdev_rules(r)
    added = [rules for rules in MULTICAST_LISTS if rules not in held]
    for rules in added:
        await command(r.target, r.session, *_ip(rules, "add", "l3mdev", "pref", L3MDEV_PREF))
    assert set(MULTICAST_LISTS) <= set(await l3mdev_rules(r)), "no multicast l3mdev rule"
    return added


async def l3mdev_rules_forget(r, before):
    """Every l3mdev rule that appeared since `before` (l3mdev_rules()) taken
    away again, and proven gone."""
    for rules in set(await l3mdev_rules(r)) - set(before):
        await command(r.target, r.session, *_ip(rules, "del", "pref", L3MDEV_PREF, "l3mdev"),
                      check=False)
    left = sorted(set(await l3mdev_rules(r)) - set(before))
    assert not left, ("l3mdev rules outlived the case", left)


async def mroute_policy_rules(r):
    """The policy rules the routed multicast learner counts, both families."""
    status = await read(r.target, r.session, "/proc/ask_flowtable/status")
    found = re.search(r"^mroute_policy_rules:\s*(\d+)$", status, re.M)
    assert found, ("no mroute_policy_rules in the status", status)
    return int(found.group(1))
