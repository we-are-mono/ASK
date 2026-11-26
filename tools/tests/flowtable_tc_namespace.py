"""Hardware tc is served for a DPAA port in init_net only (A464).

What a tc command claims from cdx is the FMan's, shared by every port: the
ingress policer profiles a flower police takes (counted qos_policers_used /
qos_policers_free in /proc/ask_flowtable/status), the port's own rate limiter a
matchall police programs, the DSCP classifier, CEETM channels. tc authorises a
command by CAP_NET_ADMIN in the device's namespace, which a user namespace
grants its root over a port an administrator moved there; cdx now refuses a
block bind, an HTB create or a RED replace outside init_net
(cdx_tc_net_served()), so the qdisc works in software and nothing is claimed.

A spare DPAA port -- down, no address, no bridge, none of the rig's -- is moved
into a test namespace. There clsact still works in software, but every skip_sw
police filter is refused and the policer pool is untouched. Moved back, the same
flower filter offloads (the pool's used count goes up by one) and is removed
cleanly (it comes back down). The port goes back to init_net, down, and the
namespace is deleted however the test ends.
"""
import asyncio
import json

import pytest

from _flowtable_rig import command, console_command, read, rig  # noqa: F401
from _topology import OPENWRT_PORT_CANDIDATES, TARGET_LAN_IF, TARGET_WAN_IF
from ask_orch.artifacts import artifact_dir
from ask_orch.uart import Console

NAMESPACE = "ask-tc-netns"
FLOWER = ["ingress", "protocol", "ip", "pref", "1", "flower", "skip_sw", "ip_proto", "udp",
          "dst_ip", "198.51.100.9", "dst_port", "9",
          "action", "police", "rate", "10mbit", "burst", "1m", "conform-exceed", "drop"]
MATCHALL = ["ingress", "protocol", "all", "pref", "2", "matchall", "skip_sw",
            "action", "police", "rate", "10mbit", "burst", "1m", "conform-exceed", "drop"]


async def _spare_port(r):
    """A DPAA port the rig does not use and nothing is configured on, or
    None: present in init_net, down, unaddressed, unbridged."""
    for port in OPENWRT_PORT_CANDIDATES:
        if port in (TARGET_LAN_IF, TARGET_WAN_IF):
            continue
        if (await r.target.fs_read(r.session, f"/sys/class/net/{port}/ifindex"))["errno"]:
            continue
        info = await command(r.target, r.session, "ethtool", "-i", port, check=False)
        if info["rc"] or "driver: fsl_dpa" not in info["stdout"]:
            continue
        if (await read(r.target, r.session, f"/sys/class/net/{port}/operstate")).strip() != "down":
            continue
        link = json.loads((await command(r.target, r.session, "ip", "-j", "link", "show",
                                         "dev", port))["stdout"])[0]
        if link.get("master") or "UP" in link.get("flags", []):
            continue
        addresses = await command(r.target, r.session, "ip", "-o", "addr", "show", "dev", port,
                                  "scope", "global")
        if addresses["stdout"].strip():
            continue
        return port
    return None


def _pool(state):
    return {k: state[k] for k in ("qos_policers", "qos_policers_used", "qos_policers_free")}


@pytest.mark.parametrize("rig", ["udp"], indirect=True)
async def test_hardware_tc_refused_outside_init_net(rig):  # noqa: F811
    r = rig
    port = await _spare_port(r)
    if port is None:
        pytest.skip("no spare DPAA port: every candidate is the rig's, up, addressed or bridged")
    where = "init"
    console = Console.target(log_path=str(artifact_dir() / "tc-netns-uart.log"))
    printk = None

    async def tc(*argv, check=True):
        """tc is not in the agent's allowlist: on the console, in the
        namespace the port is in."""
        prefix = ["ip", "netns", "exec", NAMESPACE] if where == "netns" else []
        return await console_command(console, *prefix, "tc", *argv, check=check, timeout=30)

    baseline = None
    try:
        await asyncio.to_thread(console.login, "root", None)
        # A printk landing inside a console command breaks its framing.
        printk = " ".join((await read(r.target, r.session, "/proc/sys/kernel/printk")).split()[:4])
        await command(r.target, r.session, "sysctl", "-w", "kernel.printk=1 4 1 7")
        baseline = _pool(await r.state())
        await command(r.target, r.session, "ip", "netns", "del", NAMESPACE, check=False)
        await command(r.target, r.session, "ip", "netns", "add", NAMESPACE)
        moved = await command(r.target, r.session, "ip", "link", "set", "dev", port,
                              "netns", NAMESPACE, check=False)
        if moved["rc"]:
            pytest.skip(f"{port} cannot leave init_net, so no namespace can hold it: {moved}")
        where = "netns"

        # In the namespace: clsact in software, every skip_sw police refused,
        # nothing taken from the FMan-wide pool.
        await tc("qdisc", "add", "dev", port, "clsact")
        flower_ns = await tc("filter", "add", "dev", port, *FLOWER, check=False)
        matchall_ns = await tc("filter", "add", "dev", port, *MATCHALL, check=False)
        in_ns = _pool(await r.state())
        await tc("qdisc", "del", "dev", port, "clsact")
        await command(r.target, r.session, "ip", "netns", "exec", NAMESPACE,
                      "ip", "link", "set", "dev", port, "netns", "1")
        where = "init"

        # Back in init_net: the same flower filter offloads and takes one
        # profile, and gives it back when it goes.
        await tc("qdisc", "add", "dev", port, "clsact")
        flower_init = await tc("filter", "add", "dev", port, *FLOWER, check=False)
        added = _pool(await r.state())
        await tc("filter", "del", "dev", port, "ingress", "pref", "1", check=False)
        removed = _pool(await r.state())
        await tc("qdisc", "del", "dev", port, "clsact")
        r.record("tc-netns", {"port": port, "baseline": baseline, "in_netns": in_ns,
                              "added": added, "removed": removed, "flower_netns": flower_ns,
                              "matchall_netns": matchall_ns, "flower_init": flower_init})

        assert flower_ns["rc"], ("a skip_sw flower police was offloaded for a port in another "
                                 "namespace", flower_ns)
        assert matchall_ns["rc"], ("a skip_sw matchall police programmed the rate limiter of a port "
                                   "in another namespace", matchall_ns)
        assert in_ns == baseline, ("the FMan-wide policer pool moved for a port outside init_net",
                                   baseline, in_ns)
        assert not flower_init["rc"], ("the same filter was refused in init_net, so the refusal above "
                                       "says nothing about the namespace", flower_init)
        assert added["qos_policers_used"] == baseline["qos_policers_used"] + 1, (baseline, added)
        assert removed == baseline, ("the filter's profile did not go back to the pool", baseline, removed)
    finally:
        failures = []
        try:
            if where == "netns":
                await tc("qdisc", "del", "dev", port, "clsact", check=False)
                result = await command(r.target, r.session, "ip", "netns", "exec", NAMESPACE,
                                       "ip", "link", "set", "dev", port, "netns", "1", check=False)
                if result["rc"]:
                    failures.append(result)
                else:
                    where = "init"
            if where == "init":
                await tc("qdisc", "del", "dev", port, "clsact", check=False)
            # Deleting the namespace also returns a physical port it still
            # holds to init_net.
            await command(r.target, r.session, "ip", "netns", "del", NAMESPACE, check=False)
            back = await r.target.fs_read(r.session, f"/sys/class/net/{port}/ifindex")
            if back["errno"]:
                failures.append((f"{port} is not back in init_net", back))
            else:
                await command(r.target, r.session, "ip", "link", "set", "dev", port, "down", check=False)
            if baseline is not None:
                pool = _pool(await r.state())
                if pool != baseline:
                    failures.append(("policer pool not restored", baseline, pool))
        finally:
            try:
                if printk:
                    await command(r.target, r.session, "sysctl", "-w", f"kernel.printk={printk}")
            finally:
                console.close()
        assert not failures, ("namespace teardown failed", failures)
