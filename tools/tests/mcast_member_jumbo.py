"""A499: a routed group replicates standard and jumbo frames whole, in hardware,
each replica in a buffer of the frame's own class.

Every private port receives into two pools, a standard one and a jumbo one,
each frame into the smallest whose buffers hold it. A multicast replica is
written into a buffer of its own, which has to be of a pool that holds the
frame: a jumbo frame replicated into a standard buffer would arrive cut short
or corrupt, and a replica's buffer of the wrong class, or one not put back,
leaves its pool short at idle.

The rig's only jumbo-capable link is the LAN VM's NIC to the DUT's LAN port
(the WAN side stays at 1500), so the stream and its replicas share it: the
LAN VM sends a group untagged into the LAN port at MTU 9000, the DUT routes it
to two listeners, VLAN devices of the same port, so that at least one replica
of each frame is a copy in a buffer of its own, and the LAN VM captures the
replicas on its own VLAN devices. Both ends of the link go to 9000 for the
case and back after it, whatever happens. A standard stream (1,514-byte
frames, the standard pool's) and a jumbo one (8,964-byte frames) go one after
the other. Each replica has to arrive whole and byte for byte
(_mcast_wire_capture.py checks every payload), carried by the hardware -- the
group's hardware count rises by the stream while the port's software transmit
stays flat -- and each pool losing nothing at idle.

Which pool a replica's buffer came from is not counted: the receive ports store
frames through their storage profiles, whose one allocation count is not kept
per pool, and the BMI's per-pool counts (fmbm_acnt) stay at zero on this board.
The jumbo stream's whole, byte-identical replicas are what show buffers of the
jumbo class: a copy into a standard buffer would arrive cut short or corrupt.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from types import SimpleNamespace

import pytest

from _flowtable_jumbo import JUMBO, LAN_RECOVERY, dut_mtu, lan_mtu
from _flowtable_rig import read
from _mcast_e2e import _exec, mroute_line, mroute_proc_row
from _mcast_wire import CAPTURE_SOURCE, capture, new_config
from _mroute_capacity import _daemon, _preflight
from _topology import (
    LAN_NIC, TARGET_LAN_IF, TopologyStack, VLAN_IDS_MCAST_JUMBO, dut_vlan_subif, lan_run,
    lan_run_python, lan_vlan_subif,
)
from ask_orch.artifacts import record
from ask_orch.counters import kernel_tx_packets
from flowtable_wireguard_detour import SLACK, ethernet_pools

pytestmark = pytest.mark.asyncio
PORT = 47499
GROUP = "239.8.199.1"
COUNT = 64
PPS = 200
# The size classes, by IP packet length: a full standard frame, in the
# standard pool's buffers (frames up to 1,632 bytes are), and a jumbo frame
# near the 9,000-byte MTU; and the small datagrams that get the group
# confirmed.
WARM, STANDARD, LARGE = 1, 2, 3
SIZES = {STANDARD: 1500, LARGE: 8950}

# Run on the LAN VM: the stream, from its LAN address on its untagged NIC,
# each payload the capture oracle's own (payload()), never fragmented here.
SEND = '''
import socket, time, types
oracle = types.ModuleType("mcast_wire_oracle")
exec(compile({source!r}, "mcast_wire_oracle", "exec"), oracle.__dict__)
IP_MTU_DISCOVER, IP_PMTUDISC_DO = 10, 2
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, {dev!r}.encode())
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton({address!r}))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 64)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
sock.bind(({address!r}, {port}))
sent = 0
for sequence in range({count}):
    for size_class, length in {sizes!r}.items():
        sock.sendto(oracle.payload({token!r}, size_class, sequence, length - 28), ({group!r}, {port}))
        sent += 1
        time.sleep(1 / {pps})
print(sent)
'''


async def lan_address(lan):
    out = await lan_run(lan, f"ip -j -4 addr show dev {LAN_NIC}")
    assert out.rc == 0, out.stdout
    return json.loads(out.stdout)[0]["addr_info"][0]["local"]


async def lan_send(lan, config, sizes, count):
    script = SEND.format(source=CAPTURE_SOURCE, dev=LAN_NIC, address=config["source"],
                         port=PORT, count=count, sizes=sizes, token=config["token"],
                         group=config["group"], pps=PPS)
    result = await lan_run_python(lan, script, timeout=60, label="mcast_jumbo_send")
    assert result.rc == 0, result.stdout
    sent = int(result.stdout.split()[-1])
    assert sent == count * len(sizes), result.stdout
    return sent


async def installed(target, session, lan, config, timeout=20):
    """The group's row in hardware. A routed group is carried once Linux has
    been seen forwarding a copy of it to each listener, so a few small
    datagrams go out between looks."""
    last = ""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        last = await mroute_proc_row(target, session, config["group"])
        if "state=installed " in last:
            return last
        await lan_send(lan, config, {WARM: 256}, 4)
        await asyncio.sleep(0.2)
    raise AssertionError(f"{config['group']}: never installed, last {last!r}")


async def idle_pools(target, session):
    """Each receive pool at idle, smallest buffers first, with its loss: the
    driver's count of it less what BMan holds."""
    await asyncio.sleep(2)
    pools = await ethernet_pools(SimpleNamespace(target=target, session=session))
    for pool in pools:
        pool["lost"] = pool["count"] - pool["free"]
    return pools


def packets(row):
    return int(re.search(r"packets=(\d+)", row)[1])


async def test_jumbo_replicas(aiohttp_session, target_agent, lan, splat_window):
    await _preflight(target_agent, aiohttp_session)
    # _flowtable_jumbo's MTU helpers record a LAN link drop through r.record.
    r = SimpleNamespace(target=target_agent, session=aiohttp_session, lan=lan, record=record)
    # Putting the LAN NIC's MTU back waits for its link to come back and stay
    # up five seconds, as long as LAN_RECOVERY: each undo gets that and more.
    topology = TopologyStack(timeout=LAN_RECOVERY + 60)
    try:
        # Both ends of the jumbo link first; the VLAN devices made after take
        # their parents' MTU, and are set to it all the same.
        await dut_mtu(topology, r, TARGET_LAN_IF, JUMBO)
        await lan_mtu(topology, r, JUMBO)
        oifs, peers = [], {}
        for n, vid in enumerate(VLAN_IDS_MCAST_JUMBO):
            oif = await dut_vlan_subif(topology, target_agent, aiohttp_session,
                                       parent=TARGET_LAN_IF, vid=vid,
                                       ipv4=f"198.18.199.{4 * n + 1}/30")
            peer = await lan_vlan_subif(topology, lan, parent=LAN_NIC, vid=vid)
            await _exec(target_agent, aiohttp_session, "ip", "link", "set", oif, "mtu", str(JUMBO))
            assert (await lan_run(lan, f"ip link set {peer} mtu {JUMBO}")).rc == 0
            assert (await read(target_agent, aiohttp_session,
                               f"/sys/class/net/{oif}/mtu")).strip() == str(JUMBO)
            oifs.append(oif)
            peers[peer] = vid

        source = await lan_address(lan)
        async with _daemon(target_agent, aiohttp_session, [TARGET_LAN_IF, *oifs]) as ctl:
            await ctl("add", TARGET_LAN_IF, source, GROUP, *oifs)
            await installed(target_agent, aiohttp_session, lan,
                            new_config(4, source, GROUP, PORT, list(peers)))
            pools = await idle_pools(target_agent, aiohttp_session)
            assert len(pools) == 2, ("the ports have no standard pool beside the jumbo one", pools)

            for size_class, length in SIZES.items():
                config = new_config(4, source, GROUP, PORT, list(peers))
                before = await mroute_proc_row(target_agent, aiohttp_session, GROUP)
                tx = await kernel_tx_packets(target_agent, aiohttp_session, TARGET_LAN_IF)
                async with capture(lan, config) as handle:
                    sent = await lan_send(lan, config, {size_class: length}, COUNT)
                    await asyncio.sleep(0.5)
                tx = await kernel_tx_packets(target_agent, aiohttp_session, TARGET_LAN_IF) - tx
                after = await mroute_proc_row(target_agent, aiohttp_session, GROUP)
                route, _ = await mroute_line(target_agent, aiohttp_session, 4, source, GROUP)
                label = (length, sent)

                # Whole and byte for byte on each listener, the oracle having
                # checked every payload: no copy corrupt, cut short,
                # fragmented or doubled.
                for peer in peers:
                    result = handle["result"][peer]
                    assert not result["errors"], (label, peer, result)
                    assert result["seen"].get(str(size_class)) == list(range(COUNT)), (label, peer, result)
                    assert result["lengths"] == [length], (label, peer, result)
                    assert result["fragments"] == 0 and result["duplicates"] == 0, (label, peer, result)
                    # On the listener's VLAN device the tag is already
                    # stripped, so the oracle records none: arriving on that
                    # device is what says it carried the listener's tag.
                    assert result["hops"] == [63] and result["vlans"] == [0], (label, peer, result)
                # Carried by the hardware: the group's count rose by the
                # stream, and the port sent next to none of it in software.
                assert "state=installed " in after and "offload" in route, (label, after, route)
                assert packets(after) - packets(before) >= sent * 0.95, (label, before, after)
                assert tx < sent * 0.1, (label, tx)

            # At idle each pool holds what the driver counts, as it did.
            settled = await idle_pools(target_agent, aiohttp_session)
            assert [p["bpid"] for p in settled] == [p["bpid"] for p in pools], (pools, settled)
            for was, now in zip(pools, settled):
                assert abs(now["lost"] - was["lost"]) <= SLACK, (was, now)

            await ctl("remove", TARGET_LAN_IF, source, GROUP)
    finally:
        await topology.teardown("A499 jumbo multicast replicas")
