"""A native IPv6 frame must not match an IPv4 routed-transit entry by reusing
its outer fields as the three-tuple key.

Section 11 (transit=1 only, which the test image sets): the routed three-tuple
tables (IPV4/IPV6_MULTICAST_TABLE) that hold portless transit entries are keyed
on family-agnostic first-IP-header known fields (KG_SCH_KN_IPSRC1/IPDST1/PTYPE1)
plus four PPPoE bytes, with no discriminator of the first header's family
(cdx/cdx_pcd_desc.c:157-172, cdx/cdx_ehash.c:1652). With transit=1,
cdxdrv_set_miss_action() hands IPv6 TCP/UDP table misses to the IPv4 three-tuple
scheme as a direct scheme (cdx/dpa_cfg.c:515-533), so a native IPv6 frame is
keyed there on its outer IPv6 fields. If the enhanced-ehash microcode compares
only the AD's key_size (14) bytes, the first 13 bytes of the IPv6 source address
-- which the sender chooses -- can equal an IPv4 ESP/IPIP transit entry's
(saddr4, daddr4, proto, four zero PPPoE bytes), and the frame hits that entry,
is given its routed actions (TTL/checksum edits at IPv4 offsets) and sent to its
next-hop MAC, past the IPv6 forward chain Linux would have applied.

This sends such crafted IPv6 frames into an established untranslated IPv4 IPIP
transit flow and asserts the correct behaviour: no frame reaches the LAN VM and
the transit entry's hit counter does not move. A hit, or a LAN arrival, is the
defect. No hit across the full sweep refutes it for this microcode (the audit's
blocker: whether the microcode compares only key_size bytes, and whether it
buckets on key_size or on the full 38-byte key, are not observable offline), so
this may legitimately pass -- which is the measurement the rig run makes.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import time

import pytest

from flowtable_transit import INNER4, TUNNEL, _lan, _needs_transit, _offer, _wan
from _flowtable_rig import WAN_IP, command, rig  # noqa: F401
from _flowtable_tcp import software_tx
from _throughput import SOFTWARE_TX
from _topology import LAN_NIC, TARGET_LAN_IF, TARGET_WAN_IF, lan_run, lan_run_python

PROTO = 4  # IPIP: untranslated, no SAs, keyed on the outer address pair.
# A documentation /64 the DUT routes to the LAN VM but the forward chain drops,
# so a frame that reaches the LAN VM did so only around the chain.
DROP64 = "2001:db8:dead::"
MARKER = b"transit-key-probe"
# Each destination value sent a few times, paced: a WAN->DUT burst loses about
# half, and one hit among 256 must survive.
REPEATS = 4
# The optional second sweep (last two bytes) is 65536 values; gated and off by
# default because paced it runs for minutes. The audit calls for it only if the
# last-byte sweep misses and the microcode buckets over the whole 38-byte key.
SWEEP2 = os.environ.get("ASK_TRANSIT_KEY_SWEEP2") == "1"


def _row(state, in_if):
    """The proto-4 transit row entering by `in_if`, or None."""
    for f in state["flows"]:
        if f.get("in") == in_if and int(f.get("proto", 0)) == PROTO:
            return f
    return None


async def _admit_transit(r):
    """Bring up an untranslated IPIP tunnel LAN VM <-> WAN host and drive it
    until both directions are installed in hardware."""
    wan = _wan()

    async def host(*argv, check=True):
        return await command(wan, r.session, *argv, check=check)

    # Not translated: the image masquerades what leaves by the WAN, and a
    # translated tunnel is not offered (patch 174).
    nat = ["POSTROUTING", "-s", r.lan_ip, "-d", WAN_IP, "-p", str(PROTO), "-j", "ACCEPT"]
    await command(r.target, r.session, "iptables", "-t", "nat", "-I", *nat)
    r._transit_undo = [lambda: command(r.target, r.session, "iptables", "-t", "nat", "-D", *nat, check=False)]
    await _offer(r, str(PROTO))
    await lan_run(r.lan, f"ip link del {TUNNEL} 2>/dev/null; true", 10)
    await _lan(r, f"ip tunnel add {TUNNEL} mode ipip local {r.lan_ip} remote {WAN_IP} ttl 64")
    r._transit_undo.append(lambda: lan_run(r.lan, f"ip link del {TUNNEL} 2>/dev/null; true", 10))
    await _lan(r, f"ip addr add {INNER4[1]}/30 dev {TUNNEL}")
    await _lan(r, f"ip link set {TUNNEL} up")
    await host("ip", "link", "del", TUNNEL, check=False)
    await host("ip", "tunnel", "add", TUNNEL, "mode", "ipip", "local", WAN_IP, "remote", r.lan_ip, "ttl", "64")
    r._transit_undo.append(lambda: host("ip", "link", "del", TUNNEL, check=False))
    await host("ip", "addr", "add", f"{INNER4[0]}/30", "dev", TUNNEL)
    await host("ip", "link", "set", TUNNEL, "up")
    r._transit_undo.append(lambda: command(r.target, r.session, "conntrack", "-D", "-p", str(PROTO), check=False))

    # A stream inside the tunnel confirms conntrack both ways and offers both
    # directions; wait for both proto-4 rows.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        await lan_run(r.lan, f"ping -c 4 -i 0.2 -W 2 {INNER4[0]}", 15)
        state = await r.state()
        rows = [f for f in state["flows"] if int(f.get("proto", 0)) == PROTO]
        if len(rows) >= 2:
            return state
        await asyncio.sleep(0.5)
    pytest.fail(f"the IPIP transit flow was not installed both ways: {rows}")


def _ipv6_src_bytes(lan_ip):
    """The 16-byte IPv6 source whose first 13 bytes equal the WAN->LAN transit
    entry's key tail: src4=WAN_IP, dst4=lan_ip, proto=4, four zero PPPoE bytes;
    the last three bytes are free."""
    return (socket.inet_aton(WAN_IP) + socket.inet_aton(lan_ip)
            + bytes([PROTO]) + b"\x00\x00\x00\x00" + b"\x00\x00\x00")


async def _sweep(r, shapes, last_bytes):
    """Send each shape to DROP64::<value> for every value in `last_bytes`,
    REPEATS times, paced; built on the WAN host and put on the wire toward the
    DUT's WAN MAC. Returns nothing; the oracles are read by the caller."""
    from scapy.all import IP, IPv6, Raw, TCP, UDP

    src6 = socket.inet_ntop(socket.AF_INET6, _ipv6_src_bytes(r.lan_ip))
    frames = []
    for value in last_bytes:
        dst6 = f"{DROP64}{value:x}"
        for shape in shapes:
            if shape == "udp":
                pkt = IPv6(src=src6, dst=dst6, hlim=64) / UDP(sport=51000, dport=51001) / Raw(MARKER)
            elif shape == "tcp":
                pkt = IPv6(src=src6, dst=dst6, hlim=64) / TCP(sport=51000, dport=51001, flags="A") / Raw(MARKER)
            elif shape == "4in6":
                # The original 4in6 shape the source predicts misses: an IPv6
                # outer (next header 4) over the inner IPv4 transit pair.
                pkt = (IPv6(src=src6, dst=dst6, hlim=64, nh=4)
                       / IP(src=WAN_IP, dst=r.lan_ip, proto=17) / UDP(sport=51000, dport=51001) / Raw(MARKER))
            else:
                continue
            frames.append(bytes.fromhex(r.dut_wan_mac.replace(":", ""))
                          + bytes.fromhex(r.wan_mac.replace(":", "")) + b"\x86\xdd" + bytes(pkt))
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as wire:
        wire.bind((r.wan_if, 0))
        for _ in range(REPEATS):
            for i, frame in enumerate(frames):
                wire.send(frame)
                if i % 4 == 3:
                    await asyncio.sleep(0.004)
            await asyncio.sleep(0.05)


def _capture_script(mac, marker, seconds):
    return f"""
import json, socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(({LAN_NIC!r}, 0))
s.settimeout(0.3)
mac = bytes.fromhex({mac.replace(':', '')!r})
marker = {marker!r}
hits, end = 0, time.monotonic() + {seconds}
while time.monotonic() < end:
    try:
        frame = s.recv(65535)
    except socket.timeout:
        continue
    if frame[:6] == mac and marker in frame:
        hits += 1
print(json.dumps({{"hits": hits}}))
"""


@pytest.mark.parametrize("rig", ["udp"], indirect=True)
async def test_ipv6_frame_does_not_alias_ipv4_transit_entry(rig):  # noqa: F811
    r = rig
    await _needs_transit(r)
    r._transit_undo = []
    try:
        await _admit_transit(r)

        # IPv6 forwarding on and the drop /64 routed on-link toward the LAN
        # port but dropped by the forward chain, so a software-path frame never
        # reaches the LAN VM; a hardware bypass delivers to lan_mac by the
        # transit entry's own L2 rebuild (the fixture pinned that neighbour).
        lan_mac = r.lan_mac
        prev_fwd = (await command(r.target, r.session, "sysctl", "-n",
                                  "net.ipv6.conf.all.forwarding"))["stdout"].strip() or "0"
        await command(r.target, r.session, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
        r._transit_undo.append(lambda: command(r.target, r.session, "sysctl", "-w",
                                               f"net.ipv6.conf.all.forwarding={prev_fwd}", check=False))
        await command(r.target, r.session, "ip", "-6", "route", "replace", f"{DROP64}/64",
                      "dev", TARGET_LAN_IF, check=False)
        r._transit_undo.append(lambda: command(r.target, r.session, "ip", "-6", "route", "del",
                                               f"{DROP64}/64", "dev", TARGET_LAN_IF, check=False))
        drop_table = "ask_transit_key_drop"
        await command(r.target, r.session, "nft", f'''table ip6 {drop_table} {{
 chain forward {{ type filter hook forward priority -10; policy accept;
 ip6 daddr {DROP64}/64 drop
 }}
}}''')
        r._transit_undo.append(lambda: command(r.target, r.session, "nft", "delete", "table", "ip6",
                                               drop_table, check=False))

        # Control: the WAN->LAN entry is a live hardware entry (its counter
        # moves under the tunnel's stream while the CPU sends next to nothing).
        wan_row = _row(await r.state(), TARGET_WAN_IF)
        assert wan_row is not None, "no WAN->LAN transit entry to test against"
        tx_before = await software_tx(r)
        before_live = int(wan_row["packets"])
        await lan_run(r.lan, f"ping -c 6 -i 0.2 -W 2 {INNER4[0]}", 15)
        await asyncio.sleep(1)
        live_row = _row(await r.state(), TARGET_WAN_IF)
        tx_after = await software_tx(r)
        assert live_row and int(live_row["packets"]) > before_live, ("the transit entry is not "
                                                                     "forwarding in hardware", wan_row, live_row)
        assert all(0 <= tx_after[d] - tx_before[d] <= SOFTWARE_TX for d in tx_before), (tx_before, tx_after)

        async def sweep_round(last_bytes, label):
            baseline = int(_row(await r.state(), TARGET_WAN_IF)["packets"])
            capture = asyncio.create_task(lan_run_python(
                r.lan, _capture_script(lan_mac, MARKER.decode(), 8),
                label=f"transit_key_{label}", timeout=40))
            await asyncio.sleep(0.5)
            await _sweep(r, ["udp", "tcp", "4in6"], last_bytes)
            cap = json.loads((await capture).stdout.strip().splitlines()[-1])
            await asyncio.sleep(0.5)
            after = int(_row(await r.state(), TARGET_WAN_IF)["packets"])
            return {"hits": cap["hits"], "entry_delta": after - baseline, "values": len(last_bytes)}

        first = await sweep_round(range(256), "lastbyte")
        rounds = {"lastbyte": first}
        if SWEEP2 and first["hits"] == 0 and first["entry_delta"] == 0:
            rounds["lasttwo"] = await sweep_round(range(65536), "lasttwo")
        import ask_orch.artifacts as artifacts
        artifacts.record("transit-key-sweep", {"rounds": rounds,
                                               "pair": f"{WAN_IP}->{r.lan_ip} proto {PROTO}",
                                               "src6": socket.inet_ntop(socket.AF_INET6, _ipv6_src_bytes(r.lan_ip))})

        for label, result in rounds.items():
            assert result["hits"] == 0, (
                f"{result['hits']} crafted IPv6 frame(s) reached the LAN VM in the "
                f"{label} sweep: an IPv6 frame aliased the IPv4 transit entry and the "
                "hardware forwarded it past the IPv6 forward chain", result)
            assert result["entry_delta"] == 0, (
                f"the IPv4 transit entry counted {result['entry_delta']} crafted IPv6 "
                f"frame(s) in the {label} sweep, keyed on their outer IPv6 fields", result)
    finally:
        for undo in reversed(getattr(r, "_transit_undo", [])):
            try:
                result = undo()
                if hasattr(result, "__await__"):
                    await result
            except Exception:
                pass
