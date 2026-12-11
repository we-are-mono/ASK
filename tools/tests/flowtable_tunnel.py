"""6o4 and 4o6 tunnel offload on the Linux flowtable: the outer IP header is
inserted and stripped in hardware.

A tunnel is an encapsulation the same shape as a PPPoE session, one layer up:
one direction of a connection leaves the DUT by the tunnel device and the
hardware has to prepend the outer header the kernel would, and the other
direction arrives inside that header on the physical WAN port and the
hardware has to strip it before it can match the inner tuple. Both halves are
asserted separately, because the ingress half is the one Netfilter describes
with nothing at all -- no pop action, no dissector key -- and is therefore the
half most likely to be silently refused.

Two things make a tunnel unlike a session. The kernel resolves the outer
route and its next hop when it walks the forwarding path, so the adapter
records what the kernel walked rather than deriving it, and every case here
asserts the adapter's record against the tunnel device's own configuration.
And the outer header is a real IP header with a TTL and a checksum, so the
routed cases capture the frames the hardware put on the wire and read those
fields back, which the counters alone cannot show. The outer header carries no
don't-fragment bit: the insert opcode fills the fragment field itself and
ignores the template's, exactly as the legacy owner met and hardcoded around,
so the tunnel's pmtudisc reaches the wire only for CPU-forwarded frames.

Shapes: `6o4` is IPv6 inside IPv4 (`sit`, proto 41), the tunnel-broker and
6rd shape; `4o6` is IPv4 inside IPv6 (`ipip6`, next header 4), the DS-Lite
shape. The outer endpoints are the DUT's WAN address and the orchestrator's;
the inner ones a /64 or a /24 that belongs to neither segment, so a routing
mistake cannot look like a working path.

A 4o6 UDP upload stays in Linux. It arrives on the LAN port, which can deliver
a full 1500-byte frame whatever MTU it is given, and the tunnel's path is
smaller: the microcode would have to fragment it, and the fragments it builds
from a frame an Ethernet port received carry no payload. So the 4o6 UDP cases
assert that refusal and the download half, and the 4o6 upload -- the insert
opcode -- is carried by TCP, which sets DF and is never the microcode's to
fragment.
"""
from __future__ import annotations

from _flowtable_tunnel import CHANGED_TTL

from _flowtable_tunnel import (MOVED_DEV, MOVED_GATEWAY, MOVED_MAC, Capture, _admit, _announce, _assert_marked, _assert_outer, _assert_tunnel, _both_directions, _bracketed, _carried, _change, _congested, _directions, _ecn_capable, _established, _expected, _insert_phases, _ip_checksum, _marking, _moved_host, _offload_table, _outer_neighbour, _retired, _stripped, _tunnel_counters, _tunnel_record, _tunnel_text, _udp_exchange, _undo)


import asyncio
import json
import os
import re
import subprocess
import time

import pytest

from ask_orch.artifacts import artifact_dir
from ask_orch.commands import remove_qdisc
from ask_orch.counters import kernel_tx_packets
from ask_orch.uart import Console
from _flowtable_qos import (AF11_TOS, COUNT, EF_TOS, FLOW_LABEL, REMARK_CLASS, assert_remarked, remark_fields, remarking)
from _gated_tcp import BLOCK, GatedTcp
from _throughput import tcp_floor
from _topology import TARGET_LAN_IF, TARGET_WAN_IF, lan_run_python
from _flowtable_rig import assert_undisturbed, command, console_command, read
from _flowtable_connections import counted
from _flowtable_vrf import (MULTICAST_LISTS, VRF, VRF_TABLE, l3mdev_mrules_present, l3mdev_rules,
                            l3mdev_rules_forget, mroute_policy_rules, vrf_add, vrf_gone, vrf_lines)

# Both modes ran at the path's ceiling on four streams: 6o4 9.15 Gb/s
# inserting and 9.14 stripping, 4o6 9.14 and 9.08 (docs/flowtable/tunnels.md).
MIN_RATE = float(os.environ.get("ASK_FLOWTABLE_TUNNEL_MIN_GBPS", "8.8")) * 1e9


# ---- cases ---------------------------------------------------------------

@pytest.mark.rfc("4213")
@pytest.mark.rfc("2473", section="4.1.1")
@pytest.mark.parametrize("tunnel_rig", ["6o4", "4o6"], indirect=True)
async def test_routed(tunnel_rig):
    """A routed UDP flow through the tunnel.

    The forward direction inserts the outer header and the reverse strips it;
    the adapter names the tunnel on exactly those two and on neither LAN half.
    The frames the DUT put on the wire carry the header the kernel would have
    built, and the tunnel device's counters moved by the burst although no
    packet of its hardware directions reached the CPU. A 4o6 upload is
    Linux's (see the module docstring), so there the strip is what is proved
    and the insert is test_tcp's.
    """
    r = tunnel_rig
    flows, delta = await _established(r)
    forward, reverse = _directions(r, flows)
    _assert_tunnel(r, forward, reverse)
    if r.shape.mode == "4o6":
        # The far end's ip6tnl sends a Tunnel Encapsulation Limit option
        # (RFC 2473 §4.1.1), so the strip counted below matched past it.
        detail = subprocess.run(["ip", "-d", "link", "show", r.shape.device],
                                capture_output=True, text=True, check=True).stdout
        assert "encaplimit 4" in detail, detail
    assert reverse["out_vlan"] == reverse["out_ppp"] == "-", reverse
    if forward:
        assert forward["in_vlan"] == forward["in_ppp"] == "-", forward
    assert all(d == 64 for d in delta.values()), delta


@pytest.mark.rfc("4213", section="3.2")
@pytest.mark.rfc("2473", section="7.1")
@pytest.mark.parametrize("tunnel_rig", ["6o4/mtu", "4o6/mtu"], indirect=True)
async def test_full_mtu(tunnel_rig):
    """A datagram that fills the tunnel's MTU is still carried in hardware.

    The microcode compares what it transmits against the programmed MTU, and
    what it transmits is the outer packet; a direction programmed with the
    tunnel-reduced inner MTU excepts every full-size frame to the CPU while
    every counter says the flow is offloaded. The payload here is exactly the
    inner MTU less its own headers. Only the strip carries it in hardware: a
    UDP insert into a tunnel smaller than a full frame is Linux's, which is
    what answers the oversized probe below. The full-size insert is proved by
    test_tcp, whose segments fill the tunnel.
    """
    r = tunnel_rig
    shape = r.shape
    payload = shape.mtu - (40 if shape.family == 6 else 20) - 8
    flows, delta = await _established(r, count=32, payload_size=payload, name="mtu")
    forward, reverse = _directions(r, flows)
    _assert_tunnel(r, forward, reverse)
    assert all(d == 32 for d in delta.values()), delta
    # One byte over, DF set: the entry point reports the tunnel's MTU back to
    # the sender rather than fragmenting or dropping it (RFC 4213 §3.2,
    # RFC 2473 §7.1), whatever MTU the LAN advertises.
    if shape.family == 6:
        probe = (f"IPv6(src={r.lan_address!r}, dst={shape.inner_orch!r})"
                 f"/UDP(sport={shape.sport}, dport={shape.dport})/Raw(b'x' * {payload + 1})")
        check = f"ICMPv6PacketTooBig in a and a[ICMPv6PacketTooBig].mtu == {shape.mtu}"
    else:
        probe = (f"IP(src={r.lan_address!r}, dst={shape.inner_orch!r}, flags='DF')"
                 f"/UDP(sport={shape.sport}, dport={shape.dport})/Raw(b'x' * {payload + 1})")
        check = f"ICMP in a and (a[ICMP].type, a[ICMP].code, a[ICMP].nexthopmtu) == (3, 4, {shape.mtu})"
    result = await lan_run_python(r.lan, f'''
from scapy.all import IP, IPv6, UDP, ICMP, ICMPv6PacketTooBig, Raw, sr1
a = sr1({probe}, timeout=3, verbose=False)
assert a is not None and {check}, a and a.show(dump=True)
''', label="flowtable_tunnel_ptb", timeout=30)
    assert result.rc == 0, result.stdout


@pytest.mark.parametrize("tunnel_rig", ["6o4/tcp", "4o6/tcp"], indirect=True)
async def test_tcp(tunnel_rig):
    """An established TCP connection through the tunnel.

    TCP is a classifier table of its own, so a UDP proof says nothing about
    it; and the classifier punts SYN, FIN and RST before its own lookup, so
    what the hardware carries is the bulk transfer in the middle. The cookies
    staying put proves the connection was never readmitted underneath it.

    It is also the large-segment insert. The far end advertises the MSS its
    tunnel allows, so every full data segment of the upload comes within its
    TCP options of the tunnel's MTU; a size check that counted the outer
    header against that MTU would except each one to Linux, which would then
    send it out of the WAN port itself. For 4o6 this is the only hardware
    insert there is, the UDP upload being Linux's.
    """
    r = tunnel_rig
    shape = r.shape
    await _offload_table(r, "tcp")

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    # Read while the connection is open and idle (see _gated_tcp): a FIN
    # retires the entries within about a second of the peer closing.
    async with GatedTcp(run, source=r.lan_address, sport=shape.sport, peer=shape.inner_orch,
                        dport=shape.dport, label="flowtable_tunnel_tcp") as transfer:
        await transfer.warmed()
        # Admission is asynchronous, and an offer that lost rtnl_trylock comes
        # back only on a later packet; the warm phase runs long enough for that
        # (_gated_tcp.WARM_SECONDS). Wait admission in before reading the
        # baseline the record and the direction check share.
        before = await r.wait(lambda s: len(s["flows"]) == _expected(r, "tcp") and counted(s))
        flows = await _both_directions(r, "tcp", before)
        record = _tunnel_record(r, before)
        link = await _tunnel_counters(r)
        sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF)
        # The outer headers of the hardware's own inserts, for 4o6 the only
        # ones there are (RFC 2473 §3).
        capture = Capture(r, "tcp")
        capture.snaplen = 128
        async with capture:
            await transfer.measure()
        sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF) - sent
        after = await r.state()
        record = {k: v - record[k] for k, v in _tunnel_record(r, after).items()}
        link = {k: v - link[k] for k, v in (await _tunnel_counters(r)).items()}
    forward, reverse = _directions(r, flows)
    r.record("tunnel-tcp", {"flows": flows, "after": after, "record": record, "link": link,
                            "software_wan_tx": sent, "report": transfer.report})
    _assert_tunnel(r, forward, reverse)
    _assert_outer(r, capture.packets(), 100)
    assert forward["proto"] == reverse["proto"] == "6", flows
    new = {f["cookie"]: f for f in after["flows"]}
    assert_undisturbed(r, before, after, new.keys() == {forward["cookie"], reverse["cookie"]}
                       and (after["installs"], after["deletes"]) == (before["installs"], before["deletes"]),
                       label="tunnel-readmitted")
    upload = int(new[forward["cookie"]]["packets"]) - int(forward["packets"])
    download = int(new[reverse["cookie"]]["packets"]) - int(reverse["packets"])
    assert upload > 100 and download > 100, (upload, download)
    # The tunnel device's record counts the same frames the two entries did:
    # the insert's the upload's, the strip's the download's.
    assert (record["tx_packets"], record["rx_packets"]) == (upload, download), (record, upload, download)
    # And `ip -s link` on the device moved by the record restated into the
    # inner packets it counts itself -- the Ethernet and outer headers off what
    # the insert counted, the Ethernet header off what the strip did -- which
    # is the transmit fold of inserted frames that a UDP upload in Linux cannot
    # show, plus at most a few frames the device sent or took itself.
    for half, overhead in (("tx", 14 + shape.header), ("rx", 14)):
        stray = link[half] - record[half + "_packets"]
        assert 0 <= stray <= 8, (half, record, link)
        inner = record[half + "_bytes"] - overhead * record[half + "_packets"]
        assert inner <= link[half + "_bytes"] <= inner + stray * 1518, (half, record, link)
    # Only the handful of frames the reads above cost left the WAN port in
    # software while the measured phase crossed it.
    assert 0 <= sent < upload // 4, (sent, upload)


@pytest.mark.rfc("3168", section="5")
@pytest.mark.rfc("6437", section="2")
@pytest.mark.parametrize("tunnel_rig", ["6o4/remark", "4o6/remark"], indirect=True)
async def test_remark_rewrites_the_carried_header(qos, tunnel_rig):
    """A class that remarks to EF, on a connection through the tunnel,
    rewrites the header the tunnel carries -- the connection's own -- and
    nothing else in it, on either half of the path the hardware runs.

    The strip: this host answers each of the LAN VM's datagrams at AF11, the
    ECN field walking its four encodings and, inside IPv6, under a flow label
    of its own. The replies reach the LAN VM at EF and otherwise as they were
    sent, one hop fewer, while the classifier counted every one and Linux saw
    next to none of their outer packets: the hardware rewrote the header the
    strip had just exposed.

    The insert: a UDP upload into a tunnel smaller than a full frame is
    Linux's (_upload_refused()), so the requests of that exchange show the
    software path rewriting the carried header behind the outer one. The
    hardware's insert is TCP's. ECN is negotiated for the connection, so the
    LAN VM's data segments carry ECT(0) and its bare acknowledgements none;
    each has to leave inside the outer header the hardware built, at EF and
    with its own ECN codepoint.

    The remark bits lie outside the image's mask, so the adapter is reloaded
    with a wider one for the case (remarking()).
    """
    from scapy.all import TCP, UDP

    r, t = qos, tunnel_rig
    shape = t.shape
    v6 = shape.family == 6
    ip = "ip6" if v6 else "ip"
    label = FLOW_LABEL if v6 else None
    async with remarking(r) as mark:
        try:
            await _offload_table(t, match=f"{ip} saddr {t.lan_address} {ip} daddr {shape.inner_orch} "
                                          f"meta l4proto {{ tcp, udp }} ct mark set {mark:#x}")
            await _admit(t)
            strip, replies, requests, _ = await _stripped(t, AF11_TOS, f"remark-{shape.mode}")
            (phase,) = await _insert_phases(t, f"remark-{shape.mode}-tcp")
        finally:
            await t.delete_table()

    # The strip: every reply carried by the hardware, rewritten and nothing else.
    assert int(strip["qos"], 16) == REMARK_CLASS, strip
    assert_remarked("strip", replies, COUNT, label=label)
    # The software insert: each request's carried header rewritten likewise.
    carried = [_carried(t, p) for p in requests]
    assert_remarked("insert", [remark_fields(c) for c in carried if UDP in c], COUNT, label=label)
    # The hardware insert: the connection's class on both directions, and the
    # LAN VM's segments carried by its insert -- at EF, with their own ECN.
    assert {int(f["qos"], 16) for f in phase["rows"]} == {REMARK_CLASS}, phase["rows"]
    sent = [c for c in (_carried(t, p) for p in phase["packets"])
            if TCP in c and c[TCP].sport == shape.sport]
    sequences, data = set(), 0
    for c in sent:
        tos = c.tc if v6 else c.tos
        assert tos >> 2 == EF_TOS >> 2 and c[TCP].dport == shape.dport, c.summary()
        assert v6 or _ip_checksum(bytes(c)[:c.ihl * 4]) == 0, c.summary()
        if not len(c[TCP].payload):
            assert tos & 3 == 0, ("a bare acknowledgement carries no ECN", c.summary())
            continue
        # A retransmission is sent without ECT; the original carried it.
        if c[TCP].seq not in sequences:
            assert tos & 3 == 2, ("a data segment lost its ECT(0)", c.summary())
            data += 1
        sequences.add(c[TCP].seq)
    # Short of the rows' count: this host may coalesce the segments it
    # receives before the capture sees them.
    assert data, [c.summary() for c in sent[:8]]


# The fixed markings a case configures and then moves to under a live
# connection: AF11 then AF41 in the TOS byte, and for 4o6 a flow label each.
# The second is configured with an ECN bit set, which Linux's encapsulation
# replaces with the carried packet's ECN field, so the insert has to as well.
MARKINGS = {"6o4": ((0x28, None), (0x8a, None)), "4o6": ((0x28, 0x12345), (0x8a, 0x54321))}
AF21_TOS = 18 << 2


def _marking_options(mode, tos, label):
    if mode == "6o4":
        return ["tos", f"{tos:#x}"]
    return ["tclass", f"{tos:#x}", "flowlabel", f"{label:#x}"]


@pytest.mark.rfc("2983", section="3")
@pytest.mark.rfc("6040", section="4.1")
@pytest.mark.rfc("6437", section="2")
@pytest.mark.parametrize("tunnel_rig", ["6o4/marking", "4o6/marking"], indirect=True)
async def test_fixed_marking(tunnel_rig):
    """The outer header the hardware inserts carries the marking the tunnel
    is configured with -- a sit tunnel's `tos`, an ip6_tnl tunnel's `tclass`
    and `flowlabel` -- and a change to it under a live connection reaches the
    wire.

    Beside the configured codepoint the outer ECN field is the carried
    packet's, as Linux's encapsulation copies it (RFC 6040 §4.1, CE leaving
    as ECT(0)), whatever ECN bits the configured marking itself sets. Linux's own outer headers are the reference: a UDP upload
    into the tunnel is Linux's (_upload_refused()), and the requests of an
    exchange walking all four ECN encodings show the configured marking and
    the copy. The hardware's insert is TCP's: the LAN VM's connection
    negotiates ECN, so its data segments carry ECT(0) and its bare
    acknowledgements none, and every outer header the insert builds has to
    carry the marking with the matching ECN field.

    `ip tunnel change` then moves the marking under the connection. The
    adapter retires every flow through the device, the connection is
    readmitted, and its next phase leaves with the new marking.
    """
    r = tunnel_rig
    shape = r.shape
    ip = "ip6" if shape.family == 6 else "ip"
    first, second = MARKINGS[shape.mode]
    await _change(r.target, r, *_marking_options(shape.mode, *first))
    await _offload_table(r, match=f"{ip} saddr {r.lan_address} {ip} daddr {shape.inner_orch} "
                                  f"meta l4proto {{ tcp, udp }}")
    await _admit(r)
    _, _, requests, _ = await _stripped(r, AF11_TOS, f"marking-{shape.mode}")
    phases = await _insert_phases(
        r, f"marking-{shape.mode}-tcp",
        (None, lambda: _change(r.target, r, *_marking_options(shape.mode, *second))))
    # Linux's insert: the configured marking and every ECN encoding copied,
    # CE as ECT(0).
    assert _assert_marked(r, requests, first[0] >> 2, first[1], "udp").keys() == {0, 1, 2}
    # The hardware's, before and after the change.
    for phase, (tos, label) in zip(phases, (first, second)):
        assert _assert_marked(r, phase["packets"], tos >> 2, label, "tcp").keys() == {0, 2}


async def _steer(r, cpus, previous):
    """Every receive queue of the DUT's LAN port steered to `cpus` (RPS), as
    OpenWrt's packet steering sets a port up. What each queue had goes into
    `previous` before the queue is written, so a failure part-way leaves the
    caller exactly the queues to put back."""
    link = json.loads((await command(r.target, r.session, "ip", "-d", "-j", "link", "show",
                                     "dev", TARGET_LAN_IF))["stdout"])[0]
    for queue in range(link["num_rx_queues"]):
        path = f"/sys/class/net/{TARGET_LAN_IF}/queues/rx-{queue}/rps_cpus"
        previous[path] = (await read(r.target, r.session, path)).strip()
        written = await r.target.fs_write(r.session, path, cpus)
        assert written["errno"] == 0, (path, written)


@pytest.mark.rfc("6437", section="3")
@pytest.mark.rfc("6438", section="4")
@pytest.mark.parametrize("tunnel_rig", ["4o6/label"], indirect=True)
async def test_flow_label(tunnel_rig):
    """A 4o6 tunnel with no configured flow label: the outer header the
    hardware inserts carries the label Linux gave the connection's packets
    before it was offloaded, never zero and one for the whole connection --
    the entropy an AFTR's ECMP spreads its flows by (A373).

    Linux labels each outer header from the packet's hash
    (ip6_make_flowlabel()): with the LAN port's packets steered, as OpenWrt
    sets every port up by default, the hash RPS gave the frame on its way in,
    which is the flow's. The adapter is handed that same label, computed from
    the flow's tuple, so the label does not change when the connection moves
    to the hardware. Linux's outer headers are told from the insert's by the
    tunnel encapsulation limit option ip6tnl adds and the insert never
    builds. The capture spans the connection from its first segment."""
    from scapy.all import TCP, IPv6
    r = tunnel_rig
    shape = r.shape
    previous = {}

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    def tcp(state):
        return [f for f in state["flows"] if f["proto"] == "6"]

    try:
        await _steer(r, "f", previous)
        await _offload_table(r, "tcp")
        capture = Capture(r, "label-4o6")
        capture.snaplen = 128
        async with capture:
            async with GatedTcp(run, source=r.lan_address, sport=shape.sport,
                                peer=shape.inner_orch, dport=shape.dport,
                                label="flowtable_tunnel_label") as transfer:
                await transfer.warmed()
                installed = await r.wait(lambda s: len(tcp(s)) == 2)
                forward, _ = _directions(r, tcp(installed))
                await transfer.measure()
                after = await r.state()
    finally:
        unrestored = []
        for path, cpus in previous.items():
            written = await r.target.fs_write(r.session, path, cpus)
            if written["errno"]:
                unrestored.append((path, cpus, written))
        assert not unrestored, unrestored
    rows = {f["cookie"]: f for f in tcp(after)}
    carried = int(rows[forward["cookie"]]["packets"]) - int(forward["packets"]) \
        if forward["cookie"] in rows else 0
    labels = {"linux": [], "hardware": []}
    for p in capture.packets():
        inner = _carried(r, p)
        if TCP not in inner or inner[TCP].sport != shape.sport:
            continue
        labels["linux" if p[IPv6].nh == 60 else "hardware"].append(p[IPv6].fl)
    r.record("tunnel-label-4o6", {"forward": forward, "carried": carried,
                                  "labels": {k: sorted(set(v)) for k, v in labels.items()},
                                  "counts": {k: len(v) for k, v in labels.items()}})
    assert carried > 100, (forward, rows)
    assert labels["linux"] and labels["hardware"], {k: len(v) for k, v in labels.items()}
    every = set(labels["linux"]) | set(labels["hardware"])
    assert len(every) == 1 and 0 not in every, {k: sorted(set(v)) for k, v in labels.items()}


@pytest.mark.rfc("2983", section="3")
@pytest.mark.parametrize("tunnel_rig", ["6o4/inherit", "4o6/inherit"], indirect=True)
async def test_inherited_traffic_class(tunnel_rig):
    """A tunnel told to inherit the carried packet's codepoint.

    An ip6_tnl tunnel's `tclass inherit` has a microcode flag of its own, and
    the hardware's insert follows it: the LAN VM's connection leaves at AF21,
    and every outer header the insert builds carries AF21 beside the carried
    ECN field. A sit tunnel's `tos inherit` has none, so its flows are
    declined, and Linux carries the connection and inherits the codepoint
    itself.
    """
    r = tunnel_rig
    shape = r.shape
    await _change(r.target, r, "tclass" if shape.mode == "4o6" else "tos", "inherit")
    await _offload_table(r, "tcp")
    if shape.mode == "4o6":
        (phase,) = await _insert_phases(r, "inherit-4o6", tos=AF21_TOS)
        assert {_marking(r, p)["inner_dscp"] for p in phase["packets"]} == {AF21_TOS >> 2}
        assert _assert_marked(r, phase["packets"], None, None, "tcp").keys() == {0, 2}
        return

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    async with _ecn_capable(r.lan), GatedTcp(
            run, source=r.lan_address, sport=shape.sport, peer=shape.inner_orch,
            dport=shape.dport, label="flowtable_tunnel_inherit", tos=AF21_TOS) as transfer:
        await transfer.warmed()
        capture = Capture(r, "inherit-6o4")
        capture.snaplen = 128
        async with capture:
            await transfer.measure()
        state = await r.state()
    r.record("tunnel-inherit-6o4", state)
    assert not [f for f in state["flows"] if f["proto"] == "6"], state
    packets = capture.packets()
    assert {_marking(r, p)["inner_dscp"] for p in packets} == {AF21_TOS >> 2}
    assert _assert_marked(r, packets, None, None, "tcp").keys() == {0, 2}


@pytest.mark.rfc("2983", section="3")
@pytest.mark.parametrize("tunnel_rig", ["6o4/copy", "4o6/copy"], indirect=True)
async def test_outer_codepoint_on_receive(tunnel_rig):
    """The far end marks every outer header AF21 while the replies inside it
    leave at zero, each with an ECN encoding of its own. The hardware's strip
    removes the outer codepoint with the outer header: the replies reach the
    LAN VM at zero with their own ECN field.

    An ip6_tnl tunnel can be told otherwise: `dscp inherit` copies the outer
    codepoint into the carried header and nothing more, so a CE reply, whose
    outer header the far end sent at ECT(0), still arrives CE (RFC 6040
    §4.2). The strip's own copy adds the whole outer traffic class instead,
    ECN bits and all, so the adapter leaves that strip to Linux: turned on
    under the live flow, the setting retires it, every offer afterwards is
    declined, and the replies arrive copied as Linux copies them.
    """
    r = tunnel_rig
    shape = r.shape
    label = FLOW_LABEL if shape.family == 6 else None

    def sent_as_described(frames):
        # The far end's outer headers: AF21, beside each reply's own ECN
        # field as Linux encapsulates it, a CE reply's at ECT(0).
        markings = [_marking(r, p) for p in frames]
        assert len(markings) == COUNT, len(markings)
        for m in markings:
            assert (m["dscp"], m["ecn"]) == (AF21_TOS >> 2, 2 if m["inner_ecn"] == 3
                                             else m["inner_ecn"]), m
        assert {m["inner_ecn"] for m in markings} == {0, 1, 2, 3}, markings[:4]

    await _change(r.wan, r, "tclass" if shape.mode == "4o6" else "tos", f"{AF21_TOS:#x}")
    await _offload_table(r)
    await _admit(r)
    _, replies, _, sent = await _stripped(r, 0, f"copy-{shape.mode}")
    sent_as_described(sent)
    assert_remarked("strip", replies, COUNT, tos=0, label=label)
    if shape.mode == "6o4":
        return
    await _retired(r, await r.state(), lambda: _change(r.target, r, "dscp", "inherit"))
    _, replies, _, sent = await _stripped(r, 0, "copy-4o6-inherit", hardware=False)
    sent_as_described(sent)
    assert_remarked("strip, copied", replies, COUNT, tos=AF21_TOS, label=label)


@pytest.mark.rfc("6040", section="4.2")
@pytest.mark.parametrize("tunnel_rig", ["6o4/ce", "4o6/ce"], indirect=True)
async def test_outer_ce_on_receive(tunnel_rig):
    """Replies whose outer header arrives CE, as a congested router inside the
    tunnel marks it, are Linux's to receive: an ECT carried packet leaves CE
    and a Not-ECT one is dropped (RFC 6040 §4.2), which the hardware's strip
    cannot do -- it removed the outer header, mark and all (A372).

    The soft parser hands such a frame to the CPU before the strip entry is
    searched. So the replies sent ECT(0), ECT(1) or CE reach the LAN VM CE, each
    Not-ECT one is a frame error on the DUT's tunnel and never arrives, Linux
    sees every outer packet, and the strip counts none of them. With the mark
    gone, the same strip carries the next replies again."""
    r = tunnel_rig
    shape = r.shape
    count = 64
    await _offload_table(r)
    await _admit(r)
    answered, sent, moved = await _congested(r, count, f"ce-{shape.mode}")
    markings = [_marking(r, p) for p in sent]
    assert len(markings) == count and {m["ecn"] for m in markings} == {3}, markings[:4]
    assert {m["inner_ecn"] for m in markings} == {0, 1, 2, 3}, markings[:4]
    received = {f["n"]: f["tos"] & 3 for f in answered["fields"]}
    assert sorted(received) == [n for n in range(count) if n % 4], received
    assert set(received.values()) == {3}, received
    assert answered["lost"] == count // 4 and not any(answered["errors"].values()), answered
    assert moved["frame_errors"] == count // 4, moved
    assert moved["strip"] == 0 and moved["record"]["rx_packets"] == 0, moved
    assert moved["outer_seen"] >= count, moved
    _, replies, _, _ = await _stripped(r, 0, f"ce-after-{shape.mode}")
    assert {f["tos"] & 3 for f in replies} == {0, 1, 2, 3}, replies[:4]


@pytest.mark.parametrize("tunnel_rig", ["4o6/inherit"], indirect=True)
async def test_inherited_traffic_class_after_remark(qos, tunnel_rig):
    """A remark class on a connection through a `tclass inherit` tunnel: the
    hardware rewrites the carried header first and builds the outer header
    from it, so both leave at EF."""
    r, t = qos, tunnel_rig
    shape = t.shape
    await _change(t.target, t, "tclass", "inherit")
    async with remarking(r) as mark:
        try:
            await _offload_table(t, match=f"{shape.match(t.lan_address, 'tcp')} "
                                          f"ct mark set {mark:#x}")
            (phase,) = await _insert_phases(t, "inherit-remark-4o6", tos=AF21_TOS)
        finally:
            await t.delete_table()
    assert {_marking(t, p)["inner_dscp"] for p in phase["packets"]} == {EF_TOS >> 2}
    assert _assert_marked(t, phase["packets"], None, None, "tcp").keys() == {0, 2}


@pytest.mark.parametrize("upload", [True, False], ids=["insert", "strip"])
@pytest.mark.parametrize("tunnel_rig", ["6o4/rate", "4o6/rate"], indirect=True)
async def test_rate(tunnel_rig, upload):
    """TCP through the tunnel at the path's ceiling, inserting the outer
    header on the upload and stripping it on the download, every stream and
    its acknowledgements on a hardware entry while the rate is measured
    (_throughput)."""
    r = tunnel_rig
    shape = r.shape
    ip = "ip6" if shape.family == 6 else "ip"
    # The fixture exempts only its fixed port pair from the image's
    # masquerade; iperf3's streams take their own source ports.
    accept = ["POSTROUTING", "-s", r.lan_address, "-d", shape.inner_orch, "-p", "tcp",
              "--dport", str(shape.dport), "-j", "ACCEPT"]
    if shape.family == 4:
        await command(r.target, r.session, "iptables", "-t", "nat", "-I", *accept)
    hop = _tunnel_text(shape)

    def through_tunnel(data, acks):
        # Inserted on the way out of the LAN port, stripped on the way in
        # from the WAN port, for the data and its acknowledgements alike.
        for row in data + acks:
            side = row["out_tnl"] if row["in"] == TARGET_LAN_IF else row["in_tnl"]
            assert side == hop, (hop, row)

    try:
        await _offload_table(r, match=f"{ip} saddr {r.lan_address} tcp dport {shape.dport}")
        await tcp_floor(r, server=shape.inner_orch, client=r.lan_address, port=shape.dport,
                        upload=upload, floor=MIN_RATE, family=shape.family, check=through_tunnel,
                        label=f"tunnel-rate-{shape.mode}-{'insert' if upload else 'strip'}")
    finally:
        await r.delete_table()
        await command(r.target, r.session, "conntrack", "-D", "-p", "tcp",
                      "--orig-src", r.lan_address, "--orig-dst", shape.inner_orch,
                      "--dport", str(shape.dport), check=False)
        if shape.family == 4:
            await command(r.target, r.session, "iptables", "-t", "nat", "-D", *accept)


async def _follows(r, label, move, back, counter):
    """One TCP connection through the tunnel, measured in hardware three
    times: on the WAN host's own MAC, after `move()` points the outer path at
    MOVED_MAC, and after `back()` returns it. Each move must retire the
    generation it found -- its cookies gone, `counter` up -- and the next must
    come back by itself on the same connection, its inserted outer frames
    leaving for the new MAC.

    The outer path is a dependency of the inserting direction alone, in the
    outer header's family rather than the flow's: nothing the flow borrows
    watches it. The stripping direction goes with it, sharing the flow's
    handle."""
    from scapy.all import Ether
    shape = r.shape
    await _offload_table(r, "tcp")

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    def cookies(state):
        return {f["cookie"] for f in state["flows"]}

    # A retired flow is re-added by its next packet only once Netfilter's
    # garbage collection, a second or so later, has finished tearing the old
    # one down, and an admission that loses RTNL is offered again a second
    # after that. The phase that readmits runs for several seconds of both,
    # twice over: a decline late in the first is offered again only by the
    # second's packets, and with none the wait after it found no flow at all
    # (4o6, once in a full suite).
    readmit = 1024
    records = {}
    async with GatedTcp(run, source=r.lan_address, sport=shape.sport, peer=shape.inner_orch,
                        dport=shape.dport, label=f"flowtable_tunnel_{label}",
                        more=(readmit, readmit, 128, readmit, readmit, 128)) as transfer:
        await transfer.warmed()
        state = await r.wait(lambda s: len(s["flows"]) == _expected(r, "tcp"))
        for name, change, mac in (("own", None, r.wan_mac), ("moved", move, MOVED_MAC),
                                  ("back", back, r.wan_mac)):
            if change:
                old, counted = cookies(state), state[counter]
                await change()
                retired = await r.wait(lambda s: not old & cookies(s) and s[counter] > counted)
                assert retired["invalidated"] == 0 and retired["bindings"] == 2, retired
                # The next phases are what offer the connection again.
                await transfer.measure()
                await transfer.measure()
                state = await r.wait(lambda s: len(s["flows"]) == _expected(r, "tcp")
                                     and not old & cookies(s))
            before = await r.state()
            flows = await _both_directions(r, "tcp", before)
            forward, reverse = _directions(r, flows)
            _assert_tunnel(r, forward, reverse)
            sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF)
            capture = Capture(r, f"{label}-{name}")
            capture.snaplen = 128
            async with capture:
                await transfer.measure()
            sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF) - sent
            state = after = await r.state()
            new = {f["cookie"]: f for f in after["flows"]}
            kept = {forward["cookie"], reverse["cookie"]} <= new.keys()
            upload = int(new[forward["cookie"]]["packets"]) - int(forward["packets"]) if kept else 0
            download = int(new[reverse["cookie"]]["packets"]) - int(reverse["packets"]) if kept else 0
            packets = capture.packets()
            destinations = {p[Ether].dst for p in packets}
            records[name] = {"before": before, "after": after, "upload": upload, "download": download,
                             "software_wan_tx": sent, "outer_destinations": sorted(destinations),
                             "outer_neighbour": await _outer_neighbour(r)}
            r.record(f"tunnel-{label}", records)
            assert kept, ("readmitted mid-phase", name)
            assert upload > 100 and download > 100, records[name]
            assert 0 <= sent < upload // 4, records[name]
            _assert_outer(r, packets, 100)
            assert destinations == {mac}, (name, mac, destinations)
    # One connection throughout: the far end accepted no other, and the peer's
    # one socket would have failed on a reset.
    assert transfer.connections == 1, transfer.connections
    return records


@pytest.mark.parametrize("tunnel_rig", ["6o4/neighbour", "4o6/neighbour"], indirect=True)
async def test_outer_neighbour_moves(tunnel_rig):
    """The WAN host's outer endpoint moves to another MAC and says so -- a
    gratuitous ARP for 6o4's IPv4 outer header, an overriding Neighbor
    Advertisement for 4o6's IPv6 one -- and later moves back. The DUT's
    learned outer neighbour follows each time, the tunnel's established TCP
    connection is retired from hardware and readmitted on the same
    connection, and its inserted outer frames go to the MAC announced."""
    r = tunnel_rig
    shape = r.shape
    family = ["-6"] if shape.outer_family == 6 else []
    pinned = ["ip", *family, "neigh", "replace", shape.outer[1], "lladdr", r.wan_mac,
              "nud", "permanent", "dev", TARGET_WAN_IF]
    cleanup = []
    try:
        await _moved_host(r, cleanup)
        if shape.outer_family == 4:
            # This host would otherwise refresh its own entry for the DUT
            # with an ARP request from its usual MAC, and an ARP request
            # teaches its receiver the sender's MAC: the DUT would learn the
            # old one back. 4o6's entry is pinned by the fixture.
            await command(r.wan, r.session, "ip", "neigh", "replace", shape.outer[0], "lladdr",
                          r.dut_wan_mac, "nud", "permanent", "dev", r.wan_if)
            cleanup.append((r.wan, ["ip", "neigh", "replace", shape.outer[0], "lladdr", r.dut_wan_mac,
                                    "nud", "stale", "dev", r.wan_if]))
        # Learned rather than pinned: only a learned entry follows an
        # announcement.
        await command(r.target, r.session, "ip", *family, "neigh", "replace", shape.outer[1],
                      "lladdr", r.wan_mac, "nud", "reachable", "dev", TARGET_WAN_IF)
        cleanup.append((r.target, pinned))

        def announcing(mac, device):
            async def change():
                _announce(r, mac, device)
                for _ in range(20):
                    if (await _outer_neighbour(r)).get("lladdr") == mac:
                        return
                    await asyncio.sleep(0.25)
                pytest.fail(f"the DUT's outer neighbour never took {mac}: {await _outer_neighbour(r)}")
            return change

        await _follows(r, "outer-neighbour", announcing(MOVED_MAC, MOVED_DEV),
                       announcing(r.wan_mac, r.wan_if), "neighbour_invalidations")
    finally:
        await _undo(r, cleanup)


@pytest.mark.parametrize("tunnel_rig", ["6o4/route", "4o6/route"], indirect=True)
async def test_outer_route_moves(tunnel_rig):
    """The DUT's route to the WAN host's outer endpoint is replaced by one
    through a gateway at another MAC, and later removed, which returns the
    endpoint to its on-link route. The route watch matches the outer
    destination in the outer header's family, the tunnel's established TCP
    connection is retired and readmitted on the same connection, and its
    inserted outer frames go to whichever next hop the route names."""
    r = tunnel_rig
    shape = r.shape
    family = ["-6"] if shape.outer_family == 6 else []
    gateway = MOVED_GATEWAY[shape.mode]
    host = f"{shape.outer[1]}/{128 if shape.outer_family == 6 else 32}"
    cleanup = []
    unroute = (r.target, ["ip", *family, "route", "del", host, "dev", TARGET_WAN_IF])
    try:
        await _moved_host(r, cleanup)
        await command(r.target, r.session, "ip", *family, "neigh", "replace", gateway, "lladdr",
                      MOVED_MAC, "nud", "permanent", "dev", TARGET_WAN_IF)
        cleanup.append((r.target, ["ip", *family, "neigh", "del", gateway, "dev", TARGET_WAN_IF]))

        async def through_gateway():
            cleanup.append(unroute)
            await command(r.target, r.session, "ip", *family, "route", "replace", host, "via", gateway,
                          "dev", TARGET_WAN_IF, *([] if family else ["onlink"]))

        async def on_link():
            await command(r.target, r.session, *unroute[1])
            cleanup.remove(unroute)

        await _follows(r, "outer-route", through_gateway, on_link, "route_invalidations")
    finally:
        await _undo(r, cleanup)


@pytest.mark.parametrize("tunnel_rig", ["6o4/change"], indirect=True)
async def test_change_retires(tunnel_rig):
    """Reconfiguring the tunnel under a live flow retires it, and the flow
    readmitted afterwards carries the new outer header.

    `ip tunnel change` rewrites the device's parameters in place and raises
    only NETDEV_CHANGE, on a device that is always running with carrier. A
    flow admitted against the old parameters would otherwise keep sending the
    old header from hardware while software sent the new one. The TTL is what
    changes here because it is visible on the wire.
    """
    r = tunnel_rig
    flows, _ = await _established(r)
    before = await r.state()
    await command(r.target, r.session, "ip", "tunnel", "change", r.shape.device,
                  "ttl", str(CHANGED_TTL))
    retired = await r.wait(lambda s: s["entries"] == 0)
    assert retired["bindings"] == 2, retired
    assert retired["link_invalidations"] > before["link_invalidations"], (before, retired)
    # Readmitted against the new configuration, and the wire says so.
    flows = await _admit(r)
    forward, reverse = _directions(r, flows)
    _assert_tunnel(r, forward, reverse)
    async with Capture(r, "change") as capture:
        report = await _udp_exchange(r, 32)
    assert report == {"echoed": 32, "lost": 0}, report
    _assert_outer(r, capture.packets(), 32, ttl=CHANGED_TTL)
    r.record("tunnel-change", {"before": before, "retired": retired, "flows": flows})


INPUT_TABLE = "ask_tunnel_input_drop"
# Replies sent while the rule stands; each waits out the exchange's two-second
# timeout, so a few say as much as many.
HELD_COUNT = 8


def _input_drop(r, hook, statement="drop"):
    """A table acting on the tunnel remote's outer packets at the DUT's own
    `hook`, counted: dropping them, or the `statement` given."""
    dut, orch = r.shape.outer
    if r.shape.mode == "6o4":
        match = f"ip saddr {orch} ip daddr {dut} ip protocol 41"
    else:
        # l4proto looks past the destination options ip6tnl adds.
        match = f"ip6 saddr {orch} ip6 daddr {dut} meta l4proto 4"
    return f'''table inet {INPUT_TABLE} {{
 chain {hook} {{ type filter hook {hook} priority 0; policy accept;
 {match} counter {statement}
 }}
}}'''


async def _input_dropped(r):
    """Packets the drop rule has matched."""
    listing = json.loads((await command(r.target, r.session, "nft", "-j", "list", "table", "inet",
                                        INPUT_TABLE))["stdout"])
    return sum(expr["counter"]["packets"] for item in listing["nftables"] if "rule" in item
               for expr in item["rule"]["expr"] if "counter" in expr)


@pytest.mark.parametrize("hook", ["input", "prerouting"])
@pytest.mark.parametrize("tunnel_rig", ["6o4/input", "4o6/input"], indirect=True)
async def test_outer_drop_rule_holds_the_strip(tunnel_rig, hook):
    """A drop rule on the DUT's own prerouting or input for the tunnel
    remote's outer packets holds for the download the hardware strips (A498).

    In software the remote's outer packets cross the router's prerouting and
    input on their way to the tunnel device, and a drop there stops the
    tunnel's download; the strip takes them off the wire and forwards what
    they carry past both. So the installed strip has to be retired once the
    rule is committed -- by the next counter pass at the latest -- and no
    reply may reach the LAN VM while the rule stands, the rule's own counter
    showing it saw their outer packets. With the rule gone the strip is
    readmitted and carries the replies again, on the same boot. The table
    goes whatever the outcome.
    """
    r = tunnel_rig
    record = {"hook": hook, "rule": _input_drop(r, hook)}

    async def remove_table():
        await command(r.target, r.session, "nft", "delete", "table", "inet", INPUT_TABLE,
                      check=False)
        listed = await command(r.target, r.session, "nft", "list", "table", "inet", INPUT_TABLE,
                               check=False)
        assert listed["rc"], ("the drop table outlived the case", listed)

    # One a killed run left goes first, and this one whatever happens.
    await remove_table()
    try:
        await _offload_table(r)
        flows = await _admit(r)
        _, strip = _directions(r, flows)
        record["installed"] = installed = await r.state()
        await command(r.target, r.session, "nft", _input_drop(r, hook))
        # The next offer or counter pass finds the hooks could act on the
        # strip's outer packets, and retires it.
        record["retired"] = await r.wait(
            lambda s: strip["cookie"] not in {f["cookie"] for f in s["flows"]}
            and s["outer_invalidations"] > installed["outer_invalidations"], timeout=15)
        record["held"] = held = await _udp_exchange(r, HELD_COUNT)
        record["matched"] = matched = await _input_dropped(r)
        record["during"] = during = await r.state()
        await remove_table()
        record["readmitted"] = await _admit(r)
        record["after"] = after = await _udp_exchange(r, 16)
    finally:
        try:
            await remove_table()
        finally:
            r.record(f"tunnel-input-drop-{hook}", record)
    assert held == {"echoed": 0, "lost": HELD_COUNT}, (
        f"replies reached the LAN VM past a {hook} drop rule", record)
    assert matched >= HELD_COUNT, (f"the {hook} rule never saw the strip's outer packets", record)
    lan, orch = _bracketed(r.lan_address), _bracketed(r.shape.inner_orch)
    assert not [f for f in during["flows"] if f["src"].startswith(orch + ":")
                and f["dst"].startswith(lan + ":")], ("a strip stood past the rule", record)
    assert after == {"echoed": 16, "lost": 0}, ("the strip did not come back", record)


# Phases of the held case's connection: each keeps it moving a few seconds, as
# the readmitting phases of _insert_phases do.
HELD_PHASE, HELD_PHASES = 1024, 6


@pytest.mark.parametrize("tunnel_rig", ["6o4/held", "4o6/held"], indirect=True)
async def test_held_strip_keeps_its_insert_off(tunnel_rig):
    """While a rule at the DUT's prerouting acts on the tunnel remote's outer
    packets, a TCP connection's strip and its insert both stay in Linux, and
    both come back to hardware once the rule goes (A498).

    Nothing offers a tunnel's strip again but its insert's software traffic:
    an insert admitted while the strip is held -- TCP's is, whatever the
    tunnel's MTU -- would leave the download in Linux for the connection's
    life, long after the rule went. So the insert is held with it, its
    upload on the software fast path offering the flow again about once a
    second, and the first offer after the rule goes takes both in. The rule
    marks the outer packets rather than dropping them, so the connection keeps
    moving in software while it stands. The table goes whatever the outcome.
    """
    r = tunnel_rig
    shape = r.shape
    statement = "meta mark set 0x1"
    record = {"rule": _input_drop(r, "prerouting", statement)}

    def tcp(state):
        return {f["cookie"]: f for f in state["flows"] if f["proto"] == "6"}

    async def remove_table():
        await command(r.target, r.session, "nft", "delete", "table", "inet", INPUT_TABLE,
                      check=False)
        listed = await command(r.target, r.session, "nft", "list", "table", "inet", INPUT_TABLE,
                               check=False)
        assert listed["rc"], ("the rule's table outlived the case", listed)

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    # One a killed run left goes first, and this one whatever happens.
    await remove_table()
    back = None
    try:
        await _offload_table(r, "tcp")
        async with GatedTcp(run, source=r.lan_address, sport=shape.sport, peer=shape.inner_orch,
                            dport=shape.dport, label="flowtable_tunnel_held",
                            more=(HELD_PHASE,) * HELD_PHASES) as transfer:
            await transfer.warmed()
            record["installed"] = installed = await r.wait(lambda s: len(tcp(s)) == 2)
            await command(r.target, r.session, "nft", _input_drop(r, "prerouting", statement))
            # The next offer or counter pass retires the connection, its strip
            # held and its insert with it.
            record["retired"] = await r.wait(
                lambda s: not tcp(installed).keys() & tcp(s).keys()
                and s["outer_invalidations"] > installed["outer_invalidations"], timeout=15)
            # Offered again about once a second while it moves, and refused
            # both ways each time.
            await transfer.measure()
            await transfer.measure()
            record["held"] = held = await r.state()
            record["matched"] = matched = await _input_dropped(r)
            await remove_table()
            # Back on the first offer after the rule went: the connection
            # moves, its upload offering it whole.
            for _ in range(HELD_PHASES - 2):
                await transfer.measure()
                state = await r.state()
                if len(tcp(state)) == 2:
                    back = state
                    break
            record["back"] = back or await r.state()
    finally:
        try:
            await remove_table()
        finally:
            r.record("tunnel-held-strip", record)
    assert not tcp(held), ("a direction of the connection stood in hardware past the rule",
                           record)
    assert matched > 0, ("the rule never saw the remote's outer packets", record)
    assert back, ("the connection did not come back to hardware once the rule went", record)
    _assert_tunnel(r, *_directions(r, list(tcp(back).values())))


# Phases of the VRF case's connection, as the held case's.
VRF_PHASE, VRF_PHASES = 1024, 6


def _retired_by(state):
    """What retires a direction a VRF's coming holds: a link change, counted
    by the retirement worker's walk its registration asks for -- or a route
    change, when the VRF is the namespace's first. vrf_add_fib_rules() then
    adds the l3mdev rules in the same RTNL hold, and a rule added retires
    every direction as a route change, which counts first if the walk has
    not run yet."""
    return state["link_invalidations"] + state["route_invalidations"]


@pytest.mark.parametrize("tunnel_rig", ["6o4/vrf"], indirect=True)
async def test_vrf_holds_the_tunnel(tunnel_rig):
    """A VRF made in init_net while a 6o4 TCP connection runs in hardware both
    ways -- nothing enslaved to it, no route leaked into it -- holds the
    tunnel in software: its insert and its strip are retired, counted as a
    link change, or as a route change by the l3mdev rules the namespace's
    first VRF adds, and cdx's log says once that tunnels stay in software.
    The connection keeps moving in software while the VRF stands, offered
    again and refused both ways. With the VRF gone the log says so once, the
    routed multicast learner counts none of the l3mdev rules the VRF left as
    a policy rule, and the first offer after it takes both directions back,
    on the same boot. The VRF goes whatever the outcome, and so do the rules
    it left."""
    r = tunnel_rig
    shape = r.shape
    record = {"vrf": VRF, "table": VRF_TABLE}

    def tcp(state):
        return {f["cookie"]: f for f in state["flows"] if f["proto"] == "6"}

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    # One a killed run left goes first, and this one whatever happens.
    await vrf_gone(r)
    record["rules_before"] = rules = await l3mdev_rules(r)
    record["policy_before"] = policy = await mroute_policy_rules(r)
    back = None
    try:
        await _offload_table(r, "tcp")
        async with GatedTcp(run, source=r.lan_address, sport=shape.sport, peer=shape.inner_orch,
                            dport=shape.dport, label="flowtable_tunnel_vrf",
                            more=(VRF_PHASE,) * VRF_PHASES) as transfer:
            await transfer.warmed()
            record["installed"] = installed = await r.wait(lambda s: len(tcp(s)) == 2)
            _assert_tunnel(r, *_directions(r, list(tcp(installed).values())))
            record["lines_before"] = added, removed = await vrf_lines(r)
            await vrf_add(r)
            record["retired"] = await r.wait(
                lambda s: not tcp(installed).keys() & tcp(s).keys()
                and _retired_by(s) > _retired_by(installed), timeout=15)
            record["mrules_put_back"] = await l3mdev_mrules_present(r)
            # Offered again about once a second while it moves, and refused
            # both ways each time.
            await transfer.measure()
            await transfer.measure()
            record["held"] = held = await r.state()
            record["lines_held"] = lines_held = await vrf_lines(r)
            await vrf_gone(r)
            record["lines_gone"] = lines_gone = await vrf_lines(r)
            # The l3mdev rules the VRF left still stand, and are no policy.
            record["rules_left"] = await l3mdev_rules(r)
            record["policy_left"] = policy_left = await mroute_policy_rules(r)
            # Back on the first offer after the VRF went: the connection
            # moves, its upload offering it whole.
            for _ in range(VRF_PHASES - 2):
                await transfer.measure()
                state = await r.state()
                if len(tcp(state)) == 2:
                    back = state
                    break
            record["back"] = back or await r.state()
    finally:
        try:
            try:
                await vrf_gone(r)
            finally:
                await l3mdev_rules_forget(r, rules)
        finally:
            r.record("tunnel-vrf", record)
    assert not tcp(held), ("a direction of the connection stood in hardware past the VRF", record)
    assert lines_held == (added + 1, removed), (
        "the log did not say once that a VRF holds the tunnels", record)
    assert lines_gone == (added + 1, removed + 1), (
        "the log did not say once that the last VRF went", record)
    assert set(MULTICAST_LISTS) <= set(record["rules_left"]), (
        "the l3mdev mrules went with the VRF", record)
    assert policy_left == policy, (
        "the routed multicast learner counts a VRF's l3mdev rules as policy", record)
    assert back, ("the connection did not come back to hardware once the VRF went", record)
    _assert_tunnel(r, *_directions(r, list(tcp(back).values())))


# A police on what the WAN port receives, run in software: far above the
# connection's rate, and passing what exceeds it, so it drops nothing.
POLICE = ["matchall", "skip_hw", "action", "police", "rate", "1gbit", "burst", "1m",
          "conform-exceed", "pass"]
# How long the police's going has to retire the connection's insert -- one tc
# sample, its RTNL wait and the retirement worker -- and to have both halves
# back in hardware: that, then Netfilter's garbage collection tearing the
# retired flow down and the next upload segment offering it again.
SHAPED_RETIRED_WITHIN, SHAPED_BACK_WITHIN = 5, 10
# One tc sample interval and the pass's own RTNL wait, with margin.
SAMPLE_WAIT = 2.0
# Blocks of the phase the police goes under, which has to keep the connection
# moving past SHAPED_BACK_WITHIN in software; and of the phase that proves
# both halves in hardware afterwards.
SHAPED_READMIT, SHAPED_PROOF = 4096, 256


class _WanPolice:
    """POLICE on the WAN port's ingress -- the port below the tunnel -- where
    SQM's ingress half puts its filter: tc runs it on every frame the port
    hands up the stack, the tunnel's outer packets included. Any filter there
    keeps a tunnelled arrival out, since no police the hardware applies meters
    an outer packet. tc is not in the agent's argv allowlist, so it runs on
    the DUT's console, printk quietened so the adapter's line about the
    changed answer cannot break a command's framing. The clsact goes in
    remove(), and on the way out whatever happened."""

    def __init__(self, r, label):
        self.r, self.label = r, label
        self.console = self.printk = None
        self.logged_in = False

    async def tc(self, *argv, check=True):
        return await console_command(self.console, "tc", *argv, check=check, timeout=30)

    async def remove(self):
        await remove_qdisc(self.console, TARGET_WAN_IF, "clsact", "clsact")

    async def metered(self):
        """The bytes the police has metered: everything Linux took up the
        stack from the WAN port since it was added."""
        shown = (await self.tc("-s", "filter", "show", "dev", TARGET_WAN_IF, "ingress"))["stdout"]
        found = re.search(r"Sent (\d+) bytes \d+ pkt", shown)
        assert found, shown
        return int(found.group(1))

    async def __aenter__(self):
        self.console = Console.target(log_path=str(artifact_dir() / f"{self.label}-uart.log"))
        try:
            await asyncio.to_thread(self.console.login, "root", None)
            self.logged_in = True
            self.printk = " ".join((await read(self.r.target, self.r.session,
                                               "/proc/sys/kernel/printk")).split()[:4])
            await command(self.r.target, self.r.session, "sysctl", "-w", "kernel.printk=1 4 1 7")
            # One a killed run left goes first.
            await self.remove()
            await self.tc("qdisc", "add", "dev", TARGET_WAN_IF, "clsact")
            await self.tc("filter", "add", "dev", TARGET_WAN_IF, "ingress", "protocol", "all",
                          "pref", "1", *POLICE)
        except BaseException:
            await self.__aexit__(None, None, None)
            raise
        return self

    async def __aexit__(self, *exc):
        try:
            if self.logged_in:
                await self.remove()
        finally:
            try:
                if self.printk:
                    await command(self.r.target, self.r.session, "sysctl", "-w",
                                  f"kernel.printk={self.printk}")
            finally:
                self.console.close()


def _halves(r, state):
    """The connection's installed directions, (upload, download): the insert
    from the LAN VM and the strip from this host, each None while Linux
    carries it."""
    lan, orch = _bracketed(r.lan_address), _bracketed(r.shape.inner_orch)
    rows = [f for f in state["flows"] if f["proto"] == "6"]
    upload = [f for f in rows if f["src"].startswith(lan + ":")]
    download = [f for f in rows if f["src"].startswith(orch + ":")]
    assert len(upload) <= 1 and len(download) <= 1, rows
    return (upload or [None])[0], (download or [None])[0]


async def _until(r, predicate, seconds, since):
    """Read the adapter until `predicate` holds or `seconds` have passed since
    `since` (time.monotonic()): the state that answered and the seconds it
    took, or the last state read and None."""
    while True:
        state = await r.state()
        elapsed = time.monotonic() - since
        if predicate(state):
            return state, elapsed
        if elapsed >= seconds:
            return state, None
        await asyncio.sleep(0.2)


@pytest.mark.parametrize("tunnel_rig", ["6o4/shaped", "4o6/shaped"], indirect=True)
async def test_shaped_strip_comes_back_with_its_insert(tunnel_rig):
    """A police on the WAN port's ingress -- the port below the tunnel, where
    SQM's ifb shapes the download -- keeps a TCP connection's strip in Linux
    and lets its insert into hardware, and once it goes mid-connection both
    halves are in hardware again within seconds (A501).

    tc on what the port receives runs on the strip's outer packets, which no
    police the hardware applies meters, so the strip is refused (`tc_refused`)
    and the download crosses the police in software; the upload arrives on the
    LAN port and leaves through the tunnel, and nothing in software shapes
    that, so the insert is admitted. Nothing offers a strip again but its
    insert's software traffic, which stops once the insert is in hardware,
    whose counters then keep the flow alive: before the fix the download
    stayed in Linux until the connection ended. Now the tc sample's worker,
    seeing the answer let go of, retires the insert (`tc_invalidations`) and
    the connection's next upload segment offers the flow again, whole. A last
    phase proves both halves forward in hardware: each row moves, the WAN port
    sends next to none of the upload in software, and the tunnel's record
    counts what the two rows did. The police goes whatever the outcome.
    """
    r = tunnel_rig
    shape = r.shape
    record = {"police": POLICE}

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    try:
        await _offload_table(r, "tcp")
        async with _WanPolice(r, f"tunnel-shaped-{shape.mode}") as police:
            # The sample says so before the connection's first offer.
            await asyncio.sleep(SAMPLE_WAIT)
            record["before"] = before = await r.state()
            async with GatedTcp(run, source=r.lan_address, sport=shape.sport,
                                peer=shape.inner_orch, dport=shape.dport,
                                label="flowtable_tunnel_shaped",
                                more=(SHAPED_READMIT, SHAPED_PROOF)) as transfer:
                await transfer.warmed()
                # The insert in hardware, the strip refused.
                record["shaped"] = shaped = await r.wait(
                    lambda s: _halves(r, s)[0] and not _halves(r, s)[1]
                    and s["tc_refused"] > before["tc_refused"], timeout=15)
                insert = _halves(r, shaped)[0]
                sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF)
                metered = await police.metered()
                await transfer.measure()
                sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF) - sent
                metered = await police.metered() - metered
                record["shaped_phase"] = during = await r.state()
                upload, download = _halves(r, during)
                record["shaped_moved"] = {"software_wan_tx": sent, "metered": metered}
                assert download is None, ("the strip came into hardware past the police",
                                          record)
                assert upload and upload["cookie"] == insert["cookie"], (
                    "the insert left hardware while the police stood", record)
                moved = int(upload["packets"]) - int(insert["packets"])
                assert moved > 100, ("the upload did not cross the insert", moved, record)
                assert 0 <= sent < moved // 4, ("the upload left the WAN port in software",
                                                record)
                assert metered >= 128 * len(BLOCK), (
                    "the download did not cross the police in software", record)

                # The police goes under a live phase, the download still in
                # Linux.
                readmitting = asyncio.create_task(transfer.measure())
                try:
                    await asyncio.sleep(1.0)
                    await police.remove()
                    gone = time.monotonic()
                    retired, retired_after = await _until(
                        r, lambda s: s["tc_invalidations"] > shaped["tc_invalidations"],
                        SHAPED_RETIRED_WITHIN, gone)
                    record.update(retired=retired, retired_after=retired_after)
                    assert retired_after is not None, (
                        f"the insert was not retired within {SHAPED_RETIRED_WITHIN} s of the "
                        "police going", record)
                    back, back_after = await _until(r, lambda s: all(_halves(r, s)),
                                                    SHAPED_BACK_WITHIN, gone)
                    record.update(back=back, back_after=back_after)
                    assert back_after is not None, (
                        f"the connection was not back in hardware, whole, within "
                        f"{SHAPED_BACK_WITHIN} s of the police going", record)
                except BaseException:
                    readmitting.cancel()
                    await asyncio.gather(readmitting, return_exceptions=True)
                    raise
                await readmitting

                # Both halves in hardware, through a phase of their own.
                proof = await r.state()
                forward, reverse = _halves(r, proof)
                _assert_tunnel(r, forward, reverse)
                counted_before = _tunnel_record(r, proof)
                sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF)
                await transfer.measure()
                sent = await kernel_tx_packets(r.target, r.session, TARGET_WAN_IF) - sent
                record["proof"] = after = await r.state()
                counted_after = _tunnel_record(r, after)
            record["report"] = transfer.report
            new = {f["cookie"]: f for f in after["flows"]}
            kept = {forward["cookie"], reverse["cookie"]} <= new.keys()
            upload = int(new[forward["cookie"]]["packets"]) - int(forward["packets"]) if kept else 0
            download = int(new[reverse["cookie"]]["packets"]) - int(reverse["packets"]) if kept else 0
            counted = {k: counted_after[k] - counted_before[k] for k in counted_before}
            record["proof_moved"] = {"upload": upload, "download": download,
                                     "software_wan_tx": sent, "record": counted}
    finally:
        r.record(f"tunnel-shaped-{shape.mode}", record)
    assert kept, ("the connection was readmitted mid-phase", record)
    assert upload > 100 and download > 100, (upload, download, record)
    assert 0 <= sent < upload // 4, ("the upload left the WAN port in software", record)
    # The tunnel device's record counts what the two rows did: the insert's
    # the upload's, the strip's the download's.
    assert (counted["tx_packets"], counted["rx_packets"]) == (upload, download), (counted, record)
    assert after["tc_invalidations"] == retired["tc_invalidations"], (
        "tc retired the connection again once it was back", record)


@pytest.mark.parametrize("tunnel_rig", ["6o4/delete"], indirect=True)
async def test_delete_retires(tunnel_rig):
    """Deleting the tunnel device retires both directions and leaves the
    bindings up: the ports are untouched, admission stays open, and the next
    flow is judged against whatever tunnel exists then."""
    r = tunnel_rig
    flows, _ = await _established(r)
    assert len(flows) == _expected(r), flows
    before = await r.state()
    await command(r.target, r.session, "ip", "link", "del", r.shape.device)
    retired = await r.wait(lambda s: s["entries"] == 0)
    assert retired["bindings"] == 2 and retired["invalidated"] == 0, retired
    assert retired["rearms"] == before["rearms"], (before, retired)
    r.record("tunnel-delete", {"before": before, "retired": retired})
