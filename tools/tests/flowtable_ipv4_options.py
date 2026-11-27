"""IPv4 options and IPv6 hop-by-hop options on an offloaded flow are left to
Linux, as Linux leaves them.

A packet whose IPv4 header carries options is never one the software
flowtable forwards (ip_has_options()): it takes the classic path, which drops
a source-routed packet unless the receiving device accepts source routes
(net.ipv4.conf.*.accept_source_route, off on the gateway), and drops one whose
options do not parse, answering Parameter Problem. An IPv6 packet with a
hop-by-hop header is never one either (the flowtable takes no extension
header), and Linux acts on every option in it before forwarding, discarding
the packet for an unknown option whose type says so. A hardware entry may
forward only what Linux would, so the classifier hands such a packet to Linux
too, whatever tuple it carries (A369).

Each case establishes a connection that hardware carries both ways, then
injects segments on one of its tuples, after any translation: one carrying
Loose Source and Record Route, one carrying a Record Route option whose length
runs past the header, and a control without options -- for IPv6 one carrying
a hop-by-hop option Linux discards, and the control. Each kind carries a
marker of its own, and the far side's NIC is captured for the markers as raw
bytes, so a frame is found whatever shape the hardware left it in. The
control must arrive through the hardware entry, which proves both the capture
and the path; the others must not arrive at all. Injected TCP segments lie far
behind the receiver's window, so a receiver that does get one discards it with
a duplicate acknowledgement and the connection carries on.

Before the soft parser punted them, these leaked through an entry: TCP, a 6o4
tunnel's outer header and an inner IPv6 header's hop-by-hop options (the
strip's key holds neither), a 4o6 inner header behind ip6tnl's
encapsulation-limit destination options (the strip's entry for that shape
keys the options' next header, not the inner header), a tagged upload and a
transit tunnel's outer header. Two cases are guards the key alone already
refused, and must stay refused: a native IPv6 segment behind hop-by-hop
options, whose first header's protocol the receive port's key carries, and a
bare 4o6 frame, whose inner version and header length byte the strip's plain
entry keys. A PPPoE session's download is in flowtable_pppoe.py.
"""
from __future__ import annotations

import socket
import struct

import pytest

from _flowtable_ip_options import (ETH_P_8021Q, ETH_P_IP, ETH_P_IPV6, HOP_BY_HOP, OPTIONS, STALE,
                                   FarEnd, _4o6_segment, _6o4_segment, _assert_left_to_linux,
                                   _carried, _ethernet, _ipv4_segment, _ipv6_segment, _mac, _probe,
                                   _source_routes_refused, _tcp_rows, _with_options)
from _flowtable_ipv6 import PORTS as PORTS6, _offload_table as _offload_table6
from _flowtable_rig import TABLE, WAN_IP, DPORT, SPORT, command
from _flowtable_tunnel import _assert_tunnel, _both_directions, _directions, _offload_table
from _flowtable_vlan import VLAN_ID
from _gated_tcp import GatedTcp
from _topology import LAN_IPV6, TARGET_LAN_IF, TARGET_WAN_IF, WAN_IPV6, lan_run_python
from flowtable_transit import INNER4, _carried as _transit_carried, transit  # noqa: F401

# ip6tnl's own encapsulation-limit destination options header, ahead of the
# inner IPv4 header: next header 4, length 0, the limit option (type 4,
# length 1, limit 4) and a PadN of one byte. What a default ip6tnl peer sends.
ENCAP_LIMIT = bytes([socket.IPPROTO_IPIP, 0, 4, 1, 4, 1, 1, 0])
# Where the transit cases' injected datagrams go inside the tunnel: a port
# nothing listens on, so the LAN VM drops what does arrive.
TRANSIT_PORT = 48297


def _tagged(r) -> bytes:
    """The header of a frame from the LAN VM to the DUT's VLAN device, tagged
    for the rig's VLAN."""
    return (_mac(r.dut_lan_mac) + _mac(r.lan_mac)
            + struct.pack("!HHH", ETH_P_8021Q, VLAN_ID, ETH_P_IP))


def _hop_by_hop(option):
    """The extension header a HOP_BY_HOP kind puts ahead of TCP, or none."""
    from scapy.all import HBHOptUnknown, IPv6ExtHdrHopByHop
    if option is None:
        return None
    return IPv6ExtHdrHopByHop(options=[HBHOptUnknown(otype=option, optdata=b"\0" * 4)])


async def _tunnel_probe(r, build, label, segment, extra, kinds=OPTIONS):
    """A TCP connection from the LAN VM across the rig's tunnel, carried in
    hardware both ways, and a probe on its download: `build(value, marker,
    reply, seq, ack)` makes each frame, `seq` already behind the far end's
    window."""
    shape = r.shape
    await _offload_table(r, "tcp")

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    far = FarEnd(r.wan_if, shape.capture_filter(received=True), segment(shape.dport))
    try:
        await far.start()
        async with GatedTcp(run, source=r.lan_address, sport=shape.sport, peer=shape.inner_orch,
                            dport=shape.dport,
                            label="flowtable_" + label.replace("-", "_")) as transfer:
            await transfer.warmed()
            installed = await r.wait(lambda s: len(_tcp_rows(s)) == 2)
            forward, reverse = _directions(r, await _both_directions(r, "tcp", installed))
            _assert_tunnel(r, forward, reverse)
            state, reply_cookie, proof = await _carried(r, transfer)
            assert reply_cookie == reverse["cookie"], (reverse, proof)
            await far.stop()
            reply = transfer.peername
            seq, ack = far.position(reply)
            stale = (seq - STALE) % (1 << 32)
            report = await _probe(r, lambda value, marker: build(value, marker, reply, stale, ack),
                                  state, reply_cookie, label,
                                  {**extra, "reply": list(reply), "far_end": [seq, ack],
                                   "offload": proof, "outer": list(shape.outer)},
                                  kinds=kinds)
    finally:
        await far.stop()
        await command(r.target, r.session, "conntrack", "-D", "-p", "tcp",
                      "--orig-src", r.lan_address, "--orig-dst", shape.inner_orch,
                      "--dport", str(shape.dport), check=False)
    return report


def _6o4_frame(r, inner, options=b""):
    """A 6o4 download from the WAN host's outer endpoint, the outer IPv4
    header given `options`."""
    from scapy.all import IP, Raw
    dut_outer, orch_outer = r.shape.outer
    outer = bytes(IP(src=orch_outer, dst=dut_outer, proto=41, ttl=64) / Raw(inner))
    return _ethernet(r) + _with_options(outer, options)


def _4o6_frame(r, inner, prefix=b""):
    """A 4o6 download from the WAN host's outer endpoint: the inner IPv4
    packet next, or behind the destination options `prefix`."""
    from scapy.all import IPv6, Raw
    dut_outer, orch_outer = r.shape.outer
    outer = IPv6(src=orch_outer, dst=dut_outer, hlim=64,
                 nh=socket.IPPROTO_DSTOPTS if prefix else socket.IPPROTO_IPIP)
    return _ethernet(r, ETH_P_IPV6) + bytes(outer / Raw(prefix + inner))


def _inner_ipv4(r, options, marker, reply, seq, ack):
    from scapy.all import IP, TCP, Raw
    shape = r.shape
    inner = bytes(IP(src=shape.inner_orch, dst=reply[0], ttl=64)
                  / TCP(sport=shape.dport, dport=reply[1], flags="PA", seq=seq, ack=ack,
                        window=1024) / Raw(marker))
    return _with_options(inner, options)


def _inner_ipv6(r, header, marker, reply, seq, ack):
    from scapy.all import IPv6, TCP, Raw
    shape = r.shape
    packet = IPv6(src=shape.inner_orch, dst=reply[0], hlim=64)
    if header is not None:
        packet /= header
    packet /= TCP(sport=shape.dport, dport=reply[1], flags="PA", seq=seq, ack=ack,
                  window=1024) / Raw(marker)
    return bytes(packet)


@pytest.mark.rfc("791", section="3.1")
@pytest.mark.rfc("1812", section="5.2.4")
@pytest.mark.parametrize("rig", ["tcp"], indirect=True)
async def test_tcp_segment_with_options(rig):
    """On an offloaded TCP flow, a reply segment carrying LSRR or an option
    that does not parse is not forwarded to the LAN; one without options is,
    by the entry. The LAN VM's port is the kernel's pick, so the reply tuple
    is the translated one wherever the image's masquerade applies."""
    r = rig
    accepted = await _source_routes_refused(r)
    await r.nft(f'''table inet {TABLE} {{
 flowtable fast {{ hook ingress priority 0; devices = {{ {TARGET_LAN_IF}, {TARGET_WAN_IF} }}; flags offload; }}
 chain forward {{ type filter hook forward priority 0; policy accept;
 ip saddr {r.lan_ip} ip daddr {WAN_IP} tcp dport {DPORT} flow add @fast
 }}
}}''')
    await r.wait(lambda s: s["bindings"] == 2)

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    far = FarEnd(r.wan_if, f"tcp and src host {WAN_IP} and src port {DPORT}", _ipv4_segment)
    try:
        await far.start()
        async with GatedTcp(run, source=r.lan_ip, peer=WAN_IP, dport=DPORT,
                            label="flowtable_ipv4_options") as transfer:
            await transfer.warmed()
            await r.wait(lambda s: len(_tcp_rows(s)) == 2)
            state, reply_cookie, proof = await _carried(r, transfer)
            listing = await command(r.target, r.session, "conntrack", "-L", "-p", "tcp",
                                    "--orig-src", r.lan_ip, "--orig-dst", WAN_IP,
                                    "--dport", str(DPORT), "-o", "id")
            assert "[HW_OFFLOAD]" in listing["stdout"], listing
            await far.stop()
            reply = transfer.peername
            seq, ack = far.position(reply)
            from scapy.all import IP, TCP, Raw
            stale = (seq - STALE) % (1 << 32)

            def build(options, marker):
                packet = bytes(IP(src=WAN_IP, dst=reply[0], ttl=64)
                               / TCP(sport=DPORT, dport=reply[1], flags="PA", seq=stale, ack=ack,
                                     window=1024) / Raw(marker))
                return _ethernet(r) + _with_options(packet, options)

            report = await _probe(r, build, state, reply_cookie, "ip-options-tcp",
                                  {"accept_source_route": accepted, "reply": list(reply),
                                   "far_end": [seq, ack], "offload": proof,
                                   "conntrack": listing["stdout"]})
    finally:
        await far.stop()
        await command(r.target, r.session, "conntrack", "-D", "-p", "tcp", "--orig-src", r.lan_ip,
                      "--orig-dst", WAN_IP, "--dport", str(DPORT), check=False)
    _assert_left_to_linux(report)


@pytest.mark.rfc("4213")
@pytest.mark.rfc("791", section="3.1")
@pytest.mark.parametrize("tunnel_rig", ["6o4/options"], indirect=True)
async def test_6o4_outer_header_with_options(tunnel_rig):
    """On a TCP flow offloaded through a 6o4 tunnel, a download whose outer
    IPv4 header carries LSRR or an option that does not parse is not stripped
    and forwarded to the LAN; one whose outer header has none is. Addressed to
    the DUT itself, Linux drops such a packet before sit sees it."""
    r = tunnel_rig
    accepted = await _source_routes_refused(r)

    def build(options, marker, reply, seq, ack):
        return _6o4_frame(r, _inner_ipv6(r, None, marker, reply, seq, ack), options)

    report = await _tunnel_probe(r, build, "ip-options-6o4", _6o4_segment,
                                 {"accept_source_route": accepted})
    _assert_left_to_linux(report)


@pytest.mark.rfc("4213")
@pytest.mark.rfc("8200", section="4.2")
@pytest.mark.parametrize("tunnel_rig", ["6o4/hbh"], indirect=True)
async def test_6o4_inner_hop_by_hop(tunnel_rig):
    """On a TCP flow offloaded through a 6o4 tunnel, a download whose inner
    IPv6 header is followed by a hop-by-hop option Linux discards is not
    stripped and forwarded to the LAN; one without the header is. The strip's
    key holds the outer header and the inner tuple, not the inner header's own
    next header, so only the parser's check on the inner header keeps it off
    the entry; Linux would decapsulate it and drop it in the inner packet's
    hop-by-hop parse (ip6_rcv_core) after sit hands it on."""
    r = tunnel_rig

    def build(option, marker, reply, seq, ack):
        return _6o4_frame(r, _inner_ipv6(r, _hop_by_hop(option), marker, reply, seq, ack))

    report = await _tunnel_probe(r, build, "hop-by-hop-6o4", _6o4_segment, {},
                                 kinds=HOP_BY_HOP)
    _assert_left_to_linux(report)


@pytest.mark.rfc("2473")
@pytest.mark.rfc("791", section="3.1")
@pytest.mark.parametrize("tunnel_rig", ["4o6/encaplimit"], indirect=True)
async def test_4o6_inner_header_with_options(tunnel_rig):
    """On a TCP flow offloaded through a 4o6 tunnel, a download behind
    ip6tnl's encapsulation-limit destination options, as a default peer sends
    it, whose inner IPv4 header carries LSRR or an option that does not parse
    is not stripped and forwarded to the LAN; one whose inner header has none
    is. The strip's entry for that shape keys the options' next header where
    the plain one keys the inner header's version and length byte, so only the
    parser's check keeps such a frame off it. Linux would decapsulate it and
    drop it on the tunnel device's input, which accepts no source route
    either."""
    r = tunnel_rig
    accepted = await _source_routes_refused(r, r.shape.device)

    def build(options, marker, reply, seq, ack):
        return _4o6_frame(r, _inner_ipv4(r, options, marker, reply, seq, ack), ENCAP_LIMIT)

    report = await _tunnel_probe(r, build, "ip-options-4o6", _4o6_segment,
                                 {"accept_source_route": accepted, "prefix": ENCAP_LIMIT.hex()})
    _assert_left_to_linux(report)


@pytest.mark.rfc("2473")
@pytest.mark.parametrize("tunnel_rig", ["4o6/options"], indirect=True)
async def test_4o6_bare_inner_options_refused_by_key(tunnel_rig):
    """A guard: a 4o6 download with no destination options ahead of its inner
    IPv4 header, which carries LSRR or an option that does not parse, is not
    forwarded to the LAN; one whose inner header has none is. The strip's
    plain entry keys the byte after the outer header, the inner version and
    header length, so its key refuses such a frame whether or not the parser
    hands it to Linux first."""
    r = tunnel_rig
    accepted = await _source_routes_refused(r, r.shape.device)

    def build(options, marker, reply, seq, ack):
        return _4o6_frame(r, _inner_ipv4(r, options, marker, reply, seq, ack))

    report = await _tunnel_probe(r, build, "ip-options-4o6-bare", _4o6_segment,
                                 {"accept_source_route": accepted})
    _assert_left_to_linux(report)


@pytest.mark.rfc("791", section="3.1")
@pytest.mark.parametrize("vlan_rig", ["tcp"], indirect=True)
async def test_tagged_upload_with_options(vlan_rig):
    """On a TCP flow offloaded from a tagged LAN, an upload segment carrying
    LSRR or an option that does not parse, behind the 802.1Q tag, is not
    forwarded to the WAN host; one without options is, by the entry."""
    r = vlan_rig
    accepted = await _source_routes_refused(r, r.dut_vlan_if)
    await r.table()
    far = FarEnd(r.wan_if, f"tcp and src host {r.lan_ip} and src port {SPORT}", _ipv4_segment)
    try:
        await far.start()
        async with GatedTcp(r.run_peer, source=r.lan_ip, sport=SPORT, peer=WAN_IP, dport=DPORT,
                            label="flowtable_ipv4_options_vlan") as transfer:
            await transfer.warmed()
            await r.wait(lambda s: len(_tcp_rows(s)) == 2)
            state, forward_cookie, proof = await _carried(r, transfer, ingress=TARGET_LAN_IF)
            assert _tcp_rows(state)[forward_cookie]["in_vlan"] == str(VLAN_ID), proof
            await far.stop()
            seq, ack = far.position((WAN_IP, DPORT))
            from scapy.all import IP, TCP, Raw
            stale = (seq - STALE) % (1 << 32)

            def build(options, marker):
                packet = bytes(IP(src=r.lan_ip, dst=WAN_IP, ttl=64)
                               / TCP(sport=SPORT, dport=DPORT, flags="PA", seq=stale, ack=ack,
                                     window=1024) / Raw(marker))
                return _tagged(r) + _with_options(packet, options)

            report = await _probe(r, build, state, forward_cookie, "ip-options-vlan",
                                  {"accept_source_route": accepted, "far_end": [seq, ack],
                                   "offload": proof}, upload=True)
    finally:
        await far.stop()
        await command(r.target, r.session, "conntrack", "-D", "-p", "tcp", "--orig-src", r.lan_ip,
                      "--orig-dst", WAN_IP, "--dport", str(DPORT), check=False)
    _assert_left_to_linux(report)


@pytest.mark.rfc("791", section="3.1")
@pytest.mark.parametrize("transit", ["gre", "ipip"], indirect=True)
async def test_transit_outer_header_with_options(transit):
    """A GRE or IPIP tunnel through the DUT, carried in hardware: a frame of
    it toward the LAN VM whose outer header carries LSRR or an option that
    does not parse is not forwarded; one whose outer header has none is, by
    the transit entry."""
    r = transit
    accepted = await _source_routes_refused(r)
    await _transit_carried(r)
    state = await r.state()

    def rows(snapshot):
        return {f["cookie"]: f for f in snapshot["flows"] if int(f["proto"]) == r.proto_num}

    reply_cookie = next((c for c, f in rows(state).items() if f["in"] == TARGET_WAN_IF), None)
    assert reply_cookie is not None, ("the transit flow's download is not in hardware", state["flows"])
    from scapy.all import GRE, IP, UDP, Raw

    def build(options, marker):
        inner = IP(src=INNER4[0], dst=INNER4[1], ttl=64) / UDP(sport=TRANSIT_PORT,
                                                              dport=TRANSIT_PORT) / Raw(marker)
        payload = GRE(proto=ETH_P_IP) / inner if r.kind == "gre" else inner
        outer = bytes(IP(src=WAN_IP, dst=r.lan_ip, proto=r.proto_num, ttl=64) / payload)
        return _ethernet(r) + _with_options(outer, options)

    report = await _probe(r, build, state, reply_cookie, f"ip-options-transit-{r.kind}",
                          {"accept_source_route": accepted, "kind": r.kind}, rows=rows)
    _assert_left_to_linux(report)


@pytest.mark.rfc("8200", section="4.2")
async def test_tcp6_segment_with_hop_by_hop(ipv6_rig):
    """A guard: on an offloaded IPv6 TCP flow, a reply segment behind a
    hop-by-hop option Linux discards is not forwarded to the LAN; one without
    the header is, by the entry. The receive port's key carries the first IP
    header's protocol, which names the hop-by-hop header for such a segment,
    so the key refuses it whether or not the parser hands it to Linux first."""
    r = ipv6_rig
    _, dport = PORTS6["options"]
    await _offload_table6(r, f"ip6 saddr {LAN_IPV6} tcp dport {dport}")

    async def run(script, **kwargs):
        return await lan_run_python(r.lan, script, **kwargs)

    far = FarEnd(r.wan_if, f"ip6 and tcp and src host {WAN_IPV6} and src port {dport}",
                 _ipv6_segment)
    try:
        await far.start()
        async with GatedTcp(run, source=LAN_IPV6, peer=WAN_IPV6, dport=dport,
                            label="flowtable_hop_by_hop_tcp6") as transfer:
            await transfer.warmed()
            await r.wait(lambda s: len(_tcp_rows(s)) == 2)
            state, reply_cookie, proof = await _carried(r, transfer)
            await far.stop()
            reply = transfer.peername
            seq, ack = far.position(reply)
            from scapy.all import IPv6, TCP, Raw
            stale = (seq - STALE) % (1 << 32)

            def build(option, marker):
                packet = IPv6(src=WAN_IPV6, dst=reply[0], hlim=64)
                header = _hop_by_hop(option)
                if header is not None:
                    packet /= header
                packet /= (TCP(sport=dport, dport=reply[1], flags="PA", seq=stale, ack=ack,
                               window=1024) / Raw(marker))
                return _ethernet(r, ETH_P_IPV6) + bytes(packet)

            report = await _probe(r, build, state, reply_cookie, "hop-by-hop-tcp6",
                                  {"reply": list(reply), "far_end": [seq, ack], "offload": proof},
                                  kinds=HOP_BY_HOP)
    finally:
        await far.stop()
        await command(r.target, r.session, "conntrack", "-D", "-f", "ipv6", "-p", "tcp",
                      "--orig-src", LAN_IPV6, "--orig-dst", WAN_IPV6, "--dport", str(dport),
                      check=False)
    _assert_left_to_linux(report)
