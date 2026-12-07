"""Shared support for the IPv4 options and IPv6 hop-by-hop cases: building
the injected frames, finding a TCP end's position on the wire, injecting, and
counting by marker what reaches the far side (flowtable_ipv4_options.py,
flowtable_pppoe.py)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import secrets
import socket
import struct
import threading
import time
from contextlib import asynccontextmanager

import pytest

from _flowtable_rig import read
from _flowtable_tcp import software_tx
from _scapy_live import live_iface
from _topology import LAN_NIC, TARGET_LAN_IF, TARGET_WAN_IF, lan_run, lan_run_python
from ask_orch.counters import kernel_tx_packets

# Loose Source and Record Route through one hop, its pointer at that hop: an
# option that parses, and that Linux drops on input unless both `all` and the
# receiving device accept source routes. End of Option List pads it to eight
# bytes.
LSRR = bytes([0x83, 7, 4]) + socket.inet_aton("192.0.2.1") + bytes([0])
# Record Route claiming 39 bytes of a 4-byte option area: ip_options_compile()
# refuses it, and Linux answers Parameter Problem and drops the packet.
MALFORMED = bytes([0x07, 39, 4, 0])
OPTIONS = {"lsrr": LSRR, "malformed": MALFORMED, "control": b""}
# RFC 4727's experimental option type whose two high bits are 01: a node that
# does not know it discards the packet, silently (RFC 8200 4.2). Linux knows
# no such option, so ip6_parse_tlv() drops the packet before forwarding.
DISCARD_OPTION = 0x5E
HOP_BY_HOP = {"hop_by_hop": DISCARD_OPTION, "control": None}
ETH_P_IP, ETH_P_IPV6, ETH_P_8021Q = 0x0800, 0x86DD, 0x8100
# Copies of each kind, interleaved and this many seconds apart.
COPIES = 4
GAP = 0.05
# How far behind the far end's sequence number the injected segments lie:
# outside any receive window, so a receiver discards them as old.
STALE = 1 << 30
# Frames the DUT's kernel may send on the egress port while the probe runs:
# nothing of the probe's, which the hardware entry carries or Linux drops.
SOFTWARE_ALLOWANCE = 16
# The captures' own bound, should the stop never come.
CAPTURE_SECONDS = 30

CAPTURE = '''
import json, os, socket, time
markers = {{name: bytes.fromhex(marker) for name, marker in {markers!r}.items()}}
found = {{name: 0 for name in markers}}
samples = {{name: [] for name in markers}}
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
raw.bind(({nic!r}, 0))
raw.settimeout(0.1)
frames = 0
open({ready!r}, 'w').close()
end = time.monotonic() + {seconds}
while time.monotonic() < end and not os.path.exists({stop!r}):
    try:
        frame, address = raw.recvfrom(65535)
    except TimeoutError:
        continue
    if address[2] == socket.PACKET_OUTGOING:
        continue
    frames += 1
    for name, marker in markers.items():
        if marker in frame:
            found[name] += 1
            if len(samples[name]) < 2:
                samples[name].append(frame[:192].hex())
raw.close()
for path in ({ready!r}, {stop!r}):
    if os.path.exists(path):
        os.unlink(path)
print(json.dumps({{'found': found, 'samples': samples, 'frames': frames}}))
'''

INJECT = '''
import socket, time
frames = [bytes.fromhex(frame) for frame in {frames!r}]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
    raw.bind(({nic!r}, 0))
    for frame in frames:
        raw.send(frame)
        time.sleep({gap})
print('sent', len(frames))
'''


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _with_options(packet: bytes, options: bytes) -> bytes:
    """An IPv4 packet without options, given `options` after its 20-byte
    header, with its header length, total length and header checksum set to
    match. Spliced by hand so the bytes are exactly the option's, malformed
    or not. The payload is untouched: options are no part of the TCP or UDP
    checksum's pseudo-header."""
    if not options:
        return packet
    assert packet[0] == 0x45 and len(options) % 4 == 0, (packet[:1].hex(), options.hex())
    header = bytearray(packet[:20] + options)
    header[0] = 0x40 | len(header) // 4
    struct.pack_into("!H", header, 2, len(packet) + len(options))
    struct.pack_into("!H", header, 10, 0)
    struct.pack_into("!H", header, 10, _checksum(bytes(header)))
    return bytes(header) + packet[20:]


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def _ethernet(r, ethertype=ETH_P_IP) -> bytes:
    """The header of a frame from the WAN host to the DUT's WAN port."""
    return _mac(r.dut_wan_mac) + _mac(r.wan_mac) + struct.pack("!H", ethertype)


class FarEnd:
    """Where one end of the connection has got to, read off the wire as it
    sends: the last sequence number and acknowledgement of its segments, by
    the address and port it sends them to. `segment` takes the TCP segment,
    with its destination address, out of a captured frame, or None."""

    def __init__(self, iface, bpf, segment):
        from scapy.all import AsyncSniffer
        self.ready = threading.Event()
        self.ends = {}
        self.segment = segment
        self.iface = iface
        self.sniffer = AsyncSniffer(iface=iface, filter=bpf, store=False, prn=self._seen,
                                    started_callback=self.ready.set)

    def _seen(self, frame):
        found = self.segment(frame)
        if found is not None:
            destination, tcp = found
            self.ends[(ipaddress.ip_address(destination), int(tcp.dport))] = (int(tcp.seq), int(tcp.ack))

    async def start(self):
        live_iface(self.iface)
        self.sniffer.start()
        assert await asyncio.to_thread(self.ready.wait, 5), "the WAN capture did not start"

    async def stop(self):
        if self.sniffer.running:
            await asyncio.sleep(0.2)
            await asyncio.to_thread(self.sniffer.stop)

    def position(self, toward):
        key = (ipaddress.ip_address(toward[0]), int(toward[1]))
        assert key in self.ends, ("no segment of the end's toward the connection was captured",
                                  toward, list(self.ends))
        return self.ends[key]


def _ipv4_segment(frame):
    from scapy.all import IP, TCP
    if IP in frame and TCP in frame[IP]:
        return frame[IP].dst, frame[IP][TCP]
    return None


def _ipv6_segment(frame):
    from scapy.all import IPv6, TCP
    if IPv6 in frame and TCP in frame[IPv6]:
        return frame[IPv6].dst, frame[IPv6][TCP]
    return None


def _6o4_segment(sport):
    def segment(frame):
        from scapy.all import IP, IPv6, TCP
        if IP not in frame or frame[IP].proto != 41:
            return None
        inner = IPv6(bytes(frame[IP].payload))
        if TCP not in inner or inner[TCP].sport != sport:
            return None
        return inner.dst, inner[TCP]
    return segment


def _4o6_segment(sport):
    """The inner TCP segment of a 4o6 frame, next or behind the destination
    options of ip6tnl's encapsulation limit, which scapy decodes through."""
    def segment(frame):
        from scapy.all import IP, IPv6, TCP
        if IPv6 not in frame or IP not in frame[IPv6]:
            return None
        inner = frame[IPv6][IP]
        if TCP not in inner or inner[TCP].sport != sport:
            return None
        return inner.dst, inner[TCP]
    return segment


@asynccontextmanager
async def _lan_capture(lan, markers):
    """Count, by name, the frames arriving on the LAN VM's NIC that contain
    each of `markers`, while the body runs; the counts and a few samples land
    in the yielded dict once it has. A bounded process on the LAN VM,
    coordinated through a ready and a stop file."""
    token = secrets.token_hex(6)
    ready = f"/tmp/ask_ip_options_capture.{token}.ready"
    stop = f"/tmp/ask_ip_options_capture.{token}.stop"
    script = CAPTURE.format(markers={name: m.hex() for name, m in markers.items()}, nic=LAN_NIC,
                            ready=ready, stop=stop, seconds=CAPTURE_SECONDS)
    task = asyncio.create_task(lan_run_python(lan, script, timeout=CAPTURE_SECONDS + 15,
                                              label="ip_options_capture"))
    seen = {}
    try:
        deadline = time.monotonic() + 15
        while (await lan_run(lan, f"test -e {ready}", 5)).rc:
            if task.done():
                pytest.fail(f"the LAN capture ended before it started: {task.result().stdout}")
            assert time.monotonic() < deadline, "the LAN capture did not start"
            await asyncio.sleep(0.2)
        yield seen
    finally:
        try:
            await lan_run(lan, f"touch {stop}", 5)
        finally:
            result = await task
    assert result.rc == 0, result.stdout
    seen.update(json.loads(result.stdout.strip().splitlines()[-1]))


@asynccontextmanager
async def _wan_capture(device, markers):
    """As _lan_capture, on this host's WAN device: what the DUT forwards
    toward the WAN host. A thread with a packet socket, stopped once the body
    has run."""
    found = {name: 0 for name in markers}
    samples = {name: [] for name in markers}
    counts = {"frames": 0}
    ready, stop = threading.Event(), threading.Event()

    def capture():
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as raw:
            raw.bind((device, 0))
            raw.settimeout(0.1)
            ready.set()
            end = time.monotonic() + CAPTURE_SECONDS
            while time.monotonic() < end and not stop.is_set():
                try:
                    frame, address = raw.recvfrom(65535)
                except TimeoutError:
                    continue
                if address[2] == socket.PACKET_OUTGOING:
                    continue
                counts["frames"] += 1
                for name, marker in markers.items():
                    if marker in frame:
                        found[name] += 1
                        if len(samples[name]) < 2:
                            samples[name].append(frame[:192].hex())

    thread = threading.Thread(target=capture, name="ip_options_wan_capture", daemon=True)
    thread.start()
    seen = {}
    try:
        assert await asyncio.to_thread(ready.wait, 5), "the WAN capture did not start"
        yield seen
    finally:
        stop.set()
        await asyncio.to_thread(thread.join, CAPTURE_SECONDS)
    assert not thread.is_alive(), "the WAN capture did not stop"
    seen.update({"found": found, "samples": samples, "frames": counts["frames"]})


def _inject(device, frames):
    """Ethernet frames out of this host's `device`, GAP apart."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
        raw.bind((device, 0))
        for frame in frames:
            raw.send(frame)
            time.sleep(GAP)


def _inject_ip(device, packets):
    """IPv4 packets out of this host's point-to-point `device`, a ppp one,
    whose own framing goes on them, GAP apart."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP)) as raw:
        for packet in packets:
            raw.sendto(packet, (device, ETH_P_IP))
            time.sleep(GAP)


async def _lan_inject(lan, frames):
    """Ethernet frames out of the LAN VM's NIC, GAP apart."""
    result = await lan_run_python(lan, INJECT.format(frames=[f.hex() for f in frames], nic=LAN_NIC,
                                                     gap=GAP),
                                  timeout=30, label="ip_options_inject")
    assert result.rc == 0 and f"sent {len(frames)}" in result.stdout, result.stdout


def _tcp_rows(state):
    return {f["cookie"]: f for f in state["flows"] if f["proto"] == "6"}


async def _source_routes_refused(r, device=TARGET_WAN_IF):
    """Linux drops a source-routed packet on input unless both `all` and the
    receiving device accept source routes. The gateway accepts none, which is
    what makes dropping the LSRR segment Linux's behaviour here."""
    values = {name: (await read(r.target, r.session,
                                f"/proc/sys/net/ipv4/conf/{name}/accept_source_route")).strip()
              for name in ("all", device)}
    assert "0" in values.values(), (
        f"the DUT accepts source routes on {device}; Linux would not drop the LSRR segment", values)
    return values


async def _carried(r, transfer, ingress=TARGET_WAN_IF):
    """Release the connection's measured phase and prove hardware carried it
    both ways: both entries counted it and stayed the same entries, and the
    DUT's kernel sent next to nothing. Returns the state after it, the cookie
    of the direction received on `ingress` and the evidence."""
    before = await r.state()
    rows = _tcp_rows(before)
    assert len(rows) == 2, before
    tx = await software_tx(r)
    await transfer.measure()
    after = await r.state()
    tx = {dev: count - tx[dev] for dev, count in (await software_tx(r)).items()}
    now = _tcp_rows(after)
    assert now.keys() == rows.keys(), ("the connection was readmitted mid-measurement", before, after)
    carried = {now[c]["in"]: int(now[c]["packets"]) - int(rows[c]["packets"]) for c in rows}
    cookie = next(c for c, f in rows.items() if f["in"] == ingress)
    proof = {"rows": list(rows.values()), "carried": carried, "software_tx": tx}
    assert all(count > 100 for count in carried.values()), ("hardware did not carry the connection", proof)
    assert all(0 <= count <= 64 for count in tx.values()), ("the DUT's kernel forwarded the connection", proof)
    return after, cookie, proof


async def _probe(r, build, state, cookie, label, extra, *, kinds=OPTIONS, rows=_tcp_rows,
                 upload=False, inject=None):
    """Inject COPIES of every kind in `kinds`, each with a marker of its own
    and built into a frame by `build(kinds[kind], marker)`, and count what
    reaches the far side, what the entry `cookie` names carried and what the
    DUT's kernel sent toward the far side meanwhile. The frames go out of the
    WAN host's WAN device and are captured on the LAN VM; with `upload` they go
    out of the LAN VM and are captured on the WAN host. `inject(frames)`, a
    coroutine function, sends them some other way."""
    token = secrets.token_hex(6)
    markers = {kind: f"ASK-ip-options-{kind}-{token}".encode() for kind in kinds}
    frames = [build(kinds[kind], markers[kind]) for _ in range(COPIES) for kind in kinds]
    egress = TARGET_WAN_IF if upload else TARGET_LAN_IF
    capture = _wan_capture(r.wan_if, markers) if upload else _lan_capture(r.lan, markers)
    if inject is None:
        if upload:
            async def inject(frames):
                await _lan_inject(r.lan, frames)
        else:
            async def inject(frames):
                await asyncio.to_thread(_inject, r.wan_if, frames)
    tx = await kernel_tx_packets(r.target, r.session, egress)
    async with capture as seen:
        await inject(frames)
        await asyncio.sleep(1.0)
    after = await r.state()
    tx = await kernel_tx_packets(r.target, r.session, egress) - tx
    row = rows(after).get(cookie)
    report = {**extra, "kinds": list(kinds), "markers": {k: m.decode() for k, m in markers.items()},
              "frames": {kind: frames[i].hex() for i, kind in enumerate(kinds)},
              "capture": seen, "egress": egress, "software_tx": tx, "entry_row": row,
              "entry_packets": (int(row["packets"]) - int(rows(state)[cookie]["packets"])
                                if row else None)}
    r.record(label, report)
    return report


def _assert_left_to_linux(report):
    found = report["capture"]["found"]
    assert found["control"] == COPIES, (
        "the control segments did not all reach the far side: the capture or the path is broken", report)
    assert report["entry_packets"] is not None and report["entry_packets"] >= COPIES, (
        "the entry did not carry the control segments", report)
    assert report["software_tx"] <= SOFTWARE_ALLOWANCE, (
        "the DUT's kernel sent the probe on", report)
    leaked = {kind: found[kind] for kind in report["kinds"] if kind != "control" and found[kind]}
    assert not leaked, ("the hardware entry forwarded what Linux drops", leaked, report)
