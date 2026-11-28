"""What reassembly holds for incomplete datagrams stays within its limit.

Linux bounds the memory incomplete datagrams may pin: each reassembly queue is
charged its fragments' skb truesize, and no new queue is made once the total
passes the family's limit -- net.ipv4.ipfrag_high_thresh for IPv4, and for
IPv6 net.netfilter.nf_conntrack_frag6_high_thresh, the limit of netfilter's
defragmentation, which takes every IPv6 fragment first once conntrack is in
use (net.ipv6.ip6frag_high_thresh bounds the stack's own reassembly, which
then never sees an incomplete one). A fragment that never completes is held
until the reassembly timeout. The bound is only as good as truesize is
honest: a received frame pins the whole receive buffer it arrived in, unless
the driver copies it out, and a driver that charges less lets the limit admit
many times the memory it is meant to bound, to anyone who can send the router
first fragments.

Each case floods one family's first fragments at the DUT's WAN port from the
WAN host: each a datagram of its own that never completes, more than enough
to fill the limit at any plausible charge per fragment. A fragment carries
either eight bytes, small enough that a driver may copy it out of its
receive buffer, or LARGE, which no driver copies, so the buffer's own charge
is what holds the fragments to the limit. What the DUT then
holds is read as the fall in available memory (MemAvailable and the free
pages on the per-CPU lists) against a baseline taken just
before, and must stay within FACTOR times the configured limit, plus the
baseline's noise. IPv4's charged total is read beside it from
/proc/net/sockstat (FRAG), which also shows the flood filled the limit.
Netfilter's IPv6 queues are counted in no proc file, so for both families the
WAN port's software receive count shows the flood reached the stack. The
reassembly timeouts are shortened for the case, so it also shows the memory
coming back on the same boot once the queues expire.

A table using conntrack in the inet family is loaded for the case, so
netfilter's defragmentation takes the fragments of both families, as on any
gateway with a stateful firewall, whatever tables earlier cases left loaded.
"""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import json
import os
import re
import secrets
import socket
import statistics
import struct
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import pytest_asyncio

from _topology import TARGET_WAN_IF
from ask_orch.artifacts import record
from ask_orch.commands import command, read
from ask_orch.lifecycle import CleanupStack, checked

# Never-completing first fragments per case. Charged at the SKB_TRUESIZE of
# its eight bytes alone, a fragment's queue costs about 1 KiB, so this fills a
# 4 MiB limit twice over; charged at its whole receive buffer, twenty times.
# A LARGE one charged at its length costs about 2 KiB, so it fills the limit
# nearly four times over.
FLOOD = 8000
# The bytes a large first fragment carries: well past any receive copy, under
# the WAN's 1500-byte MTU, and a multiple of eight, as every fragment but the
# last must be (RFC 791 3.2, RFC 8200 4.5).
LARGE = 1200
# Over how long the flood is sent: well inside the timeout below, and slow
# enough that neither end's queues drop any of it.
FLOOD_SECONDS = 4.0
# The reassembly timeouts while a case holds them, in seconds (30 for IPv4
# and the stack's IPv6 by default, 60 for netfilter's IPv6).
FRAG_SECONDS = 15
# How long the DUT gets to take the flood in before the peak is read.
SETTLE = 1.0
# Held memory may be this many times the configured limit: each queue's own
# structures and the bookkeeping beside the buffers, with room to spare.
FACTOR = 3
# Available memory moved about 2 MB either way at idle on the rig. The noise
# allowance is twice the spread the baseline samples show, never less than
# this.
NOISE_FLOOR = 4 << 20
BASELINE_SAMPLES = 5
PEAK_SAMPLES = 3
# How long past the timeout the memory gets to come back.
RECOVERY_SLACK = 20
# The share of the peak that may still be missing once it has: what the slabs
# keep between their shrink and the reading.
RECOVERY_SHARE = 4
# Freed slab objects reach MemAvailable late on the KASAN image: its quarantine
# holds them, and SLUB keeps partly used slabs. A flood's queues are slab
# objects (skb heads of copied fragments, the queues themselves), so they came
# back at well under a megabyte a second after a long run, past the bound,
# while SUnreclaim fell steadily. Asking every cache to shrink empties the
# quarantine and frees empty slabs, which is what both readings are taken
# after; an object still allocated -- a leak -- survives it.
SHRINK_NETNS = "askreasm"
SHRINK = "for f in /sys/kernel/slab/*/shrink; do echo 1 > \"$f\"; done"

SYSCTL = "/proc/sys/net/"
SHORTENED = ("ipv4/ipfrag_time", "ipv6/ip6frag_time", "netfilter/nf_conntrack_frag6_timeout")
# The limit that holds a family's incomplete datagrams. For IPv6, netfilter's
# first; the stack's own counts too if its queues grew (FRAG6), which they do
# only if conntrack does not take the fragments.
LIMITS = {4: ("ipv4/ipfrag_high_thresh",),
          6: ("netfilter/nf_conntrack_frag6_high_thresh", "ipv6/ip6frag_high_thresh")}
GAUGES = {4: ("/proc/net/sockstat", "FRAG"), 6: ("/proc/net/sockstat6", "FRAG6")}

TABLE = "ask_reassembly_conntrack"
CONNTRACK_TABLE = f'''table inet {TABLE} {{
 chain prerouting {{ type filter hook prerouting priority 0; policy accept;
 ct state invalid counter
 }}
}}'''


def _host(*argv):
    """A command on this host, the WAN host, which sends the flood."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result.stdout


async def _write(r, path, value):
    """Write a /proc or /sys file on the DUT. The agent's rc is the byte count
    written, so success is a zero errno, not a zero rc."""
    result = await r.target.fs_write(r.session, path, value)
    assert result.get("errno") == 0 and result.get("rc", -1) >= 0, (path, result)
    return {"rc": 0}


async def _shrink_slabs(r):
    """Ask every slab cache on the DUT to shrink (SHRINK), through a shell in
    the fixture's own namespace, the agent's door to one."""
    await command(r.target, r.session, "ip", "netns", "exec", SHRINK_NETNS, "sh", "-c", SHRINK,
                  timeout_ms=60000)


def _eui64_link_local(mac):
    """The modified EUI-64 link-local address a MAC gives (RFC 4291 2.5.1)."""
    octets = bytearray(bytes.fromhex(mac.replace(":", "")))
    octets[0] ^= 0x02
    return str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + octets[:3] + b"\xff\xfe" + octets[3:]))


def _inject_interface():
    """The WAN host's interface toward the DUT: ASK_WAN_INJECT_IF, or the one
    holding the WAN traffic endpoint."""
    configured = os.environ.get("ASK_WAN_INJECT_IF")
    if configured:
        return configured
    endpoint = os.environ.get("ASK_WAN_IPERF_IP", "")
    for link in json.loads(_host("ip", "-j", "-4", "addr")):
        if any(a.get("local") == endpoint for a in link["addr_info"]):
            return link["ifname"]
    pytest.fail("set ASK_WAN_INJECT_IF to the WAN host's interface toward the DUT")


@pytest_asyncio.fixture
async def flood_rig(target_agent, aiohttp_session):
    """Both ends' addresses on the WAN segment, netfilter's defragmentation in
    use for both families, and the reassembly timeouts shortened; each put
    back as it was."""
    r = SimpleNamespace(target=target_agent, session=aiohttp_session)
    cleanup = CleanupStack()
    try:
        r.inject = _inject_interface()
        r.host_mac = Path("/sys/class/net", r.inject, "address").read_text().strip()
        r.dut_mac = (await read(r.target, r.session, f"/sys/class/net/{TARGET_WAN_IF}/address")).strip()
        r.page_size = await _page_size(r)
        dut = json.loads((await command(r.target, r.session, "ip", "-j", "addr", "show", "dev",
                                        TARGET_WAN_IF))["stdout"])[0]["addr_info"]
        wan = next(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}") for a in dut
                   if a["family"] == "inet")
        r.dut_ipv4 = str(wan.ip)
        r.dut_ipv6 = next((a["local"] for a in dut
                           if a["family"] == "inet6" and a.get("scope") == "link"), None)
        host = json.loads(_host("ip", "-j", "addr", "show", "dev", r.inject))[0]["addr_info"]
        r.host_ipv4 = next((a["local"] for a in host if a["family"] == "inet"
                            and ipaddress.ip_address(a["local"]) in wan.network), None)
        # Nothing is answered but the ICMPv6 a queue's expiry may send, so a
        # host without a link-local address of its own sends from the one its
        # MAC would give it.
        r.host_ipv6 = next((a["local"] for a in host
                            if a["family"] == "inet6" and a.get("scope") == "link"),
                           _eui64_link_local(r.host_mac))
        assert r.host_ipv4, ("the WAN host has no IPv4 address on the DUT's WAN segment",
                             r.inject, host, wan)
        # The namespace _shrink_slabs() runs its shell in; one a killed run
        # left goes first.
        await command(r.target, r.session, "ip", "netns", "del", SHRINK_NETNS, check=False)
        await command(r.target, r.session, "ip", "netns", "add", SHRINK_NETNS)
        cleanup.push(lambda: command(r.target, r.session, "ip", "netns", "del", SHRINK_NETNS))
        # A table a killed run left goes first.
        await command(r.target, r.session, "nft", "delete", "table", "inet", TABLE, check=False)
        await command(r.target, r.session, "nft", CONNTRACK_TABLE)
        cleanup.push(lambda: command(r.target, r.session, "nft", "delete", "table", "inet", TABLE))
        r.shortened = {}
        for name in SHORTENED:
            path = SYSCTL + name
            old = (await read(r.target, r.session, path)).strip()
            cleanup.push(lambda path=path, old=old: _write(r, path, old))
            await _write(r, path, str(FRAG_SECONDS))
            assert (await read(r.target, r.session, path)).strip() == str(FRAG_SECONDS), path
            r.shortened[name] = old
        record("reassembly-fixture", {
            "inject": r.inject, "host": [r.host_mac, r.host_ipv4, r.host_ipv6],
            "dut": [r.dut_mac, r.dut_ipv4, r.dut_ipv6], "timeouts_before": r.shortened,
            "timeouts": FRAG_SECONDS})
        yield r
    finally:
        await cleanup.teardown("reassembly flood")


async def _received(r):
    """Frames the WAN port received. Not the driver's software RX count: it
    leaves out every frame the stack drops, so each fragment refused at the
    reassembly limit would look as if it never arrived."""
    path = f"/sys/class/net/{TARGET_WAN_IF}/statistics/rx_packets"
    return int((await read(r.target, r.session, path)).strip())


# Read beside the available memory while it comes back: freed memory that has
# not reached it yet sits in slab (a KASAN kernel's quarantine, partly used
# slabs: SUnreclaim), so the trail tells whether that held it up.
BREAKDOWN = ("MemAvailable", "MemFree", "SUnreclaim")


async def _page_size(r):
    """The DUT kernel's page size, in bytes, as it reports it for a mapping of
    init's (a short file, unlike the agent's own)."""
    smaps = await read(r.target, r.session, "/proc/1/smaps")
    return int(re.search(r"^KernelPageSize:\s+(\d+) kB$", smaps, re.M)[1]) * 1024


async def _meminfo(r):
    """BREAKDOWN's fields of /proc/meminfo, in bytes, from one read; the free
    pages the per-CPU lists hold (PerCPULists, /proc/zoneinfo's pageset
    counts); and Available, the two together.

    A page freed onto a per-CPU list counts in neither MemFree nor
    MemAvailable, yet it is free. The lists hold tens of megabytes on the rig,
    and a burst of frees -- a flood's queues expiring, every slab shrink handing
    back its empty slabs -- lengthens them (their limit tunes itself up as a CPU
    frees in bulk), so MemAvailable alone read freed memory as still held."""
    text = await read(r.target, r.session, "/proc/meminfo")
    memory = {field: int(re.search(rf"^{field}:\s+(\d+) kB$", text, re.M)[1]) * 1024
              for field in BREAKDOWN}
    zones = await read(r.target, r.session, "/proc/zoneinfo")
    pages = sum(int(n) for n in re.findall(r"^\s+count:\s+(\d+)$", zones, re.M))
    memory["PerCPULists"] = pages * r.page_size
    memory["Available"] = memory["MemAvailable"] + memory["PerCPULists"]
    return memory


async def _available(r):
    """Available memory (see _meminfo), in bytes."""
    return (await _meminfo(r))["Available"]


async def _gauge(r, family):
    """(queues, bytes charged) of the stack's own reassembly for `family`;
    for IPv4 that is also netfilter's, which shares its queues."""
    path, tag = GAUGES[family]
    text = await read(r.target, r.session, path)
    found = re.search(rf"^{tag}: inuse (\d+) memory (\d+)$", text, re.M)
    assert found, (path, text)
    return int(found[1]), int(found[2])


def _checksum(header: bytes) -> int:
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _first_fragments(r, family, count, size):
    """`count` Ethernet frames, each the first fragment (offset 0, more to
    come) of a datagram of its own, from the WAN host to the DUT's WAN
    address. Each carries `size` bytes, at least a UDP header's worth, which
    IPv6 requires of a first fragment (RFC 8200 4.5), and a UDP length past
    them. Built by hand: scapy takes seconds over thousands, and the flood
    has to land well inside the timeout."""
    ethernet = bytes.fromhex(r.dut_mac.replace(":", "") + r.host_mac.replace(":", ""))
    datagram = struct.pack("!HHHH", 9, 9, max(1000, size + 8), 0) + bytes(size - 8)
    first = secrets.randbelow(1 << 16)
    frames = []
    if family == 4:
        ethernet += struct.pack("!H", 0x0800)
        src = socket.inet_pton(socket.AF_INET, r.host_ipv4)
        dst = socket.inet_pton(socket.AF_INET, r.dut_ipv4)
        for n in range(count):
            # Version 4, a 20-byte header, IP_MF at offset 0.
            header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram),
                                 (first + n) & 0xFFFF, 0x2000, 64, socket.IPPROTO_UDP, 0, src, dst)
            header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
            frames.append(ethernet + header + datagram)
    else:
        ethernet += struct.pack("!H", 0x86DD)
        src = socket.inet_pton(socket.AF_INET6, r.host_ipv6)
        dst = socket.inet_pton(socket.AF_INET6, r.dut_ipv6)
        for n in range(count):
            header = struct.pack("!IHBB16s16s", 0x60000000, 8 + len(datagram), 44, 64, src, dst)
            # Offset 0 with the M flag.
            fragment = struct.pack("!BBHI", socket.IPPROTO_UDP, 0, 1, (first << 16) + n)
            frames.append(ethernet + header + fragment + datagram)
    return frames


def _send(device, frames, seconds):
    """Send `frames` from `device` evenly over `seconds`; returns how long it
    took."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
        raw.bind((device, 0))
        start = time.monotonic()
        for n, frame in enumerate(frames, 1):
            while True:
                try:
                    raw.send(frame)
                    break
                except OSError as error:
                    if error.errno != errno.ENOBUFS:
                        raise
                    time.sleep(0.001)
            # Bursts of 200 back to back lost close to half the flood on the
            # way to the DUT; eight at a time lose none.
            if n % 8 == 0:
                delay = start + seconds * n / len(frames) - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
        return time.monotonic() - start


@pytest.mark.rfc("791", section="3.2")
@pytest.mark.rfc("8200", section="4.5")
@pytest.mark.parametrize("family,size", [(4, 8), (6, 8), (4, LARGE), (6, LARGE)],
                         ids=["ipv4", "ipv6", "ipv4-large", "ipv6-large"])
async def test_held_memory_within_limit(flood_rig, family, size):
    """FLOOD first fragments that never complete pin no more than FACTOR times
    the family's reassembly limit, and give it all back once they expire."""
    r = flood_rig
    if family == 6:
        assert r.dut_ipv6, (f"the DUT's {TARGET_WAN_IF} has no IPv6 link-local address", vars(r))
    limits = {name: int((await read(r.target, r.session, SYSCTL + name)).strip())
              for name in LIMITS[family]}
    # The reference is taken with nothing held back for the allocator, as the
    # readings it is compared with after the queues expire are.
    await _shrink_slabs(r)
    await asyncio.sleep(0.5)
    baseline = []
    for _ in range(BASELINE_SAMPLES):
        baseline.append(await _available(r))
        await asyncio.sleep(0.4)
    reference = int(statistics.median(baseline))
    noise = max(NOISE_FLOOR, 2 * (max(baseline) - min(baseline)))
    breakdown_before = await _meminfo(r)
    gauge_before = await _gauge(r, family)
    rx_before = await _received(r)

    frames = _first_fragments(r, family, FLOOD, size)
    flooded = time.monotonic()
    sending = await asyncio.to_thread(_send, r.inject, frames, FLOOD_SECONDS)
    await asyncio.sleep(SETTLE)
    peak, gauges = [], []
    for _ in range(PEAK_SAMPLES):
        peak.append(await _available(r))
        gauges.append(await _gauge(r, family))
    read_by = time.monotonic() - flooded
    rx_after = await _received(r)
    held = reference - min(peak)
    queues = max(g[0] for g in gauges)
    charged = max(g[1] for g in gauges)
    # IPv6's own reassembly counts toward the limit only if it, rather than
    # netfilter, took fragments.
    limit = limits[LIMITS[family][0]]
    if family == 6 and queues > gauge_before[0]:
        limit += limits[LIMITS[family][1]]

    # Read until the queues have certainly expired and the memory is back, or
    # the bound runs out; the trail shows how it came back either way. Once
    # the queues are gone, each reading follows a shrink of every slab cache,
    # as the reference did.
    allowance = max(noise, held // RECOVERY_SHARE)
    deadline = flooded + FRAG_SECONDS + RECOVERY_SLACK
    trail, recovered = [], False
    while not recovered and time.monotonic() < deadline:
        await asyncio.sleep(1.0)
        gauge = await _gauge(r, family)
        seconds = time.monotonic() - flooded
        expired = seconds > FRAG_SECONDS + 1 and gauge[0] <= gauge_before[0]
        if expired:
            await _shrink_slabs(r)
        memory = await _meminfo(r)
        now = memory["Available"]
        trail.append({"seconds": round(seconds, 1), "available": now, "gauge": gauge,
                      "free": memory["MemFree"], "per_cpu_lists": memory["PerCPULists"],
                      "sunreclaim": memory["SUnreclaim"], "shrunk": expired})
        recovered = expired and reference - now <= allowance

    report = {
        "family": family, "size": size, "flood": FLOOD, "send_seconds": round(sending, 3),
        "limits": limits, "limit": limit, "factor": FACTOR,
        "baseline": baseline, "reference": reference, "noise": noise,
        "breakdown_before": breakdown_before,
        "peak": peak, "peak_read_seconds": round(read_by, 2), "held": held,
        "held_over_limit": round(held / limit, 2),
        "gauge_before": gauge_before, "gauges": gauges,
        "held_over_charged": round(held / charged, 2) if charged else None,
        "held_per_queue": held // queues if queues else None,
        "received": rx_after - rx_before,
        "recovery_allowance": allowance, "recovered": recovered, "trail": trail,
    }
    record(f"reassembly-ipv{family}" + ("-large" if size == LARGE else ""), report)
    assert rx_after - rx_before >= FLOOD * 9 // 10, ("the flood did not reach the DUT", report)
    assert read_by < FRAG_SECONDS - 2, ("the peak was read after the first queues could expire", report)
    if family == 4:
        # The charge reached the limit, so it is the limit that bounded what
        # was admitted, whatever each fragment was charged.
        assert charged >= limit // 2, ("the flood did not fill IPv4's reassembly limit", report)
    assert held <= FACTOR * limit + noise, (
        f"incomplete IPv{family} datagrams pinned {held} bytes, {held / limit:.1f} times the "
        f"{limit}-byte reassembly limit (charged {charged} bytes for {queues} queues)", report)
    assert recovered, ("the held memory did not come back once the queues expired", report)
