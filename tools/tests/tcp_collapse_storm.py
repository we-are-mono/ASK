"""A peer that keeps a TCP connection the DUT terminates over its receive
limit with small out-of-order segments costs the DUT no more per segment
than duplicates do, and leaves another connection's throughput where a
stream of duplicates leaves it (CVE-2026-143240, A512).

When a segment needs memory past sk_rcvbuf, Linux prunes the socket
(tcp_prune_queue()): tcp_collapse_ofo_queue() walks the out-of-order queue,
up to an eighth of sk_rcvbuf of tiny segments, and tcp_collapse() walks the
whole receive queue. A segment that lands last in a full out-of-order queue
is then dropped with both queues unchanged, so the peer can send it again,
and every copy pays for both walks. Upstream c2213d9b61c1 lets a collapse run
only once an eighth of sk_rcvbuf of new memory was queued since the last
one, which a dropped segment never adds.

The DUT listens on its WAN address with a 64 MiB receive buffer and never
reads. The WAN host connects, sends IN_ORDER bytes, which opens the window,
then one-byte segments one byte apart past a hole at rcv_nxt until nearly
every segment TCP takes in is pruned (TcpExt PruneCalled against Tcp
InSegs): the socket is over its limit, and a dropped segment adds nothing to
bring it back. Then it sends

- the control: the last in-order byte again, a duplicate Linux drops and
  answers with an immediate ACK (TcpExt DelayedACKLost);
- the attack: one byte past the last segment queued, which lands last and is
  dropped after tcp_prune_queue() (PruneCalled).

A duplicate's cost depends on the image -- each sends an ACK, slow under
KASAN -- so the control is first sent alone at PROBE_RATE, and both then at
the rate that keeps the control's softirq time at LOAD of a CPU: well below
saturation with the bound, far past it without. Each alone gives the DUT's
softirq time per segment it took in, less what it spends idle; the
attack's may be at most RATIO times the control's. Each then runs beside a
TCP stream to an iperf3 server on the DUT, with RPS holding every WAN
receive on one CPU, so both streams share it; beside the attack the stream
has to keep SHARE of the rate it reached beside the control. TCP timestamps
are off on the DUT meanwhile, so the hand-built segments carry no options.
"""
from __future__ import annotations

import asyncio
import errno
import fcntl
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import termios
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import pytest_asyncio

from _native_process import dut_process
from _scapy_live import live_iface
from _topology import TARGET_WAN_IF
from _wan_host import checksum, host, inject_interface
from ask_orch.artifacts import record
from ask_orch.commands import command, read
from ask_orch.lifecycle import CleanupStack
from ask_orch.uart import Console

pytestmark = pytest.mark.requires("iperf3")

VICTIM_PORT = 48290
IPERF_PORT = 48291
# SO_RCVBUFFORCE: Linux doubles it, and locks it against autotuning, so the
# socket's limit is 64 MiB and an eighth of it is what each unbounded
# out-of-order walk covers.
RCVBUF = 32 << 20
# In-order data the DUT queues first: it opens the window the out-of-order
# segments go into (tcp_grow_window()), and the receive queue the collapse
# walks.
IN_ORDER = 8 << 20
# Out-of-order segments per round of the fill, the share of a round's
# segments that have to be pruned for the socket to count as over its
# limit, and the rounds after that.
FILL_ROUND = 4000
FILL_PRUNED = 0.9
FILL_MARGIN = 1
FILL_RATE = 20000
# At most twice the rounds that fill sk_rcvbuf at 1 KiB a segment, about the
# least a one-byte segment is charged; and the share of a round that has to
# reach TCP unless the round was pruned (a saturated CPU drops the rest).
FILL_ROUNDS = 2 * (2 * RCVBUF) // (FILL_ROUND * 1024)
FILL_TAKEN = 0.25
# The control alone, to learn its cost: rate and duration.
PROBE_RATE = 1000
PROBE_SECONDS = 4
# The share of a CPU the control's softirq time is to take at the rate both
# are then sent at, and the bounds of that rate.
LOAD = 0.25
RATE_MIN = 200
RATE_MAX = 20000
# The control and the attack alone: duration, and the idle reading taken
# over as long, so the DUT's own softirq time weighs little against theirs;
# the share of what was sent the control has to have taken in, well below
# saturation.
COST_SECONDS = 8
IDLE_SECONDS = COST_SECONDS
TAKEN = 0.9
# Beside the iperf3 stream.
IPERF_SECONDS = 8
# The attack's softirq time per segment against the control's, and the
# stream's rate beside the attack against beside the control. A dropped
# attack segment costs less than a duplicate, which also sends an ACK; a
# collapsing one costs a walk of both queues. Each bound sits between the two,
# with room to either side.
RATIO = 1.5
SHARE = 0.6
USER_HZ = 100
LIFETIME = 600
TIMESTAMPS = "/proc/sys/net/ipv4/tcp_timestamps"

# The DUT's end: a listener whose connections are held, never read.
VICTIM = '''
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, 33, {rcvbuf})  # SO_RCVBUFFORCE
s.bind(({address!r}, {port}))
s.listen(4)
held = []
while True:
    held.append(s.accept()[0])
'''


async def _write(r, path, value):
    """A /proc or /sys file on the DUT; the agent's rc is the byte count."""
    result = await r.target.fs_write(r.session, path, value)
    assert result.get("errno") == 0 and result.get("rc", -1) >= 0, (path, result)
    return {"rc": 0}


async def _listening(r, port, timeout=30):
    """Until the DUT's IPv4 TCP table holds a listener (state 0A) on
    `port`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = [line.split() for line in (await read(r.target, r.session, "/proc/net/tcp")).splitlines()[1:]]
        if any(row[1].endswith(f":{port:04X}") and row[3] == "0A" for row in rows):
            return
        await asyncio.sleep(0.5)
    pytest.fail(f"nothing listens on the DUT's port {port}")


@pytest_asyncio.fixture
async def collapse_rig(target_agent, aiohttp_session):
    """The two ends' addresses on the WAN segment; TCP timestamps off and
    every WAN receive steered to one CPU on the DUT; the held listener and
    an iperf3 server on another CPU running there. Each put back, or
    stopped, however the case ends."""
    r = SimpleNamespace(target=target_agent, session=aiohttp_session, console=Console.target())
    cleanup = CleanupStack()
    try:
        r.inject = inject_interface()
        r.host_mac = Path("/sys/class/net", r.inject, "address").read_text().strip()
        r.dut_mac = (await read(r.target, r.session, f"/sys/class/net/{TARGET_WAN_IF}/address")).strip()
        dut = json.loads((await command(r.target, r.session, "ip", "-j", "-4", "addr", "show", "dev",
                                        TARGET_WAN_IF))["stdout"])[0]["addr_info"]
        wan = ipaddress.ip_interface(f"{dut[0]['local']}/{dut[0]['prefixlen']}")
        r.dut_ipv4 = str(wan.ip)
        addresses = json.loads(host("ip", "-j", "-4", "addr", "show", "dev", r.inject))[0]["addr_info"]
        r.host_ipv4 = next((a["local"] for a in addresses
                            if ipaddress.ip_address(a["local"]) in wan.network), None)
        assert r.host_ipv4, ("the WAN host has no IPv4 address on the DUT's WAN segment", r.inject, wan)
        cpus = sorted(int(n) for n in re.findall(r"^cpu(\d+) ", await read(r.target, r.session, "/proc/stat"),
                                                 re.M))
        assert len(cpus) >= 2, cpus
        r.rps_cpu, r.iperf_cpu = cpus[-1], cpus[-2]

        old = (await read(r.target, r.session, TIMESTAMPS)).strip()
        cleanup.push(lambda: _write(r, TIMESTAMPS, old))
        await _write(r, TIMESTAMPS, "0")
        # The driver records the CPU a frame arrived on as its receive
        # queue, so RPS reads that queue's map.
        r.rps = {}
        for cpu in cpus:
            path = f"/sys/class/net/{TARGET_WAN_IF}/queues/rx-{cpu}/rps_cpus"
            r.rps[path] = (await read(r.target, r.session, path)).strip()
            cleanup.push(lambda path=path: _write(r, path, r.rps[path]))
            await _write(r, path, f"{1 << r.rps_cpu:x}")

        base = f"/tmp/ask_tcp_collapse_{os.getpid()}"
        await dut_process(cleanup, r.console, ["python3", "-c", VICTIM.format(
            rcvbuf=RCVBUF, address=r.dut_ipv4, port=VICTIM_PORT)], base=base + "_victim", lifetime=LIFETIME)
        await dut_process(cleanup, r.console, ["iperf3", "-s", "-B", r.dut_ipv4, "-p", str(IPERF_PORT),
                                               "-A", str(r.iperf_cpu)], base=base + "_iperf", lifetime=LIFETIME)
        await _listening(r, VICTIM_PORT)
        await _listening(r, IPERF_PORT)
        record("tcp-collapse-fixture", {
            "inject": r.inject, "host": [r.host_mac, r.host_ipv4], "dut": [r.dut_mac, r.dut_ipv4],
            "rps_cpu": r.rps_cpu, "iperf_cpu": r.iperf_cpu, "rps_before": r.rps, "timestamps_before": old})
        yield r
    finally:
        await cleanup.teardown("tcp collapse")


def _segment(r, seq, payload=b"\0"):
    """An Ethernet frame holding one segment of the held connection from the
    WAN host's end: `payload` at `seq`, acknowledging everything the DUT
    sent, no options."""
    src = socket.inet_aton(r.host_ipv4)
    dst = socket.inet_aton(r.dut_ipv4)
    tcp = struct.pack("!HHIIBBHHH", r.client_port, VICTIM_PORT, seq & 0xFFFFFFFF, r.ack,
                      5 << 4, 0x18, 0xFFFF, 0, 0) + payload
    pseudo = src + dst + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64,
                     socket.IPPROTO_TCP, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex(r.dut_mac.replace(":", "") + r.host_mac.replace(":", "")) + b"\x08\x00"
    return ethernet + ip + tcp


def _send(device, frames, rate, count=None, stop=None):
    """Send `frames` in turn, `count` of them or until `stop` is set, evenly
    at `rate` a second; returns how many were sent and over how long."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
        raw.bind((device, 0))
        start = time.monotonic()
        sent = 0
        while (count is None or sent < count) and not (stop and stop.is_set()):
            while True:
                try:
                    raw.send(frames[sent % len(frames)])
                    break
                except OSError as error:
                    if error.errno != errno.ENOBUFS:
                        raise
                    time.sleep(0.001)
            sent += 1
            # A few back to back at most: long bursts were lost on the way
            # to the DUT in the reassembly flood.
            if sent % 8 == 0:
                delay = start + sent / rate - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
        return sent, time.monotonic() - start


def _table(text, prefix):
    """A /proc/net/{snmp,netstat} section: its header line and value line,
    paired."""
    lines = [line.split() for line in text.splitlines() if line.startswith(prefix + ":")]
    assert len(lines) == 2, (prefix, text)
    return dict(zip(lines[0][1:], map(int, lines[1][1:]), strict=True))


async def _sample(r):
    """The counters a phase is read by: every CPU's softirq time, in
    USER_HZ ticks, TCP's segments in and the TcpExt counters, and when."""
    stat = await read(r.target, r.session, "/proc/stat")
    # user nice system idle iowait irq softirq ...
    softirq = {f"cpu{m[0]}": int(m[1]) for m in
               re.findall(r"^cpu(\d+) (?:\d+ ){6}(\d+) ", stat, re.M)}
    assert softirq, stat
    snmp = _table(await read(r.target, r.session, "/proc/net/snmp"), "Tcp")
    ext = _table(await read(r.target, r.session, "/proc/net/netstat"), "TcpExt")
    return {"at": time.monotonic(), "softirq": softirq, "InSegs": snmp["InSegs"],
            **{k: ext[k] for k in ("PruneCalled", "RcvPruned", "OfoPruned", "TCPOFODrop",
                                   "TCPOFOQueue", "TCPRcvCollapsed", "DelayedACKLost")}}


def _delta(before, after):
    out = {k: after[k] - before[k] for k in before if k not in ("at", "softirq")}
    out["seconds"] = after["at"] - before["at"]
    out["softirq_ticks"] = {cpu: after["softirq"][cpu] - before["softirq"][cpu] for cpu in before["softirq"]}
    out["softirq_seconds"] = sum(out["softirq_ticks"].values()) / USER_HZ
    return out


class Handshake:
    """The SYN-ACK of the held connection and the DUT's last ACK on it, as the
    WAN host's interface sees them."""

    def __init__(self, r):
        from scapy.all import AsyncSniffer
        self.ready = threading.Event()
        self.sniffer = AsyncSniffer(
            iface=live_iface(r.inject), store=True, started_callback=self.ready.set,
            filter=f"tcp and src host {r.dut_ipv4} and src port {VICTIM_PORT} and dst host {r.host_ipv4}")

    def start(self):
        self.sniffer.start()
        assert self.ready.wait(5), "the handshake capture did not start"

    def close(self):
        if self.sniffer.running:
            self.sniffer.stop()

    def stop(self, port):
        from scapy.all import TCP
        packets = [p[TCP] for p in (self.sniffer.stop() or []) if TCP in p and p[TCP].dport == port]
        synack = next((p for p in packets if p.flags.S and p.flags.A), None)
        assert synack, "the DUT's SYN-ACK was not captured"
        wscale = next((value for name, value in synack.options if name == "WScale"), 0)
        last = packets[-1]
        return synack, wscale, last


async def _connect(r):
    """The held connection, its IN_ORDER bytes all acknowledged: returns the
    socket, and sets on `r` the sequence numbers and window the hand-built
    segments go by."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    capture = None
    try:
        sock.bind((r.host_ipv4, 0))
        r.client_port = sock.getsockname()[1]
        capture = Handshake(r)
        capture.start()
        sock.settimeout(30)
        await asyncio.to_thread(sock.connect, (r.dut_ipv4, VICTIM_PORT))
        await asyncio.to_thread(sock.sendall, bytes(IN_ORDER))
        deadline = time.monotonic() + 60
        while (unacked := struct.unpack("i", fcntl.ioctl(sock, termios.TIOCOUTQ, b"\0" * 4))[0]):
            assert time.monotonic() < deadline, f"the DUT left {unacked} bytes unacknowledged"
            await asyncio.sleep(0.1)
        await asyncio.sleep(0.5)
        synack, wscale, last = capture.stop(r.client_port)
        r.ack = (synack.seq + 1) & 0xFFFFFFFF
        r.rcv_nxt = (synack.ack + IN_ORDER) & 0xFFFFFFFF
        assert last.ack == r.rcv_nxt, ("the DUT's last ACK is not at the end of the data", last.ack, r.rcv_nxt)
        r.window = last.window << wscale
        return sock
    except BaseException:
        if capture:
            capture.close()
        sock.close()
        raise


async def _fill(r):
    """One-byte segments one byte apart past the hole at rcv_nxt, round after
    round, until nearly every segment the DUT takes in is pruned, and
    FILL_MARGIN rounds more; returns the sequence number past the last one
    and the rounds' counters. Fails at once when a round neither reaches TCP
    nor is pruned, and after FILL_ROUNDS."""
    rounds, offset, over = [], 1, 0
    while over <= FILL_MARGIN:
        assert len(rounds) < FILL_ROUNDS, (
            f"the socket did not go over its limit in {FILL_ROUNDS} rounds", rounds)
        # This round's segments and the attack's past them, inside the
        # window the DUT advertised.
        assert offset + 2 * FILL_ROUND + 2 < r.window, (
            "the window ran out before the socket went over its limit", r.window, rounds)
        frames = [_segment(r, r.rcv_nxt + offset + 2 * k) for k in range(FILL_ROUND)]
        before = await _sample(r)
        await asyncio.to_thread(_send, r.inject, frames, FILL_RATE, FILL_ROUND)
        await asyncio.sleep(0.5)
        delta = _delta(before, await _sample(r))
        rounds.append({k: delta[k] for k in ("InSegs", "PruneCalled", "TCPOFOQueue", "TCPOFODrop",
                                             "TCPRcvCollapsed")})
        offset += 2 * FILL_ROUND
        # A round TCP takes little of is one the socket's pruning slowed:
        # some of it was pruned.
        assert delta["PruneCalled"] or delta["InSegs"] >= FILL_TAKEN * FILL_ROUND, (
            "the out-of-order segments are not reaching the DUT's TCP", rounds)
        pruned = delta["InSegs"] and delta["PruneCalled"] >= FILL_PRUNED * delta["InSegs"]
        over = over + 1 if pruned else 0
    return r.rcv_nxt + offset + 1, rounds


async def _cost(r, frame, idle_rate, rate, seconds):
    """The DUT's softirq time per segment it took in, as `frame` arrives
    alone at `rate` for `seconds`, less its idle softirq time over as long."""
    before = await _sample(r)
    sent, elapsed = await asyncio.to_thread(_send, r.inject, [frame], rate, round(rate * seconds))
    await asyncio.sleep(0.5)
    delta = _delta(before, await _sample(r))
    busy = delta["softirq_seconds"] - idle_rate * delta["seconds"]
    delta.update(rate=rate, sent=sent, send_seconds=round(elapsed, 2),
                 microseconds_per_segment=round(1e6 * busy / max(delta["InSegs"], 1), 2))
    return delta


async def _beside(r, frame, rate):
    """The rate of a TCP stream from the WAN host to the DUT's iperf3 server
    while `frame` arrives at `rate`; 0 if the stream did not finish."""
    stop = threading.Event()
    stream = asyncio.create_task(asyncio.to_thread(_send, r.inject, [frame], rate, None, stop))
    try:
        await asyncio.sleep(1)
        try:
            result = await asyncio.to_thread(subprocess.run, [
                "iperf3", "-c", r.dut_ipv4, "-B", r.host_ipv4, "-p", str(IPERF_PORT),
                "-t", str(IPERF_SECONDS), "-J"], capture_output=True, text=True,
                timeout=IPERF_SECONDS + 60)
            rc, stdout, stderr = result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired as error:
            rc, stdout, stderr = None, str(error.stdout or ""), "iperf3 did not finish"
    finally:
        stop.set()
        sent, seconds = await stream
    try:
        bps = json.loads(stdout)["end"]["sum_received"]["bits_per_second"]
    except (ValueError, KeyError, TypeError):
        bps = 0
    return {"bps": bps, "rc": rc, "sent": sent, "send_seconds": round(seconds, 2),
            "stderr": stderr[-2000:], "error": None if bps else stdout[-2000:]}


async def test_receive_queue_collapse_rate_limited(collapse_rig):
    """Small out-of-order segments that keep a router-terminated connection
    over its receive limit cost the DUT about what duplicates do, and leave a
    concurrent connection's throughput where duplicates leave it."""
    r = collapse_rig
    idle = await _sample(r)
    await asyncio.sleep(IDLE_SECONDS)
    idle = _delta(idle, await _sample(r))
    idle_rate = idle["softirq_seconds"] / idle["seconds"]

    sock = await _connect(r)
    report = {"rcvbuf": 2 * RCVBUF, "in_order": IN_ORDER, "window": r.window, "idle": idle,
              "idle_softirq_rate": idle_rate}
    try:
        attack_seq, report["fill"] = await _fill(r)
        control = _segment(r, r.rcv_nxt - 1)
        attack = _segment(r, attack_seq)
        probe = report["probe"] = await _cost(r, control, idle_rate, PROBE_RATE, PROBE_SECONDS)
        assert probe["microseconds_per_segment"] > 0 and probe["InSegs"] >= TAKEN * probe["sent"], (
            "the control's cost could not be measured", report)
        rate = report["rate"] = round(min(RATE_MAX, max(
            RATE_MIN, LOAD * 1e6 / probe["microseconds_per_segment"])))
        costs = report["costs"] = {"control": await _cost(r, control, idle_rate, rate, COST_SECONDS),
                                   "attack": await _cost(r, attack, idle_rate, rate, COST_SECONDS)}
        streams = report["streams"] = {"control": await _beside(r, control, rate),
                                       "attack": await _beside(r, attack, rate)}
    finally:
        sock.close()
        record("tcp-collapse", report)

    control_cost = costs["control"]["microseconds_per_segment"]
    attack_cost = costs["attack"]["microseconds_per_segment"]
    report["cost_ratio"] = round(attack_cost / control_cost, 2) if control_cost > 0 else None
    report["stream_share"] = (round(streams["attack"]["bps"] / streams["control"]["bps"], 2)
                              if streams["control"]["bps"] else None)
    record("tcp-collapse", report)
    # Each stream took the path it is meant to: duplicates the retransmit
    # path, all of them taken in at this rate, and the attack
    # tcp_prune_queue() on an over-limit socket.
    assert costs["control"]["InSegs"] >= TAKEN * costs["control"]["sent"], (
        "the DUT did not take in the control at the rate chosen for it", report)
    assert costs["control"]["DelayedACKLost"] >= FILL_PRUNED * costs["control"]["InSegs"] > 0, (
        "the control segments were not taken as duplicates", report)
    assert costs["attack"]["PruneCalled"] >= FILL_PRUNED * costs["attack"]["InSegs"] > 0, (
        "the attack segments did not reach tcp_prune_queue(): the socket was not over its limit", report)
    assert control_cost > 0, ("the control's softirq time did not rise above idle", report)
    assert streams["control"]["bps"] > 0, ("the stream beside the control did not finish", report)
    assert attack_cost <= RATIO * control_cost, (
        f"an attack segment cost the DUT {attack_cost} us of softirq time, more than {RATIO} times "
        f"a duplicate's {control_cost} us: the receive queues are collapsed per segment", report)
    assert streams["attack"]["bps"] >= SHARE * streams["control"]["bps"], (
        f"beside the attack the stream reached {streams['attack']['bps']:.0f} bit/s, less than "
        f"{SHARE} of the {streams['control']['bps']:.0f} bit/s it reached beside duplicates", report)
