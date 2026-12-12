"""What Linux on the DUT received or sent on a port, counted by a capture.

A netdev chain at a port's ingress hook ahead of the flowtable's, or at its
egress hook, keeps the directions it could see in software (A534,
docs/flowtable/architecture.md), so a chain used only to count would take the
flow it counts out of hardware. A capture's tap runs before the ingress hook
and after the egress one, sees every frame Linux receives or sends there --
those the software fast path forwards included, none the classifier forwards
-- and registers no hook, so admission never hears of it.

Each capture is bounded in lifetime and in bytes a packet, written packet by
packet so a read in the middle of a case sees every packet so far, never
promiscuous, and stopped, its files removed, however the case ends. A read
counts on the DUT and sends back the counts alone: a capture runs to tens of
thousands of packets, which the UART would carry for minutes as text.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import partial
import json
import os
import re
import time

from _native_process import dut_process
from ask_orch.commands import console_python
from ask_orch.lifecycle import CleanupStack
from ask_orch.uart import Console

# Bytes kept of each packet: an Ethernet header, two VLAN tags, the largest
# IPv4 header or an IPv6 one, and TCP's flags.
SNAPLEN = 128
# What a read runs on the DUT: the packets a savefile holds whole -- one
# racing the capture's write is not -- and of them the TCP segments carrying
# SYN, FIN and RST, through VLAN tags, over IPv4 (first fragments) and IPv6
# (no extension headers), one line of counts. PATH is the savefile.
COUNT = r'''
import json, struct
counts = {"packets": 0, "syn": 0, "fin": 0, "rst": 0}
data = open(PATH, "rb").read()
order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
link = struct.unpack(order + "I", data[20:24])[0] if len(data) >= 24 else 0
at = 24
while at + 16 <= len(data):
    size = struct.unpack(order + "I", data[at + 8:at + 12])[0]
    if at + 16 + size > len(data):
        break
    frame, at = data[at + 16:at + 16 + size], at + 16 + size
    counts["packets"] += 1
    if link != 1 or len(frame) < 14:
        continue
    ip, kind = 14, frame[12:14]
    while kind in (b"\x81\x00", b"\x88\xa8") and len(frame) >= ip + 4:
        kind, ip = frame[ip + 2:ip + 4], ip + 4
    flags = None
    if kind == b"\x08\x00" and len(frame) > ip + 9 and frame[ip + 9] == 6 \
            and not struct.unpack("!H", frame[ip + 6:ip + 8])[0] & 0x1fff:
        flags = ip + (frame[ip] & 0x0f) * 4 + 13
    elif kind == b"\x86\xdd" and len(frame) > ip + 6 and frame[ip + 6] == 6:
        flags = ip + 40 + 13
    if flags is not None and len(frame) > flags:
        for bit, name in ((0x02, "syn"), (0x01, "fin"), (0x04, "rst")):
            counts[name] += bool(frame[flags] & bit)
print("CAPTURE-COUNTS " + json.dumps(counts))
'''
COUNTS = re.compile(r"CAPTURE-COUNTS (\{[^\n]*\})")


@dataclass(frozen=True)
class Tap:
    """One capture, `name`d by what it counts: what `dev` received ("in") or
    sent ("out") that `bpf` matches."""
    name: str
    dev: str
    direction: str
    bpf: str


class Captures:
    def __init__(self, console, bases):
        self.console = console
        self.bases = bases

    async def _counts(self, name):
        """What capture `name` holds so far, counted on the DUT (COUNT)."""
        result = await console_python(self.console, COUNT.replace(
            "PATH", repr(self.bases[name] + ".pcap")), timeout=60)
        found = COUNTS.search(result["stdout"])
        assert found, ("no counts from the capture", name, result["stdout"][-500:])
        return json.loads(found.group(1))

    async def count(self, name):
        """How many packets capture `name` holds."""
        return (await self._counts(name))["packets"]

    async def flags(self, name):
        """How many of the TCP segments capture `name` holds carry each of
        SYN, FIN and RST: {"syn": n, "fin": n, "rst": n}."""
        counts = await self._counts(name)
        return {flag: counts[flag] for flag in ("syn", "fin", "rst")}


async def _remove(console, base):
    return await console_python(console, f'''
import pathlib
for suffix in ('.pcap', '.log', '.owner'):
    pathlib.Path({base!r} + suffix).unlink(missing_ok=True)
print('removed')
''', timeout=10)


async def _listening(r, bases, seconds=15):
    """Until every capture says it is listening: a frame sent before one
    attached is in none of them."""
    deadline = time.monotonic() + seconds
    waiting = set(bases)
    while waiting:
        for base in sorted(waiting):
            log = await r.target.fs_read(r.session, base + ".log", max_bytes=4096)
            if log["errno"] == 0 and b"listening on" in bytes.fromhex(log["content_hex"]):
                waiting.discard(base)
        assert not waiting or time.monotonic() < deadline, ("captures not listening", sorted(waiting))
        if waiting:
            await asyncio.sleep(0.2)


@asynccontextmanager
async def dut_captures(r, taps, *, lifetime=900):
    """Captures `taps` on the DUT for the body, `lifetime` seconds at most:
    the Captures that reads them."""
    console = Console.target()
    cleanup = CleanupStack()
    bases = {}
    try:
        for tap in taps:
            assert tap.direction in ("in", "out"), tap
            base = f"/tmp/ask_capture_{os.getpid()}_{tap.name}"
            bases[tap.name] = base
            cleanup.push(partial(_remove, console, base))
            await dut_process(cleanup, console,
                              ["tcpdump", "-p", "-n", "-U", "-Z", "root", "-s", str(SNAPLEN),
                               "-Q", tap.direction, "-i", tap.dev, "-w", base + ".pcap", tap.bpf],
                              base=base, lifetime=lifetime)
        await _listening(r, bases.values())
        yield Captures(console, bases)
    finally:
        await cleanup.teardown("DUT captures")
