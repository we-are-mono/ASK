"""A forger on a WireGuard peer's tuple gets its steer quarantined (A535).

cdx steers a peer's datagrams from the WAN port straight to a queue of its own,
past the exception policer (cdx/cdx_wg.c, steer section), and WireGuard checks
each one's ChaCha20-Poly1305 tag before anything else. So anyone who sends
from the peer's address and port, on the WAN side, with the receiver index the
peer's data messages carry, had the DUT check a tag per frame at port rate.
Each datagram WireGuard refuses once it found the keypair now counts against
the steer's queue (`refused` in /proc/cdx_wireguard), and 8192 within a second
quarantine the steer for ten seconds: its entry comes out, so the peer's tuple
-- the forger's and the peer's own datagrams alike -- takes the policed miss
path, one kernel log line says so, and the device counts it
(`steers_quarantined`; `steers_quarantined_now` while it lasts). Until the
entry is out, what the steer's queue still holds takes the port's own receive.
Then the tuple is noted again and the steer goes back in, on a queue that
starts from the tunnel's rate before the quarantine. To trip it, a forger has
to send four times what the tunnel authenticated in the last second.

This host is the tunnel's peer. The receiver index is read off one of its own
data messages to the DUT, captured with scapy on the WAN interface; the forged
datagrams carry it, the peer's addresses and ports, a counter of their own and
a body no key opens, with a valid UDP checksum, so they reach WireGuard's tag
check. Counters and the kernel log are read at idle, before and after: a
saturating run starves the DUT's console (flowtable_wireguard.py).

Needs scapy and root on this host, as the WAN agent's other raw-frame cases do.
"""
import asyncio
import json
import re
import sys

import pytest

from _flowtable_rig import WAN_IP, command, read
from _topology import TARGET_WAN_IF
from flowtable_wireguard import (  # noqa: F401
    LISTEN, SECONDS, _transfer, host, inner, on_console, wg_counters, wg_rig)

# What cdx quarantines at (CDX_WG_STEER_REFUSED_BURST) and for how long
# (CDX_WG_STEER_QUARANTINE), as cdx/cdx_wg.c defines them.
BURST, QUARANTINE = 8192, 10
# The first flood: as fast as this host sends, against the idle tunnel, for
# less than one quarantine, so the steer is still out when it ends.
FLOOD_SECONDS = 6
# The second flood, under a download: a known rate, just above the burst a
# second and well under what the exception policer passes, in small frames, so
# the policed miss path still carries the tunnel while the steer is out, and
# under four times what even the KASAN image's slow download authenticates, so
# the restored steer is not tripped again. Started a second before the download
# and over before it ends, so what is read after the download is read with the
# flood stopped.
PACED_PPS, PACED_SECONDS = 10_000, SECONDS - 2
# A download through the tunnel under the paced flood. The KASAN image's
# software path moved 39-77 Mbit/s (flowtable_wireguard.py).
UNDER_FLOOD_BPS = 10e6
# Frames the restored steer has to forward or deliver in one download to show
# it is the fast path again (flowtable_wireguard.PREADMISSION).
RESTORED = 1000

SNIFF = r'''
import json, sys
from scapy.all import UDP, sniff
iface, peer, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
found = sniff(iface=iface, count=1, timeout=20,
              filter=f"udp and src host {peer} and src port {port}",
              lfilter=lambda p: UDP in p and bytes(p[UDP].payload)[:1] == b"\x04")
if not found:
    sys.exit("no data message from the peer")
payload = bytes(found[0][UDP].payload)
print(json.dumps({"index": payload[4:8].hex(), "length": len(payload)}))
'''

FLOOD = r'''
import os, socket, struct, sys, time
from scapy.all import IP, UDP, Raw
src, dst, port, index, seconds, pps, body = sys.argv[1], sys.argv[2], int(sys.argv[3]), \
    bytes.fromhex(sys.argv[4]), float(sys.argv[5]), int(sys.argv[6]), int(sys.argv[7])
# Data messages: type 4, the receiver index the peer's carry, a counter far
# ahead of the peer's, and a body and tag no key opens.
frames = [bytes(IP(src=src, dst=dst) / UDP(sport=port, dport=port) /
                Raw(struct.pack("<I", 4) + index + struct.pack("<Q", (1 << 40) + n) +
                    os.urandom(body)))
          for n in range(256)]
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
sent, start = 0, time.monotonic()
end = start + seconds
while time.monotonic() < end:
    for frame in frames:
        try:
            sock.sendto(frame, (dst, 0))
            sent += 1
        except OSError:
            pass
    # Paced: never ahead of `pps` since the start.
    if pps:
        ahead = sent / pps - (time.monotonic() - start)
        if ahead > 0:
            time.sleep(ahead)
print(sent)
'''


def _wan_if():
    """This host's interface carrying WAN_IP."""
    return next(i["ifname"] for i in json.loads(host("ip", "-j", "-4", "addr").stdout)
                if any(a.get("local") == WAN_IP for a in i["addr_info"]))


async def _dut_wan(r):
    """The DUT's address on its WAN port: the peer's datagrams' destination."""
    return json.loads((await command(r.target, r.session, "ip", "-j", "-4", "addr", "show", "dev",
                                     TARGET_WAN_IF))["stdout"])[0]["addr_info"][0]["local"]


async def _receiver_index(r, wan_if):
    """The receiver index the peer's data messages to the DUT carry now: one
    captured as this host pings the DUT's tunnel address."""
    sniffer = await asyncio.create_subprocess_exec(
        sys.executable, "-c", SNIFF, wan_if, WAN_IP, str(LISTEN),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        await asyncio.sleep(1.0)
        host("ping", "-c", "3", "-W", "1", inner(0, 1), check=False)
        stdout, stderr = await asyncio.wait_for(sniffer.communicate(), 30)
    finally:
        if sniffer.returncode is None:
            sniffer.kill()
            await sniffer.wait()
    assert sniffer.returncode == 0, stderr.decode(errors="replace")
    return json.loads(stdout)["index"]


async def _flood(dut_wan, index, seconds=FLOOD_SECONDS, pps=0, body=1200):
    """Forged data messages from the peer's tuple for `seconds`, as fast as
    this host sends them or at `pps`: how many went out."""
    flood = await asyncio.create_subprocess_exec(
        sys.executable, "-c", FLOOD, WAN_IP, dut_wan, str(LISTEN), index, str(seconds),
        str(pps), str(body), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        stdout, stderr = await asyncio.wait_for(flood.communicate(), seconds + 60)
    finally:
        # Timed out or cancelled: no flood outlives the test.
        if flood.returncode is None:
            flood.kill()
            await flood.wait()
    assert flood.returncode == 0, stderr.decode(errors="replace")
    return int(stdout.split()[-1])


async def _uptime(r):
    """The DUT's seconds since boot, as its kernel log stamps lines."""
    return float((await read(r.target, r.session, "/proc/uptime")).split()[0])


async def _quarantines_logged(dut_wan, since):
    """The kernel log lines saying this tunnel's steer -- the peer's tuple to
    the DUT's listen port -- was quarantined, stamped after `since`."""
    tuple_ = f"WireGuard rx steer {WAN_IP}:{LISTEN} -> {dut_wan}:{LISTEN} quarantined"
    result = await on_console("sh", "-c", f"dmesg | grep -F '{tuple_}'", check=False)
    stamps = [float(m.group(1)) for line in result["stdout"].splitlines()
              if (m := re.match(r"\[\s*(\d+\.\d+)\]", line)) and tuple_ in line]
    return [stamp for stamp in stamps if stamp > since]


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_forged_datagrams_quarantine_the_steer(wg_rig):
    """A download through the tunnel, then forged datagrams with the peer's
    tuple and receiver index against the idle tunnel: the steer is
    quarantined -- one log line for the tuple, `steers_quarantined` and
    `steers_quarantined_now` in /proc/cdx_wireguard. A download under a paced
    flood still moves, the policed miss path carrying it while the steer is
    out; once the quarantine is over the steer goes back in under the busy
    download and stays in, the flood under four times what the tunnel
    authenticated in the last second. Once the flood stops, a download is
    forwarded or delivered by the steer again.

    Without the fix the steer stayed installed, every forged frame cost a tag
    check past the policer, and only `dropped` counted them."""
    r = wg_rig
    wan_if = _wan_if()
    dut_wan = await _dut_wan(r)
    control = await _transfer(r, "download")
    installed = (await wg_counters(r))["wgt0"]
    assert installed["steers"] == 1, ("no steer for the peer after a download", installed)
    index = await _receiver_index(r, wan_if)

    # The flood alone against the idle tunnel. The counters are read inside
    # the quarantine; the log, on the slower console, only once the timed
    # part is over, which a read here could push past the quarantine.
    before, since = (await wg_counters(r))["wgt0"], await _uptime(r)
    sent = await _flood(dut_wan, index)
    flooded = (await wg_counters(r))["wgt0"]
    # A download under a paced flood, started inside the first one's
    # quarantine and running past it; the flood ends before the download
    # does, and the counters are read once both are over.
    flood = asyncio.create_task(_flood(dut_wan, index, seconds=PACED_SECONDS, pps=PACED_PPS,
                                       body=200))
    try:
        await asyncio.sleep(1)
        starting = (await wg_counters(r))["wgt0"]
        assert starting["steers_quarantined_now"] == 1, (
            "the first flood's quarantine was over before the download started", starting)
        under = await _transfer(r, "download")
    finally:
        paced = await flood
    during = (await wg_counters(r))["wgt0"]
    # The flood over, the quarantine out, and the tunnel's own traffic.
    await asyncio.sleep(QUARANTINE + 2)
    host("ping", "-c", "3", "-W", "1", inner(0, 1), check=False)
    await asyncio.sleep(1)
    back = await _transfer(r, "download")
    after = (await wg_counters(r))["wgt0"]
    logged = await _quarantines_logged(dut_wan, since)
    r.record("wireguard-forged", {
        "control_bps": control, "index": index, "sent": sent, "paced": paced,
        "under_bps": under, "back_bps": back, "installed": installed, "before": before,
        "starting": starting, "flooded": flooded, "during": during, "after": after,
        "logged": logged,
    })

    assert sent >= BURST * FLOOD_SECONDS, (
        f"this host sent {sent} forged datagrams in {FLOOD_SECONDS} s, under the {BURST} "
        "a second a burst needs: the test cannot show a quarantine", sent)
    # Quarantined within the flood, and still out at its end: the cooldown
    # outlasts it. The queue that counted the refusals went with the entry.
    quarantines = flooded["steers_quarantined"] - before["steers_quarantined"]
    assert quarantines >= 1, (before, flooded)
    assert flooded["steers_quarantined_now"] == 1 and flooded["steers"] == 0, flooded
    assert len(logged) == after["steers_quarantined"] - before["steers_quarantined"], (
        "not one log line per quarantine", logged, before, after)
    # The sender kept close to its pace: 95% of it is above the burst a
    # second, so the refusals it caused on the restored queue came at a rate
    # the ratio guard is asked about, not one under the burst it never is.
    assert paced >= 0.95 * PACED_PPS * PACED_SECONDS, ("the paced flood fell short", paced)
    assert under >= UNDER_FLOOD_BPS, ("the tunnel stopped carrying a download under the flood",
                                      under, control)
    # Back in under the busy download, and kept: the paced flood is under four
    # times what the tunnel authenticated in the last second, so it was not
    # quarantined again. The restored queue, the one installed steer `refused`
    # sums, counted the flood's refusals; that sum spans several windows, so
    # it shows the flood reached the queue, not that any one window reached
    # the burst -- the sender's pace above is what says that.
    assert during["steers"] == 1 and during["steers_quarantined_now"] == 0, during
    assert during["steers_quarantined"] == flooded["steers_quarantined"], (flooded, during)
    assert during["refused"] >= BURST, (
        "the restored steer counted fewer refusals than one burst over the whole paced flood",
        during)
    # Back in after the flood, on a fresh queue whose counters are the last
    # download's.
    assert after["steers"] == 1 and after["steers_quarantined_now"] == 0, (
        "the steer did not come back", after)
    assert after["forwarded"] + after["delivered"] >= RESTORED, (
        "the restored steer carried too little of the download", after)
    assert back >= 0.5 * control, ("the download after the quarantine ran slow", back, control)
