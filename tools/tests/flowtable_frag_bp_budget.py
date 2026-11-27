"""Oversized TCP without DF into a WireGuard device must not take buffers of the
microcode fragmenter's pool, while every segment still reaches the peer.

A455: ft_mtu_carried() exempts a TCP direction from the MTU bound, so one into
a WireGuard device (MTU 1420) from a 1500-byte LAN port is installed, and its
enqueue into the device's seal queue leaves fragmentation on
(create_enque_hm()). A segment above 1420 without DF is then fragmented by the
microcode, every fragment after the first in a buffer of the fragmenter's pool
(512 of them, CDX_FRAG_BUFFERS_CNT, cdx/cdx_ehash.c), and the fragments wait
in the seal queues -- drained by the CPU, bounded in frames (CDX_WG_QUEUE_FRAMES,
cdx/cdx_wg.c), not in that pool's buffers. A seal slower than the arrivals
holds the pool, and every other direction the microcode fragments for, SEC's
outer packets first, finds it empty meanwhile.

The flood: an iperf3 upload from the LAN VM through the tunnel with path MTU
discovery off (no DF), its segments 1500 bytes -- the WAN host's route back
advertises an MSS of 1460, where the tunnel's MTU would have it 1380.

The oracle, read at idle before and after and sampled on the DUT through the
flood:
  * the oversized segments reached the seal queues and took their slow path
    (slow in /proc/cdx_wireguard), so the direction was installed and the
    inner fragments are the offload's, not the kernel's before the flow was;
  * /proc/ucode_frag/stats counts no fragment sent and no failed allocation;
  * every BMan pool but the Ethernet receive pools, the fragmenter's among
    them, stays within SLACK of its idle count, its low point sampled every
    SAMPLE_GAP seconds by a script on the DUT (cdx publishes no BPID for the
    fragmenter's pool; it is the 512-buffer pool beside IPsec's
    scatter/gather one, and no traffic of the test may move any of them);
  * no frame was lost in the seal queues (tx_fail), the WAN host's iperf3
    received the data, and its end of the tunnel saw the segments as inner
    IPv4 fragments, no packet longer than the tunnel's MTU: the fragmenting
    Linux's own path does before WireGuard seals each.
Where A455 holds, the fragmenter sends a fragment for every segment and the
pool's low point falls with the seal queues' backlog.
"""
from __future__ import annotations

import asyncio
import json
import re
import subprocess

import pytest

from _flowtable_rig import command, read
from _topology import TARGET_LAN_IF, TARGET_WAN_IF, lan_run, lan_run_python
from ask_orch.artifacts import artifact_dir
from flowtable_wireguard import INNER_MTU, host, inner, wg_counters, wg_rig  # noqa: F401  (wg_rig is a fixture)

FLOOD_PORT = 49055
FLOOD_SECONDS = 20
# A 1500-byte segment over the 1500-byte LAN path.
FULL_MSS = 1460
FRAG_STATS = "/proc/ucode_frag/stats"
# Buffers a pool may read below its idle count without holding any: a frame
# or two in flight when it is read.
SLACK = 16
# The sampler's own namespace on the DUT: the agent's door to a shell.
SAMPLER_NETNS = "askfragbp"
SAMPLE_GAP = 0.05
# Bytes the WAN host must receive: several thousand segments, far more than
# the connection's first frames before its flow is installed.
MIN_BYTES = 8 << 20
# Inner fragments the WAN host's end of the tunnel must see.
MIN_FRAGMENTS = 200

# Every BMan pool's count for `seconds`, every `gap`: its first and its lowest.
SAMPLER = r'''
import json, os, sys, time
base = "/sys/devices/platform/soc/1890000.bman/pool_count"
seconds, gap = float(sys.argv[1]), float(sys.argv[2])
pools = sorted(int(name) for name in os.listdir(base) if name.isdigit())
def counts():
    out = {}
    for n in pools:
        try:
            with open(f"{base}/{n}") as f:
                out[n] = int(f.read())
        except (OSError, ValueError):
            pass
    return out
first = counts()
low, samples = dict(first), 1
end = time.monotonic() + seconds
while time.monotonic() < end:
    time.sleep(gap)
    for n, value in counts().items():
        low[n] = min(low.get(n, value), value)
    samples += 1
print(json.dumps({"first": first, "low": low, "samples": samples}))
'''


def frag_stats(text):
    """The fragmenter's counters by their proc labels."""
    out = {}
    for line in text.splitlines():
        key, _, value = line.rpartition(":")
        if value.strip().isdigit():
            out[key.strip()] = int(value)
    return out


async def read_frag(r):
    stats = frag_stats(await read(r.target, r.session, FRAG_STATS))
    assert "Failures in allocating buffers" in stats, ("the fragmenter is not reporting", stats)
    return stats


async def ethernet_bpids(r):
    """The receive pools the DPAA ports share, by BMan pool ID, as `ethtool -S`
    reports them (bpN bpid) on both ports the test uses: a pool of frames the
    flood's segments arrive in, which the seal queues may hold, as budgeted."""
    bpids = set()
    for dev in (TARGET_LAN_IF, TARGET_WAN_IF):
        out = (await command(r.target, r.session, "ethtool", "-S", dev))["stdout"]
        sizes = dict(re.findall(r"^\s*bp(\d+) size:\s*(\d+)", out, re.M))
        found = [int(bpid) for n, bpid in re.findall(r"^\s*bp(\d+) bpid:\s*(\d+)", out, re.M)
                 if sizes.get(n, "0") != "0"]
        assert found, (f"ethtool -S {dev} names no receive pool", out)
        bpids.update(found)
    return bpids


async def sample_pools(r, seconds):
    """Every BMan pool's first and lowest count over `seconds`, read on the DUT
    itself: through a flood its console answers only once the flood has
    ended, and a read per round trip would miss the low point."""
    result = await command(r.target, r.session, "ip", "netns", "exec", SAMPLER_NETNS, "python3", "-c",
                           SAMPLER, str(seconds), str(SAMPLE_GAP), timeout_ms=int(seconds + 60) * 1000)
    out = json.loads(result["stdout"].strip().splitlines()[-1])
    return {key: {int(n): v for n, v in out[key].items()} if isinstance(out[key], dict) else out[key]
            for key in out}


class InnerCapture:
    """The LAN VM's packets as the WAN host's end of the tunnel receives them:
    decrypted, before reassembly."""

    def __init__(self, source):
        self.path = artifact_dir() / "frag-bp-budget-inner.pcap"
        self.filter = f"src host {source}"

    def __enter__(self):
        artifact_dir().mkdir(parents=True, exist_ok=True)
        self.path.unlink(missing_ok=True)
        self.log = open(self.path.with_suffix(".log"), "wb")
        self.proc = subprocess.Popen(
            ["tcpdump", "-i", "wgt0", "--immediate-mode", "-U", "-Z", "root", "-s", "64",
             "-c", "5000", "-w", str(self.path), "-n", self.filter],
            stdout=subprocess.DEVNULL, stderr=self.log)
        return self

    def __exit__(self, *exc):
        if self.proc.poll() is None:
            self.proc.terminate()
        self.proc.wait(timeout=5)
        self.log.close()

    def packets(self):
        """(fragments, the longest packet's IP length)."""
        from scapy.all import IP, rdpcap
        if not self.path.exists() or not self.path.stat().st_size:
            return 0, 0
        packets = [p[IP] for p in rdpcap(str(self.path)) if IP in p]
        return (sum(1 for p in packets if p.flags.MF or p.frag),
                max((p.len for p in packets), default=0))


def flood_script(r, old_pmtu):
    """The LAN VM's upload, PMTU discovery off for its length only."""
    argv = ["iperf3", "-c", inner(0, 2), "-B", r.sources[0], "-p", str(FLOOD_PORT), "-P", "2",
            "-t", str(FLOOD_SECONDS), "-Z", "-J"]
    return f'''
import json, subprocess
path = "/proc/sys/net/ipv4/ip_no_pmtu_disc"
with open(path, "w") as f:
    f.write("1")
try:
    run = subprocess.run({argv!r}, capture_output=True, text=True, timeout={FLOOD_SECONDS + 30})
    out = {{"rc": run.returncode, "stdout": run.stdout, "stderr": run.stderr}}
except subprocess.TimeoutExpired as error:
    out = {{"rc": None, "stdout": "", "stderr": repr(error)}}
finally:
    with open(path, "w") as f:
        f.write({old_pmtu!r})
print(json.dumps(out))
'''


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_wireguard_egress_holds_no_fragment_buffers(wg_rig):
    r = wg_rig
    source = r.sources[0]
    old_pmtu = (await lan_run(r.lan, "cat /proc/sys/net/ipv4/ip_no_pmtu_disc")).stdout.strip() or "0"
    assert old_pmtu.isdigit(), old_pmtu
    server = None
    record = {}
    try:
        await command(r.target, r.session, "ip", "netns", "del", SAMPLER_NETNS, check=False)
        await command(r.target, r.session, "ip", "netns", "add", SAMPLER_NETNS)
        # The WAN host's end offers a full-size MSS to the LAN VM's source.
        host("ip", "route", "replace", f"{source}/32", "dev", "wgt0", "advmss", str(FULL_MSS))

        ethernet = await ethernet_bpids(r)
        idle = await sample_pools(r, 0)
        watched = {n: count for n, count in idle["first"].items() if count and n not in ethernet}
        assert watched, ("no BMan pool besides the Ethernet receive pools", idle, ethernet)
        frag_before = await read_frag(r)
        wg_before = (await wg_counters(r))["wgt0"]
        record.update(ethernet_bpids=sorted(ethernet), idle=watched, frag_before=frag_before,
                      wg_before=wg_before,
                      # The fragmenter's pool, and IPsec's scatter/gather
                      # one, hold 512 at idle.
                      candidates=sorted(n for n, count in watched.items() if count == 512))

        server = await asyncio.create_subprocess_exec(
            "iperf3", "-s", "-1", "-B", inner(0, 2), "-p", str(FLOOD_PORT), "-J",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        await asyncio.sleep(0.3)
        assert server.returncode is None, "the WAN host's iperf3 did not start"
        with InnerCapture(source) as capture:
            await asyncio.sleep(1.5)
            sampler = asyncio.create_task(sample_pools(r, FLOOD_SECONDS + 6))
            # The sampler's first counts are idle ones.
            await asyncio.sleep(3)
            client = asyncio.create_task(lan_run_python(r.lan, flood_script(r, old_pmtu),
                                                        label="frag_bp_flood", timeout=FLOOD_SECONDS + 60))
            during = await sampler
            client = await client
            stdout, stderr = await asyncio.wait_for(server.communicate(), 20)
        fragments, longest = capture.packets()
        await asyncio.sleep(2)
        after = await sample_pools(r, 0)
        frag_after = await read_frag(r)
        wg_after = (await wg_counters(r))["wgt0"]

        assert client.rc == 0, client.stdout
        flood = json.loads(client.stdout.strip().splitlines()[-1])
        report = json.loads(stdout) if stdout.strip() else {}
        received = report.get("end", {}).get("sum_received", {}).get("bytes", 0)
        frag = {key: frag_after[key] - frag_before[key] for key in frag_before}
        wg = {key: wg_after[key] - wg_before[key] for key in ("sealed", "slow", "tx_fail", "down")}
        low = {n: during["low"].get(n) for n in watched}
        held = {n: watched[n] - value for n, value in low.items() if value is not None}
        left = {n: watched[n] - after["first"].get(n, 0) for n in watched}
        record.update(low=low, held=held, left=left, samples=during["samples"], frag=frag, wg=wg,
                      received=received, fragments=fragments, longest=longest, flood_rc=flood["rc"],
                      flood_stderr=flood["stderr"][-2000:], server_stderr=stderr.decode()[-2000:])
    finally:
        r.record("frag-bp-budget", record)
        if server is not None and server.returncode is None:
            server.kill()
            await server.wait()
        await lan_run(r.lan, f"pkill -f 'iperf3 -c {inner(0, 2)} -B {source} -p {FLOOD_PORT}'; "
                             f"sysctl -w net.ipv4.ip_no_pmtu_disc={old_pmtu} >/dev/null; true", 15)
        host("ip", "route", "replace", f"{source}/32", "dev", "wgt0", check=False)
        await command(r.target, r.session, "ip", "netns", "del", SAMPLER_NETNS, check=False)

    # The direction was installed and its oversized segments reached the seal
    # queues, which hand a packet above the MTU to the slow path: the inner
    # fragments below are of that path's making, not the kernel's, which
    # forwards only the connections' first frames, before their flow is
    # installed. Small frames alone (iperf3's control connection) are sealed.
    assert wg["slow"] >= MIN_FRAGMENTS, ("the segments did not take the seal's slow path", wg)
    # None of it in the fragmenter's pool.
    assert frag["Number of IPv4 fragments sent"] == 0 and frag["Failures in allocating buffers"] == 0, (
        "the microcode fragmented the WireGuard flood into its pool", frag, wg, held)
    assert all(count <= SLACK for count in held.values()), (
        f"BMan pools held buffers through the flood (idle count less the low point, by BPID): {held}; "
        f"the fragmenter's pool is one of {record['candidates']}", frag, wg)
    assert all(count <= SLACK for count in left.values()), ("BMan pools kept buffers after the flood", left)
    # None lost in the seal queues, and the segments reached the peer as inner
    # fragments of the tunnel's size: what the WAN host received, and what its
    # end of the tunnel saw.
    assert wg["tx_fail"] == 0, ("the seal queues lost frames", wg)
    assert flood["rc"] == 0 and "error" not in report, (flood, report.get("error"))
    assert received >= MIN_BYTES, f"the WAN host received {received} bytes of the flood"
    assert fragments >= MIN_FRAGMENTS, (f"the WAN host saw {fragments} inner fragments", capture.filter)
    assert longest <= INNER_MTU, f"an inner packet of {longest} bytes, above the tunnel's {INNER_MTU}"
