"""WireGuard's fast paths keep off a DPAA port tc runs on in software (A462).

cdx seals a tunnel's upload where it lies and sends it straight onto the WAN
port's forwarding queues, and takes a peer's steered datagrams straight off the
port's receive queue -- past every qdisc and tc filter on the port. The
flowtable adapter now samples what tc runs in software on every device about
once a second (ask_flowtable_tc.c, FT_TC_INTERVAL) and hands each port's answer
to cdx (cdx_wg_tc_note()/cdx_wg_tc_publish()):

  - tc on what a port sends keeps the seal off it (cdx_wg_can_tx()): each frame
    goes to cdx_wg_seal_slow(), counted `slow`, and leaves through the device's
    own transmit, so the qdisc shapes it;
  - tc on what a port receives hands a steered datagram to the port's own
    receive (cdx_wg_rx_tc()), counted `to_stack`, instead of the raw forward
    or WireGuard's receive, counted `delivered`.

Each case runs a control transfer first (the fast path is live), puts tc on,
waits out one sample, runs a transfer and reads /proc/cdx_wireguard at idle,
then takes tc off and proves the fast path is back within a sample. Counters
are read at idle only: a full-rate transfer saturates the DUT's CPUs and its
console (flowtable_wireguard.py).

The cap is 10 Mbit/s rather than tens: the kernel's own WireGuard carries 30-45
Mbit/s on the KASAN image (flowtable_wireguard.TREE_MBIT), so a higher cap
would be indistinguishable from the CPU's own limit.
"""
import asyncio

import pytest

from _flowtable_rig import command, console_command, read
from _topology import TARGET_WAN_IF
from ask_orch.artifacts import artifact_dir
from ask_orch.uart import Console
from flowtable_wireguard import _transfer, wg_counters, wg_rig  # noqa: F401  (wg_rig is a fixture)

CAP_MBIT = 10
# One sample interval (HZ) plus the pass's own RTNL wait, with margin.
SAMPLE_WAIT = 2.0
# Frames that may still cross the side tc is not on at a sample boundary.
SLACK = 256
# A 10 s transfer at the cap moves ~9000 full frames; the software path at its
# KASAN rate several times that. Well above SLACK, well below either.
MOVED = 2000
COUNTERS = ("sealed", "slow", "tx_fail", "delivered", "to_stack", "forwarded", "opened", "steers")


async def _wg(r):
    return {k: v for k, v in (await wg_counters(r))["wgt0"].items() if k in COUNTERS}


def _delta(before, after):
    return {k: after[k] - before[k] for k in before if k != "steers"}


class _Tc:
    """`tc` on the DUT's console (it is not in the agent's argv allowlist),
    printk quietened so a log line cannot break a command's framing. Whatever
    it added on the WAN port goes in close(), whatever the test did."""

    def __init__(self, r, label):
        self.r = r
        self.label = label
        self.console = None
        self.printk = None
        self.added = []

    async def __aenter__(self):
        self.console = Console.target(log_path=str(artifact_dir() / f"{self.label}-uart.log"))
        try:
            await asyncio.to_thread(self.console.login, "root", None)
            self.printk = " ".join((await read(self.r.target, self.r.session,
                                               "/proc/sys/kernel/printk")).split()[:4])
            await command(self.r.target, self.r.session, "sysctl", "-w", "kernel.printk=1 4 1 7")
        except BaseException:
            self.console.close()
            raise
        return self

    async def __call__(self, *argv, check=True):
        return await console_command(self.console, "tc", *argv, check=check, timeout=30)

    async def __aexit__(self, *exc):
        failures = []
        try:
            for parent in reversed(self.added):
                result = await self("qdisc", "del", "dev", TARGET_WAN_IF, parent, check=False)
                shown = (await self("qdisc", "show", "dev", TARGET_WAN_IF))["stdout"]
                kind = {"root": ("cake", "tbf"), "clsact": ("clsact",)}[parent]
                if any(k in shown for k in kind):
                    failures.append((parent, result, shown))
        finally:
            try:
                if self.printk:
                    await command(self.r.target, self.r.session, "sysctl", "-w",
                                  f"kernel.printk={self.printk}")
            finally:
                self.console.close()
        assert not failures, ("tc left on the WAN port", failures)


async def _sealing(r):
    """A control upload through the tunnel: sealed by cdx, so the fast path is
    live on the port, and the download tuple's steer noted and installed."""
    before = await _wg(r)
    rate = await _transfer(r, "upload")
    for _ in range(40):
        after = await _wg(r)
        if after["steers"] >= 1:
            break
        await asyncio.sleep(0.5)
    moved = _delta(before, after)
    assert moved["sealed"] >= MOVED and moved["slow"] <= SLACK, (
        "the control upload was not sealed by cdx, so tc's effect cannot be told", moved)
    assert after["steers"] >= 1, ("no receive steer was installed", after)
    return rate


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_shaping_qdisc_keeps_the_seal_off_the_port(wg_rig):
    r = wg_rig
    cap = CAP_MBIT * 1e6
    free = await _sealing(r)
    async with _Tc(r, "wireguard-tc-egress") as tc:
        # cake if the image carries it (a module), else tbf (built in).
        kind = "cake"
        added = await tc("qdisc", "replace", "dev", TARGET_WAN_IF, "root", "cake",
                         "bandwidth", f"{CAP_MBIT}mbit", check=False)
        if added["rc"]:
            kind = "tbf"
            await tc("qdisc", "replace", "dev", TARGET_WAN_IF, "root", "tbf",
                     "rate", f"{CAP_MBIT}mbit", "burst", "64kb", "latency", "100ms")
        tc.added.append("root")
        await asyncio.sleep(SAMPLE_WAIT)
        before = await _wg(r)
        shaped = await _transfer(r, "upload")
        during = await _wg(r)
        await tc("qdisc", "del", "dev", TARGET_WAN_IF, "root")
        tc.added.remove("root")
        # Back within one sample: every frame of a transfer started once it
        # has passed is sealed again.
        await asyncio.sleep(SAMPLE_WAIT)
        resumed = await _transfer(r, "upload")
        after = await _wg(r)
    shaped_moved, resumed_moved = _delta(before, during), _delta(during, after)
    r.record("wireguard-tc-egress", {"kind": kind, "cap": cap, "free": free, "shaped": shaped,
                                     "resumed": resumed, "shaped_counters": shaped_moved,
                                     "resumed_counters": resumed_moved})
    # The qdisc shaped the tunnel: its frames went through the device's own
    # transmit, not straight onto the port's queues.
    assert 0.6 * cap <= shaped <= 1.1 * cap, (f"{kind} at {CAP_MBIT} Mbit/s let the tunnel move "
                                              f"{shaped / 1e6:.1f} Mbit/s", shaped_moved)
    assert shaped_moved["sealed"] <= SLACK, ("cdx sealed onto a port a software qdisc shapes",
                                             shaped_moved)
    assert shaped_moved["slow"] >= MOVED, ("the shaped upload did not take the seal's slow path",
                                           shaped_moved)
    assert shaped_moved["tx_fail"] == 0, shaped_moved
    # The qdisc gone, the seal is the port's again from the next sample.
    assert resumed_moved["sealed"] >= MOVED and resumed_moved["slow"] <= SLACK, (
        "sealing did not resume within a sample of the qdisc going", resumed_moved)
    assert resumed > 2 * cap, (resumed, cap)


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_ingress_filter_sends_steered_frames_to_the_port_receive(wg_rig):
    r = wg_rig
    await _sealing(r)
    async with _Tc(r, "wireguard-tc-ingress") as tc:
        await tc("qdisc", "add", "dev", TARGET_WAN_IF, "clsact")
        tc.added.append("clsact")
        # A software-only counting filter: nothing the hardware runs, so tc
        # runs something in software on every frame the port receives.
        await tc("filter", "add", "dev", TARGET_WAN_IF, "ingress", "protocol", "all", "pref", "1",
                 "matchall", "skip_hw", "action", "pass")
        await asyncio.sleep(SAMPLE_WAIT)
        before = await _wg(r)
        filtered = await _transfer(r, "download")
        during = await _wg(r)
        shown = (await tc("-s", "filter", "show", "dev", TARGET_WAN_IF, "ingress"))["stdout"]
        await tc("qdisc", "del", "dev", TARGET_WAN_IF, "clsact")
        tc.added.remove("clsact")
        await asyncio.sleep(SAMPLE_WAIT)
        resumed = await _transfer(r, "download")
        after = await _wg(r)
    filtered_moved, resumed_moved = _delta(before, during), _delta(during, after)
    r.record("wireguard-tc-ingress", {"filtered": filtered, "resumed": resumed, "filter": shown,
                                      "filtered_counters": filtered_moved,
                                      "resumed_counters": resumed_moved})
    assert during["steers"] >= 1, ("the steer went, so its frames' path cannot be told", during)
    # Every steered datagram took the port's own receive, which ran the
    # filter, and the download still arrived through the stack.
    assert filtered > 0, filtered
    assert filtered_moved["to_stack"] >= MOVED, ("steered frames did not reach the port's receive",
                                                 filtered_moved)
    for skipped in ("delivered", "forwarded", "opened"):
        assert filtered_moved[skipped] <= SLACK, (
            f"steered frames took the raw path ({skipped}) past a software ingress filter",
            filtered_moved)
    # The filter gone, the raw path is the steer's again from the next sample.
    assert resumed_moved["delivered"] >= MOVED, ("the steered raw path did not resume within a "
                                                 "sample of the filter going", resumed_moved)
