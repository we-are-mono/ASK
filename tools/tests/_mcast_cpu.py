"""Exact counts of a multicast test stream's frames that reach the DUT's CPU.

A frame the classifier replicates is never enqueued to the host, so whether a
stream is in hardware is the count of its frames the CPU saw. The port's own
receive counter cannot answer that on this rig: it also moves for everything
else on the segment, and the office LAN on the WAN side adds queries, reports
and discovery traffic in bursts larger than a hardware case's whole budget.
"""

from __future__ import annotations
from contextlib import asynccontextmanager
from types import SimpleNamespace
from _dut_capture import Tap, dut_captures
from _topology import TARGET_LAN_IF, TARGET_WAN_IF

# The captures standing, while stream_cpu_counters() holds them.
_standing = []


@asynccontextmanager
async def stream_cpu_counters(target, session, ports: tuple[int, ...]):
    """Count the test streams' frames that reach the CPU, per port.

    A capture of each port's receive counts UDP to the streams' own ports,
    tagged or not. A frame the classifier replicates never gets there, so it
    counts the streams' CPU frames and nothing else; the port's own receive
    counter also moves for everything else on the segment, and a one-second
    querier draws a burst of reports from every host on it. Not a netdev chain
    on the port: one ahead of the flowtable's hook keeps every routed flow
    arriving there in software (A534), and a profile carries unicast beside
    its streams.

    Started once, before a case learns anything, and only read around a
    window (cpu_frames()), as the netdev chains it replaces were: nothing
    here commits a ruleset, which the routed learner would take as
    unconfirming every routed group."""
    match = " or ".join(f"udp dst port {p}" for p in ports)
    taps = [Tap(f"mc_cpu_{dev}", dev, "in", f"({match}) or (vlan and ({match}))")
            for dev in (TARGET_LAN_IF, TARGET_WAN_IF)]
    async with dut_captures(SimpleNamespace(target=target, session=session), taps,
                            lifetime=7200) as captures:
        _standing.append(captures)
        try:
            yield
        finally:
            _standing.remove(captures)


async def cpu_frames(target, session, ingress: str) -> int:
    """The stream frames that have reached the CPU on `ingress` so far."""
    assert _standing, "cpu_frames() outside stream_cpu_counters()"
    return await _standing[-1].count(f"mc_cpu_{ingress}")
