"""A WireGuard receive steer is reclaimed once the tuple it steers goes stale.

Every outer tuple the seal reports becomes a policer-less, enqueue-only
classifier entry on the WAN port -- a "steer" -- that hands the peer's
datagrams straight to WireGuard (cdx/cdx_wg.c), past the exception policer
(CDX_EXPT_ETH_RATELIMIT) and the IP stack: routing, conntrack, and
PREROUTING/INPUT where those are said to let the peer's packets through
(A498, flowtable_wireguard_hooks.py). A changed listen port, a roamed endpoint or a removed peer
raises no netdev event, and a steer that went only with its device's
registration kept its unpoliced path to WireGuard after the endpoint, peer and
firewall decision that justified it (A474). cdx now asks WireGuard every
second whether a current peer still sends from each steered tuple to the
listen port (cdx_wg_steer_tick_fn(), wg_fastpath_owns()) and takes out every
steer none does.

This asserts that: once the tuple a steer was installed for can no longer
belong to a current peer -- here by changing the router's own listen port --
the stale steer is dropped within a bound, the device's `steers` count in
/proc/cdx_wireguard reaching zero.

A flood of 0.2-3 Mpps bearing a steered tuple needs a packet generator the rig
does not have, on a non-debug image, and a FAILED slot's retry needs a forced
install failure with no rig hook; neither is attempted here, and both are
host-tested (wireguard_steer_reclaim.py).
"""
import asyncio
import time

import pytest

from flowtable_wireguard import _transfer, on_console, wg_counters, wg_rig  # noqa: F401


async def _steers(r):
    """The wgt0 device's installed-steer count, 0 when the device holds none."""
    rows = await wg_counters(r)
    return rows.get("wgt0", {}).get("steers", 0)


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_steer_reclaimed_when_listen_port_changes(wg_rig):
    r = wg_rig
    # Every sealed upload frame notes the download tuple (cdx_wg_seal ->
    # cdx_wg_steer_note), which the unbound worker installs about a second
    # later. One upload run is enough to put a steer on the WAN port.
    await _transfer(r, "upload")
    deadline = time.monotonic() + 20
    while await _steers(r) < 1 and time.monotonic() < deadline:
        await asyncio.sleep(0.5)
    before = await _steers(r)
    assert before >= 1, ("no steer was installed for the tunnel's download "
                         "direction, so its reclaim cannot be observed",
                         await wg_counters(r))

    # Change the router's own listen port. Every tuple now installed names the
    # old port as its destination, which no current peer can send to, so each
    # steer is stale. Reconfiguring a WireGuard device raises no netdev event:
    # cdx's own tick has to find it.
    new_port = 51999
    await on_console("wg", "set", "wgt0", "listen-port", str(new_port))

    deadline = time.monotonic() + 15
    while await _steers(r) and time.monotonic() < deadline:
        await asyncio.sleep(0.5)
    after = await _steers(r)
    r.record("wireguard-steer-reclaim",
             {"before": before, "after": after, "listen_port": new_port})
    assert after == 0, (
        f"{after} stale steer(s) survived the listen-port change; a steered "
        "tuple keeps its unpoliced path to WireGuard after no current peer can "
        "own it (cdx_wg_steers_drop runs only on device down/unregister/exit)")
