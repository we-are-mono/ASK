"""An XFRM-interface policy does not retire the hardware flows (A463).

Every XFRM policy change reaches the adapter (NETEVENT_XFRM_POLICY_UPDATE), which
retires the installed directions the changed policy can select
(ft_policy_covers(), counted ipsec_policy_invalidations). A policy that names an
if_id is selected only by a lookup naming that if_id (xfrm_policy_match()), and
no lookup a direction is admitted on names one -- so it can select none. It used
to retire every flow anyway, each time an xfrm-interface tunnel's policies went
up or down.

The rig's UDP flow is put in hardware, then an if_id policy whose selector
covers that very flow is added and deleted several times, out and fwd: the
flow keeps its entries (same cookies, no install or delete), every datagram
still crosses in hardware (exact per-entry counts, the CPU sending next to
nothing), and ipsec_policy_invalidations does not move. The control is the
same selector without the if_id, an allow policy that changes nothing about
forwarding: that one does retire the flow. Only the policies this test added
are deleted; the DUT's xfrm tables are never flushed.
"""
import pytest

from ask_orch.counters import kernel_tx_packets
from _flowtable_rig import WAN_IP, assert_undisturbed, command, hardware_proof, rig  # noqa: F401
from _topology import TARGET_LAN_IF, TARGET_WAN_IF

IF_ID = "7"
ROUNDS = 4
EXCHANGE = 32
TMPL = ["tmpl", "src", "192.0.2.1", "dst", "192.0.2.2", "proto", "esp", "mode", "tunnel"]


def _selector(r):
    """The rig flow's own address pair: a plain policy here selects it."""
    return ["src", f"{r.lan_ip}/32", "dst", f"{WAN_IP}/32"]


async def _tx(r):
    return {d: await kernel_tx_packets(r.target, r.session, d) for d in (TARGET_LAN_IF, TARGET_WAN_IF)}


@pytest.mark.parametrize("rig", ["udp"], indirect=True)
async def test_if_id_policy_keeps_hardware_flows(rig):  # noqa: F811
    r = rig
    added = []

    async def policy(op, direction, *extra, check=True):
        argv = ["ip", "xfrm", "policy", op, *_selector(r), "dir", direction, *extra]
        return await command(r.target, r.session, *argv, check=check)

    try:
        await r.table()
        await r.admit()
        before = await hardware_proof(r)
        cookies = {f["cookie"] for f in before["flows"]}
        packets = {f["cookie"]: int(f["packets"]) for f in before["flows"]}
        tx_before = await _tx(r)
        for n in range(ROUNDS):
            direction = ("out", "fwd")[n % 2]
            await policy("add", direction, "if_id", IF_ID, *TMPL)
            added.append((direction, ["if_id", IF_ID]))
            await r.exchange(EXCHANGE, promiscuous=False)
            await policy("delete", direction, "if_id", IF_ID)
            added.remove((direction, ["if_id", IF_ID]))
            await r.exchange(EXCHANGE, promiscuous=False)
        after = await r.state()
        tx_after = await _tx(r)
        moved = {f["cookie"]: int(f["packets"]) - packets.get(f["cookie"], 0) for f in after["flows"]}
        r.record("xfrm-ifid-kept", {"before": before, "after": after, "moved": moved,
                                    "tx": [tx_before, tx_after]})
        assert after["ipsec_policy_invalidations"] == before["ipsec_policy_invalidations"], (
            "an if_id policy, which no admission lookup selects, retired hardware flows",
            before["ipsec_policy_invalidations"], after["ipsec_policy_invalidations"])
        assert_undisturbed(r, before, after, same={f["cookie"] for f in after["flows"]} == cookies,
                           label="xfrm-ifid-disturbed")
        assert after["installs"] == before["installs"] and after["deletes"] == before["deletes"], (
            "the flow was readmitted across the if_id policy changes", before, after)
        sent = ROUNDS * 2 * EXCHANGE
        assert moved == {c: sent for c in cookies}, ("the flow left hardware for some datagrams",
                                                     moved, sent)
        for dev in tx_before:
            assert 0 <= tx_after[dev] - tx_before[dev] <= 64, (dev, tx_before, tx_after)

        # Control: the same selector, no if_id. An allow policy changes nothing
        # about forwarding, but it can select the flow, so it retires it.
        await policy("add", "out", "action", "allow")
        added.append(("out", ["action", "allow"]))
        await r.exchange(8, promiscuous=False)
        control = await r.wait(lambda s: s["ipsec_policy_invalidations"] >
                               after["ipsec_policy_invalidations"])
        r.record("xfrm-ifid-control", control)
    finally:
        failures = []
        for direction, extra in reversed(added):
            key = ["if_id", IF_ID] if extra[0] == "if_id" else []
            result = await policy("delete", direction, *key, check=False)
            if result["rc"]:
                failures.append(result)
        assert not failures, ("a policy this test added was not deleted", failures)
