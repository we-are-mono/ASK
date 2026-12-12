"""A netdev chain on a direction's path keeps that direction in software (A534).

The classifier forwards an offloaded direction from the port it arrives on
straight to the queues of the port it leaves by, so nothing Linux runs on the
way sees it: not tc, and not an nftables chain at the port's own netdev hooks
either. An ingress chain ahead of the flowtable's hook (priority 0) -- a rate
limit dropping at -10 -- runs on every frame of the direction Linux receives,
and an egress chain on every frame it sends. One after the flowtable's hook
never sees a frame the software fast path forwards, and keeps out only what
that path does not carry: a tunnel's strip, a decrypted direction, a bridged
pair, any direction while an xfrm policy is configured. The adapter's tc sample asks every
device about both, about once a second (ask_flowtable_tc.c, FT_TC_NF_RX and
FT_TC_NF_TX), and admission and the recheck also read the hooks directly; a
direction under one is kept out, retired and let in as under tc, counted the
same: `tc_refused`, `tc_invalidations`.

The rig's echo flow: the LAN VM sends from SPORT to this host's echo server on
DPORT, and the echo -- the download -- arrives on the WAN port. With the flow
in hardware, a rate limit at the WAN port's ingress at priority -10 has to take
the download out within the sample interval: its drop counter rises under a
burst faster than the limit, and the download's hardware row is gone, or no
longer counts. Once the chain goes, the next offer puts the download back.
"""
from __future__ import annotations

import asyncio
import json
import time

import pytest

from _flowtable_rig import DPORT, SPORT, WAN_IP, command, drive, rig  # noqa: F401
from _topology import TARGET_LAN_IF, TARGET_WAN_IF, lan_run_python

# The test's own table, deleted however the test ends.
CHAIN_TABLE = "ask_netdev_chain"
# The rate limit: well below the burst below, so most of it is dropped.
LIMIT_PER_SECOND = 20
# A burst: 400 datagrams 5 ms apart, ten times the limit for two seconds.
BURST, INTERVAL = 400, 0.005
# One sample interval (HZ) plus the pass's RTNL wait, with margin; and the
# software path's own offer, about once a second while it carries traffic.
RETIRED_WITHIN, READMITTED_WITHIN = 5, 10


async def _burst(r, count=BURST, interval=INTERVAL, label="netdev_chain_burst"):
    """`count` datagrams from the LAN VM's SPORT to this host's echo server,
    `interval` apart, and how many echoes came back: unlike the rig's own
    exchange, a lost echo is the point here, not a failure."""
    script = f'''
import json, select, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(({r.lan_ip!r}, {SPORT}))
s.setblocking(False)
echoed = 0
def drain(until):
    global echoed
    while True:
        left = until - time.monotonic()
        if left <= 0:
            return
        if select.select([s], [], [], left)[0]:
            try:
                s.recv(2048)
                echoed += 1
            except BlockingIOError:
                pass
for n in range({count}):
    s.sendto(n.to_bytes(8, 'big') + b'netdev-chain'.ljust(192, b'.'), ({WAN_IP!r}, {DPORT}))
    drain(time.monotonic() + {interval})
drain(time.monotonic() + 1.0)
print(json.dumps({{'sent': {count}, 'echoed': echoed}}))
'''
    result = await lan_run_python(r.lan, script, label=label, timeout=30 + count * interval)
    assert result.rc == 0, result.stdout
    return json.loads(result.stdout.strip().splitlines()[-1])


def _downloads(r, state):
    """The installed directions of the rig's flow that arrive on the WAN port."""
    return [f for f in state["flows"] if f["in"] == TARGET_WAN_IF
            and f["src"] == f"{WAN_IP}:{DPORT}" and f["dst"] == f"{r.lan_ip}:{SPORT}"]


def _uploads(r, state):
    """The installed directions of the rig's flow that arrive on the LAN port."""
    return [f for f in state["flows"] if f["in"] == TARGET_LAN_IF
            and f["src"] == f"{r.lan_ip}:{SPORT}" and f["dst"] == f"{WAN_IP}:{DPORT}"]


async def _delete_chain(target, session):
    """Delete the test's tables, netdev and inet, if they are there, and
    check that they are gone: the delete itself fails harmlessly when there
    is none."""
    for family in ("netdev", "inet"):
        await command(target, session, "nft", "delete", "table", family, CHAIN_TABLE,
                      check=False)
        listed = await command(target, session, "nft", "list", "table", family, CHAIN_TABLE,
                               check=False)
        assert listed["rc"] != 0, ("the chain's table is still there after its delete", listed)


async def _counted(r, family="netdev"):
    """What the chain's rule has counted: for the ingress chain, what it
    dropped."""
    listing = json.loads((await command(r.target, r.session, "nft", "-j", "list", "table",
                                        family, CHAIN_TABLE))["stdout"])
    counters = [e["counter"]["packets"] for item in listing["nftables"] if "rule" in item
                for e in item["rule"]["expr"] if "counter" in e]
    assert len(counters) == 1, listing
    return counters[0]


async def _within(r, predicate, seconds):
    """Poll the adapter until `predicate` holds or `seconds` pass: the state
    that answered, and whether it did."""
    deadline = time.monotonic() + seconds
    while True:
        state = await r.state()
        if predicate(state):
            return state, True
        if time.monotonic() >= deadline:
            return state, False
        await asyncio.sleep(0.2)


async def test_wan_ingress_chain_takes_the_download_out_of_hardware(rig):
    """A rate limit at the WAN port's netdev ingress hook at priority -10,
    added under a download already in hardware: within RETIRED_WITHIN seconds
    the download is retired (`tc_invalidations`), a burst ten times the limit
    is dropped by the chain -- its counter rises by most of the burst, and
    most echoes are lost -- and no hardware row counts any of it. The upload,
    which arrives on the LAN port and leaves by a WAN port with no egress
    chain, stays in hardware. Once the chain goes the download is offered
    again and admitted, and a burst comes back whole, the hardware row
    counting it.

    Without the fix the download stayed in hardware under the chain and
    bypassed the rate limit; the chain's drop counter did not move."""
    r = rig
    await r.table()
    await r.admit(settled=lambda s: len(_downloads(r, s)) == 1 and s["entries"] == 2)
    before = await r.state()
    hardware = _downloads(r, before)[0]
    clean = await _burst(r, 64, label="netdev_chain_before")
    assert clean["echoed"] == 64, clean
    counted = _downloads(r, await r.state())
    assert counted and int(counted[0]["packets"]) - int(hardware["packets"]) >= 60, (
        "the download was not counted in hardware before the chain", hardware, counted)

    await _delete_chain(r.target, r.session)
    try:
        await r.nft(f'''table netdev {CHAIN_TABLE} {{
 chain wan_in {{ type filter hook ingress device "{TARGET_WAN_IF}" priority -10; policy accept;
 ip saddr {WAN_IP} udp sport {DPORT} limit rate over {LIMIT_PER_SECOND}/second counter drop
 }}
}}''')
        held, retired = await _within(r, lambda s: not _downloads(r, s), RETIRED_WITHIN)
        dropped = await _counted(r)
        limited = await _burst(r, label="netdev_chain_limited")
        dropped = await _counted(r) - dropped
        during = await r.state()
        r.record("netdev-chain-limited", {"before": before, "held": held, "limited": limited,
                                          "dropped": dropped, "during": during})
        assert retired, (f"the download stayed in hardware {RETIRED_WITHIN} s after a chain "
                         f"took the WAN port's ingress", _downloads(r, held))
        assert during["tc_invalidations"] > before["tc_invalidations"], (before, during)
        assert dropped >= BURST // 2, ("the chain dropped too little of the burst", dropped)
        assert limited["echoed"] <= BURST - dropped, (limited, dropped)
        assert not _downloads(r, during), ("the download came back under the chain",
                                           _downloads(r, during))
        assert during["tc_refused"] > before["tc_refused"], (before, during)
        assert len(_uploads(r, during)) == 1, ("the upload, under no chain, left hardware",
                                               during["flows"])
    finally:
        await _delete_chain(r.target, r.session)

    back = await drive(r, lambda: _burst(r, 32, label="netdev_chain_readmit"),
                       lambda s: len(_downloads(r, s)) == 1, timeout=READMITTED_WITHIN)
    row = _downloads(r, back)[0]
    whole = await _burst(r, 64, label="netdev_chain_after")
    after = await r.state()
    r.record("netdev-chain-after", {"back": back, "whole": whole, "after": after})
    assert whole["echoed"] == 64, whole
    again = [f for f in _downloads(r, after) if f["cookie"] == row["cookie"]]
    assert again and int(again[0]["packets"]) - int(row["packets"]) >= 60, (
        "the readmitted download was not counted in hardware", row, again)


async def test_wan_ingress_chain_after_the_flowtable_leaves_the_download_in_hardware(rig):
    """A counting chain at the WAN port's netdev ingress hook at priority 10,
    after the flowtable's hook: it never sees a frame of a direction the
    software fast path forwards, so the download is admitted and stays in
    hardware -- nothing refused or retired, its hardware row counting a
    burst whole and the chain next to none of it."""
    r = rig
    await _delete_chain(r.target, r.session)
    try:
        await r.nft(f'''table netdev {CHAIN_TABLE} {{
 chain wan_late {{ type filter hook ingress device "{TARGET_WAN_IF}" priority 10; policy accept;
 ip saddr {WAN_IP} udp sport {DPORT} counter
 }}
}}''')
        await r.table()
        before = await r.state()
        await r.admit(settled=lambda s: len(_downloads(r, s)) == 1 and s["entries"] == 2)
        # Past a sample interval: the worker's pass has seen the chain.
        await asyncio.sleep(2)
        installed = await r.state()
        row = _downloads(r, installed)[0]
        seen = await _counted(r)
        result = await _burst(r, 128, label="netdev_chain_late")
        seen = await _counted(r) - seen
        during = await r.state()
        r.record("netdev-chain-late", {"before": before, "installed": installed,
                                       "result": result, "seen": seen, "during": during})
        assert result["echoed"] == 128, result
        again = [f for f in _downloads(r, during) if f["cookie"] == row["cookie"]]
        assert again and int(again[0]["packets"]) - int(row["packets"]) >= 120, (
            "the download left hardware under a chain after the flowtable", row, during["flows"])
        assert seen <= 8, ("the chain after the flowtable saw the download", seen)
        assert during["tc_invalidations"] == installed["tc_invalidations"], (installed, during)
    finally:
        await _delete_chain(r.target, r.session)


async def _download_kept_out(r, rules, family, label):
    """With `rules` -- a table of `family` holding one counting rule at the
    WAN port's ingress -- in place before the flowtable binds: the download
    is refused (`tc_refused`) and every datagram of it crosses the chain,
    while the upload, which arrives on the LAN port, is in hardware."""
    await _delete_chain(r.target, r.session)
    # The flowtable unbound, so the chain registers before its hook does.
    await r.delete_table()
    before = await r.state()
    try:
        await r.nft(rules)
        await r.table()
        await r.admit(settled=lambda s: len(_uploads(r, s)) == 1)
        await asyncio.sleep(2)
        seen = await _counted(r, family)
        result = await _burst(r, 128, label=label)
        seen = await _counted(r, family) - seen
        during = await r.state()
        r.record(label.replace("_", "-"), {"before": before, "result": result, "seen": seen,
                                           "during": during})
        assert result["echoed"] == 128, result
        assert seen == 128, ("the chain did not see every download datagram", seen)
        assert not _downloads(r, during), ("the download was offloaded past the chain",
                                           during["flows"])
        assert len(_uploads(r, during)) == 1, ("the upload, under no chain, left hardware",
                                               during["flows"])
        assert during["tc_refused"] > before["tc_refused"], (before, during)
    finally:
        await _delete_chain(r.target, r.session)
    await drive(r, lambda: _burst(r, 32, label=f"{label}_readmit"),
                lambda s: len(_downloads(r, s)) == 1, timeout=READMITTED_WITHIN)


async def test_inet_ingress_chain_keeps_the_download_in_software(rig):
    """An inet-family chain at the ingress hook, which the kernel registers
    at the WAN port's netdev ingress hook as a netdev chain is: counted the
    same, at -10, ahead of the flowtable's hook."""
    await _download_kept_out(rig, f'''table inet {CHAIN_TABLE} {{
 chain wan_in {{ type filter hook ingress device "{TARGET_WAN_IF}" priority -10; policy accept;
 ip saddr {WAN_IP} udp sport {DPORT} counter
 }}
}}''', "inet", "netdev_chain_inet")


async def test_chain_at_the_flowtables_priority_registered_first_keeps_the_download_out(rig):
    """A netdev chain at priority 0, the flowtable's own, registered before
    the flowtable binds: entries of one priority run in the order they were
    registered, so the chain sits ahead of the flowtable's hook and sees every
    download frame Linux receives -- and so the download stays in software."""
    await _download_kept_out(rig, f'''table netdev {CHAIN_TABLE} {{
 chain wan_in {{ type filter hook ingress device "{TARGET_WAN_IF}" priority 0; policy accept;
 ip saddr {WAN_IP} udp sport {DPORT} counter
 }}
}}''', "netdev", "netdev_chain_first")


async def test_wan_egress_chain_keeps_the_upload_in_software(rig):
    """A counting chain at the WAN port's netdev egress hook: the upload, which
    leaves by the WAN port, is refused (`tc_refused`) and every datagram of it
    crosses the chain, while the download stays in hardware. Once the chain
    goes the upload is offered again and admitted."""
    r = rig
    await _delete_chain(r.target, r.session)
    before = await r.state()
    try:
        await r.nft(f'''table netdev {CHAIN_TABLE} {{
 chain wan_out {{ type filter hook egress device "{TARGET_WAN_IF}" priority -10; policy accept;
 ip daddr {WAN_IP} udp dport {DPORT} counter
 }}
}}''')
        await r.table()
        await r.admit(settled=lambda s: len(_downloads(r, s)) == 1)
        await asyncio.sleep(2)
        seen = await _counted(r)
        result = await _burst(r, 128, label="netdev_chain_egress")
        seen = await _counted(r) - seen
        during = await r.state()
        r.record("netdev-chain-egress", {"before": before, "result": result, "seen": seen,
                                         "during": during})
        assert result["echoed"] == 128, result
        assert seen == 128, ("the egress chain did not see every upload datagram", seen)
        assert not _uploads(r, during), (
            "the upload was offloaded past the WAN port's egress chain", during["flows"])
        assert len(_downloads(r, during)) == 1, (
            "the download, under no chain, left hardware", during["flows"])
        assert during["tc_refused"] > before["tc_refused"], (before, during)
    finally:
        await _delete_chain(r.target, r.session)
    await drive(r, lambda: _burst(r, 32, label="netdev_chain_egress_readmit"),
                lambda s: len(_uploads(r, s)) == 1 and len(_downloads(r, s)) == 1,
                timeout=READMITTED_WITHIN)


@pytest.fixture(autouse=True)
async def _no_chain_left(rig):
    """A run killed mid-case leaves the chain's table: the next case and the
    next run start without it."""
    yield
    await _delete_chain(rig.target, rig.session)
