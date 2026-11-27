"""Empty receive pools fill again by themselves, on the same boot (A454).

Every private DPAA port receives into the same BMan pools, a standard and a
jumbo one, and only the CPU's own receive refilled a pool, once its per-CPU
count of what it had taken out ran low. A buffer the hardware loses leaves
that count high (A453), so a pool run dry by losses stayed dry: every port
discarded every frame for want of a buffer (port_rx_out_of_buffers_discard), no
frame reached a CPU to refill it, and nothing was logged. A gateway stopped
receiving that way, and only a reboot brought it back.

CDX's test knob takes every buffer the pools hold and frees it, unseen by the
driver's counts, as a loss does. The driver's pool watch reads each pool on
its own, and must see each dry while the ports discard, say so once a pool,
and fill each again: the DUT answers pings again within seconds, `ethtool -S`
counts an episode for each pool and the buffers added, and at idle each pool
holds what the driver counts again. With the standard pool alone emptied,
FMan takes standard frames into the jumbo pool and discards none; those
frames are the standard pool's dry signal instead (A499).
"""
import asyncio
import re
import time

from _flowtable_rig import command, pings_answered, read
from flowtable_wireguard_detour import POOLS, SLACK, ethernet_pools

LEAK = "/sys/module/cdx/parameters/pool_leak"
# The DK's two rig receive ports, eth3 (LAN) and eth4 (WAN), by register block.
RX_DISCARDS = tuple(f"/sys/devices/platform/soc/1a00000.fman/{port}.port/statistics/"
                    "port_rx_out_of_buffers_discard" for port in ("1a90000", "1a91000"))
DRY = "receive pool {} ran dry"
AGAIN = "receive pool {} is receiving again"
# The watch reads the pools once a second and acts on the second dry reading
# in a row; refilling a whole pool of jumbo buffers on the KASAN image takes a
# few seconds more. Far longer than that is a pool nothing refills.
RECOVERY_S = 30


async def discards(r):
    """The rig ports' out-of-buffer discards, summed."""
    total = 0
    for path in RX_DISCARDS:
        total += int(re.findall(r"\d+", await read(r.target, r.session, path))[-1])
    return total


async def idle_pools(r):
    """ethernet_pools() at idle, each with what the hardware has lost from
    it: the driver's count of it less what BMan holds."""
    await asyncio.sleep(1)
    pools = await ethernet_pools(r)
    for pool in pools:
        pool["lost"] = pool["count"] - pool["free"]
    return pools


async def kernel_log(r):
    return (await command(r.target, r.session, "dmesg"))["stdout"]


def count(log, text):
    return sum(text in line for line in log.splitlines())


async def eventually(probe, done, timeout=RECOVERY_S):
    """probe()'s value once done() holds of it, or its last before the
    deadline."""
    deadline = time.monotonic() + timeout
    while True:
        value = await probe()
        if done(value) or time.monotonic() > deadline:
            return value
        await asyncio.sleep(0.5)


async def test_empty_receive_pools_fill_again(rig):
    r = rig
    assert await pings_answered(r.dut_wan_ip, 10) >= 9, "the DUT does not answer pings to begin with"
    pools = await idle_pools(r)
    bpids = [pool["bpid"] for pool in pools]
    log = await kernel_log(r)
    before = await discards(r)

    # The knob reads back what it has taken in all, this boot.
    taken = -int((await read(r.target, r.session, LEAK)).strip())
    result = await r.target.fs_write(r.session, LEAK, "all")
    assert result["errno"] == 0, result
    taken += int((await read(r.target, r.session, LEAK)).strip())
    left = [int((await read(r.target, r.session, f"{POOLS}/{bpid}")).strip()) for bpid in bpids]
    r.record("leak", {"pools": pools, "taken": taken, "left": left})
    assert taken > 4096 * len(pools), ("the knob took too little to empty the pools", taken, left)

    # Pings to the DUT are what arrives meanwhile: discarded while the pools
    # are dry, answered once they hold buffers again.
    start = time.monotonic()
    answered = 0
    while not answered and time.monotonic() - start < RECOVERY_S:
        answered = await pings_answered(r.dut_wan_ip, 5)
    elapsed = time.monotonic() - start
    state = {"elapsed_s": round(elapsed, 1), "answered": answered,
             "free": [int((await read(r.target, r.session, f"{POOLS}/{bpid}")).strip())
                      for bpid in bpids],
             "discards": await discards(r) - before}
    r.record("recovery", state)
    assert answered, f"receive did not come back within {RECOVERY_S} s on the same boot: {state}"
    # The knob had emptied them: the ports discarded for want of a buffer.
    assert state["discards"] > 0, state

    # Each pool said once as it ran dry, and once as it received again. Pings
    # come back with the first buffers in; an episode ends at the reading
    # after its whole reseed is, and only then are its counts final.
    said = {(bpid, text): count(log, text.format(bpid)) for bpid in bpids for text in (DRY, AGAIN)}

    async def episode_lines():
        now = await kernel_log(r)
        return {key: [line for line in now.splitlines() if key[1].format(key[0]) in line]
                for key in said}

    lines = await eventually(episode_lines,
                             lambda found: all(len(found[key]) > said[key] for key in found))
    r.record("episode-log", {f"{bpid} {text}": found for (bpid, text), found in lines.items()})
    for key, found in lines.items():
        assert len(found) == said[key] + 1, (key, lines)

    after = await idle_pools(r)
    r.record("settled", after)
    assert [pool["bpid"] for pool in after] == bpids, (pools, after)
    for was, now in zip(pools, after):
        assert now["dry episodes"] == was["dry episodes"] + 1, (was, now)
        # At idle each pool holds what the driver counts, as it did before.
        assert abs(now["lost"] - was["lost"]) <= SLACK, (was, now)
    reseeded = sum(now["buffers reseeded"] - was["buffers reseeded"] for was, now in zip(pools, after))
    assert abs(reseeded - taken) <= SLACK * len(pools), (taken, reseeded)


async def test_a_drained_standard_pool_fills_again(rig):
    """FMan takes a frame into the jumbo pool when the standard pool, which
    it fits, is empty, and discards nothing (A499): the standard pool, which
    only the CPU's receive of its own buffers refilled, stayed empty, every
    standard frame charged a jumbo buffer. The receive counts each such frame
    against the standard pool (`bp0 spilled`), and the watch has to see the
    standard pool dry by them and fill it again, once, leaving the jumbo pool
    alone -- the frames that reach the CPU meanwhile being pings to the
    DUT."""
    r = rig
    pools = await idle_pools(r)
    assert len(pools) == 2, ("the ports have no standard pool beside the jumbo one", pools)
    standard, jumbo = pools
    bpid = standard["bpid"]
    log = await kernel_log(r)
    before = await discards(r)

    taken = -int((await read(r.target, r.session, LEAK)).strip())
    result = await r.target.fs_write(r.session, LEAK, "standard all")
    assert result["errno"] == 0, result
    taken += int((await read(r.target, r.session, LEAK)).strip())
    r.record("standard-leak", {"pools": pools, "taken": taken})
    assert taken > 4096, ("the knob took too little to empty the standard pool", taken)

    said = {text: count(log, text.format(bpid)) for text in (DRY, AGAIN)}

    async def episode():
        await pings_answered(r.dut_wan_ip, 5)
        now = await kernel_log(r)
        return {text: count(now, text.format(bpid)) for text in (DRY, AGAIN)}

    lines = await eventually(episode, lambda found: all(found[text] > said[text] for text in found))
    after = await idle_pools(r)
    state = {"said": said, "lines": lines, "after": after, "discards": await discards(r) - before}
    r.record("standard-recovery", state)
    for text in lines:
        assert lines[text] == said[text] + 1, state
    now, jumbo_now = after
    # The frames were taken into the jumbo pool, counted against the
    # standard one, and none discarded.
    assert now["spilled"] > standard["spilled"] and not state["discards"], state
    assert now["dry episodes"] == standard["dry episodes"] + 1, state
    assert abs(now["buffers reseeded"] - standard["buffers reseeded"] - taken) <= SLACK, state
    assert abs(now["lost"] - standard["lost"]) <= SLACK, state
    assert jumbo_now["dry episodes"] == jumbo["dry episodes"], state
    assert abs(jumbo_now["lost"] - jumbo["lost"]) <= SLACK, state
