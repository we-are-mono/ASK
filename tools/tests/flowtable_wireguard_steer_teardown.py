"""A WireGuard steer taken out while a CPU's portal still holds frames of its
queue (A442).

A steered tunnel's queue is ordered by default (wg_rx_spread=1): it sits on
the port's pool channel, which every CPU's portal dequeues, avoiding blocking;
with wg_rx_spread=0 it sits on one CPU's channel. The SDK dispatches each
entry of a portal's dequeue ring by the queue's lookup key when it polls it.
Tearing the queue down used to retire, drain and destroy it -- its FQID and
lookup key released -- without waiting for those entries: one polled once the
key was free was dropped with its buffer ("QMan: no fq for dq"), one polled
once the key was taken again went to whatever queue took it. Now the teardown
waits, bounded, until every portal is past what it held, and leaves the queue
in service when one does not get there in time; and a hold keeps its queue.

Each case starts cdx's wg_steer_mute knob (CDX_DEBUG_FLOWTABLE) under the
download's traffic: it masks one CPU's portal interrupt at once, for the steer
queue the case names, until a set time after that steer's next unlink, a timer
ending it whatever the teardown is doing then. For the case's length cdx's
control workqueue, which runs every steer teardown, is kept off that CPU: a
teardown run there would have its own volatile dequeue and retirement
notices land in the masked portal and wait for the mask whatever the code.
The case waits until the knob reads entries of that very queue in the muted
ring, then takes the steer out inside the mask. The knob notes, as the unlink
begins, how many of the queue's entries the ring holds (`queued`) and on which
CPU the unlink ended (`unlink_cpu`), whether the mask still stood then
(`unlinked_muted`), and as evidence, not judged, the queue's state as QMan
had it as the unlink began and as the mask ended (`fq_unlink`, `fq_end`:
QUERYFQ_NP's, with the retirement-pending bit 0x8) and when its FQID went
(`released_ms`).

What each case proves, and whether it failed on silicon without the fix
(85f59dcd with the rig test picked on):

- held: a hold -- a mark rule on input for the peer's outer packets (A498),
  then removed -- keeps the steer's queue and its restoration point: no steer
  queue made or released, no hole of it rejected. Failed unfixed (a queue
  made and one released, 8 holes rejected).
- moved: the tick's teardown of an ordered queue, the WAN host's end having
  moved to another port, waits for a portal holding the queue's entries, the
  mask ending 1.5 s on. Passed unfixed while the teardown ran on the masked
  CPU; failing unfixed is expected now that it cannot.
- left: the same, the mask ending 4.5 s on, past the teardown's 3 s bound: the
  queue is left in service, the new steer on a fresh FQID. Failed unfixed (no
  queue left).
- deleted: a device's release (`ip link del`) takes its ordered steer queue
  and its seal queues down in one drain under RTNL that waits for the masked
  portal. Failed unfixed (torn down within the mask, then "QMan: no fq for dq").
- unordered: the same with wg_rx_spread=0, the mask on the steer's own CPU,
  the only one whose portal its queue reaches. The source is stopped first,
  and a few segments let through under the mask, so the ring holds a few of
  the queue's entries with room to spare and the queue is empty behind them.
  With the ring filled instead, it passed unfixed: QMan held the retirement
  of a queue whose dequeue stalled on the full ring (`fq_unlink`/`fq_end`
  now say so). With room in the ring the queue, not held active (A508), was
  tentatively scheduled, no retirement pending, as its unlink began
  (`fq_unlink` 2, five of its entries in the masked ring) and retired before
  the mask ended (`fq_end` 1): only the teardown's wait for every portal kept
  those entries from a released queue, as in the ordered cases. Not run
  without that wait.

Every case: the queue's own entries were in the muted ring as its unlink
began, and the unlink ran on another CPU; the kernel log gains no "QMan: no fq
for dq", no KASAN report and no host-command timeout; no steer queue is made on
an FQID released while the mask stood (the knob's `reused`); and a queue is
left only in the left case. Whether the tick or the device's release took a
device's steer out is recorded. A queue left is left for good, cdx pinned with
it: one per run of that case.
"""
import asyncio
import re
import secrets

import pytest

from _flowtable_rig import WAN_IP, command, read
from _topology import lan_run, lan_run_python
from ask_orch.lifecycle import CleanupStack
from flowtable_wireguard import LISTEN, host, inner, wg_rig  # noqa: F401  (wg_rig is a fixture)
from flowtable_wireguard_hooks import DOWNLOAD, MIN_FRAMES, RATE, Source, down_sample, until

MUTE = "/sys/module/cdx/parameters/wg_steer_mute"
SPREAD = "/sys/module/cdx/parameters/wg_rx_spread"
# cdx's control workqueue (WQ_SYSFS): the steer tick, the steer worker and the
# flowtable adapter's worker, which runs a device's release.
CTL_CPUMASK = "/sys/devices/virtual/workqueue/cdx_ctl/cpumask"
HOLD_TABLE = "ask_wg_steer_teardown"
# The download source's port on the WAN host's tunnel address.
PORT = 49074
CASES = ("held", "moved", "left", "deleted", "unordered")
# How long the mask stands after the steer's unlink, in milliseconds: well
# inside the teardown's 3 s bound, or well past it.
AFTER_MS = {"held": 1500, "moved": 1500, "left": 4500, "deleted": 1500, "unordered": 1500}
TEARDOWN_BOUND_MS = 3000
# The peer's ports a case moves its end to, each move a fresh one.
MOVE_BASE = LISTEN + 100
# The stopped source's last segments acknowledged before the mask; what it
# lets through under the mask: three segments of the tunnel's MTU.
DRAINED, TRICKLE = 1.0, 4096
# The muted ring holding the queue's entries, inside the knob's 5 s wait for
# the unlink; the steer held once the rule is in, back once it is gone, or on
# the new tuple once the peer moved; the download carried by it again (TCP's
# retransmission backoff decides when); the mask over.
QUEUED_WITHIN, HELD_WITHIN, BACK_WITHIN, MOVED_WITHIN = 2.0, 5.0, 10.0, 20.0
RESUME_WITHIN, UNMUTED_WITHIN = 30.0, 25.0
# The LAN reader's own bound, should the stop file never come.
SECONDS = 240
NO_FQ = "QMan: no fq for dq"
KASAN = "BUG: KASAN"
HC_TIMEOUT = "HC confirmation timed out"
HOLE_REJECTED = "WireGuard rx order: hole"
LEFT = re.compile(r"cdx: FQ (0x[0-9a-f]+) left as it is")
INSTALL = re.compile(r"WireGuard rx steer [\d.]+:(\d+) -> [\d.]+:\d+ on \S+ to fqid (0x[0-9a-f]+) "
                     r"\((?:(every cpu), ordered, txq|cpu) (\d+)\)")
# Reported, not judged: what QMan or the order restoration said meanwhile.
NOTED = ("Qman ErrInt", "left in service", "did not get past", "WireGuard rx order")


class Gated(Source):
    """The download's source, which a case can stop, then let a few bytes
    through: a queue on one CPU's channel with a few of its frames in that
    portal's ring, room to spare, and nothing queued behind them."""

    def __init__(self):
        super().__init__()
        self.flowing = True
        self.allowance = 0

    async def serve(self, reader, writer):
        self.connections += 1
        block = b'ASK-wireguard-download'.ljust(16384, b'.')
        loop = asyncio.get_running_loop()
        start, sent = loop.time(), 0
        try:
            while not self.stopped.is_set():
                if not self.flowing:
                    if self.allowance:
                        part, self.allowance = block[:self.allowance], 0
                        writer.write(part)
                        await writer.drain()
                        self.bytes += len(part)
                    await asyncio.sleep(0.05)
                    start, sent = loop.time(), 0
                    continue
                writer.write(block)
                await writer.drain()
                sent += len(block)
                self.bytes += len(block)
                delay = start + sent / RATE - loop.time()
                if delay > 0:
                    await asyncio.sleep(min(delay, 0.2))
        except ConnectionError:
            pass
        finally:
            writer.close()


def hold_table():
    return f'''table inet {HOLD_TABLE} {{
 chain input {{ type filter hook input priority 0; policy accept;
 ip saddr {WAN_IP} udp sport {LISTEN} meta mark set 0x442
 }}
}}'''


async def knob(r):
    """wg_steer_mute's read-back as a dict of its `key value` pairs."""
    words = (await read(r.target, r.session, MUTE)).split()
    return dict(zip(words[::2], words[1::2]))


async def kernel_log(r):
    return (await command(r.target, r.session, "dmesg"))["stdout"]


def count(log, text):
    return sum(text in line for line in log.splitlines())


def installs(log, port):
    """The steers the log says were installed on the peer's `port`: (fqid, the
    CPU an unordered one is on, None for an ordered one)."""
    return [(m[2], None if m[3] else int(m[4])) for m in INSTALL.finditer(log) if int(m[1]) == port]


def taken_out(log, port):
    """The tick's lines for a steer on the peer's `port` it took out itself."""
    return re.findall(rf"rx steer [\d.]+:{port} -> \S+ taken out: no peer sends", log)


def left(log):
    return LEFT.findall(log)


def cpus(online):
    """The CPUs /sys/devices/system/cpu/online lists."""
    out = []
    for part in online.strip().split(","):
        low, _, high = part.partition("-")
        out += range(int(low), int(high or low) + 1)
    return out


def without(cpumask, cpu):
    """A sysfs hex CPU mask with `cpu` taken out."""
    mask = int(cpumask.strip().replace(",", ""), 16) & ~(1 << cpu)
    assert mask, ("no CPU left for the control workqueue", cpumask, cpu)
    return f"{mask:x}"


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_steer_teardown_under_a_muted_portal(wg_rig, case):
    r = wg_rig
    if (await r.target.fs_read(r.session, MUTE))["errno"]:
        pytest.skip("muting a portal at a steer unlink needs a CDX_DEBUG_FLOWTABLE build")
    record = {"case": case}
    cleanup = CleanupStack()
    moves = iter(range(MOVE_BASE, MOVE_BASE + 50))
    peer = {"port": LISTEN}

    async def remove_table():
        await command(r.target, r.session, "nft", "delete", "table", "inet", HOLD_TABLE,
                      check=False)
        listed = await command(r.target, r.session, "nft", "list", "table", "inet", HOLD_TABLE,
                               check=False)
        assert listed["rc"], ("the hold table outlived the case", listed)

    async def write(path, value):
        # The agent's write answers rc = the bytes written: errno is the verdict.
        result = await r.target.fs_write(r.session, path, value)
        assert result["errno"] == 0, (path, value, result)

    async def resumed(since):
        async def more():
            now = await down_sample(r)
            assert not download.done(), ("the download ended", download.result().stdout)
            return now["delivered"] - since["delivered"] >= MIN_FRAMES, now
        return await until(more, RESUME_WITHIN, "the steered download did not resume")

    async def move():
        """The WAN host's end sends from a fresh port: the DUT's WireGuard
        follows its peer there, cdx's tick takes the steer on the old tuple
        out, and the seal notes the new one, which a new steer takes once
        the download resumes on it. The new steer's (fqid, cpu)."""
        port = next(moves)
        before = len(installs(await kernel_log(r), port))
        await asyncio.to_thread(host, "wg", "set", "wgt0", "listen-port", str(port))
        peer["port"] = port

        async def there():
            now = await down_sample(r)
            new = installs(await kernel_log(r), port)[before:]
            return bool(new) and now["steers"] == 1 and now["held"] == 0, (new, now)
        new, now = await until(there, MOVED_WITHIN, f"no steer on the peer's new port {port}")
        await resumed(now)
        return new[-1]

    try:
        spread = (await read(r.target, r.session, SPREAD)).strip()

        async def restore_spread():
            await write(SPREAD, spread)
        cleanup.push(restore_spread)
        # Every steer installed from here on is ordered, or, in the
        # unordered case, on one CPU; the tunnel has none yet, its download
        # not started.
        await write(SPREAD, "0" if case == "unordered" else "1")

        async def unmute():
            # A mask still standing ends now, and is seen to have ended: no
            # portal stays masked into the next test.
            await r.target.fs_write(r.session, MUTE, "0")

            async def over():
                now = await knob(r)
                return now["active"] == "0", now
            await until(over, 10, "the mute did not end")
        cleanup.push(unmute)
        # One a killed run left goes first, and this one whatever happens.
        await remove_table()
        cleanup.push(remove_table)

        source = Gated()
        server = await asyncio.start_server(source.serve, inner(0, 2), PORT)

        async def close_server():
            record["source"] = {"bytes": source.bytes, "connections": source.connections}
            source.stopped.set()
            server.close()
            # With the tunnel gone the connection's send buffer never
            # drains, which a graceful close would wait for.
            server.abort_clients()
            await server.wait_closed()
        cleanup.push(close_server)
        stop = f"/tmp/ask_wg_steer_teardown.{secrets.token_hex(6)}.stop"
        download = asyncio.create_task(lan_run_python(r.lan, DOWNLOAD.format(
            source=r.sources[0], peer=inner(0, 2), port=PORT, seconds=SECONDS, stop=stop),
            label="wireguard_steer_teardown", timeout=SECONDS + 15))

        async def stop_download():
            try:
                await lan_run(r.lan, f"touch {stop}", 5)
            finally:
                result = await download
                record["download"] = {"rc": result.rc, "stdout": result.stdout}
            return result
        cleanup.push(stop_download)

        log = await kernel_log(r)
        initial = await down_sample(r)

        async def steering():
            now = await down_sample(r)
            assert not download.done(), ("the download ended", download.result().stdout)
            return now["steers"] == 1 and now["delivered"] - initial["delivered"] >= MIN_FRAMES, now
        record["installed"] = await until(steering, 20, "cdx never steered the download")
        steer = installs(await kernel_log(r), LISTEN)[-1]
        online = cpus(await read(r.target, r.session, "/sys/devices/system/cpu/online"))
        if case == "unordered":
            # Dealt CPUs in turn: the peer moved until its steer is on one the
            # knob may mask -- any but the first, whose portal takes the host
            # commands' answers.
            for _ in range(len(online)):
                if steer[1] not in (None, online[0]):
                    break
                steer = await move()
            assert steer[1] not in (None, online[0]), ("no unordered steer the knob may mask",
                                                       steer)
            cpu = steer[1]
        else:
            cpu = online[-1]
        record["steer"], record["cpu"], record["port"] = steer, cpu, peer["port"]

        # The teardown off the CPU to be masked.
        cpumask = (await read(r.target, r.session, CTL_CPUMASK)).strip()
        record["ctl_cpumask"] = cpumask

        async def restore_cpumask():
            # The mask ends first: cdx_ctl back on every CPU never runs on one
            # still masked.
            await unmute()
            await write(CTL_CPUMASK, cpumask)
        cleanup.push(restore_cpumask)
        await write(CTL_CPUMASK, without(cpumask, cpu))

        if case == "unordered":
            # What the source sent acknowledged and nothing behind it.
            source.flowing = False
            await asyncio.sleep(DRAINED)

        # The mask, under the queue's traffic, until the muted ring holds
        # entries of the steer's own queue.
        record["before"] = before = await knob(r)
        await write(MUTE, f"{AFTER_MS[case]} {cpu} {steer[0]}")
        if case == "unordered":
            source.allowance = TRICKLE

        async def queued():
            now = await knob(r)
            return int(now["queued_now"]) > 0, now
        record["queued"] = await until(queued, QUEUED_WITHIN,
                                       "the muted ring never held an entry of the steer queue")

        # The steer out inside the mask.
        if case == "held":
            await command(r.target, r.session, "nft", hold_table())

            async def held():
                now = await down_sample(r)
                return now["steers"] == 0 and now["held"] == 1, now
            record["held"] = await until(held, HELD_WITHIN, "the steer stood past the hold rule")
        elif case in ("moved", "left"):
            record["new"] = await move()
        else:
            # The adapter releases the device: its steer and seal queues in
            # one drain under RTNL.
            await command(r.target, r.session, "ip", "link", "del", "wgt0")

        async def ended():
            now = await knob(r)
            return now["active"] == "0", now
        record["knob"] = mask = await until(ended, UNMUTED_WITHIN, "the mute did not end")
        if case == "held":
            await remove_table()

            async def back():
                now = await down_sample(r)
                return now["steers"] == 1 and now["held"] == 0, now
            record["back"] = await until(back, BACK_WITHIN,
                                         "the steer did not come back once the rule went")
            record["resumed"] = await resumed(record["back"])
            record["after"] = await knob(r)
    finally:
        try:
            await cleanup.teardown("wireguard steer teardown")
        finally:
            r.record(f"wireguard-steer-teardown-{case}", record)
    after = await kernel_log(r)
    delta = {text: count(after, text) - count(log, text)
             for text in (NO_FQ, KASAN, HC_TIMEOUT, HOLE_REJECTED, *NOTED)}
    gone = left(after)[len(left(log)):]
    # Which took a device's steer out: its release, or the tick between the
    # device closing and its unregistration. Recorded, not judged.
    record["taken_by_tick"] = taken_out(after, record["port"])[len(taken_out(log, record["port"])):]
    r.record(f"wireguard-steer-teardown-{case}-log", {
        "delta": delta, "left": gone, "taken_by_tick": record["taken_by_tick"],
        "lines": [line for line in after.splitlines()[-400:]
                  if any(text in line for text in (NO_FQ, KASAN, HC_TIMEOUT, HOLE_REJECTED,
                                                   "muted", "unmuted", "rx steer",
                                                   "left as it is", *NOTED))]})
    # The case proved something: the steer's unlink began within the mask,
    # the queue's own entries in the muted ring, and ran off the masked CPU.
    assert mask["unlinked"] == "1" and int(mask["queued"]) > 0, (
        "the steer's unlink did not begin while the muted ring held entries of its queue: the "
        "case proved nothing", record)
    assert mask["unlink_cpu"] != str(cpu), (
        "the teardown ran on the masked CPU, where its own commands wait for the mask: the case "
        "proved nothing", record)
    if case == "held":
        made = int(record["after"]["made"]) - int(before["made"])
        released = int(record["after"]["released"]) - int(before["released"])
        assert not made and not released, (
            f"the hold and the reinstall made {made} and released {released} steer queues: the "
            "hold tore its queue down", record)
        assert not delta[HOLE_REJECTED], (
            "holes of the kept queue were rejected: its restoration point did not stand", record)
    elif case == "left":
        assert gone == [steer[0]], (
            "the steer queue the mask outlasted the bound on was not the one left", gone, record)
        assert mask["unlinked_muted"] == "1", (
            "the teardown did not give up while the portal was still masked", mask)
        assert record["new"][0] != steer[0], (
            "the new steer took the FQID of the queue left in service", record)
    else:
        # The teardown waited for the muted portal: it ended after the mask.
        assert mask["unlinked_muted"] == "0", (
            "the queue was torn down while the muted portal still held entries of it", record)
        if case == "unordered":
            assert mask["cpu"] == str(steer[1]), (
                "the unordered queue's own CPU was not the one masked", record)
    assert not delta[NO_FQ], (
        "an entry the muted portal held was dispatched to no queue: its steer queue was released "
        "under it", record)
    # The same with the queue's FQID taken again first, which dispatches the
    # held entries to the new queue with no line in the log: the knob notes a
    # steer queue made on an FQID released while its mask stood.
    reused = int(mask["reused"]) - int(before["reused"])
    assert not reused, (
        f"{reused} steer queue(s) took an FQID released while the muted portal still held "
        "entries of the queue that had it", record)
    if case != "left":
        assert not gone, ("a queue was left in service", gone, record)
    assert not delta[KASAN], ("KASAN reported meanwhile", record)
    assert not delta[HC_TIMEOUT], ("a host command timed out meanwhile", record)
