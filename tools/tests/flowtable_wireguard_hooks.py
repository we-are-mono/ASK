"""A rule on the router's own output holds for the tunnel packets cdx seals.

WireGuard's outer packets are the router's own: in software, wg's send path
hands each to ip_local_out(), so netfilter's OUTPUT and POSTROUTING hooks see
it, and a rule there can count, mark or drop the tunnel's traffic -- a
firewall that confines where the router may send, a policy that blocks a
peer. cdx seals an offloaded flow's upload where it lies and puts the outer
packet straight on the WAN port (cdx/cdx_wg.c). That path has to keep what
those hooks decide, or a drop rule the administrator wrote silently stops
applying once a flow is offloaded.

Each case gets the LAN VM's TCP upload through one tunnel sealed by cdx --
the sealed count climbing, the WAN host's end receiving, the DUT's kernel
transmitting next to nothing -- then adds a table with a `type filter` chain
on the hook the case names that drops the outer packets to the peer. Within
GRACE the tunnel's data must stop reaching the WAN host, cdx must stop
sealing, and the rule's own counter must show it saw the packets. The table
goes whatever the outcome.

Traffic is one paced connection from a bounded LAN process to a sink in this
process on the WAN host's tunnel address, ended by a stop file. iperf3 would
not do: its control connection rides the same tunnel, and once the drop
holds its client waits on the server indefinitely.
"""
import asyncio
import json
import secrets

import pytest

from _flowtable_rig import WAN_IP, command
from _flowtable_tcp import software_tx
from _throughput import SOFTWARE_TX
from _topology import TARGET_WAN_IF, lan_run, lan_run_python
from ask_orch.lifecycle import CleanupStack
from flowtable_wireguard import LISTEN, inner, wan_frames, wg_counters, wg_rig  # noqa: F401  (wg_rig is a fixture)

DROP_TABLE = "ask_wg_outer_drop"
# The sink's port on the WAN host's tunnel address.
PORT = 49072
# The upload's pace: light on a debug kernel's CPUs, so the console answers
# throughout, and still some 1500 sealed frames a second.
RATE = 2 << 20
# How long each measured window lasts, and how long the rule has to take
# hold before the second begins.
WINDOW, GRACE = 3.0, 2.0
# Frames the first window has to move, sealed and received, for the second's
# silence to mean anything; it moves several times this.
MIN_FRAMES = 500
# Frames that may still cross in the second window: none of the upload's.
ALLOWANCE = 16
# The LAN process's own bound, should the stop file never come.
SECONDS = 60

UPLOAD = '''
import json, os, socket, struct, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(({source!r}, 0))
s.settimeout(10)
s.connect(({peer!r}, {port}))
s.settimeout(0.2)
block = b'ASK-wireguard-hooks'.ljust(16384, b'.')
sent = stalls = 0
start = time.monotonic()
end = start + {seconds}
while time.monotonic() < end and not os.path.exists({stop!r}):
    try:
        sent += s.send(block)
    except TimeoutError:
        stalls += 1
        continue
    delay = start + sent / {rate} - time.monotonic()
    if delay > 0:
        time.sleep(min(delay, 0.2))
# A reset, so nothing of the connection waits on a peer the rule cut off.
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
s.close()
if os.path.exists({stop!r}):
    os.unlink({stop!r})
print(json.dumps({{'sent': sent, 'stalls': stalls, 'seconds': time.monotonic() - start}}))
'''


class Sink:
    """Counts what arrives on each connection to it."""

    def __init__(self):
        self.bytes = 0
        self.connections = 0

    async def serve(self, reader, writer):
        self.connections += 1
        try:
            while data := await reader.read(65536):
                self.bytes += len(data)
        except ConnectionError:
            pass
        finally:
            writer.close()


def drop_table(hook):
    return f'''table inet {DROP_TABLE} {{
 chain {hook} {{ type filter hook {hook} priority 0; policy accept;
 ip daddr {WAN_IP} udp dport {LISTEN} counter drop
 }}
}}'''


async def dropped(r):
    """Packets the drop rule has matched."""
    listing = json.loads((await command(r.target, r.session, "nft", "-j", "list", "table", "inet",
                                        DROP_TABLE))["stdout"])
    return sum(expr["counter"]["packets"] for item in listing["nftables"] if "rule" in item
               for expr in item["rule"]["expr"] if "counter" in expr)


async def sample(r, sink):
    """cdx's counts for the tunnel, what the WAN host's end of it received,
    what reached the sink and what the DUT's kernel sent on the WAN port."""
    counters = (await wg_counters(r))["wgt0"]
    return {"sealed": counters["sealed"], "slow": counters["slow"],
            "received": wan_frames(r)["wgt0"]["rx"], "bytes": sink.bytes,
            "kernel_tx": (await software_tx(r))[TARGET_WAN_IF]}


def delta(before, after):
    return {key: after[key] - before[key] for key in before}


@pytest.mark.parametrize("hook", ["output", "postrouting"])
@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_outer_drop_rule_holds(wg_rig, hook):
    """A drop rule on the hook for the tunnel's outer packets stops the
    tunnel's data reaching its peer, sealed upload included."""
    r = wg_rig
    record = {"hook": hook, "rule": drop_table(hook)}
    cleanup = CleanupStack()

    async def remove_table():
        await command(r.target, r.session, "nft", "delete", "table", "inet", DROP_TABLE, check=False)
        listed = await command(r.target, r.session, "nft", "list", "table", "inet", DROP_TABLE,
                               check=False)
        assert listed["rc"], ("the drop table outlived the case", listed)

    try:
        # One a killed run left goes first, and this one whatever happens.
        await remove_table()
        cleanup.push(remove_table)
        sink = Sink()
        server = await asyncio.start_server(sink.serve, inner(0, 2), PORT)

        async def close_server():
            record["sink"] = {"bytes": sink.bytes, "connections": sink.connections}
            server.close()
            server.close_clients()
            await server.wait_closed()
        cleanup.push(close_server)
        stop = f"/tmp/ask_wg_hooks_upload.{secrets.token_hex(6)}.stop"
        upload = asyncio.create_task(lan_run_python(r.lan, UPLOAD.format(
            source=r.sources[0], peer=inner(0, 2), port=PORT, rate=RATE, seconds=SECONDS,
            stop=stop), label="wireguard_hooks", timeout=SECONDS + 15))

        async def stop_upload():
            try:
                await lan_run(r.lan, f"touch {stop}", 5)
            finally:
                result = await upload
                record["upload"] = {"rc": result.rc, "stdout": result.stdout}
            return result
        cleanup.push(stop_upload)

        # The connection comes up and cdx seals its upload: admission is
        # asynchronous, and an offer that lost RTNL comes back with a later
        # packet, which the paced upload keeps sending.
        initial = (await wg_counters(r))["wgt0"]["sealed"]
        deadline = asyncio.get_running_loop().time() + 15
        while (await wg_counters(r))["wgt0"]["sealed"] - initial < MIN_FRAMES:
            assert not upload.done(), ("the upload ended before cdx sealed it", upload.result().stdout)
            assert asyncio.get_running_loop().time() < deadline, (
                "cdx never sealed the upload", await r.state())
            await asyncio.sleep(0.5)
        record["installed"] = await r.state()
        first = await sample(r, sink)
        await asyncio.sleep(WINDOW)
        record["offloaded"] = offloaded = delta(first, await sample(r, sink))
        assert offloaded["sealed"] >= MIN_FRAMES and offloaded["received"] >= MIN_FRAMES, (
            "the upload was not sealed by cdx before the rule", record)
        assert offloaded["kernel_tx"] <= SOFTWARE_TX, ("the DUT's kernel sent the upload", record)

        await command(r.target, r.session, "nft", drop_table(hook))
        await asyncio.sleep(GRACE)
        second = await sample(r, sink)
        await asyncio.sleep(WINDOW)
        record["dropped"] = held = delta(second, await sample(r, sink))
        record["rule_matched"] = matched = await dropped(r)
    finally:
        try:
            await cleanup.teardown("wireguard hooks")
        finally:
            r.record(f"wireguard-hooks-{hook}", record)
    assert held["received"] <= ALLOWANCE, (
        f"the tunnel's data still reached its peer past a {hook} drop rule", record)
    assert held["sealed"] <= ALLOWANCE, (f"cdx kept sealing past a {hook} drop rule", record)
    assert matched > 0, (f"the {hook} rule never saw the tunnel's outer packets", record)
