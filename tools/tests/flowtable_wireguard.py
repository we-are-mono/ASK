"""TCP through WireGuard tunnels the offload carries: LAN VM -> DUT -> tunnel
-> WAN host, over one, two and four tunnels, each way and both at once.

WireGuard's crypto runs on the DUT's CPUs, so these rates are CPU-bound; cdx
takes away the rest of the CPU's work. A tunnel's uploads are sealed where
they lie and sent from the WAN port, its downloads opened where they lie and
forwarded to the LAN port, neither through the kernel's stack or its
transmit path (cdx/cdx_wg.c). /proc/cdx_wireguard counts both per device:
the proof here is that they account for every frame of each tunnel, both
ways, as its end on this host counts them, but each connection's first few
hundred: those its flow was not yet admitted for, the only ones the
kernel transmits.

On the KASAN image (2026-11-10, either cpufreq governor, outer UDP tracked
or not) every shape moved 678-1859 Mbit/s: one tunnel ~0.7 Gbit/s each way,
more tunnels either that or about twice it, as their receiving CPUs coincide
or not. The same image's software path moved 39-77 Mbit/s through one
tunnel. FLOOR sits a quarter below the lowest sample and six times above the
software path, and is met by the best of up to SAMPLES runs; the proof must
hold in every run. A run whose download an overrun receive path starved
(Starved) counts as no sample.

A run saturates the DUT's CPUs, and its console answered only once a run had
ended, so every DUT counter is read at idle, before and after a run.
"""
import asyncio
import ipaddress
import json
import os
import subprocess
import tempfile
import time

import pytest
import pytest_asyncio

from _flowtable_rig import DPORT, SPORT, TABLE, WAN_IP, Rig, command, console_command, ct_listing, read, \
    release_latch, stop_boot_daemon
from _flowtable_tcp import software_tx
from _native_process import dut_process
from _throughput import SOFTWARE_TX
from _topology import LAN_NIC, TARGET_LAN_IF, TARGET_WAN_IF, lan_run, lan_run_python
from ask_orch.artifacts import artifact_dir
from ask_orch.counters import kernel_tx_packets
from ask_orch.lifecycle import CleanupStack
from ask_orch.uart import Console

# Tunnel i: WireGuard on port LISTEN + i at both ends, iperf3 on PORT + i.
LISTEN, PORT = 51840, 49060
TUNNELS = 4
DUT_KEY = "/tmp/ask_wg.key"
FLOOR = float(os.environ.get("ASK_WIREGUARD_MIN_GBPS", "0.5")) * 1e9
SECONDS, RAMP = 10, 3
# WireGuard's default MTU: a tunnel's frames are at least its bytes over this.
INNER_MTU = 1420
SAMPLES = 3
# Frames per connection that may escape cdx: its first ones, before its flow
# is admitted, which go through the kernel (480 the most measured, two
# tunnels' upload). Every other frame the WAN host's end of a tunnel received
# was sealed, and every one it sent forwarded, data and acknowledgements
# alike, whichever way the data goes.
PREADMISSION = 1000
# The largest message a frame lost on the way carries (MTU 1420 padded, plus
# header and tag), and the bytes a run's handshakes and keepalives may leave
# between one end's sent and the other's received.
MESSAGE, HANDSHAKES = 1452, 16384
QUIET = 2


def inner(i, host):
    """Tunnel i's inner /24: the DUT at .1, the WAN host at .2. PPPoE's
    session already claims 10.98.0.0/24 (_flowtable_pppoe.py)."""
    return f"10.97.{i}.{host}"


def host(*argv, check=True):
    """A command on this host, the WAN host, as root: the WAN agent does not
    run `wg`."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    assert not check or result.returncode == 0, (argv, result.stdout, result.stderr)
    return result


async def on_console(*argv, check=True):
    """A shell command on the DUT the agent does not run (`wg`), over its
    console; at idle, so the console answers."""
    with Console.target(log_path=str(artifact_dir() / "wireguard-console.log")) as con:
        await asyncio.to_thread(con.login, "root", None)
        return await console_command(con, *argv, check=check, timeout=45)


async def wg_counters(r):
    """/proc/cdx_wireguard by device: `name id N [gone] key value ...`."""
    rows = {}
    for line in (await read(r.target, r.session, "/proc/cdx_wireguard")).splitlines():
        name, *words = line.split()
        words = [word for word in words if word != "gone"]
        rows[name] = {key: int(value) for key, value in zip(words[::2], words[1::2])}
    return rows


DEVICE_COUNTERS = {"rx": "rx_packets", "tx": "tx_packets", "rx_bytes": "rx_bytes", "tx_bytes": "tx_bytes"}


def wan_frames(r):
    """What each tunnel's device on this host counted received and sent:
    frames as `rx` and `tx`, and bytes."""
    def count(dev, name):
        with open(f"/sys/class/net/{dev}/statistics/{name}") as stream:
            return int(stream.read())
    return {f"wgt{i}": {key: count(f"wgt{i}", name) for key, name in DEVICE_COUNTERS.items()}
            for i in range(r.tunnels)}


async def device_gone(r, dev):
    """Whether the DUT has no device `dev`."""
    return bool((await r.target.fs_read(r.session, f"/sys/class/net/{dev}/ifindex"))["errno"])


async def released(r):
    """What is left of any WireGuard device once the adapter, and then cdx,
    have given back every one they hold (cdx_wg_netdev_event()). The adapter
    holds every running one, whether or not a flowtable lists it."""
    await r.wait(lambda s: s["wg_devs"] == 0)
    for _ in range(50):
        if not (left := await wg_counters(r)):
            return left
        await asyncio.sleep(0.2)
    return left


def transfer(text):
    """`wg show all transfer` by device: the peer's (received, sent) bytes."""
    return {words[0]: (int(words[2]), int(words[3])) for words in map(str.split, text.splitlines())
            if len(words) == 4 and words[0].startswith("wgt") and words[3].isdecimal()}


async def edge(r):
    dut_frames = {}
    for i in range(r.tunnels):
        dut_frames[f"wgt{i}"] = {
            key: int(await read(r.target, r.session, f"/sys/class/net/wgt{i}/statistics/{name}"))
            for key, name in DEVICE_COUNTERS.items()}
    return {"wg": await wg_counters(r), "wan": wan_frames(r), "tx": await software_tx(r),
            "dut_frames": dut_frames,
            "dut_transfer": transfer((await on_console("wg", "show", "all", "transfer"))["stdout"]),
            "wan_transfer": transfer(host("wg", "show", "all", "transfer").stdout),
            "state": await r.state()}


def received(report):
    """What the end that wrote `report` received: bits per second over its
    intervals from RAMP on, and bytes over the whole run. A bidirectional
    run's report carries one received sum per interval as well."""
    sums = [s for interval in report["intervals"]
            for s in (interval.get("sum"), interval.get("sum_bidir_reverse")) if s and not s["sender"]]
    settled = [s for s in sums if s["start"] >= RAMP - 0.01]
    seconds = sum(s["seconds"] for s in settled)
    return {"bits_per_second": sum(s["bytes"] for s in settled) * 8 / seconds if seconds else 0.0,
            "bytes": sum(s["bytes"] for s in sums)}


@pytest_asyncio.fixture
async def wg_rig(target_agent, aiohttp_session, lan, splat_window, request):
    """`request.param` tunnels between the DUT and this host, each offered to
    the offload. Teardown reverses only what came up, then proves the adapter
    and cdx gave every device back."""
    r = Rig()
    r.target, r.session, r.lan, r.tunnels = target_agent, aiohttp_session, lan, request.param
    await stop_boot_daemon()
    # Whatever a killed run left goes first, of any tunnel count: on the DUT
    # before the clean slate is read, since the adapter holds a leftover
    # device that is up.
    for i in range(TUNNELS):
        await command(r.target, r.session, "ip", "link", "del", f"wgt{i}", check=False)
    left = await released(r)
    assert not left, ("cdx kept WireGuard devices", left)
    initial = await release_latch(r)
    assert initial["entries"] == initial["bindings"] == initial["invalidated"] == 0, initial
    assert initial["wg_devs"] == 0, initial
    dut, wan, lan_undo = [], [], []
    try:
        dut_lan = json.loads((await command(r.target, r.session, "ip", "-j", "-4", "addr", "show", "dev",
                                            TARGET_LAN_IF))["stdout"])[0]["addr_info"][0]
        dut_lan = ipaddress.ip_interface(f"{dut_lan['local']}/{dut_lan['prefixlen']}")
        dut_wan = json.loads((await command(r.target, r.session, "ip", "-j", "-4", "addr", "show", "dev",
                                            TARGET_WAN_IF))["stdout"])[0]["addr_info"][0]["local"]
        link = json.loads((await lan_run(lan, f"ip -j link show dev {LAN_NIC}")).stdout)[0]
        # Each tunnel's own LAN VM address: the WAN host routes it back
        # through that tunnel and no other, and the LAN VM's own address
        # keeps the route other fixtures give it.
        r.sources = [str(dut_lan.network[20 + i]) for i in range(r.tunnels)]
        # The WAN host and the LAN VM outlive DUT boots. An orphaned server
        # would hold its port once the address it bound comes back.
        host("pkill", "-f", r"^iperf3 -s -1 -B 10\.97\.", check=False)
        for i in range(TUNNELS):
            host("ip", "link", "del", f"wgt{i}", check=False)
            await lan_run(lan, f"ip addr del {dut_lan.network[20 + i]}/32 dev {LAN_NIC} 2>/dev/null; true")
        await lan_run(lan, f"ip route del 10.97.0.0/16 dev {LAN_NIC} 2>/dev/null; true")
        # The seal writes the WAN host's MAC from the DUT's neighbour entry
        # and declines without a valid one: pinned for the run, as the rig
        # fixture pins it, and put back after.
        wan_if = next(i["ifname"] for i in json.loads(host("ip", "-j", "-4", "addr").stdout)
                      if any(a.get("local") == WAN_IP for a in i["addr_info"]))
        with open(f"/sys/class/net/{wan_if}/address") as stream:
            wan_mac = stream.read().strip()
        old = json.loads((await command(r.target, r.session, "ip", "-j", "neigh", "show", "to", WAN_IP,
                                        "dev", TARGET_WAN_IF))["stdout"])
        restore = ["ip", "neigh", "del", WAN_IP, "dev", TARGET_WAN_IF]
        if old and old[0].get("lladdr"):
            restore = ["ip", "neigh", "replace", WAN_IP, "lladdr", old[0]["lladdr"], "nud",
                       "permanent" if "PERMANENT" in old[0]["state"] else "stale", "dev", TARGET_WAN_IF]
        await command(r.target, r.session, "ip", "neigh", "replace", WAN_IP, "lladdr", wan_mac,
                      "nud", "permanent", "dev", TARGET_WAN_IF)
        dut.append(restore)
        dut_key, wan_key = (host("wg", "genkey").stdout.strip() for _ in range(2))
        dut_pub, wan_pub = (subprocess.run(["wg", "pubkey"], input=key, capture_output=True, text=True,
                                           check=True).stdout.strip() for key in (dut_key, wan_key))
        with tempfile.NamedTemporaryFile("w", suffix=".key") as keyfile:
            keyfile.write(wan_key + "\n")
            keyfile.flush()
            for i, source in enumerate(r.sources):
                dev = f"wgt{i}"
                await command(r.target, r.session, "ip", "link", "add", dev, "type", "wireguard")
                dut.append(["ip", "link", "del", dev])
                await command(r.target, r.session, "ip", "addr", "add", f"{inner(i, 1)}/24", "dev", dev)
                await command(r.target, r.session, "ip", "link", "set", dev, "up")
                # Pinned, so no admission waits on ARP.
                await command(r.target, r.session, "ip", "neigh", "replace", source, "lladdr",
                              link["address"], "nud", "permanent", "dev", TARGET_LAN_IF)
                dut.append(["ip", "neigh", "del", source, "dev", TARGET_LAN_IF])
                host("ip", "link", "add", dev, "type", "wireguard")
                wan.append(["ip", "link", "del", dev])
                host("wg", "set", dev, "listen-port", str(LISTEN + i), "private-key", keyfile.name,
                     "peer", dut_pub, "endpoint", f"{dut_wan}:{LISTEN + i}",
                     "allowed-ips", f"{inner(i, 1)}/32,{source}/32")
                host("ip", "addr", "add", f"{inner(i, 2)}/24", "dev", dev)
                host("ip", "link", "set", dev, "up")
                host("ip", "route", "replace", f"{source}/32", "dev", dev)
                result = await lan_run(lan, f"ip addr add {source}/32 dev {LAN_NIC}")
                assert result.rc == 0, result.stdout
                lan_undo.append(f"ip addr del {source}/32 dev {LAN_NIC}")
        assert (await r.target.fs_write(r.session, DUT_KEY, dut_key + "\n"))["errno"] == 0
        configure = " && ".join(
            f"wg set wgt{i} listen-port {LISTEN + i} private-key {DUT_KEY} peer {wan_pub} "
            f"endpoint {WAN_IP}:{LISTEN + i} allowed-ips {inner(i, 2)}/32" for i in range(r.tunnels))
        # The key goes whether or not every device took it.
        await on_console("sh", "-c", f"{configure}; rc=$?; rm -f {DUT_KEY}; exit $rc")
        route = f"10.97.0.0/16 via {dut_lan.ip} dev {LAN_NIC}"
        result = await lan_run(lan, f"ip route replace {route}")
        assert result.rc == 0, result.stdout
        lan_undo.append(f"ip route del {route}")
        devices = ", ".join([TARGET_LAN_IF, TARGET_WAN_IF, *(f"wgt{i}" for i in range(r.tunnels))])
        await r.nft(f'''table inet {TABLE} {{
 flowtable fast {{ hook ingress priority 0; devices = {{ {devices} }}; flags offload; }}
 chain forward {{ type filter hook forward priority 0; policy accept;
 ip saddr {r.sources[0]}-{r.sources[-1]} ip daddr 10.97.0.0/16 meta l4proto tcp flow add @fast
 }}
}}''')
        await r.wait(lambda s: s["bindings"] == 2 and s["wg_devs"] == r.tunnels)
        # The first packet of each tunnel starts its handshake.
        pings = " && ".join(f"ping -c 2 -W 2 -I {source} {inner(i, 2)} >/dev/null"
                            for i, source in enumerate(r.sources))
        for _ in range(15):
            if "rc=0" in (await lan_run(lan, f"{pings}; echo rc=$?", 30)).stdout:
                break
            await asyncio.sleep(1)
        else:
            pytest.fail(f"a tunnel did not pass the LAN VM's pings: {host('wg', 'show').stdout}")
        r.record("wireguard-fixture", {"tunnels": r.tunnels, "sources": r.sources, "initial": initial,
                                       "counters": await wg_counters(r)})
        yield r
    finally:
        failures = []

        async def undo(step, failed):
            # Every step is tried whatever the one before did: a DUT that
            # went away mid-run must not keep the hosts' state.
            try:
                result = step()
                if asyncio.iscoroutine(result):
                    result = await result
                if failed(result):
                    failures.append(result)
            except (Exception, pytest.fail.Exception) as error:
                failures.append(repr(error))

        async def dut_undo(argv):
            # A case may delete a tunnel's device itself
            # (test_device_removal_keeps_admission): one already gone is
            # already undone.
            if argv[:3] == ["ip", "link", "del"] and await device_gone(r, argv[3]):
                return {"rc": 0}
            return await command(r.target, r.session, *argv, check=False)

        await undo(r.delete_table, lambda result: False)
        for argv in reversed(dut):
            await undo(lambda: dut_undo(argv), lambda res: res["rc"])
        for argv in reversed(wan):
            await undo(lambda: host(*argv, check=False), lambda res: res.returncode)
        for cmd in reversed(lan_undo):
            await undo(lambda: lan_run(lan, cmd), lambda res: res.rc)
        # Nothing of any tunnel stays registered.
        await undo(lambda: released(r), lambda left: left)
        assert not failures, ("fixture restoration failed", failures)


class Starved(Exception):
    """A sample in which some tunnel's download moved too few frames for the
    counters to prove it offloaded while frames for it were lost on the way
    in, every other check having held.

    Four tunnels both ways overrun the DUT's receive path on the KASAN image
    (2026-11-28): WireGuard opens on the CPU, and in one such run, on a boot
    that had already run the full suite, the WAN port dropped a fifth of what
    it received (113,532 of 557,611 frames, at the port and on the way to the
    CPU, ahead of cdx). Lost ciphertext collapses a download's window while
    the uploads lose only acknowledgements, so a download moved a few
    megabytes in one sample and tens in the next. Such a sample proves
    nothing either way; another is drawn."""


async def _sample(r, direction, record, seconds=SECONDS):
    """One run of every tunnel at once, for `seconds`, into `record`, which
    keeps what it collected when it fails. Returns the rate over every tunnel
    and direction; raises Starved, once every other check has held, if a
    download that lost frames on the way in moved too little to judge."""
    streams = max(2, 4 // r.tunnels)
    flag = {"upload": [], "download": ["-R"], "bidir": ["--bidir"]}[direction]
    servers = []
    try:
        for i in range(r.tunnels):
            servers.append(await asyncio.create_subprocess_exec(
                "iperf3", "-s", "-1", "-B", inner(i, 2), "-p", str(PORT + i), "-J",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE))
        await asyncio.sleep(0.3)
        assert all(server.returncode is None for server in servers), "an endpoint iperf3 did not start"
        record["before"] = before = await edge(r)
        record["argv"] = argvs = [
            ["iperf3", "-c", inner(i, 2), "-B", source, "-p", str(PORT + i), "-P", str(streams),
             "-t", str(seconds), "-Z", "-J", *flag] for i, source in enumerate(r.sources)]
        script = f'''
import json, subprocess, tempfile
runs = []
for argv in {argvs!r}:
    out, err = tempfile.TemporaryFile("w+"), tempfile.TemporaryFile("w+")
    runs.append((subprocess.Popen(argv, stdout=out, stderr=err, text=True), out, err))
reports = []
for run, out, err in runs:
    rc = run.wait(timeout={seconds + 30})
    out.seek(0)
    err.seek(0)
    reports.append({{"rc": rc, "stdout": out.read(), "stderr": err.read()}})
print(json.dumps(reports))
'''
        result = await lan_run_python(r.lan, script, label="wireguard", timeout=seconds + 60)
        assert result.rc == 0, result.stdout
        record["clients"] = [{**client, "report": json.loads(client["stdout"]) if client["stdout"].strip()
                              else {}} for client in json.loads(result.stdout.strip().splitlines()[-1])]
        record["servers"] = []
        for server in servers:
            try:
                stdout, stderr = await asyncio.wait_for(server.communicate(), 15)
            except TimeoutError:
                # Its client never connected, or never finished.
                record["servers"].append({"rc": None, "stderr": "no report 15 s after the clients", "report": {}})
                continue
            record["servers"].append({"rc": server.returncode, "stderr": stderr.decode(),
                                      "report": json.loads(stdout) if stdout.strip() else {}})
        # The connections' last frames drain for a moment after their ends
        # exit; read both ends' counters once they have, or one end's reads
        # land before the other's (332 frames apart, once).
        await asyncio.sleep(QUIET)
        record["after"] = after = await edge(r)
    finally:
        for server in servers:
            if server.returncode is None:
                server.kill()
                await server.wait()
    for end in record["clients"] + record["servers"]:
        assert end["rc"] == 0 and end["report"] and "error" not in end["report"], end
    total = 0.0
    # Each stream, each way iperf3 opens them, and its control connection.
    allowance = PREADMISSION * (streams * (2 if direction == "bidir" else 1) + 1)
    record["tunnels"] = []
    record["starved"] = starved = []
    for i in range(r.tunnels):
        dev = f"wgt{i}"
        up, down = received(record["servers"][i]["report"]), received(record["clients"][i]["report"])
        delta = {key: after["wg"][dev][key] - before["wg"][dev][key]
                 for key in ("sealed", "slow", "tx_fail", "delivered", "forwarded", "opened", "to_stack",
                             "dropped")}
        wan = {name: after["wan"][dev][name] - before["wan"][dev][name] for name in DEVICE_COUNTERS}
        record["tunnels"].append({"device": dev, "upload": up, "download": down, "counters": delta,
                                  "wan_frames": wan})
        dut = {name: after["dut_frames"][dev][name] - before["dut_frames"][dev][name]
               for name in DEVICE_COUNTERS}
        peers = {end: [after[end][dev][k] - before[end][dev][k] for k in (0, 1)]
                 for end in ("dut_transfer", "wan_transfer")}
        # What the WAN host sent that the DUT's WireGuard never got: dropped
        # under load ahead of cdx -- its queues share one bounded congestion
        # group, and four tunnels each way overrun it in a full suite (31% of
        # one tunnel's) -- which the transfer's rate pays for, not escaped.
        dropped_in = wan["tx"] - dut["rx"]
        record["tunnels"][-1].update(device_counters=dut, peer_bytes=peers, dropped_in=dropped_in)
        for way, flow, wanted in (("upload", up, direction != "download"),
                                  ("download", down, direction != "upload")):
            # More frames than the allowance below lets escape cdx, so a
            # direction left in software, behind the other's acknowledgements,
            # could not hide in it. Fewer, and the counters prove nothing: a
            # download that lost frames on the way in was overrun (Starved);
            # anything else that moved so little failed.
            if not wanted or flow["bytes"] > allowance * INNER_MTU:
                continue
            assert way == "download" and dropped_in > 0, (f"{dev} hardly moved", way, flow, allowance,
                                                          dropped_in)
            starved.append({"device": dev, "direction": way, "flow": flow, "allowance": allowance,
                            "dropped_in": dropped_in})
        # Out, every frame the WAN host's end received was sealed and counted
        # on the device; in, every frame the DUT's WireGuard got came through
        # cdx's steer, which forwarded it, and the device counted each one.
        for what, frames, carried in (
                ("out were not sealed by cdx", wan["rx"], delta["sealed"]),
                ("out missed the device's TX", wan["rx"], dut["tx"]),
                ("in reached WireGuard around cdx", dut["rx"], delta["delivered"]),
                ("in were opened but not forwarded", delta["delivered"], delta["forwarded"]),
                ("in missed the device's RX", delta["delivered"], dut["rx"])):
            assert frames - carried <= allowance, (f"{dev}'s frames {what}", allowance, wan, dut, delta)
        # The standard tools count an offloaded frame as WireGuard's own
        # paths do (A436): one packet and the message's bytes, on the device
        # and for the peer, whichever CPU sealed or opened it. Each end's sent
        # then matches the other's received, but for what never arrived and
        # for handshakes.
        for way, sender, receiver, sent, got in (
                ("out", dut, wan, peers["dut_transfer"][1], peers["wan_transfer"][0]),
                ("in", wan, dut, peers["wan_transfer"][1], peers["dut_transfer"][0])):
            lost = sender["tx"] - receiver["rx"]
            assert lost >= -allowance, (f"{dev}'s frames {way}: more received than sent", sender, receiver)
            for what, a, b in (("peers", sent, got), ("devices", sender["tx_bytes"], receiver["rx_bytes"])):
                assert abs(a - b) <= abs(lost) * MESSAGE + HANDSHAKES, \
                    (f"{dev}'s bytes {way}: the {what} disagree", a, b, lost)
        assert delta["slow"] <= SOFTWARE_TX and delta["to_stack"] <= SOFTWARE_TX, (dev, delta)
        assert delta["tx_fail"] == delta["dropped"] == 0, (dev, delta)
        total += up["bits_per_second"] + down["bits_per_second"]
    # What the kernel transmits is those same first frames, and the tunnels'
    # handshakes.
    record["software_tx"] = tx = {dev: after["tx"][dev] - before["tx"][dev] for dev in before["tx"]}
    assert all(0 <= count <= SOFTWARE_TX + allowance * r.tunnels for count in tx.values()), \
        ("the DUT's kernel transmitted the tunnels' traffic", tx, allowance)
    for state in (before["state"], after["state"]):
        assert state["invalidated"] == state["fatal"] == state["quarantine"] == 0, state
        assert state["wg_devs"] == r.tunnels, state
    assert after["state"]["errors"] == before["state"]["errors"], "the adapter counted an error"
    if starved:
        raise Starved(starved)
    return total


@pytest.mark.parametrize("direction", ["upload", "download", "bidir"])
@pytest.mark.parametrize("wg_rig", [1, 2, 4], ids=["1T", "2T", "4T"], indirect=True)
async def test_rate(wg_rig, direction):
    r = wg_rig
    samples, starved = [], []
    for attempt in range(SAMPLES):
        record = {}
        try:
            samples.append(await _sample(r, direction, record))
        except Starved as error:
            starved.append(error.args[0])
            continue
        finally:
            r.record(f"wireguard-{r.tunnels}T-{direction}-{attempt}", record)
        if samples[-1] >= FLOOR:
            break
    r.record(f"wireguard-{r.tunnels}T-{direction}",
             {"floor": FLOOR, "samples": samples, "starved": starved})
    assert samples, ("every sample left a download too few frames to judge", starved)
    assert max(samples) >= FLOOR, (samples, FLOOR, starved)


# Process context on the DUT while four tunnels' downloads saturate its CPUs
# (A506): a task that sleeps PROBE_TICK at a time, at cdx's control queue's
# priority (nice -20, cdx_ctl_wq) and at the default, and how late each of its
# wake-ups came. It runs from before the transfer, which lasts PROBE_SECONDS,
# until what cdx forwards has stood still for PROBE_QUIET, reading that count
# every half second it gets: the transfer is the span from the count's first
# rise it saw to its last, and the wake-ups that span covers are judged. A task
# kept off the CPU throughout sees the count once before and once after, and
# its one wake-up in between comes as late as the transfer is long. A late
# wake-up is CPU time the task did not get, so the most any came late bounds
# what the control plane's work waits under such load.
PROBE_SECONDS, PROBE_TICK, PROBE_QUIET, PROBE_LIMIT = 30, 0.01, 3, 150
# Four tunnels' downloads forward ~10^5 frames a second on the KASAN image.
PROBE_FRAMES = 1_000_000
PROBE_LATE = {-20: 0.05, 0: 0.25}
PROBE_SCRIPT = "/tmp/ask_wg_probe.py"
PROBE = f'''
import json, os, sys, time
nice, out = int(sys.argv[1]), sys.argv[2]
os.setpriority(os.PRIO_PROCESS, 0, nice)


def forwarded():
    total = 0
    with open("/proc/cdx_wireguard") as stream:
        for line in stream:
            words = line.split()
            if "forwarded" in words:
                total += int(words[words.index("forwarded") + 1])
    return total


start = read_at = time.monotonic()
last, ticks, rises = forwarded(), [], []
while time.monotonic() - start < {PROBE_LIMIT}:
    woke = time.monotonic()
    time.sleep({PROBE_TICK})
    now = time.monotonic()
    ticks.append((woke, now - woke - {PROBE_TICK}))
    if now - read_at >= 0.5:
        count, read_at = forwarded(), now
        if count > last:
            rises.append((now, count))
            last = count
        elif rises and now - rises[-1][0] > {PROBE_QUIET}:
            break
if len(rises) < 2:
    json.dump({{"nice": nice, "error": "no transfer seen", "rises": rises}}, open(out, "w"))
    sys.exit(0)
(begin, first), (end, final) = rises[0], rises[-1]
late = sorted(l for woke, l in ticks if woke <= end and woke + {PROBE_TICK} + l >= begin)
json.dump({{"nice": nice, "seconds": end - begin, "frames": final - first, "ticks": len(late),
           "max": late[-1], "p99": late[len(late) * 99 // 100], "p50": late[len(late) // 2],
           "idle_max": max(l for woke, l in ticks if woke > end), "reads": len(rises)}}, open(out, "w"))
'''


@pytest.mark.parametrize("wg_rig", [4], ids=["4T"], indirect=True)
async def test_process_context_under_download(wg_rig):
    r = wg_rig
    assert (await r.target.fs_write(r.session, PROBE_SCRIPT, PROBE))["errno"] == 0
    starved = []
    for attempt in range(SAMPLES):
        record, outputs = {}, {nice: f"/tmp/ask_wg_probe{nice}.json" for nice in PROBE_LATE}
        with Console.target(log_path=str(artifact_dir() / "wireguard-console.log")) as con:
            await asyncio.to_thread(con.login, "root", None)
            cleanup = CleanupStack()
            try:
                for nice, out in outputs.items():
                    await console_command(con, "rm", "-f", out)
                    await dut_process(cleanup, con, ["python3", PROBE_SCRIPT, str(nice), out],
                                      base=f"/tmp/ask_wg_probe{nice}", lifetime=PROBE_LIMIT + 30)
                try:
                    await _sample(r, "download", record, seconds=PROBE_SECONDS)
                except Starved as error:
                    starved.append(error.args[0])
                    continue
                finally:
                    r.record(f"wireguard-probe-{attempt}", record)
                # Each probe ends once the count has stood still for
                # PROBE_QUIET.
                probes = {}
                for nice, out in outputs.items():
                    for _ in range(30):
                        if not (await r.target.fs_read(r.session, out))["errno"]:
                            break
                        await asyncio.sleep(1)
                    probes[nice] = json.loads(await read(r.target, r.session, out))
            finally:
                await cleanup.teardown("wireguard probes")
        r.record("wireguard-probe", {"probes": probes, "late": PROBE_LATE, "starved": starved})
        for nice, probe in probes.items():
            assert "error" not in probe, probe
            assert probe["max"] <= PROBE_LATE[nice], (f"a nice {nice} task waited for the CPU", probe)
            assert probe["frames"] >= PROBE_FRAMES, ("the probe did not see the transfer through", probe)
        return
    pytest.fail(f"every sample left a download too few frames to judge: {starved}")


# Well under what the kernel's own WireGuard carries on the debug kernel
# (30-45 Mbit/s measured on 6.12 KASAN), so the tree sets the rate, not the
# CPU, and a transfer at the cap proves the tree shaped the tunnel's frames.
TREE_MBIT = 10


async def _transfer(r, direction):
    """One tunnel's TCP transfer from the LAN VM: what its receiving end got,
    in bits per second, from RAMP on. Upload's receiver is the server on this
    host; download's (-R) is the client on the LAN VM."""
    flag = {"upload": [], "download": ["-R"]}[direction]
    server = await asyncio.create_subprocess_exec(
        "iperf3", "-s", "-1", "-B", inner(0, 2), "-p", str(PORT), "-J",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        await asyncio.sleep(0.3)
        argv = ["iperf3", "-c", inner(0, 2), "-B", r.sources[0], "-p", str(PORT), "-P", "2",
                "-t", str(SECONDS), "-Z", "-J", *flag]
        script = f'''
import subprocess
run = subprocess.run({argv!r}, capture_output=True, text=True, timeout={SECONDS + 30})
print(run.stdout)
'''
        result = await lan_run_python(r.lan, script, label="wireguard-tree", timeout=SECONDS + 60)
        assert result.rc == 0, result.stdout
        client = json.loads(result.stdout[result.stdout.index("{"):result.stdout.rindex("}") + 1])
        assert "error" not in client, client["error"]
        stdout, _ = await asyncio.wait_for(server.communicate(), 15)
        report = client if direction == "download" else json.loads(stdout)
        return received(report)["bits_per_second"]
    finally:
        if server.returncode is None:
            server.kill()
            await server.wait()


@pytest.mark.parametrize("direction", ["upload", "download"])
@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_tree_takes_the_port(wg_rig, direction):
    """A port an HTB tree takes keeps the tunnel's traffic, at the tree's
    rate (A457).

    The fast path puts frames on the port's forwarding queues, and once the
    tree switches the port to CEETM, QMan stops serving their channel: frames
    sent there would wait for the tree to go. So the fast path yields the
    port, from the next frame, and the stack sends the tunnel's frames through
    the tree, onto its default leaf. Upload leaves by the WAN port, sealed;
    download by the LAN port, opened. A transfer at the cap proves both that
    the frames leave and that the tree shapes them; once the tree is gone the
    port is the fast path's again."""
    r = wg_rig
    dev = TARGET_WAN_IF if direction == "upload" else TARGET_LAN_IF
    cap = TREE_MBIT * 1e6
    rate = f"{TREE_MBIT}mbit"
    console = Console.target(log_path=str(artifact_dir() / "wireguard-tree-uart.log"))
    await asyncio.to_thread(console.login, "root", None)
    printk = " ".join((await read(r.target, r.session, "/proc/sys/kernel/printk")).split()[:4])
    # A printk landing inside a console command breaks its framing.
    await command(r.target, r.session, "sysctl", "-w", "kernel.printk=1 4 1 7")
    tree = False
    try:
        async def tc(*argv):
            return await console_command(console, "tc", *argv, timeout=30)

        await tc("qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "offload", "default", "10")
        tree = True
        await tc("class", "add", "dev", dev, "parent", "1:", "classid", "1:1", "htb", "rate", rate, "ceil", rate)
        await tc("class", "add", "dev", dev, "parent", "1:1", "classid", "1:10",
                 "htb", "rate", rate, "ceil", rate, "prio", "1")
        before = (await wg_counters(r))["wgt0"]
        shaped = await _transfer(r, direction)
        during = (await wg_counters(r))["wgt0"]
        await tc("qdisc", "del", "dev", dev, "root")
        tree = False
        free = await _transfer(r, direction)
        after = (await wg_counters(r))["wgt0"]
        r.record(f"wireguard-tree-{direction}", {"shaped": shaped, "free": free, "cap": cap,
                                                 "before": before, "during": during, "after": after})
        assert 0.6 * cap <= shaped <= 1.1 * cap, (shaped, cap)
        # The fast path's own count of what it sent on the port stood still
        # under the tree but for the frames in flight as it went up, and
        # moved again once it was gone.
        counter = "sealed" if direction == "upload" else "forwarded"
        assert during[counter] - before[counter] <= PREADMISSION, (counter, before, during)
        assert after[counter] - during[counter] > PREADMISSION, (counter, during, after)
        assert free > 2 * cap, (free, cap)
    finally:
        if tree:
            await console_command(console, "tc", "qdisc", "del", "dev", dev, "root", check=False, timeout=30)
        await command(r.target, r.session, "sysctl", "-w", f"kernel.printk={printk}")
        console.close()


# The removal case's TCP connection through a tunnel: the WAN host's end
# listens here, and the LAN VM's sends a kilobyte every 20 ms for at most this
# long, or until the file appears on the LAN VM.
SINK_PORT = PORT + TUNNELS
TRICKLE_SECONDS = 45
TRICKLE_STOP = "/tmp/ask_wg_removal_stop"
# Datagrams the rig's own flow exchanges to prove itself in hardware.
PROOF = 256
# Seconds the rig's own generation is watched for after the tunnel's flows
# have gone: a retirement of the deletion's own transition would reach it
# through the retirement worker well within this, were anything to retire it.
SETTLE = 3


async def table_handle(r):
    """The handle nftables gave the case's table: a table deleted and made
    again gets another."""
    listing = json.loads((await command(r.target, r.session, "nft", "-j", "list", "tables"))["stdout"])
    return next(item["table"]["handle"] for item in listing["nftables"]
                if item.get("table", {}).get("family") == "inet" and item["table"]["name"] == TABLE)


def naming(state, dev):
    """The adapter's directions in or out by `dev`."""
    return [f for f in state["flows"] if dev in (f["in"], f["out"])]


async def generation_settled(r, cookies):
    """The adapter's state once the rig's generation `cookies` has gone, or
    has stood for SETTLE seconds."""
    deadline = time.monotonic() + SETTLE
    while True:
        state = await r.state()
        if not r.held_entries(state) & cookies or time.monotonic() >= deadline:
            return state
        await asyncio.sleep(0.1)


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_device_removal_keeps_admission(rig, wg_rig):
    """Deleting a device a flow leaves by stops nothing globally (A416).

    A WireGuard device is an egress the adapter never binds, as an open VAP
    is, and deleting one is what reconfiguring it does. Its close takes every
    direction through it out of the hardware before it returns, and its
    unregistration, in the same RTNL hold, finds none left: no latch, the
    bindings and the table stay, and an unrelated flow -- the rig's own UDP
    one, LAN to WAN -- is in hardware again on its next offer, entries
    counting every datagram while the CPU sends none of them. Were the
    unregistration to latch the global invalidation, nothing would be
    admitted until the table was replaced."""
    r, w = rig, wg_rig
    dev = "wgt0"
    await r.nft(f"add rule inet {TABLE} forward ip saddr {r.lan_ip} ip daddr {WAN_IP} "
                f"udp sport {SPORT} udp dport {DPORT} flow add @fast")
    admitted = await r.admit(64, promiscuous=False, settled=lambda s: len(r.held_entries(s)) == 2)
    cookies = r.held_entries(admitted)
    connections = []

    async def sink(reader, writer):
        connections.append(writer)
        try:
            while await reader.read(65536):
                pass
        except OSError:
            pass

    server = await asyncio.start_server(sink, inner(0, 2), SINK_PORT)
    script = f'''
import json, os, socket, struct, time
stop = {TRICKLE_STOP!r}
if os.path.exists(stop):
    os.unlink(stop)
s = socket.create_connection(({inner(0, 2)!r}, {SINK_PORT}), timeout=5,
                             source_address=({w.sources[0]!r}, 0))
s.settimeout(1)
sent, error = 0, None
end = time.monotonic() + {TRICKLE_SECONDS}
while time.monotonic() < end and not os.path.exists(stop):
    try:
        s.sendall(b"ASK-wireguard-removal".ljust(1024, b"."))
        sent += 1024
    except OSError as e:
        # Once the tunnel is gone the connection stalls and sends time out.
        error = error or repr(e)
    time.sleep(0.02)
# Reset rather than close: nothing of it is retransmitted while the rig's
# flow proves itself.
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
s.close()
print(json.dumps({{"sent": sent, "error": error}}))
'''
    trickle = asyncio.create_task(lan_run_python(w.lan, script, label="wireguard-removal",
                                                 timeout=TRICKLE_SECONDS + 30))
    record = {"cookies": sorted(cookies)}
    try:
        record["before"] = before = await r.wait(
            lambda s: any(f["out"] == dev for f in s["flows"]), timeout=15)
        record["handle"] = handle = await table_handle(r)
        assert r.held_entries(before) == cookies, (cookies, before["flows"])
        await command(r.target, r.session, "ip", "link", "del", dev)
        record["after"] = after = await r.wait(lambda s: not naming(s, dev), timeout=5)
    finally:
        try:
            await lan_run(w.lan, f"touch {TRICKLE_STOP}")
            result = await trickle
            record["trickle"] = result.stdout
            await lan_run(w.lan, f"rm -f {TRICKLE_STOP}")
        finally:
            server.close()
            for writer in connections:
                writer.transport.abort()
            await server.wait_closed()
            r.record("wireguard-removal", record)
    assert result.rc == 0, result.stdout
    # Nothing global: no latch, no binding lost or rearmed, no error.
    assert after["invalidated"] == after["fatal"] == 0, after
    assert after["bindings"] == before["bindings"] == 2, (before, after)
    assert after["rearms"] == before["rearms"] and after["errors"] == before["errors"], (before, after)
    assert after["wg_devs"] == before["wg_devs"] - 1, (before, after)
    # The device's own flows went, as a link change.
    assert after["link_invalidations"] > before["link_invalidations"], (before, after)
    # The rig's flow never crossed the device, and its generation stays. The
    # device's routes die with it: fib_sync_down_dev() raises
    # FIB_EVENT_NH_DEL for each dead nexthop, each its route's only one,
    # which moves no lookup that did not leave by the device (ft_nh_synced(),
    # A505); the routes are flushed with their prefixes, the tunnel's /24 and
    # the device's own addresses, none holding the flow's; and Netfilter's
    # cleanup takes only flows arriving by the device. Nothing retires the
    # generation, through the retirement worker or otherwise, in the time
    # watched, and the proof below runs on it. What the flow may not lose is
    # its way back either: an offer is admitted into the same table, with no
    # rearm, and the entries carry it in hardware -- each counts every
    # datagram, the CPU sends next to none, conntrack says so.
    record["settled"] = left = await generation_settled(r, cookies)
    record["kept"] = sorted(r.held_entries(left) & cookies)
    assert record["kept"] == sorted(cookies), (cookies, left["flows"])
    assert left["invalidated"] == 0 and left["bindings"] == 2, left
    readmitted = await r.admit(16, promiscuous=False, settled=lambda s: len(r.held_entries(s)) == 2)
    cookies = r.held_entries(readmitted)
    record["readmitted"] = sorted(cookies)
    counted = {f["cookie"]: int(f["packets"]) for f in readmitted["flows"] if f["cookie"] in cookies}
    sent = {d: await kernel_tx_packets(r.target, r.session, d) for d in (TARGET_LAN_IF, TARGET_WAN_IF)}
    await r.exchange(PROOF, promiscuous=False)
    final = await r.state()
    sent_after = {d: await kernel_tx_packets(r.target, r.session, d) for d in sent}
    record["final"] = final
    r.record("wireguard-removal", record)
    assert final["rearms"] == before["rearms"] and final["errors"] == before["errors"], (before, final)
    assert {f["cookie"]: int(f["packets"]) - counted[f["cookie"]] for f in final["flows"]
            if f["cookie"] in cookies} == {c: PROOF for c in cookies}, (counted, final["flows"])
    for d in sent:
        assert 0 <= sent_after[d] - sent[d] <= 64, (d, sent, sent_after)
    listing = await ct_listing(r)
    assert "[HW_OFFLOAD]" in listing, listing
    assert final["invalidated"] == 0 and final["bindings"] == 2, final
    # The table is the one the case made, never replaced.
    assert await table_handle(r) == handle
