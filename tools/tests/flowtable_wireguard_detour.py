"""No offline-port entry leaves by a WireGuard device: UDP into a tunnel, and a
decrypted IPsec direction into one, stay in software, and every buffer goes
back to its pool.

A WireGuard device's default MTU (1420) is below what a standard LAN port
delivers, so an IPv4 UDP direction into it used to take the detour
(cdx_detour.c), its entry on the offline port enqueueing to the device's seal
queue (cdx_wg.c); a decrypted direction's entry lives on the IPsec offline
port. An offline-port entry that enqueues to a CPU egress with a storage
profile set (rspid) makes the microcode copy the frame into a fresh buffer and
never release the one it came in, so the pool it came from lost one buffer per
frame: the Ethernet pool for a detoured frame, SEC's output pool for a
decrypted one. A gateway stopped receiving on every port once its Ethernet pool
ran dry. Without the storage profile the frame would sit in its source pool in
the seal queues, which that pool's budget does not bound, so neither direction
is carried.

Whether the UDP direction took the detour depended on an unrelated IPsec policy
being configured (ft_mtu_refused() is skipped then), so that case runs both
ways.

The standard receive pool's loss -- the pool every frame here lands in -- is
read at idle as the driver's own count of what it seeded less what BMan holds,
both from `ethtool -S` (bp0 count, bp0 free): the driver never learns of a
buffer the hardware keeps.

The same unrelated policy must not keep the tunnel itself off cdx either,
while one covering the tunnel's own outer packets must: in software,
WireGuard's socket checks a peer's packet against inbound policy and its send
routes each of its own through the output lookup, and cdx's steer and seal
skip both (A517). Each half runs beside DUMMY_POLICY, then under a block
policy for its own direction of the outer pair, then with it gone again: a
sealed upload under an outbound one, whose retransmits keep reaching the
seal; a steered download under an inbound one. The steer is held only for
inbound policy, so its half runs beside the inbound and forwarding halves of
the same unrelated site as well (DUMMY_IN_POLICY, DUMMY_FWD_POLICY), as a
real IPsec site has them: a steer held for any inbound policy at all fails
it. An inbound block also drops the upload's ACKs, so the upload stalls and
a seal that ignored the policy would go unnoticed.

A VRF anywhere in init_net holds the steer too, enslaving nothing: Linux
matches inbound policy against a VRF master for an address a route leaked
into it holds, and runs an enslaved port's packets past the master's hooks,
neither of which the steer follows. The steered download runs, a VRF is made
and removed, and the steer has to be held and come back.
"""
import asyncio
import json
import re
import secrets
import socket
import threading
import time

import pytest
import pytest_asyncio

from _flowtable_rig import TABLE, WAN_IP, command, read
from _flowtable_vrf import (MULTICAST_LISTS, VRF, VRF_TABLE, l3mdev_mrules_present, l3mdev_rules,
                            l3mdev_rules_forget, mroute_policy_rules, vrf_add, vrf_gone, vrf_lines)
from _topology import LAN_NIC, TARGET_LAN_IF, TARGET_WAN_IF, lan_run, lan_run_python
from ask_orch.lifecycle import CleanupStack
from flowtable_wireguard import LISTEN, host, inner, wg_counters, wg_rig  # noqa: F401  (wg_rig is a fixture)
from flowtable_wireguard_hooks import (ALLOWANCE, BACK_WITHIN, DOWNLOAD, GRACE, HOLD_WITHIN, MIN_FRAMES, RATE,
                                       RESUME_WITHIN, SECONDS, UPLOAD, WINDOW, Sink, Source, delta,
                                       down_sample, sample, until)

POOLS = "/sys/devices/platform/soc/1890000.bman/pool_count"
# The WAN host's end of tunnel 0 receives here; the LAN VM sends from SPORT.
UDP_PORT, SPORT = 49170, 40170
FRAMES = 1000
# What idle wobbles by: the driver refills its pool eight buffers at a time
# per CPU, and a frame or two may be in flight when it is read.
SLACK = 16
# A never-matching outbound policy: its presence alone used to decide whether
# the direction took the detour.
DUMMY_POLICY = ["src", "203.0.113.1/32", "dst", "203.0.113.2/32", "dir", "out"]
DUMMY_TMPL = ["tmpl", "src", "203.0.113.1", "dst", "203.0.113.2", "proto", "esp", "mode", "tunnel"]
# The same site's inbound and forwarding halves: they select nothing of the
# test's either.
DUMMY_IN_POLICY = ["src", "203.0.113.2/32", "dst", "203.0.113.1/32", "dir", "in"]
DUMMY_FWD_POLICY = ["src", "203.0.113.2/32", "dst", "203.0.113.1/32", "dir", "fwd"]
DUMMY_UNRELATED_TMPL = ["tmpl", "src", "203.0.113.2", "dst", "203.0.113.1", "proto", "esp", "mode", "tunnel"]


class WanEnd:
    """A UDP socket on the WAN host's tunnel address: answers "hello", counts
    the rest by size."""

    def __init__(self, address, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((address, port))
        self.sock.settimeout(0.2)
        self.sizes = {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            if data.startswith(b"hello"):
                self.sock.sendto(b"hello-back", peer)
            else:
                self.sizes[len(data)] = self.sizes.get(len(data), 0) + 1

    def count(self, size):
        return self.sizes.get(size, 0)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)
        self.sock.close()


# What `ethtool -S` reports of each receive pool the DPAA ports share.
POOL_ROWS = ("bpid", "size", "count", "free", "dry episodes", "buffers reseeded", "spilled")


async def ethernet_pools(r):
    """Each receive pool the DPAA ports share, smallest buffers first -- the
    standard pool, then the jumbo one -- as `ethtool -S` reports it (bp0,
    bp1): its BMan pool ID and buffer size, the driver's count of it on
    every CPU and what BMan holds, its dry episodes and the buffers they put
    back, and the frames FMan took into a larger pool for want of one of its
    buffers. A pool the ports do not have reads size 0 and is left out."""
    out = (await command(r.target, r.session, "ethtool", "-S", TARGET_LAN_IF))["stdout"]
    pools = []
    for n in range(2):
        row = {}
        for name in POOL_ROWS:
            found = re.search(rf"^\s*bp{n} {re.escape(name)}:\s*(\d+)", out, re.M)
            assert found, (f"no bp{n} {name} in ethtool -S", out)
            row[name] = int(found.group(1))
        if row["size"]:
            pools.append(row)
    assert pools, ("ethtool -S names no receive pool", out)
    return pools


async def ethernet_pool(r, pool="standard"):
    """(the pool's id, what the hardware has lost from it) of the receive
    pool `pool` names, "standard" or "jumbo": the driver's count of it less
    what BMan holds, at idle."""
    assert pool in ("standard", "jumbo"), pool
    await asyncio.sleep(1)
    row = (await ethernet_pools(r))[0 if pool == "standard" else -1]
    return row["bpid"], row["count"] - row["free"]


async def sealed(r):
    return (await wg_counters(r))["wgt0"]["sealed"]


async def lan_send(r, count, size, hello=False, gap=0.0):
    """From the LAN VM's tunnel source: `hello` probes answered by the WAN
    end, or `count` datagrams of `size` bytes, `gap` seconds apart. Returns
    what the script printed."""
    script = f"""
import json, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(({r.sources[0]!r}, {SPORT}))
s.settimeout(1.0)
dst = ({inner(0, 2)!r}, {UDP_PORT})
sent, replies, errors = 0, 0, []
if {hello!r}:
    for i in range(5):
        s.sendto(b"hello %d" % i, dst)
        try:
            s.recvfrom(64)
            replies += 1
        except socket.timeout:
            pass
else:
    payload = b"d" * {size}
    for i in range({count}):
        try:
            s.sendto(payload, dst)
            sent += 1
        except OSError as error:
            errors.append(error.errno)
        if {gap!r}:
            time.sleep({gap!r})
        elif i % 50 == 49:
            time.sleep(0.005)
print(json.dumps({{"sent": sent, "replies": replies, "errors": errors}}))
"""
    result = await lan_run_python(r.lan, script, label="wireguard_detour", timeout=120)
    assert result.rc == 0, result.stdout
    return json.loads(result.stdout.strip().splitlines()[-1])


@pytest.fixture
def wan_end():
    end = WanEnd(inner(0, 2), UDP_PORT)
    yield end
    end.close()


def udp_rows(state):
    """The flowtable's UDP rows leaving by the tunnel."""
    return [f for f in state["flows"] if f.get("out") == "wgt0" and f.get("proto") == "17"]


async def offered(r):
    """Offer the UDP direction into wgt0 (answered probes, so conntrack
    confirms it both ways) and give the adapter the offers it would have
    taken to install it -- Linux offers a flow again about once a second."""
    await command(r.target, r.session, "nft", "add", "rule", "inet", TABLE, "forward", "ip", "saddr",
                  r.sources[0], "ip", "daddr", "10.97.0.0/16", "meta", "l4proto", "udp", "flow", "add", "@fast")
    for _ in range(3):
        probe = await lan_send(r, 0, 0, hello=True)
        assert probe["replies"], ("the tunnel answered no probe", probe)
        await asyncio.sleep(1)


@pytest_asyncio.fixture(params=[False, True], ids=["no-policy", "policy"])
async def policy(request, wg_rig):
    """With and without an IPsec policy that matches nothing of the test's."""
    r = wg_rig
    if not request.param:
        yield False
        return
    await command(r.target, r.session, "ip", "xfrm", "policy", "add", *DUMMY_POLICY, *DUMMY_TMPL)
    try:
        yield True
    finally:
        await policy_gone(r, DUMMY_POLICY)


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_udp_into_the_tunnel_stays_in_software(wg_rig, policy, wan_end):
    """UDP into the tunnel is never installed, whether or not an IPsec policy
    is configured: every datagram is delivered by Linux's own path, none is
    sealed by cdx, and the standard receive pool keeps every buffer."""
    r = wg_rig
    await offered(r)
    bpid, lost = await ethernet_pool(r, "standard")
    seals = await sealed(r)
    # Paced for Linux's own path on a debug kernel.
    sent = await lan_send(r, FRAMES, 200, gap=0.001)
    assert sent["sent"] == FRAMES and not sent["errors"], sent
    deadline = time.monotonic() + 20
    while wan_end.count(200) < FRAMES and time.monotonic() < deadline:
        await asyncio.sleep(0.2)
    assert wan_end.count(200) == FRAMES, ("datagrams lost on the way", wan_end.sizes)
    rows = udp_rows(await r.state())
    assert not rows, ("the UDP direction into the tunnel was installed", rows)
    assert await sealed(r) == seals, "cdx sealed a datagram of a direction it should not carry"
    _, after = await ethernet_pool(r, "standard")
    assert after - lost < SLACK, (f"pool {bpid} lost {after - lost} buffers for {FRAMES} frames", lost, after)


# An ESP tunnel between the LAN VM and the DUT's LAN address, carrying the LAN
# VM's inner address to and from the WireGuard tunnel's subnet. Only the DUT's
# SAs are offloaded; the LAN VM's run in software.
ESP_INNER, ESP_PORT, WAN_PORT = "198.18.97.2", 49171, 40171
SPI_OUT, SPI_IN = "0x0a971171", "0x0a979171"
REQ_OUT, REQ_IN = "49171", "49172"
CIPHER, AUTH = "0x" + "a5" * 16, "0x" + "5a" * 32


def crypto(reqid):
    return ["mode", "tunnel", "reqid", reqid, "enc", "cbc(aes)", CIPHER,
            "auth-trunc", "hmac(sha256)", AUTH, "128"]


async def sec_pool(r):
    """(id, count) of SEC's output pool at idle, as cdx names it."""
    await asyncio.sleep(1)
    bpid = int((await read(r.target, r.session, "/sys/module/cdx/parameters/ipsec_bpid")).strip())
    assert bpid >= 0, "cdx has no SEC output pool"
    return bpid, int((await read(r.target, r.session, f"{POOLS}/{bpid}")).strip())


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_decrypted_udp_into_the_tunnel_stays_in_software(wg_rig):
    """A decrypted IPsec direction leaving by the WireGuard device, whose entry
    would live on the IPsec offline port, is never installed: every datagram is
    delivered by Linux's own path, none is sealed by cdx, and SEC's output pool
    keeps every buffer."""
    r = wg_rig
    lan, dut_ip = r.lan, None
    out = (await command(r.target, r.session, "ip", "-j", "-4", "addr", "show", "dev", TARGET_LAN_IF))["stdout"]
    dut_ip = json.loads(out)[0]["addr_info"][0]["local"]
    link = await lan_run(lan, f"ip -o -4 addr show dev {LAN_NIC}")
    lan_ip = next(word.split("/")[0] for word in link.stdout.split()
                  if word.count(".") == 3 and "/" in word and not word.startswith(r.sources[0]))
    wg_net = "10.97.0.0/24"
    out_state = ["src", dut_ip, "dst", lan_ip, "proto", "esp", "spi", SPI_OUT]
    in_state = ["src", lan_ip, "dst", dut_ip, "proto", "esp", "spi", SPI_IN]
    out_tmpl = ["tmpl", "src", dut_ip, "dst", lan_ip, "proto", "esp", "mode", "tunnel", "reqid", REQ_OUT,
                "level", "required"]
    in_tmpl = ["tmpl", "src", lan_ip, "dst", dut_ip, "proto", "esp", "mode", "tunnel", "reqid", REQ_IN,
               "level", "required"]
    to_lan = ["src", wg_net, "dst", f"{ESP_INNER}/32"]
    from_lan = ["src", f"{ESP_INNER}/32", "dst", wg_net]

    def shell(argv):
        return " ".join(f"'{word}'" if "(" in word else word for word in argv)

    try:
        # The LAN VM's half, in software.
        for cmd in (f"ip xfrm state flush; ip xfrm policy flush; ip address add {ESP_INNER}/32 dev lo 2>/dev/null; true",
                    "ip xfrm state add " + shell([*out_state, *crypto(REQ_OUT), "replay-window", "32"]),
                    "ip xfrm state add " + shell([*in_state, *crypto(REQ_IN), "replay-window", "32"]),
                    "ip xfrm policy add " + shell([*to_lan, "dir", "in", *out_tmpl]),
                    "ip xfrm policy add " + shell([*from_lan, "dir", "out", *in_tmpl])):
            result = await lan_run(lan, cmd, 25)
            assert result.rc == 0, (cmd, result.stdout)
        # The DUT's half, offloaded; and a forward policy, without which a
        # decrypted packet that is forwarded is rejected.
        for argv in (["ip", "xfrm", "state", "add", *out_state, *crypto(REQ_OUT), "offload", "packet",
                      "dev", TARGET_LAN_IF, "dir", "out"],
                     ["ip", "xfrm", "state", "add", *in_state, *crypto(REQ_IN), "offload", "packet",
                      "dev", TARGET_LAN_IF, "dir", "in"],
                     ["ip", "xfrm", "policy", "add", *to_lan, "dir", "out", *out_tmpl, "offload", "packet",
                      "dev", TARGET_LAN_IF],
                     ["ip", "xfrm", "policy", "add", *from_lan, "dir", "in", *in_tmpl, "offload", "packet",
                      "dev", TARGET_LAN_IF],
                     ["ip", "xfrm", "policy", "add", *from_lan, "dir", "fwd", *in_tmpl],
                     ["ip", "route", "replace", f"{ESP_INNER}/32", "via", lan_ip, "dev", TARGET_LAN_IF],
                     # Only an original-direction packet creates a flow, and
                     # every decrypted one carries a sec_path: the WAN host's
                     # side originates it, so the decrypted direction is its
                     # reverse.
                     ["nft", "add", "rule", "inet", TABLE, "forward", "ip", "saddr", wg_net, "ip", "daddr",
                      ESP_INNER, "meta", "l4proto", "udp", "flow", "add", "@fast"],
                     ["conntrack", "-F"]):
            await command(r.target, r.session, *argv)
        # The WAN host's end routes the inner address back through its tunnel.
        peer = host("wg", "show", "wgt0", "peers").stdout.split()[0]
        allowed = host("wg", "show", "wgt0", "allowed-ips").stdout.split()[1:]
        host("wg", "set", "wgt0", "peer", peer, "allowed-ips", ",".join([*allowed, f"{ESP_INNER}/32"]))
        host("ip", "route", "replace", f"{ESP_INNER}/32", "dev", "wgt0")
        # Found and read at idle, before any of the test's traffic.
        bpid, before = await sec_pool(r)

        # The LAN VM answers the WAN host's probes, then sends the load back
        # from the same socket, once the probes have made the flow and the
        # baselines are read.
        task = asyncio.create_task(lan_run_python(lan, f"""
import json, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(({ESP_INNER!r}, {ESP_PORT}))
s.settimeout(30)
seen, peer = 0, None
while seen < 5:
    data, peer = s.recvfrom(64)
    s.sendto(b"hello-back", peer)
    seen += 1
time.sleep(10)
# Paced for Linux's own path on a debug kernel.
for i in range({FRAMES}):
    s.sendto(b"d" * 200, peer)
    time.sleep(0.001)
print(json.dumps({{"sent": {FRAMES}}}))
""", label="esp_inner_peer", timeout=90))
        await asyncio.sleep(2)
        wan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        wan.bind((inner(0, 2), WAN_PORT))
        wan.settimeout(1)
        replies = 0
        for i in range(5):
            wan.sendto(b"hello %d" % i, (ESP_INNER, ESP_PORT))
            try:
                wan.recv(64)
                replies += 1
            except OSError:
                pass
        assert replies, "the LAN VM's end answered no probe through both tunnels"

        def decrypted(state):
            return [f for f in state["flows"] if f.get("out") == "wgt0" and f.get("in_sa") not in (None, "0")]
        # The offers an installed direction would have taken, inside the
        # LAN VM's pause before the load.
        await asyncio.sleep(3)
        seals = await sealed(r)
        received, deadline = 0, time.monotonic() + 60
        while received < FRAMES and time.monotonic() < deadline:
            try:
                if len(wan.recv(2048)) == 200:
                    received += 1
            except OSError:
                if task.done():
                    break
        wan.close()
        result = await task
        assert result.rc == 0, result.stdout
        assert received == FRAMES, ("decrypted datagrams lost on the way", received)
        rows = decrypted(await r.state())
        assert not rows, ("the decrypted direction into the tunnel was installed", rows)
        assert await sealed(r) == seals, "cdx sealed a datagram of a direction it should not carry"
        await asyncio.sleep(1)
        after = int((await read(r.target, r.session, f"{POOLS}/{bpid}")).strip())
        assert before - after < SLACK, (f"SEC's pool {bpid} lost {before - after} buffers for {FRAMES} frames",
                                        before, after)
    finally:
        await command(r.target, r.session, "ip", "xfrm", "policy", "flush", check=False)
        await command(r.target, r.session, "ip", "xfrm", "state", "flush", check=False)
        await command(r.target, r.session, "ip", "route", "del", f"{ESP_INNER}/32", check=False)
        await lan_run(lan, f"ip xfrm state flush; ip xfrm policy flush; "
                           f"ip address del {ESP_INNER}/32 dev lo 2>/dev/null; true", 25)
        host("ip", "route", "del", f"{ESP_INNER}/32", check=False)


# ---- xfrm policy and the tunnel's own outer packets ----

# The sink's and the download source's ports on the WAN host's tunnel address.
POLICY_UP_PORT, POLICY_DOWN_PORT = 49176, 49175
# What the log says, once, as a steer is held for a policy (cdx_wg_steer_hooks()).
HELD_FOR_POLICY = "held: an xfrm policy covering the tunnel's outer addresses"


async def dut_wan_address(r):
    out = (await command(r.target, r.session, "ip", "-j", "-4", "addr", "show", "dev", TARGET_WAN_IF))["stdout"]
    return json.loads(out)[0]["addr_info"][0]["local"]


def covering(src, dst, direction):
    """A policy selecting the tunnel's outer packets from `src` to `dst` by
    their own pair and ports, in `direction`: "out" for the router's own,
    which WireGuard's send routes through the output lookup, "in" for the
    peer's, which its socket checks. The protocol goes by number: iproute2
    resolves a selector's protocol name through /etc/protocols, which the
    test image does not have."""
    return ["src", f"{src}/32", "dst", f"{dst}/32", "proto", str(socket.IPPROTO_UDP),
            "sport", str(LISTEN), "dport", str(LISTEN), "dir", direction]


async def policy_gone(r, selector):
    """The policy `selector` names deleted, whether or not it was there, and
    proven gone: a get for it fails."""
    await command(r.target, r.session, "ip", "xfrm", "policy", "del", *selector, check=False)
    left = await command(r.target, r.session, "ip", "xfrm", "policy", "get", *selector, check=False)
    assert left["rc"] != 0, ("an xfrm policy outlived its deletion", selector, left)


@pytest.mark.parametrize("policy", [True], ids=["policy"], indirect=True)
@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_xfrm_policy_holds_the_seal_it_covers(wg_rig, policy):
    """With DUMMY_POLICY configured, which covers nothing of the tunnel's,
    cdx seals the LAN VM's upload. A block policy for the router's own outer
    packets holds the seal -- the upload's retransmits keep reaching the
    seal, and every one goes to the device's own transmit, whose route lookup
    applies it -- and once it goes the upload is sealed again, on the same
    boot. TCP retransmits only on its RTO backoff (about 0.2, 0.6, 1.4, 3.0
    and 6.2 s in), so whether any reached the seal is counted from the moment
    the policy goes in; what was sealed or received, from GRACE on."""
    r = wg_rig
    selector = covering(await dut_wan_address(r), WAN_IP, "out")
    record = {"dummy": DUMMY_POLICY, "covering": selector}
    cleanup = CleanupStack()
    try:
        # One a killed run left goes first, and this one whatever happens.
        await policy_gone(r, selector)
        cleanup.push(lambda: policy_gone(r, selector))
        sink = Sink()
        server = await asyncio.start_server(sink.serve, inner(0, 2), POLICY_UP_PORT)

        async def close_server():
            record["sink"] = {"bytes": sink.bytes, "connections": sink.connections}
            server.close()
            server.close_clients()
            await server.wait_closed()
        cleanup.push(close_server)
        stop = f"/tmp/ask_wg_policy_upload.{secrets.token_hex(6)}.stop"
        upload = asyncio.create_task(lan_run_python(r.lan, UPLOAD.format(
            source=r.sources[0], peer=inner(0, 2), port=POLICY_UP_PORT, rate=RATE,
            seconds=SECONDS + 30, stop=stop), label="wireguard_policy_upload", timeout=SECONDS + 45))

        async def stop_upload():
            try:
                await lan_run(r.lan, f"touch {stop}", 5)
            finally:
                result = await upload
                record["upload"] = {"rc": result.rc, "stdout": result.stdout}
            return result
        cleanup.push(stop_upload)

        # Beside the unrelated policy: sealed.
        initial = await sample(r, sink)

        async def sealing():
            now = await sample(r, sink)
            assert not upload.done(), ("the upload ended before cdx sealed it", upload.result().stdout)
            return now["sealed"] - initial["sealed"] >= MIN_FRAMES, now
        record["installed"] = await until(sealing, 20, "cdx never sealed the upload beside the policy")
        first = await sample(r, sink)
        await asyncio.sleep(WINDOW)
        record["offloaded"] = offloaded = delta(first, await sample(r, sink))
        assert offloaded["sealed"] >= MIN_FRAMES and offloaded["received"] >= MIN_FRAMES, (
            "an unrelated policy kept the upload off the seal", record)

        # The covering policy: the upload's retransmits keep reaching the
        # seal, and none is sealed.
        await command(r.target, r.session, "ip", "xfrm", "policy", "add", *selector, "action", "block")
        added = await sample(r, sink)
        await asyncio.sleep(GRACE)
        second = await sample(r, sink)
        await asyncio.sleep(WINDOW)
        end = await sample(r, sink)
        record["blocked"] = held = delta(second, end)
        record["offered"] = offered = delta(added, end)

        # It goes: sealed again.
        await policy_gone(r, selector)
        third = await sample(r, sink)

        async def resumed():
            now = await sample(r, sink)
            return now["sealed"] - third["sealed"] >= MIN_FRAMES, now
        record["resumed"] = await until(resumed, RESUME_WITHIN, "the upload was not sealed again")
    finally:
        try:
            await cleanup.teardown("wireguard xfrm policy, seal")
        finally:
            r.record("wireguard-xfrm-policy-seal", record)
    assert offered["slow"] > 0, ("no retransmit reached the seal, so the hold proves nothing", record)
    assert held["sealed"] <= ALLOWANCE and held["received"] <= ALLOWANCE, (
        "cdx sealed the upload past a covering policy", record)


@pytest.mark.parametrize("policy", [True], ids=["policy"], indirect=True)
@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_xfrm_policy_holds_the_steer_it_covers(wg_rig, policy):
    """With DUMMY_POLICY, DUMMY_IN_POLICY and DUMMY_FWD_POLICY configured --
    an unrelated site's outbound, inbound and forwarding policies -- cdx
    steers the peer's download. A block policy for the peer's outer packets
    holds the steer -- out, its tuple held with one line in the log, nothing
    delivered to WireGuard -- and once it goes the steer comes back and
    carries the download again, on the same boot."""
    r = wg_rig
    dut_wan = await dut_wan_address(r)
    selector = covering(WAN_IP, dut_wan, "in")
    record = {"dummy": [DUMMY_POLICY, DUMMY_IN_POLICY, DUMMY_FWD_POLICY], "covering": selector}
    cleanup = CleanupStack()
    held_line = re.compile(rf"WireGuard rx steer {re.escape(WAN_IP)}:{LISTEN} -> "
                           rf"{re.escape(dut_wan)}:{LISTEN} {re.escape(HELD_FOR_POLICY)}")

    async def held_lines():
        return len(held_line.findall((await command(r.target, r.session, "dmesg"))["stdout"]))

    try:
        # One a killed run left goes first, and this one whatever happens.
        await policy_gone(r, selector)
        cleanup.push(lambda: policy_gone(r, selector))
        # The unrelated site's inbound and forwarding halves, beside its
        # outbound one, the same way.
        for unrelated in (DUMMY_IN_POLICY, DUMMY_FWD_POLICY):
            await policy_gone(r, unrelated)
            cleanup.push(lambda unrelated=unrelated: policy_gone(r, unrelated))
            await command(r.target, r.session, "ip", "xfrm", "policy", "add", *unrelated,
                          *DUMMY_UNRELATED_TMPL)
        source = Source()
        server = await asyncio.start_server(source.serve, inner(0, 2), POLICY_DOWN_PORT)

        async def close_server():
            record["source"] = {"bytes": source.bytes, "connections": source.connections}
            source.stopped.set()
            server.close()
            server.close_clients()
            await server.wait_closed()
        cleanup.push(close_server)
        stop = f"/tmp/ask_wg_policy_download.{secrets.token_hex(6)}.stop"
        download = asyncio.create_task(lan_run_python(r.lan, DOWNLOAD.format(
            source=r.sources[0], peer=inner(0, 2), port=POLICY_DOWN_PORT, seconds=SECONDS + 30,
            stop=stop), label="wireguard_policy_download", timeout=SECONDS + 45))

        async def stop_download():
            try:
                await lan_run(r.lan, f"touch {stop}", 5)
            finally:
                result = await download
                record["download"] = {"rc": result.rc, "stdout": result.stdout}
            return result
        cleanup.push(stop_download)

        # Beside the unrelated policy: the steer goes in and carries the
        # download.
        initial = await down_sample(r)

        async def steering():
            now = await down_sample(r)
            assert not download.done(), ("the download ended before it was steered",
                                         download.result().stdout)
            return now["steers"] == 1 and now["delivered"] - initial["delivered"] >= MIN_FRAMES, now
        record["installed"] = await until(steering, 20, "cdx never steered the download beside the policy")
        first = await down_sample(r)
        await asyncio.sleep(WINDOW)
        record["offloaded"] = offloaded = delta(first, await down_sample(r))
        assert offloaded["delivered"] >= MIN_FRAMES and offloaded["dut_rx"] >= MIN_FRAMES, (
            "an unrelated policy kept the download off the steer", record)
        assert offloaded["steers"] == 0 and offloaded["held"] == 0, ("the steer moved", record)

        # The covering policy: the steer is held, said once, and nothing
        # reaches WireGuard past it.
        said = await held_lines()
        await command(r.target, r.session, "ip", "xfrm", "policy", "add", *selector, "action", "block")

        async def holding():
            now = await down_sample(r)
            return now["steers"] == 0 and now["held"] == 1, now
        record["held_state"] = await until(holding, HOLD_WITHIN, "the steer stood past a covering policy")
        second = await down_sample(r)
        await asyncio.sleep(WINDOW)
        record["blocked"] = held = delta(second, await down_sample(r))
        record["held_lines"] = lines = await held_lines() - said

        # It goes: the steer comes back and carries the download again.
        await policy_gone(r, selector)

        async def back():
            now = await down_sample(r)
            return now["steers"] == 1 and now["held"] == 0, now
        record["back"] = third = await until(back, BACK_WITHIN,
                                             "the steer did not come back once the policy went")

        async def resumed():
            now = await down_sample(r)
            return now["delivered"] - third["delivered"] >= MIN_FRAMES, now
        record["resumed"] = await until(resumed, RESUME_WITHIN, "the steered download did not resume")
    finally:
        try:
            await cleanup.teardown("wireguard xfrm policy, steer")
        finally:
            r.record("wireguard-xfrm-policy-steer", record)
    assert held["delivered"] <= ALLOWANCE and held["dut_rx"] <= ALLOWANCE, (
        "the peer's frames reached WireGuard past a covering policy", record)
    assert lines == 1, (f"the log said the steer was held for the policy {lines} times", record)


# ---- a VRF and the tunnel's steer ----

# The download source's port on the WAN host's tunnel address, and what the
# log says, once, as the steer is held for a VRF (cdx_wg_steer_hooks()).
VRF_DOWN_PORT = 49177
HELD_FOR_VRF = "held: a VRF exists in init_net"


@pytest.mark.parametrize("wg_rig", [1], ids=["1T"], indirect=True)
async def test_vrf_holds_the_steer(wg_rig):
    """A VRF made in init_net while cdx steers the peer's download --
    nothing enslaved to it, no route leaked into it -- holds the steer: out,
    its tuple held with one line in the log naming the VRF as the reason,
    the log saying once that the fast path stays in software, and nothing
    delivered to WireGuard by cdx while Linux's own receive carries the
    download. With the VRF gone the log says so once, the routed multicast
    learner counts none of the l3mdev rules the VRF left as a policy rule,
    and the steer comes back and carries the download again, on the same
    boot. The VRF goes whatever the outcome, and so do the rules it left."""
    r = wg_rig
    dut_wan = await dut_wan_address(r)
    record = {"vrf": VRF, "table": VRF_TABLE}
    cleanup = CleanupStack()
    held_line = re.compile(rf"WireGuard rx steer {re.escape(WAN_IP)}:{LISTEN} -> "
                           rf"{re.escape(dut_wan)}:{LISTEN} {re.escape(HELD_FOR_VRF)}")

    async def lines():
        log = (await command(r.target, r.session, "dmesg"))["stdout"]
        added, removed = await vrf_lines(r)
        return {"held": len(held_line.findall(log)), "added": added, "removed": removed}

    try:
        # One a killed run left goes first, and this one whatever happens,
        # and the l3mdev rules it leaves after it.
        await vrf_gone(r)
        record["rules_before"] = rules = await l3mdev_rules(r)
        record["policy_before"] = policy = await mroute_policy_rules(r)
        cleanup.push(lambda: l3mdev_rules_forget(r, rules))
        cleanup.push(lambda: vrf_gone(r))
        source = Source()
        server = await asyncio.start_server(source.serve, inner(0, 2), VRF_DOWN_PORT)

        async def close_server():
            record["source"] = {"bytes": source.bytes, "connections": source.connections}
            source.stopped.set()
            server.close()
            server.close_clients()
            await server.wait_closed()
        cleanup.push(close_server)
        stop = f"/tmp/ask_wg_vrf_download.{secrets.token_hex(6)}.stop"
        download = asyncio.create_task(lan_run_python(r.lan, DOWNLOAD.format(
            source=r.sources[0], peer=inner(0, 2), port=VRF_DOWN_PORT, seconds=SECONDS + 30,
            stop=stop), label="wireguard_vrf_download", timeout=SECONDS + 45))

        async def stop_download():
            try:
                await lan_run(r.lan, f"touch {stop}", 5)
            finally:
                result = await download
                record["download"] = {"rc": result.rc, "stdout": result.stdout}
            return result
        cleanup.push(stop_download)

        # No VRF: the steer goes in and carries the download.
        initial = await down_sample(r)

        async def steering():
            now = await down_sample(r)
            assert not download.done(), ("the download ended before it was steered",
                                         download.result().stdout)
            return now["steers"] == 1 and now["delivered"] - initial["delivered"] >= MIN_FRAMES, now
        record["installed"] = await until(steering, 20, "cdx never steered the download")
        first = await down_sample(r)
        await asyncio.sleep(WINDOW)
        record["offloaded"] = offloaded = delta(first, await down_sample(r))
        assert offloaded["delivered"] >= MIN_FRAMES and offloaded["dut_rx"] >= MIN_FRAMES, (
            "the download was not steered before the VRF", record)
        assert offloaded["steers"] == 0 and offloaded["held"] == 0, ("the steer moved", record)

        # The VRF: the steer is held, said once with the VRF as the reason,
        # the fast path said once to stay in software, and cdx delivers
        # nothing past it.
        record["lines_before"] = said = await lines()
        await vrf_add(r)
        record["mrules_put_back"] = await l3mdev_mrules_present(r)

        async def holding():
            now = await down_sample(r)
            return now["steers"] == 0 and now["held"] == 1, now
        record["held_state"] = await until(holding, HOLD_WITHIN, "the steer stood past a VRF")
        second = await down_sample(r)
        await asyncio.sleep(WINDOW)
        record["blocked"] = held = delta(second, await down_sample(r))
        record["lines_held"] = lines_held = await lines()

        # It goes: said once, the l3mdev rules it left no policy to the
        # routed multicast learner, and the steer comes back and carries
        # the download again.
        await vrf_gone(r)
        record["lines_gone"] = lines_gone = await lines()
        record["rules_left"] = rules_left = await l3mdev_rules(r)
        record["policy_left"] = policy_left = await mroute_policy_rules(r)

        async def back():
            now = await down_sample(r)
            return now["steers"] == 1 and now["held"] == 0, now
        record["back"] = third = await until(back, BACK_WITHIN,
                                             "the steer did not come back once the VRF went")

        async def resumed():
            now = await down_sample(r)
            return now["delivered"] - third["delivered"] >= MIN_FRAMES, now
        record["resumed"] = await until(resumed, RESUME_WITHIN, "the steered download did not resume")
    finally:
        try:
            await cleanup.teardown("wireguard VRF, steer")
        finally:
            r.record("wireguard-vrf-steer", record)
    assert held["delivered"] <= ALLOWANCE, ("cdx delivered the peer's frames past a VRF", record)
    # The VRF holds the fast path, not the traffic: Linux's own receive
    # carries the download meanwhile.
    assert held["dut_rx"] >= MIN_FRAMES, ("the download stopped while the VRF held the steer",
                                          record)
    assert lines_held == {"held": said["held"] + 1, "added": said["added"] + 1,
                          "removed": said["removed"]}, (
        "the log did not say once that a VRF holds the steer", record)
    assert lines_gone == {"held": said["held"] + 1, "added": said["added"] + 1,
                          "removed": said["removed"] + 1}, (
        "the log did not say once that the last VRF went", record)
    assert set(MULTICAST_LISTS) <= set(rules_left), ("the l3mdev mrules went with the VRF", record)
    assert policy_left == policy, (
        "the routed multicast learner counts a VRF's l3mdev rules as policy", record)
