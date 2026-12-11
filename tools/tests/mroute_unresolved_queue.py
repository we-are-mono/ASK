"""A multicast data packet waiting on an unresolved MFC entry stays a packet
when the entry resolves or expires, whatever its version nibble says
(CVE-2026-143289; upstream 787268686c64, carried as 6.18's 001 and 6.12's
005).

ipmr and ip6mr park the RTM_GETROUTE queries ipmr_get_route() and
ip6mr_get_route() answer later on the unresolved entry's queue, beside the
data packets that wait there for a route, and told the two apart by the IP
version: a query's synthetic header carries 0. ip_rcv_core() and
ip6_rcv_core() check the version once, before PRE_ROUTING, so a rule there
could zero it -- an unprivileged user's own user and network namespace can
hold one. The entry's drain then took the data packet for a query: it wrote a
netlink header and error into the payload, or the route's attributes after
it, and unicast the packet to the netlink port id that the packet's stale
IPCB/IP6CB bytes in skb->cb spell. The fix keeps queries on a list of their
own.

Upstream df07998dfd40 ("netfilter: nftables: restrict linklayer and network
header writes"; 6.18 stable fe189691a793, not in 6.12.121) has nftables skip
a network-header write that would change the IPv4 version and header length
or the IPv6 version, and pass the packet on unchanged. On a kernel with it
the nftables vector is closed, and only SRv6 End.DX6, where it is built,
still hands ip6_mr_input() a packet of another version.

Each case builds the trigger in a scratch namespace: a process holding the
mroute socket, VIFs on two tap devices, and an nftables PRE_ROUTING rule per
group zeroing the version. First a probe shows whether the rewrite reaches
ipmr at all: one packet of a second group, which an MFC entry already
forwards to the second tap, leaves there with version 0 where the write is
applied, and with its own version where the kernel refused it; anything else
(no copy, another version) fails the case. Then one packet of the group
under test is written into the first tap with no MFC entry, so it queues on
an unresolved one, which then expires, or an MFC entry that forwards the
group to the second tap resolves.

Where the rewrite reaches ipmr, the oracle is what the old drain did with the
packet, which is deterministic. An IPv4 packet carrying four NOP option bytes
leaves IPCB's compiled optlen, 4, where NETLINK_CB keeps its portid; an IPv6
packet without extension headers leaves IP6CB's nhoff, 6, above a zero lastopt
there, port id 6 << 16. A netlink socket bound to that port id in the
namespace must receive nothing, and a resolved packet must leave by the
second tap with version 0. The payload is long enough that the old drain
wrote nothing past the packet's data, so it misdelivers without corrupting
memory: its writes would land inside the skb's own buffer, which KASAN does
not watch.

Where the kernel refuses the write, the case asserts the refusal instead and
records the verdict nft-vector-closed: the rule matched both packets, both
keep their version, the packet still queues and drains as a packet, and
nothing is misdelivered. Should a later kernel allow the write again, the
probe sees version 0 and the full check runs. The splat window fails a case
on any kernel report either way.
"""
from __future__ import annotations

import json
import uuid

import pytest

from ask_orch.artifacts import record
from ask_orch.commands import command, console_python
from ask_orch.uart import Console

NETNS = "ask-mroute-unres"
REFUSED = ("the kernel refuses nftables writes to the IP version "
           "(nft_nh_write_ok_ip4/ip6, df07998dfd40), so no rewritten packet reaches the MFC queue")

# TEST-NET and documentation addresses: nothing in the namespace routes them
# anywhere but the two taps.
CASES = {
    4: {"group": "239.143.28.9", "probe": "239.143.28.10", "source": "198.51.100.2",
        "inbound": "198.51.100.1/24", "outbound": "198.51.101.1/24", "portid": 4},
    6: {"group": "ff1e::143:289", "probe": "ff1e::143:28a", "source": "2001:db8:143::2",
        "inbound": "2001:db8:143::1/64", "outbound": "2001:db8:144::1/64", "portid": 6 << 16},
}

# Runs on the DUT, inside the scratch namespace, and prints one JSON line.
SCRIPT = r'''
import fcntl, json, os, select, socket, struct, subprocess, time

cfg = json.loads(__CONFIG__)
family, source = cfg["family"], cfg["source"]
with open("/var/run/netns/" + cfg["netns"], "rb") as handle:
    os.setns(handle.fileno(), os.CLONE_NEWNET)


def run(*argv, stdin=None):
    done = subprocess.run(argv, input=stdin, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{' '.join(argv)}: {done.stderr.strip()}")
    return done.stdout


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


TUNSETIFF, IFF_TAP, IFF_NO_PI = 0x400454ca, 0x0002, 0x1000
# The MRT_ and MRT6_ socket options, and VIFF_USE_IFINDEX.
INIT, ADD_VIF, ADD_MFC, USE_IFINDEX = 200, 202, 204, 0x8

held = []


def tap(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    held.append(fd)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TAP | IFF_NO_PI))
    return fd


if family == 4:
    address = socket.inet_aton
    raw_source = address(source)
    # /proc/net/ip_mr_cache prints each address as its in-memory u32.
    row_key = [f"{struct.unpack('=I', a)[0]:08X}" for a in (address(cfg["group"]), raw_source)]
    cache = "/proc/self/net/ip_mr_cache"
else:
    address = lambda text: socket.inet_pton(socket.AF_INET6, text)
    raw_source = address(source)
    row_key = [":".join(a[i:i + 2].hex() for i in range(0, 16, 2))
               for a in (address(cfg["group"]), raw_source)]
    cache = "/proc/self/net/ip6_mr_cache"


def entries():
    """The tested (S,G)'s rows of the namespace's MFC: parent -1 while
    unresolved."""
    with open(cache) as rows:
        return [row.split()[2] for row in rows.read().splitlines()[1:]
                if row.split()[:2] == row_key]


def counted():
    ruleset = json.loads(run("nft", "-j", "list", "table", cfg["table"], "mroute_unres"))
    return {item["counter"]["name"]: item["counter"]["packets"]
            for item in ruleset["nftables"] if "counter" in item}


def frame(group, token):
    """One UDP packet of `group` from the source, carrying `token`."""
    raw_group = address(group)
    payload = token.encode().ljust(64, b".")
    udp = struct.pack("!HHHH", 47289, 47289, 8 + len(payload), 0) + payload
    if family == 4:
        header = struct.pack("!BBHHHBBH4s4s", 0x46, 0, 24 + len(udp), 0x1432, 0, 64,
                             socket.IPPROTO_UDP, 0, raw_source, raw_group) + b"\x01" * 4
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        mac = bytes([0x01, 0x00, 0x5e, raw_group[1] & 0x7f, raw_group[2], raw_group[3]])
        ethertype = b"\x08\x00"
    else:
        header = struct.pack("!IHBB16s16s", 6 << 28, len(udp), socket.IPPROTO_UDP, 64,
                             raw_source, raw_group)
        mac = b"\x33\x33" + raw_group[12:]
        ethertype = b"\x86\xdd"
    return mac + bytes.fromhex("020000143289") + ethertype + header + udp


def resolve(group):
    """An MFC entry for (source, group): parent VIF 0, forwarded to VIF 1."""
    if family == 4:
        # struct mfcctl
        mroute.setsockopt(socket.IPPROTO_IP, ADD_MFC, struct.pack(
            "=4s4sH32sxxIIIi", raw_source, address(group), 0, bytes([0, 1]) + bytes(30),
            0, 0, 0, 0))
    else:
        # struct mf6cctl
        def sockaddr(raw):
            return struct.pack("=HHI16sI", socket.AF_INET6, 0, 0, raw, 0)
        mroute.setsockopt(socket.IPPROTO_IPV6, ADD_MFC, sockaddr(raw_source)
                          + sockaddr(address(group)) + struct.pack("=Hxx8I", 0, 1 << 1, *[0] * 7))


def copies(token):
    """The version nibble of each copy of the packet carrying `token` the
    second tap sent."""
    seen = []
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if select.select([outbound], [], [], 0.2)[0]:
            sent = os.read(outbound, 65536)
            if token.encode() in sent:
                seen.append(sent[14] >> 4)
    return seen


result = {}
try:
    run("ip", "link", "set", "lo", "up")
    inbound, outbound = tap("mrq0"), tap("mrq1")
    for name in ("mrq0", "mrq1"):
        prefix = cfg["inbound" if name == "mrq0" else "outbound"]
        run("ip", "addr", "add", prefix, "dev", name, *(["nodad"] if family == 6 else []))
        run("ip", "link", "set", name, "up")
    if family == 6:
        # Packets for a group reach ip6_mc_input() and leave a MIF only by
        # the ff00::/8 route addrconf gives each device once it is up.
        deadline = time.monotonic() + 10
        while not {"mrq0", "mrq1"} <= {r.get("dev") for r in json.loads(
                run("ip", "-6", "-j", "route", "show", "table", "local", "ff00::/8") or "[]")}:
            if time.monotonic() > deadline:
                raise SystemExit("the taps never got their multicast routes")
            time.sleep(0.1)
    run("nft", "-f", "-", stdin=f"""
table {cfg['table']} mroute_unres {{
    counter probe {{}}
    counter test {{}}
    chain pre {{
        type filter hook prerouting priority 0; policy accept;
        {cfg['table']} daddr {cfg['probe']} counter name "probe" @nh,0,4 set 0
        {cfg['table']} daddr {cfg['group']} counter name "test" @nh,0,4 set 0
    }}
}}
""")

    if family == 4:
        mroute = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP)
        held.append(mroute)
        mroute.setsockopt(socket.IPPROTO_IP, INIT, struct.pack("i", 1))
        for vif, name in enumerate(("mrq0", "mrq1")):
            # struct vifctl
            mroute.setsockopt(socket.IPPROTO_IP, ADD_VIF, struct.pack(
                "=HBBIi4s", vif, USE_IFINDEX, 1, 0, socket.if_nametoindex(name), bytes(4)))
    else:
        mroute = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        held.append(mroute)
        mroute.setsockopt(socket.IPPROTO_IPV6, INIT, struct.pack("i", 1))
        for mif, name in enumerate(("mrq0", "mrq1")):
            # struct mif6ctl
            mroute.setsockopt(socket.IPPROTO_IPV6, ADD_VIF, struct.pack(
                "=HBBHxxI", mif, 0, 1, socket.if_nametoindex(name), 0))

    # Where the old drain unicast the packet.
    netlink = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    held.append(netlink)
    netlink.bind((cfg["portid"], 0))

    # The probe: a group already resolved, so its copy shows the version the
    # rule left the packet with.
    resolve(cfg["probe"])
    os.write(inbound, frame(cfg["probe"], cfg["probe_token"]))
    result["probe"] = copies(cfg["probe_token"])

    os.write(inbound, frame(cfg["group"], cfg["token"]))
    deadline = time.monotonic() + 2
    while "-1" not in entries() and time.monotonic() < deadline:
        time.sleep(0.05)
    result["queued"] = entries()
    result["counted"] = counted()

    if cfg["drain"] == "resolve":
        resolve(cfg["group"])
    else:
        # An unresolved entry lives ten seconds; the expiry timer drains it.
        deadline = time.monotonic() + 20
        while "-1" in entries() and time.monotonic() < deadline:
            time.sleep(0.2)
    result["entries"] = entries()

    result["misdelivered"] = []
    while select.select([netlink], [], [], 1.0)[0]:
        result["misdelivered"].append(netlink.recv(65536)[:64].hex())
    result["forwarded"] = copies(cfg["token"])
finally:
    for item in reversed(held):
        if isinstance(item, int):
            os.close(item)
        else:
            item.close()
print(json.dumps(result))
'''


@pytest.mark.parametrize("drain", ["resolve", "expire"])
@pytest.mark.parametrize("family", [4, 6])
async def test_unresolved_packet_stays_a_packet(aiohttp_session, target_agent, splat_window,
                                                family, drain):
    """A data packet zeroed to version 0 in PRE_ROUTING and queued on an
    unresolved entry is never answered as a route query: no netlink socket
    receives it when the entry drains, and resolving the entry forwards it.
    Where the kernel refuses the rewrite, that refusal is what is proven."""
    config = {**CASES[family], "family": family, "drain": drain, "netns": NETNS,
              "table": "ip" if family == 4 else "ip6",
              "token": uuid.uuid4().hex, "probe_token": uuid.uuid4().hex}
    # A namespace a killed run left goes first: deleting it frees what it held.
    await command(target_agent, aiohttp_session, "ip", "netns", "del", NETNS, check=False)
    await command(target_agent, aiohttp_session, "ip", "netns", "add", NETNS)
    try:
        output = await console_python(Console.target(),
                                      SCRIPT.replace("__CONFIG__", repr(json.dumps(config))),
                                      timeout=60)
    finally:
        await command(target_agent, aiohttp_session, "ip", "netns", "del", NETNS, check=False)
    namespaces = await command(target_agent, aiohttp_session, "ip", "netns", "list")
    assert NETNS not in namespaces["stdout"].split(), namespaces
    # The agent appends the script's stderr to its stdout.
    result = json.loads(next(line for line in reversed(output["stdout"].splitlines())
                             if line.startswith("{")))

    # Exactly one copy of the probe left the second tap, with version 0 (the
    # write applied) or its own (the write refused); nothing else is either.
    assert result["probe"] in ([0], [family]), (
        f"the probe of an already resolved group did not leave the second tap once, "
        f"rewritten or unchanged: {result}")
    refused = result["probe"] == [family]
    version = family if refused else 0
    verdict = ({"verdict": "nft-vector-closed", "reason": REFUSED} if refused
               else {"verdict": "queue-checked"})
    record(f"mroute-unresolved-v{family}-{drain}", {**verdict, "config": config, "result": result})

    # The rule matched both packets (a write it refused still counts), and the
    # packet under test waited on an unresolved entry.
    assert result["counted"] == {"probe": 1, "test": 1}, result
    assert result["queued"] == ["-1"], result
    # The drain ran: the entry expired, or resolved to parent VIF 0.
    assert result["entries"] == ([] if drain == "expire" else ["0"]), result
    assert result["misdelivered"] == [], (
        f"the drain unicast the data packet to netlink port {config['portid']} as a route "
        f"query reply: {result}")
    # Resolved, the packet left as a packet, with the version the probe showed.
    assert result["forwarded"] == ([version] if drain == "resolve" else []), result
