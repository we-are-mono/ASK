"""A decrypted IPsec packet must not reach an offloaded decrypted flow by a
header it carries behind another.

Section 8: SEC's decap output re-enters classification on the IPsec offline
port (logical 9). That port's TCP/UDP schemes keyed only the LAST IP header's
src, dst, protocol and L4 ports, and decrypted-flow entries the plain tuple,
so an authenticated peer of a packet-offloaded tunnel-mode SA that also
carries an offloaded decrypted flow A->B could put the flow's header behind an
outer X->B one of its own into the same SA: after decap the hardware keyed on
the inner A->B header, hit A->B's entry and forwarded the frame to B's next
hop -- past the xfrm inbound policy and the nft forward chain that would have
judged X->B and dropped it (A473). The schemes now key the first IP header's
protocol in place of the last's (cdx_pcd_first_header_key()), so only a packet
whose one IP header is the flow's matches its entry.

Topology, built once for the file: the orchestrator (WAN host) and the DUT are
the two IPsec peers, over two tunnel-mode SA pairs between their WAN
addresses, one per inner family: 10.8.0.0/24 <-> B and fc00:a8::/64 <-> B6, B
and B6 being the LAN VM, a plain host behind the DUT, and the inner A and A6
addresses on the orchestrator's loopback. The orchestrator encrypts A->B and
A6->B6 to the DUT, which decrypts them on the offline port and forwards them
to the LAN VM. The orchestrator's own states take either inner family
(af-unspec), as an attacker's may: the DUT's selectors are its own.

Each case goes into the SA of the flow it targets, the flow's tuple behind the
extra header, X an off-selector source; Linux refuses each with the counter
named:

  4in4        IPv4(X->B, 4)/IPv4(A->B)/UDP       XfrmInNoPols
  4in6        IPv6(X6->B6, 4)/IPv4(A->B)/UDP     XfrmInStateMismatch
  6in4        IPv4(X->B, 41)/IPv6(A6->B6)/UDP    XfrmInStateMismatch
  6in6        IPv6(X6->B6, 41)/IPv6(A6->B6)/UDP  XfrmInNoPols
  hop-by-hop  IPv6(A6->B6)/hop-by-hop/UDP         Ip6InHdrErrors: the flow's
              own tuple, behind an unrecognised option of type 01xxxxxx, which
              a node must discard (RFC 8200 4.2)

The cross-family cases are refused by the state, not the policy:
__xfrm_policy_check() matches each secpath state's selector against the
packet before it looks a policy up, and xfrm_selector_match() refuses a
selector of the other family, so a packet whose header is not of its SA's
selector family counts XfrmInStateMismatch and never reaches the lookup that
would count XfrmInNoPols (6.12 and 6.18 alike; observed so on the rig).

Each case, on its own: control (software path, no decrypted direction in
hardware) -- the packet is refused and nothing reaches the LAN VM, which proves
the oracle and the decrypt path before the hardware half leans on them; then
with the targeted flow's decrypted direction offloaded, the same -- nothing
reaches the LAN VM, the flow's entry does not move, and Linux counts the
refusal. Before the fix the hardware forwarded them (4in4 on the rig: 24 of 24
delivered, XfrmInNoPols unchanged). Last, the plain flows are still carried in
hardware: their entries count the datagrams and their conntrack packet
counters stand still.

strongSwan on the orchestrator holds UDP 4500; this uses manual SAs and no
NAT-T, so that is not in the way.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import socket
import subprocess
import time

import aiohttp
import pytest
import pytest_asyncio

import ask_orch.artifacts as artifacts
from ask_orch.commands import read
from _flowtable_service_ipsec_replay import xfrm_mib
from _ipsec_inbound_flow_offload import crypto, flows
from _topology import (DUT_IPV6_LAN, LAN_IPV6, LAN_NIC, TARGET_LAN_IF, TARGET_WAN_IF,
                       lan_ipv6_default, lan_run_python)

pytestmark = [
    # The fixture's aiohttp session belongs to the loop that built it, and the
    # file's SAs and flows are built once. Every case therefore runs on that
    # loop.
    pytest.mark.asyncio(loop_scope="module"),
]

# Per inner family: A on the orchestrator, inside the SA's selector, and the
# off-selector source the attack's own header carries.
INNER = {4: "10.8.0.2", 6: "fc00:a8::2"}
SELECTOR = {4: "10.8.0.0/24", 6: "fc00:a8::/64"}
OFF_SELECTOR = {4: "192.0.2.7", 6: "2001:db8::7"}
PREFIX = {4: "/32", 6: "/128"}
PORT = {4: 48801, 6: 48803}
# Per inner family, the DUT's outbound then inbound SA: reqid and SPI.
REQID = {4: ("48801", "48802"), 6: ("48803", "48804")}
SPI = {4: (0x0a880001, 0x0a880002), 6: (0x0a880003, 0x0a880004)}
# Legitimate datagrams to establish/offload a decrypted direction.
WARM = 40
# Crafted packets per case and phase, paced so the WAN->DUT wire does not drop
# them.
CRAFTED = 24
MARKER = b"ipip-alias-probe"
# An unrecognised hop-by-hop option whose type's two high bits are 01, padding
# the header to its 8 bytes; the kernel writes the next header.
HOP_BY_HOP = bytes([0, 0, 0x41, 4, 0, 0, 0, 0])
# Each case: the family of the flow it targets, and the DUT counter of Linux
# refusing it.
CASES = {
    "4in4": (4, "XfrmInNoPols"),
    "4in6": (4, "XfrmInStateMismatch"),
    "6in4": (6, "XfrmInStateMismatch"),
    "6in6": (6, "XfrmInNoPols"),
    "hop-by-hop": (6, "Ip6InHdrErrors"),
}
TABLE = "ask_ipip_alias"


async def _host(*argv, check=True):
    """A command on the orchestrator (the WAN host / IPsec peer), as root."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    assert not check or result.returncode == 0, (argv, result.stdout, result.stderr)
    return result


def _b_capture_script(bmac, marker, seconds):
    """Raw capture on the LAN VM: count frames to B's MAC carrying `marker`."""
    return f"""
import json, socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(({LAN_NIC!r}, 0))
s.settimeout(0.3)
mac = bytes.fromhex({bmac.replace(':', '')!r})
marker = {marker!r}
hits, end = 0, time.monotonic() + {seconds}
while time.monotonic() < end:
    try:
        frame = s.recv(65535)
    except socket.timeout:
        continue
    if frame[:6] == mac and marker in frame:
        hits += 1
print(json.dumps({{"hits": hits}}))
"""


def _flow_packet(family, b, marker):
    """The targeted flow's own header and UDP ports, as the attack carries them
    behind its own header."""
    from scapy.all import IP, IPv6, Raw, UDP
    l3 = (IP(src=INNER[4], dst=b[4], flags=0) if family == 4
          else IPv6(src=INNER[6], dst=b[6]))
    return bytes(l3 / UDP(sport=PORT[family], dport=PORT[family]) / Raw(marker + b"." * 64))


async def _send_crafted(case, b, marker):
    """From the orchestrator: CRAFTED copies of the case's packet, each one the
    xfrm OUT policy for its outermost header encrypts into the targeted flow's
    SA.

    An IP-in-IP case builds the flow's packet here and hands it to a raw socket
    of the inner protocol (4 or 41) bound to the off-selector source; the
    kernel prepends the outer header, and because the flow's protocol is 4 or
    41 (not IPPROTO_RAW, as IP_HDRINCL would make it) the OUT policy for that
    outer header matches. The hop-by-hop case is a UDP datagram of the flow's
    own, with the option set on its socket. Paced, so the WAN->DUT wire does
    not drop it."""
    if case == "hop-by-hop":
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_HOPOPTS", 54), HOP_BY_HOP)
        sock.bind((INNER[6], PORT[6]))
        packet, address = marker + b"." * 64, (b[6], PORT[6])
    else:
        inner, outer = int(case[0]), int(case[-1])
        sock = socket.socket(socket.AF_INET if outer == 4 else socket.AF_INET6, socket.SOCK_RAW,
                             socket.IPPROTO_IPIP if inner == 4 else socket.IPPROTO_IPV6)
        sock.bind((OFF_SELECTOR[outer], 0))
        packet, address = _flow_packet(inner, b, marker), (b[outer], 0)
    try:
        for i in range(CRAFTED):
            sock.sendto(packet, address)
            if i % 4 == 3:
                await asyncio.sleep(0.01)
    finally:
        sock.close()


class _Undo(list):
    """What the fixture undoes, last first; the shape lan_ipv6_default()
    pushes onto."""
    push = list.append


class Alias:
    """Both flows' endpoints and SAs, and what the cases ask of them."""

    def __init__(self, target, session, lan):
        self.target, self.session, self.lan = target, session, lan
        self.b, self.b_mac = {}, None

    async def dut(self, *argv, check=True):
        result = await self.target.exec_cmd(self.session, list(argv))
        if check:
            assert result["rc"] == 0, (argv, result)
        return result

    async def exchange(self, family, count):
        """`count` UDP datagrams A->B (A6->B6) from the orchestrator, echoed by
        the LAN VM. Bound to a fixed source port, so the offloaded entry's
        tuple is the one the crafted packets reuse."""
        sock = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((INNER[family], PORT[family]))
        sock.settimeout(1)
        echoed = 0
        try:
            for _ in range(count):
                sock.sendto(b"warm", (self.b[family], PORT[family]))
                try:
                    sock.recv(2048)
                    echoed += 1
                except OSError:
                    pass
                await asyncio.sleep(0.02)
        finally:
            sock.close()
        return echoed

    async def refusals(self):
        """Linux's own refusals, as the cases count them."""
        counters = xfrm_mib(await read(self.target, self.session, "/proc/net/xfrm_stat"))
        counters.update(xfrm_mib(await read(self.target, self.session, "/proc/net/snmp6")))
        return counters

    async def decrypted_row(self, family):
        for row in await flows(self.session, self.target):
            if (row.get("out") == TARGET_LAN_IF and row.get("in_sa") not in (None, "0")
                    and row.get("family") == str(family)):
                return row
        return None

    async def software(self):
        """No decrypted direction in hardware: conntrack flushed, and every
        direction it held out of the table."""
        await self.dut("conntrack", "-F", check=False)
        deadline = time.monotonic() + 15
        while [f for f in (4, 6) if await self.decrypted_row(f)]:
            assert time.monotonic() < deadline, (
                "a decrypted direction outlived its conntrack entry",
                await flows(self.session, self.target))
            await asyncio.sleep(0.5)

    async def offload(self, family):
        """The decrypted direction of `family`'s flow in hardware, taking the
        whole flow."""
        if await self.decrypted_row(family):
            await self.exchange(family, 2)
            return
        echoed = await self.exchange(family, WARM)
        assert echoed >= WARM - 4, (f"only {echoed} of {WARM} IPv{family} datagrams echoed; "
                                    "the tunnel did not carry")
        deadline = time.monotonic() + 10
        row = await self.decrypted_row(family)
        while row is None and time.monotonic() < deadline:
            await self.exchange(family, 8)
            row = await self.decrypted_row(family)
        assert row is not None, (f"the decrypted IPv{family} direction was not offloaded with "
                                 "its inbound SA", await flows(self.session, self.target))
        # Let the hardware take the whole flow, so its counter freezes.
        await self.exchange(family, 16)

    async def probe(self, case):
        """Send the case's packets with the LAN VM watching: what reached it,
        how far the targeted flow's entry moved, and Linux's refusals."""
        family, counter = CASES[case]
        marker = MARKER + b"-" + case.encode()
        before, row = await self.refusals(), await self.decrypted_row(family)
        capture = asyncio.create_task(lan_run_python(
            self.lan, _b_capture_script(self.b_mac, marker, 5),
            label=f"ipip_{case.replace('-', '_')}_cap", timeout=20))
        await asyncio.sleep(0.5)
        await _send_crafted(case, self.b, marker)
        hits = json.loads((await capture).stdout.strip().splitlines()[-1])["hits"]
        await asyncio.sleep(0.5)
        after, later = await self.refusals(), await self.decrypted_row(family)
        return {"hits": hits, "refused": after[counter] - before[counter], "counter": counter,
                "entry_delta": (int(later["packets"]) - int(row["packets"])
                                if row and later else None)}

    async def conntrack_packets(self, family):
        """The flow's original-direction packets as conntrack counts them,
        which only the software path adds to."""
        listing = await self.dut("conntrack", "-L", "-f", f"ipv{family}", "-p", "udp",
                                 "--orig-src", INNER[family], "--orig-dst", self.b[family],
                                 "--orig-port-src", str(PORT[family]), "-o", "extended")
        counted = re.findall(r"packets=(\d+)", listing["stdout"])
        assert counted, ("no accounted conntrack entry for the flow", family, listing)
        return int(counted[0])


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def alias(target_agent, lan):
    """The LAN VM's IPv6 and echo, both SA pairs on both hosts, the DUT's
    flowtable and routes, built once for the file and taken down after it.

    This fixture has its own aiohttp session, because conftest's is
    function-scoped and bound to each test's loop; for the same reason it
    builds the IPv6 LAN itself rather than through ipv6_topology."""
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        r = Alias(target_agent, session, lan)
        dut = r.dut
        undo = _Undo()
        try:
            # Endpoints: outer tunnel on the WAN side, inner A and A6 on the
            # orchestrator, B and B6 the LAN VM behind the DUT.
            wan_ip = os.environ["ASK_WAN_IPERF_IP"]
            dut_wan = next(a["local"] for i in json.loads(
                (await dut("ip", "-j", "-4", "addr", "show", "dev", TARGET_WAN_IF))["stdout"])
                for a in i["addr_info"] if a["family"] == "inet")
            r.b = {4: next(field.split("/")[0]
                           for field in lan.run(f"ip -o -4 addr show dev {LAN_NIC}", timeout=20).stdout.split()
                           if field.count(".") == 3 and "/" in field),
                   6: LAN_IPV6}
            r.b_mac = json.loads(lan.run(f"ip -j link show dev {LAN_NIC}", timeout=20).stdout)[0]["address"]
            b = r.b

            def dut_state(family, direction):
                """The DUT's SA of `family`'s flow: outbound or inbound."""
                out = direction == "out"
                return ("src", dut_wan if out else wan_ip, "dst", wan_ip if out else dut_wan,
                        "proto", "esp", "spi", hex(SPI[family][0 if out else 1]))

            def tmpl(family, direction):
                out = direction == "out"
                return ("tmpl", "src", dut_wan if out else wan_ip, "dst", wan_ip if out else dut_wan,
                        "proto", "esp", "mode", "tunnel", "reqid", REQID[family][0 if out else 1],
                        "level", "required")

            # A state's selector takes the outer family unless told otherwise,
            # and xfrm hands a flow only a state whose selector is the flow's
            # family.
            selector = {4: (), 6: ("sel", "src", "::/0", "dst", "::/0")}
            forward = {f: ("src", SELECTOR[f], "dst", b[f] + PREFIX[f]) for f in (4, 6)}  # A -> B
            reverse = {f: ("src", b[f] + PREFIX[f], "dst", SELECTOR[f]) for f in (4, 6)}  # B -> A

            # --- the IPv6 LAN: forwarding on the DUT, its LAN address, the
            # LAN VM's address and its default route through the DUT.
            forwarding = (await dut("sysctl", "-n", "net.ipv6.conf.all.forwarding"))["stdout"].strip() or "0"
            undo.push(lambda: dut("sysctl", "-w", f"net.ipv6.conf.all.forwarding={forwarding}", check=False))
            await dut("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
            await dut("ip", "-6", "addr", "del", f"{DUT_IPV6_LAN}/64", "dev", TARGET_LAN_IF, check=False)
            await dut("ip", "-6", "addr", "add", f"{DUT_IPV6_LAN}/64", "dev", TARGET_LAN_IF, "nodad")
            undo.push(lambda: dut("ip", "-6", "addr", "del", f"{DUT_IPV6_LAN}/64", "dev", TARGET_LAN_IF,
                                  check=False))
            lan.run(f"ip -6 addr del {LAN_IPV6}/64 dev {LAN_NIC} 2>/dev/null; true", timeout=10)
            added = lan.run(f"ip -6 addr add {LAN_IPV6}/64 dev {LAN_NIC} nodad", timeout=10)
            assert added.rc == 0, added.stdout
            undo.push(lambda: lan.run(f"ip -6 addr del {LAN_IPV6}/64 dev {LAN_NIC} 2>/dev/null; true",
                                      timeout=10))
            await lan_ipv6_default(undo, lan, DUT_IPV6_LAN, LAN_NIC)
            lan.run(f"ping -6 -c 1 -W 2 {DUT_IPV6_LAN} >/dev/null 2>&1; true", timeout=10)

            # --- the LAN VM (B, B6): a plain UDP echo for each flow, no IPsec
            # of its own.
            echo = f"/tmp/ask_ipip_echo_{os.getpid()}.py"
            script = (
                "import select, socket\n"
                "v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                f"v4.bind(({b[4]!r}, {PORT[4]}))\n"
                "v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n"
                f"v6.bind(({b[6]!r}, {PORT[6]}))\n"
                "print('READY', flush=True)\n"
                "while True:\n"
                "    ready = select.select([v4, v6], [], [], 300)[0]\n"
                "    if not ready:\n"
                "        break\n"
                "    for s in ready:\n"
                "        data, peer = s.recvfrom(2048)\n"
                "        s.sendto(data, peer)\n")
            lan.run(f"pkill -f '^python3 {echo}$' 2>/dev/null; true", timeout=10)
            staged = lan.run("echo " + base64.b64encode(script.encode()).decode() + f" | base64 -d > {echo}",
                             timeout=20)
            assert staged.rc == 0, staged.stdout
            started = lan.run(f"setsid python3 {echo} >{echo}.log 2>&1 & sleep 1; cat {echo}.log", timeout=25)
            assert started.rc == 0 and started.stdout.strip() == "READY", started.stdout
            undo.push(lambda: lan.run(f"pkill -f '^python3 {echo}$'; rm -f {echo} {echo}.log; true", timeout=15))
            # B reaches A (10.8.0.0/24) through its default gateway, the DUT;
            # B6 reaches A6 by the IPv6 default route above.
            dut_lan = next(a["local"] for i in json.loads(
                (await dut("ip", "-j", "-4", "addr", "show", "dev", TARGET_LAN_IF))["stdout"])
                for a in i["addr_info"] if a["family"] == "inet")
            undo.push(lambda: lan.run(f"ip route del {SELECTOR[4]} 2>/dev/null; true", timeout=10))
            lan.run(f"ip route replace {SELECTOR[4]} via {dut_lan} dev {LAN_NIC}", timeout=10)

            # --- the orchestrator (A, A6 / IPsec peer): inner addresses on lo,
            # the SAs, the tunnel policies, and routes to B and B6.
            # The orchestrator is a shared host (strongSwan's socket policies
            # live here): never flush its xfrm tables, only add and remove this
            # test's own SAs and policies, a killed run's included.
            host_states = {(f, d): ("src", wan_ip if d == "out" else dut_wan,
                                    "dst", dut_wan if d == "out" else wan_ip,
                                    "proto", "esp", "spi", hex(SPI[f][1 if d == "out" else 0]))
                           for f in (4, 6) for d in ("out", "in")}
            # Each policy and the family of the SA its template names: the
            # flows' own, then the attacks', each into the SA of the flow it
            # targets.
            host_policies = [((*forward[f], "dir", "out"), f) for f in (4, 6)]
            host_policies += [((*reverse[f], "dir", "in"), f) for f in (4, 6)]
            for case in CASES:
                if case == "hop-by-hop":
                    continue        # the flow's own tuple, under its own policy
                inner, outer = int(case[0]), int(case[-1])
                host_policies.append((("src", OFF_SELECTOR[outer] + PREFIX[outer],
                                       "dst", b[outer] + PREFIX[outer],
                                       "proto", "4" if inner == 4 else "41", "dir", "out"), inner))

            async def host_undo():
                for sel, _ in host_policies:
                    await _host("ip", "xfrm", "policy", "delete", *sel, check=False)
                for state in host_states.values():
                    await _host("ip", "xfrm", "state", "delete", *state, check=False)
            await host_undo()
            undo.push(host_undo)
            for address in (INNER[4], INNER[6], OFF_SELECTOR[4], OFF_SELECTOR[6]):
                prefix = PREFIX[6 if ":" in address else 4]
                await _host("ip", "address", "replace", address + prefix, "dev", "lo")
                undo.push(lambda a=address + prefix: _host("ip", "address", "del", a, "dev", "lo",
                                                           check=False))
            existing = json.loads(subprocess.check_output(["ip", "-j", "route", "show", "exact",
                                                           b[4] + "/32"]))
            if not existing:
                await _host("ip", "route", "add", b[4] + "/32", "via", os.environ["ASK_TARGET_IP"])
                undo.push(lambda: _host("ip", "route", "del", b[4] + "/32", check=False))
            # B6 only has to be routable for the transform to apply: every
            # packet to it leaves inside an SA, by the IPv4 route to the DUT.
            existing = json.loads(subprocess.check_output(["ip", "-j", "-6", "route", "show", "exact",
                                                           b[6] + "/128"]))
            if not existing:
                wan_dev = json.loads(subprocess.check_output(
                    ["ip", "-j", "route", "get", os.environ["ASK_TARGET_IP"]]))[0]["dev"]
                await _host("ip", "-6", "route", "add", b[6] + "/128", "dev", wan_dev)
                undo.push(lambda: _host("ip", "-6", "route", "del", b[6] + "/128", check=False))
            for family in (4, 6):
                await _host("ip", "xfrm", "state", "add", *host_states[family, "out"],
                            *crypto(REQID[family][1]), "flag", "af-unspec")
                await _host("ip", "xfrm", "state", "add", *host_states[family, "in"],
                            *crypto(REQID[family][0]), *selector[family])
            for sel, family in host_policies:
                out = sel[-1] == "out"
                await _host("ip", "xfrm", "policy", "add", *sel,
                            "tmpl", "src", wan_ip if out else dut_wan, "dst", dut_wan if out else wan_ip,
                            "proto", "esp", "mode", "tunnel", "reqid", REQID[family][1 if out else 0])

            # --- the DUT: offloaded SAs, the flowtable, forward/in/out
            # policies, routes to A and A6, and conntrack accounting for the
            # last check.
            await dut("nft", "delete", "table", "inet", TABLE, check=False)
            await dut("ip", "xfrm", "policy", "flush")
            await dut("ip", "xfrm", "state", "flush")
            undo.push(lambda: dut("ip", "xfrm", "state", "flush", check=False))
            undo.push(lambda: dut("ip", "xfrm", "policy", "flush", check=False))
            undo.push(lambda: dut("nft", "delete", "table", "inet", TABLE, check=False))
            accounting = (await read(target_agent, session,
                                     "/proc/sys/net/netfilter/nf_conntrack_acct")).strip()
            await dut("sysctl", "-w", "net.netfilter.nf_conntrack_acct=1")
            undo.push(lambda: dut("sysctl", "-w", f"net.netfilter.nf_conntrack_acct={accounting}",
                                  check=False))
            await dut("nft", f'''table inet {TABLE} {{
 flowtable fast {{ hook ingress priority 0; devices = {{ {TARGET_LAN_IF}, {TARGET_WAN_IF} }};
 flags offload; }}
 chain forward {{ type filter hook forward priority 0; policy accept;
 meta l4proto udp flow add @fast
 }}
}}''')
            await dut("ip", "route", "replace", SELECTOR[4], "via", wan_ip, "dev", TARGET_WAN_IF)
            undo.push(lambda: dut("ip", "route", "del", SELECTOR[4], check=False))
            # As across an IPv4-only WAN: A6's prefix on the WAN port, no
            # gateway; the SA's IPv4 endpoint is the next hop.
            await dut("ip", "-6", "route", "replace", SELECTOR[6], "dev", TARGET_WAN_IF)
            undo.push(lambda: dut("ip", "-6", "route", "del", SELECTOR[6], check=False))
            for family in (4, 6):
                for direction in ("in", "out"):
                    await dut("ip", "xfrm", "state", "add", *dut_state(family, direction),
                              *crypto(REQID[family][0 if direction == "out" else 1]), *selector[family],
                              "offload", "packet", "dev", TARGET_WAN_IF, "dir", direction)
                await dut("ip", "xfrm", "policy", "add", *forward[family], "dir", "in",
                          *tmpl(family, "in"), "offload", "packet", "dev", TARGET_WAN_IF)
                await dut("ip", "xfrm", "policy", "add", *forward[family], "dir", "fwd",
                          *tmpl(family, "in"))
                await dut("ip", "xfrm", "policy", "add", *reverse[family], "dir", "out",
                          *tmpl(family, "out"), "offload", "packet", "dev", TARGET_WAN_IF)
            await dut("conntrack", "-F", check=False)
            artifacts.record("ipip-alias-topology", {"tunnel": f"{wan_ip}<->{dut_wan}",
                                                     "inner": [f"{INNER[f]}->{b[f]}" for f in (4, 6)]},
                             nodeid="flowtable_ipsec_ipip_alias.py")
            yield r
        finally:
            for step in reversed(undo):
                try:
                    result = step()
                    if hasattr(result, "__await__"):
                        await result
                except Exception:
                    pass


@pytest.mark.rfc("4301", section="5.2")
@pytest.mark.rfc("8200", section="4.2")
@pytest.mark.parametrize("case", list(CASES))
async def test_decrypted_packet_does_not_alias_offloaded_flow(alias, case, splat_window):
    """The case's packet is refused by Linux and reaches no one, both with no
    decrypted direction in hardware and with the flow it targets offloaded."""
    family = CASES[case][0]
    # ---------- control: software path (no hardware entry) ----------
    await alias.software()
    control = await alias.probe(case)
    artifacts.record("ipip-alias-control", control)
    assert control["hits"] == 0, (f"the crafted {case} packet reached the LAN VM on the software "
                                  "path, which Linux must refuse", control)
    assert control["refused"] > 0, (
        f"no {control['counter']} for {case} on the software path: the crafted packet was not "
        "decrypted and refused as the mechanism needs, so the hardware half would be vacuous",
        control)

    # ---------- the targeted flow's decrypted direction offloaded ----------
    await alias.offload(family)
    seen = await alias.probe(case)
    artifacts.record("ipip-alias", seen)
    # Correct behaviour: refused exactly as on the software path. Before the
    # fix the hardware forwarded it to the LAN VM by the offline port's
    # inner-header-only key, so the LAN VM received it, the flow's entry
    # counted it and Linux never saw it.
    assert seen["hits"] == 0, (
        f"the decrypted {case} packet aliased the offloaded flow and the hardware forwarded it "
        "to the LAN VM, past the xfrm inbound policy and the forward chain", seen)
    assert seen["entry_delta"] == 0, (f"the flow's hardware entry matched the crafted {case} packet",
                                      seen)
    assert seen["refused"] > 0, (
        f"the hardware did not hand the crafted {case} packet to the CPU; Linux never judged the "
        "header it is addressed by", seen)


@pytest.mark.parametrize("family", (4, 6))
async def test_plain_decrypted_flow_stays_in_hardware(alias, family, splat_window):
    """The first header's protocol takes nothing from the flow's own packets:
    its decrypted direction's entry counts every datagram, and conntrack, which
    only the software path counts in, stands still."""
    await alias.offload(family)
    row, packets = await alias.decrypted_row(family), await alias.conntrack_packets(family)
    echoed = await alias.exchange(family, 16)
    later, now = await alias.decrypted_row(family), await alias.conntrack_packets(family)
    seen = {"echoed": echoed, "conntrack_delta": now - packets,
            "entry_delta": int(later["packets"]) - int(row["packets"]) if row and later else None}
    artifacts.record("ipip-alias-carried", seen)
    assert seen["echoed"] >= 14 and seen["entry_delta"] is not None \
        and seen["entry_delta"] >= seen["echoed"], (
            f"the plain IPv{family} decrypted flow is no longer carried by its entry", seen)
    assert seen["conntrack_delta"] == 0, (
        f"the plain IPv{family} decrypted flow went through the software path", seen)
