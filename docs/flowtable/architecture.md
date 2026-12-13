# Linux flowtable architecture

This is the current implementation contract after IPv4 TCP/UDP NAT, including
SNAT, MASQUERADE, DNAT and hairpin/double NAT (2026-09-15). The [project overview](README.md) gives supported
scope and direction; the [history index](history/README.md) retains
earlier designs, superseded restrictions and dated verification evidence.
Update this document when a contract changes, and record the proof separately.

## Components and ownership

```mermaid
flowchart TD
    P[ask-flowtable admission policy] --> N[Linux conntrack and flowtables]
    N --> A[ask_flowtable.ko]
    A --> B[Private CDX backend API]
    B --> C[CDX encoder and hardware resources]
    C --> F[Unmodified NXP firmware and FMAN]
```

Linux owns firewall decisions, conntrack and NAT mappings, routing, neighbours,
flow activity and expiry. The adapter validates native requests and tracks
their dependencies. CDX owns hardware encoding, allocation, retirement and
its failure latch and datapath restart. Firmware forwards admitted packets without invoking
CMM or per-flow FCI commands. CDX builds the classifier during
[module initialization](../in-kernel-pcd.md).

| Responsibility | Source |
| --- | --- |
| Native callback context, shared handles and route integration | [Kernel patch 140](../../patches/kernel/6.18/140-ask-flowtable-context.patch) |
| Whether an nftables commit is still being applied, for routed multicast confirmation; whether nf_tables (`nft_port_dependent()`) or iptables-legacy (`nf_xt_port_dependent()`, an ip_tables/ip6_tables walker reached through hooks typed `NF_HOOK_OP_XTABLES` and the NAT core's `NF_HOOK_OP_NAT`) could tell a routed group's streams apart by port; and `net->nf.xt_seq`, the count of x_tables table changes a caller re-asks on | [Kernel patches 139](../../patches/kernel/6.18/139-netfilter-nftables-commit-in-progress.patch) and [148](../../patches/kernel/6.18/148-netfilter-port-probe.patch) |
| Rule decoding, binding and admission | [ask_flowtable_core.c](../../cdx/ask_flowtable_core.c), sharing state through [ask_flowtable_internal.h](../../cdx/ask_flowtable_internal.h) |
| Dependency watches, invalidation and the egress hook | [ask_flowtable_watch.c](../../cdx/ask_flowtable_watch.c) |
| IPsec packet offload | [ask_flowtable_ipsec.c](../../cdx/ask_flowtable_ipsec.c) |
| Bridged multicast learner | [ask_flowtable_mc.c](../../cdx/ask_flowtable_mc.c), [ask_flowtable_mc_hook.c](../../cdx/ask_flowtable_mc_hook.c) |
| Routed multicast learner | [ask_flowtable_mr.c](../../cdx/ask_flowtable_mr.c), [ask_flowtable_mr_probe.c](../../cdx/ask_flowtable_mr_probe.c) |
| What tc runs in software on each device, sampled for admission and the bridged learner | [ask_flowtable_tc.c](../../cdx/ask_flowtable_tc.c), asking through [ask_flowtable_mr_probe.c](../../cdx/ask_flowtable_mr_probe.c) |
| Wi-Fi VAPs | [ask_flowtable_wifi.c](../../cdx/ask_flowtable_wifi.c) |
| QoS classification, `/proc/ask_flowtable/` ([procfs](procfs.md)), module init and exit | [ask_flowtable_main.c](../../cdx/ask_flowtable_main.c) |
| Private source interface | [cdx_flowtable_backend.h](../../cdx/cdx_flowtable_backend.h) |
| Transactions, claim, port checks and fatal guard | [cdx_flowtable_backend.c](../../cdx/cdx_flowtable_backend.c) |
| Independent directional encoding and retirement storage | [cdx_flowtable_hw.c](../../cdx/cdx_flowtable_hw.c) |
| Shared classifier encoder and firmware operations | [cdx_ehash.c](../../cdx/cdx_ehash.c) |
| Physical identity and configuration | [devman.c](../../cdx/devman.c), [dpa_cfg.c](../../cdx/dpa_cfg.c) |
| Admission configuration and revocation | [ask-flowtable](../../flowtable/src/main.c) and [policy guide](policy.md) |

The private interface uses GPL-only exports in `ASK_CDX_FLOWTABLE`. It exposes
typed rules, counters and opaque hardware handles, without CDX control/device
structures or firmware objects. It is maintained with this repository, with no
stable binary ABI promise. The adapter depends on `cdx` and `nf_flow_table`;
CDX has no flowtable-module dependency. Kernel integration targets each
pinned kernel line, [6.12](../../meta-ask/recipes-kernel/linux/linux-ask_6.12.bb) and
[6.18](../../meta-ask/recipes-kernel/linux/linux-ask_6.18.bb), with its SDK source; the
patch links above are the 6.18 line's, and each line carries the same numbers
in `patches/kernel/<line>/`.

## Startup and configuration seal

The flowtable adapter is the only hardware flow owner; there is no boot-time
owner selection. The test initramfs loads CDX and then the adapter. CMM, FCI
and auto_bridge are neither built nor shipped; their source trees remain only
as reference. CDX no longer carries an FCI entry point or command handlers:
the flowtable adapter and the tc, devlink and netdev verbs are its only
control surfaces. `ask.flowtable_observe=1` on the kernel command
line validates requests but declines installation; CDX owns the read-only
`flowtable_observe` module parameter. Module loading is implemented in the test
initramfs; production packaging and persistent deployment remain separate work.

The adapter acquires an exclusive provider claim before publishing callbacks.
Claim is refused while CDX's latch holds (until CDX restarts the datapath,
which it always does in the end), while another claim or live directions
exist, or while retirement is pending. Provider configuration is fixed when
CDX loads: CDX builds the classifier itself, and the userspace SET_PARAMS ioctl
that could once change it is retired and returns `ENOTTY`
(`cdx/cdx_ioctl.h`). Release requires zero live directions; it cannot clear
quarantine or the latch.

## Native context and admission

Every binding that carries hardware flows is a physical CDX Ethernet port in
the initial network namespace. Any other device a table names, such as a VAP
in the LAN bridge, or a port the hardware cannot take for the rest of the
boot, is bound passively: every request is declined and its flows stay on the
software fast path. One flowtable may bind up to 40 hardware ports
(`CDX_FT_MAX_TABLE_DEVICES`, `cdx/cdx_flowtable_backend.h`; passive bindings
are not counted); that matches CDX's physical-port slots and is a
representable bound, not a port count, so on a board the limit is the ports
it actually has. At most two flowtables may be bound at once
(`CDX_FT_MAX_TABLES`): Netfilter binds a replacement table while preparing its
transaction and unbinds the old one only at commit, and a consumer probing for
offload binds a second table beside its own. Two tables may therefore bind
the same device; one table never binds a device twice. The adapter admits at most 32,768 directions, sufficient
for 16,384 fully accelerated connections. This is an admission budget, not a
firmware capacity claim. The [capacity guide](capacity.md) describes
resource reasoning and the focused proof. Directions consume slots independently without eviction.

Binding/cookie and ingress/tuple lookups use separate fixed hash indexes, each
with 16,384 buckets, under the existing backend transaction. Full key comparison
resolves collisions; the tuple hash has a seed chosen at adapter load. Index
publication follows successful hardware installation and index removal shares
the entry's list lifetime. The two dependencies a station can drive from the
LAN at packet rate are indexed the same way: bridge FDB events look up flows by
destination MAC and VID, neighbour updates by neighbour object, so a MAC flood
costs one bucket per learn rather than a walk under the bridge's hash lock.
Device events and an SA's deletion find their flows through records, one per
device and per SA handle that a published flow depends on, each holding a link
from every such flow: an event costs the flows it affects, and nothing for a
device or SA no flow uses. The SA's retirement stays synchronous, before its
handle can be reused.

A prefix or policy change can cover any flow, so no record names what it
affects, and patch 140 raises a route event per alias -- a table flush or a
link going down is one per route. The notifier only notes the change, in a
bounded set (`FT_ROUTE_CHANGES` prefixes per family, `FT_POLICY_CHANGES`
selectors, whether a rule change retires everything, and whether a nexthop
sync retires every direction of its family), and the
retirement worker matches all it noted against every flow in one walk per run,
under the transaction, right before its scan. What that marks leaves with the
scan that would have taken it out had the notifier marked it, so a stale flow
stays in hardware no longer than before. The set coalesces nested prefixes and
repeated selectors. A prefix past its room merges the two noted neighbours that
share the longest prefix into that prefix, which covers both, so a partial
table's flap leaves the flows of the rest alone; selectors past theirs count as
any policy. Either retires more than the changes did, never less, and
Netfilter re-offers what it retired, which admission revalidates. No notifier
walks the table (A469).

Patch 140 supplies borrowed conntrack, both selected destinations, effective
directional MTU and the table's accounting requirement. Context version 5 also
supplies a shared invalidation handle. Cookies are opaque and binding-local;
the adapter never recovers a parent flow through a cookie cast. No borrowed
conntrack or destination pointer survives the callback.

Admission requires exact supported masks and actions and default conntrack
zones. A conntrack mark is admitted only inside the configured QoS
classification mask (`ask_flowtable.qos_mark_mask`, see [QoS](qos.md)) and the
bits an operator names at load as selecting a route only
(`ask_flowtable.route_mark_mask`: mwan3's, pbr's, a VPN client's policy
routing, which Linux resolved when it created the flow). Naming them states
that nothing reads them once the connection exists -- no forward or postrouting
rule, no tc filter, connmark or ctinfo action -- which Linux's own software
flowtable assumes of a flow as well. The two masks may not overlap, and under
an IPsec policy a direction marked outside the class stays in software, since
policy lookup reads each packet's mark. A bit outside both still refuses, and
with neither configured that is every nonzero mark. A table with native `counter` accounting is admitted, and the hardware
traffic is restated into Netfilter's units (see
[statistics](#statistics-diagnostics-and-verification)). Supported packets are
routed unicast IPv4 and IPv6 TCP/UDP, IPv4 TCP/UDP source NAT (static or
MASQUERADE) and destination or combined NAT, and IPv6 source and destination
NAT ([IPv6](ipv6.md), [NAT](nat.md)). TCP additionally
requires an assured, established conntrack and precisely Netfilter's FIN/RST
exclusion. Helpers and sequence-adjusted connections are excluded by native
flowtable eligibility. VLAN, bridge and PPPoE framing, multicast, IPsec,
tunnels and Wi-Fi egress each have their own eligibility contract, linked from
the [overview](README.md); anything without one stays in software.

Rules contain four native Ethernet mangle words and a redirect, with the exact
translation/checksum sequence for admitted [TCP/UDP NAT](nat.md). Bound ports
must be registered physical CDX devices, running with carrier. A logical
ingress or egress above one is admitted only through the composition the
[VLAN](vlan.md) and bridge/PPPoE contracts describe. Ingress and egress must be distinct
except for a completed combined SNAT/DNAT mapping (the hairpin contract). Physical lookup uses the device object,
not its name or a recyclable interface index. The Ethernet source is the
address of the device Linux transmits from -- a bridge, a VLAN device, the
device under a session -- carried in the entry rather than read from the port;
Netfilter's own source words must still name the egress port's **current**
address, or the offer predates a change and is retired. An OS rename preserves
identity and forwarding semantics.

Both borrowed routes are checked under RTNL before insertion. The egress route
must be valid unicast on the selected port, of the flow's own family and
without lightweight tunnel state; an IPv4 route may not use an IPv6 gateway,
and an IPv6 route may not be a reject, local or anycast route. For an
encrypted flow the route judged is the one beneath the transform, which
carries the outer packet ([IPsec](ipsec.md)). The driver uses Linux's selected route rather than
repeating policy routing with incomplete packet context. The route's MTU must be
no greater than the egress device MTU; the effective MTU is the smaller of it
and what the devices below carry -- the physical port, and a session's or
tunnel's lower device, less the headers inserted beneath (`ft_port_mtu()`) --
and must be at least 68. A bridge's MTU may be set above its ports', and Linux
then drops at the port what the port's MTU forbids, so the hardware never sends
it either (A340).

A direction of either family that is neither TCP nor, for IPv4, to or from an
SA is admitted as it is only while nothing larger than its MTU can arrive
(`ft_mtu_carried()`); an IPv4 UDP one is otherwise carried through the
offline-port detour, below. The microcode fragments a packet that exceeds the
entry's MTU -- IPv4 without DF, and any IPv6, which it never hands to Linux --
and for a frame received on an Ethernet port those fragments leave with
correct headers and an all-zero payload, so the receiver discards them; a
6o4 insert's outer IPv4 header carries no DF, so an oversized 6o4 packet goes
the same way. Fragments of the SEC output, which
reaches the classifier through the offline port, are correct. What can arrive
is bounded by the physical port's MAC: `sdk_dpaa` programs each DPAA port's
max frame from its MTU as `max(mtu, 1500)` plus header and FCS, plus one VLAN
tag while the port has any upper device (a VLAN, a bridge, a bond, a macvlan)
and two once a VLAN on it is 802.1ad or carries a VLAN, so a frame over that
is dropped and counted by the MAC. A direction's bound is therefore
`max(port MTU, 1500)`, less whatever the direction strips (a PPPoE session's
8 bytes, a tunnel's outer header), whatever its logical ingress device says: a
port lowered below 1500 keeps receiving full frames, a 1500 bridge or VLAN
over a 9000 port receives 9000-byte frames from hosts that were never told the
smaller MTU, since DHCP's MTU option is widely ignored and a router
advertisement's can be, and a bridge set to 9000 over a 1500 port receives no
more than the port does (A346). The IPv6 MTU a link advertises is therefore
not the bound either. On such a jumbo trunk every non-TCP direction into a
1500 path stays in software, the offline-port detour below included. The tag allowance lets an untagged frame on a port with uppers
exceed its MTU by four (or eight) bytes; that window is deliberately not
counted, since counting it would refuse every bridged 1500→1500 UDP
direction, and it needs a host sending more than its link's MTU. A TCP direction is
carried into the smaller path: TCP sets DF, the preemptive
`PREEMPT_DFBIT_HONOR` check hands an oversized DF packet to Linux for its
Fragmentation Needed, and one that clamps the MSS rarely sees any. The one
exception, a sender that clears DF on TCP into an unclamped smaller path,
loses those segments and stalls rather than delivering corrupt data, since
the zero payload fails the receiver's checksum. An IPv6 TCP direction has no
DF to fall back on: it rests on the uplink's MSS clamp alone, and a segment
over it from a host that ignores the clamp is lost. That clamp is the one
thing an integration owes the bound (OpenWrt's `mtu_fix` on the WAN zone, on
by default). Into a CPU egress, a WireGuard device or a Wi-Fi VAP, the entry
fragments nothing (`FRAG_DISABLE`, `create_enque_hm()`): the fragmenter's
buffers would wait in queues the CPU drains, bounded in frames rather than in
that pool's 512 buffers, and a slow drain would hold the pool from SEC's
outer packets (A455). An IPv4 segment above the device's MTU with DF goes to
Linux from the entry's DF check, as through a port; one without reaches the
CPU whole, in the Ethernet buffer those queues budget, and is fragmented
there as `ip_do_fragment()` fragments one Linux forwards
(`cdx_cpu_egress_xmit()`), WireGuard then sealing each fragment as it seals
Linux's own. The CPU knows only the device's MTU, so such a direction keeps
the exemption only while its path's MTU is the device's own; through a
narrower route it stays in software. An IPv6 segment would reach the CPU
whole as well, nothing in the classifier handing it to Linux on its size, and
only Linux can answer it with the Packet Too Big its sender needs, from the
packet as it arrived: an IPv6 direction into a CPU egress gets no exemption,
and is carried only while nothing larger than its MTU can arrive. WireGuard
loses little by it, its seal taking IPv4 alone. A refused direction stays on the software flowtable path, where
`ip_forward()` fragments correctly and `ip6_forward()` sends Packet Too Big;
the reverse direction is admitted on its own. Equal MTUs, the ordinary
Ethernet WAN, are unaffected. A smaller upstream is where it shows: IPv6 UDP
leaving a LAN by PPPoE (1492), and UDP of either family into a 6in4 tunnel
(1480) or a 4in6 tunnel (1452), runs in software in that direction, and TCP
and the download direction stay in hardware. Device and route MTU
changes retire installed directions through their events, so the bound is
checked at admission.

### The offline-port detour

IPv4 UDP into a smaller path from a standard port -- every UDP upload into a
PPPoE session from a 1500-byte LAN, QUIC, WireGuard and games among it -- is
carried in hardware
through an offline port, whose microcode fragments whole (`cdx/cdx_detour.c`,
A385). Only an offline port fetches the whole frame before its PCD runs, which
is why the SEC output's fragments were always correct. The direction is
installed as two entries, through `cdx_ft_hw_add()`. The receive port's checks
and counts each frame and enqueues it untouched -- Ethernet header, tags and
session included -- to the queue into `dpa-fman0-oh@4`, the board's third
offline port, which nothing else uses. The offline port classifies it again,
against its own entry for the tuple, keyed with that port's id, and that entry
does what the receive port's otherwise would: the strip, the NAT, the TTL, the
insert, the enqueue to the egress port, fragmenting included. The ingress
policer and the Ethernet receive counters are the receive entry's; everything
else, the session and tag counters with it, is the offline entry's, and the
direction's packet and byte counts are the receive entry's, as it arrived.
`/proc/ask_flowtable/flows` marks such a direction `detour=1`.

DF is the receive entry's: it carries the path's MTU with `PREEMPT_DFBIT_HONOR`,
so a DF packet the path cannot carry goes to Linux from the port it arrived by,
which answers Fragmentation Needed, and its enqueue fragments nothing
(`FRAG_DISABLE`). A packet without DF is fragmented by the offline port's
fragmenter, two fragments for a 1500-byte packet into a 1200 or 1492 path,
from the fragmenter's own pool.

What the offline port hands back instead of forwarding reaches one of its PCD
queues, the detour queue's context B or the port's default queue -- with
nothing to say which port it came in by. Every detoured direction is recorded
by its tuple for that (`cdx_detour_flow_add()`): the frame, still as it
arrived, is parsed past its tags and session to the tuple, copied, and given to
Linux on the recorded port with `netif_rx()`, as the receive port's own
exception would have been. The record outlives the direction by a tenth of a
second, for the frames still in the port's queue when its entries went, and it
refuses a second direction with the tuple of one already carried, whose
offline entry would collide with that one's: that direction stays in software.
`detour_delivered`, `detour_unknown` (no record), `detour_failed` (not copied)
and `detour_errors` (the port's error queue) count it.

Every queue tail-drops at 128 KiB. A direction offered more than the offline
port forwards -- some 530k 1500-byte packets a second on the DK, fragmented,
6.4 Gbit/s -- loses the excess at the queue into the port; QMan discards an FMan enqueue it rejects and the buffers go back to their
pool, so the ingress port's pool is never held. The detour's only cost is that
throughput bound, well above any PPPoE uplink. A board without the port, an
older device tree, comes up without the detour (`detour: 0`) and keeps these
directions in software as before, and so does cdx's `detour` parameter set to
0 at runtime, for what is admitted from then on. The detour takes no tunnel, whose outer
packet the fragmenter would cut, no SA, exempt already, no IPv6, which a
router never fragments, no direction received in a PPPoE session, every
frame of which the offline port handed back when one was tried (A393), and
none from a port whose MTU is above 1500: a jumbo frame arrives in several
buffers, and a line-rate flood of them through the offline port timed out the
FMan's host-command channel (A394). That leaves
a download from a session into a LAN path below 1492, and UDP from a jumbo
LAN into a standard path, in software.

The detour leaves only by a DPAA port (`ft_detours()`), never by a CPU egress,
a WireGuard device or a Wi-Fi VAP, which the frame reaches on a queue the CPU
drains. An offline port has no safe way to hand one its frame. With the
enqueue naming a storage profile, as a CPU egress's does -- the one of the
Ethernet port the direction arrived by -- the microcode copies the frame into a
fresh buffer of the profile's pool and never releases the one it arrived in,
since an offline port has no `BMI_EBD`. A direction detoured into a WireGuard
device at its default MTU of 1420 lost one Ethernet-pool buffer per frame, and
a router's pool ran dry after some fifteen hours (A453; that an empty pool
stays empty is A454). Without the profile the frame would wait in the CPU egress's queues in
its own pool -- a fragment in the fragmenter's 512 buffers, under WireGuard's
1024-frame seal bound -- which that bound does not budget. So the encoder refuses
any CPU egress on an offline port (`create_enque_hm()`), and UDP into a
WireGuard device smaller than what arrives stays in software until a seal path
budgeted per source pool exists: refused by the walk whether or not an xfrm
policy is configured, and before RTNL when none is. A receive port's own entry into
WireGuard or a VAP enqueues the frame in the Ethernet buffer it arrived in, and
fragments nothing (above).

An IPv4 direction into an SA is exempt because its entry is bounded
differently; an IPv6 one is not, because out of SEC the offline port would
fragment the decrypted IPv6 packet itself. The
bound is the bundle's MTU that Linux enforces, the smaller of the SA's MTU on
the path to the peer and the inner route's, with SEC's expansion on top, which
the microcode adds before comparing. `PREEMPT_DFBIT_HONOR` therefore hands
Linux exactly the DF packets Linux would answer, and a packet without DF goes
to SEC whole. A change to that path -- the port's MTU, a route to the peer, a
learned PMTU -- retires the directions the SA encrypts, so readmission reads
the new bound ([ipsec.md](ipsec.md), A227, A230, A231).

A refused direction does not stay refused quietly. Linux offers a flow again
at most about once a second for as long as the software fast path forwards
either direction's packets: `flow_offload_refresh()` queues the whole flow, and
the offload work offers both directions. A direction the MTU bound is certain to refuse is therefore refused
before RTNL is taken, counted as a reject and never as busy, retiring nothing:
anything other than TCP whose path is below the port bound less the most the
ingress device's kind can strip: nothing through an Ethernet device, a
session's 8 bytes through a ppp one, 28 through a sit tunnel and 48 through
any other (a session and a 4in6 outer header), unless it is IPv4 UDP the
detour could carry, from an Ethernet device on a standard port into an
Ethernet or ppp device (a VAP is an Ethernet device too; the walk refuses its
detour). It does
so only while no xfrm policy or blocking default is configured and neither
destination carries a transform, because an SA exempts an IPv4 direction and a
policy denial retires the generation, and only the walk under RTNL finds out
either. Whatever passes is held to the exact bound there. A full table is
refused the same way, before RTNL and counted as a reject, for a direction
software keeps offering; one nothing offers again goes on to admission, where a
hardware key its torn-down previous generation still holds is taken back
first, freeing the slot it takes, and one a live generation holds retires it
before capacity refuses it (see below). A direction whose key's hardware bucket
was full is held the same way, for a direction software keeps offering: it is
refused before RTNL while that bucket has had no key unlinked since the
refusal (a count the SDK keeps per bucket, beside its lock, read before the
add), and for at most `FT_FULL_HOLD` (ten seconds), so the first offer after a
key leaves that bucket is asked of the hardware again, and a delete from any
other bucket releases nothing. The record is keyed on the generation's handle
and direction, and a direction's key cannot move within its generation: the
offer's ingress port and every field of the key come from the flow's tuple,
written once when the flow is created. A station moving to another port of a
bridge VLAN (`br-lan.N`), or a tunnel's underlay hop changing, is a new key only
in a new generation: until something retires this one (the dependency watch on
a direction it has installed, or the flow ending), what it offers is still the
key the bucket refused, so recording the ingress port would only compare it
with itself. The hold is also answered only while the offer's borrowed routes
are current; a change only the walk finds, such as a PPPoE redial that keeps
the unit's routes, waits for the hold to run out, `FT_FULL_HOLD` at most
(A530).

The selected next hop needs a live ARP neighbour whose MAC matches the rewrite.
PERMANENT, REACHABLE, STALE, DELAY and PROBE are eligible; NOARP, unresolved,
failed and detached neighbours are refused. A neighbour is rechecked and its
watch published before hardware insertion so a racing change forces rollback.
Hardware activity calls Linux's neighbour-use path; it does not confirm
reachability or suppress normal ARP probing.

The table opts into neighbour-aware software output and shared hardware handles.
Those choices persist after unbinding. Concurrently constructed DIRECT flows
are retired so software fallback cannot retain a stale Ethernet rewrite. For
these tables, reverse IPv4 route lookup requires FIB success rather than an
on-link fallback after a failed forced-interface lookup. Ordinary kernel callers
retain their existing behaviour.

TCP admission depends on the deployed [soft parser](../../config/pcd/cdx_sp.xml):
`tcpschema` marks packets with `tcp.flags & 7` for the CPU (`$hpnia`), so a
SYN, FIN or RST that matches an installed flow entry is handed to Linux rather
than carried (a bridged pair carries it, as the bridge would: a pair is carried
only where no bridge or IP rule sees its frames, so none could tell such a
segment apart; see [bridge.md](bridge.md#switching-between-two-ports)), and one that
misses meets the punt meter like any other exception. CDX adds no
independent TCP sequence/window tracker. Parser or firmware changes require
revalidation of this behaviour.

TCP closure is asynchronous. A final pure ACK can cross hardware before deletion,
and conntrack's saved sequence state can lag offloaded data. Acceptance checks
endpoint closure/reset, Linux visibility of FIN/RST, hardware retirement and
bounded native conntrack expiry; it does not require a particular intermediate
conntrack state label. See the [TCP evidence](history/connections-and-admission.md#tcp-increment-and-validation-2026-09-14).

On the receive ports the soft parser likewise ends the parse, unconfirmed, of
any IPv4 packet with options and any IPv6 packet with a hop-by-hop header,
whatever follows, so no routed entry matches it and Linux applies what its
stack does with them: source routes dropped, Parameter Problem for options
that do not parse, every hop-by-hop option acted on (A369). On the IPsec
offline port the IPv6 check is skipped, and the key refuses such a packet
instead: its TCP and UDP keys carry the first IP header's protocol, which
names the hop-by-hop header (A473). A bridged pair's entry still carries such
a frame, as the bridge would.

Packet restrictions must hold for later packets with the same tuple, not just
the admission packet. The existing parser/preemptive checks and Linux fallback
have focused routed-UDP evidence for TTL/MTU exceptions and fragments, and
`flowtable_ipv4_options.py` covers options on TCP, both tunnel modes, a tagged
LAN, transit tunnels, a PPPoE session's download (`flowtable_pppoe.py`) and
IPv6 hop-by-hop headers, native and inside 6o4.
Each new feature combination still needs its own exception proof; the first
static TCP/UDP SNAT increment does not establish every NAT exception combination.

### Software traffic control on the path

An offloaded direction's frames go from the port they arrive on straight to
the queues of the port they leave by: no qdisc and no tc filter on the way sees
them. A shaper is where that shows. OpenWrt's SQM puts `cake` at the WAN
device's root for the upload, and for the download an `ingress` qdisc whose one
u32 filter redirects every received frame to an ifb carrying another `cake`;
against offloaded flows both shaped the few packets Linux forwarded before
admission and nothing after, and `tc -s` read as an idle shaper.

The hardware has to do what Linux's own path for a direction would do, no more
and no less. So a direction stays in software where that path runs tc in
software (`ft_rule_tc_soft()`, `ft_dev_tc_soft()`):

- **on the way out**, on any device the direction leaves through: a filter in
  an egress block or on any class of the qdisc tree, a tcx program, or a qdisc
  that shapes or schedules. A qdisc of a work-conserving kind Linux attaches by
  default counts for nothing, because the egress port's own queues, bounded
  and served per flow hash (A313), stand in for one: `noqueue`, `noop`, `mq`,
  `pfifo_fast`, `pfifo`, `bfifo` and `fq_codel` however they came there, and
  `fq` and whatever `net.core.default_qdisc` names only as the kernel attached
  them itself, with handle 0 (`ft_qdisc_schedules()`). One tc created always
  has a major, and is the operator's: an `fq` with a `maxrate` paces, which
  nothing here reads, and a `cake` is SQM's shaper whatever the default is.
  Every other kind counts, `cake`, `tbf`, `prio`, `hfsc` and an HTB the
  hardware does not run among them, and so does a kind nothing names (fail
  closed). An `htb offload` tree is the hardware's own
  scheduler: under its root, which sch_htb flags `TCQ_F_OFFLOADED`, the leaves'
  FIFOs and a RED curve are the QoS plane's, and only a shaper grafted under a
  leaf, which runs on what the CPU sends there alone, still counts;
- **on the way in**, on a device Linux's path takes the direction's frames
  through (below): a filter, a tcx program, XDP. A police filter the hardware
  applies, as tc would, to the packet that crosses the port counts for nothing
  (`cdx_police_reaches()`, `ft_tc_rx_bit()`): a flower police filter is bound
  to each TCP or UDP direction it matches at admission, and the port's matchall
  rate limiter meets every TCP, UDP and ESP frame the port receives. That
  packet is not always the direction's own. One arriving through a tunnel
  crosses the port as the outer IPv6-in-IPv4 or IPv4-in-IPv6 packet, which
  neither meters in hardware, so for it every filter counts; one an SA
  decrypts crosses it as ESP, so only the rate limiter is the hardware's. A
  port-less direction -- GRE, IP in IP (A386) -- meets neither either, so for
  it every filter counts;
- the DSCP map's egress filters count for nothing, as before
  (`cdx_tc_filter_mirrored()`).

Each side is judged by its own devices. The way out is every device the walk
took: software sends on the logical device Linux routed through and down
through every qdisc below it -- a tag's device, the one under a session, a
bridge, the tunnel's own and the one under it, the port -- every device the
walk records and every one it holds (`ft_crossed_hold_all()`). So `cake` on the
WAN port keeps the upload in software and leaves the download, which leaves by
the LAN port, in hardware, and SQM's ifb on the WAN port's ingress does the
reverse.

The way in is what Linux's path for the direction crosses, and that depends on
which path it is (`ft_fast_path()`):

- **the software fast path**, which carries a direction unless an xfrm policy
  or a default other than accept is configured, an SA decrypts it, or it
  arrives through a tunnel. It takes the frame at the flowtable hook on the
  bound port, `nf_ingress` in `__netif_receive_skb_core()`, after the port's
  generic XDP, tcx and tc ingress and before the frame reaches any device above
  the port. A tag is out of the frame by then -- `skb_vlan_untag()` runs first,
  and the DPAA driver strips none in hardware -- and
  `nf_flow_skb_encap_protocol()` reads a second tag or a PPPoE session off the
  frame itself, so a tagged port, QinQ, a session over a tag and a bridge port
  that is a VLAN device are all taken there; the bridge's `rx_handler` runs
  after the hook as well. Only the port's ingress counts, then: SQM's ifb on
  `pppoe-wan` -- the commonest SQM setup -- shapes no download Linux forwards
  there either, and the download stays in hardware;
- **the slow path** otherwise: an xfrm policy hands every packet of a table
  with hardware handles to the normal stack (`nf_flow_offload_ip_hook()`), as
  a secpath does a decrypted one, and a tunnel's tuple names the port below
  it, where the fast path sees only the outer packet. That path crosses every
  device of the receive stack, as the walk took it, and every one counts.

The pre-RTNL refusal, the check after the walk and the recheck of an installed
direction all ask the same `ft_fast_path()` and `ft_tc_rx_bit()`, read as
things stand at the time of asking: a policy configured since admission widens
the way in, the recheck retires what that keeps out, and readmission decides
afresh. The check after the walk runs once the walk has found the SA that
decrypts the direction, so it judges the rule the recheck will; the pre-RTNL
refusal cannot know of an SA and judges the direction as a plain one, the
narrower question.
`ft_software_reoffers()` is the same question from the offer alone: the fast
path is also what offers a direction again.

tc cannot be asked where admission decides, inside the backend transaction
(see the lock ordering below), and a refused direction is offered again about
once a second for as long as it carries traffic, which under SQM is every
upload. So a worker (`ask_flowtable_tc.c`) asks every device under RTNL, about
once a second while a binding, a bridged pair, a translation client or a
registered WireGuard device exists and at once when a binding or a WireGuard
device appears, and publishes the ones with something to say through RCU.
Admission reads it before RTNL for the devices an offer names -- refused there
as an MTU refusal is, counted in `rejects` and `tc_refused`, never `busy`,
retiring nothing -- and after the walk for every device the walk crossed. An
offer made before the first sample after a binding appears is answered as one
that lost the RTNL trylock is: busy, and where software will not offer the
direction again its generation is retired, so native GC brings it back. When a
device's answer changes the worker says so in the log and wakes both multicast
learners. Where it tightened, the worker retires every installed direction the
new answer keeps out (`tc_invalidations`) and every bridged pair through the
device; the counter pass and an installed direction's offers recheck the same
against the sample, which catches a direction published after the worker
looked. Where it let go of something, nothing it admitted is retired -- a pair
admitted under the tighter answer is still right -- and the bridged pairs
refused lately are asked again. A direction the answer lets through again is
offered again by its own software traffic where the fast path carries it.
Where the fast path does not -- every direction while an xfrm policy or a
blocking default is configured, and one arriving through a tunnel, which only
its sibling's software traffic offers -- nothing offers it again once its
sibling is in hardware, whose counters keep the generation alive
(`ft_software_reoffers()`): it would stay in software for the connection's
life, hours for a long download through a tunnel. Refusing the
sibling with it, as the router's own hooks are answered (below), would keep
every tunnel upload in software for as long as ingress-only shaping stands,
which is common and permanent. So the worker scans instead, under the backend
transaction (`ft_tc_loosened()`): the installed directions through a device
whose answer let go of something, found through the device's record -- a
sibling crosses the very devices its direction does -- and retires each whose
sibling is such a direction, is not installed, and saw something that could
keep it out go from every device of its path, with nothing there keeping it
out for certain now (`tc_invalidations`). The flow is offered again on its
next packet, and both directions come in (A501). Both samples are asked the
same questions: on the way in the answer for the sibling's protocol arriving
plain, and, where an SA could decrypt it -- which only its own offer's walk
would tell -- the ESP one too; on the way out what a device sends. A filter
both samples show is no change, however often answers elsewhere come and go:
the police the hardware applies to a plain TCP or UDP direction, which keep
out only a decrypted sibling, retire nothing on their own. What the scan does
retire on a change that may have let the sibling in, but did not -- the
sibling refused for something else besides, or decrypted and still kept out --
is offered once more, and its sibling refused as before.

Linux offers a flow's two directions back to back, each in a callback of its
own, so a strip can be refused under the old answer -- first, where the
connection was opened from beyond the tunnel -- and the scan run before its
insert is admitted, finding nothing to retire. Each such refusal of a
direction nothing offers again is recorded, by its generation's handle, with
the scans run so far (`ft_tc_held`), and the sibling's admission asks after it
(`ft_tc_held_admitted()`): a scan since the refusal, the refused direction
still not installed and let in now, and the generation is retired then,
counted the same way. A record is spent at that admission, and goes when a
scan retires the generation or Linux deletes it; past those, the oldest of the
256 goes first. While none is held, which is always where no such refusal is
made, admission and deletion search nothing.

A netdev chain counts the same as tc here. An nftables chain at a device's ingress
hook ahead of the flowtable's (priority 0, `flowtable/src/render.c`) -- a rate
limit dropping at -10, say -- or at its egress hook, or a netfilter BPF program
at either, runs on every frame of a direction Linux carries and on none the
classifier forwards. So each pass also asks every device what its netdev hooks
hold, as the bridged and multicast learners ask of their ports, and publishes
it beside tc's answer: at ingress any entry but a flowtable's
(`ft_dev_nf_ingress_hooked()`, `FT_TC_NF_RX`), and whether one sits ahead of
the last flowtable's hook (`ft_dev_nf_ingress_ahead()`,
`FT_TC_NF_RX_AHEAD`); at egress, where no flowtable hooks, any entry at all
(`ft_dev_nf_egress_hooked()`, `FT_TC_NF_TX`, as `cdx_wg_can_tx()` asks it).
A flowtable's entry is told apart by type (`ft_nf_hook_is_table()`): from
6.17 on, which labels it `NF_HOOK_OP_NFT_FT`, only that label marks one, and
an untyped entry or one of a type added later counts as a chain; before, which
labels it nothing, only an nftables chain or a netfilter BPF program counts
as a chain, the types `nfnetlink_hook` tells apart.

Where the chain sits matters at ingress only. The hook runs its entries in
priority order, and the flowtable's takes every packet of a flow it forwards,
so a chain after it never sees a packet of a direction the software fast path
carries: for that direction's way in only a chain ahead of the last
flowtable's hook on the device counts. ASK declares one flowtable; where a
port carries more, a chain between two of them counts, as the flow may be the
later one's, which the earlier one passes on. Every other direction -- one
arriving through a tunnel, whose outer packets pass the flowtable's hook to
the stack; one an SA decrypts; any while an xfrm policy keeps the fast path
out of use; a translated one -- meets a chain anywhere on the hook, and so do
the bridged and multicast learners' frames, which never meet the fast path.
At egress nothing is skipped: every frame Linux sends through the device,
the fast path's own transmissions among them, crosses the hook, so any entry
there counts whatever its priority.

Admission, its refusal before RTNL (for the arriving port) and the recheck
also read those hooks off the devices directly (`ft_nf_side()`), not only
from the sample: the sample is retaken about once a second, and not at all
while its allocation fails, so a chain registered since would otherwise go
unseen meanwhile. Such a read refusing for a chain the sample does not show
records the device and asks the sample's worker for a pass at once
(`ft_tc_unseen()`): the pass judges what it lets go of against the answer it
replaces with those records added, so a chain removed before any pass saw it
still lets go of something, and the sibling scan retires the installed
sibling of a direction nothing else offers again. Past eight recorded devices
the pass takes every device to have had one; a device unregistered since lets
nothing go, the directions through it having gone with it. While the last
pass could not allocate its sample, a refusal records but asks for no pass,
which would take RTNL at the refusals' rate; the pass already due reads the
record.

A device's hooks are read directly only for a hook whose netfilter static
key is on (`ft_nf_hooks_live()`). On a bound port the flowtable's own hook
keeps the ingress key on, so the way in of a direction the fast path carries
costs one read of the port's ingress hook list, and the way out costs nothing
while no device has an egress hook. The core publishes a new hook's entries
before it turns its key on, so a chain registering at a hook nothing else
uses -- in practice an egress chain -- is missed by the direct read for that
moment, and seen by the worker's next pass, which reads every device whatever
the keys say, about a second on. The retire and sibling scans and the log
go by the sample. An ingress chain keeps every direction arriving on the
device that meets it in software, whatever its protocol: no hardware police
replaces it. An egress chain keeps every direction leaving through the device
there. A chain added under an installed direction retires it within a second,
and every bridged pair through the device with it; once removed, the next
offer is admitted. Both count as `tc_refused` and `tc_invalidations`, and the
log says which device runs or no longer runs one, and whether an ingress one
is ahead of the flowtable or after it.

A chain used only to count on a port the rig offloads through therefore takes
the flows it counts out of hardware. The rig tests count what Linux receives
or sends on a port with a capture on the DUT instead
(`tools/tests/_dut_capture.py`), whose tap registers no hook.

Three costs are accepted. The retire scan walks every installed direction with
bottom halves off, but only after an answer tightened. The sibling scan holds
the backend transaction across the directions through a device whose answer
let go of something, but only then. And RTNL held for the walk, about once a
second, is RTNL an admission's trylock can lose meanwhile: slightly more offers
answered busy.

The bridged learner reads the same sample for a pair's ports and the devices
below them, every filter counted: no flower profile is bound to a pair, and the
port's rate limiter meets only a pair's TCP, UDP and ESP frames. Both multicast
learners ask tc themselves, outside the transaction, so a qdisc that shapes now
keeps a group in software as a filter did (refused-tc).

cdx's WireGuard fast path decides each frame in softirq, and reads the same
answers for the DPAA ports it uses: the worker hands cdx every device's answer
each pass (`cdx_wg_tc_note()`, `cdx_wg_tc_publish()`), A462. The seal and the
decrypted-inner forward put frames straight on a port's forwarding queues, so a
port tc runs on as it sends keeps both on the slow path (`cdx_wg_can_tx()`), and
so does a netdev chain on the port's egress, which cdx reads off the port per
frame. A steered peer datagram is taken off the port's receive queue, past its
tc ingress, so while tc runs anything on what the port receives -- every filter
counts, a steer being no routed direction -- or a netdev chain hooks its
ingress beside ASK's own flowtable (`nf_flow_table_ingress_chains()`), it goes
to the port's own receive (`cdx_wg_rx_tc()`). The raw forward stands in for the
WireGuard device's whole receive path, so the device has a flowtable to forward
by only while no generic XDP program, no tc and no netdev chain runs ahead of
the table's hook (`nf_flow_table_ingress()`, patch 180). No answer stands --
and the fast path uses no port, either way -- before the first pass, for a port
the last pass did not note, and once the sample is forgotten: nothing left to
use it, no memory for a pass, or the adapter unloading (`cdx_wg_tc_forget()`).
With SQM on the WAN this keeps every upload frame of a tunnel on the seal's
copying slow path: admission judges a direction up to the WireGuard device and
cannot name the port WireGuard will seal it out of (`cdx_wg_seal_slow()`).

Two offloads build a packet the router itself sends in software: the WireGuard
seal's outer IPv4/UDP packet and the outer header a 6o4 or 4o6 direction's
insert writes. In software each crosses the router's output and postrouting
hooks (`ip_local_out()`), where a rule can drop, mark, translate or reroute
it; offloaded, neither does. So both are allowed only while every rule there
would let every such packet through untouched, judged from the rulesets by
patch 148's walks asked about a local stream -- addresses, protocol, ports,
devices and mark known, length, payload and ECN bits not -- as later packets
of the outer conntrack entry, which is looked up: none, one its first packet
translated (a masquerade that chose another address or port), one with a
helper, or a netfilter BPF program at either hook keep the offload off
(`ask_flowtable_outer.c`, A472). Counters and log rules are not effects, as
for the multicast walk. Only what is typed at those hooks is read --
nf_tables', x_tables' and BPF programs, with conntrack's own and NAT's, which
a later packet of an entry meets to no effect. Anything else registered there
is neither walked nor refused: IPVS (`ip_vs_local_request4()` and its kin,
which could send the outer packets to a virtual service's real server) and a
security module's netfilter hooks (SELinux's or Smack's, which could drop
them under labelled networking). The offload takes it that the router runs
neither; one that does keeps WireGuard and the tunnels off its fast paths.
A walk under which nftables commits or x_tables replaces a table is no answer,
and is tried again, up to four times, since such a commit -- an fw4 reload, a
set element a resolver adds -- need not touch the outer packets at all.

For WireGuard the seal asks of every packet, with the header it would write
(`cdx_wg_may_send()`, patch 180); each header is noted in one of 64 slots, a
worker judges every noted one every 250 ms while a WireGuard device is
registered -- again once its ruleset moved or its answer is a second old,
pushing the outer entry's timeout out as the offloaded packets would -- and
hands cdx the answer with the ruleset it holds under: nftables' commit
counter, x_tables' change count and the four hook lists (prerouting, input,
output, postrouting), which the seal compares with the live ones per frame.
A declined frame takes the device's own transmit (`cdx_wg_seal_slow()`). That
worker is process context: under a saturating download its passes started up
to 3.2 s late as nice-0 work on the shared unbound queue and 2.2 s late on
cdx's control queue (below), while an answer lasts three seconds, so a frame
does not wait on it: one whose answer stands
no more -- a header just noted, a commit, its age -- or is half its three
seconds old judges its header itself, from softirq (`cdx_wg_outer_rejudge()`),
one frame a header at most every 20 ms, and goes by what it found; the frames
meanwhile go by the answer standing (the steer side below says more). A walk
that found no outer conntrack entry, or no memory, is no answer from a frame.
A frame that gets no answer is declined and asks the worker for a pass at once
(`cdx_wg_outer_judge_on()`), at most fifty a second. A rule that comes to act
on the outer packets holds them from the first frame after its commit. An
answer's age runs from when its walk read the facts, not from when it was
kept, so one a starved worker keeps late lives no longer for it; and an answer
walked before the one a slot holds, or three seconds ago, is refused. While a
policy covering the tunnel's outer addresses, or a blocking default, stands
(`xfrm_flowtable_out_plain()` on the outer pair, UDP, the mark and the port),
the seal declines the tunnel's packets without asking the adapter:
WireGuard's send applies such a policy (its route lookup), and the fast path
does not. A policy selecting other flows -- another site's IPsec tunnel --
leaves the seal alone. Each header's slot keeps the answer while the
namespace's policy generation stands (`xfrm_flowtable_genid()`), so a policy
change is seen by the next packet.

For a tunnel, admission asks (`outer_refused`) and the recheck of an installed
direction asks on every offer and counter pass (`outer_invalidations`), the
answer kept per tunnel while its ruleset stands and for a second at most. The
insert has no per-frame check: after a commit that adds a rule acting on the
outer packets the hardware keeps sending past it until the next counter pass
retires the direction -- `stats_ms` later at most, a second by default and up
to half the flowtable timeout (fifteen seconds at the default thirty) if
raised; with `stats_ms` at 0, until Netfilter's own counter request for the
flow, every three or four seconds at the default timeout. Those bounds hold
only while the counter pass runs on time (`ft_stats_work`): under a
saturating WireGuard download it started up to 2.7 s late as nice-0 work on
the shared unbound queue (A504), and 1.5 s late on cdx's control queue, at
high priority (below), while the portals' poll ran in softirq; polled from
threads, a task at that priority waits milliseconds under the same load
(A506). Nothing tells the
adapter of a commit, so no pass can be asked for on one. A commit
under every walk of a recheck keeps the direction for that pass while the
tunnel's last answer, one that cleared it, is under five seconds old. So in a
stream of commits that never lets a walk finish, a drop rule committed among
them is sent past for up to those five seconds and one recheck interval more:
under six seconds at the default `stats_ms`, under some nine with `stats_ms`
at 0, under some twenty at fifteen seconds. The outer conntrack entry is
generic to conntrack, ten minutes, and the hardware's packets never reach it:
each pass that finds a direction's packets, inserted or stripped, pushes it
out, as they would have (`ft_tunnel_outer_used()`), so a long-lived tunnel is
not retired, and its directions refused for a second, each time the entry
runs down -- a one-way download included, whose idle insert's recheck would
otherwise find the entry gone and retire the flow, strip and all.

The other way is the mirror (A498). A WireGuard peer's datagrams and a 6o4 or
4o6 remote's outer packets arrive on the port and, in software, cross the
router's prerouting and input hooks on their way to WireGuard's socket or the
tunnel device, where a rule can drop, limit, count or mark them -- a firewall
confining who may reach the router, a policy blocking one peer. cdx's steer
takes the peer's from the port straight to WireGuard, and a direction's strip
removes the remote's outer header in the classifier and forwards what it
carried; neither crosses those hooks. So both are allowed only while every
rule there would let every such packet through untouched, judged by the same
walks asked about an input stream: arriving on the port, no output, later
packets of the same outer conntrack entry -- the reply way round when the
router opened it, so `ct state established,related accept` reads as it does
for the packets themselves, and an ordinary firewall that drops what the
router did not open lets the offload stand. A netfilter BPF program at either
hook keeps it off, and IPVS's (`ip_vs_remote_request4()`) and a security
module's hooks there are neither walked nor refused, as at output. Netdev
ingress chains and tc on the port stay the offloads' own concern
(`cdx_wg_rx_tc()`, the tc sample). The ruleset an answer holds for takes in
prerouting's and input's hook lists beside output's and postrouting's: a change
on either side asks both ways again.

A steer goes in only on an answer that clears its tuple
(`cdx_wg_steer_hooks()`). A new tuple has none standing, so the worker has the
adapter judge it there and then (`ft_wg_outer_judge_now()`) and installs in the
same pass, as it did before the hooks were asked: waiting for the adapter's
worker and then the tick its answer kicks put three work items and a second
take of the flowtable transaction in the way, some two seconds under a
saturating download -- every frame of the peer's on the miss path meanwhile,
tens of thousands at line rate. With an answer that holds it, or none to be
had -- no adapter, a ruleset moving under every walk -- the tuple waits held,
counted as `steers_held` in `/proc/cdx_wireguard`, and the tick installs it
once an answer clears it: its own judgement each second, or at once on the
adapter's worker's, which kicks the tick. Each steered frame asks the answer
again, under the ruleset in force (`cdx_wg_may_receive()`), and one declined
takes the port's own receive, which crosses the hooks, so a rule that comes to
act on the peer's packets holds them from the first frame after its commit;
the tick then takes the steer's entry out and keeps its tuple, held until a
later answer clears it, and its queue, whose frames go to the stack meanwhile
and which the next install feeds again: only a steer's end tears its queue
down, never the hooks coming and going, and that teardown waits until no
CPU's portal holds anything of the queue (`qman_portals_quiesce()`, A442).
While a policy covering the tunnel's outer addresses, or a blocking default,
stands (`xfrm_flowtable_in_plain()` on the peer's pair, UDP, delivered
locally), its steer is held without asking the adapter and each of its steered
frames takes the port's own receive: the socket's receive applies such a
policy (`xfrm4_policy_check()`), and the fast path does not. "Delivered
locally" means the local route's device, which that check matches a policy's
`dev` against: loopback, unless the device that holds the router's address is
a VRF master or enslaved to one, and then that master (`ip_rt_get_dev()`; for
IPv6, `ip6_rt_get_dev_rcu()`, which keeps loopback for a link-local or
multicast address held on a slave) -- which a route leaked across VRFs can
make a VRF the port is not in, so nothing read off the port names it.
So any l3mdev (VRF) master in the port's namespace holds every steer and seal
of its tunnels (`cdx_wg_vrf()`), the port enslaved or not: Linux runs an
enslaved port's received packet past prerouting a second time, and past input,
with the master as its device, and a sent one past output and postrouting with
the master (`drivers/net/vrf.c`), which the adapter's judge does not probe; an
unbound WireGuard socket takes a VRF's packets only with `udp_l3mdev_accept`
set, which the steer's owner check does not read; and a port in no VRF may
have its peer's packets delivered on a master by a leaked route. cdx counts
init_net's VRFs afresh under RTNL whenever one registers or unregisters
(`cdx_net_l3mdev()`), and says any other namespace has one; frames and the
tick read the count, so a VRF made or removed is seen by the next frame and
tick. A port outside init_net is held the same way (`cdx_wg_foreign()`): a
WireGuard device moved into init_net keeps its socket, and its outer packets,
in the namespace it was made in, whose devices and routes cdx does not follow.
Every 6o4 and 4o6 tunnel is held while init_net has a VRF (below).

So is every steer while an upper device has registered a receive handler on
the port (`cdx_wg_rx_handled()`): an ipvlan in any mode, a macvlan, a bridge or
bond the port is a port of. Linux offers every frame the port receives to that
handler before IP sees it (`__netif_receive_skb_core()`), and the handler may
keep it, hand it on as another device's or pass it with copies made. An ipvlan
in l2 or l3 mode takes what is addressed to a slave's address
(`ipvlan_handle_mode_l3()`), and one in l3s mode routes it as that slave and
has input see it there (`ipvlan_l3_rcv()`, `ipvlan_nf_input()`); a macvlan
takes what is addressed to its MAC, all of it in passthru mode
(`macvlan_handle_frame()`), and ARP, answering for every local address by
default, may have given out a macvlan's MAC for the router's own. The socket,
its policy check and the rules that take the peer's packets are then another
device's, and only the handler knows which frames it keeps: a handler holds
every steer on the port, whatever address its slaves hold. The handler is read
off the port per frame and at the tick, as it comes and goes with no event the
steers hear and an ipvlan changes mode with none at all. The seal is not held
for it: sent packets meet no receive handler. Tunnels are held for one on
their outer path the same way (below).

What this keeps in software, in practice, is a WAN port something else rides:
a macvlan for an IPTV or VoIP service with its own MAC and DHCP lease, a
container runtime's macvlan or ipvlan network on the WAN port (Docker's
`macvlan` and `ipvlan` drivers), a second WAN address through a macvlan.
Each of those can be handed a frame addressed to the router -- ARP may answer
for the router's address with the macvlan's MAC, an ipvlan slave may hold an
address the steer's tuple names -- and only the handler knows which frames it
keeps, so the download of every tunnel on that port takes Linux's receive
while one is there. A bridge on the LAN is not such a case: the steer's port is
the one the router's own address routes out of, which is no bridge port. A
WireGuard tunnel over a VLAN WAN has no fast path to hold, since the route's
device must be a DPAA port; for a 6o4 or 4o6 tunnel over one, the 802.1Q
device takes its tagged frames before the port's handler is asked.

The log says why a steer is held as it is held, and again when the reason
changes -- the hooks, a policy, a VRF, the port's namespace, a receive handler
-- never once a tick. Held frames leave no trace per frame, so cdx's log says
once that the seal, the steers and every tunnel stay in software, as the first
VRF appears (at load, for one already there), and once as the last one goes; a
VRF whose registration a later notifier refused is listed and unlisted in
turn, so the two lines can come as a pair for a VRF that never stood. It says
once, naming the port, that a port outside init_net keeps its seal and steers
in software, as the first frame is held for one, and again after a port has
moved since.

A steered tuple skips the exception policer (`CDX_EXPT_ETH_RATELIMIT`), and
WireGuard checks a datagram's tag before anything else, so the check is the
cost: anyone who sends from a peer's tuple on the port, with a receiver index
they saw, had a full ChaCha20-Poly1305 tag check made per frame at port rate.
Each datagram `wg_fastpath_open()` refuses once it found the keypair its
receiver index names (`WG_FP_CONSUMED`: a forged tag, a replay, an inner
packet it cannot take or whose source AllowedIPs refuses) now counts against
the steer's queue, counted as `refused` in `/proc/cdx_wireguard`; an accepted
datagram costs one extra flag read. At 8192 refusals in a second
(`CDX_WG_STEER_REFUSED_BURST`, `cdx_wg_rx_refused()`), and at least four times
what the queue authenticated -- counted as WireGuard accepts each datagram,
before any send can fail -- in that second or the one before, as the inline
tick records it once a second (`cdx_wg_rx_rate()`), the tick, kicked at once,
removes the entry and the queue; the tuple goes back to the policed miss path
for ten seconds (`CDX_WG_STEER_QUARANTINE`, QUARANTINED). One log line says so,
and the device counts it (`steers_quarantined`, cumulative;
`steers_quarantined_now`). Until the tick gets the transaction -- however long
a contended one keeps it waiting -- the tripped queue hands what it holds to
the port's own receive without asking WireGuard, at the exception policer's
rate, the excess dropped (`cdx_wg_rx_tripped()`): the rate and burst are the
punt profile's as configured, read at the queue's install and again each
second, in packets, or in bytes when the profile meters bytes. The bucket
refills by the monotonic clock in nanoseconds, read under the queue's lock
and credited only forward, and holds the burst or a tick's worth of the
rate, whichever is more, so NAPI's batches get the rate whatever HZ is. The
real peer keeps its share of the policer's rate, and the wait costs about
another policer's worth of CPU -- a second passes at most the rate and
max(burst, rate / HZ) more: it is bounded by the policer's rate, not by how
long the transaction is held. With no punt profile there
is no rate to meter by, and the tripped queue drops all it holds, said once
in the log: failing closed, as passing everything would bring back the
unbounded wait.

The slot keeps the tuple for the quarantine, so the seal does not note it
meanwhile, and keeps the tunnel's authenticated rate too. When the quarantine
ends the tuple goes through the normal install checks again (a hold still in
place keeps it out) and gets a new queue seeded with the kept rate, until its
first full second measures its own (A535). A queue starting at zero would
weigh the first window of a sustained flood against no traffic at all, and a
busy tunnel that a flood tripped once would be tripped again by a far smaller
one at every quarantine's end. While a quarantine lasts it ignores the holds
above and logs nothing about them; when it ends, a hold still standing -- a
VRF, the port outside init_net, a receive handler on the port, a policy
covering the peer's packets -- keeps the tuple out, logged once as for any
new tuple, until it goes.

A real tunnel almost never trips this: frames on a rekey's next or previous
keypair are not opened here, so they are never counted, and what is left --
frames the network duplicated, or older than the replay window's 8128, or
with a bad inner version or size -- stays under the burst even for a whole
window's worth at once. To trip it, a forger has to send four times what the
tunnel authenticated in the last second. A forger at port rate trips it
within a few milliseconds. Keeping it tripped costs one burst of tag checks
per quarantine -- 8192 at about 3 us each for a full frame, about 25 ms of
CPU per 10 s -- plus, while the tick waits, what the exception policer's
rate lets through for that long; against a light tunnel it keeps the peer's
traffic on the policed path while it goes on: the trade for bounding the CPU
a forger can take. One who stays under the burst costs at most about 25 ms of
CPU a second, about what the exception policer lets reach the CPU. With the
default knobs what is counted is a contiguous, option-free, unfragmented,
non-CE data message of 52 bytes or more on the current keypair. A forged frame with a CE mark, IP options, a
fragment, a payload under 52 bytes, scatter/gather, or a non-current
keypair's index -- and any frame a queue gives WireGuard's own receive
(`wg_rx_raw=0`, or `2` with `wg_rx_spread=0` and one tunnel) -- is checked
there, which tells cdx nothing, and is not counted (issue A535).

No WireGuard queue is held active (`cdx_wg_fq_opts()`). A held queue is in no
work queue while its portal holds an entry of it, and the portals' prioritized
dequeue never picks it there: it gets at most three of the ring's fifteen
entries a turn while queues not held fill the rest. With the per-CPU seal
queues held, against a tunnel's steer queue, whose download frames every
portal takes, two tunnels both ways (`test_rate[2T-bidir]`, KASAN) moved
uploads of 2-86 Mbit/s against downloads of 400-500; not held, on the same
boot, 277-410 against 111-230, the split from before the hold (A508). The
teardown needs no hold: it waits out every portal for every queue, as it must
for an ordered one, whose spread over the portals a hold would undo. Four
tunnels both ways still leave the KASAN image's downloads a few tens of Mbit/s
against some 250 up, as before the hold (A502): its CPUs cannot seal and open
at once at that rate. On the PERF image every shape splits evenly -- one
tunnel 2.4/2.1-2.2 Gbit/s up/down, two 0.96-1.36/0.84-1.30, four
0.43-0.60/0.58-0.66 a tunnel.

An answer is good for three seconds (`CDX_WG_OUTER_TTL`) from when its walk
read the facts, which bounds what it read beside the ruleset: the outer
conntrack entry -- whether there is one, which way it was opened, whether it
saw a reply, its mark, a translation or a helper -- that `ct state` and `ct
mark` rules read, and the device names (`iifname`/`oifname`) rules match --
the port's, and on the way out the WireGuard device's -- which a rename
changes without a commit. Renewing it cannot be left to the adapter's worker:
while the portals' poll ran in softirq its passes started up to 3.2 s late on
the shared unbound queue and 2.2 s late on cdx's control queue under a
saturating download, and the tick's 2.6 s and 1.5 s, past an answer's life,
its frames then sent the port's way; polled from threads, tens of
milliseconds (A506), still no bound a frame can count on. So a
steered frame, as a sealed one does,
judges its own header, there and then from softirq (`cdx_wg_outer_rejudge()`),
when the answer it found stands no more -- a commit, its age -- or is half its
life old: one frame a header, at most once every 20 ms, the rest going by the
answer standing. The walks are made for softirq (`nft_port_dependent()` allocates
without waiting, `nf_xt_port_dependent()` reads under RCU with bottom halves
off, as the packet path does). While the worker keeps its pace it renews an
answer at a second old and no frame walks; a commit costs one walk a header
rather than a wait for the worker. Any judge's answer -- the worker's, a
steer's, a frame's -- is kept only while the ruleset it was judged under is in
force and no answer walked later is already there, so neither a walk a commit
overtook nor one a starved worker keeps late displaces another's answer. The
frames a steer took past the hooks push the outer entry out
when the header is next judged by the adapter's worker or by a frame, as they
would have; a steer's own asks do not, so the entry of a tunnel that falls
silent still runs down.

A strip is refused at admission and retired by the recheck on every offer and
counter pass (`outer_refused`, `outer_invalidations`), exactly as an insert
is, its answer kept apart from the insert's -- and with the insert's window: a
rule committed against a strip's outer packets is taken in past until the
next counter pass, `stats_ms` later at most while that pass runs on time;
under a saturating download it started up to 2.7 s late on the shared queue
(A504), and 1.5 s late on cdx's control queue while the portals' poll ran in
softirq (A506).
The tunnel's insert goes with
it, refused and retired while the strip is held: nothing offers a strip again
but its insert's software traffic (`ft_software_reoffers()`), so an insert
admitted alone would keep the connection's download in software for its life,
long after the rule went. Held together, the upload stays on the software fast
path, whose refresh offers the flow about once a second, and the first offer
after the rule goes takes both directions in.

A VRF takes a tunnel's outer packets past what the hardware's insert and
strip skip and the outer hooks' judge does not probe. A lower device (a VLAN,
a ppp unit, a bridge) enslaved to one has them cross the master's prerouting
and input, or output and postrouting (`drivers/net/vrf.c`). With the port and
the lower device in no VRF but the tunnel's local address in one a route
leaks into, a strip's outer packet is forwarded there -- the forward chain
and the forward policy check (`ip_forward()`, `xfrm4_policy_check()`),
postrouting out of the master, `vrf_local_xmit()`, then prerouting and input
with the master -- before the tunnel takes it; a 4o6 one's inbound policy is
then matched against the master, not loopback. So while init_net has any
l3mdev master (`cdx_net_l3mdev()`), both directions of every 6o4 and 4o6
tunnel -- the strip and, as above, its insert -- are refused at admission
(`ft_tunnel_vrf_held()`) and retired by the recheck; a VRF registering has the
retirement worker's next walk retire them as well, and once the last is gone
the next offer takes both in. Without a VRF a 6o4 strip asks no inbound
policy: Linux checks none on its outer packet (`tunnel64_protocol` has
`no_policy`, and `ipip6_rcv()` checks none).

A receive handler on the outer path holds a tunnel the same way, for the
reason it holds a WireGuard steer (above): an ipvlan or a macvlan on the port,
on a VLAN device below the tunnel, on the bridge below it or on the device
below a session may hand the outer packet on to another device -- a slave
holding the tunnel's local address, a macvlan whose MAC ARP gave out for it --
before IP sees it, where the strip would forward what it carries regardless.
While any device the outer packets cross between the port and the tunnel
carries one, both directions are refused at admission and retired by the
recheck (`ft_tunnel_rx_handled()`); the upper's linking retires an installed
direction as any upper change does (`NETDEV_CHANGEUPPER`), and the next offer
after the upper goes takes both in. A bridge port's handler is the bridge's
own, which the walk crossed, and holds nothing; nor does the port's when an
802.1Q device on it carries the tunnel, which takes its tagged frames before
the port's handler is asked (`vlan_do_receive()`). A refusal leaves no line in
the log; `rx_handler_refused` counts them.

What remains:

- a police filter is sampled at admission, as the conntrack mark is: one added
  after a direction was installed does not reach it until the direction is
  readmitted, and adding the filter retires nothing;
- an offloaded SA's inbound ESP is decrypted by SEC and reaches the classifier
  on the offline port, so it never crosses an ifb on a ppp device above the
  port, whatever is decided for the flow inside it;
- an ingress filter on a device above the port -- SQM's ifb on `pppoe-wan`
  first of all -- shapes a download only while Linux takes it up the slow
  path: with no policy configured, it shapes nothing in software or hardware.
  That is Linux's fast path, which the hardware follows rather than corrects
  (`flowtable_qos_software.py::test_sqm_on_the_session_follows_linux`);
- a matchall police on the port meters a tunnel-mode direction an SA decrypts
  twice in software -- the ESP, then the inner packet, which decapsulation
  hands back to the same port's receive path (`xfrm_input()`,
  `gro_cells_receive()`) -- and once in hardware, the ESP alone. The rate
  limiter is left to admit such a direction rather than refuse it to repeat
  the second count.

## References and directional resources

| Object | Lifetime |
| --- | --- |
| Binding | Owns one ingress-device reference until callback release |
| Installed direction | Owns egress-device, neighbour and shared-handle references |
| Shared invalidation handle | Reference counted; retains no flow, conntrack, route, table or namespace pointer |
| Retained table pointer | Identity only outside the setup callback; setup borrows the live table to check emptiness |
| Hardware owner | CDX retains it until synchronized removal, its datapath restart, or safe teardown |
| Provider module | Pinned by the adapter's imported symbols throughout load, use and exit |

Each hardware match has a private encoding entry, synthetic twin and embedded route.
A 4o6 receive direction owns two matches for its supported outer-header forms.
They never join legacy connection/route hashes, ageing or CMM notification paths.
The hardware match includes the ingress tuple and first-header fields that
distinguish ordinary traffic from a tunnel's outer endpoints and protocol
([tunnels](tunnels.md#the-two-halves)). For NAT the twin is the inverse
translated tuple. The [NAT guide](nat.md#mapping-and-dependencies)
defines mapping validation and dependency addresses.

Netfilter visits every bound device with each offer, counter read and deletion,
and only the direction's ingress can own anything of it. Patch 140 names that
ingress for every command (`nf_ingress_ifindex`, context version 9), so the
other devices answer as finding nothing -- offers declined, no counters, nothing
deleted -- before RTNL or the backend transaction.

A direction reports success only after insertion. An offer for a direction
already installed in the same generation is answered from its entry (below);
one that arrives while a global latch is pending goes through admission, which
takes the entry out if it no longer parses and replaces it if it parses
differently. A reused cookie is refused while the entry under it belongs to
another generation that is still valid, so a delayed offer of an older
generation never replaces a live one. An entry of a retired generation under
the cookie is dead -- a cookie is reused only once its flow is freed, and a
flow is freed only torn down -- and goes to the offer first, as a retired key
holder does below; a deferred deletion's record holds the old handle, so it
never mistakes the new entry for it. A hardware key another entry holds for
an owner that still wants it is refused -- a translated session, another
connection on the tuple Linux has not torn down yet, the same generation under
another cookie -- since the classifier keys on the physical ingress port and
the tuple alone and two entries cannot share one. A key held for a retired
owner goes to the offer instead, unlinked and
proven out of the classifier before the new entry goes in: above all the
previous generation of the same connection, whose handle Linux's teardown
invalidated before the conntrack could pass to the new one (patch 142), and
whose own deletion -- the next GC pass, the delete workqueue, a deferred
deletion's retirement run -- would otherwise keep the new direction in
software until it landed. A late offer of that previous generation carries
its invalid handle and is refused, so it never takes the key back. Capacity or
unsupported-direction refusal can leave the other direction accelerated.
`[HW_OFFLOAD]` is not proof of a pair.

The periodic offer of a partially offloaded flow includes its installed
direction, and that offer is answered from the entry without RTNL or a new
walk. Nothing it describes can differ from what was installed without the
generation being retired first: the rule is built from the flow's tuple,
destinations, session and tunnel records and MTU, all fixed for the
generation, and what those resolve through -- routes, neighbours, device MTU,
address, link and uppers of every device the path names or crosses, bridge
forwarding state, tunnel parameters, egress queues, SAs -- retires it by event.
A fully offloaded flow, which is never offered again, relies on exactly that.
The conntrack mark and a police filter are sampled once at admission, as for
any offloaded flow ([QoS](qos.md)). What no event reports is rechecked on the
offer: the two borrowed routes, as before any parse, and the IPv6 ingress MTU
and bridge output hooks, as on every statistics pass. The policy generation is
not: the offer carries the flow's creation generation. The entry has been
watched since it was published, and from then on a policy change retires it
only if the changed policy's selector can match one of its tuples.
A newly registered bridge `LOCAL_OUT` or `POST_ROUTING` hook retires a
generation with an egress bridge. A pending global latch sends the offer
through admission as before.

An offer that loses `rtnl_trylock()` is declined with `-EAGAIN` and counted as
busy. Where software will offer the direction again it retires nothing: the
fast path forwards the direction and offers the flow again within about a
second, and an installed direction keeps its hardware entry. Two kinds of
direction are never offered again by their own traffic, and for those the busy
generation is invalidated instead, so that native GC and fresh traffic retry
both directions through the same table -- otherwise an installed sibling, whose
own traffic no longer reaches software, would keep the partial pair alive from
hardware statistics indefinitely:

- every direction while an xfrm policy or blocking default is configured, since
  the flowtable hook then hands every packet of a table with hardware handles
  to the normal stack, which never offers an existing flow again;
- a direction arriving through a tunnel (4in6, 6in4), whose tuple names the
  port below the tunnel, where the fast path sees only the outer packet and
  cannot parse it.

Visits to the other bound ports' callbacks, which native work makes for every
direction, are neither refusals nor RTNL users: they are answered first,
counted nowhere, and cannot invalidate a successfully installed direction.

Two more refusals clear by themselves and are retried by retiring only that
generation. Admission allocation failures do so whatever the direction:
adapter entry and hardware-owner `-ENOMEM`, and genuine native admission
work/rule/action allocation failures, invalidate the opted-in generation,
because memory pressure is when a retry a second later is least likely, and
where nothing offers the direction again hardware activity in its installed
sibling would keep the partial pair alive. A hardware key a live generation
still holds (`-EEXIST`: one Linux has not torn down yet, such as another
connection on the tuple whose conntrack is dying, which the GC tears down and
queues the removal of within a pass) retires the generation only for a
direction nothing offers again. A key a torn-down generation holds never
refuses: it goes to the offer (above).
Capacity (`-ENOSPC`) does not: a readmission would compete for the same full
table, and the installed direction is worth more than a flow churning through
it. Nor does a neighbour the adapter cannot use. For a routed direction Linux
builds neither direction's rule unless that neighbour is valid, so what reaches
the adapter is a change racing the offer or a state it never accepts, and
retiring on the latter would readmit forever. A tunnel's egress is the
exception, because Linux resolves only the tunnel device's own NOARP neighbour
and never the outer next hop the adapter checks: an outer neighbour still
resolving waits for the next offer, and one that resolved to another address
than the walk recorded at flow creation is stale for the whole generation and
retires it (`-ESTALE`, as a changed source address does;
[tunnels](tunnels.md#what-stands-in-for-the-neighbour)). Native work already pending and failed
statistics/deletion work allocations retain their normal semantics;
unsupported match/action construction is not treated as memory pressure.
See the [failslab recovery contract](resilience.md#allocation-failure-recovery--2026-09-21).

## Execution contexts and lock ordering

Backend begin/end transactions use the CDX control mutex to serialize hardware
operations and adapter state. Backend calls never call back into the adapter.
Native rule callbacks run in workqueue context; binding release runs after the
flow block excludes callbacks.

The required ordering and wait boundaries are:

- Indirect UNBIND takes the flowtable write lock before a backend transaction,
  protecting the callback-list move as well as Netfilter's later free.
- Admission and fatal recovery try RTNL inside a transaction. They never wait
  for RTNL while holding that transaction; RTNL holders can flush native work
  whose callbacks need the same control mutex.
- Configuration and final CDX shutdown acquire RTNL and try the control mutex.
  On contention they drop RTNL, wait for and release the mutex, then retry.
  Shutdown stops its timer before releasing both locks between cleanup retries.
- Netfilter work flushes always happen outside a backend transaction.
- Notifiers inspect immutable dependencies under `ft_watch_lock` -- through an
  index or record, never by walking every flow -- latch invalidation or note
  a route or policy change, and queue work. They never start a backend
  transaction, with
  one exception: a port's `NETDEV_GOING_DOWN` takes every direction and
  bridged pair through the port out of the hardware itself, a batch per hold
  of the transaction, under the RTNL the event arrives with. Nothing holding
  the transaction waits for RTNL except by trying, so a holder of RTNL may
  wait for the transaction. A binding's release at unregistration, a tc
  change's egress drain and Netfilter's own `NETDEV_DOWN` flush (its
  callbacks take the transaction) already do.
- Neighbour callbacks nest `ft_watch_lock` inside the neighbour lock. No path
  takes a neighbour lock or begins a transaction while holding the watch lock.
- tc is asked only under RTNL and outside the transaction. A step of a filter
  block's walk can put the last reference to a classifier a concurrent delete
  unlinked (flower and matchall delete without RTNL), and its destroy can
  drain the port's egress, which takes the transaction: a walk inside it
  deadlocks on the control mutex. `ft_dev_tc_soft()` asserts as much under
  lockdep (`cdx_ft_assert_not_held()`). The multicast workers ask before they
  take their own locks; routed admission and the bridged learner, which decide
  inside the transaction, read the sample `ask_flowtable_tc.c` takes instead.

Binding and dependency publication/removal follow this same exclusion. An empty
binding still watches its device, and installed egress dependencies are watched
even if that device has no ingress binding. Unrelated devices are ignored.

Every work item that puts the hardware in line with what Linux decided runs on
cdx's control queue (`cdx_ctl_wq`): all of the adapter's -- offers made again,
the counter pass and its rechecks, retirement, the learners -- and cdx's
WireGuard steers and their tick, the restart after an unproven deletion and a
policer rewrite not yet confirmed. The control queue is unbound and
`WQ_HIGHPRI` (nice -20), in a pool only high-priority unbound queues share: an
item takes its CPU at the running task's next preemption point.

A saturating download keeps every CPU receiving. Each CPU's QMan portal is
polled by a NAPI thread of its own, `napi/qportal<cpu>-0`, pinned to that CPU
and scheduled with every other task at nice 0 (`qman_create_portal()`), so the
control queue takes its CPU from the poll at once. The poll used to run in
softirq at the exit of the portal's interrupt, on top of whatever task the
interrupt found, whatever its priority: with four WireGuard tunnels' downloads
saturating the KASAN image a nice -20 task got no CPU for the whole 30 s
transfer, and on the PERF image the control items started up to 3.4 s late on
the shared queues and 2.2 s late on this one (the WQLAT diagnostic), a steer's
install among them, its tunnel's frames on the miss path meanwhile (A456).
Threaded, under the same transfer, a task woken every 10 ms came at most 6 ms
late at nice -20 and 4 ms at nice 0 (A506,
`flowtable_wireguard.py::test_process_context_under_download`). Neither lock
lends a nice-0 holder of the transaction or RTNL a waiter's priority, and a
worker the pool adds still comes from kthreadd, at nice 0.

The control queue has no rescuer: with one, a flush of an item on
it would wait on the whole queue as lockdep sees it -- the egress drain
flushes the retirement under RTNL, which the tc sample and the learners take
on it -- and the invalidation's and the stopped-port sweep's flush of
Netfilter's own queues would warn. An item that cannot have RTNL or the
transaction by trying comes back after a while, never at once, or at nice -20
it would spin on the holder's CPU. Work that only frees, samples counters or
refills a pool stays on the shared queues (`tools/host_tests/control_queue.py`
names each file and why).

## Dependency retirement and recovery

Selective retirement invalidates a shared handle, stopping Linux's cached lookup
immediately. Hardware retirement is asynchronous; native GC removes the obsolete
generation and fresh traffic can be admitted after resolution. Cause counters
count newly invalidated generations once per handle, not directions; concurrent
causes can coalesce, and a generation Linux tore down first is invalid already
(patch 142), so no cause counts it. Hardware retirement errors escalate to
global recovery.

A port about to stop is the exception: its directions and bridged pairs leave
the hardware, reported and behind a completed barrier, before
`NETDEV_GOING_DOWN` returns. The stop's first act (`dpa_stop()` →
`dpa_update_eth_if()`) marks the port's transmit side down in the record the
microcode checks before it sends, 200 ms before the MAC stops. An entry still
linked that sends to the port then counts each frame it matches and hands the
frame to Linux instead. Conntrack counts the frame again, and the stopped
port's queue drops it.

Measured with 10,000 flows on a production-like kernel:
- **Before:** about 1,400 replies were counted twice when the LAN port went
  down or left the namespace.
- **After:** none were. The close holds RTNL longer by the retirement it now
  waits for, 130–190 ms.

A lost carrier marks nothing down in the hardware and stays asynchronous.

| Change | Scope and recovery |
| --- | --- |
| Neighbour MAC, unusable state or object detachment | Retire dependent generations; ordinary resolution permits fresh admission |
| Committed IPv4 route prefix | Retire generations using the prefix; fresh route lookup permits readmission |
| MTU, going down, carrier loss or MAC change | Retire generations using the device on either side: physical or logical (VLAN, bridge, ppp, tunnel), or one the path crosses without naming it (a VLAN device under a session, a tunnel or another tag, the ppp device under a tunnel), each held while the direction is installed; current port/route state gates readmission |
| Unregistration of a device -- a VLAN device, bridge, ppp or tunnel device, named or only crossed, or a port: bound, or a direction's ingress or egress, an open VAP or WireGuard device among them | Retire the generations using it, leaving bindings and admission up, whether or not a route retirement got there first. A port's are gone by then: the kernel closes a device before unregistering it, in the same RTNL hold, and the close's `NETDEV_GOING_DOWN` took them out (above); nf_tables unbinds a bound port's table before the adapter hears the unregistration. One still bound or a direction's port then, an order the kernel does not deliver, falls to the global latch. A device IPv4 routes lead through -- a routed flow's egress, such as a WireGuard device -- also takes their nexthops with it, and the routes; the built-in nexthop sync below leaves alone what never left by the device |
| Upper-device change on a device paths only cross | Retire the generations crossing it |
| Upper-device change on a port or on a device a flow names -- a port joining or leaving a bridge, a VLAN device made or deleted on it -- or a bridge VLAN membership, filtering or protocol change on a device a flow uses | Retire the generations using it and sweep its software flows (a bridge's on every port of it), preserving bindings and admission; admission derives the new topology afresh |
| Built-in IPv4 FIB nexthop DEL of a route's only nexthop, dead: its device down or gone, its last address removed, its move under an L3 master | Nothing of its own: the route answered only lookups that left by the nexthop's device, and the transition that killed it retires those -- `NETDEV_GOING_DOWN` or `NETDEV_UNREGISTER` every direction through the device, and the flush of the dead route, in the same RTNL hold, its prefix, which also follows the SAs whose peer it held. An IPv6 flow through a device that lost its last IPv4 address stays |
| Built-in IPv4 FIB nexthop DEL of a link-down nexthop (carrier lost with `ignore_routes_with_linkdown`) or of one of a multipath route's nexthops, or nexthop ADD of one lookups passed over (dead, or link-down with `ignore_routes_with_linkdown`) | Retire every generation that looks an IPv4 route up -- an IPv4 flow, a 6o4 flow by its outer route, an IPv6 flow an IPv4 SA encrypts by its next hop, a translated direction by either side -- and ask every SA with an IPv4 peer to follow its path, preserving bindings and admission. A link-down route stays unflushed, and a direction that looked it up need not name its device (an encrypted flow names its SA's); a rebalance or a revived route can move lookups no record names. The device's own `NETDEV_CHANGE` retires what names it, of either family. An ADD also follows a carrier return where the device does not ignore link-down routes, OpenWrt's default, which no lookup saw go: patch 140 marks which ADDs are revivals (`fib_nh_notifier_info.revived`), a multipath member the last rebalance left without a share among them, and one that is not retires nothing. IPv6 routes report their own changes (next row) |
| IPv6 route link transition: a nexthop going link-down or back (carrier, with `ignore_routes_with_linkdown`), a multipath member dying with its device or reviving | Retire the generations using the route's prefix, as for a committed IPv6 route change: patch 140 raises the IPv6 route event from the kernel's own link sync (`fib6_ifdown()`, `fib6_ifup()`) when the change is one lookups see, or when the rebalance it runs gives any member a share or takes one away. A route deleted with its device is reported as it goes |
| `ignore_routes_with_linkdown` changed, in either family, where the value lookups read changes | Retire every generation with an address in the family, as for a 0/0 or ::/0 route change: patch 140 raises that route event from the sysctl (`devinet_conf_proc()`, `addrconf_fixup_linkdown()`) and from an IPv4 interface's `IFLA_INET_CONF` (`inet_set_link_af()`) once every cached route is invalid, the setting moving every lookup whose route has its link down with no route changed (A546) |
| A multipath route rebalanced by a link sync, giving a member a share or taking one away | Retire as for a route change: IPv4's syncs (`fib_sync_down_dev()`, `fib_sync_up()`) raise the 0/0 route event, IPv6's the route's prefix (previous rows). Multipath lookups pick members by the shares the last rebalance set, so a setting changed since moves them only at the next rebalance, which another member's transition may run while reporting nothing of its own |
| Routing rule added or deleted in either family | Retire all installed generations conservatively and ask every SA to follow its path, preserving bindings and admission |
| Bridge FDB entry moved, aged out or deleted for a flow's destination MAC | Retire generations pinned to that entry; relearning permits readmission |
| Rename or same-MAC usable NUD progress | Preserve valid entries |
| Nexthop-object mutation | Stop admission globally; recreate the table after configuration settles |
| Nexthop-object statistics query or notifier registration dump without bindings | No invalidation |

Route-prefix events cover every committed IPv4 alias insertion, replacement,
deletion and flush; selected-alias FIB notifications can precede commit and are
not the retirement source. Identical replacements and failed insertions emit no
committed event. Watches check the translated destination and match source,
covering both routed endpoints even if only one direction installed. All tables
and DSCP aliases are matched conservatively. Both borrowed destinations are
revalidated under RTNL to exclude stale queued work. Native route generation and
expiry checks remain in effect for software caches.

Global invalidation retires hardware, resolves pending barriers, flushes native
flowtable work outside the transaction, then publishes `invalidation_done` as
its final state change. This is distinct from selective generation retirement.
An unproven hardware unlink also latches the provider's failure, which takes the
classifier out of the datapath -- the ports forwarding in software -- until CDX
has settled the key and restarted it (see [Datapath restart](#datapath-restart)).

Healthy global recovery requires zero old bindings, entries, handle/neighbour
references and retirement quarantine, and completed invalidation work. A binding
made while an invalidation is latched is parked rather than refused: it counts
in `bindings` and `parked` and declines every flow, so the consumer's
transaction commits with its flows in software. Recovery makes every parked
binding live, clears the invalidation and increments `rearms`, in the same
backend transaction as the event that completed it: the release of the last old
binding (an atomic reload's commit), the worker publishing `invalidation_done`,
or the parking bind itself when nothing is left to wait for. While only an
unproven deletion remains, the parked binding retries that barrier every second.
A global event raised while anything is parked, or a parking bind into a table
that already holds flows, is counted and needs a further worker pass: a parked
table's software flows are flushed before it goes live. Netfilter's refresh
offers the parked tables' flows again, so they enter hardware with no reload. `rearm_ready=1` reports eligibility; failure to
allocate a binding neither parks nor rearms. Counters remain cumulative. The
first binding after a full detach still requires an empty candidate flowtable: a
table whose hooks were detached can still contain cached flows, so pointer
identity or reattachment alone is insufficient. Binding never waits for the
worker while holding Netfilter locks. No adapter recovery operation clears
CDX's latch: only CDX's own datapath restart does, and it then asks the adapter
to rearm. While CDX is restarting, however long that takes, a bind is made as
usual and declines every flow; past the binding bound a bind is accepted
passively (`passive`) so the transaction still commits.

## Hardware deletion and shutdown

| Deletion outcome | Required action |
| --- | --- |
| Unlinked and synchronized | Free hardware and its owner |
| Unlinked, barrier unproven | Retain existing owner/storage; retry the barrier without another destructive unlink |
| Unlink unproven | Latch the failure; record the possibly linked storage; stop every classifier port until it is idle and send it past the classifier, so the datapath forwards in software; with nothing walking the tables, settle it and give the classifier back -- retrying whatever that waits for, in software, for as long as it takes |

Every result consumes the adapter's hardware handle. A null handle is not proof
of retirement. The failure path uses the already allocated backend owner and
requires no allocation. CDX accounts for pending retirement after adapter claim
release and refuses a new claim while it remains unsafe.

A delete's own barrier is a host-command round trip, about two thirds of what a
delete costs. Retiring a full table one synchronized delete at a time held the
control mutex for 13 s on the KASAN image, and readers, admission and Linux's
callbacks queued behind it (A327). So the adapter unlinks without the barrier
(`cdx_ft_unlink()`) and asks for one barrier for many unlinks
(`cdx_ft_settle()`). An owed unlink is the "barrier unproven" outcome before
any barrier has been asked of it. Every walk that retires many entries goes in
batches of at most 64, letting the transaction go between them: the retirement
worker, a binding's release, global invalidation, an SA's retirement and a
Wi-Fi VAP's drain. The retirement worker also looks at no more than 256 of
Linux's deferred deletions a run (`FT_RETIRE_VISIT_BATCH`), going on next run
where it stopped: after a route change most name entries the walk has already
retired, which unlink nothing, and one run went through all of them in 1.3 s
(A402). It queues itself on cdx's control queue, which is unbound: queued per
CPU, it stayed on the CPU that first queued it, and where the softirq of
traffic the change sent to software filled that CPU, each 15 ms batch held the
transaction for up to a second (A402). A binding's release takes its batches from the binding's
own list of entries: found by walking every entry instead, past the other
bindings' still in place, the first of a table's two releases cost the square
of the table -- three times the second at 10,000 flows. A batch leaves its
unlinks owed until 1,024 are (`FT_SETTLE_BOUND`), and the walk's last batch
settles what remains: a barrier is a host-command round trip (2 ms on the
KASAN image), and settling every batch asked for 314 of them in a 10,000-flow
table's release, inside the nft commit. The unlinked keys are out of the
classifier's reach once the walks under way end; the barrier proves that, and
until it does only their storage waits. A completed barrier frees the storage
of everything it proved, which costs the same however the barriers fall --
most of what each per-batch settle took on the KASAN image, where every free
is checked. Linux's own deletions arrive one flow per callback. Each leaves its
barrier owed, the 1,024th owed one settles inline, and a queued settle takes
the tail of a burst. A flow's and a bridged pair's admission settle anything
owed before they ask the backend, as do recovery and a claim. A failed settle
counts as one failed deletion: its owed entries become ordinary unproven
retirements, and global recovery takes over. Displaced cumulative nodes
go back to their own table's spare, whichever table the barrier went through.
`/proc/ask_flowtable/status` reports owed unlinks as `owed`, separately from
`quarantine`.

The multicast learners retire groups the same way, 16 to a hold
(`FT_MC_RETIRE_BATCH`): a group's delete is its root and its listener chain,
about 18 ms on the KASAN image, and a family's 512 retired in one hold kept
/proc and the health probe waiting 9.5 s (A312). Between their batches they let
the transaction go until nobody waiting for it is left, up to 100 ms
(`cdx_ft_let_waiters()`): a released mutex wakes one waiter while the releasing
job takes it back, so batches alone let one waiter through each. And
/proc/ask_flowtable/mcast and mroute size their buffers for the whole record
when they are opened, so a record renders in one hold rather than once more at
every doubling of seq_file's buffer. The health probe reads
/proc/ask_flowtable/status and stats, which hold no rows: status is one short
hold of the transaction, and stats takes none. The status read still waits its
turn behind every caller queued for the transaction, and under a route-flap storm
with traffic in software -- hundreds of Linux's offers and counter reads ahead
of it, each holder on a CPU the softirq fills running at a few percent of it --
the turn came after the probe's 5 s deadline while every holder let the
transaction go (A411). So a read still waiting at the deadline fails the probe
only if one holder has kept the transaction that long:
`/sys/module/cdx/parameters/flowtable_hold_ms` says how long the current holder
has held it, read without it. Every holder of the control mutex takes it
through the transaction's entry points, CDX's timer tick included, so none
reads as a free transaction however long it keeps it (A478).

The probe's RTNL check, an RTM_GETLINK that takes RTNL, follows the same rule.
A requester that sleeps in `rtnl_lock()` cannot be withdrawn -- killed, it
keeps its place -- so a probe that gave up at its 5 s deadline and asked again
queued behind its own previous request, and RTNL answering every request 7 s
late failed every probe (A466). The probe keeps one request outstanding at
most, across probes and processes, made by a waiter process that holds
`health-rtnl.lock` in the runtime directory until its answer is recorded; a
probe finding it held waits for that answer. RTNL's waiters queue in order and
a passed-over head waiter is handed the next release, so the request waits for
the sum of the holds queued ahead of it, short ones included, and an
unprivileged user can queue thousands of cheap link changes from their own
namespaces: failed at 30 s of age, that cost a reset and a recovery attempt
(A496). Kernel patch 095 records when RTNL's current holder took it, on every
way in, and exports the age as `net.core.rtnl_hold_ms`, read without RTNL. A
request still unanswered when a probe's window closes is no miss (`health`
exits 75) however old, until one holder has kept RTNL 30 s; from then on every
probe fails at once. One hold that long still fails, by design -- it is what a
wedge looks like, and a dying namespace's devices unregistered under a single
hold can still cause one -- and on a kernel without the export the request's
own age is the rule. The probe reads the backend meanwhile, under the
transaction rule above ([platform integration](../../integration/README.md)).

Pending retirement includes entries CDX parked for its own paths: a multicast
group delete or listener swap, or an IPsec SA delete, whose barrier failed. The
backend refuses a claim and every new entry while any remain. One completed
barrier proves every unlink before it, because the SoC runs a single FMan PCD.
So a successful backend delete, or a backend retry through either list,
releases the backend's retired entries and CDX's parked ones together; CDX's
own barriers release only its own. The waiters retry that barrier
themselves: a claim once per attempt, admission at most once a second, the
unload loop and invalidation worker on each pass, and a parked binding every
second. A parked backlog therefore no longer waits for an unrelated delete of
the same kind. A key that may still be linked is never released by a barrier.
Inside the table API the same rule covers the cumulative nodes of a colliding
bucket. A node that a delete or an add displaced while its sync failed is
parked there, and the first later sync on the PCD that completes frees it.

### Datapath restart

Possibly linked storage must not be freed into a live hardware hash chain --
but once no port walks the tables, nothing is live to free it into. Stopping
the classifier ports would make that so, and forward nothing at all, not even
in software, for as long as the doubt lasted. So the restart stops the ports
only for as long as it takes to see them idle, and then sends them past the
classifier: each keeps its PCD, its frames go straight to its default queue
(`FM_PORT_BypassPCD()`), and the ports run again, every frame going to Linux.
The datapath forwards in software from then on until the classifier is back,
and nothing about an episode is ever left for a reboot: whatever it waits for
is retried for as long as it takes. The restart runs from the latch's own work,
and the adapter's recovery drives the same restart at the same pace; each
attempt takes RTNL by trying, for the one transition it makes, and never holds
it across a wait.

**Stop and bypass.** The stop disables every classifier port (Rx and offline)
behind a fence in the SDK that refuses every other enable, and waits until the
registers report none still finishing a frame; it never detaches a port or
drains a queue. A provider `NETDEV_PRE_UP` guard refuses a port's open while the
ports are stopped; the guard survives adapter removal. The stop also proves
that no other port reaches a classifier, and the host-command port, which no
PCD can be set on, stays up to carry the barriers. Each port then goes past its
classifier while disabled, and they start again as a resume would start them
(an Rx port only if its netdev, in whatever namespace, is still up), with the
fence off: a netdev opening its port meanwhile opens it as usual, past the
classifier like the rest. The kernel log says `classifier bypassed after
unproven deletion` once an episode, and `/proc/ask_flowtable/status` reports
`bypassed: 1`. A port still busy is asked again a quarter second apart, the
ports stopped meanwhile, for as long as the hardware's own answers take when it
is well -- twelve tries, a few seconds; then every port is bypassed anyway. Its
frame may still walk the tables, so nothing it let go of is freed until a later
look -- that port alone stopped again, briefly, backing off -- finds it idle. A
port the SDK will not switch stays stopped, named once, and is tried again
every attempt; it walks nothing, so the episode goes on without it. Its
netdev's open is refused meanwhile, as every port's is during the stop, with
the same log line; the fence would refuse it anyway, with an SDK error code in
place of an errno and nothing logged.

**Settle.** With every port idle and past the classifier, no port CDX did not
configure reaching one (checked on every attempt: while such a port does,
nothing whose key may still be linked is freed -- it is kept, with the records
and policer it names, out of what the adapter's retirements wait on -- and the
attempt backs off), and a barrier completed behind the
last frame the ports let go of, nothing walks the tables. Retired entries are
freed, or, when their key may still be linked, recorded; every recorded key --
a flow's, a multicast group's with its listener chain behind it, an SA's -- is
looked up in its table and deleted again, or freed when no bucket links it.
Every arm of the table's delete that fails does so before changing anything, so
such a key is linked where it was or nowhere. A record is carried by the key's
own `hw_ct`, so recording one never needs memory. A second barrier then
releases everything parked. A barrier the host-command channel refuses -- a
command that timed out shuts it until the FMan answers it, A401 --, a key the
table still refuses, a malformed table or a key refused eight times (both then
retried only at the longest interval), the test image's
`flowtable_restart_hold`: each is retried, backing off to thirty seconds, for
as long as it takes, the datapath in software throughout. The settle runs again
on every attempt until the classifier is back, so what is retired meanwhile is
settled too.

**Restore.** No more than `flowtable_restart_limit` restarts (three by
default) complete within ten minutes, counted from the first; one past it is
settled but waits in software until the window allows another, and at a limit
of zero until the limit is raised, which a write to the parameter makes CDX
notice at once. Under one RTNL hold the ports then stop again, take their PCD
back unchanged, FQIDs held for a deleted SA go back, an SA stranded by the
failed delete gets its entry again, the latch clears, and the ports start as
the first stop found them -- or as their netdevs left them since. A port that
would not go idle for that, or would not take its PCD back, leaves them all in
software, asked again later. The adapter is then told: both multicast learners
reconsider their groups, every SA has its peer resolved again, and a parked
binding rearms. Live entries are never touched. The kernel log records
`datapath restarted after unproven deletion` with what it settled, how long
the ports were stopped and how long bypassed, and `/proc/ask_flowtable/status`
counts `restarts`. A port the restart cannot start again is named in the log and
counted in `resume_failures`; the latch stays clear, since the tables are
settled. A receive port starts again with its netdev; an offline port, which
has none, only when CDX is reloaded or the board reboots.

Whatever an episode waits for is published in
`/sys/module/cdx/parameters/flowtable_degraded_reason` while it waits, and once
the episode has lasted thirty seconds the log says once for each reason that
the restart has stalled, and why. The platform's health probe passes
throughout: a datapath forwarding in software is a healthy one. While bypassed,
the offline ports send their frames to their default queues, so IPsec offload,
Wi-Fi offload and the detour carry nothing; Linux's own paths carry what they
can, and the restore installs the offloaded SAs again. Full provider teardown
still detaches the classifier -- which also ends a bypass -- and permits
software port operation again, restoring each port as the stop found it (an Rx
port only if its netdev is still up), and settles a recorded key only when no
other port reaches a classifier. That teardown -- `rmmod cdx`, a path the test
image exercises and production never takes -- waits for every classifier port
to report itself idle before it detaches one, retrying once a second.

Adapter exit invalidates its shared handles, removes procfs/notifiers, cancels
work, unregisters indirect callbacks and completes safe hardware retirement
before releasing the claim. Retries release the transaction between attempts;
unload can wait indefinitely when safety cannot be proved. Normal module
references prevent CDX unload while the adapter is loaded.

Healthy reload preserves provider configuration and owner. Existing nftables
flowtables continue in software; recreate the table to bind the new adapter.
Adapter counters reset on reload, while the provider seal persists, and so does
CDX's latch until CDX restarts the datapath: a load meanwhile is refused.
The multicast switch (the adapter's `multicast` parameter) comes back on, so a
service that was stopped or paused has to stop again; see the
[policy guide](policy.md).
Actual physical-driver removal additionally needs full CDX teardown to release
its configuration/queue pins. Drain the table, unload the adapter and any other
dependent modules, unload CDX, then unbind the physical driver. Do not force
removal or release references while hardware still uses the device.

## Statistics, diagnostics and verification

`/proc/ask_flowtable/` ([procfs](procfs.md)) keeps the scalars apart from the
rows, so reading policy status does not require rendering the entire table:
the controller and its health probe read `/proc/ask_flowtable/status` and
`stats`, which hold no rows. A full dump is `/proc/ask_flowtable/flows`,
streamed through `seq_file`. Paged iteration resumes by hash bucket and offset,
without retaining an entry pointer between transactions or rescanning all
preceding entries. Each iterator invocation holds the backend transaction;
separate reads of a changing table are not an atomic snapshot. Diagnostics
consumers must allow for several megabytes at capacity.

Hardware packet/byte counters are monotonic 64-bit classifier-hit totals. Bytes
include Ethernet headers and minimum padding but exclude FCS: a 256-byte UDP
payload accounts for 298 bytes, and an 8-byte payload for 60 bytes. Later punts,
including TTL/MTU exceptions, can already have incremented these counters.

Callbacks use deltas; a backwards sample triggers invalidation rather than
unsigned underflow. Firmware timestamps use 32-bit CDX jiffies, expanded relative
to current kernel time; supported idle intervals must stay below half that
clock's range. Linux owns activity refresh and expiry. The clock the hardware
stamps a hit with is a word of MURAM a kernel timer sets every 100 ms
(`cdx_clock_fn()`): set from CDX's timer thread once it held the transaction,
it stood still for as long as another holder kept that (seconds, A402, A411),
and a flow that carried traffic all along read as idle for as long.

Linux asks for the counters once a tenth of the offload timeout has passed
without the flow being refreshed, and (patch 140) once that long has passed
since it last asked for a flow with any direction in hardware. The second
clause is what reaches a partially offloaded flow: software refreshes its
timeout on every packet of the software half, so the first alone never came
due, and the installed half's bytes reached conntrack -- and the statistics
pass's neighbour keepalive its neighbour -- only once software fell silent.
A fully offloaded flow is asked at the same pace as before, and since the
callback reports deltas, nothing is counted twice.

None of that asking happens while the adapter's own counter pass runs
(`stats_ms`, a module parameter of `ask_flowtable`, default 1000). Once a pass,
every entry's delta goes to the flow's conntrack through its handle
(`nf_flow_offload_handle_account()`), with when the flow was last used
(`nf_flow_offload_handle_used()`, patch 140; context version 16, patch 143).
While a flow's driver keeps saying so at least once half its timeout (two
seconds at least), Netfilter keeps the flow alive from that and sends it no
`FLOW_CLS_STATS`; a flow whose passes stop, say because `stats_ms` was set to
zero, is asked again as above with half its timeout left, and a report older
than that is forgotten so a wrapped clock cannot revive it. The collector
applies a flow's latest report before it judges the flow's expiry, not with
the statistics after it: applied a pass late, a report would let a flow whose
traffic resumed in the last pass before its timeout be torn down while the
report in hand said it was in use. Nor does a report made before the timeout
retire a flow once the timeout has passed: traffic just before the timeout
reaches only the next pass's report, so the collector waits for the first
report made from the timeout on, and for no longer than the last one is
trusted. A `stats_ms` up to
half the timeout -- fifteen seconds at the default thirty -- therefore spends
less for coarser counts; zero, Netfilter's own requests, spends more. Asked
flow by flow, conntrack -- and nlbwmon, `conntrack -L`, Verso's per-device
rates -- saw an offloaded flow's traffic arrive in bursts every three or four
seconds; with the pass it trails the traffic by about a second at most
(`flowtable_live_accounting.py`). What the pass suppresses is each flow's
requests to every callback bound to the table, so a table it serves must not be
shared with a driver that relies on them. The pass reads `FT_STATS_BATCH`
entries per hold of the transaction and lets waiters in between, moving each
entry it reports to the tail of `ft_entries`, so one pass is linear in the
table, and the next is due a period after this one began. On the KASAN image,
with a full table of live flows, the four CPUs were 47% busy asked flow by flow
(14,500 requests a second) and 23% reported by the pass every second, against
16% for the traffic alone; 512 new directions reached the hardware in 0.65 s
either way, and the health probe's header read waited less with the pass (p99
4.7-12.3 ms against 19.9 ms), the transaction being held in slices of at most
10 ms that let others in.

Counter-enabled hardware tables are admitted, and a reported delta is restated
in the units Netfilter counts in. The two counters disagree about framing, not
about packets: a classifier hit counts the frame as it arrived, while
`nf_ct_acct_update()` in the software fast path counts `skb->len` after
`nf_flow_encap_pop()` has removed the Ethernet header, every tag above it and
any PPPoE session header. `ft_l2_overhead()` subtracts exactly that stack, taken
from the direction's own ingress framing, and saturates at zero rather than
wrapping when a delta cannot carry it.

A flow's last delta goes with the direction, whatever takes it out of the
hardware. Every entry holds the flow's handle, and the handle (patch 140) holds
the flow's conntrack: `ft_unlink()` reads what the entry counted since its last
report once the backend has unlinked its pieces (`cdx_ft_unlink()`'s `final`)
and reports it through `nf_flow_offload_handle_account()` into the direction
Netfilter named at admission (`nf_dir`), in 64 bits -- a read every few seconds
exceeds 32 bits on one flow above eight gigabits per second. That one path
serves Linux's deletion, one deferred because the transaction was held
(A327), a retirement the adapter starts itself -- a dependency change, a
global invalidation, an SA or a VAP going, an offer that found the generation
changed -- a binding's release and the unload drain: the count reaches the
conntrack after the flow, its table and the binding are gone, and nothing is
kept in the adapter for a deletion that may never reach it. The reference
keeps only the conntrack's memory -- its table entry expires as before -- but
that memory counts against `nf_conntrack_max` until the adapter's last put:
one per entry or deferred deletion, so a burst of deletions behind a held
transaction can hold up to the admission budget's worth of dead conntracks
until the retirement worker's batches reach them. A deletion's reply
carries nothing. The fold honours the counter mode the table had at
Netfilter's last command about the flow, which is what lets it outlive the
table. `/proc/ask_flowtable/stats` counts the non-empty last deltas as `finals`.

Reply packets in a last delta mark the conntrack replied whatever the counter
mode, as they do in a statistics read and as every reply the software fast path
forwards does (patch 175): conntrack sees none of them, and a connection
answered only around it -- a UDP flow a table offered at its second datagram,
before the first reply came -- would otherwise stay unreplied. A teardown then
hands the conntrack back with its state's whole timeout, less the flowtable's
own only if the flow expired idle (patch 142), so a flow torn down live goes on
in the same connection.

Every delta, read or reported, and every frame the software fast path forwards,
is also put to the connection's tracker as conntrack would have put the packets
(`nf_flow_ct_used()`, patch 175): a replied UDP connection carrying a packet
after its stream threshold, two seconds in, is assured, and a GRE one on the
next carried packet after the reply. The flowtable takes a UDP flow well before
that threshold, and early drop spares only assured connections, so without it
every offloaded UDP stream -- a VPN, a call -- was evicted first once the table
filled (A409). A delta counts as carried when the hardware last carried its
direction: the adapter reports that time with each delta (context version 17),
and a statistics read's reply carries it per direction. The listing shows an
offloaded connection `[HW_OFFLOAD]` or `[OFFLOAD]` in place of `[ASSURED]`, in
`/proc/net/nf_conntrack` and `conntrack -L` alike; the status bit is read with
`conntrack -L --status ASSURED`.

Deleting a table needs nothing more, and must not tear its flows down before
the unbind. nftables unbinds a deleted table's devices while its chains still
run -- `nft_flush_table()` queues the flowtable's deletion ahead of its
chains', and a deleted chain keeps its rules until its hook goes -- so flows
torn down there would only fall to software and be recreated in the dying
table, offloaded and released again inside the commit, the commit waiting on
every admission. Instead the binding's release retires what it holds, each
direction reporting its count, and no packet leaves the hardware before then.
Once its devices are all unbound, Netfilter frees the table's flows in place
(patch 140) rather than queueing a deletion per hardware flow that would reach
no driver and waiting for them all -- under the commit mutex, since the `nft`
process that deleted the table flushes the free as it closes its socket.

Per-interface counters are a separate set of firmware records, folded into a
port's or a VLAN device's `rtnl_link_stats64` by the `dev_get_stats()` hook and
restated the same way into that device's units; the
[interface counters guide](statistics.md) has the records, the
measured framing and the lifetime rules.

The residuals, each bounded:

- **Padding.** A frame below the sixty-byte minimum was padded before it was
  counted, and padding is invisible in an aggregate. A flow of minimum-size
  frames — pure TCP acknowledgements, small RTP — reads high by at most ten
  bytes per frame.
- **Punts.** A frame punted after its hit was counted here is counted again by
  the path that handled it. That is bounded by exception traffic (TTL, MTU,
  TCP state), which is zero on a healthy flow. A port marked down would punt
  every frame sent to it, which is why a stopping port's entries leave the
  hardware first (see dependency retirement).
- **The read after the unlink.** The final counters are read once the entry's
  pieces are unlinked, not after the barrier that proves the firmware has left
  them: a frame whose classifier walk began before the unlink is counted after
  the read, and that count is lost. Waiting for the barrier would cost every
  deletion the host-command round trip batched retirement exists to avoid.
- **A conntrack killed first.** `conntrack -F` or a ctnetlink delete sends the
  conntrack's destroy event before its flow's direction leaves the hardware,
  so the last delta reaches a counter nothing reads again. So does a
  conntrack that expires at once when its flow is torn down -- one never
  answered, a TCP connection closing -- if the transaction was held and the
  direction leaves with the next retirement batch instead.
- **A new connection on an old tuple.** Until a deferred deletion's batch, the
  old entry still forwards the tuple, so the first packets of a new connection
  on it are counted to the old conntrack -- for as long as a deletion would
  have waited for the transaction, or until the new connection's own offer
  for the key takes it from the old entry, whichever comes first.
- **A counter mode changed in place.** The last delta folds by the mode the
  table had at Netfilter's last command about the flow, at most one statistics
  period old, as a read's delta covers the period before it.

This was previously resolved the other way: counter-enabled tables were refused
outright and enabling counters on a live table invalidated it. That refused
every flow under the configuration consumers actually ship — OpenWrt's firewall
renders `counter` on every flowtable unconditionally — to avoid a per-frame
constant that is arithmetic rather than unknowable. `/proc/ask_flowtable/flows`
continues to expose the raw hardware counters, so diagnostics still see what
the classifier saw.

`/proc/ask_flowtable/` exposes entries, tuple rewrites, raw counters, references,
invalidation causes, quarantine and recovery state. Preserve it before unload
when per-instance diagnostics matter. The test build's one-shot add fault stages
are 1 before allocation, 2 before hardware, 3 after hardware with rollback, and
4 matching contention after the peer direction installs. Load-only initialization
stages are 1 procfs, 2 netdev, 3 neighbour, 4 FIB, 5 indirect registration,
6 nexthop-object registration, 7 bridge FDB and 8 bridge VLAN objects. The provider's test-only unlink fault leaves a
real key linked; CDX restarts the datapath after it, and the test-only
`flowtable_restart_hold` keeps the classifier bypassed, with the key recorded,
for inspection, until it is cleared.

Verification combines production-code host checks, relevant KASAN/lockdep DUT
tests, exact endpoint delivery and independent hardware/software counters. SDK
netdev totals include hardware traffic, and software RX alone can miss a GRO-
disabled flowtable-consumed packet; use software TX enqueue counts and endpoint
captures to distinguish execution paths. Flags, throughput and CPU usage alone
do not prove offload. The [foundation](foundation.md#acceptance-and-limits)
and [NAT](nat.md#focused-verification) guides define the accepted limits
and focused commands. Measured results belong in [history](history/README.md).
