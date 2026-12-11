# Linux flowtable tunnels

6o4 and 4o6 offload in the ASK flowtable adapter: why a tunnel hop cannot be
derived the way a tag can, what stands in for the neighbour a tunnel device
does not have, what the hardware cannot reproduce in the outer header, where the
tunnel device's byte counters live, and the hardware proof.

Two modes are in scope, and only two: **6o4**, IPv6 inside an IPv4 outer header
(`sit`, IP protocol 41), the 6rd and tunnel-broker shape; and **4o6**, IPv4
inside an IPv6 outer header (`ip6_tnl` in `ipip6` mode, next header 4), the
DS-Lite shape. EtherIP and GRE-over-IPv6 are out of scope, decided before this
increment. The [PPPoE guide](pppoe.md) is the closest template — a
tunnel is an encapsulation insert one layer up, an IP header where a session
had a session header — and the [IPsec guide](ipsec.md) is the
precedent for the decap half.

## Where the tunnel hop comes from

A tag is derived. A session is handed over. A tunnel is handed over too, and
for the same reason plus one of its own.

`ft_path_stack()` derives a tag stack by descending from the logical device to
the physical port, one lower neighbour at a time. That walk stopped dead at a
`sit` or `ip6_tnl` device in Linux 6.12: only vlan, bridge, dsa, ppp and
mac80211 devices carried an `ndo_fill_forward_path`, so the mechanism VLAN,
bridge and PPPoE rode never reached a tunnel. The first piece of this increment
is therefore a kernel hook, `patches/kernel/<line>/143-ask-flowtable-tunnel-path.patch`,
which gives `sit` and `ip6_tnl` that op. Each resolves the hop exactly as its
own transmit path would: it looks up the outer route the same way
`ipip6_tunnel_xmit()` and `ip6_tnl_xmit()` do, finds the neighbour on the
device below, and records the outer header it would prepend as a new
`DEV_PATH_TUNNEL` entry — family, protocol, TTL, traffic class, flow label, the
endpoints, and the next hop the outer packet leaves for. The walk then
continues on the outer route's device with `ctx->daddr` set to that next hop,
so a tunnel over a VLAN device, a bridge or a PPPoE session is descended past
like any upper device.

The hop is handed over rather than re-derived in the adapter, for the reasons a
session is and one more. A tunnel device registers no lower neighbour to
descend to; the outer endpoints and TTL live in a `netdev_priv` the walk cannot
reach through adjacency; and the outer *route* is chosen by the tunnel's
transmit path, not by the flow's own FIB lookup, so a second lookup in the
adapter could disagree with the one the frame will actually take. One walk, one
truth. What the adapter does with the record, in `ft_tunnel_hop()`, is check it
against the tunnel device it names: the endpoints, the TTL and the traffic class
are that device's configuration, read from `struct ip_tunnel` for `sit` and
`struct ip6_tnl` for `ip6_tnl`, and a record that no longer matches describes a
tunnel changed underneath the flow.

Only a point-to-point tunnel with a fixed remote is a hop at all. 6rd and
ISATAP derive the outer destination from the inner one per packet, an NBMA
tunnel picks it from a neighbour, a `collect_md` tunnel from metadata, and a
FOU/GUE tunnel wraps another encapsulation the insert opcode does not build —
the kernel hook refuses every one of these, so they never reach the adapter.
So is an `ip6_tnl` or `sit` tunnel whose link namespace is not its device's:
its transmit path routes the outer packet in the link namespace, while the
adapter finds the port below by its index in `init_net`, where the flowtable
and the tunnel device are.

## The two halves

A connection through a tunnel has separate hardware state for each admitted
direction.

**Egress inserts the outer header.** The direction whose frames leave by the
tunnel is PPPoE-shaped: the walk records the tunnel hop, the encoder emits the
`INSERT_L3_HDR` opcode with the header the tunnel device would have built, and
everything below the tunnel — a VLAN tag, a bridge, even a PPPoE session on the
WAN link — is walked and encapsulated as usual. Its classifier key matches the
physical port and inner 5-tuple, plus fields identifying an unencapsulated
packet.

**Ingress strips it.** The reverse direction arrives on the physical port as an
outer packet addressed to the tunnel's local endpoint. The hardware matches
the inner tuple together with the outer source, destination and protocol,
then removes the outer header. Netfilter describes
this direction with *nothing* — there is no pop action and no dissector key for
a tunnel, exactly as there is none for an ingress session — so the rule for it
is byte-for-byte the rule an unencapsulated flow produces, and only the reverse
destination being a tunnel device says otherwise. The encoder emits
`REMOVE_FIRST_IP_HDR`, which the SDK already carried and CMM already drove; the
description also supplies the receive endpoints, reversed from the tunnel's
transmit configuration. Because the ingress half is the one
Netfilter hides, it is the half most likely to be silently refused, which is
why every hardware case below asserts both directions separately.

The loader appends these fields in C to the physical TCP/UDP classification
schemes. Including the PPPoE receive identity, IPv6 keys are 55 bytes and
IPv4 keys are 56 bytes; SEC's private
tables keep their original sizes and take only the first IP header's protocol
(`docs/in-kernel-pcd.md`). The module rejects a loader configuration
with the old physical key sizes. Ordinary flows and inbound NAT-T roots use
the native IP protocol and zero tunnel fields, so an encapsulated packet
cannot borrow an ordinary flow's key.

A 4o6 receive direction owns two hardware matches: next header 4 directly,
and next header 60 followed by a destination-options header whose next
header is 4. This covers Linux's tunnel encapsulation-limit option. The direct
form also checks the inner IPv4 version/IHL byte against the plain header
supported by the native flowtable. Both matches share the tunnel
statistics record, and their flow counters are summed. Each keeps its resource
references until hardware retirement is proved. Other extension chains miss
these entries and return to Linux.

Admission also checks the inbound XFRM policy for a 4o6 outer remote-to-local
packet. A matching block, a required transform, or a blocking default leaves
receive processing in Linux. An unrelated policy or a plain allow policy
still permits hardware decapsulation. Policy changes retire the old flow
generation and readmission repeats the check. A 6o4 outer packet is not
checked: Linux applies no inbound policy to it (`tunnel64_protocol` is
registered with `no_policy`, and `ipip6_rcv()` checks none), so no policy
holds its strip either.

While init_net has any VRF, both directions of every tunnel, 6o4 and 4o6,
stay in Linux, and a VRF's registration retires those installed. The reason
is the VRF's own path, not inbound policy alone: a lower device enslaved to a
VRF has the outer packets cross the master's prerouting and input, or output
and postrouting; and with the tunnel's local address in a VRF reached by a
leaked route, a received outer packet is forwarded to the master (forward
chain, forward policy, postrouting, then prerouting and input with the
master) before the tunnel takes it. The hardware skips all of that, and the
outer hooks' judge probes only the lower device.

Both directions also stay in Linux while an upper device has registered a
receive handler on a device the outer packets cross between the port and the
tunnel -- the port, a VLAN device, the bridge or the device below a session:
an ipvlan in any mode, a macvlan. Linux offers every received frame to that
handler before IP sees it, and it may hand the outer packet on to a slave
holding the tunnel's local address, or to a macvlan whose MAC ARP gave out for
it, which the strip would skip. A bridge port's handler is the bridge's own,
which the path crosses, and holds nothing; nor does the port's when an 802.1Q
device on it carries the tunnel, which takes its tagged frames first
(`vlan_do_receive()`). In practice this keeps a tunnel in software while its
WAN port carries a macvlan for an IPTV or VoIP service, or a container
runtime's macvlan or ipvlan network; `rx_handler_refused` in
`/proc/ask_flowtable/stats` counts the directions it refused.

The outer packets meet the router's own netfilter hooks in software, too:
those a direction inserts are the router's, and cross output and postrouting
on their way out; those it strips are the remote's to the router, and cross
prerouting and input on their way to the tunnel device. So a direction is
admitted only while every rule there would let every such packet through
untouched -- judged from the rulesets as later packets of the outer conntrack
entry, so an ordinary firewall's `ct state established,related accept` passes
them -- and the recheck on every offer and counter pass retires one a rule
comes to act on (`outer_refused`, `outer_invalidations`; A472 for the insert,
A498 for the strip). An insert is held with its tunnel's strip: the strip is
offered again only by its insert's software traffic (below), so an insert
admitted alone would leave the download in Linux for the connection's life,
long after the rule went. The rules are in [architecture.md](architecture.md),
with the window the hardware sends or takes in past a fresh commit.

The ingress half is also the one Linux never offers again by itself. Its tuple
names the port below the tunnel, as the hardware needs, and there the software
fast path sees only the outer packet, which its tuple parser does not accept;
the inner packet the tunnel device delivers arrives on a device the tuple does
not name. Only the egress half's software traffic re-offers the flow, and that
stops the moment the egress half is in hardware. So a refusal of the ingress
half that clears by itself -- a lost RTNL, a hardware key a live generation
Linux has not torn down yet still holds -- retires the whole generation, and
native GC and the next packet readmit both halves, where a direction the fast path
forwards would simply wait for its next offer
([architecture](architecture.md#references-and-directional-resources)).
A refusal for tc -- SQM's ifb on the port below the tunnel, shaping the
download -- holds nothing else: holding the egress half with it, as the
router's own hooks hold it (above), would keep every upload in software for
as long as the shaping stands. Once the tc goes, the tc sample's worker
retires each installed egress half whose ingress half it no longer keeps out
(`tc_invalidations`) -- or the egress half's own admission does, where the tc
went between the two halves' offers -- and the next upload packet brings both
in ([architecture](architecture.md#software-traffic-control-on-the-path)).

## What stands in for the neighbour

A tunnel device is `IFF_NOARP` and resolves no Ethernet destination of its own,
so an egress direction cannot take its next hop from a neighbour on the tunnel
the way a routed flow does. The real destination is the *outer* next hop — the
gateway the outer packet leaves for on the device below the tunnel — and the
kernel hook resolves it and its Ethernet address while it walks the outer
route. `ft_neigh_attach()` therefore holds and watches a neighbour on the lower
device keyed on that outer next hop, not on the tunnel; a change to it retires
the flow, and the outer route going away retires it through the route watch,
matched on the *outer* remote in the outer header's family rather than on the
inner destination the tuple names. The inner next hop the tuple carries is a
fiction with a zero address, and nothing watches it.

The walk needs the outer neighbour before there is a flow at all. One still
resolving when Linux creates the flow -- as after the WAN link flapped and
flushed it -- makes the `sit` and `ip6_tnl` hooks ask for it and report
`-EAGAIN`, so `nft_flow_route()` caches nothing and a later packet walks
again: a flow
cached on the tunnel device would keep it as the reply's ingress, which no
port is, for as long as the connection lasted. A table without neighbour
output refuses the hop anyway and only goes without a software flow
meanwhile. An outer route lookup that fails outright -- no route while the
WAN link is down, or an outer transform that cannot be had -- is `-EAGAIN`
in both hooks (patch 143) for the same reason: the tunnel's transmit path
cannot send the outer packet either, and a later packet walks the whole path
once the route is back.

The port the walk crosses to may also be one the flowtable does not list yet,
as the WAN port is between a carrier flap and the daemon adding it back. The
flow then keeps the tunnel device as the reply's ingress and records the port,
and the port joining the table retires it, so that its next packet walks
through the tunnel to the port (see [VLAN](vlan.md), which works the same
way).

Before a direction is installed there is nothing to watch, and the outer
address is the one the walk recorded when Linux created the flow: no later
offer of that generation carries a newer one, and Linux never checks it -- it
resolves only the tunnel device's own NOARP neighbour. An outer neighbour still
resolving refuses the direction until its next offer. One that is usable but
names another address than the recorded one would refuse every offer of the
generation, so it is treated as stale, the way a changed source address is:
the generation is retired (`mac_invalidations`) and the next one walks the
path afresh.

One consequence surfaces in the Ethernet mangle words. A tunnel device is
NOARP but, unlike a ppp device, it has header ops and an address — its own
local IP endpoint — so `arp_constructor()`/`ndisc_constructor()` copy that
address into the neighbour's hardware address, and `flow_offload_eth_dst()`
writes its first six bytes into the four mangle words. The adapter requires the
words to be exactly those bytes, zero-padded for a four-byte IPv4 local
address, and takes the real destination from the outer next hop. Requiring the
tunnel's own address rather than ignoring the words is what keeps a future
kernel that starts writing something else there from being silently overridden
— the same discipline the session egress applies to its zero words.

A tunnel over a PPPoE session (6rd or DS-Lite on a PPPoE WAN) meets both
contracts at once, and the tunnel's is the one that holds: the words are the
tunnel's local address, because the route leaves by the tunnel, and the
session's zero words never reach the adapter. The check therefore follows the
tunnel whenever there is one, and the session only when it is outermost. The
destination is the concentrator either way: a ppp device resolves no neighbour
at all, so the outer next hop the kernel walked is the session's far end, and
its Ethernet address is the one the session records.

## What the hardware cannot reproduce

The outer IPv4 header carries no don't-fragment bit. This is a limitation of
the `INSERT_L3_HDR` opcode, not a choice: measured on the DK, the microcode
fills the outer fragment field itself and ignores the template's, so a header
built with DF still leaves the port without it. The legacy owner met the same
wall and hardcoded `Flags_FragmentOffset` to zero in `M_tnl_build_header`; this
matches it. The tunnel device's own `pmtudisc` setting therefore reaches the
wire only for frames the CPU forwards, which is the same behaviour CMM shipped
for years. The kernel hook still records the tunnel's DF as a property of the
path, and the adapter keeps it on the rule for completeness, but nothing
reproduces it — stated here rather than left as a silent divergence.

The outer TTL and traffic class *are* reproduced, from the tunnel's
configuration, with one refusal each. A TTL of zero means "inherit the inner
packet's hop count", which the insert cannot compute — it writes the header it
is given — so a tunnel configured that way is refused to software. A `sit`
tunnel set to inherit the inner TOS is refused for the same reason; an
`ip6_tnl` tunnel has a microcode flag for inheriting the traffic class and is
allowed. A tunnel inside an IPsec transform, or a transform inside a tunnel, is
refused: nothing here proves the opcode order a stacked encapsulation needs.

Measured on the wire, 2026-10-11 (`flowtable_tunnel.py`):

- **A configured marking** reaches every outer header the insert builds: a
  `sit` tunnel's `tos`, an `ip6_tnl` tunnel's `tclass` and `flowlabel`, and a
  new one moved in by `ip tunnel change` under a live connection, which the
  link watch retires and readmits.
- **The outer ECN field** is the carried packet's, which the insert copies as
  Linux's own encapsulation does (RFC 6040 §4.1): ECT(0) data segments leave
  at ECT(0), bare acknowledgements at Not-ECT, even under a configured marking
  that sets ECN bits of its own.
- **`tclass inherit`** gives the outer header the carried codepoint, and after
  a remark class's rewrite: the hardware remarks before it inserts, so both
  headers leave at EF. Linux's software path copies outward first and remarks
  later, which leaves the two paths disagreeing about such a flow's outer
  codepoint (A374).
- **On receive** the strip drops the outer codepoint with the outer header.
  `dscp inherit`, which copies it inward, is a receive property the
  hardware gets wrong: its copy adds the whole outer traffic class to the
  carried TOS byte, ECN bits included, so AF21 over ECT(0) arrived as DSCP 19
  and Not-ECT. A tunnel set that way keeps its strip in software (A371); its
  insert is still carried.
- **An outer CE** is Linux's to receive (measured 2026-10-17,
  `test_outer_ce_on_receive`). The strip removes the outer header, mark and
  all, where RFC 6040 §4.2 carries CE into an ECT inner packet and drops a
  Not-ECT one, as Linux's `sit` and `ip6_tnl` receive do. So the soft parser
  hands a 6o4 frame, or a 4o6 one with or without the encapsulation limit's
  destination options, whose outer ECN field is CE to the CPU before the strip
  entry is searched, through the punt meter (A372). It cannot tell the
  options of a tunnel from any other, so any IPv6 frame under CE whose first
  extension header is destination options goes too, as does a transit 6in4
  frame under CE ([transit](transit.md)). In steady state a congested path
  marks a few frames a round trip, so the strip still carries the stream; each
  marked frame takes the CPU's path and the punt meter, where unmarked
  neighbours can overtake it. A far end in RFC 6040's normal mode copies an
  inner CE outward too, so through such a tunnel every CE-marked download goes
  that way.
- **Options** on a frame received for the strip, IPv4 options on either
  header or a hop-by-hop header on either IPv6 one, are Linux's (A369): the
  soft parser hands the frame to the CPU before the strip entry is searched,
  through the punt meter. Linux drops a source route on the outer header
  before `sit` sees it and on the inner one at the tunnel device, and answers
  Parameter Problem for options that do not parse. The strip would have
  removed or forwarded them: a 6o4 entry keys neither the outer header's
  length nor the inner header's next header, and the 4o6 entry for frames
  behind the encapsulation limit's destination options keys their next
  header, not the inner header; only the plain 4o6 entry, keying the inner
  version and length byte, refused them (`flowtable_ipv4_options.py`). The
  destination options of ip6tnl's encapsulation limit are not punted.

One thing is not reproduced: an outer ECT(1) over an ECT(0) carried packet,
which RFC 6040 §4.2 and Linux's decapsulation make ECT(1), leaves the strip
ECT(0): the parser cannot compare the two fields, and sending every outer
ECT(1) to the CPU would send all of an L4S stream there (A396).

The 4o6 outer flow label is the one Linux's `ip6_tnl` transmit path writes. A
configured `flowlabel` is every packet's. With none -- or with `flowlabel
inherit`, which an IPv4 packet has no label to inherit for -- Linux labels each
packet from its hash (`ip6_make_flowlabel()`, unless `net.ipv6.auto_flowlabels`
is 0, and with the stateless bit where `flowlabel_state_ranges` asks for it):
the hash the frame already carries, which RPS, RFS or any other software
consumer gave it on its way in from the flow dissector's keys, and the tunnel's
own endpoints where nothing hashed it. Patch 143 records the first, the flow's:
the route builder hashes the direction's tuple as the flow dissector reads an
untagged frame of it (`flow_hash_from_keys()`), so every offloaded flow carries
a label of its own, the RFC 6438 entropy an AFTR's ECMP spreads by, and on a
router that steers packets (OpenWrt's `packet_steering`, on by default) it is
the label Linux gave the flow before it was offloaded. On one that hashes
nothing, as the test image, Linux labels every packet of the tunnel alike from
its endpoints, and a flow's outer label changes from that one to its own when
it is offloaded, and back while it is in software again after a retirement.
Steered or not, Linux's label is one no tuple can reproduce, and the
transition changes it once, for a frame hashed with more than the flow's
tuple holds: from a VLAN-tagged LAN port, whose tag the flow dissector hashes
too; by a NIC's own receive hash; or of a protocol the flowtable carries by its
address pair alone -- ESP, whose SPI the dissector reads as ports, and GRE
(mainline's GREv0 offload) and IP in IP (patch 174), into whose inner packet it
reads -- which is labelled from that pair. A change to either sysctl reaches
flows offered after it (A373).

## The outer header, and the mode

The header the hardware inserts is built by the same `tnl_build_header()` the
legacy tunnel interface builds its own with, so both owners put the same bytes
on the wire, and the per-packet fields — the IPv4 length, identification and
checksum, the IPv6 payload length — are the microcode's to fill. The size it
returns has to be the one admission derived from the device, or the two would
be describing different headers.

The mode follows from the device and is checked against the flow's family. A
`sit` device inserts an IPv4 header around an IPv6 packet (6o4); an `ip6_tnl`
device in `ipip6` mode inserts an IPv6 header around an IPv4 one (4o6). Those
two are what the microcode's `INSERT_L3_HDR` builds, by its `TYPE_6o4` and
`TYPE_4o6` selectors. An IPv4 flow through a `sit` device would be IPv4 in
IPv4, and an IPv6 flow through an `ip6_tnl` device IPv6 in IPv6; neither is a
header the hardware builds, so a family that does not match the device's mode is
refused.

## The MTU

Netfilter's MTU for a tunnelled flow is the tunnel device's own, already reduced
by the outer header, and the microcode compares the size of what it *transmits*
— the outer frame — against the limit it is programmed with. Programming it with
the reduced inner MTU would fail every full-size frame, matching it, excepting
it to the CPU and forwarding it in software while every counter said the flow
was offloaded — the defect the IPsec increment measured at 0.07 Gb/s. So the
egress direction is programmed with the tunnel MTU plus the outer header size,
which is the arithmetic the legacy owner's tunnel-interface path in `devman.c`
already did. The tunnel MTU counts for no more than the device below the
tunnel carries less the outer header (`ft_port_mtu()`): a tunnel's MTU can be
set above that by hand, and Linux then holds the outer packet to the lower
device's MTU, so the hardware does too (A340). The full-MTU case below is the proof: a datagram that exactly fills
the tunnel MTU is carried in hardware rather than excepted.

An egress direction of either mode other than TCP stays in software from an
Ethernet LAN, whatever MTU the LAN advertises, the offline-port detour that
carries IPv4 UDP into a smaller path taking no tunnel: the port receives a full frame,
more than the tunnel carries, and the microcode would fragment the outer packet
of an oversized one -- for 6o4 with DF clear, since the insert fills that field
itself -- and its fragments of a received frame carry no payload, so the
packet would be lost where Linux sends the inner Packet Too Big or ICMP
([architecture.md](architecture.md#native-context-and-admission),
[ipv6.md](ipv6.md#packets-larger-than-the-path)). Measured before the bound
covered IPv6: a 6o4 datagram one byte over the tunnel MTU left the WAN port as
two outer fragments, the first all zeros past its header, and no Packet Too
Big came back. TCP is carried both ways, its MSS clamped to the tunnel.

## Per-tunnel-device counters

The firmware counts bytes and packets into a record the two opcodes name, and
the adapter holds one such record per tunnel device — a plain record, the kind a
VLAN device gets, not the timestamped kind a session's opcodes read. The strip
counts into its receive half and the insert into its transmit half, so one
record describes the tunnel device rather than either flow, and `ip -s link
show` on the tunnel device includes what the hardware forwarded through it,
restated into the inner-packet bytes the device itself counts.

The framing to restate was measured on the DK, not inferred. With a 104-byte
inner packet on an untagged path, the strip's record read 118 bytes per frame
and the insert's read 138. A tunnel device counts the inner packet alone on
both sides, so the receive overhead is `ETH_HLEN` — the strip counts the
Ethernet header and the inner packet but not the outer header it removed — and
the transmit overhead is `ETH_HLEN` plus the outer header, the whole frame the
insert put on the wire. A tag or a PPPoE session under the tunnel adds its own
bytes to both, by the same reasoning the VLAN and session records follow. The
record is one per device and serves both directions, so each half's framing is
named from the side that feeds it, and where the two sides' under-tunnel stacks
differ the first direction admitted publishes, exactly as a session's record
does. `/proc/ask_flowtable/status` carries `tunnel_records`/`tunnel_slots`,
and `/proc/ask_flowtable/devices` one `tunnel` row per device, keyed on the
same `dev/mode:local>remote` string the flow rows carry in
`in_tnl=`/`out_tnl=`, so the two can be joined.

## Eligibility

Beyond the rules a routed flow already satisfies:

- The device must be a `sit` or `ip6_tnl` tunnel with a fixed remote, and its
  mode must match the flow's family: 6o4 for an IPv6 flow through `sit`, 4o6 for
  an IPv4 flow through `ip6_tnl`.
- The outer endpoints, TTL and traffic class the walk recorded must match the
  tunnel device's configuration, and the outer destination must be a routable
  unicast address with a resolved neighbour on the device below.
- The TTL must not be zero (inherit), and a `sit` tunnel must not inherit the
  inner TOS; the hardware writes the header it is given.
- A direction that strips an `ip6_tnl` tunnel set to `dscp inherit` stays in
  software: the strip's copy adds the outer ECN bits into the codepoint (A371).
- The four Ethernet mangle words must be the tunnel's own local address,
  zero-padded, and the destination is taken from the outer next hop.
- The outer packet's Ethernet source is the address of the device below the
  tunnel, which it leaves by, whether or not that is the port's own.
- A tunnel and an IPsec transform may not appear on the same flow.
- A 4o6 outer receive packet must be allowed by inbound XFRM policy without a
  transform (Linux checks none for 6o4).
- No VRF may exist in init_net, for either mode.
- No device the outer packets cross between the port and the tunnel may carry
  an upper device's receive handler (an ipvlan, a macvlan) other than its
  bridge's; the port's own counts only while no 802.1Q device on it carries
  the tunnel.
- The outer packets must pass the router's own hooks untouched: output and
  postrouting for those inserted, prerouting and input for those stripped.
- A tunnel the kernel's walk crossed but the adapter's did not reach is refused
  rather than dropped from the description, which would forward with no outer
  header at all.

## Verification

`tools/tests/flowtable_security.py` verifies on the DUT that correct
6o4 and 4o6 replies increment hardware counters, while changing only the outer
source, destination or encapsulation protocol produces neither delivery nor
hardware counter increments. It exercises 4o6 both directly and with
destination options. It also changes inbound XFRM policy after offload,
checks block, ESP requirement, blocking default and device selectors, then
checks recovery and policies that permit hardware forwarding.

Host-side, `tools/host_tests/flowtable.c::test_tunnel` compiles the production
decoder against a simulated kernel and covers a 6o4 and a 4o6 tunnel on each
side, both directions, a tunnel over a VLAN device, over a bridge and over a
PPPoE session, and the declined paths — a mode that does not match the family,
a TTL of zero, an inherited TOS on `sit`, the strip of an `ip6_tnl` tunnel
that copies the outer DSCP inward, endpoints that do not match the
device, a tunnel plus an SA, a hop the walk crossed but the adapter did not
reach, and the outer neighbour not resolving. `test_tunnel_stats` covers the
record ownership and the measured framing; `tools/host_tests/tunnel_hm.c`
pins both header manipulations against the shipped SDK header, including the
insert word's mode, size and IP-identification start, and the flow-described
statistics index the opcodes take from the description rather than from a
registered interface.

On hardware, `tools/tests/flowtable_tunnel.py` runs LAN VM → DUT → tunnel
→ orchestrator, with a real `sit` or `ip6_tnl` tunnel on both ends. Every
routed case captures the outer frames the DUT put on the wire and reads the
header back — the endpoints, protocol 41 or next header 4, the TTL, a correct
IPv4 checksum, the inner hop count decremented once, and the absence of DF —
which the counters alone cannot show:

| Case | Both modes | Evidence beyond the counters |
| --- | --- | --- |
| Routed UDP | yes | 64 hardware packets per admitted direction (4o6 upload stays in software); tunnel identity and captured outer header match the device's configuration, DF absent |
| Full-MTU datagram | yes | a datagram filling the tunnel MTU is carried in each admitted hardware direction, so the microcode's size check counts the outer header |
| TCP | yes | half a megabyte on one connection with both directions in hardware and the cookies unchanged |
| Fixed marking | yes | `test_fixed_marking`: a configured `tos`, or `tclass` and `flowlabel`, on every outer header the insert builds, each beside the carried packet's ECN field and matching Linux's own outer headers for the same tunnel; `ip tunnel change` under the live connection retires it, and the readmitted insert carries the new marking |
| Per-flow label | yes | `test_flow_label`: a 4o6 tunnel with no configured label, the LAN port's packets steered (RPS): every outer header of one TCP connection, Linux's before the offload and the insert's after, carries the same nonzero label |
| Inherited traffic class | yes | `test_inherited_traffic_class`: `tclass inherit` puts the carried AF21 on every inserted outer header; a `sit` tunnel's `tos inherit` is declined, and Linux carries the connection. `test_inherited_traffic_class_after_remark`: under a remark class both headers leave at EF |
| Outer codepoint on receive | yes | `test_outer_codepoint_on_receive`: replies under AF21 outer headers reach the LAN VM at their own codepoint and ECN field; `dscp inherit` turned on under the live flow retires the strip, every later offer is declined, and Linux delivers the copied codepoint with each reply's ECN field, CE included |
| Outer CE on receive | yes | `test_outer_ce_on_receive`: the WAN host marks every outer header it sends CE; the replies sent ECT(0), ECT(1) or CE reach the LAN VM CE, every Not-ECT one is a frame error on the DUT's tunnel and never arrives, Linux sees every outer packet and the strip counts none; with the mark gone the strip carries the next replies with their own ECN field |
| DSCP remark | yes | `test_remark_rewrites_the_carried_header`: a class remarking to EF rewrites the carried header and nothing else in it. Replies through the hardware's strip, sent at AF11 across all four ECN encodings (and, in IPv6, under a leased flow label), reach the LAN VM at EF with the encoding and label as sent; an ECN-capable TCP connection's segments through its insert leave at EF with ECT(0) on data and none on bare acknowledgements |
| Reconfigure under load | 6o4 | `ip tunnel change` of the TTL retires the flow through the link watch, and the flow readmitted afterwards carries the new TTL on the wire |
| Delete under load | yes | deleting the tunnel device retires both directions and leaves the bindings up, so the next flow is judged against whatever tunnel exists then |
| Outer neighbour moves | yes | `test_outer_neighbour_moves`: the WAN host's outer endpoint announces a second MAC (a gratuitous ARP for 6o4, an overriding Neighbor Advertisement for 4o6) and later its own again. For 6o4 the endpoint is an address of the WAN host's own, because its ARP for every other host on the segment would move the DUT's entry for its segment address straight back; each move retires the generation through the neighbour watch, one established TCP connection returns to hardware by itself, and its inserted outer frames leave for the MAC announced |
| Outer route moves | yes | `test_outer_route_moves`: the DUT's route to the outer endpoint moves to a gateway at the second MAC and back on-link; the route watch matches the outer destination in the outer header's family, retires the generation, and the same connection's readmitted outer frames follow the route's next hop |
| Shaped download | yes | `test_shaped_strip_comes_back_with_its_insert`: a police in software on the WAN port's ingress keeps a TCP connection's strip in Linux (`tc_refused`, the police metering the download) while its insert runs in hardware; removed under the live connection, it has the insert retired (`tc_invalidations`) and both halves back in hardware within seconds, each row moving and the tunnel's record counting what they did (A501) |
| Over a PPPoE session | yes | `flowtable_pppoe.py::test_tunnel`: the insert carries the outer header, the session header and the WAN tag, the strip removes all three; the outer frames reach the concentrator's ppp device, which only a frame addressed to it and to this session does; one session and one tunnel record, each held by both directions |

Both directions of both modes offload at the path's line rate: measured LAN VM
→ DUT → tunnel → orchestrator over four TCP streams, 6o4 ran 9.15 Gb/s
inserting and 9.14 Gb/s stripping, 4o6 ran 9.14 and 9.08, each at low single-
digit DUT CPU with the ports' software receive counters flat. That is the same
ceiling the delivered NAT and IPsec measurements reached, so a paired CMM boot
would only confirm a tie at line rate; it was not run. All of it on the KASAN
image, with the adapter's error, fatal and quarantine counters at zero
afterwards.

## What this does not carry

**The don't-fragment bit**, as above: the offloaded outer header never carries
it, matching CMM, so the tunnel's pmtudisc reaches the wire only for
CPU-forwarded frames.

**Routed multicast through a tunnel**, which is a different learner against the
same encoder and is not built.
