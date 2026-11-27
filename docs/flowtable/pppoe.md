# Linux flowtable PPPoE

Session offload in the ASK flowtable adapter: why a session cannot be derived
the way a tag can, what stands in for the neighbour and the Ethernet
destination a ppp device does not have, what a session costs in the
encapsulation budget, where its byte counters live, and the hardware proof.

The accepted boundary is the
[supported scope](README.md#supported-scope). This document
explains the mechanism behind it; the [VLAN guide](vlan.md) covers
the device walk and the logical/physical split, which a session extends rather
than replaces.

## Where the session comes from

A tag is derived. A session is handed over, and it has to be.

`ft_path_stack()` derives a tag stack by descending from the logical device to
the physical port, one lower neighbour at a time. That walk stops dead at a ppp
device: `ppp_generic` registers no netdev adjacency, so there is nothing below
it to descend to. The session id and the concentrator's address are not in a
netdev at all — they live in a `pppox_sock` this module has no view of, and no
exported interface offers them.

So the hop arrives from the one walk that can resolve it.
`pppoe_fill_forward_path()` records `{session id, concentrator MAC}` and moves
the context down to the device the session runs over; patch 140 carries that
record — the device included — through `nf_flow_route` and the tuple to
`cls->nf_session` and `cls->nf_session_reverse`, paired with the two
destinations exactly as `nf_dst`/`nf_dst_reverse` are. The adapter's own walk
then splices it in: the session hop is taken *before* the loop, and everything
below it is derived as usual, so a session over a VLAN device or a bridge is
still walked rather than assumed.

Taking a second `dev_fill_forward_path()` in the adapter was rejected. Two
walks can disagree, and the one that would then describe the hardware is not
the one the rule was built from. One walk, one truth — which also means the
only cross-check available is the one thing the rule does carry, the
`FLOW_ACTION_PPPOE_PUSH` sid, and that is checked against the record. The
adapter does ask the ppp unit's own hop once more at admission, but only
whether the record is still the session the unit runs
([Retirement](#retirement)): nothing is described from that answer, and a
record it does not confirm retires the flow, which the next packet walks
again.

The record is only taken from a walk that ends on a port the flowtable lists.
One that ends on the WAN port between a carrier flap and the daemon adding it
back keeps the default path, the ppp device as the reply's ingress and no
session, which the adapter cannot offload; the route records the port, and
the port joining the table retires the flow, so that its next packet walks
the session again (see [VLAN](vlan.md), which works the same way).

## What Linux describes, and what it does not

Three gaps, and the contract is mostly about them.

**There is no pop, and no selector.** `nf_flow_rule_route_common()` emits
`FLOW_ACTION_VLAN_POP` for an 802.1Q ingress tag and nothing at all for an
ingress session — Linux has no PPPoE pop action to emit. `nf_flow_rule_match()`
fills the VLAN and CVLAN dissector values for a tag and nothing for a session.
So the rule for a direction whose frames *arrive* inside a session is
byte-for-byte the rule an unencapsulated flow produces: same key set, same four
Ethernet mangles, same action count. Only `cls->nf_dst_reverse->dev` being a
ppp device says otherwise. That is why the hardware proof counts both
directions separately and why `_both_directions()` exists: an ingress session
is the half most likely to be silently refused and the hardest to notice.

**There is no Ethernet destination.** A ppp device is `IFF_NOARP` with
`addr_len` zero, so `arp_constructor()` rewrites the key of every neighbour on
it to `INADDR_ANY` and leaves the hardware address zero.
`flow_offload_eth_dst()` reads that neighbour and writes **zeros** into the
four Ethernet mangle words. The real destination is the concentrator, which the
session names and nothing else does. The adapter therefore requires those words
to be exactly zero for a session egress and takes `dst_mac` from the session —
requiring the zero rather than ignoring the words is what stops a future kernel
that starts resolving something there from being silently overridden.

**There is no neighbour to watch.** `ft_neigh_matches()` excludes `NUD_NOARP`
deliberately, and a neighbour keyed on `INADDR_ANY` would not be found by a
lookup on the next hop anyway. A session egress is therefore published on the
watch list holding no neighbour at all, which is the first time watch-list
membership and neighbour ownership came apart: `ft_neigh_detach()` now unlinks
by the list's own emptiness, because an entry can be on it with nothing to
release, and an entry missing from it is retired by nothing.

Everything else about the routed contract is unchanged. The borrowed
destination, its FIB-generation cookie, `dst_check()` and the route
invalidation all still come from `nf_dst`; the Ethernet *source* is still the
physical port's, because `flow_offload_eth_src()` reads it from
`other_tuple->iifidx` under NEIGH, which is the port. No patch-140 change to
the transmit type was needed: unlike a bridge hop, a PPPoE hop does not force
`FLOW_OFFLOAD_XMIT_DIRECT`.

## The budget

`NF_FLOW_TABLE_ENCAP_MAX` is two, and a session spends one of the two. So a
direction can carry a session and one tag, and PPPoE over QinQ is refused —
by Netfilter first, which declines the path outright, and by the adapter's own
budget check, which states the bound rather than inheriting it from somebody
else's loop.

That ceiling is not theoretical here. The bench's access concentrator lives on
a standing VLAN, so the session runs over `eth4.3900`: **every case in the
proof below already spends both slots on the WAN side**, and the tagged-LAN
case adds a tag on the other side so each direction describes something on each
side at once.

Two orderings follow from the session being the innermost header. The push
actions are emitted outermost first, so the session push comes after every tag
push; and the encoder's opcodes insert PPPoE before VLAN before Ethernet, so
the session ends up inside the tag on the wire. Neither needs a reversal of its
own — `ft_encap()` reverses tags because two conventions meet there, and a
session has only one place it can be.

## What the encoder already had, and what it did not

The header manipulations existed. `INSERT_PPPoE_HDR` and `STRIP_PPPoE_HDR` are
in the shipped microcode, `fill_actions()` already emitted both, and
`dpa_l2hdr_info` already carried `pppoe_present`, `add_pppoe_hdr`,
`ac_mac_addr` and `pppoe_sess_id`. What was missing was a way to describe a
session that comes from a flow rather than from a registered PPPoE interface:
`struct cdx_l2_encap` carried only tags, and `apply_l2_encap()` refused any
description that named a session at all.

One thing had to be added rather than plumbed. Both opcodes reach the logical
statistics area by an index a registered interface owns: the insert reads one
off the description, and the strip looks one up by interface id. A
flow-described session is registered as nothing, so the insert would have aimed
the microcode's counter update at the unallocated index zero — another
interface's record — and the strip would have failed outright, since its lookup
resolves an interface of type `IF_TYPE_PPPOE` and is handed a physical port.
Both now take their index from the description, the insert from
`pppoe_stats_offset` and the strip from `pppoe_rx_stats_offset`, which is what
lets the adapter own a record rather than borrow an interface's. A session only
ever reaches the description through a flow, so the registered-interface arms
are gone rather than kept beside a flag choosing between them.

An index of zero then means no record at all and both opcodes emit a null
pointer. That arm rests on weaker evidence than the VLAN one: the VLAN insert's
field is documented in the SDK header as "base of stats area or stats pointer,
null no stats", the two PPPoE structures carry no such comment, and the only
evidence that null means "no statistics" for them is that NXP's own
`INCLUDE_PPPoE_IFSTATS`-disabled arms write zero. It is now the degraded arm
rather than the normal one — a session that got a record names it — and it is
reached only when the firmware pool is empty. `tools/host_tests/pppoe_hm.c`
pins both arms against the shipped header: the index the description names for
each opcode and the null pointer when it names none.

## Eligibility

Beyond the rules a routed, tagged flow already satisfies:

- At most one session per direction, and it must be the outermost hop. This is
  structural rather than guarded: the hop is taken before the walk loop, so a
  second ppp device, or one beneath a tag, is declined by the loop as any other
  unsupported upper device is.
- The session must have completed discovery: a session id of zero is reserved
  for discovery itself, and a concentrator address that is not a valid unicast
  Ethernet address describes nothing the hardware could reach.
- The device the session runs over must resolve. Its address is the session's
  Ethernet source, as `pppoe_xmit()` builds the header against it, so a device
  carrying an ISP's MAC binding is carried with it
  (`flowtable_pppoe.py::test_cloned_wan_mac`).
- A session the kernel's walk crossed but the adapter's did not reach is
  refused rather than dropped from the description, which would forward with no
  session header at all.
- A session and its tags together may not exceed `NF_FLOW_TABLE_ENCAP_MAX`.
- The four Ethernet mangle words must be zero on a session egress, and the
  `FLOW_ACTION_PPPOE_PUSH` sid must equal the one the walk resolved.

The address family is not one of these rules. `en_ehash_insert_pppoe_hdr`
carries a version, a type, a code and a session id and no PPP protocol id at
all, so the microcode chooses between `0x0021` and `0x0057` itself, and it
chooses correctly: measured on this bench under CMM, IPv6 through a PPPoE
session runs at 8.95 Gb/s forward and 9.20 Gb/s reverse at roughly 2% DUT CPU,
with CMM's `v6connections` table holding all five connections mid-transfer and
its `pppoe` table registering the session. CMM reaches the opcode through the
same `create_pppoe_ins_hm()` and the same `INSERT_PPPoE_HDR`, and iperf3
completed cleanly, so the peer parsed every frame the microcode emitted. A
wrong protocol id is a header the peer discards, which would have shown as loss
rather than as a rate.

An IPv4 UDP upload from an Ethernet LAN into the session is carried in
hardware through the offline-port detour (A385): a port receives at least full
frames, more than the session's 1492, and the microcode's fragments of a frame
the port received carry no payload, so the LAN port's entry hands each frame
untouched to the detour's offline port, whose entry strips, translates, inserts
the session header and fragments, whole, what exceeds the session. A DF one
that does not fit goes to Linux from the LAN port for its Fragmentation Needed.
The fragments each carry a session header of their own, its length theirs
([architecture.md](architecture.md#the-offline-port-detour)). IPv6 UDP into the
session stays in software, where Linux answers it with Packet Too Big
([ipv6.md](ipv6.md#packets-larger-than-the-path)). TCP is carried as it is, its
MSS clamped by the uplink, and so is the direction out of the session. A
session negotiated at 1500 over a 1508-byte Ethernet (RFC 4638) is no smaller
than the LAN, so its UDP needs no detour. The detour takes no direction out of
the session, whose frames the offline port hands back rather than classify to
its entry (A393): a download into a LAN path below the session's MTU stays in
software. Linux
offers an IPv6 flow again about
once a second while its upload forwards in software. With no IPsec policy
configured both bounds refuse that offer before taking RTNL, and the installed
download direction answers its own offer from its entry, so a partially
offloaded flow costs no admission lock
([architecture.md](architecture.md#native-context-and-admission)).

## Receive identity

Each TCP and UDP receive entry matches the negotiated concentrator MAC and
session ID, plus the physical port, inner addresses and ports, and tunnel
fields. TCP and
UDP select separate tables. The loader adds PPPoE schemes in C ahead of their
native counterparts, sharing the existing tables; the XML stays unchanged.
Native entries use eight zero bytes in place of the session identity, so a
session frame cannot use a native entry. Physical IPv4 keys are 56 bytes and
IPv6 keys are 55 bytes; SEC's private keys retain their original sizes and have
no session identity.

The routed three-tuple tables, which hold routed multicast groups and the
transit tunnels of [transit.md](transit.md), bind a session by its ID alone.
Their one scheme is reached by the TCP and UDP tables' misses as well as
directly, and a miss names one scheme, so the key cannot carry an Ethernet
source for session frames without carrying one for native frames too. It ends
instead with the first four bytes of the PPPoE header -- version and type,
code, session ID -- which are zero for a native frame (A391). A session frame
cannot use a native entry there either, and a frame in another session misses
(`flowtable_transit.py`'s session cases inject both). What the key does not
hold is the sender: a frame with the session's ID and a transit flow's
addresses is forwarded in hardware from any source MAC, without the
concentrator check patch 151 makes in software, and two concentrators on one
port that gave the router the same session ID would share a transit entry.
That is a host on the access segment that knows the session; only transit
flows received in a session are exposed to it.

Patch 151 also checks the concentrator MAC before IPv4 or IPv6 software
flowtable forwarding. The software tuple already checks the session ID.
This prevents a hardware miss from bypassing the ordinary PPP receiver's
peer check in software. Both hardware directions remain eligible under the
MTU rules above.

`flowtable_pppoe_binding.py` tests both families with software and hardware
flowtables: wrong IDs and peer MACs must deliver nothing, while valid replies
before and after them must arrive and increment hardware counters when enabled.

## Per-session counters

The firmware counts bytes and packets into a record in the logical statistics
area, and the two opcodes are what name the record: the insert counts what it
encapsulated into the record's transmit half, the strip counts what it
decapsulated into its receive half. So one record describes a **session**
rather than either flow — and the adapter holds it for the **ppp device** the
session runs on, which is where the counters are read: `ip -s link show ppp0`
includes what the hardware forwarded through the session, restated into the
payload bytes the ppp device itself counts. The
[interface counters guide](statistics.md) has the fold, the measured
framing and the lifetime rules shared with the VLAN devices' records.

Keying on the device rather than on the session identity is what makes the
device's counters monotonic: a record that came and went with the flows would
drop them back to zero every time the connection went idle. A ppp device
carries one session at a time, and a session renegotiated under a device that
stays is still that device's traffic. The identity the path walk resolved — the
session id, the concentrator, the device the session runs over — is kept on the
record for the `/proc` row, following the last direction admitted, so the row
still joins with the flow rows.

**The pool is four records deep and shared with the legacy owner.** It is the
same `MAX_PPPoE_INTERFACES` carve a registered PPPoE interface allocates from,
so a fifth ppp device — or a fifth between the two owners — finds it empty.
That is not a refusal: counters are observability and forwarding is the
product, so the flow installs and forwards, the opcodes are given an index of
zero, and the device carries no counters for as long as it has the record. The
answer a device gets is the answer it keeps; returning a record later does not
retrofit one, because a live connection's counters beginning halfway through it
would be worse than none.

Which is why the degradation is visible rather than silent.
`/proc/ask_flowtable/status` carries `session_records` and `session_slots`, and
`/proc/ask_flowtable/devices` one `session` row per ppp device with a record:

```
session dev=ppp0 ifindex=18 pppoe=1@00:11:22:33:44:55 lower=7 refs=2 slot=yes rx_packets=… rx_bytes=… tx_packets=… tx_bytes=…
```

`slot=none` is a device the pool had nothing for. `pppoe=` repeats exactly
what the flow rows carry in `in_ppp=`/`out_ppp=`, so the two can be joined, and
`refs` is how many directions currently name the record — two for one
connection across it, zero for a device whose connections have all gone and
whose totals are waiting for the next. The numbers are the firmware's own, whole
frames less the headers already handled; the device's `ip -s link` shows them
restated.

The mechanism is one design for every encapsulation: the backend API names the
shape of the record (`CDX_FT_STATS_TIMESTAMPED` for the timestamped records a
session's opcodes read, `CDX_FT_STATS_PLAIN` for the ones a VLAN's do), not the
feature, so a VLAN device asks for a slot with the same call and is folded the
same way.

## Retirement

A session drop is **self-healing, and selective**, which was not the
expectation. The route is usually what notices first: pppd's peer route dies
with the device, the flow borrowed that destination, and the route watch
retires both directions, typically before the device is unregistered. That
ordering is no longer load-bearing. The retirement it starts runs
asynchronously, so the watch list can still name the ppp device when its
unregistration arrives, and a ppp device is neither bound nor any direction's
port: its unregistration, like a VLAN device's, a bridge's or a tunnel
device's, retires exactly the flows using it and never escalates to full
invalidation. The same holds for a VLAN device the session runs over, and for
the ppp device under a tunnel (DS-Lite on a PPPoE WAN), both of which the
entry holds and watches as devices its path crosses. The bindings stay up,
admission is never disabled, nothing re-arms, and the next packet re-offers
the flow against whatever session exists then.

A session can also end under a unit that stays. pppd dialling on demand
(`demand`) keeps the ppp device, its addresses and its routes across a
redial: only the PPPoE channel leaves the unit, and the device raises no link
event, so neither the route watch nor the device watch notices. Left alone,
the hardware would go on inserting the ended session, which the concentrator
drops, and since the hardware carries that traffic, none of it would reach
the unit, whose pppd then never sees a packet to dial for. Patch 070 has the
unit announce a channel joining or leaving as `NETDEV_CHANGEINFODATA` — a
connect at once, a disconnect from a work item queued after the grace period
that lets every walk which saw the channel add its flow — and the adapter
retires every flow through the ppp device on it (`ft_netdev_event()`), as it
does for a tunnel whose parameters changed. While the unit has no session the
walk caches nothing: `ppp_fill_forward_path()` and
`pppoe_fill_forward_path()` report a missing channel and an unconnected
session as `-EAGAIN`, so a retired flow's next packet goes on to the unit,
which loops it to pppd and dials, and the first packet once the session is
back walks it whole. A flow cached on the ppp device meanwhile would keep it
as the reply's ingress, which admission refuses for as long as the connection
lasts.

The event retires only what is published by then, and an offer made from a
walk before the session ended can reach admission later: queued behind
others, or declined while RTNL was taken and made again. Admission asks the
unit's own hop for the session it runs now (`ft_session_current()`) and
retires an offer whose recorded id, concentrator or lower device it does not
run; a redial that got the same session from the same concentrator is
admitted, since that is what the unit sends. Admission and the event both
hold RTNL, and the event comes only after the channel has left, so an offer
is either published before the event and retired by it, or sees the unit as
the event reports it. A channel joining is announced the same way, which
costs a flow through the device a walk and an offer at most.

On OpenWrt, netifd's `ppp-down` hook marks the interface down when the
session ends and removes the routes netifd owns, so there a demand unit keeps
its device but not those routes until the next session; neither the
retirement nor the deferral depends on them.

What the adapter depends on otherwise is the ppp device itself: its MTU — which
arrives at 1492 without anyone setting it, the eight bytes of overhead already
in it — its link state and its removal, all through `ft_entry_uses()` on
`out_logical`/`in_logical`. The ppp MTU counts for no more than the device
below the session carries less those eight bytes (`ft_port_mtu()`): a ppp MTU
set to 1500 over a 1500-byte port, outside RFC 4638's baby jumbo frames, is
held to 1492, the frame the hardware would otherwise send being 1508 (A340).

## Verification

Host-side, `tools/host_tests/flowtable.c::test_pppoe` compiles the production
decoder against a simulated kernel and covers a session on each side, both at
once, a session over a VLAN device and over a bridge, the hairpin whose two
directions differ only by a session, the lifecycle of an entry holding no
neighbour, and twenty-two declined paths. `tools/host_tests/pppoe_hm.c` covers
the two header manipulations and `apply_l2_encap()` against the shipped SDK
header, including the session-id byte order — which the legacy control path
reaches by applying `htons()` twice, so it is worth stating — and the index
each opcode takes from the description. `tools/host_tests/flowtable.c::test_pppoe_stats`
covers the ownership: one record per ppp device rather than per flow or per
direction, the same record found for a second connection and for a session
renegotiated under the same device, the record kept with its slot when the
last direction retires and freed only when the device goes, the receive
framing growing by the tag a session runs over, a device the pool has nothing
for admitted without a slot and keeping that answer, and the index of zero the
encoder is then given. `test_pppoe_session_ended` covers a session ending under
its unit: the announcement retiring the flows through either direction's ppp
device and nothing through any other device, an offer from before it retired
at admission for a unit with no session or another id, concentrator or lower
device, a redial to the same session admitted, and the hop asked under a
tunnel as well. `tools/host_tests/flowtable_forward_path.c` compiles the
kernel's ppp and PPPoE hooks into the walk: every way a unit can be without a
session caches nothing, for either kind of table, and a bundle or a channel
without a hook falls back as before. `tools/host_tests/flowtable_ppp_link.c`
compiles the connect, the disconnect, the work item and rtnetlink's answer to
the event: a connect told at once under RTNL after `all_ppp_mutex`, a
disconnect queued after the grace period and never taking RTNL itself,
disconnects pending together told once, nothing for a closing or unregistered
unit, the device reference balanced on every path, and a NEWLINK that names no
bonding event.
`tools/host_tests/ifstats.c` covers the allocator underneath that — the two
pools' geometry, the index each record yields against the address it names,
exhaustion, reuse and the lifetime of a record across deinit — because an index
that names the wrong record is a counter update landing in another interface's
memory, which no hardware run would show. Thirty mutations of the guards
described here were reintroduced one at a time; twenty-eight were caught. The
two that were not were redundant guards subsumed by others, one of which was
also the only thing bounding the walk; both were removed and the bound made
structural instead.

On hardware, `tools/tests/flowtable_pppoe.py` runs LAN VM → DUT → session
→ orchestrator, with a real `pppoe-server` on the far end and `pppd` on the
DUT over `eth4.3900`. Every case asserts the session id and concentrator the
adapter recorded against `/proc/net/pppoe`, which is the kernel's own
independent view of what was negotiated:

| Case | Hardware packets, each direction | Evidence beyond the counters |
| --- | --- | --- |
| Routed UDP | 64 | session recorded on the direction that inserts it and the one that strips it, and on neither LAN half; both directions name the physical ports; the forward MTU is 1492 with nothing having set it |
| Routed UDP over IPv6 | 64 | the same session, carrying a v6 connection whose every datagram was answered — so the peer parsed every frame, which is the only thing that establishes the PPP protocol id the microcode chose |
| Session counters | 64 | the session's own record moved by the burst in both halves, with two references to one record and no row left behind once the connection retires |
| Source NAT | 64 | the concentrator observed the translated source, so the rewrite and the encapsulation reached the same frame in the right order |
| Tagged LAN | 64 | a tag on the LAN and a tag plus a session on the WAN: each direction pops one and pushes two, asserted per direction rather than as a set |
| Full-MTU datagram | 16 | a 1464-byte payload fills the 1492 path MTU, so the microcode's size check counts neither the eight session bytes nor the four tag bytes |
| TCP | ≥100 segments | half a megabyte each way on one connection, cookies unchanged |

Two cases assert behaviour rather than a count. Lowering the ppp device's MTU
moves only the direction leaving by it, the other keeping the LAN port's, with
one connection retiring as a single invalidation because both directions share
a handle — and the session identity is unchanged across it. And hanging the
session up retires both directions through the route watch with the bindings
untouched, no invalidation and no re-arm, after which a redial and ordinary
traffic readmit the flow against the **new** session id and concentrator, which
is what a stale entry would fail while forwarding happily into nothing.

All of it on the KASAN image, with the adapter's error, fatal and quarantine
counters at zero afterwards.

## What this does not carry

**A multilink bundle, or a ppp channel other than PPPoE.**
`ppp_fill_forward_path()` declines a bundle, and a PPTP, L2TP or tty channel
has no hook of its own: the walk falls back to the ppp device as the reply's
ingress, which admission refuses, and such a flow stays in software. A session
ending under a unit that stays is carried ([Retirement](#retirement)); that is
`demand`, and multilink, which never offloads. `persist` alone does not keep
the unit: unless it dials on demand or bundles links, pppd closes the unit
when the link goes down, and its unregistration retires the flows.

**Counters for a fifth session.** The firmware pool is four records deep and
shared with the legacy owner, so a fifth session forwards without any. That is
a bounded gap rather than an unimplemented feature: the flows install, the
counters are the only thing missing, and `slot=none` in
`/proc/ask_flowtable/devices` says which sessions it happened to. Widening the
pool means moving a MURAM carve the legacy owner also allocates from, which
belongs to item 9 rather than here.

**PPPoE relay**, which is a different feature: session-to-session forwarding
through `REPLACE_PPPOE_HDR` and the relay classifier table, deleted from CMM
and CDX as dead code before this increment and not reintroduced by it.
