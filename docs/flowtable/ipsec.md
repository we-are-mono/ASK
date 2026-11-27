# IPsec without CMM

Roadmap item 6. What the hardware already does, what patch 040 actually is,
and the control plane that replaces the one it was built for.

This document is the decision and the contract. It is written before any code,
because the roadmap asks items 5 to 8 each to settle a feature-specific
hardware eligibility contract first, and because the two available
architectures here differ in what the tree carries forever rather than in how
long they take to write. CDX's FCI plane (`cdx_cmdhandler.c`, the
`control_ipsec.c` command handlers, the SA lifetime timer) has since been
removed; references to it below describe the tree as it was then. So has
patch 040's half for CMM: the `NETLINK_KEY` protocol in `af_key.c`,
`x->offloaded` and its output path, `net/xfrm/ipsec_flow.c`,
`parent_sa_handle` and the kernel's own handle allocator. The `x->handle`
index stayed, holding only the handles the backend gives packet-offloaded
states (step 4, the slow path).

## The shape of the problem

IPsec is the first remaining item where the mechanism Linux supplies and the
mechanism the hardware supplies are *both* present and do not meet. Linux has
had a device-offload API for IPsec since 4.13 and a packet-offload mode since
6.2. CDX has had a SEC datapath since NXP wrote it. Neither knows about the
other, and the thing that used to join them is the daemon being retired.

Concretely, in a flowtable boot today:

- **Two** ownership gates skip IPsec, not one, and they are easy to mistake for
  each other. `cdx/cdx_cmdhandler.c:165` skips `CMD_INIT(ipsec)`, so the SA
  caches are not initialised, the CAAM job ring is not claimed and the datapath
  frame-queue hook is not registered. Separately, `cdx/cdx_main.c:395` jumps
  over `cdx_dpa_ipsec_init()` and the scatter-gather and skb-return buffer
  pools, so the SEC **offline port, buffer pool and PCD frame queues** are
  never built at all. The second one is the one that matters most and the
  easier to miss: its absence surfaces as a shared descriptor that cannot be
  created, several layers from the cause, with no log line naming a pool.
- `to_sec_fqid` is written only from the CMM path, so no frame selects SEC.
- `devlink trap policer 2` — the SEC meter registered by the QoS increment —
  meters nothing, which `cdx/cdx_devlink.c:99` already says is temporary.

## Patch 040 is the kernel half of a userspace design

This has to be said plainly because the opposite reading is easy and it changes
what the work is. `patches/kernel/<line>/040-ask-xfrm-ipsec-offload.patch` is 2,319
lines and its header describes a fast path wiring `xfrm_state` into SEC. It
does not do that. It wires `xfrm_state` into a **netlink bus whose only
consumer is CMM**.

896 of those lines — more than a third of the patch, and by far its largest
file — are added to `net/key/af_key.c`. They define a private message family:

```
NLKEY_SA_CREATE  NLKEY_SA_SET_KEYS  NLKEY_SA_SET_TUNNEL  NLKEY_SA_SET_NATT
NLKEY_SA_SET_LIFETIME  NLKEY_SA_SET_STATE  NLKEY_SA_DELETE  NLKEY_SA_FLUSH
NLKEY_SA_NOTIFY  NLKEY_SA_INFO_UPDATE  NLKEY_SA_SET_OFFLOAD
NLKEY_FLOW_ADD  NLKEY_FLOW_REMOVE  NLKEY_FLOW_NOTIFY
```

`ipsec_xfrm2nlkey()` serialises an `xfrm_state` into that sequence and
broadcasts it on `NETLINK_KEY`. The receiver is `cmm/src/module_ipsec.c`,
which subscribes through libfci's `FCILIB_KEY_TYPE` (`fci/lib/src/libfci.c:66`)
and re-encodes every message as an FCI `FC_IPSEC` command back into CDX. The
full path an SA takes today is:

```
strongSwan → XFRM netlink → xfrm_state → af_key nlkey broadcast
           → CMM module_ipsec → FCI → cdx control_ipsec → SEC
```

The daemon the no-userspace constraint forbids is not an alternative to patch
040. It is the half of patch 040 that reaches the hardware.

Two further corrections to the brief this work started from:

**`net/xfrm/ipsec_flow.c` is dead.** All 231 lines of it. `ipsec_flow_init()`
is called only under `#ifdef IPSEC_FLOW_CACHE`, which is defined nowhere in
the tree, so `ft->hash_table` is always NULL. A comment already in the patch
records this, added when `NLKEY_FLOW_REMOVE` was hardened against oopsing on
the NULL table it walks.

**`FLOW_OFFLOAD_XMIT_XFRM` in patch 140 is upstream context, not ASK code.**
The line is inside `nf_flow_dst_check()`, which upstream wrote. ASK's own
addition a few hunks below states the opposite of what its presence suggests:
`nf_flow_offload_dst()` returns NULL for any transmit type other than
`FLOW_OFFLOAD_XMIT_NEIGH`, with the comment "XFRM destinations are
deliberately excluded from the routed-neighbour adapter contract". The adapter
refuses these flows today; it does not half-handle them.

## What the hardware side already provides

The datapath is in better shape than the control plane, and one discovery
decides the size of this increment.

**The shared encoder already has the IPsec hook, and the flowtable backend
already calls it.** `cdx_ft_hw_add()` ends at
`insert_entry_in_classif_table_encap()` (`cdx/cdx_flowtable_hw.c:214`), and
that function contains, at `cdx/cdx_ehash.c:1190`:

```c
if (entry->status & CONNTRACK_SEC) {
        if (cdx_ipsec_fill_sec_info(entry, info))
                goto err_ret;
}
```

`cdx_ipsec_fill_sec_info()` (`cdx/cdx_dpa_ipsec.c:490`) walks the entry's
`hSAEntry[SA_MAX_OP]` handles and, per direction:

- **outbound** — sets `info->to_sec_fqid` from the SA's SEC context, plus
  `info->sa_family` and `info->tnl_hdr_size` (the whole ESP expansion: the
  direction's own on the path to the peer when the flowtable admitted it, else
  the SA's `dev_mtu - mtu`). The classifier action then enqueues matching
  frames to the SEC frame queue instead of the egress port.
- **inbound** — sets `info->l3_info.ipsec_inbound_flow` and replaces the table
  descriptor with the offline port's via `dpa_ipsec_ofport_td()`, so the
  post-decryption frame is classified on the OH port.

So the flowtable's hardware path does not need a new encoder, a new opcode
family or a new table. It needs two fields on `struct cdx_ft_rule` — the SA
handles — and `ct->status |= CONNTRACK_SEC`. Everything downstream of that is
code CMM has been exercising for years.

**`ipsec_init()` is nearly mode-agnostic.** `cdx/control_ipsec.c:1340` does
four things: initialise the three SA hash lists, call `cdx_ipsec_init()`
(CAAM job ring allocation and SEC era detection), start the SA lifetime timer,
and register the datapath FQ hook `cdx_get_to_sec_fq_handler`. Exactly one
line in it belongs to FCI:

```c
set_cmd_handler(EVENT_IPS_IN, M_ipsec_cmdproc);
```

This is the same shape QoS turned out to have — the hardware plane is built
unconditionally and only a consumer was missing — rather than the shape the
gating suggested.

## The decision: converge on `xfrmdev_ops`

Two coherent architectures existed. The tree takes the second.

**Option A, extend 040.** Keep `x->offloaded`, `x->handle`, the `state_byh`
hash, `skb->ipsec_offload` and the private direction enum; replace only the
netlink hop with an in-kernel notifier calling a new `cdx_ipsec_backend.h`
that mirrors `cdx_flowtable_backend.h`. Nothing upstream-shaped is adopted.

**Option B, converge on `xfrmdev_ops`.** Register `struct xfrmdev_ops` on the
SDK DPAA netdevs. `xdo_dev_state_add()` programs CDX directly from the
`xfrm_state`. Chosen.

### Why

**Mainline already has the semantics 040 hand-rolled.** The central trick in
040's output path is: when an SA is offloaded, do not encapsulate in software
— set a flag, skip `xfrm4_prepare_output()`/`xfrm6_prepare_output()`, skip
`x->type->output()`, and let the hardware add ESP. That behaviour is
`XFRM_DEV_OFFLOAD_PACKET` in this kernel, unpatched:

- `net/xfrm/xfrm_output.c:527` — `if (err <= 0 || x->xso.type ==
  XFRM_DEV_OFFLOAD_PACKET) goto resume;` skips the transform walk entirely.
- `net/xfrm/xfrm_output.c:854` — packet-offload tunnel mode goes to
  `xfrm_dev_direct_output()`, which pops the xfrm dst, sets
  `skb->dev = x->xso.dev` and transmits the *inner* packet, leaving the ESP
  and outer header to hardware.

040's `skb->ipsec_offload` and the four `if (skb->ipsec_offload) return 0;`
guards it needs in the encap helpers are a private reimplementation of a
kernel feature that landed after NXP wrote them.

**`offload_handle` is already the field CDX wants.**
`struct xfrm_dev_offload` carries `unsigned long offload_handle`, `dev`,
`real_dev`, `dir` and `type`. Linux already stores a driver cookie per state,
so `xfrm_state.handle` has nothing left to do.

The index beside it is a subtler question, and reading the datapath changed the
answer. `netns_xfrm.state_byh` is not bookkeeping: `dpa_ipsec.c:391` walks it
**per packet**, on the SEC decrypt-completion path, because a decrypted frame
arrives carrying nothing but its SA's handle in the trailer and the stack drops
it unless a `sec_path` naming the state is attached first. Deleting the hash
without replacing the lookup would break inbound IPsec entirely.

It is still deleted, because the lookup belongs on the other side of the
interface. The backend allocates the handle — it must, since the handle indexes
`sa_cache_by_h` and no caller can know which values are free — and it is handed
the `xfrm_state` by `xdo_dev_state_add()`, so it can answer `handle → state`
from the cache it already keeps. The legacy design needed an index in kernel
core only because CMM chose the handle and cdx had nothing but the number. Here
the same code that allocates the handle holds the state, and
`get_netdev_of_SA_by_fqid()` has already found that entry one line earlier on
the very path that wants it, so the second lookup collapses into the first.

**The consumer already speaks it.** `strongswan-6.0.3` is in the OpenWrt build
tree for this target and supports `hw_offload = packet` per child SA
(`src/libcharon/plugins/vici/vici_config.c:1951`), which its netlink backend
turns into `XFRM_OFFLOAD_PACKET` on the state
(`src/libcharon/plugins/kernel_netlink/kernel_netlink_ipsec.c:1666`). Enabling
hardware IPsec becomes one line in a swanctl connection, with no ASK package,
no ASK UAPI and no ASK daemon. Under Option A the same capability needs
something to originate the in-kernel programming, and the only honest
candidates are a private UAPI or reading policy out of strongSwan ourselves.

**It shrinks the carried patch rather than growing it.** Option B deletes
`net/key/af_key.c` (−896), `net/xfrm/ipsec_flow.c` and `.h` (−262),
`include/uapi/linux/pfkeyv2.h` (−1), the `xfrm_state`/`netns_xfrm` handle
fields and the `ipsec_flow_*` declarations in `include/net/xfrm.h`. Patch 040
goes from 2,319 lines to roughly half that, and what remains is hook points
rather than a protocol.

### What Option B costs, stated honestly

**The outbound slow path loses its SA pointer.** `cpe_fp_tx()`
(`patches/kernel/<line>/010-…:1699`) reaches SEC through
`dpaa_submit_outb_pkt_to_SEC()`, which reads `skb_sec_path(skb)->xvec[0]` and
looks the frame queue up by `x->handle`. `xfrm_dev_direct_output()` sets no
sec_path. The fix is a small hunk in `xfrm_output()` that attaches a
one-entry sec_path for packet-offload tunnel mode before the direct output —
about ten lines replacing the hundred 040 currently spends there — and the
lookup key becomes `x->xso.offload_handle`. This must not be papered over by
recovering the state from `skb_dst()`: the dst is popped before transmit.

**Packet offload is per-netdev; CDX's SEC is SoC-wide.** `xfrm_dev_state_add()`
binds a state to one `net_device`, either named by `xuo->ifindex` or derived by
routing the tunnel endpoints. Binding every SA to the WAN port is a modelling
choice, not a fact about the hardware, and the eligibility contract below has
to say so rather than let it be assumed.

**Mainline has no `parent_sa_handle`.** 040 carries one so CMM can migrate
live flows onto a rekeyed SA (`cmm/src/module_ipsec.c:545`,
`cmmUpdateFlowsWithNewSAInfo`). This is not a gap under the flowtable: an SA
change is a dependency change, and the adapter already has selective
retirement for exactly that shape — retire the generations that depend on the
old SA, let fresh traffic readmit against the new one. ISSUES A15 settled that
no resync is needed and that blackout-window losses are recovered by an xfrm
flush. So the field is dropped rather than reimplemented.

**`type_offload` must exist for ESP, and getting it took two config changes
rather than one.** `xfrm_dev_state_add()` refuses a state whose
`x->type_offload` is NULL before it ever reaches the driver, and that type is
registered by the ESP offload module. The test image had
`CONFIG_INET_ESP_OFFLOAD=m` against `CONFIG_INET6_ESP_OFFLOAD=y`, and the
initramfs does not even package `esp4_offload.ko`, so the v4 type was never
registered at all.

Setting `CONFIG_INET_ESP_OFFLOAD=y` alone does nothing, silently: it depends on
`INET_ESP`, which was `=m`, so Kconfig downgrades it straight back to `=m` and
`olddefconfig` reports nothing. Both symbols move to `=y`, matching the IPv6
side, which was already built in.

The failure this produces is worth recognising, because it looks like the
driver refusing the SA and is not: `ip xfrm state add … offload packet` fails
with *"Error: Type doesn't support offload"*, which is the `type_offload` gate
and happens before any `xdo_dev_state_add` runs.

`CONFIG_INET_IPSEC_OFFLOAD=y`, `CONFIG_INET6_IPSEC_OFFLOAD=y` and
`CONFIG_CPE_FAST_PATH=y` are all already set, so patch 040's code is compiled
into the test image today and its removals are live changes rather than edits
to dead config.

## The eligibility contract

What the hardware may be asked to carry. Everything outside this goes to
Linux, in software, exactly as it does today.

**The SA.** ESP only — `x->id.proto == IPPROTO_ESP`; AH is refused, as 040's
own check already does. Tunnel mode and transport mode, between IPv4 or IPv6
endpoints, either family inside: the peer is routed and its neighbour resolved
in the SA's own family (`ft_ipsec_peer_route()`, `ft_ipsec_peer_mac()`), and
the watch follows its next hop -- the peer on-link, the gateway otherwise --
through ARP or neighbour discovery alike. `flowtable_service_ipsec_outer6.py`
carries an IPv4 tunnel between IPv6 endpoints. NAT-T is IPv4's: ESP-in-UDP
over IPv6 needs a UDP checksum SEC was never shown to write, and is refused.
Ciphers as the CDX shared-descriptor builder supports them: CBC and CTR with
an HMAC, and AEAD — GCM at ICV 8/12/16. GMAC (`rfc4543`) is refused with
`EOPNOTSUPP` and belongs in software: SEC's IPsec protocol leaves the IV out of
the GMAC ICV, where RFC 4543 and every software peer authenticate it, so no
frame would pass the other side's check in either direction (A220). GCM is
admitted without reservation: A24a fixed the shared-descriptor sharing policy
that made it unsafe (DNCPE-2358, `43f29a0`) and GCM now outperforms CBC+HMAC
on TCP. The counter modes (GCM, CCM, CTR) take their IVs from the PDB, which
SEC counts up by one per frame, starting at a random point per SA as Linux's
seqiv salts each instance; SEC's own random IVs are only 64 bits there, and
two of them collide after about 2^32 frames, which under GCM gives away the
authentication key (A283). CBC keeps SEC's random IVs. The authenticator is admitted only at a truncation SEC has an
operation for, because SEC fixes the ICV in the operation itself: HMAC-MD5 at
96 or 128 bits, HMAC-SHA1 at 96 or 160, HMAC-SHA-256/384/512 at 128/192/256
(RFC 4868), AES-XCBC at 96, or null authentication. Any other truncation is
refused with `EOPNOTSUPP` and belongs in software, SHA-256 at 96 bits
included — strongSwan's `sha256_96`, and xfrm's default for `auth` rather than
`auth-trunc` — since every frame would carry an ICV of the wrong length (A223).
So is `cmac(aes)`: SEC has AES-CMAC-96 but cdx carries no CMAC, and with no
PF_KEY number it used to reach SEC as no authentication at all.
The traffic class follows Linux. SEC moves a tunnel's TOS or traffic-class byte
only whole, DSCP and ECN together. Decapsulation keeps the inner byte (RFC 4301
5.1.2.1) and applies RFC 6040's ECN rules (`PDBOPTS_ESP_TECN`, left off for a
`noecn` state, as Linux leaves them): an outer CE becomes an inner CE where the
inner header is ECN-capable. Over a Not-ECT inner header an outer CE is a mark
no compliant encapsulator lets arise; RFC 6040 drops that packet, and so does
SEC, where Linux's xfrm forwards it unmarked. Encapsulation copies the inner
byte to the outer header. That carries the DSCP as Linux does, and the ECN
field in RFC 6040's normal mode, CE included, where Linux sends CE as ECT(0).
States asking for what the whole byte cannot express are refused with
`EOPNOTSUPP` and stay in software: `decap-dscp` inbound, which would take the
outer ECN with the DSCP, and `dont-encap-dscp` and `noecn` outbound.
`flowtable_service_ipsec_dscp.py` measures each case.
NAT-T is carried through `x->encap->encap_sport/dport`, which the hardware SA
keeps. An in-place `XFRM_MSG_UPDSA` reaches no driver, so 040 refuses one that
would change a packet-offloaded state's ports or its output mark (`EINVAL`) —
the mark chose the route that addressed the SA, and the adapter's watch routes
the peer with it again when it moves. The lifetimes are enforced by the
kernel's own expiry, from the counters the adapter publishes into `curlft`, so
they stay updatable. Deleting and adding the state is what programs new ports
or a new mark. TFC padding is refused
by `xfrm_dev_state_add()` before the driver sees it. ESN is admitted; the
state is programmed with the ESN flag and SEC keeps the whole 64-bit sequence
number in its PDB, advancing the high word itself. There is no
`xdo_dev_state_advance_esn`: `xfrm_dev_state_add()` requires it only of crypto
offload, where the stack builds the ESP header.

An inbound SA with an `if_id` (one behind an XFRM interface) is refused with
`EOPNOTSUPP`: Linux hands what it decrypts to that interface and judges it by
the interface's policies, which no hardware-forwarded entry stands in for,
while the forwarding policy a flow is paired under takes a state of any
`if_id`. 6.18's `xfrm_dev_state_add()` refuses it before the driver is asked;
on 6.12 the adapter does, so an inbound child SA behind an XFRM interface with
`hw_offload = packet` fails to install on both lines. An update can still copy
an `if_id` into an offloaded inbound state, and the hardware SA keeps
decrypting; the adapter never newly pairs a direction with it, so its frames
go to Linux as any unpaired SA's do. A direction paired before the update
keeps the SA's handle until it is withdrawn: what retires a pairing is a policy
event, and an update is none.
An outbound SA's `if_id` is the core's: only a lookup carrying it finds the SA.

**The device.** The state's `xso.dev` must be a registered physical CDX port.
A state bound to any other device is refused rather than accepted and ignored,
because packet offload has no silent software fallback and an accepted-but-dead
SA would black-hole the tunnel. This is an *identity* test and deliberately not
the liveness one a flow's ports face: an SA may legitimately be installed
before the link it will ride has carrier, and refusing then would fail the
tunnel outright instead of delaying it.

**And there must be an engine behind the port.** The IPsec offline port, its
buffer pool and PCD frame queues, and the CAAM job ring are all claimed at
module init, and a board whose device tree describes none of them still
loads `cdx.ko` — as a gateway without IPsec offload, not one without offload
(A167). `cdx_ipsec_ready()` says whether that claim succeeded, and
`cdx_ipsec_port_supported()` folds it in, which is what makes the absence a
refusal at every entry rather than a fault several layers in: the adapter
never attaches the xfrmdev ops to such a port, so it never advertises
`esp-hw-offload` and strongSwan is never offered it; a state or policy that
reaches admission anyway is refused with `-EOPNOTSUPP`; the legacy owner's
`CREATE_SA` fails; and the encoder's table lookup fails cleanly. The test image
can boot into this state with `cdx.dpa_init_fail_site=cdx_dpa_ipsec_init
cdx.dpa_init_fail_step=1` on the kernel command line.

**The local endpoint must be an address on that port.** Not a contract this
work chose — it is how CDX resolves an SA to an interface at all.
`cdx_ipsec_add_classification_table_entry()` looks the SA up by address:
`sa->id.saddr` for an outbound SA, `sa->id.daddr` for an inbound one. A
tunnel whose local endpoint lives somewhere else is refused with
`dpa_get_iface_info_by_ipaddress returned error` in the log. For an inbound
SA the port the address is found on must also be the state's own device
(`cdx_ipsec_local_on_port()`), or the state is refused with `EADDRNOTAVAIL`
and says so: its classifier entry is keyed on the port the address is on,
and what SEC returns is delivered through the device the state is bound to,
so on two ports the decrypted frames would arrive addressed to the other one.
Real deployments satisfy this without trying, because strongSwan binds a state
to the device that holds its local address; a bench that invents endpoints has
to put one on the port.

The inner LAN may still be a bridge or VLAN. For an opted-in flowtable,
Netfilter resolves that direction's physical path even when the opposite
destination uses XFRM. Requiring both directions to use neighbour output
skipped the LAN walk and left hardware admission pointing at the logical
bridge. The transformed direction keeps its destination and transmit type;
the ordinary device walk must not resolve its inner address as the outer peer.

**An outbound SA needs a resolved next hop at install time**, and this is the
requirement that most changes the shape of the work. What leaves SEC is a
finished frame: the hardware writes the outer header and both Ethernet
addresses, so it must be told the destination before the first packet. The
legacy owner never resolved anything — CMM had already filled CDX's route
table over FCI and named a route id — and **this ownership mode keeps that
table empty by design**, the same way the flowtable gives each direction a
private route rather than joining the legacy hash. So the adapter resolves the
peer through the ordinary FIB and neighbour table and the SA carries its own
embedded route, holding the single reference a table-held one would have had.

A missing route is a refusal. An unresolved *neighbour* is not: the adapter
asks for it the ordinary way and waits briefly, because a cold ARP cache is a
normal state for a freshly booted gateway and refusing then would fail the
tunnel outright rather than delay it — packet offload has no software fallback
to degrade into. The wait runs on the netlink path before any CDX lock or RTNL
is taken, so it blocks only the caller that asked for the SA, and its bound is
short next to the exchange that preceded it. This was found on the rig: an SA
installed moments after a reboot was refused with "no resolved neighbour"
purely because nothing had spoken to the peer yet.

The *later* case — the peer moving once the SA is installed — is step 8 below.
CMM was told about it over `CMD_IPSEC_SA_SET_TNL_ROUTE`; this ownership mode
notices it itself, from the same neighbour and route events that retire a
flow.

**The flow.** A flow is eligible for the SEC action when its egress
destination carries exactly one `xfrm_state`, that state is offloaded to a
port the flow already satisfies the routed contract for, and the flow is
otherwise admissible under the existing contract — routed unicast TCP or UDP,
assured established conntrack for TCP, supported NAT, supported encapsulation.
Bundles deeper than one SA are refused: `hSAEntry[SA_MAX_OP]` can hold more,
but nothing proves the opcode order for a nested bundle and the roadmap's rule
is that each combination needs its own proof.

**The direction pair is not symmetric, and this is the contract's sharp
edge.** The outbound direction is an ordinary flowtable entry with
`to_sec_fqid` set. The inbound direction is not: the arriving frame is ESP,
its 5-tuple is the tunnel's and not the flow's, and the decrypted frame
re-enters classification on the offline port with a different table
descriptor. Capacity or unsupported-direction refusal leaving one direction
accelerated is already permitted by the architecture; here it is the expected
steady state until the inbound half is proved on hardware.

**Dependencies.** An offloaded SA is a fifth-and-a-half dependency class
alongside route, neighbour, netdev, nexthop and bridge FDB. SA deletion,
expiry (soft or hard), rekey and `xfrm` flush each retire the generations that
depend on that SA. The existing selective-retirement machinery does the work;
what is new is the watch.

## Implementation plan

Ordered so that each step is provable on the rig before the next depends on it.

### 1. Ungate the hardware

Both gates. Run `CMD_INIT(ipsec)` in both ownership modes and move the FCI
dispatch registration behind the ownership check instead of the whole init, and
stop jumping over `cdx_dpa_ipsec_init()` in `cdx_module_init()`. After this the
SA caches exist, the CAAM job ring is claimed, the SEC era is detected,
`cdx_get_to_sec_fq_handler` is registered, and — the part the first pass missed
— the SEC offline port, buffer pool and PCD frame queues are built.

Proof: a flowtable boot logs the SEC era and the job-ring device, and
`devlink trap policer 2` is present with zero counts — unchanged behaviour,
since nothing steers to SEC yet.

#### Proved on hardware, 2026-09-17

KASAN image, booted with `ask.offload=flowtable`:

```
# cat /sys/module/cdx/parameters/offload_owner
flowtable
# dmesg | grep -iE 'cdx_ipsec_init|SEC era|job ring'
[   13.513736] caam 1700000.crypto: job rings = 3, qi = 1
[   15.516041] cdx_ipsec_init
[   15.519502] cdx_ipsec_init SEC era= 8
[   15.523521] cdx_ipsec_init job ring device= 00000000173dc891
# devlink trap policer show
platform/1a00000.fman:
  policer 1 rate 5000000 burst 2048
  policer 2 rate 14880952 burst 2048
```

Before this change none of the `cdx_ipsec_init` lines appeared in a flowtable
boot at all. The only `dmesg` hit for `call trace|kasan|BUG:` is KASAN's own
initialisation banner, so the CAAM job-ring claim brings no splat with it.

### 2. The backend interface

`cdx/cdx_ipsec_backend.h`, alongside `cdx_flowtable_backend.h` and under the
same `ASK_CDX_FLOWTABLE` GPL-only export namespace: typed SA add, delete,
stats read-back and an opaque owner. Keys are named in the PF_KEY numbering
the SEC descriptor builder already consumes, for the same reason
`cdx_ft_rule` holds a `union nf_inet_addr` — a UAPI value type crosses without
being transcribed, and no private enum has to be kept in step with two other
tables.

Three things are decided here rather than inherited.

**One call, not five.** FCI spells an SA as CREATE, SET_KEYS, SET_TUNNEL or
SET_NATT, SET_LIFETIME and SET_STATE in sequence, because PF_KEY delivers a
state to userspace in installments. `xdo_dev_state_add()` is handed a complete
`xfrm_state`, so the SA is described once and installed once — and there is no
window in which a half-built SA is reachable by handle.

**The backend allocates the handle.** CMM chose the sagd and cdx trusted it,
which works only while there is exactly one client. The handle indexes the SA
cache and is what SEC stamps into a decrypted frame, so it belongs to whoever
owns that cache. Allocation rotates rather than restarting from one, so a
frame still in flight when its SA was deleted resolves to nothing rather than
to whichever SA was created next.

**The state is bound before the classifier entry, not after.** The FCI path
installs the entry and then looks the state up, which is the only order
available to it. Here the order matters: frames can arrive from SEC the moment
the entry exists, and one arriving before the state is reachable is dropped.
(Once the FCI plane was removed the SA stopped keeping the pointer at all: the
receive path resolves the state by the SA's handle, which exists before the
entry does.)

The SA machinery itself is not duplicated. `M_ipsec_sa_cache_create()`, the two
key setters, `M_ipsec_sa_cache_delete()` and the classifier install are the
functions the legacy owner already drives, now declared in `control_ipsec.h`;
`ipsec_push_sa_to_fast_path()` was split so its FCI-only state lookup stays
with FCI. Only the door is new.

### 3. `xfrmdev_ops` on the DPAA netdev

`xdo_dev_state_add` / `_delete` / `_free` / `_update_stats` / `_offload_ok`
and `xdo_dev_policy_add` / `_delete` / `_free`, registered by the adapter on
the bound physical ports rather than by the SDK driver, so CDX keeps no
flowtable dependency. There is no `_state_advance_esn`, and `_update_stats`
publishes the replay state alone; the accounting subsection below says why.
`xdo_dev_state_add` maps the `xfrm_state` straight onto the
backend call; the field mapping is exactly what `ipsec_xfrm2nlkey()` already
computes, minus the serialisation:

| CDX needs | Read from |
| --- | --- |
| SA identity, direction | `x->id.proto`, `x->id.spi`, `x->props.family`, `x->props.saddr`, `x->id.daddr`, `x->xso.dir` |
| Authentication key and ICV | `x->aalg->alg_key`/`alg_key_len`, `x->props.aalgo`, and `alg_trunc_len`, which SEC must have an operation for |
| Cipher key | `x->ealg->alg_key`/`alg_key_len`, `x->props.ealgo` |
| AEAD key and ICV | `x->aead->alg_key`/`alg_key_len`, `x->props.ealgo`, which names the mode and ICV length together; GMAC is refused |
| Outer header | `x->props.mode == XFRM_MODE_TUNNEL`, built from `props.saddr`/`id.daddr` |
| NAT-T ports | `x->encap->encap_sport`/`encap_dport` |
| Lifetimes | not passed: xfrm judges `x->lft` against the `x->curlft` the accounting pass publishes |
| ESN | `x->props.flags & XFRM_STATE_ESN` |
| Starting sequence number | `x->replay.oseq`/`seq`, or `x->replay_esn->oseq`/`seq` with `_hi` under ESN |
| Inbound replay history | `x->replay.bitmap`, or the `x->replay_esn->bmp` ring |
| Anti-replay window | `x->props.replay_window`, or `x->replay_esn->replay_window` |
| Hardware cookie | written back to `x->xso.offload_handle` |

The port's `NETIF_F_HW_ESP` feature bit is set here too, without which
strongSwan never offers the state — see the consumer contract above. It goes
into `wanted_features` as well as `hw_features` and `features`, because
`netdev_get_wanted_features()` is `(features & ~hw_features) | wanted_features`:
once the bit is advertised in `hw_features` the first term stops carrying it,
so anything that later recomputes features would clear it and the only symptom
would be strongSwan quietly declining to offload from then on.

**An HMAC's split key is derived at install, and a failure refuses the SA.**
SEC loads an HMAC key as a split key, its inner and outer pads, which a job on
cdx's SEC job ring derives and writes encrypted. That job can fail: the ring
can be full (`EBUSY`), the job may not be buildable or mappable (`ENOMEM`), or
SEC can end it with an error (`EIO`, whose status the CAAM driver logs). Each
refuses the SA with *"cdx: SEC could not derive the HMAC split key"* and
installs nothing. Before, the SA was installed anyway with a key SEC never
wrote, and every frame it authenticated failed (A226). The install waits for
the job without a bound, as the kernel's own `gen_split_key()` does, because a
job the ring accepted always completes and reads and writes memory that has to
outlive it. `ipsec_sas` and `ipsec_sa_cache` in `/proc/ask_flowtable/status` count the
SAs the adapter installed and the SAs cdx's cache holds, which is how a refused
install is seen to leave nothing behind. On the test image
(`CDX_DEBUG_SPLIT_KEY_FAIL`), `/proc/cdx_split_key_fail` halts the next N
split-key jobs on SEC.

#### The callback contract, which decides where the teardown goes

Three facts about when these run, none of them obvious from the ops struct,
and together they fix the design:

- **`xdo_dev_state_delete()` is atomic.** `xfrm_state_delete()` takes `x->lock`
  with `spin_lock_bh()` around `__xfrm_state_delete()`, which is what reaches
  the callback. Every backend operation needs the control mutex, so no hardware
  teardown can happen there directly.
- **`xdo_dev_state_free()` may sleep**, reached from `___xfrm_state_destroy()`
  on the garbage collector's workqueue or after a `synchronize_rcu()`.
- **The backend must not hold a reference to the state.** Free is reached only
  once the last reference is gone, so a reference held by the SA would be
  waiting for the teardown that is waiting for it. The pointer was borrowed and
  dropped in the teardown; the SA now keeps none.

**And the teardown must not wait for free either**, which is the part this
increment got wrong first and had to be shown on hardware. A frame handed to
SEC holds a reference to the state: it travels on the skb's sec_path so the
transmit path can find its frame queue. That skb is freed *lazily* — the DPAA
submit path stashes it in the scatter-gather table's trailing slot and the
buffer's next user frees it — so on an idle tunnel the next user never arrives,
the references sit there, free never runs, and the SA stays in the classifier
for ever. The next SA with the same key is then refused by the hash table with
`Resource Already Exists`.

The references and the lazy free are both older than this work; patch 040 takes
the same hold on the CMM path. What was new was the coupling: CMM retired an SA
over FCI on its own schedule, so nothing depended on the state's refcount, while
here the teardown *was* the state's destruction. So the hardware is retired from
a workqueue queued by delete — promptly, and independently of any skb — and the
state's lifetime is left to the kernel. The window the earlier revision of this
document accepted, between deletion and the last reference going away, is gone
with it.

**Policy offload is mandatory, which an earlier revision of this document got
exactly backwards.** It first said that declining `xdo_dev_policy_add` was a
deliberate simplification that kept the callbacks out of atomic context. It is
not optional at all: `xfrm_state_find()` skips a packet-offloaded state
whenever the policy that reached it is not offloaded too --

```c
} else if (x->xso.type == XFRM_DEV_OFFLOAD_PACKET)
        /* Skip HW policy for SW lookups */
        continue;
```

-- so an SA paired with a software policy is never selected. On the rig that
looked like success: the SA installed, reported itself installed, and carried
nothing, with `0 packets` on the state and no error anywhere. CDX needs nothing
from a policy, so the ops exist only to make that pairing hold.

Implementing them does make `xfrm_state_find()`'s acquire path reachable, where
`xdo_dev_state_add()` runs under `xfrm_state_lock` with `netdev_hold(GFP_ATOMIC)`
beside it and the failure branch calls `xdo_dev_state_free()` under the same
lock. That is handled rather than avoided: an acquire placeholder carries
`XFRM_DEV_OFFLOAD_FLAG_ACQ`, has no keys and no SPI, and is accepted without
being programmed, so the atomic path never does real work and free finds
nothing to release. Accepting rather than refusing matters -- a refusal there
fails the on-demand tunnel being negotiated.

Proof: `ip xfrm state add … offload packet dev ethN` succeeds, the SA appears
in CDX's cache, `ethtool -k ethN` reports `esp-hw-offload: on`, and deleting
the state releases the SEC context.

**A delete that cannot prove the SA's classifier entry gone holds its FQIDs.**
The entry enqueues to the SA's TO_SEC FQID, and while it may still be linked a
later SA given the same FQIDs would be fed frames it was never admitted for.
The queues still go -- an out-of-service FQ rejects the enqueue -- but the
release that follows on the CDX timer keeps the range, recorded against
the datapath epoch the failure happened in. The failure stops the datapath,
and CDX's restart settles the entry with the ports idle, gives every held
range back and moves the epoch on, so a release that comes after the restart
gives its range back at once. Nothing else an SA owns is touched by the
restart: live SAs keep their entries and their SEC contexts.

#### Proved on hardware, 2026-09-18

`tools/tests/ipsec_xfrm_offload.py`, both cases, on a KASAN flowtable
boot. Each was watched failing first: `esp-hw-offload: off [fixed]` before the
ops were attached, and the SA refused before each gate below was cleared.

```
[   15.456749] cdx_ipsec_init SEC era= 8
[   27.688329] ipsec_init_ohport:: ipsec of port id = 9
[   27.695407]  add_ipsec_bpool::bp->size :1792, bpid 34
# ethtool -k eth3 | grep esp-hw   ->  esp-hw-offload: on
# ethtool -k eth4 | grep esp-hw   ->  esp-hw-offload: on
```

**Four refusals stood between the ops being registered and an SA installing,
and each one was a layer the design had not accounted for.** In order:
`Type doesn't support offload` (the ESP offload type, two config symbols);
`dpa_get_iface_info_by_ipaddress returned error` (the local endpoint must be
an address on the port); `dpa_get_out_tx_info_by_itf_id::NULL Route` (an
outbound SA needs egress framing, and this mode keeps no route table); and
`unable to create shared desc` (the SEC buffer pool, skipped by the second
ownership gate). None was visible from reading; each surfaced several layers
from its cause.

#### Counters and lifetimes

xfrm expires an SA on bytes or packets only in `xfrm_state_check_expire()`,
which compares `x->curlft` against `x->lft` and which the stack calls per
packet from `xfrm_output_one()` and `xfrm_input()`. Packet offload reaches
neither: an outbound frame skips `xfrm_output_one()` entirely, and an inbound
one comes back from SEC already decrypted and stamps only `use_time`. So
`curlft` stayed at zero, `ip -s xfrm state` showed an idle SA, and a byte or
packet limit never fired. The legacy SA timer still walked these SAs, but it
compared their limits against the classifier's counters and sent its expiry
notice over FCI, to a daemon that is not there in this mode; the send failed
and was retried every 30 seconds.

The adapter now runs an accounting pass once a second while it owns an SA.
Inside the control transaction, which keeps each SA installed while it is
read, the pass reads SEC's per-SA counters from the shared descriptor. SEC
keeps the packet count in 32 bits and lets it wrap, so the backend builds a
64-bit total from successive readings. A read that races SEC's store can tear
the 64-bit byte count, which is not always 8-byte aligned in the descriptor.
The backend rereads until two readings agree. That is not enough on its own,
because the store spans cache lines and two reads can land between the same
two line updates. So it also refuses a byte count that went down, or rose by
2^32 or more since the last one it believed: a torn value is out by a whole
2^32. A jump that large is believed once the next reading confirms it, so a
pass held off for seconds at line rate does not wedge the count. Under
`x->lock`, and only for a `VALID` state, the pass adds to `curlft` whatever
the totals moved forward since its last publication, and calls
`xfrm_state_check_expire()`. Soft and hard expiry are then xfrm's own, down to
`km_state_expired()` and the state timer. The legacy SA lifetime timer, which
skipped SAs marked `SA_XFRM_OWNED`, has since been removed with the FCI plane,
and the spec no longer carries lifetimes.

A hard expiry does not stop SEC at once. The state timer deletes the state,
and the SA's classifier entries keep forwarding until the retirement that
follows removes them. An SA can therefore run past its hard limit by up to
one accounting period, plus the retirement's latency.

Every SA is built on the one shared descriptor that fits SEC's queue
interface, 50 words. NXP's extended encapsulation descriptor, which an
outbound SA overflowing that used to get, never stored its PDB back after a
job: its counters stayed at zero, nothing ordered SEC's refetch of the
sequence number against another DECO's update of it, and the number read back
for xfrm never moved. It is gone. With the internal SA-identity VLAN, the
largest descriptor (CBC or CCM with a split HMAC key behind an IPv6 NAT-T
outer header) takes 49 words, leaving one word below the rejection threshold.
An SA that would overflow it is a change to the builder: `cdx_ipsec_create_shareddescriptor()` warns once and refuses it.
Every SA has counters, whatever its outer family, despite old
comments in the builder that said IPv4 only. `cdx_ipsec_pdb_len()` places them
past the outer header the encapsulation PDB carries: 20 or 40 bytes, plus 8
for NAT-T. The decapsulation PDB carries no header, so its layout is the same
for both families, and so is the replay state read back from it.
`tools/host_tests/ipsec_backend.c` checks the placement and the read for every
header size.

`xdo_dev_state_update_stats()` publishes the replay state and nothing else
(below). Its callers hold `x->lock` or `xfrm_state_lock`, or run in atomic
context: the state timer, `xfrm_state_check_expire()`, state dumps and
notifications. So it cannot sleep for the control mutex, under which the
backend builds its 64-bit packet total, and a second reader of SEC's counters
outside the mutex would race the pass. `curlft` stays the pass's, at most a
second old. mlx5 is no fresher: its flow counters are cached on a one-second
period (`MLX5_FC_STATS_PERIOD`), and a one-second work judges its software
limits (`mlx5e_ipsec_handle_sw_limits()`).

The pass also raises a soft expiry for a non-ESN outbound SA within 2^28 of the
end of its sequence space. SEC does not wrap the sequence number: past the
last one every frame fails in SEC. At 1.4 Mpps the space lasts 51 minutes,
less than strongSwan's default hour between rekeys. The legacy owner reported
the approach to CMM; here it is the same soft expiry a lifetime raises, once
per state. 2^28 is over three minutes at that rate, enough for an IKE
exchange and its retransmissions.

The pass takes a reference on each state while `ft_ipsec_retired_lock` shows
the state's entry still owned: xfrm drops the reference that keeps a state
alive only after `xdo_dev_state_delete()` returns, and that callback takes the
entry off the owned list first. The pass takes `x->lock` only after it drops
that lock, because deletion takes the two in the other order. Module exit
cancels the pass after draining retirements; by then no SA is owned, since
every offloaded state pins the module through its ops.

#### The starting sequence number and the replay window

The SA cache started every SA at sequence zero and gave every inbound SA a
64-entry window, because FCI carried neither value. An outbound state installed
with a non-zero `oseq` therefore sent numbers its peer had already seen, and
the peer dropped every frame until the count passed them. That happens when a
state is migrated, or re-added by a keying daemon that moves it to a new
address. The inbound window ignored the configuration, including a window of
zero, which turns anti-replay off.

The spec now carries both values in xfrm's units. `seq` is the last number sent
for an outbound SA, which the PDB builder seeds SEC one past, and the highest
number received for an inbound one, where SEC anchors its window. The high word
counts only under ESN. `replay_window` is the width in packets. The backend
refuses a non-ESN number above 32 bits, and an outbound number with nothing left
to send. SEC refuses to send the all-ones number (SEC RM table 9-2), so the
last outbound number is `FFFFFFFE`, or `FFFFFFFF:FFFFFFFE` with ESN. A state
whose `oseq` is one below that or higher is refused.

The ESP decapsulation PDB offers three windows in its ARS bits: 32, 64 and 128
entries. SEC's stand-alone anti-replay command takes any width up to 128, but
the ESP protocol does not expose it. The 128-entry window also belongs to the
tunnel-mode protocol alone (SEC's "new mode", `OP_PCLID_IPSEC_TUNNEL`); a
transport SA runs the legacy protocol, for which ARS128 is not a width. An
inbound SA is admitted only at a width SEC keeps exactly: 32, 64, or 128 in
tunnel mode. Everything else is refused with an extack message
(`cdx: SEC keeps 32/64/128-packet replay windows`), as mlx5 refuses every
width its hardware does not keep (`mlx5e_xfrm_validate_state()`). A width used
to be carried on the next larger window, but Linux drops a number
`replay_window` or more behind the top, so SEC then took late frames that
xfrm's own check of the same state refuses. An outbound SA checks nothing, and
its window is ignored. Zero clears the window: the backend passes it to the
cache create as `SA_ALLOW_SEQ_ROLL`, and the PDB gets `ARSNONE`. xfrm itself
refuses an inbound ESN state with no window.

SEC numbers and checks the frames, so xfrm's own replay state never moves
unless the adapter moves it. Anything that carries a state on reads that copy:
`XFRM_MSG_GETSA` and `GETAE`, which a keying daemon reads to carry the state
over when it re-adds an SA at a new address (strongSwan's MOBIKE update and a
NAT's new mapping: GETSA, GETAE, delete, add with the same SPI and keys), and
the clone `xfrm_state_migrate()` makes. The accounting pass publishes both
directions back once a second, and `xdo_dev_state_update_stats()` publishes a
live reading whenever xfrm is about to read the state. Upstream asks for it
before GETSA, dumps and the state timer; patch 040 has GETAE and
`xfrm_state_migrate()` ask as well, and refuses an `XFRM_MSG_NEWAE` that would
write the replay state of a packet-offloaded SA, which no driver hears of.

The op reads the PDB alone (`cdx_ipsec_sa_replay_state()`), with no
transaction, and holds `ft_ipsec_retired_lock` across the reading, which is
what keeps the SA installed: deletion clears the state's handle before it moves
the SA's entry off the owned list under that lock, and only the retirement that
takes it from there frees the SA. The lock also serialises every publication,
the pass's included, and is taken inside `x->lock` where that is held, the
order deletion takes the two in. Publication is forward only, in both
directions:

- **Outbound**: SEC's last sequence number, exactly as SEC has it, so `ip xfrm
  state` and the exhaustion check below see a number SEC has sent. SEC keeps
  numbering after any reading, until the SA is out of the hardware, and a
  re-add that started behind that would reuse numbers; the re-add is what
  covers it (below), not the published number.
- **Inbound**: the decapsulation PDB's sequence number and scorecard, written
  into `x->replay.seq` and its bitmap, or into `replay_esn->seq`, `seq_hi` and
  the `bmp` ring. SEC keeps the newest number in the least significant bit of
  its first scorecard word, and each bit to the left one older (SEC RM, IPsec
  anti-replay). xfrm's ring keeps the newest at `(seq - 1) % window` and each
  older one position before it. Without this, a re-add was anchored at zero,
  and every number the old SA had ever accepted could be replayed once.

In the other direction, a state added with inbound history seeds the PDB with
it. The sequence number anchors SEC's window, and the bitmap becomes its
scorecard, so a re-add carries on from where the old SA left off. Positions
past the state's own window are history xfrm does not keep, and past SEC's
window too, which is exactly as wide. They are marked as seen all the same, so
the scorecard never calls unseen a number xfrm would refuse as too old.

A reading, however fresh, is taken before the delete, and SEC goes on taking
and sending the old SA's frames until its retirement takes it out of the
hardware. So the retirement reads where SEC left the SA once its classifier
entry is out, its queues retired and SEC's last jobs done
(`cdx_ipsec_sa_del()`), and keeps that record for ten seconds, at most 256 of
them. A re-add of the same SA (the same SPI and direction under a keyed digest
of the same keys, wherever it is bound: a MOBIKE move changes one direction's
destination, and can change its family) is folded forward from it
(`ft_ipsec_fold()`): inbound, the higher window top with every number either
window refuses; outbound, the higher of the carried number and the old SA's
last, moved on by twice what the old SA sent in its last period and by 2^16 at
the least. Skipping ahead looks like loss to the peer and costs it nothing,
where a reused number costs it the frame. This is the one place a number goes
ahead of SEC's; an add that re-adds nothing starts exactly where it asked to.
The fold holds whatever the re-add carries: an inbound SA that had taken
nothing when it was read exports nothing and still takes frames until it is
out, and under the same keys a number taken or sent once must not be taken or
sent again. A new SA reusing an SPI under other keys starts where it asked to.
Manual keying with a window lives with that: an inbound SA re-added within ten
seconds under the same SPI and keys refuses a peer that restarted at 1 until
the peer passes the old top. With no window, iproute2's default, nothing
inbound is folded. The carried state is folded, never refused: packet offload
has no software fallback, so refusing it would fail every MOBIKE update.

A reader without `x->lock` (GETSA, dumps) can pair words of a publication
from either side of it, as it can with any update xfrm makes under that lock:
an ESN number's two halves, or a new bitmap with the old top. Nothing orders
those stores for it; the fold is what keeps a re-add read that way from
starting behind the old SA.

A re-add that arrives while the old SA is still retiring waits for that
retirement first, as does any add whose classifier entry would take a retiring
SA's key. That keeps the two SAs from taking frames at once. With the
destination unchanged, an ESP entry's key (destination and SPI) is the old
one's, which the hash table refuses, and the re-add would fail. With a new
destination, or under NAT-T a new peer address or port, the keys differ, and
both SAs would take frames, each against its own window, so a frame one of
them accepted could be replayed into the other. The wait is bounded at five
seconds: the add holds `xfrm_cfg_mutex`, and a retirement that a wedged
classifier keeps from finishing must not stall every xfrm change behind it.
Past that, the add is refused with `-EBUSY`.

Two ways of carrying an SA on get none of this. A make-before-break re-add
under the same SPI and keys, the new SA added before the old one is deleted,
finds nothing retiring or remembered: it starts at the number it read, and
reuses whatever the old SA sends after that. strongSwan never does this: its
`update_sa` deletes first, and a rekey is a new SPI under new keys.
`XFRM_MSG_MIGRATE` of a packet-offloaded state clones it, in 6.12.103, to a
software state, which the offloaded policy skips, so the clone carries no
traffic whatever its sequence number. `CONFIG_XFRM_MIGRATE` is off in the
shipped configuration; if it is ever enabled, MIGRATE must be refused for
packet-offloaded states.

One case was open. With ESN, the PDB is seeded with the window top's high word.
The SEC RM says SEC holds its own stored ESN back after a rollover until the
whole window is past it ("Optional use of ESN in ESP decapsulation"). In the
first window-width of numbers after a rollover, the stored ESN is therefore
one below the top's. The RM does not say which value SEC expects of a window
seeded inside that stretch, or how it tells that stretch from the start of a
fresh SA, whose window also reaches below number zero. A wrong choice would
fail every frame's ICV. The rig settled it: SEC takes the window top's high
word, which is what `cdx_ipsec_build_in_replay()` seeds.
`flowtable_service_ipsec_lifetime.py::test_inbound_esn` installs an inbound
ESN SA with a 64-frame window at (1, 5), inside that stretch, at (1, 200), the
control outside it, and at (0, 0xffffffe0), sending 80 echoes across the low
word wrapping. Every case delivers every frame, and the replay state xfrm is
given back ends at the last number the peer sent, high word included.

#### Frames SEC refuses

A frame SEC refuses never reaches Linux, whichever feeder brought it. SEC
returns every job's frame, with its job status, to the SA's FROM_SEC queue,
which the SA's TO_SEC queue names in its Context B. FROM_SEC feeds the IPsec
offline port, and its Context A hands each frame to the ASK FMan microcode
with the action that checks SEC's status. The microcode counts a refused frame
in a table it keeps in MURAM (`en_SEC_failure_stats`, in the global block
after the external hash tables' internal buffer pool) and drops the frame
inside FMan. The CPU's feed goes the same way. An ESP datagram that reached
the CPU on the SA's own port, such as one reassembled from fragments, goes
from `xfrm_input()` to SEC (`tx todec`) before xfrm's own replay check, into
the same SA queues, and one that reached it any other way is dropped (step 9).
So neither xfrm nor cdx ever holds a refused frame. The SA's exception queue
carries only frames SEC processed that missed the offline port's flow table.

The microcode's table is the only record, and it has limits:

- **It is global.** It has 23 counters for the whole FMan, and none of them
  names an SA or a direction.
- **The classes are not exact, and under a dense burst neither is the total.**
  Measured on microcode v210.10.1: every replayed or late frame lands in
  `other_errs`, never in the anti-replay counters; SEC's status for a late one
  is `0x40xxxx83`. Three bursts of ten GCM frames under a wrong key split 1/9,
  1/9 and 2/8 between `icv_failures` and `other_errs`. AES-GMAC ICV failures
  land in `icv_failures`. The offline port's six tasks update the counters
  with a read-modify-write, so refusals that arrive back to back lose
  increments. In a buffer-depletion burst, where SEC refuses every job of
  every SA for milliseconds, the table fell short of SEC's own count by up to
  2.5% (1,925 against 1,974). SEC's count is `PC_REQ_DEQ` less
  `PC_OB_ENC_REQ` and `PC_IB_DEC_REQ`, the jobs it started that never reached
  a cipher. Refusals interleaved with good frames, such as a peer's late
  frames, were counted exactly: none lost in 18 runs of up to 584,000. The
  offline port's filter count (`port_rx_filter_frame`) includes every refused
  frame, so the table can only fall short of it.
- **The counters are 32-bit and big-endian.** The SDK's reader,
  `ExternalHashGetSECfailureStats()`, converts them to host order. It fails
  until the first external hash table has placed the block. The counters
  wrap. The SDK exports no reset: the microcode updates them with a
  read-modify-write, which a reset would race.

The adapter reads the table once per accounting pass (`ft_sec_refusals_fold()`,
through the backend's `cdx_ipsec_sec_refusals()`). It folds whatever moved since
the last reading into `/proc/net/xfrm_stat`, putting each class in the counter
xfrm raises for its own equivalent drop:

| Microcode class | `/proc/net/xfrm_stat` | Why |
| --- | --- | --- |
| `icv_failures` | `XfrmInStateProtoError` | `xfrm_input()` counts a failed ICV (`-EBADMSG`) there |
| `CCM_AAD_size_errs` | `XfrmInStateProtoError` | the cipher refusing the job: `crypto_aead_decrypt()` failing in `esp_input()` |
| `protocol_format_errs` | `XfrmInStateProtoError` | a frame the transform cannot parse, which `esp_input()` fails with `-EINVAL` |
| `ipsec_pad_chk_failures` | `XfrmInStateProtoError` | a malformed trailer, which `esp_input()` fails |
| `anti_replay_replay_errs`, `anti_replay_late_errs` | `XfrmInStateSeqError` | `xfrm_replay_check()` counts both |
| `seq_num_overflows` | `XfrmOutStateSeqError` | see below |
| `other_errs` | `XfrmInError` | xfrm's "errors not matched by others"; replays and ICV failures both land here |
| `ipsec_ttl_zero_errs` | none | Linux's ESP input decapsulates such a frame, and `ip_forward()` drops it as an IP header error; no SA asks SEC to decrement the TTL |
| the other 14 | none | SEC's own faults, or resources it ran out of |

SEC raises a sequence overflow in both directions (SEC RM table 9-2), and the
count does not say which. The outbound one is the one the offload can reach.
SEC will not number a non-ESN SA past `FFFFFFFE`, and an SA whose rekey never
came hits that at line rate. xfrm counts its own outbound exhaustion as
`XfrmOutStateSeqError`: `xfrm_output_one()` does, when `xfrm_replay_overflow()`
finds no number left. An inbound overflow needs a peer sending past its own
sequence space, which RFC 4303 forbids a sender to do and Linux's own output
refuses.

Only `ipsec_sec_refused` in `/proc/ask_flowtable/stats` counts every kind of
refusal, short only by what a dense burst loses. What the four xfrm counters
gain is exactly what the microcode sorted into the classes folded there. That
leaves out TTL and the 14 fault classes, and it is only as good as the
microcode's sorting. A protocol refusal the microcode filed as a fault would be
missed, and a replay is counted as
`XfrmInError`, not as `XfrmInStateSeqError`.

The xfrm counters need `CONFIG_XFRM_STATISTICS`. Only the meta-ask test image
enables it (`ask.cfg`). The Armbian and OpenWrt kernels leave it off. On those
kernels the fold into xfrm compiles to nothing and `/proc/net/xfrm_stat` does
not exist, so `/proc/ask_flowtable/stats` is where the counts appear.

The adapter's reading at load is the baseline, so nothing SEC refused before
the adapter existed is put down to it. The pass runs only while an SA is
owned, so the last SA's retirement folds once more, and so does module
unload. Nothing counted while the adapter is loaded is lost. The fold goes
into `init_net`. The xfrmdev ops are attached only to ports there, and xfrm
offloads a state only to a device in its own namespace.

The 14 fault classes reach no xfrm counter, because they are not protocol
errors. They are hardware and DMA errors, the DECO watchdog, input-frame and
preheader reads, output-frame writes, compound-frame reads and writes, buffers
and table buffers too small or depleted, output too large, and output length
rollover. Whenever any
of them moves, one ratelimited line reports it:

```
ask_flowtable: 256 IPsec frames dropped, SEC could not process them: buffer_depletion=256
```

`/proc/ask_flowtable/stats` carries every class, counted since the adapter loaded
and as of the pass's last reading. `ipsec_sec_refused` is the total, short only
by the increments a dense burst loses (above), and `ipsec_sec_refused_<class>`
gives each class under the names in `ft_sec_refusal[]`. Beside them,
`ipsec_offline_port_rejected` counts what SEC did produce and the IPsec offline
port then dropped because QMan would not take it: its exception queues full,
the CPU behind; an egress port's queues for SEC's frames full; or, for a flow
going back into SEC, SEC's own input group. And
`ipsec_sec_input_refused` counts the frames of a packet-offloaded SA that Linux
handed SEC itself, either way, and SEC's input group refused ("Nor its own
input", below); the driver had already counted each as given to SEC. No xfrm
counter stands for any of those.

**No count exists per SA.** For an offloaded SA, `ip -s xfrm state` shows
`replay-window 0 replay 0 failed 0` however many of its frames SEC refused,
and software never decrypts one of its frames to move them (step 9).
SEC keeps no per-SA count, and the microcode's count is global. No design
recovers one at a price worth paying:

- **A counter pair around the protocol operation in the shared descriptor.**
  A refused job ends at the operation, before the descriptor is stored back,
  so the increment survives only in one DECO's copy.
- **Dequeuing FROM_SEC in software to read each status.** This costs a CPU
  round trip per decrypted frame.
- **A FROM_SEC action that passes errors on.** This risks FMan forwarding a
  refused frame, which for a replay is the whole decrypted packet.

The exception queue's handler still drops a frame that arrives with FMan's
non-FM error bit set, and logs it. It is not expected to fire, because the
microcode drops refused frames before that queue. A frame that did arrive
would be SEC's output for a job SEC refused. For a replay that is the whole
decrypted packet, since SEC checks the ICV before the window, and delivering
it would pass it off as authenticated.

### 4. The slow path

Replace `x->offloaded` with `x->xso.type == XFRM_DEV_OFFLOAD_PACKET` at the
datapath sites, publish the backend's handle as `x->handle` so the SEC
completion path can still resolve a decrypted frame, and give packet-offload
tunnel output the sec_path and the finished Ethernet header SEC expects.

Four things in that hunk are not obvious, and each one was a failure first:

**Tunnel mode goes to the device directly, but not by
`xfrm_dev_direct_output()`.** That path pushes `hard_header_len` of
uninitialised space, because it is written for hardware that writes the L2
header itself, and SEC is handed the frame with its Ethernet header. The first
version therefore sent every packet through the ordinary neighbour output,
which tied a tunnel's plaintext to a neighbour of its *inner* destination:
wrong for any tunnel, and impossible for one whose outer family differs — an
IPv4-only WAN has no IPv6 neighbours, so IPv6-in-IPv4 carried nothing.
`xfrm_dev_sec_output()` transmits to `x->xso.dev` with a header that names the
inner protocol and leaves both addresses zero. `cpe_fp_tx()` reads that
ethertype to find the inner packet, SEC copies the fourteen bytes ahead of the
tunnel header it builds, and the IPsec offline port rewrites the addresses and
the ethertype from the SA's own next hop and outer family
(`fill_ipsec_actions()` → `create_ethernet_hm(info, 1)`). It does not run the
child route's `local_out`: with `ipsec_offload` set, 040's `__ip_local_out()`
and `__ip6_local_out()` skip `LOCAL_OUT` and transmit through the child's
neighbour themselves, which is the path this replaces, and the inner header
was already finished by its protocol's output on the bundle or by forwarding.
The SA's next hop is still used per packet, as neighbour output used it: that
keeps Linux's entry from ageing out and resolves it again after a flush or a
carrier flap, and that entry is what refreshes the SA's programmed address and
lets its flows back into hardware. The frame does not wait for it. Transport
mode is addressed to the peer itself and keeps the ordinary path.

**It only ever leaves by the SA's device.** The frame is still plaintext and
only that port hands it to SEC; any other device would send it in the clear,
and the upstream wrong-device drop in `validate_xmit_xfrm()` never sees it,
because it keys on `xfrm_offload()` and this frame carries no `olen` (below).
So `xfrm_output()` drops a bundle whose route leaves by another device — the
route to the peer moved by a failover, a more specific route or a rule — and
`validate_xmit_xfrm()` drops a frame moved off the device afterwards, by a
hook, a qdisc action or a stacked device. Both count `XfrmOutBundleCheckError`,
a counter nothing else in this kernel increments. The adapter's own check that
the route to the peer leaves by the SA's port, at install and when the peer
moves, asks the FIB unbound: bound to the port, the lookup answered through it
whatever the table held, so that refusal could never fire and a peer routed
elsewhere was followed to a next hop on the old port. Patch 146 is the other half
for a tunnel whose outer family differs: the child route is the flow's own
when that leaves by the SA's device, instead of the SA's endpoints looked up
in the wrong family. That route then cannot name the tunnel's next hop, so
the flowtable's Ethernet destination, the adapter's next hop and the direct
output's per-packet neighbour use come from `xfrm_dev_peer_route()`, which
routes the endpoint in the SA's family with the SA's output mark, its
port's VRF and the protocol and ports its frames leave with (ESP, or NAT-T's
UDP ports), as `xfrm_dst_lookup()` does, and the adapter checks and watches
that neighbour in that family (`cdx_ft_rule.next_hop_family`). Before, both read the IPv4 endpoint as an
IPv6 address on the route under the bundle, which answered only through a
default route's gateway. The same per-packet lookup is where such an SA's
endpoint moving off its port shows, so the packet is refused as
`XfrmOutBundleCheckError` there, as a same-family SA's is by its own route.
Every xfrm route lookup takes the FIB's cached route: patch 040 used to add
`FLOWI_FLAG_KNOWN_NH`, which made an on-link endpoint's route an uncached one
(an IPv6 clone) naming the endpoint as its next hop, for a slow path that sent a
packet-offloaded SA's frames to neighbour output without their outer header.
No path does that now -- a tunnel-mode frame goes to the SA's device
directly, the next-hop probe names the endpoint, and a transport-mode frame
is addressed to the endpoint -- so the flag changed no neighbour and was
removed. The adapter's own peer lookup, at install and when it follows the
peer, carries the same mark, VRF, protocol and ports: without the last two a
rule on them, or a multipath hash over the ports, could give the hardware
one next hop while Linux's frames take another.

**It must set `sp->len` and not `sp->olen`.** `xfrm_offload(skb)` answers
non-NULL exactly when `olen` is non-zero and equal to `len`, and a non-NULL
answer draws the frame into `validate_xmit_xfrm()` on the way out — which, on
a device advertising `NETIF_F_HW_ESP`, encrypts it in software and hands the
driver a finished packet. The tunnel then works perfectly with the hardware
counter at zero, which is exactly how this was found. The crypto-offload
branch below does increment `olen`, because that path wants the fixup.

**It must complete the checksum.** `skb_checksum_help()` sits after the
packet-offload branch, so a locally generated frame still carrying
`CHECKSUM_PARTIAL` reaches SEC unfinished. ESP authenticates the ciphertext,
not the payload inside it, so such a packet encrypts, traverses and decrypts
perfectly and is then dropped at the far end for a bad inner checksum: the
peer's SA counters advance and nothing is delivered. Upstream skips that help
only for a device advertising `NETIF_F_HW_ESP_TX_CSUM`, which this does not
claim.

A GSO packet cannot be finished that way: `skb_checksum_help()` refuses one
with a warning and the packet was dropped, which is every TCP packet a local
socket builds over the tunnel and every forwarded one the LAN port's GRO
merged. So `xfrm_dev_sec_gso()` segments it first, in software and with no
features, as `xfrm_output_gso()` does for a software transform, and each
segment goes on as a packet of its own: SEC encrypts one packet per ESP, and
the port's own segmentation would leave the checksum to a transmit offload
that frames bound for SEC never reach.

**A transport frame names its own header to SEC.** The driver gives SEC a
DPOVRD word with every frame, and a set word overrides the SA's PDB. A
tunnel's word names the inner protocol for the ESP trailer. Transport mode was
given the same word, which also states a header length and a next-header
offset of zero: SEC then encrypted the IP header with the payload and named
IPIP in the trailer, and the peer decoded nothing. `dpa_ipsec_dpovrd()` now
gives a transport frame its own IP header length, options included, and for
IPv6 the hop-by-hop, routing and leading destination-options headers that
precede ESP; and the offset of the next-header byte SEC swaps for ESP: 1 for
IPv4's protocol byte or the IPv6 fixed header's, otherwise the extension
header, in eight-byte units, whose first byte it is. A header the word cannot
describe — not in the linear area, or longer than 134 bytes — fails the frame
rather than send it encrypted wrong.

The 134 bytes are FMan's, not SEC's. SEC's output goes to the IPsec offline
port behind 18 bytes of Ethernet and the SA's tag, and FMan's parser reads
no further than byte 160 of a frame ([the parser's reach](../in-kernel-pcd.md#the-parsers-reach)):
a header it cannot finish there gets the frame discarded. Measured with IPv6
extension headers, ESP's SPI and sequence number ending at byte 154 of SEC's
output were classified 32 times in 32, ending at 162 twice. So the longest
IPv6 header SEC is given is 128 bytes, 88 of them extension headers, leaving
room for ESP's or a UDP header's eight bytes; the old bound, the eight-bit
field, let SEC number frames the offline port then discarded unseen (A366).
A decrypted TCP header is longer: an inbound transport TCP packet whose IPv6
header is over about 100-120 bytes passes the port as ESP, is decrypted, and
is discarded by the offline port, which the driver cannot tell before
decryption.

**An inbound transport frame names its own header too.** The decap PDB
states a plain header naming ESP in its fixed part (40 bytes, offset 1, or
20 for IPv4). The physical port's IPv6 ESP table keys on the fixed header's
next header, so a frame with extension headers misses it and reaches the
stack, as one with hop-by-hop options does from the soft parser
(`ipv6schema`). The soft parser sends IPv4 ESP behind options to the CPU too,
as it does every IPv4 packet with options (`ipv4schema`; A369): SEC would
read the options as ESP. `xfrm_input()` hands such a frame to `dpaa_submit_inb_pkt_to_SEC()`,
which now gives SEC a DPOVRD word from the frame as the stack found it
(`dpa_ipsec_inb_dpovrd()`): the header's length up to ESP and the byte that
names ESP, `IP6CB()->nhoff`, which SEC overwrites with the protocol from the
trailer as `xfrm6_transport_finish()` would. Told nothing, SEC read the
first extension header or option as ESP and refused every such frame (A364).
ESP the stack found anywhere else, behind a UDP header say, or a header past
the bound above, is given back unsubmitted and dropped as
`XfrmInStateMismatch`. One more thing the stack
leaves for the submit: it writes its address into a Record Route or
Timestamp option of a packet it delivers, after checking the header
checksum and without updating it, and SEC only updates the checksum of the
header it passes on. The decrypted packet then carried a stale checksum and
the offline port discarded it, so the submit recomputes a header with
options whose checksum no longer holds, unsharing it first: a raw socket's
clone may share it.

**An inbound tunnel frame names its outer header.** A tunnel SA's decap PDB
states a plain outer header too: 20 or 40 bytes, and a UDP header behind
them for ESP-in-UDP. IPv6 tunnel ESP behind extension headers misses the
port's ESP table, and the soft parser sends any IPv4 packet with options to
the CPU, ESP and ESP-in-UDP among it, whose SA the port's UDP table finds by
ports the soft parser cannot see (`ipv4schema`; Linux's own flowtable leaves
IPv4 options to the stack as well, A369). The
submit used to give SEC a tunnel's frame with DPOVRD zero, the PDB as it
stands, and SEC read the options or extension headers as ESP and refused
every such frame (A368). `dpa_ipsec_inb_dpovrd()` now gives a tunnel frame
the tunnel protocol's own word (SEC RM table 9-27): the override bit and the
length of everything ahead of ESP, which SEC strips, in its twelve-bit
field. The frame has to arrive the way the state receives — in UDP for a
state with an encapsulation, behind exactly a UDP header, bare otherwise —
which `xfrm_input()` would check only after the submit; anything else is
given back and dropped as `XfrmInStateMismatch`. The outer header goes with
the rest, so its checksum is left as it is. The submit moves such a frame
back to its MAC header by as many bytes again, which a `u8` had counted.
`flowtable_service_ipsec_outer_headers.py` sends tunnel ESP with IPv4
options, IPv6 hop-by-hop and destination options, and ESP-in-UDP with IPv4
options, and checks each is delivered to the LAN through the CPU's submit;
frames whose ESP ends past the parser's reach are counted as the port's
receive drops instead.

**The offline port's TTL check spares ESP.** The soft parser sends a frame
with a TTL or hop limit of 1 or 0 to the CPU before any forwarding entry can
pass it on expired. On the offline port that caught a transport SA's output,
which keeps the packet's own TTL -- a first `traceroute` probe, a protocol
that stays on the link -- and on the CPU an outbound SA's output can only be
freed. The check now skips ESP that the fixed header names on logical port
9, and still covers every decrypted packet there (A365). It cannot see ESP
behind IPv6 extension headers, so `dpa_ipsec_dpovrd()` refuses such a frame
with a hop limit of 1 or 0: the port's transmit drop, before SEC numbers it.
The options check spares ESP there the same way: a transport SA's output
keeps the packet's IPv4 options, while a decrypted packet with options goes
to the CPU as on any port (A369). The hop-by-hop check skips the offline port
altogether, the fixed header of SEC's IPv6 transport output naming the
hop-by-hop header it keeps ahead of ESP. A decrypted packet with hop-by-hop
options goes to Linux all the same: the offline port's TCP and UDP keys carry
the first IP header's protocol, which for such a packet names the hop-by-hop
header, so it misses every decrypted flow's entry (A473).

SEC swaps only that byte, so an IPv6 frame with hop-by-hop or destination
options leaves SEC with ESP named in the last extension header and the fixed
header still naming the first. The offline port's IPv6 ESP scheme
(`cdx_sec_esp6_dist`) therefore keys on the last header's next header (IPPID,
`header_index="last"`), and the outbound SA's entry carries the key generator's
order for it: address, SPI, protocol. Keyed on the fixed header's, every such
frame missed the SA's entry, reached the CPU on its exception queue and was
freed there uncounted. A frame that still misses an outbound SA's entry is now
the port's transmit drop (`ip -s link`) and logged. The inbound physical-port
table keeps the fixed header's: SEC's decap PDB states a 40-byte header, so a
frame with extension headers goes through the stack, which describes it.

A frame the driver cannot give SEC — no SEC queue for its SA, a header the
word cannot describe, no S/G table, a queue that refuses it — is freed and
counted as the port's transmit drop (`ip -s link`), and `tx toenc` counts
only the frames SEC was given. Before, every such frame vanished and was
still counted as sent. `tools/host_tests/ipsec_sec_submit.py` compiles
the word's choice and the submit out of the patched tree, both ways;
`ipsec_offload_transport.py` has a software peer decrypt the DUT's
transport traffic, two thirds of it carrying IPv4 options, and the DUT
decrypt the peer's the same way, and sends a TTL of 1;
`ipsec_offload_transport6.py` does the same for IPv6, with hop-by-hop
options, destination options, both, and the longest header either way, checks
on the wire that they stay ahead of ESP, and checks the bound and a hop limit
of 1.

Proof: a tunnel carries traffic with no flowtable entry at all, with the SEC
counter advancing and an independent peer decrypting what it produced.

#### Proved on hardware, 2026-09-18

`tools/tests/ipsec_packet_offload_traffic.py`, on a KASAN flowtable boot.
The tunnel runs between the DUT and the LAN VM; only the DUT is offloaded, so
the peer's decryption is an independent check on what SEC emitted.

```
endpoints      = 192.168.1.1 <-> 192.168.1.122
sec_frames     = 32     frames the DUT's port handed to SEC
peer_decrypted = 32     frames the LAN VM authenticated and decrypted
delivered      = 32     payloads intact
```

On the wire, captured at the peer: 32 × `ESP(spi=0x0a878e3e,seq=0x1..0x20)`.

**Putting the far end on the orchestrator instead was a mistake that cost
hours.** There the decrypted datagrams reached the IP layer and were dropped by
that host's own input path, so the peer's SA counters advanced while nothing
arrived — evidence that looked exactly like a malformed-packet bug in the
offload and was nothing of the sort. A bench whose far end is an ordinary host
on the segment, with the test machine outside the path, is worth insisting on.

### 5. The outbound fast path

`struct cdx_ft_rule` gains the SA handle; `cdx_ft_hw_add()` sets
`CONNTRACK_SEC` and `hSAEntry[]`; the adapter resolves the SA, applies the
eligibility contract and publishes an SA watch. Patch 140 also stops hiding
transformed destinations from the driver: `nf_flow_offload_dst()` returned NULL
for anything but `XMIT_NEIGH`, although `flow_offload_fill_route()` fills NEIGH
and XFRM from the same branch and both genuinely hold one.

#### Ask the policy, not the destination

The obvious implementation is to read `dst_xfrm()` off the destination the
callback already borrows. It is wrong, and wrong in the direction that matters.

A transformed destination only reaches the flowtable for **locally generated**
traffic. A *forwarded* flow is routed by `nf_route()` with a plain FIB lookup
and is transformed afterwards, so its cached destination never carries the
transform that will be applied to it. `ip_forward()` attaches one in
`xfrm4_route_forward()` before `NF_INET_FORWARD`, judged on the tuple between
the translations (DNAT done, SNAT not). A POSTROUTING that translates the source
then asks again with the translated tuple (`nf_xfrm_me_harder()`), and that
second answer is the one used.
`dst_xfrm()` therefore answers "no transform" for exactly the flows a gateway
encrypts — and the flow is then installed as an ordinary plain one, so the
classifier forwards in hardware what the policy says to encrypt. **Measured on
the bench before this was fixed: fifty-nine packets forwarded past a `level
required` policy, in the clear.**

That blind spot is this branch's own. The `dst_xfrm(dst)` refusal came in with
`444af05`, which created the adapter; NXP has no flowtable adapter at all. It
had never been reachable because IPsec did not work in this ownership mode
until the first increment above made it work, which is why it surfaced here
rather than earlier.

So admission repeats the lookup forwarding itself does — `xfrm_lookup()` with
the flow's own translated tuple, ports included, since a selector can name them
— and believes the answer. Three outcomes: no policy, and the flow is plain; a
policy resolving to an offloadable SA, and its handle goes on the rule; a
policy that matches but resolves to nothing usable, and the flow is **refused**
so the software path can do whatever the policy asks, including an acquire.

A direction its own SNAT translates is also asked about the tuple between the
translations, because the first lookup drops what it refuses before the second
runs. A block whose selector names the LAN source but not the NAT address would
otherwise drop every packet in software, while the hardware forwarded the same
flow. The lookup can only refuse, because the second lookup still chooses the
transform. Without SNAT the two tuples are the same.

Once a direction is published, a policy change retires it only if the changed
policy's selector can select one of its tuples. The notifier notes the
selector, and the retirement worker matches it against every direction before
its scan ([architecture](architecture.md), A469). Up to `FT_POLICY_CHANGES`
(32) distinct selectors are kept between two runs of the worker. Past that the
change counts as any policy, and every offloaded direction retires once,
clear-text ones included; Netfilter offers each again, and admission asks
policy afresh. Reaching that takes more than 32 distinct selectors changing
inside one run. A child's in and fwd policies share a selector and its out
policy reverses it, so that is a flap of more than about sixteen children at
once, while SA installs hold the transaction and keep the worker waiting. A
change no selector bounds -- a default, or a policy keyed on a mark or an
interface -- retires every direction the same way, as it always has. A policy
with an if_id is not noted at all: no lookup made for an admissible direction
carries one, so it selects none of them (A463).

One subtlety, found by KASAN rather than by reading: on success
`xfrm_bundle_create()` links the destination into the bundle and takes over the
caller's reference to it. `XFRM_LOOKUP_KEEP_DST_REF` does not prevent that; it
only suppresses the extra release on the paths that fail. Passing a borrowed
destination therefore hands over a reference that was never ours, and releasing
the bundle frees a destination the flowtable still uses —
`slab-use-after-free in rcuref_put()`, which panicked the DUT. The lookup takes
its own reference first and gives it back on the paths that consume nothing.

#### The SA is a dependency, like a route or a neighbour

A direction names its SA by handle, and handles are reused once their SA is
deleted, so the flows have to be retired before the hardware is. They are, from
the same callback that queues the retirement, and `ipsec_invalidations` in
`/proc/ask_flowtable/stats` counts them alongside the other causes. Retiring rather
than rewriting matches every other dependency here: Linux stops using its
cached lookup at once and the flow is readmitted from scratch on the next
packet.

Proof: the tunnelled direction offloaded with its SA named, the return
direction plain because no policy covers it, and — the oracle that separates
this increment from the one before it — `tx toenc` advancing by **one** rather
than by the packet count. That counter counts frames the *software* path handed
to SEC, so on the slow path it tracks the transfer; here it moves once, for the
packet that travelled before the entry existed, and then stops while the rest
goes through. Throughput cannot tell the two apart.

`devlink trap policer 2` is not part of that proof, and the earlier revision of
this document overstated it. The policer reports drops, not passes, so a drop
count of zero is consistent with metering traffic and dropping none of it —
but it does not by itself demonstrate that frames traverse the meter. Showing
that would mean exceeding 14.88 Mpps, which is line rate for minimum-size
frames on this port.

### 6. The inbound fast path

The offline-port half, scoped after step 5 measured rather than before.
Measuring first was right: two of the three things this step turned out to
need were invisible from the source, and one of them was that **step 5 had
never been exercised by a tunnel at all**.

#### What the hardware was already doing

The first measurement was an inbound offloaded SA on its own, with no flow
involved. It installs, and SEC decrypts every arriving ESP frame in hardware:

```
tx todec delta : 0      frames the software path handed to SEC
delivered      : 32/32  payloads the DUT's inner listener received
DUT  SA counters: 0 packets   xfrm_input() never ran
loki SA counters: 32 packets  the peer encrypted all 32
```

So the SPI-keyed half of inbound was complete before this increment started:
the inbound SA's own classifier entry steers ESP to SEC, and `xfrm_input()` is
not on the path. What was missing is everything after decryption.

ESP that misses that entry and reaches `xfrm_input()` anyway goes to SEC
through the software submit (`tx todec`) only when it arrived on the SA's own
port, directly or on a VLAN or PPPoE session over it: the submit borrows that
port's driver state and reads no other driver's, and SEC's output for a frame
from another port would come back to Linux through the SA's port still
addressed to the one it came in on. Everything else is dropped rather than
decrypted in software (step 9).

#### The three defects, in the order the bench found them

**The decrypted frame is classified on the offline port.** An entry keyed on
the physical ingress port cannot match it, so the reverse direction's entry was
installed, counted as installed, and never matched a frame:

```
in=eth4 out=eth3  sa=0  packets=58    forward direction, hardware
in=eth3 out=eth4  sa=0  packets=0     reverse direction, installed and dead
```

Every decrypted frame reached the CPU instead, which the exception handler
counted 59 times for a 60-packet transfer.

**A transformed destination was refused by three generic helpers.**
`flow_offload_eth_src()`, `flow_offload_eth_dst()` and
`flow_offload_redirect()` each answer `-EOPNOTSUPP` for
`FLOW_OFFLOAD_XMIT_XFRM`, and the first of them fails
`nf_flow_offload_rule_alloc()` — which runs before any driver callback, for
both directions. A printk settled it where reading had not:

```
ASKDBG skip: sec_path present
ASKDBG route: dir=0 xmit[dir]=2 xmit[!dir]=1 this_dst_xfrm=1
ASKDBG route_common: dir=0 xmit=2 src=-95 -> REFUSED
```

`-95` is `-EOPNOTSUPP`, and `counter deltas {}` on the adapter's own statistics
confirms it never heard about the flow.

This is what makes the defect bigger than the increment. **Step 5's proof holds
only because its bench encrypted one direction.** A flow is created by whichever
packet reaches `nft flow add` first; with a plain return direction that is the
reply, whose destination carries no transform, so both tuples come out
`NEIGH` and nothing notices. Give the tunnel its other half and every reply
carries a `sec_path`, `nft_flow_offload_skip()` declines it, and the only packet
left to create the flow is the encrypted one — whose destination *is* the
bundle. The whole connection then falls back to software, both directions, with
no error anywhere. Measured: `tx toenc` tracking the transfer one for one at 60
of 60, and `conntrack -L` showing `[OFFLOAD]` without `[HW_OFFLOAD]`.

**`ft_next_hop()` resolved the wrong address past a transform.** The walk down
to the underlying route was already there, written for this case in step 5 and
never reached. What it then asked that route for was the flow's own
destination. Through a gateway route that is harmless, because `rt_nexthop()`
returns the gateway whatever it is handed; on an on-link route it returns what
it was given, so the next hop came back as the *inner* destination, which is
not on this segment and has no neighbour. The address to resolve is the
outermost state's `id.daddr`.

#### What the adapter now asks

A direction has two ends and they need different questions, so the one policy
lookup is asked twice: once about what the direction sends, and once about the
reversed tuple leaving by the ingress port, which is what the far end sent.
The second answer names an *outbound* SA, and the inbound half of that pair is
the state whose destination is our local endpoint and whose source is the peer
— `xfrm_state_lookup_byaddr()` answers exactly that, so the pairing stays the
kernel's fact rather than a second index kept here.

Refusal differs by end, and that asymmetry is the sharp edge:

- **sending** — a policy that claims the tuple and resolves to nothing the
  hardware can carry is a refusal, or the classifier forwards in the clear what
  the policy says to encrypt.
- **receiving** — a policy proves nothing about what the far end actually
  sends, so only a *state* does. An inbound SA for this pair that exists and
  cannot be named is a refusal, because its frames are decrypted before they
  could match this tuple. Its absence is simply a direction whose frames arrive
  in the clear, and must install exactly as it always did — a one-way tunnel is
  unusual but legal, and refusing it would give up an acceleration that works.

The handle then rides `cdx_ft_rule.in_sa_handle` into `hSAEntry[1]` with
`CONNTRACK_SEC`, and `cdx_ipsec_fill_sec_info()` does the rest: it recognises
the inbound direction, replaces the table descriptor and port id with the
offline port's, and the entry lands where the decrypted frame is actually
classified. That hook is the one CMM has been driving for years; only the
description reaching it is new.

What the entry matches is the decrypted packet's tuple -- the last IP header's
addresses and the ports -- and the protocol of its first IP header, which for
the flow's own packet is the one header there is
(`cdx_pcd_first_header_key()`). Its forwarding action then checks the tag of
the SA that decrypted the frame. The tuple alone was not enough: the peer of a
tunnel-mode SA carrying an offloaded flow A->B could send, inside that SA, the
flow's header behind an outer X->B one of its own, which the inbound policy
refuses, and the hardware forwarded it to B by the inner header (A473). With
the first header's protocol in the key, such a packet -- any IP-in-IP of
either family, GRE between, or an IPv6 extension header ahead of the transport
-- misses every entry and goes to Linux with its secpath, as a frame of no
offloaded flow does. `tools/tests/flowtable_ipsec_ipip_alias.py` sends the four
IP-in-IP family pairs and a hop-by-hop option into the flow's own SA and checks
that none arrives.

#### Proved on hardware, 2026-09-18

`tools/tests/ipsec_inbound_flow_offload.py`, on a KASAN flowtable boot.
Both halves of the tunnel are offloaded, the DUT forwards between the WAN-side
orchestrator and an inner address on the LAN VM, and only the DUT is in
hardware.

```
in=eth4 out=eth3  sa=1  in_sa=0  packets=57   encrypted direction
in=eth3 out=eth4  sa=0  in_sa=2  packets=57   decrypted direction
tx toenc delta : 3     was 60, one per packet
tx todec delta : 0     inbound never reaches the software SEC submit
exception drops: 2     was 59, one per decrypted frame
conntrack      : [HW_OFFLOAD]
```

The reverse direction's own packet counter is the oracle, because it is what
separates an entry that exists from an entry that matches. It read zero for the
whole transfer before this increment while the echo still worked.

One log line was retired along the way. `ipsec_exception_pkt_handler()`
reported `packet dropped` whenever `netif_receive_skb()` answered
`NET_RX_DROP`, and that answer does not mean the frame was dropped:
`__netif_receive_skb_core()` leaves its return at `NET_RX_DROP` whenever an
ingress hook takes the frame, which is what the flowtable's software path does
to every decrypted frame it forwards. Fifty-nine of sixty "dropped" frames were
delivered. A counter that cannot tell a loss from a steal is worse than none,
and at line rate it is also a log flood.

#### Frames the offline port gives the CPU must not take SEC's pool

SEC writes every job's output into one buffer of its own BMan pool, 3584
buffers (`IPSEC_BUFCOUNT`; 512 until A335, 1024 until A337, 2048 until
A345, 2560 until A421) shared by every SA in both directions. A frame the
offline port forwards in hardware returns its buffer when the egress port has
sent it,
within microseconds; under 2.5 Gbit/s of
offloaded traffic SEC has fewer than twenty of them out at once. A frame that
misses the offline port's flow table goes to the
CPU on the SA's exception queue (TO_CP) instead, still in that buffer. Misses
come in bursts at line rate: the tail of a TCP flow after its teardown, the
head of one before the flowtable offloads it, a flow nothing offloads. The CPU
drains them at a few thousand frames a second on the KASAN image.

Two things let such a burst take the whole pool (A333):

- **The exception queues had no bound.** At the end of a 4-stream transfer the
  inbound SA's TO_CP held 394-412 frames while every other queue was empty.
- **Each frame Linux took was a buffer lost to the pool** until the refill
  worker allocated a replacement, one order-2 page at a time. A stream of
  misses kept the pool on that loan, and its throughput fell to the worker's.

With the pool empty, SEC refuses every job of every SA with QI buffer pool
depletion (`0x50000008`, FD address and length zero; SEC releases the input
frame itself). An unoffloaded UDP stream of 500 Mbit/s from the WAN host made
SEC refuse 1.42 million frames in ten seconds, and stalled an offloaded TCP
flow beside it completely.

Both are fixed. Every exception queue the offline port feeds, each SA's TO_CP
and the port's PCD queues, joins one QMan congestion group in frame mode with
tail drop at `IPSEC_EXCEPTION_FRAMES`, 128 frames. QMan refuses the
port's enqueue past it, and FMan drops the frame and returns its buffer: the
SDK configures FMan's direct-connect portals to take their own enqueue
rejections (`qm_set_dc(..., ed=1)`). The offline port counts those drops in its
BMI WRED-discard counter (`fmbm_ofwdc` in its `fm_port_bmi_regs`), not in its
filter count, and so does every other group it enqueues to (below). The
accounting pass reads it (`dpa_cfg_port_rejected()`, through
`FM_PORT_GetCounter()`, which the SDK copy exports) and folds it into
`/proc/ask_flowtable/stats` as `ipsec_offline_port_rejected` (A336). And
`ipsec_exception_pkt_handler()` copies a contiguous frame into
an skb of its own size and gives the buffer straight back
(`ipsec_copy_contig_fd()`); only a scatter/gather frame, which SEC does not
produce into a buffer of this size, still leaves a debt for the refill worker.
A copy that cannot get an skb is the SA device's receive drop. With both, the
same UDP stream gets its few thousand frames a second to the CPU, the rest are
dropped at the offline port, SEC refuses nothing for want of a buffer, and the
offloaded TCP keeps 2.27 Gbit/s.

`flowtable_ipv6_sa.py::test_exception_backlog_leaves_sec_its_buffers` is that
case; `flowtable_service_ipsec_policy.py::test_receive_leaves_the_pool` proves
the receive path borrows nothing, with every refill allocation failing.

The Wi-Fi VAP forward queues are the same case. The CPU drains them into the
radio's own queue behind `dev_queue_xmit()`, which drops rather than pushes
back. They had no group (A334), so Ethernet traffic into a VAP faster than that
drain, or a stall in it, took the Ethernet pool the same way. Every VAP's queues
now join one group in frame mode with tail drop at `VWD_FWD_FRAMES`, 128 frames
(`dpa_wifi.c`), set up before a VAP can open and released after the last
queue: a share of the pool for the CPU's lag only. One group for all VAPs
rather than one per portal, which would multiply the pool's commitment; a CPU
that falls behind holds it at its threshold for every VAP until it catches up.
No rig test sends a flow out of a VAP; `tools/host_tests/wifi_forward_queues.py`
compiles the queues with the group.

A decrypted flow leaves only by a DPAA port, never by a CPU egress, a VAP or a
WireGuard device: the walk refuses one, and the encoder would (A453). Its entry
is on the offline port, which has no safe way to hand a CPU egress a frame of
pool 34. Such an enqueue carries a storage profile, the one of the Ethernet
port the flow arrived by, and on an offline port the microcode then copies the
frame into a fresh buffer of that profile's pool, the Ethernet pool, and never
releases the pool-34 buffer it came in, since an offline port has no
`BMI_EBD`: measured out of a WireGuard device, one pool-34 buffer per frame.
Without the profile the frame would stay in pool 34 inside the CPU egress's
queues -- WireGuard's seal group bounds 1024 frames, sized for the Ethernet pool --
and then on the port's forwarding queues rather than those for SEC's frames,
which breaks the rule this section rests on: a pool-34 frame waits only in a
queue bounded by a pool-34 share. Such a direction stays in software.
`tools/host_tests/enqueue_hm.py` compiles the encoder's refusal, and
`flowtable.c`'s `test_detour_egress` the walk's.

#### Nor the ports it forwards to

What the offline port forwards out of an Ethernet port waits on that port's
transmit queues until the port sends it, one frame to a pool buffer however
short the frame. Those queues' group then bounded bytes, two milliseconds at
the link's speed (A313): 2.5 MB at 10 Gbit/s, some 17,000 frames of a small
datagram stream, where the pool had 512. It counts frames now (A341), but its
share of the Ethernet pool, 1,280 at 10 Gbit/s, is still more than SEC's
pool can give any one port. A port that stops sending -- its link
partner sends 802.3x pause, as a congested switch or host does -- or one slower
than the tunnel held every buffer, and SEC refused every SA's jobs, both
directions, until it sent again (A335; NXP's queues had no bound at all). With
the LAN VM's NIC pausing the LAN port, 1,035,648 datagrams down the tunnel to
it in three seconds emptied the pool, and SEC refused all but 1,300.

So the offline port's entries no longer enqueue to the port's forwarding
queues. Each Ethernet port has a second set as large (`sec_tx_fqinfo[]`, same
channel and work queue, chosen by the flow's hash the same way) in a group of
its own that counts frames and drops at the tail (`sec_cgr`). An SA's ESP
output takes them (`dpa_get_out_tx_info_by_itf_id()`, which builds only the
offline port's entries), and so does a decrypted flow once
`cdx_ipsec_fill_sec_info()` has moved it to the offline port's tables
(`dpa_get_sec_tx_fqid()`); one that goes back into SEC keeps its queue. The
group is sized as the forwarding group is, as many of the
largest frames the port's MTU admits as take two milliseconds at the link's
speed, never fewer than a burst of standard frames needs, so these frames wait
no longer than the rest, but at most `IPSEC_EGRESS_FRAMES`, 128: 128 on a
standard MTU from a gigabit up, 42 at 100 Mbit/s; with a 9000-byte MTU 128
from a gigabit up too, which is 0.9 ms of the largest at 10 Gbit/s and 9 ms at
a gigabit, and 42 at 100 Mbit/s (qos.md, "A port without a hardware qdisc").
It follows the link's speed with the
forwarding group, and the port's MTU (`NETDEV_CHANGEMTU`). Microcode fragments
of an ESP frame take the same queue and count one each. FMan drops what the group
refuses, and the offline port counts it in `ipsec_offline_port_rejected`. With
the port paused, the same stream now loses 1,031,091 frames there, at the
port's share; SEC refuses none, and the pool never reads below 880.

The pool grew to 1024 for this, to 2048 for the hardware qdisc trees below
(A337), to 2560 for the SAs' input queues (A345, under "Nor its own input"),
and to 3584 for the qdisc trees' second eight shares (A421). The exception
queues, the Wi-Fi VAP queues and every Ethernet port each have a fixed share
of 128 frames (`IPSEC_SHARE_FRAMES`), 896 on a five-port board; the SAs' input
queues have four shares, 512; the qdisc trees sixteen, 2,048; and what is
left, 128, is SEC's own with every queue full at once. Each buffer is an
order-2 allocation, 16 KiB with jumbo frames, so the pool takes 56 MiB. Each
port's bound sits far below the 1.6 ms its forwarding
queues allow at 10 Gbit/s (128 full-size frames is 157 µs), the cost of a pool
that has to cover every port; it matters only where a fast port is congested
by other traffic. `flowtable_ipsec_stalled_port.py` is the paused-port case.

On a port a hardware qdisc owns, the offline port's frames take their class
queue like any other frame. Those counted bytes once a RED qdisc was on them,
and a tree of sixteen leaves held 2,048 frames even without one, more than the
port's share. Every class queue counts frames now, and the live trees' class
queues together hold no more than the trees' sixteen shares of this pool,
2,048 frames, shared between the trees max-min fair by what each asks -- a
tree asking no more than an even share of what is left gets its ask, the
trees asking more split the rest, so two trees asking all they may get 1,024
each and a small tree beside a large one keeps what it asks, and what the asks
leave over shared the same way as room -- because a class queue cannot tell
SEC's frames from the rest (qos.md, increment 6). No tree has more than its
port's share of the Ethernet pool, 1,280 frames with four CPUs, which is what
a lone tree has.

#### Nor its own input

What waits for SEC waits on the SA's input queue (FQ_TO_SEC) in a buffer of
the pool every DPAA port receives into, and nothing replaces that buffer until
SEC has read the frame. Those queues joined a group only when the
`sec_congestion` module parameter named a byte threshold, which it never did
(NXP's default, 0), so they were unbounded. Offered more than SEC encrypts --
the LAN VM at ~10 Gbit/s of 1,390-byte datagrams on one flow in hardware
through one SA, of which SEC encrypted ~2.4 -- they took the whole pool, 12,661
buffers to none: the LAN port missed 2,483,441 frames for want of a buffer,
the WAN port missed what little it received, and nothing was refused (A344,
`flowtable_ipv6_sa.py::test_sec_slower_than_its_input_leaves_the_pool`).

Every SA's input queue now joins one group that counts frames and drops at the
tail (`to_sec_cgr`, `ipsec_frame_cgr_init()`), at `IPSEC_TO_SEC_FRAMES`, 512:
four shares of SEC's pool, and less than the 1,280 of the Ethernet pool one
port's forwarding queues may hold -- some 2.5 ms of SEC's work in full-size
frames. Both pools budget for it, because a flow decrypted by one SA and sent
into another waits there too, holding a buffer of SEC's own pool; sized from
the Ethernet pool alone, at 1,280, a hub relaying between tunnels could have
taken SEC's pool and starved every SA as in A333 (A345). The parameter is
gone. A port's enqueue the group refuses is dropped by FMan and counted as a
receive drop of
that port (statistics.md); a frame Linux hands a packet-offloaded SA's SEC
itself, outbound or inbound, comes back as a refused enqueue, is given back,
and counts in `ipsec_sec_input_refused` in `/proc/ask_flowtable/stats` without the
warning a wedged queue still gets -- having already been counted by the driver
as given to SEC. One group for all SAs, as for a port's flows: an SA
holding it at the bound has the others' frames refused too. The same flood now
has 2,548,619 frames refused at the LAN port, none missed on either port, and
the pool never more than 528 below idle (11,951 of 12,479; 11,269 of 12,564
at 1,280). Four TCP streams through one SA move as much as at 1,280: 2.46
Gbit/s with AES-GCM, 2.34-2.44 with AES-CBC and HMAC-SHA256. Before a flow is
in hardware its frames go
to the CPU, whose queues on each port hold at most half of what the port
seeds the pool with, in frames (A347).

### 7. Parity

A paired-boot measurement against CMM, same image, same tunnel, same traffic,
same CPU accounting, per the roadmap's parity table. Retirement needs parity,
not capability — and the first attempt did not have it.

#### The MTU the classifier is told is the outer one

Tunnelled TCP through the flowtable ran at 0.07 Gb/s against the legacy
owner's 2.54 on the same bench, with a quarter of the DUT's CPU spent and the
software SEC submit counting once per packet. Everything that looked like
evidence of an offload was there: both directions installed, the SA named, the
entry's own counter tracking every frame, and ESP on the wire. The entry was
matching and then excepting each frame to the CPU, which encrypted it — an
offload that works and performs like software.

The cause is one field. The microcode compares the size of what it
*transmits* against the MTU programmed in the entry, and for a direction handed
to SEC that is the outer frame: the expansion travels separately, in
`hdr_xpnd_sz`, and is added before the comparison. Netfilter's MTU for a
transformed flow is the tunnel-*reduced* inner one, so programming
`cls->nf_mtu` directly asks the hardware whether 1438 plus the expansion fits
in 1438. It does not, and every full-size frame took the exception path.

NXP wrote the rule down at the only other site that meets it, where a tunnel
interface's reduced MTU is corrected before programming:

```c
// In case of tunneling , interface MTU was reduced with tunnel header size
// In ucode , as we are checking the total packet size with MTU after tunneling ,
// We need to program MTU size in ucode including the tunnel header size.
l2_info->mtu += l3_info->header_size;
```

The legacy owner never met it because its route table holds interface MTUs
rather than per-flow ones. So a direction carrying an outbound SA has the
expansion put back on, as the tunnel case does, and `cdx_ft_rule.mtu` keeps
meaning what it meant: the flow's own bound, which admission still checks and
`/proc` still reports.

The bound under the expansion is the one Linux enforces for the direction: the
bundle's MTU, the smaller of the SA's MTU on the path to the peer and the inner
route's (`xfrm_init_pmtu()`). Netfilter's MTU is the bundle's when the packet
that created the flow was transformed, and the plain inner route's when the
reply created it. So the entry takes the smaller of Netfilter's MTU and the
SA's on that path, adds the expansion, and caps the sum at the egress port's
MTU. An earlier
revision programmed the port's MTU outright, which left an inner route's MTU
out of the hardware's bound. With a route MTU of 1400 under an SA MTU of 1438,
a DF packet of 1401–1438 bytes crossed in hardware where Linux answers
Fragmentation Needed with 1400 (A230). A change to the inner route retires the
direction through the route watch, which matches the inner destination, and
readmission reads the new bound. A packet without DF over the bound still goes
to SEC whole, because the enqueue to SEC fragments nothing. That is what Linux
does too: the bundle carries such a packet, encrypted whole.

The expansion has to be all of ESP's, too. It is `dev_mtu - mtu`, with the
SA's MTU taken from the state, and xfrm hands the state to the driver before it
is valid, when `xfrm_state_mtu()` takes off only the headers. So the expansion
left out the ICV, the trailer and the padding: 44 where ESP adds 62 for AES-CBC
with HMAC-SHA256-128 over IPv4. A migrated state, already valid, got the whole
62, so the same SA was programmed two ways. The size check the expansion feeds
is also the one that hands an oversized IPv4 packet with DF to Linux, which
answers Fragmentation Needed with the SA's MTU. A DF packet of 1439–1456 bytes
therefore went to SEC instead and left it larger than the port, with DF copied
to the outer header. The adapter now computes the SA's MTU from its transform,
as `xfrm_state_mtu()` does for a valid state, whatever the state's lifecycle
(A227).

Both figures also have to be the path's rather than the port's. The SA's MTU
and expansion were computed once, at install, from the port's `dev->mtu`, and
never again. A hop narrower than the port — a routed DSL modem at 1492, as a
route to the peer with an MTU of its own or as a PMTU learned after the flow
was admitted — never reached the hardware, and neither did a port MTU lowered
later. Linux bounds such a direction by the SA's MTU on the narrower path, so
the hardware stayed laxer than Linux and kept encrypting DF datagrams into
frames the hop drops, which is how PMTU discovery black-holes. Admission now
takes both per direction, from the bundle the direction's own lookup built:
the SA's MTU over the MTU of the bundle's outer route (`dst_mtu()`, which is a
learned PMTU while one is current, else the route's own, else the device's),
as the legacy owner did with the outer route's `dst_mtu`, and the expansion as
the difference. The rule carries them (`cdx_ft_rule.sa_mtu` and
`sa_expansion`), and the entry takes its `hdr_xpnd_sz` from the rule. When the
path changes after admission, the SA follows it (§8): its directions are
retired, counted in `mtu_invalidations`, and readmitted under the new bound
(A231).

`flowtable_service_ipsec_mtu.py` sends DF datagrams across both windows,
with the bound set four ways: by the SA's MTU on the port, with the inner route
carrying no MTU; by an inner route MTU below the SA's; and by a 1492-byte hop
to the peer, once as a route with that MTU and once as a PMTU learned from the
peer's Fragmentation Needed, each narrowing after the flow is in hardware.
Each size over the bound must draw Fragmentation Needed with it, one at exactly
the bound must cross in hardware as a single frame, and one without DF over the
inner route's MTU must cross whole. IPv6 is unchanged: the check excepts IPv4
alone, and an IPv6 direction's Netfilter MTU is its outer device's, so an IPv6
packet in either window still goes to SEC whole and leaves as outer fragments
([ipv6.md](ipv6.md)).

Worth naming the shape of this, because it is the second time in this
increment: a hardware path that *degrades* rather than fails is invisible to
every functional test. The step 6 proofs all pass against the broken MTU —
they move sixty packets, and sixty packets through the CPU look exactly like
sixty packets through SEC. Only a rate measurement separates them, which is
what parity is for.

#### Proved on hardware, 2026-09-18

Paired boots, same non-KASAN image, same tunnel, same traffic, two settled
runs per cell with each boot's first run discarded, and every run gated on the
LAN segment not having flapped during it.

| Direction | Flowtable | CMM |
| --- | --- | --- |
| WAN to LAN, encrypting | 2.55 and 2.55 Gb/s | 2.55 and 2.55 Gb/s |
| LAN to WAN, decrypting | 2.65 and 2.65 Gb/s | 2.72 and 2.71 Gb/s |

Both owners were confirmed to be carrying it in hardware rather than reaching
the rate in software, and by the same oracle in both: `tx toenc`, the count of
frames the *software* path handed to SEC, stayed between 20 and 54 for
transfers of roughly two hundred thousand packets. The legacy owner's
connection table showed `IPSEC(Init:sa_nr=1 ...) (Reply:sa_nr=1 ...)`; the
adapter's showed both directions with their SA handles.

The encrypting direction is identical. The decrypting direction is 2.4 per cent
slower under the flowtable, consistently across three runs each — small, real,
and not explained here; it is the direction that crosses the offline port
twice, so a per-frame cost there is the first place to look if it ever matters.

The absolute rate is the LAN VM's software crypto ceiling, not the DUT's: only
the DUT's SAs are in hardware. That ceiling is identical on both sides of the
comparison, which is what makes the DUT's own cost the thing being measured.

A DUT reset was observed once during a UDP variant of this bench under the
legacy owner, with no console logger attached and nothing captured. ISSUES A155
was closed as wontfix on 2026-09-21 because CMM is being retired; its root cause
remains unconfirmed.

### 8. Following a peer that moves

The last piece of the legacy owner's control surface with no successor. An
outbound SA's next hop is resolved once, at install, and written into the
classifier entry's header-manipulation opcodes; nothing re-reads it per frame.
So a peer that moves — a gateway failover, a replaced NIC at the far end —
left the tunnel emitting to an address nobody answers to, with no error
anywhere. CMM was told about it as `CMD_IPSEC_SA_SET_TNL_ROUTE`.

Three things decide the shape, and the first two are what make it small.

**It is a rebuild, not a field update.** The address is in the entry's
opcodes, so the entry has to come out and go back in — which is exactly what
the legacy handler did, for the same reason. The SEC context is untouched:
`SA_SH_DESC_BUILT` keeps the shared descriptor, so the keys, the PDB and the
outer header stay as they were and the sequence numbers do not restart. The
old entry must be provably gone before the new one goes in, because both carry
the same key and a bucket holding two copies of one key cannot be cleared
afterwards; a delete that cannot prove it refuses the rebuild and leaves the
SA on the address it had, which is no worse than not trying.

**It is a watch, not a poll.** The notifiers that retire a flow whose
neighbour or route moved already fire for exactly this; an SA riding the same
segment is marked from the same place. Marking rather than retiring is the
whole difference between an SA and a flow: a flow is readmitted from scratch
by its next packet, which is why retiring it is enough, and nothing re-offers
an SA. Its hardware has to be corrected in place.

What a marked watch is worth telling about is narrower than it first looks. A
neighbour that has merely aged names the address the entry already carries;
one that has gone *unusable* — incomplete, failed, dead — names nothing
better to program, and chasing it is worse than useless. The re-resolution
probes what it finds, the probe fails, that failure is itself a neighbour
update, and the two keep each other going for as long as the peer stays down.
So only a usable neighbour naming a *different* address marks anything, which
is where this parts company with the flow watch: a flow with a dead neighbour
should be retired, because Linux resolves it again on readmission.

The port's own hardware address is in those same opcodes, so it is watched
too. That took fixing something older first. The encoder read that address
from a field in CDX's interface record which was filled once from `perm_addr`
at registration and never followed a change — so a rebuild would have re-read
the same stale bytes, reported success and cost a live tunnel a classifier gap
for nothing. `perm_addr` is the *permanent* address; it does not follow
`ip link set … address` by definition, and no FCI command ever updated the
copy either.

That field is gone. The ethernet arm reads `net_dev->dev_addr` where the
header is encoded, which is the only value that is ever right, and the record
has held a reference to the device since registration so the read is always
safe. Every other interface type in that family keeps its stored address,
because CMM invents those interfaces and describes them over FCI — there is no
kernel object to ask. This was the one arm that had one.

It is worth being clear about what that fixes, because "follows a change" is
the smaller half. An SA installed at any point *after* a MAC change previously
took the stale address and kept it for ever, with no event that could correct
it — which is the ordinary case for a gateway whose address is set in
configuration before the tunnel comes up. The legacy owner's route entries
read the same field and had the same defect.

A local change also has a second-order effect worth knowing: setting a port's
address flushes that device's neighbour table, so the rebuild it triggers
always finds the peer momentarily unresolvable and fails. What recovers it is
the neighbour coming back — carrying the address it always had. That is why an
*unchanged* neighbour still marks a watch that is already waiting to retry:
without it the SA would sit on the old framing until the peer happened to move
as well.

**The correction cannot happen where it is noticed.** The notifiers run under
`neigh->lock` and the adapter's watch lock; a rebuild needs the control mutex
and sleeps. So a work item does it, and the SA's lifetime gets one rule the
work depends on: `ft_xdo_state_delete()` unlinks the watch *before* it queues
the retirement that frees the SA, and that retirement takes the control mutex.
A watch still on the list while the mutex is held therefore names an SA that
is still there. Nothing dereferences a watch outside the lock, which is what
the per-watch cookie is for: a freed watch's memory can be reused by the next
SA installed, and an address would then name the wrong one.

Both of those unlink paths take their locks with softirqs off, and that is not
decoration. `xdo_dev_state_delete()` looks like an atomic-context callback —
`xfrm_state_delete()` holds `x->lock` across it and `xfrm_timer_handler()` runs
in a softirq — but `xfrm_add_sa()` also reaches it directly from netlink when a
state fails to insert, with softirqs enabled. The watch list is walked from
softirq by the neighbour notifier, so a plain `spin_lock` on that path would
deadlock against an ARP reply landing on the same CPU.

**A rebuild that fails strands that SA's framing, not just the attempt.** The
delete frees the entry's software bookkeeping whichever way it went, so after a
hard failure nothing distinguishes "no entry" from "an entry still linked under
a key we no longer track" — and a second attempt would add that key on top of
the one the hardware still holds, which is the duplicate bucket the delete
refuses to risk in the first place. So such an SA is marked and not moved
again. The hard failure also latches CDX's failure, which stops the datapath;
the restart that follows settles the possibly linked key with the ports idle,
and only then installs the stranded SA's entry again, on the framing it last
had, for the next follow pass to move. An outbound NAT-T entry shared with another SA on the
same UDP tuple is refused for a different reason: its delete only drops a
reference, so a rebuild would change nothing and claiming otherwise would be a
lie. That one is retried once the twin is gone.

Re-resolution does not wait for a neighbour the way an install does. An
install has nowhere to retry from — packet offload has no software fallback,
so a refusal fails the tunnel — while a re-resolution has the neighbour event
that will arrive when the peer answers. So it probes and returns rather than
holding a shared workqueue for seconds, and a failed lookup leaves the SA on
the address it has. That event marks a watch whose address it does not
change only while the watch waits, and the work puts it back to waiting after
the probe, so an answer landing in between would be lost. The work therefore
looks at the peer once more, without probing, once the watch waits again,
and goes round again if the answer has come.

A failure is said out loud, once per SA and again after any recovery, because
one case cannot be fixed at all: a peer that moves to a route leaving by a
*different* port. Packet offload binds a state to one device and this SA's
egress framing belongs to that device, so there is nothing to rebuild — and
nothing else would report it. The watch is re-marked rather than re-queued,
so the event that fixes the underlying problem is what brings the work back;
re-queueing would spin against a peer that is simply down.

**The path's MTU is framing too.** The SA's entry fragments what leaves SEC to
the MTU of the path to the peer, capped at the port's, and every direction the
SA encrypts was admitted under the SA's MTU on that path (§7). So the same
re-resolution reads the route's `dst_mtu()` beside the neighbour, and a path
whose MTU moved is followed twice over. The directions are retired at once,
since Linux's own bound moved with the path already, and the path is recorded
even when the peer does not resolve at that moment. The entry is rebuilt at
the new MTU, retried like any rebuild if the hardware refuses it, without
retiring the directions a second time. A port MTU change marks the SAs riding
the port and a route change those under the changed prefix, as for a moved
peer -- when the retirement worker matches what the route events noted, in
the run they queue ([architecture](architecture.md), A469).

The route is the FIB's, asked the way the kernel routes a bundle's outer
packet (`__ip_route_output_key()`, as `__xfrm4_dst_lookup()` does), and never
through xfrm. `ip_route_output_key()` goes on through `xfrm_lookup_route()`
when the flow names a protocol, and a policy whose selector covers the SA's
own endpoints — a host-to-host transport SA with strongSwan's any-protocol
selectors, or any host-to-host tunnel — answers with the SA's own bundle. That
leaves by the port, and its MTU is the SA's inner bound: 1458 for AES-CBC with
HMAC-SHA256-128 in transport mode, which the entry then held every full-size
frame leaving SEC to. Without a state yet, as under a trap policy at install,
the answer with the default `xfrm_larval_drop` was a blackhole on the loopback
device, which refused the SA, and the lookup could send an ACQUIRE for a flow
nothing had sent. `ipsec_offload_transport.py` sends full-size frames through such an
SA, installed before its policy and after it, and each must cross whole.

A learned PMTU announces itself to nobody: `__ip_rt_update_pmtu()` and its
IPv6 counterpart record an exception on the nexthop, which is not a FIB
change, so neither the FIB notifier nor the route netevents patch 140 adds
(`NETEVENT_IPV4_ROUTE_UPDATE`, `NETEVENT_IPV6_ROUTE_UPDATE`) hears of it. So
the one-second accounting pass samples it, and asks the FIB alone: one route
lookup per SA, no neighbour, and only an SA whose path's MTU differs from the
one it last followed is marked for the re-resolution. The full re-resolution
stays on the events that can change its answer. Run on a clock, it would
probe a peer that is down once a second — the chase the neighbour watch above
refuses — and retry a refused rebuild (a shared NAT-T entry, a stranded SA)
on the same clock. A PMTU is followed within one period of being learned.
Until then a DF datagram between the new bound and the old one is still
encrypted in hardware into a frame the hop drops; the sender hears nothing for
it, and the next one after the pass is answered. That second is the residual,
the price of sampling what no event reports (A231).

`ipsec_next_hop_updates` in `/proc/ask_flowtable/stats` counts the rebuilds, beside
the invalidation counters.

#### Proved on hardware, 2026-09-18

An SA installed on `eth4`, then `ip link set dev eth4 address …`, watched
through `ipsec_next_hop_updates` and the adapter's own log:

```
device_moved match=1                         the address change marks the watch
follow rc=-113                               the peer is unresolvable: that change
                                             just flushed the neighbour table
neigh stale=1, ha unchanged                  the neighbour comes back
follow rc=0   was_src=e8:f6:d7:00:01:14      rebuilt on the port's new address
peer then moves to ..91:ee
follow rc=0   was_src=02:00:00:00:91:aa      rebuilt again, and the watch had
                                             recorded the new local address
ipsec_next_hop_updates                       0 -> 1 -> 2
```

**The bench lied first, and the lie is worth recording.** Every SA the test
helper installed was hard-expiring seconds after install, so the watch was
gone before any of this could be observed and the feature looked unreachable.
The cause was in the helper, not the adapter: it set all eight fields of
`xfrm_lifetime_cfg` to `XFRM_INF`, and while that is right for the byte and
packet limits, `xfrm_timer_handler()` computes the *time* limits into a signed
`time64_t` — where `XFRM_INF` is −1, so the state expires on the first tick.
iproute2 sends zero for those four. An SA that quietly disappears a moment
after install still passes a test that installs and acts at once, which is how
far this got before a `dump_stack()` in the delete callback named
`xfrm_timer_handler` as the caller and ended the argument.

#### Proved off the hardware

`tools/host_tests/ipsec_adapter.py`. The watch is the part a rig run
cannot show cheaply — a peer moves once, correctly, and the interesting cases
either do not occur or occur once in a way nothing distinguishes from
success — so the cases live in the harness: a neighbour that aged versus one
that moved, a peer that has gone away and must not be chased, a route event
that turns out to have changed nothing, a rebuild the hardware refuses, and
the delete-versus-resolve ordering, proved by draining the retirement queue
between the two and watching the work decline to touch the freed SA. The
path's MTU has its own cases: a route, a port and a sampled PMTU each moving
it, the directions retired once however the rebuild goes, and accounting
passes that ask the FIB and never the neighbour table, with the peer down and
a rebuild refused. The rebuild itself — the MTU it writes, capped at the
port, and both halves of the framing put back when the new entry cannot be
installed — is compiled from the backend in `ipsec_backend.c`.

### 9. Two feeders, one sequence counter

Every outbound SA has two feeders into its SEC queue. The classifier enqueues
the frames of offloaded flows. The CPU enqueues everything else the policy
covers: a flow's frames before admission, ICMP, and anything the flowtable
never takes. Both land on the same queue, whose context names one shared
descriptor, and that descriptor's PDB holds the ESP sequence number. SERIAL
sharing and the per-job PDB store (see `cdx_ipsec_sh_desc_hdr_flags()`) order
the jobs of one descriptor so that no number is handed out twice.

SEC decides which jobs share a descriptor by its address **and the ICID** of
the frame (SEC RM §7.3.2). The ICID travels in each frame descriptor. QMan
stamps CPU-enqueued frames with the software portal's ICID, and an FMan port
stamps its own. The boot firmware gives both the same value, 63
(`FSL_DPAA1_STREAM_ID_END`). The SDK FMan driver then read the ports' values
back from the big-endian `FMBM_PPID` table with a native load, got 0, and
programmed 0 into every port after the FMan reset. To SEC the SA was two
descriptors. Classifier-fed and CPU-fed jobs ran side by side in separate
DECOs from the same stored number, and the peer dropped the later copy as a
replay. Each duplicate pair also shared its outer IPv4 ID, which comes from the
same PDB.

TCP absorbs this as a retransmit, which is why it went unnoticed.
The ~0.45 % replay-window rejections recorded in that function's comment
during the GCM work were this bug.
A UDP flow loses the datagram. The suite saw it as one protected datagram
missing right after a flow was admitted: its last CPU-path frames overlapped
hardware traffic on the same SA.

Patch 106 keeps the firmware's port ICIDs for every port type (Rx, OH, Tx and
the host-command port). The Wi-Fi storage profile takes its Rx port's value
too (`cdx/vsp_cfg.c`). Keeping the firmware's values does not prove the
firmware gave every producer the same one, and for GCM, CCM or CTR a second
identity repeats nonces under one key, not just sequence numbers. So the IPsec
init checks before it arms: `dpa_cfg_shared_icid()` compares each classifier
port's live `FMBM_SPLIODN` (`fm_port_get_icid()`) and each CPU portal's FICID
(`qman_portal_ficid()`, both exported by the SDK copy). Any disagreement is logged
with the port or CPU that differs. IPsec offload then stays off for the boot,
and the gateway runs IPsec in software.

#### Proved on hardware, 2026-09-23

`flowtable_service_ipsec.py::test_shared_sequence`: an offloaded UDP blast and a
CPU-path ICMP flood on one SA for 4 s, ESP captured at the peer. The DECO ICID
row samples SEC's per-DECO debug register while only hardware traffic runs.

```
                              before ICID fix     after
CPU-fed frames                292                 1,965
(SPI, seq) pairs sent twice   272                 0
peer replay drops             274                 0
DECO ICID, classifier-fed     0                   63 (0x3F)
```

A pure CPU flood reused nothing even before the fix, because all its frames
carry one ICID.

#### Inbound: one window, without exception

An inbound SA's anti-replay window is SEC's, in the decapsulation PDB, and
both feeders reach it: the classifier's by SPI, and the CPU's through the
software submit. xfrm's `x->replay` for the SA is only a copy, which the
accounting pass refreshes from SEC (`ft_ipsec_publish_window()`), and nothing
writes what software accepts back into SEC. Decrypting any of the SA's frames
in software would check it against that copy, and each window would then
accept what the other had already seen: a frame SEC took, replayed along a
path software decrypts, or the other way round.

So a state cdx holds (a packet-offloaded state with a handle,
`xfrm_state_sec_only()` in patch 040) is received through SEC and nothing
else. `xfrm_input()` drops, and counts as `XfrmInStateMismatch`, whatever of
it SEC is not given:

- ESP that arrived on a device that is not the SA's own port or a VLAN or
  PPPoE session over it: a bridge, a veth, a Wi-Fi VAP, a tunnel.
- ESP that arrived on another DPAA port. SEC would decrypt it, but what SEC
  returns goes back to Linux through the SA's port, still addressed to the
  port the frame came in on, and is dropped there as another host's.
- ESP the driver could not queue: no S/G table, a queue that refused it, no
  queue for the SA's handle.
- ESP that GRO delivered straight to decryption, past the driver
  (`esp4_gro_receive()`, `esp6_gro_receive()`). The DPAA ports never pass ESP
  through GRO; another NIC may.

`XfrmInStateMismatch` is the counter `xfrm_input()` raises when a frame
reaches a valid state along a path the state does not receive by (an
encapsulation it was not configured for), and it is none of the four the
adapter folds SEC's refusals into. A state another driver offloads has no
handle and is received as upstream receives it.

No tunnel strongSwan installs carries such traffic. strongSwan binds a state
to the device that holds its local address, and the adapter refuses both
halves of a tunnel whose peer lies behind any other device, because the route
to the peer decides both (see "`auto` keeps a child SA whole" below). Under
`hw_offload = packet` the child SA then fails; under `auto`, which is what
OpenWrt's UCI wrapper can say, it is installed and works in software. What is
dropped comes from hand-built SAs, or from someone replaying captured ESP
through another door.

## Tests

IPsec is described elsewhere as the most covered subsystem left on the board.
That is true by file count, and the useful question is not how many files
reach it through FCI — nearly all of them do — but **whether what a file
asserts survives the port**. Sorted that way the seven files split three ways,
and only the first group is dead.

**Removed, because the thing they assert is the thing being deleted.**
`test_ipsec_offload.py` asserted the wire layouts of `0x0A01`, `0x0A04`,
`0x0A07`, `0x0A02` and `0x0A0A`, and `test_concurrent_query_vs_mutator_ipsec.py`
asserted the per-cursor locking in `cdx/query_ipsec.c`. That cursor exists only
to serve FCI `ACTION_QUERY`; the `xfrmdev_ops` control plane has no query
command, so neither has a successor to move to. `query_sa()` and the two QUERY
command codes went out of `_ipsec_helpers.py` with them.

**Re-pointed, because FCI was only how they knocked.** `_key_zeroing` (H2,
`cdx_ipsec_sec_sa_context_free`), `_dma_balance` (H3, the shared-descriptor
DMA-map unwind), `_failslab` (M7-class, `cdx_ipsec_sec_sa_context_alloc`) and
`_natt_spi_bounds` (H5, the `spi_param[16]` overrun) are regression nets for
named memory-safety defects in `cdx/cdx_dpa_ipsec.c` — every one of those
functions is code the port keeps and calls harder. What they lost was the
door, not the subject, so each installs its SAs as `XFRM_MSG_NEWSA` now and
asserts the same thing. Three consequences worth recording, because each is a
simplification rather than a translation:

- **One message replaces five commands.** FCI spelled an install as CREATE,
  SET_KEYS, SET_NATT or SET_TUNNEL and SET_STATE, and the two failslab sweeps
  each armed a different step. There is one call to arm now, so what separates
  those two files is no longer *which command* but *where in the install* the
  fault lands. The install's faultable-allocation count is measured — arm
  fail-nth beyond any plausible depth and the residue says how many eligible
  allocations the send made — and `_failslab` sweeps the head, where the SA
  cache and the key buffers are, while `_dma_balance` sweeps the tail, where
  the descriptor maps and the classifier entry are. Guessing is gone.
- **`_natt_spi_bounds` no longer needs the test hook.** Its bound sits inside
  `if (natt_sa && natt_sa->ct)`, reachable only when a prior same-flow SA
  still holds a populated ct — which an FCI-installed SA could not, because
  production resolved its kernel state by handle and a synthetic SA had none.
  That is what `CDX_DEBUG_IPSEC_TEST_XFRM` was for. An offloaded SA is built
  *from* a real `xfrm_state` and `cdx_ipsec_sa_add()` binds it before the
  entry is installed, so the ct survives on its own and the array accumulates
  without help. Sixteen install, the seventeenth is refused.
- **The agent's fault injection stopped being FCI's.** `_netlink_send_failslab`
  was already protocol-generic; only `/fci/send` offered it. `/netlink/send`
  takes `failslab_times` too now, which is what lets an XFRM `NEWSA` drive the
  SA allocator's unwind with an armed window covering exactly one send. Letting
  `ip` send the message instead would spend the counter on its own startup long
  before the allocator ran.

**The one that transfers in shape, with a caveat worth knowing before step 4.**
`test_ipsec_esp_traffic.py` installs through `ip xfrm` and lets kernel XFRM
events drive the rest, which is exactly the new shape — but its *oracle* is the
FCI SA-statistics cursor, walking `0x0A0A`/`0x0A0B` for the SPI's packet and
byte counts. So the install half transfers and the verification half does not.
The replacement is the standard tool: the adapter's accounting pass publishes
SEC's counters into `x->curlft`, where `ip -s xfrm state` already reads them,
so that becomes the oracle and the test stops needing a private cursor at all.

**And the decision logic is compiled off the hardware.**
`tools/host_tests/ipsec_adapter.c` builds `ft_ipsec_resolve()`,
`ft_ipsec_spec()`, `ft_ipsec_peer_mac()`, `ft_ipsec_paired_inbound()`,
`ft_ipsec_offloaded()`, the `xfrmdev_ops` callbacks and the SA next-hop watch
from the adapter itself, against stubs for xfrm, the FIB and the backend. The
flowtable harness stubs these instead, which was the right call for what it
tests and the wrong one to leave as the only arrangement: the boundary is
worth stubbing, the *decisions* are not, and multicast had already shown the
better shape with its own harness.

Two of the cases exist because a rig run cannot show them cheaply. The
reference discipline in `ft_ipsec_resolve()` — a matching policy takes over
the caller's reference to a borrowed destination, and the harness models that
transfer, so an assertion says the borrowed destination came back exactly as
it was found rather than freed under the flowtable. And the ordering the
next-hop watch rests on: a state deleted while a re-resolution is outstanding
must find no watch for its cookie, which the harness proves by draining the
retirement queue between the two.

New coverage follows the house rule: the failing test comes first and is proved
to fail without the fix. The first one is the step 4 proof, because step 4 is
the first step that makes an observable promise.

## The consumer contract

`hw_offload` is the whole configuration surface. What that costs, checked
against the strongSwan actually in the OpenWrt tree for this target.

**The port must advertise `esp-hw-offload`.** strongSwan does not attempt
offload on a device whose ethtool features do not carry that bit: it resolves
the bit's position once at startup by enumerating feature strings on
`charon.plugins.kernel-netlink.hw_offload_feature_interface` (default `lo`,
which is fine — the string table is global), then tests the bit per interface
in `netlink_detect_offload()` before adding `XFRMA_OFFLOAD_DEV`. So the DPAA
netdev must set `NETIF_F_HW_ESP` in its features, and a port that does not is
invisible to the daemon rather than failing loudly. This is a driver
requirement, not a packaging one, and it belongs in step 3 below.

**OpenWrt's UCI wrapper rejects the value we need.** `swanctl.init` validates
`hw_offload` against `yes|no|auto|""` and calls `fatal` on anything else
(`feeds/packages/net/strongswan/files/swanctl.init:327`), so a UCI-configured
tunnel cannot say `packet` even though the library accepts it. Two ways
through, and the first is free: `auto` **already sets `XFRM_OFFLOAD_PACKET`**
and simply does not fail the SA when the device does not advertise offload
(`kernel_netlink_ipsec.c:1666`), so an unmodified OpenWrt gets packet offload
from `option hw_offload 'auto'` today. When the adapter refuses an SA instead,
`auto` retries it as crypto offload, which the adapter also refuses, and xfrm
installs it in software; a refused policy it retries without offload. It
treats each SA and policy on its own, not the child SA as a whole, and the
adapter makes up for that (below). Adding `crypto|packet` to that
allowlist is a one-line package patch worth carrying anyway, because `auto`
silently degrades to software and an operator asking for hardware IPsec
usually wants to be told when they did not get it.

A swanctl file written by hand bypasses the wrapper entirely and takes
`hw_offload = packet` directly. That is the right form for the rig.

**`auto` keeps a child SA whole.** strongSwan 6.0.3 installs a child SA's
inbound SA, then its outbound SA, then its inbound, forwarding and outbound
policies (`child_create.c`, `child_sa.c`), each with `auto`'s retry, so each
half lands in hardware or in software on its own. Two of the combinations do
not work:

- **A packet-offloaded outbound policy over a software outbound SA.**
  `xfrm_state_find()` pairs a packet-offloaded policy only with
  packet-offloaded states on its own device, so every packet the tunnel sends
  waits on an acquire, with the child SA reported up. strongSwan asks for the
  policy with offload whatever became of the SA, because it keys on the
  configuration.
- **An offloaded inbound SA whose peer's ESP arrives on another device.** It
  is dropped as never reaching SEC (step 9).

A tunnel whose peer lies behind another device -- a LAN client, or a phone on
the home Wi-Fi, tunnelling to the WAN address -- got both: its outbound SA is
refused for the route, and its inbound SA was not. The adapter now refuses
what would build either (A233):

- An **inbound SA** is refused when the route to its peer does not leave by
  its device (`ft_ipsec_peer_on_port()`): the test its outbound half faces,
  asked first, since strongSwan installs the inbound half first. Such a tunnel
  is then refused in both halves, and `auto` installs both in software. A peer
  routed by the port whose outbound half is refused for something else -- a
  marking SEC cannot produce, a neighbour that did not resolve -- keeps its
  inbound half in hardware, where its ESP does arrive.
- An **outbound policy** is refused when its template names by SPI an SA the
  adapter does not hold on the policy's device (`ft_ipsec_policy_served()`), so
  `auto` installs it in software, beside the SA it names. strongSwan names the
  SA's SPI in every outbound policy but per-CPU and labelled ones. A policy
  naming none, such as a trap policy installed before any SA exists, is taken
  as before, and a policy is asked again whenever strongSwan updates it, as it
  does when the child SA comes up or is rekeyed.

Under `packet` such a child SA failed at its outbound half and now fails at
its inbound one. A policy added by hand before the SA it names by SPI is
refused too, and has to follow the SA.
`tools/tests/ipsec_offload_auto_fallback.py` drives strongSwan's sequence
with `ip xfrm`.

**Mark-steered uplinks (A235, a documented contract).** The inbound check asks
the unmarked route to the peer, because that is the only signal there is when
the inbound SA is added: neither of its marks says how the peer is routed
(`mark_in` selects it, `set_mark_in` marks what it decrypts), and the outbound
half, which carries the routing mark, comes after it. So a tunnel whose
outbound SA reaches the peer by the port only through its output mark
(`set_mark_out` and an `ip rule fwmark ...`), while the unmarked route leaves
by another device, has its inbound SA refused, with
`cdx: the route to the peer does not leave by the offload device` in
strongSwan's log. What that costs depends on the mode:

- `packet`: the child SA fails, with that error.
- `auto` without ESN: the inbound half goes to software and the outbound half
  stays offloaded. Both policies pair, and the tunnel works with its inbound
  traffic on the CPU.
- `auto` with ESN: xfrm refuses the crypto-offload retry itself ("Device
  doesn't support offload with ESN") before the adapter sees it, so the child
  SA fails.

A source rule for the local address makes the check succeed:
`ip rule add from <local address> lookup <uplink table>` routes the lookup,
which carries the local address as its source, the way the mark routes the
tunnel. The unmarked route is also what strict reverse-path filtering would ask
of the peer's frames; with loose filtering, usual on multi-WAN, the frames are
accepted on either uplink, so the check is about where the tunnel's peer is,
not a filter the kernel would apply anyway. The trade-off is accepted because
it fails safe: a refusal is never a tunnel that is up and dead, which every
alternative risks. Asking the policy's mark is impossible, since policies
follow both SAs, and a guess such as "refuse only a peer on-link on another
device" brings the dead tunnel back for a peer on a routed LAN subnet or a
bare second port. OpenWrt's UCI wrapper exposes no marks, so only a
hand-written swanctl or Armbian configuration can meet this.

**A NAT-T float or MOBIKE move** makes strongSwan re-add an SA (`update_sa`)
with offload for its new local address and without `auto`'s fallback, so an
offloaded SA whose re-add the adapter refuses is lost rather than moved to
software. That already held for an outbound half whose peer moved behind
another device; the inbound check adds the inbound half of the same move, and
of a move onto an uplink reached only by a mark. A re-add that is admitted
carries on from where SEC left the old SA, not from where the daemon's reading
found it (see "The starting sequence number and the replay window").

## Open questions

The one that carried real design risk — whether the offline port's table can
hold a flowtable-owned entry at all, or whether its descriptor assumes a
CMM-owned connection — is answered. It can: the entry is built by the same
encoder, relocated by the same `cdx_ipsec_fill_sec_info()` branch the legacy
owner uses, and it matches. Nothing in that descriptor knows who owns the
connection. See step 6 above for the measurement.

What is left is smaller and none of it blocks retirement:

- **A rekey names the newest inbound SA.** `xfrm_state_lookup_byaddr()` answers
  with the most recently installed state for a pair, which is the one a fresh
  flow should name; the older one keeps its own classifier entry until it is
  deleted, and that deletion retires whatever depends on it. This is now
  exercised on the rig:
  `flowtable_service_ipsec_rekey.py::test_ipsec_inbound_rekey_collision`
  delivers one tuple through both overlapping inbound SAs and requires only
  the bound one to use hardware;
  `test_ipsec_decrypted_frames_intact_under_overlap` runs line-rate traffic
  across transform combinations while both rekey descriptors are live; and
  `flowtable_ike.py::test_rekey_and_peer_restart` runs real IKEv1 and IKEv2
  rekeys and a peer restart through strongSwan. An endpoint address change
  (MOBIKE or a NAT-T float) under traffic is not yet exercised on the rig.
- **A direction can hold both an inbound and an outbound SA**, and the rule has
  a slot for each, but nothing proves the opcode order for a flow decrypted
  from one tunnel and re-encrypted into another. Admission allows at most one
  per end, so such a flow is carried in software today.
- **`nft_flow_offload_skip()` declines every packet with a `sec_path`**, which
  is why only the encrypted direction can create a tunnelled flow. That is
  upstream behaviour and costs nothing here — one direction is enough to
  describe both — but it does mean a tunnel whose *only* traffic is inbound
  never offloads at all.
