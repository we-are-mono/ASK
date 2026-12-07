# QoS and CEETM without CMM

How CMM programs egress QoS today, why none of it reaches a flowtable-offloaded
flow, and what has to exist before CMM can be retired from the QoS path.

CDX's FCI plane (`cdx_cmdhandler.c`, the `control_qm.c` and `control_tx.c`
command handlers, the DSCP-to-PCP map) has since been removed; references to it
below describe the tree as it was when this was written.

This is a design document, not a delivered contract. The accepted boundary is
still the [supported scope](README.md#supported-scope), which
admits only flows with a **zero conntrack mark**. That exclusion is the subject
of this document: it is the seam where QoS attaches.

Hardware QoS rate tests should target around **2 Gbit/s**, with offered traffic
well above the cap. The rig reaches roughly 9 Gbit/s unshaped, while software
forwarding cannot reach 2 Gbit/s. Delivery near that cap therefore checks both
rate enforcement and hardware forwarding. Keep hardware admission and packet
or drop counters as additional checks; a low-rate result alone proves neither.

## Three planes, not one subsystem

"QoS" in ASK is three independent mechanisms that share a command family and
nothing else. They retire separately and have different difficulty.

| Plane | What it does | Hardware | Driven by |
| --- | --- | --- | --- |
| Scheduler | Builds the CEETM tree: LNI, channels, class queues, shapers, WBFS weights, tail-drop | QMan CEETM | 12 `CMD_QM_*` commands |
| Classification | Decides which class queue a flow's frames enter, and which ingress policer they pass | FMAN action FQID and `pp_no` / `skb` TX path | conntrack mark; DSCP map |
| Policing | Rate-limits ingress flows, the fast-forward path, the punt path and the SEC path | FMAN PCD RFC-2698 policer profiles | 11 `CMD_QM_*` commands |

The scheduler plane is per-port configuration that an offloaded flow inherits
for free once it is enqueued to the right FQ. The policing plane is per-port
*except* for the eight ingress profiles, whose **selection is per-flow**: the
mark's `iqid` reaches `create_preemptive_checks_hm()` and becomes the ucode's
`pp_no` (`cdx/cdx_ehash.c:917`, `:2390`). So the classification plane carries
both egress class and ingress policer, and it is the only one the flowtable
must learn to speak.

## What CMM actually does

Less than the command count suggests.

The product's control plane is `/etc/config/cmmqos`, an OpenWrt UCI file shipped
by `package/mono/cmmqos` with `option enabled '0'`. Its init script renders the
sections into `set qm …` lines and feeds them to `cmm -c`, which relays them
over a SysV message queue to the CMM daemon, which sends FCI commands to
`cdx/control_qm.c`, which calls `qman_ceetm_*` and the FMAN PCD policer API.

CMM holds **no shadow QoS state**. Every programmed value lives in the kernel,
in `gQMCtx[]` (`cdx/control_qm.c:25`) and `qm_chnl_info[]`
(`cdx/cdx_ceetm_app.c:25`), and is read back over `CMD_QM_QUERY`. Deleting CMM
loses no configuration. What it loses is:

- the `ifname → port_id` alias table (`cmm/src/itf.c:35`), which also defines
  which ports constitute the QoS domain for a config flush;
- the `qm-config` apply protocol — a dry-run pass, then a `CMD_QM_RESET` flush
  of every enabled port, then apply. The kernel has no transaction concept;
- grammar-level range and consistency validation performed before any write;
- **which channel an interface gets.** `ceetm_assign_chnl()` refuses a channel
  that is already bound (`cdx/cdx_ceetm_app.c:1327`) but nothing in the kernel
  picks a free one. Channel allocation policy is CMM's alone.

Nor is much of the hardware CMM's doing. `qm_init()` builds the entire CEETM
tree at module load, before any interface exists and before any command
arrives: 8 channels, and per channel 16 CCGs, 16 class queues and 16 LFQs —
128 of each — plus 128 egress FMAN policer profiles allocated at DPA init
(`ceetm_init_cq_plcr`). Those profiles were later removed: a frame reached one
only through a class-queue policer byte in the classifier's fqid, which nothing
ever set. Per-interface, netdev
registration claims the sub-portal and LNI. What the FCI commands actually do
is bind a channel to an LNI, flip the sub-portal into CEETM mode, and push
rates, weights and thresholds into objects that already exist.

`CMD_INIT(qm)` runs **unconditionally**, unlike `CMD_INIT(ipsec)` which is
skipped when `cdx_flowtable_enabled()` (`cdx/cdx_cmdhandler.c:163`, `:167`). In
flowtable mode the board therefore pays for 128 LFQs and 128 policer profiles
that nothing can reach.

And CMM **never decided a queue**. `forward_engine.c` copied `ct->qosconnmark`
verbatim into the FCI conntrack command, and that was the entire contribution of
the daemon to the classification plane. Increment 7 removed the copy along with
the field, so CMM mode now has no classifier at all — the scheduler commands are
untouched and every flow lands on the default class.

## The field everything reduces to

`union ctentry_qosmark` (`cdx/control_ipv4.h:23`) is 32 bits carried per
direction inside the hardware conntrack entry:

| Bits | Field | Consumed by |
| --- | --- | --- |
| 0-3 | `queue` | `ceetm_get_egressfq()` → CEETM class queue 0-15 |
| 5-7 | `vlan_pbits` | *nothing* — declared, never read |
| 8 | `dscp_mark_flag` | `create_update_dscp_hm()` (`cdx/cdx_ehash.c:2122`) |
| 9-14 | `dscp_mark_value` | same |
| 15 | `vlan_pbits_valid` | *nothing* |
| 16-21 | `iqid` | `fill_actions()` ingress policer select (`cdx/cdx_ehash.c:917`); four bits until [increment 12](#12-the-ceilings-raised-to-the-hardwares) |
| 23 | `iqid_valid` | same |
| 24-29 | `chnl_id` | `ceetm_get_egressfq()` → CEETM channel 0-31; four bits, channels 0-7, until increment 12 |
| 31 | `ds_info_valid` | direction split |

Two readers consume it. On the **software** TX path, `dpa_tx()` resolves a
class — from the Tx queue the qdisc chose, else from `pfe_eth_get_queuenum()`,
else from the DSCP map — and `cpe_fp_tx()` turns it into a CEETM FQ. On the
**hardware** path, `insert_entry_in_classif_table()` passes `&entry->qosmark` to
`dpa_get_tx_info_by_itf()` (`cdx/cdx_ehash.c:1100`), which reaches
`cdx_get_txfq()` and bakes the resulting CEETM LFQID into the classifier entry's
action. From then on the FMAN enqueues straight to a CEETM class queue and the
hardware scheduler shapes the flow with no software involvement at all.

This union is the *hardware* mark format and it stays. What fed it used to be
`ct->qosconnmark`, a 64-bit ASK-added field on `struct nf_conn` set by an
`iptables -j QOSCONNMARK` target — low 32 bits the original direction, high 32
the reply, gated by bit 63. Increment 7 removed it; the key is now `ct->mark`,
decoded by `ft_qos_class()` in the flowtable adapter. Grep results conflate the
two names, so read each site: `union ctentry_qosmark` is not the ASK mark.

## Why a flowtable flow has no QoS today

Three reasons, all deliberate, all in the current tree.

1. `ask_flowtable.c:562` refuses admission outright when
   `READ_ONCE(cls->nf_ct->mark)` is nonzero. Marked flows fall back to software.
2. `cdx_ft_hw_add()` (`cdx/cdx_flowtable_hw.c:39`) `kzalloc`s its `CtEntry` and
   never writes `entry.qosmark`. Every admitted flow therefore encodes
   `chnl_id = 0, queue = 0`.
3. `priv->ceetm_en` only becomes true on `CMD_QM_QOSENABLE`
   (`cdx/cdx_ceetm_app.c:1130`), which nothing sends, because `cmmqos` ships
   disabled. With it false, `cdx_get_txfq()` returns `fwd_tx_fqinfo[0]` and
   CEETM is bypassed entirely.

So QoS is dormant end to end. Retiring it today costs no shipped behaviour — it
costs a capability. That is what makes staging possible.

It also hides a trap. Enable QoS and `qosmark == 0` sends **every** unmarked
flow to `fls(chnl_map) - 1` — the channel `ceetm_get_egressfq()` calls "least
prio" — class queue 0, which `GET_CEETM_PRIORITY` maps to CEETM queue 7, the
*lowest* priority strict queue. This is a property of the mark encoding rather
than of the flowtable: the software path reaches the same queue for a
conntracked unmarked flow. Only bare control traffic escapes it, because
`pfe_eth_get_queuenum()` returns `QOS_DEFAULT_QUEUE = 7` when there is no
conntrack at all, which inverts to CEETM queue 0, the highest. Any design must
name an explicit default class rather than let zero mean "wherever zero lands".

## Design

### Classification: the only genuinely new mechanism

Everything else is a control-channel swap. This is the one place where the
flowtable needs a concept it does not have.

Upstream gives us nothing to build on. `nf_flow_table_offload.c` emits exactly
seven action types — mangle, checksum, redirect, VLAN push/pop, PPPoE push,
tunnel encap/decap — and none of them expresses priority or queue. There is no
`FLOW_ACTION_PRIORITY` in a flowtable rule and no queue field on
`struct flow_offload`. The only channel available is the conntrack entry, and
the adapter already holds it: `cls->nf_ct` at `ask_flowtable.c:453`.

**Use the standard `ct->mark`, not `ct->qosconnmark`.**

A direction needs 3 bits of channel and 4 bits of class queue. Two directions
need 14. `ct->mark` is `u32` and already manipulated by nftables (`ct mark set`)
and by every OpenWrt QoS package in existence. The 64-bit ASK field exists only
because the original design wanted room it never used — `vlan_pbits` is dead.

Scope the first increment to **egress class only**. Adding `iqid` costs another
4 bits per direction and `dscp_mark` another 7, which together would claim 22 of
32 bits and leave too little for the firewall and `mwan3` to share. Ingress
policing and DSCP remarking are separate increments with their own bit budget
argument; neither is configured in the shipping product today.

Concretely:

- `struct cdx_ft_rule` gains a `u32 qos` field. It is part of the rule, so the
  class is part of what a direction is installed with, exactly as the IPv6
  widening reached every index at once. An installed direction is not decoded
  again when Linux re-offers its flow (see the contract below and the
  [architecture](architecture.md)), so a later mark change does not move it.
- `ft_parse` replaces the zero-mark refusal with a decode under a configured
  mask, so the mark can be shared with `mwan3` and firewall policy routing the
  way `fwmark` masks are shared everywhere else in OpenWrt. The policy tool
  already reserves a `mark: {value, mask}` selector
  ([policy](policy.md)), so the schema does not move.
- Direction comes from `ft_tuple_matches(out, orig)`, which `ft_translation`
  already computes for the NAT case and which is cheap to compute for all flows.
- `cdx_ft_hw_add` writes `ct->qosmark.chnl_id` and `.queue`. Nothing else in the
  hardware path changes: the existing encoder already resolves them to an LFQID.

**The contract to state explicitly:** the mark is sampled once, at admission.
Once `IPS_OFFLOAD` is set, `nft_flow_offload` stops seeing the flow's packets, so
a later mark change cannot move an offloaded flow. This is correct for the normal
case — marking happens in mangle/PREROUTING on the first packets, before the
flowtable admits anything — but it must be documented, and a controller that
wants mid-flow reclassification has to call `flow_offload_teardown()`. Hooking
`IPCT_MARK` is not a good answer: the conntrack event notifier is a single
per-net slot already held by `ctnetlink`.

The payoff beyond QoS: this retires `patches/kernel/060`, the four files in
`iptables-extensions/`, and `CONFIG_NETFILTER_XT_QOSMARK`/`_QOSCONNMARK`.

The DSCP→FQ map is **not** a viable alternative. Its fast-path table is a single
global (`dscp_fq_map_ff_g`, `cdx/cdx_ehash.c:168`) keyed on one `port_id`, so it
can classify egress on exactly one port at a time. A gateway shapes both
directions.

### Scheduler configuration: swap the transport, keep the hardware layer

Three options, in increasing order of how much they change.

**A — hand the tree to the SDK's `tc ceetm` qdisc.**
NXP's `sdk_dpaa/dpaa_eth_ceetm.c` is a complete classful qdisc (`type
root|prio|wbfs`) that builds the same objects through the same `qman_ceetm_*`
API; no ASK build enabled it (`CONFIG_FSL_DPAA_CEETM`), and ASK's SDK copy no
longer carries it. Enabling it would have given a standard control plane and
`tc -s class show` statistics for free.

It is the wrong trade, for four reasons that compound.

*It cannot coexist with cdx on the same interface.* Both derive an index from
the netdev's TX channel and call `qman_ceetm_sp_claim` and
`qman_ceetm_lni_claim` against the same global lists, so the second claimant
fails. Worse, cdx bypasses `qman_ceetm_channel_claim` entirely — it calls the
raw `qman_alloc_ceetm0_channel()` (`cdx/cdx_ceetm_app.c:770`), hand-rolls the
`qm_ceetm_channel`, issues its own `CEETM_COMMAND_CHANNEL_MAPPING` and does its
own `list_add_tail(&channel->node, &lni->channels)`. Both sides would push
structurally different, separately allocated nodes onto the same list, each
invisible to the other's teardown. And `priv->ceetm_en` is one bool with no
ownership: either side disabling it reverts the interface to the non-CEETM TX
path while the other's queues stay claimed.

*Its TX path is unreachable.* `dpa_tx()` under `CONFIG_CPE_FAST_PATH` returns
`cpe_fp_tx()` before the `ceetm_tx()` branch (`dpaa_eth_sg.c:2026`). Enabled
today, the qdisc would accept `tc qdisc add … ceetm`, claim real hardware,
report statistics, and shape nothing.

*It solves none of the classification problem.* Its classifier is
`tcf_classify()` on an skb, which an offloaded flow never produces.

*It is narrower than what it replaces.* cdx puts all eight WBFQ queues in group
A and never claims group B; the qdisc's own model is 4-8 per group. Neither has
the per-class-queue FMAN policer that ASK calls "cqshaper", and the qdisc has no
DSCP map.

Against that, adopting it means retiring roughly 2,000 lines of hardened code —
A21, A109, A122 and A133 all live in `cdx_ceetm_app.c` — in favour of 55k of
SDK code that is compiled out of every current build.

**B — keep `cdx_ceetm_app.c`, replace FCI with `ndo_setup_tc` HTB offload.**
`TC_SETUP_QDISC_HTB` is the mainline-blessed verb for this shape and is what
mlx5 uses for hardware queue trees. The parameter mapping is clean: `rate` and
`ceil` are shaper rates, `prio` picks a strict-priority class queue and
`quantum` a weighted one. Which level of the tree owns which is settled in
[increment 3](#3-htb-offload-commands), where it was built.
Tail-drop depth has no HTB field and stays a per-port default. The callback has
everything it needs already: `priv->qm_ctx` is stashed at netdev registration
(`cdx/control_qm.c:518`), and every cdx setter — `ceetm_configure_shaper`,
`ceetm_configure_wbfq`, `ceetm_configure_cq`, `ceetm_assign_chnl`,
`ceetm_enable_or_disable_qos` — is already a thin function over a plain
`(channel, classque)` index pair. The FCI handlers do nothing but resolve an
ifname and call them.

Two real constraints.

**HTB offload binds a leaf class to a netdev TX queue, and this driver has no
per-queue plumbing at all.** `TC_HTB_LEAF_ALLOC_QUEUE` returns a `qid` that
`sch_htb` turns straight into `netdev_get_tx_queue(dev, qid)` and grafts a
pfifo onto (`net/sched/sch_htb.c:1909`); there is no bounds check on that path,
so a bad qid is out-of-bounds memory rather than an error. The driver must
therefore own a dense, exclusively-allocated range below
`real_num_tx_queues` and resize it on every leaf add and delete. Today
`sdk_dpaa` has none of the machinery that implies: no `ndo_setup_tc`, no
`NETIF_F_HW_TC`, no `ndo_select_queue` (NXP's one served only PFC, which no
build enabled and the SDK copy no longer carries), no
`netif_set_real_num_tx_queues` call, no per-queue stop/wake, no BQL and no XPS
maps. `real_num_tx_queues` is fixed at probe to `DPAA_ETH_TX_QUEUES`, which is
literally `NR_CPUS` — 64 under OpenWrt, 16 under meta-ask. A leaf budget that
varies with a distribution's kernel config is not a contract, so that has to be
decoupled from `NR_CPUS` regardless of which control plane wins.

**Only eight weighted classes are available**, because cdx claims WBFS group A
only and never group B (`qman_ceetm_cq_claim_A`, `cdx/cdx_ceetm_app.c:548`). A
tree wider than eight weighted leaves per channel needs group B claimed first.

Every hardened path survives; only the transport changes. The control plane
becomes `tc class add dev eth3 parent 1: classid 1:10 htb rate 100mbit ceil
900mbit prio 2`, and the `cmmqos` UCI schema can be kept verbatim with its
renderer retargeted from `cmm -c` to `tc` — no product-surface change at all.

**C — a small userspace tool speaking the existing FCI commands.**
A tool of a few hundred lines writing the same `CMD_QM_*` structures removes CMM
from the QoS path with no kernel change to the hardware layer.

This option was originally written up as needing no kernel change at all, on the
claim that the QM family is not sealed in flowtable mode. **That was wrong**, and
[increment 8](#the-gap-nothing-can-set-the-rates) records how it was found:
`comcerto_fpp_send_command()` refuses every family when
`cdx_flowtable_enabled()`, and `/dev/cdx_ctrl` carries three ioctls, none of them
a QM command. C in flowtable mode needs the seal opened first.

**Recommendation: B, with the mark kept as the single classification key.**

C looks attractive because it needs no kernel change, but that advantage does
not survive contact with how the product is built. ASK is a dependency of its
distributions, not a peer of them: each consumes whatever ASK exposes, and each
has to be adapted to the flowtable regardless. Landing C would buy no earlier
product capability and would cost every consumer two adaptations — one to C's
bespoke tool, one to `tc` — for the same feature. C keeps its value only as a
bench fixture for exercising CEETM before the `ndo_setup_tc` work lands, which
is exactly how the increment-1 proof below uses it.

A is not worth its risk at any point.

### Why HTB offload does not classify

The obvious reading of B is wrong, and it is worth stating so nobody
re-discovers it. HTB offload's own model is "a leaf class *is* a netdev TX
queue": a `tc` filter sets the queue mapping, the packet lands on that queue's
pfifo, and the driver reads `skb_get_queue_mapping()`. Adopting that model
wholesale would classify the *software* path by tc filter while the hardware
path continues to classify by the conntrack mark — two sources of truth for one
flow's class, silently disagreeing whenever an operator updates one and not the
other, and switching over at the moment a flow gets offloaded.

The mark is the only key the two paths can share, because an offloaded flow
produces no skb, reaches no qdisc and touches no TX queue. So the mark stays
the classifier and HTB offload supplies only the *tree*: rates, priorities,
weights, and a stable classid per leaf.

Concretely, `ndo_select_queue` resolves the conntrack mark to the leaf's TX
queue — the same decode `pfe_eth_get_queuenum()` already performs, moved
earlier and expressed as a queue index. `cpe_fp_tx()` then reads
`skb_get_queue_mapping()` and looks up the CEETM FQ through the same
`txq → (channel, class queue)` map that leaf allocation built. The hardware path
resolves the identical pair from the identical mark. One source of truth, two
consumers.

This is also why NXP's own `ceetm` qdisc ignores the TX queue for egress
selection and classifies in `ceetm_tx()` instead. The difference is that a
bespoke qdisc needs `TCA_CEETM_*` attributes that no upstream iproute2 knows,
which fails the portability requirement above. HTB offload's vocabulary ships
everywhere.

### What HTB offload cannot tell you

It has no statistics command. `struct tc_htb_qopt_offload` carries no stats
member and `enum tc_htb_command` has no stats verb; per-class counters come
from the software pfifo sitting on the leaf's TX queue
(`htb_dump_class_stats`, `net/sched/sch_htb.c:1341`). Hardware-offloaded flows
never enqueue there, so `tc -s class show` would read approximately zero for
precisely the traffic being accelerated.

Expose the real counters through `ethtool -S` instead. cdx already reads them
(`qman_ceetm_cq_get_dequeue_statistics` and
`qman_ceetm_ccg_get_reject_statistics`, `cdx/cdx_ceetm_app.c:1732` and `:1741`),
the netdev already implements `get_strings`/`get_sset_count`/
`get_ethtool_stats` (`sdk_dpaa/dpaa_ethtool.c:564`), and `ethtool` is as
portable as `tc`. `tc -s class show` then honestly reports the software share
and `ethtool -S` reports what the hardware actually dequeued and rejected.

### Policing

The eight ingress profiles, the per-port fast-forward rate, the exception rate
and the SEC rate are FMAN PCD RFC-2698 profiles attached to keygen results, not
CEETM objects, and they have no qdisc analogue. The nearest Linux verb —
`tc filter … action police` on a `clsact` ingress qdisc — does not map onto a
profile bound to a PCD classification result.

These follow the same C-then-B path as the scheduler. The per-port fast-forward
rate can eventually become a `TC_SETUP_BLOCK` matchall-police; the exception and
SEC rates police the punt and crypto paths, which have no netdev, so they stay a
private knob under whatever control channel plane 1 ends up using.

Which profile a flow's ingress frames meet is a different question from what
that profile's rate is, and the two have been settled separately.
[Increment 8](#8-ingress-policing) delivered the selection as a third nibble of
the class the mark carries. The rates have no surface in flowtable mode at all,
because the QM command family is sealed there; that is an open decision, with
the options and a recommendation recorded with the increment.

One thing not to copy forward, now fixed: CMM validated ingress `cir`/`pir`
against `1..20971250`, a packets-per-second range, while `cdx_qos.c` programs
those profiles in `e_FM_PCD_PLCR_BYTE_MODE`, where the unit is Kbit/s.

## Implementation plan

Eight increments, each with its own proof. Everything is ASK-side; consumers
are adapted once, after increment 5, rather than tracking intermediate control
planes. Estimates assume rig access and are for the increment's own work, not
for review or for a release sweep.

### 1. Classification — the mark reaches hardware

The only increment that is fully traced today, and the only one that delivers
observable behaviour on its own.

`struct cdx_ft_rule` gains `u32 qos`. Two properties fall out of the existing
code with no extra work: `ft_same_key()` (`cdx/ask_flowtable.c:655`) is an
explicit field list, so `qos` stays out of flow identity and two marks cannot
collide as duplicate keys; and `ft_replace()` compares whole rules with
`memcmp`, so a mark change reinstalls the flow. `ft_parse()` already
`memset`s the struct (`:582`), so the added field is padding-safe.

- `cdx/cdx_flowtable_backend.h` — add the field, document it as the decoded
  `(channel, class queue)` pair rather than the raw mark.
- `cdx/ask_flowtable.c` — narrow the refusal from "any mark" to "any bit
  outside the mask", decode under the mask after `ft_translation()` succeeds,
  and report the class in the proc row.

  No direction split is needed. Each direction is admitted as its own rule, so
  the value is already per-direction; both directions simply read one mark. A
  channel nibble of zero resolves to whichever channel the egress port owns, so
  a single class index means "this priority, on whatever port this direction
  leaves by" — which is what a per-port tree wants. Asymmetric classes would
  need a second field and are not in this increment.
- `cdx/cdx_flowtable_hw.c` — write `ct->qosmark.chnl_id` and `.queue` in
  `cdx_ft_hw_add()`.
- The flowtable controller (then `tools/ask_flowtable.py`, now the C
  `ask-flowtable` in `flowtable/src`) — render the guard from the mask the running
  adapter reports rather than restating a constant, which moves the render
  inside the lock because only a live backend knows the mask. Policy `mark`
  selectors keep their existing "representable for migration" status; making a
  dead selector an error would regress that.

Two decisions belong to this increment. The **mask** is a `0444` module param,
matching `flowtable_observe`'s boot-immutable shape, and zero means classification
is off and every marked flow is refused — the historical contract, byte for
byte. The **default class** is explicit: an unmarked flow resolves to CEETM
queue 7, the lowest strict priority. That is the right answer for best-effort
traffic, but only once it is chosen rather than inherited from `kzalloc`.
Both are validated at load, because a boot-immutable parameter has exactly one
moment to be rejected out loud. (On a port with an HTB tree, the tree decides
where a flow with no class goes — its `default` leaf if it has one; see
[unclassified traffic](#unclassified-traffic) in increment 4.)

*Proved on hardware, 2026-09-17.* Booted `ask.offload=flowtable` with
`ask_flowtable.qos_mark_mask=0xf0` on the KASAN image, and marked every
forwarded flow `ct mark 0x30` from an nftables chain at forward/mangle. Four
flows installed, every one reporting `qos=03` — the class that mask and mark
decode to — and a TCP transfer through them ran 27.4 GB at 9.41 Gb/s. Under
the previous code each of those flows was refused outright for carrying a
nonzero mark, so admission, decode and the write into the hardware entry are
all exercised by that one result. The scoped UDP SNAT offload tests pass with
the same mask and marks live.

What this does *not* show is shaping: `priv->ceetm_en` is false without
`CMD_QM_QOSENABLE`, so the class selects among unshaped forwarding FQs rather
than CEETM class queues. That is increment 3's job.

*Remaining proof.* `tools/tests/test_qos_control.py` already
queries all 128 class queues over `CMD_QM_QUERY_QUEUE` and reads back their
fqids; the same reply carries `deque_pkts` and `frm_count`. The test enables
CEETM over FCI — the bench use of option C — assigns a channel, drives two
differently-marked flows, and asserts the dequeue counters split. Add a
negative case: a mark outside the mask must not change the class.

*Effort: 2–3 days including rig time.*

### 2a. TX queue foundation

Nothing in `sdk_dpaa` supports a per-queue model yet, and the gaps are
structural rather than incidental. Delivered in `sdk_dpaa`, in ASK's SDK copy
(`sdk/linux/`).

- `DPAA_ETH_TX_QUEUES` was literally `NR_CPUS` (`dpaa_eth.h:201`) — 64 queues
  under OpenWrt, 16 under meta-ask. Pinned at sixteen, which is what the more
  constrained of the two already ran, so the test image's Tx path is unchanged
  and the other moves down to a count already in service. Still a power of
  two, because the Tx paths index `conf_fqs[]` with `& (N - 1)`.

  These are only the queues the CPU sends through; an offloaded flow reaches
  none of them, so the count says nothing about offload capacity. It is not
  derived from the core count either: with no XPS maps in this driver,
  `netdev_core_pick_tx()` falls through to `skb_tx_hash()`, so a queue is
  chosen by flow hash rather than by CPU. The count trades qdisc contention
  between concurrent software senders against the frame queues each one costs.
- `DPAA_ETH_CEETM_LEAF_QUEUES` reserves sixteen more, allocated up front by
  `alloc_etherdev_mq()`, because `sch_htb` turns a returned qid straight into
  `netdev_get_tx_queue()` with no bounds check.
- `netif_set_real_num_tx_queues()` narrows the usable set to the direct
  queues, which the driver never called at all. Ordinary traffic therefore
  cannot hash into the reserved range, and a qdisc sees an honest count of
  the queues that already existed.
- `cdx/control_qm.c` asserted the CEETM class-queue count against
  `DPAA_ETH_TX_QUEUES`, which held only because both were sized from
  `NR_CPUS`. It now asserts against the leaf headroom, which is the invariant
  that actually matters.

*Proved on hardware, 2026-09-17.* `eth3` reports sixteen Tx queues, and the
count no longer differs between the two kernel configurations. The test image's
count is unchanged by design, so what the rig exercises is what it ran before;
OpenWrt's reduction from sixty-four is still unverified.

### 2b. `ndo_setup_tc`, and why it is not in 2a

`NETIF_F_HW_TC` and an `ndo_setup_tc` that dispatches to cdx look like part of
the same increment, and they are not, because adding the ndo silently moves
the *flowtable* onto a path cdx does not implement.

`nf_flow_table_offload_setup()` chooses its binding by presence, not by
capability:

```c
if (dev->netdev_ops->ndo_setup_tc)
        err = nf_flow_table_offload_cmd(...);      /* direct */
else
        err = nf_flow_table_indr_offload_cmd(...); /* indirect */
```

The adapter registers with `flow_indr_dev_register(ft_bind, NULL)`, so the
moment the DPAA netdev grows an `ndo_setup_tc` — for HTB, for anything — every
flowtable bind takes the direct branch and `ft_bind` is never called again.
Acceleration would stop, with no error anywhere.

Migrating is not a redirect, but it needs no kernel change to carry the
context, which a first reading of this got wrong. `ft_bind` takes the
`struct nf_flowtable *` as its own argument and needs it for binding identity
and the `use_neigh`/`use_hw_handles` writes. The direct path passes only a
`flow_block_offload` — but `nf_flow_table_block_offload_init()` sets
`bo->block = &flowtable->flow_block`, so the owner is recoverable with
`container_of`. Patch 140 is not involved.

What the two routes genuinely disagree about is smaller and sharper, and
neither half is visible to a compiler:

- **Locking.** The indirect route calls the driver *before* `block_setup`
  takes `flow_block_lock`, so `ft_bind` takes it itself on UNBIND. The direct
  route already holds it across the whole of `ndo_setup_tc`, for both
  commands (`nf_flow_table_offload_cmd`), so taking it there deadlocks on a
  non-recursive rwsem at the first unbind.
- **Callback helpers.** `flow_block_cb_alloc`/`_remove` rather than the
  `flow_indr_` pair.

So `ft_bind`'s body became `ft_block_setup`, shared by both routes and
differing only in those two places, with `ft_bind` and `cdx_ft_setup_tc` as
the entry points. Both registrations are kept: which route Netfilter uses is
the driver's choice, and a kernel without the ndo has only the indirect one.

One consequence worth stating. Because Netfilter selects on the ndo's mere
presence, from the moment this driver offers one, a hardware flowtable bind
with no handler registered is *refused*, where before it was served. The
adapter registers at init and the window is a boot-time one, but a kernel
carrying this patch without the adapter loaded is a configuration that now
declines `flags offload` flowtables on these ports.

The ndo claims hardware for the initial network namespace only
(`cdx_tc_net_served()`): a block bind, HTB create or RED replace for a port,
or a block, in any other is refused with `-EOPNOTSUPP`, so the qdisc or
filter runs in software there. tc authorises a command by `CAP_NET_ADMIN` in
the device's namespace, which a user namespace grants over a port an
administrator moved into it, and what the commands claim -- CEETM channels,
policer profiles, the DSCP classifier -- is the FMan's, shared by every port.
Teardown is served in any namespace: a qdisc made in init_net can be
destroyed after its port has moved, when a filter operation holding a
reference taken without RTNL puts it last.

A filter callback the ndo binds on a clsact block (police on ingress, the
DSCP map on egress) stays on the block's list until tc unbinds it, and no
driver can take it off sooner. So each holds a reference on cdx from its bind
until tc frees it (`cdx_tc_block_setup()`), and `rmmod cdx` is refused while
any is bound; and the ndo is registered by the last step of module init
(`cdx_htb_start()`), since a module whose init fails is freed whatever
references it holds. Only tc's own clsact blocks are bound: an nf_tables
`flags offload` netdev chain reaches the same ndo with a clsact binder type
but no qdisc, carries no police action or DSCP map, and is refused, so it
runs in software and leaves the port free for a clsact.

*Proved on hardware, 2026-09-17.* `ethtool -k eth3` reports `hw-tc-offload:
on`, and with the ndo present a policy still binds — `bindings: 2`, so
Netfilter took the direct route and the adapter served it — and `ask-flowtable
stop` returns 0 with bindings back to zero, so the unbind does not deadlock on
the rwsem its caller already holds. Those were the two failures a build cannot
show, and neither occurred. A KASAN boot reported nothing beyond its own init
banner.

*Effort: 1 week for 2a and 2b together.*

### 3. HTB offload commands

The command set, in `cdx/cdx_htb.c`, over `cdx_ceetm_app.c`'s existing setters.
Nothing new is claimed: `ceetm_init_channels()` builds every channel, class
queue and logical FQ at module load, so a tc class only ever decides which
`(channel, class queue)` pair it means.

**The tree maps onto the hardware's own three levels.**

| HTB | CEETM | parameters |
| --- | --- | --- |
| qdisc root | the port, that is its LNI | `default` names the leaf unclassified traffic takes, in both paths ([increment 4](#unclassified-traffic)) |
| class under the root | a channel bound to that port | `rate` → committed shaper, `ceil` → ceiling |
| class under one of those | a class queue on that channel | `prio` → one of eight strict-priority queues, `quantum` → the weighted group instead |

A class under the root that has no children is both: it holds a channel and
occupies one class queue on it, because `sch_htb` gives every leaf a netdev Tx
queue and expects frames to reach it. `TC_HTB_LEAF_TO_INNER` is where it stops
being a queue and becomes only a channel, handing the child both its Tx queue
and its place on the channel. A third level is refused — there is no fourth
level in CEETM to put it on.

Two mappings are worth stating because they are not the obvious reading.

**`ceil` is a ceiling, and the hardware's two token buckets are additive.** A
class queue eligible for both transmits against the committed rate and then
again against the excess one, so the channel's output approaches their sum;
the excess rate to program is `ceil - rate`, not `ceil`. Measured before the
correction: a class given `rate 200mbit ceil 200mbit` ran at 376 Mbit/s.
The channel shaper is also coupled, so committed tokens a class does not use
top up its excess ones, which is what makes borrowing up to `ceil` behave the
way HTB describes it. The SDK's own CEETM qdisc couples the same shaper.

**`quantum` is a weight, not a byte count.** CEETM's weighted scheduler takes a
weight of 1 to 255; there is no byte-deficit round robin to give a quantum to.
A leaf that names one asks to share bandwidth at its priority level rather than
to pre-empt, which is the weighted group; a leaf that does not gets a
strict-priority queue of its own, and asking for a priority another class holds
is an error rather than a silent demotion. The weighted group as a whole sits
just above class queue 0: below every strict leaf of `prio 0` to `prio 6`, above
a `prio 7` leaf and above the unclassified traffic that takes class queue 0
([increment 4](#unclassified-traffic)). CMM's default placed it below class
queue 0, which was harmless while that queue was excess-only; once it competes
for committed tokens, a backlogged unclassified flow there would pre-empt every
weighted leaf on the channel. A leaf's own `rate` and `ceil` have
no hardware behind them — CEETM shapes channels, not queues — so what a leaf
can change is where it sits among its siblings.

**Registration moved into `cdx.ko`.** A driver takes one `ndo_setup_tc`
handler, and CEETM belongs to cdx, which is loaded in both ownership modes
while the flowtable adapter is loaded in one. So cdx claims the ndo and
dispatches: `TC_SETUP_QDISC_HTB` to this file, `TC_SETUP_FT` on to the adapter
through a registration of its own, `TC_SETUP_ROOT_QDISC` acknowledged because
it is a notification and refusing it makes every successful `tc qdisc add`
report a failed graft. The window increment 2b described is unchanged: a bind
arriving with no adapter registered is still refused.

Some things the contract makes sharp:

- `LEAF_DEL` writes back a different classid to report that the driver moved a
  qid, which is how the range stays dense in its sixteen slots per port.
- `TC_HTB_DESTROY` and `LEAF_DEL_LAST_FORCE` have their return values
  **discarded**, so teardown reports trouble and keeps going rather than
  stopping at the first failure.
- `real_num_tx_queues` deliberately stays at the direct queues. Growing it
  would let ordinary traffic hash onto a leaf's queue, and nothing in the
  software Tx path reads that index yet — with CEETM on, `cpe_fp_tx()` resolves
  its frame queue from the mark. Increment 4 owns that, and grows the count
  when it is true.
- A channel a class gave up stays bound to the port and is handed to the next
  class under the root, rather than detached and rebound: detaching a live
  channel means draining it while frames are still being classified onto it.
  Channels return to the global pool at `TC_HTB_DESTROY`.
- Leaf class queues ask for a tail-drop depth of 128 frames rather than the
  hardware layer's default of eight, which is far too shallow for a queue that
  is deliberately being shaped, and get it while the tree's budget allows —
  increment 6 caps the tree as a whole, counting what each class queue holds
  as well as its depth (A337, A348). Increment 6 also offers WRED in place of
  plain tail drop.

Limits, as built here: eight channels for the whole SoC shared by every port,
eight weighted leaves per channel, all in WBFS group A
(`qman_ceetm_cq_claim_A`), eight strict priorities, sixteen leaves per port,
and two levels. [Increment 12](#12-the-ceilings-raised-to-the-hardwares)
raised the channels to the device tree's thirty-two and the leaves to
sixty-four; the budget table at the end states both columns. `tc qdisc replace` on a port that already has one is refused,
because `sch_htb` creates the new qdisc before destroying the old; delete and
add instead. mlx5 refuses the same sequence.

Two defects in the hardware layer had to be fixed for any of this to work
twice, both filed as A143 and A144 and both reachable from CMM as well:
enabling QoS drove an already-shaped channel's excess rate to zero, starving
every class queue on it, and disabling QoS left the LNI shaper enabled, so a
port could only ever be enabled once. `tools/host_tests/ceetm_qos_enable.py`
cycles the pair and fails on either.

*Proved on hardware, 2026-09-17.* Both ownership modes, on the KASAN image.

Under `ask.offload=cmm`, with no flowtable adapter loaded at all,
`tc qdisc add dev eth3 root handle 1: htb offload` and four classes built a
tree that `CMD_QM_QUERY_QUEUE` and `CMD_QM_QUERY` read back as exactly what was
asked for: the port QoS-enabled, channel 0 shaped at 1000000 Kbps, class queues
7 and 6 — CEETM priorities 0 and 1, which is the inversion
`GET_CEETM_PRIORITY` applies — at depth 128, and class queue 8, the first of the
weighted group, carrying the weight 4 that `quantum 4` asked for. The other 125
stayed at their defaults. Deleting a class in the middle and then the qdisc
returned the port to `mq` with sixteen `pfifo_fast`, and the same queries
reported `qos_enabled=0`, no channel claimed, and every class queue back at
depth 8 and weight 1.

Under `ask.offload=flowtable` with `qos_mark_mask=0xf0`, a policy bound through
the moved registration (`bindings 2`), and every offloaded flow carried the
class its mark named. A qdisc built, torn down and built again on the same port
succeeded both times, which is the A144 case. Shaping followed `tc`:

| tc | measured |
| --- | --- |
| unshaped | 9.41 Gbit/s |
| `rate 200mbit ceil 200mbit` | 188 Mbit/s |
| `rate 600mbit ceil 600mbit` | 565 Mbit/s |
| `rate 200mbit ceil 800mbit` | 753 Mbit/s |

Each is the ceiling less TCP's header share, and the last two came from
`TC_HTB_NODE_MODIFY` on a live tree. With two classes on one 200 Mbit channel
and two marks, `/proc/ask_flowtable/flows` showed six flows at `qos=06` and six at
`qos=07` — the two classes the two marks name — and the strict priority between
them is unambiguous: the `prio 0` flow took 188 Mbit/s and the `prio 1` flow
0.00 bit/s. **That is the first point at which QoS genuinely shapes.** No
KASAN, BUG, WARNING or lockdep output in either boot.

*Effort: 1.5–2 weeks.*

### 4. The software path agrees with hardware

The driver grows a second pair of callbacks, `struct dpa_qdisc_ops`, registered
by the same module that hands out leaf classes and published as one pointer so
a frame never sees one without the other.

- `ndo_select_queue` asks which leaf a frame belongs to and puts it on that
  leaf's Tx queue.
- `cpe_fp_tx()` reads the class back out of the queue index instead of
  resolving the frame's mark a second time.

**The decode is one function, not two that agree.** The plan above said this
reused what `pfe_eth_get_queuenum()` does, and that was wrong in a way worth
recording: that function reads `ct->qosconnmark`, the ASK mark, while the
flowtable classifies on `ct->mark` under `qos_mark_mask`. Two fields, two
encodings. So the adapter registers its own classifier with cdx, and the
software path calls the very decode, `ft_qos_class()`, that gave the flow's
hardware rule its class. Deriving the same answer twice would still be two
things to keep in step. What the adapter registers is `ft_qos_flow_class()`,
which also finds the frame's connection when a scrub on the way to the port
took its conntrack ([unclassified traffic](#unclassified-traffic)); keeping
that lookup in the adapter keeps cdx free of any dependency on conntrack.

That registration is also the switch. With no classifier registered — every
CMM port, because the adapter is not loaded there — queue selection expresses
no opinion and `cpe_fp_tx()` resolves its frame queue exactly as it did before
any of this existed. Enabling a qdisc under CMM therefore builds a tree without
changing how a frame reaches it.

`real_num_tx_queues` now grows as leaf classes come into service, because
`netdev_cap_txqueue()` rewrites anything at or above it to queue zero. What
keeps ordinary traffic off the range is not the count but the driver: a frame
that named no class keeps the stack's own choice — socket affinity and XPS
included — folded back below the leaf base. A leaf queue is reachable only by
naming its class.

The maps the Tx path reads are plain byte arrays rebuilt under RTNL after every
change to the tree, rather than a walk of the class list, because that list is
mutated under RTNL while frames are reading it. A reader racing a rebuild sees
an old byte or a new one, never a freed node.

**The `conf_fq` index is fixed here too**, as the plan intended. `cpe_fp_tx()`
indexed `conf_fqs[]` with `queuenum`, which in the CEETM branch is a class-queue
id and not a Tx queue at all: a DSCP-classified frame, whose `queuenum` is
always zero, confirmed on `conf_fqs[0]` whichever core sent it, and a marked one
confirmed on whichever conf queue its class happened to number. Filed as A145.
It is a pre-existing defect rather than a consequence of this work, but the
correct index — the queue the frame actually left by — is the one this increment
makes meaningful.

*Proved on hardware, 2026-09-17.* One flow, forced through software and then
offloaded, on the KASAN image with a `rate 400mbit` class and a mark naming it.

Software first, with the policy unbound so nothing is accelerated:
`tc -s class show dev eth4` counted **93,465,296 bytes in 61,760 packets on
class 1:10** — the class the mark names. Before this increment that counter read
zero, because the frame went to a direct queue and never reached the leaf's
qdisc. Then the same flow offloaded: throughput went to 376 Mbit/s, every entry
reported `qos=07` — the same class — and the qdisc counter moved by 486 bytes in
7 packets, which is the handshake that still goes through software. Hardware
bypasses the qdisc entirely and lands on the class the software path chose.

The shaper holds at rates only the hardware path can reach, which is what makes
a capped measurement proof of both at once — software forwarding on this rig
tops out near 130 Mbit/s:

| tc | measured |
| --- | --- |
| unshaped | 9.41 Gbit/s |
| `rate 2gbit ceil 2gbit` | 1.88 Gbit/s |
| `rate 5gbit ceil 5gbit` | 4.71 Gbit/s |
| `rate 8gbit ceil 8gbit` | 7.53 Gbit/s |

Each is within about 1.5% of the ceiling less TCP's header share, and the last
two came from `TC_HTB_NODE_MODIFY` on a live tree. `eth4` reported seventeen Tx
queues with one leaf class and sixteen again after teardown. Under
`ask.offload=cmm`, with no adapter loaded, the port still forwarded at
9.38 Gbit/s and stayed at sixteen queues — the path this increment leaves
alone. No KASAN, BUG, WARNING or lockdep output in either boot.

*Effort: 3–4 days.*

#### Unclassified traffic

What the increment above left out is every frame that names no leaf: no class
in its mark, a class no leaf holds, or no conntrack at all. Those kept the
stack's queue choice, and `cpe_fp_tx()` then resolved them from `skb->mark` —
a different field in a different encoding — to class queue 7 of the port's top
channel. That queue is one no leaf configured, and an unconfigured strict class
queue is eligible for excess tokens only. With rate equal to ceil a channel has
no excess rate, and its shaper is coupled, so excess tokens exist only when the
classes leave committed ones unused. **One saturated leaf therefore starved
everything unclassified**: ARP and neighbour discovery, DHCP, PPPoE's LCP echoes
(so the session dropped), the gateway's own traffic and every new handshake.
Unmarked flows were split too — queue 7 in software before admission, queue 0
in hardware after — and `default` was recorded and ignored.

A first fix split the traffic on whether the frame still carried its conntrack
and an ingress index. That split does not survive the path to the port.
`ppp_start_xmit()` calls `skb_scrub_packet()`, which drops both from every
frame, and so do the IP tunnels: on a PPPoE WAN — the shipping configuration —
every frame the CPU forwarded arrived looking like the gateway's own, took
class queue 7 above every class, lost its class and its remark, and shared the
voice leaf's queue in the ISP profile. Tunnels, `NOTRACK` and bridging without
conntrack fell the same way, and a queue 7 that could take committed tokens
starved the whole top channel instead of itself.

So the decision is made from what survives every such boundary, the frame's own
headers, read from `skb->data` through any VLAN tags and a PPPoE session header:

| frame | with `default` | without |
| --- | --- | --- |
| a class no leaf holds, or no class — forwarded or not, tracked or not | the default leaf | the top channel's class queue 0 |
| control, within the port's control budget | the top channel's class queue 7 | the top channel's class queue 7 |
| control, over the budget | the default leaf | the top channel's class queue 0 |

- **The connection is found again, not assumed lost.** The adapter's classifier
  (`ft_qos_flow_class()`, registered with cdx) answers from the conntrack an skb
  carries, and when a scrub took it asks conntrack for it by the packet's own
  tuple: the port sees the packet after NAT, so its tuple is the inverse of the
  other direction's, which is what is looked up. A frame untracked on purpose,
  or one still carrying its ingress index — it crossed no scrub — is not looked
  up. The class that comes back is the decode the hardware rule for the same
  flow was given, from the same mark. Only the default conntrack zone is
  searched, which costs no agreement with the hardware: admission refuses a
  flow in any other zone, so no such flow is ever in hardware for the software
  path to agree with.
- **An IP-in-IP frame takes the class of the connection it carries.** A 6in4 or
  4in6 flow the hardware offloads is an entry for the carried connection,
  classified by its mark; the tunnel's own conntrack describes only the outer
  header and counts only when the carried connection is not known. Other
  encapsulations — GRE, WireGuard — are classified by their own outer flow,
  which an operator can mark like any other.
- **A datagram's fragments take one class.** A later fragment carries no
  transport header, so no tuple to look up; where the conntrack reached the
  port every fragment carries it, but a scrub drops it from all of them. The
  first fragment's answer is kept, a few datagrams per CPU, and the later ones
  follow it — otherwise they would be reordered behind it onto the
  unclassified queue and starve under a saturated class, losing the datagram.
  The last fragment retires the entry, and a first fragment replaces any entry
  with its identity, so a reused IP ID does not inherit a stale class. It holds
  on the stock path, where a PPPoE session has no qdisc and a datagram's
  fragments leave from the CPU that made them; with a qdisc on the ppp device
  another CPU may send the later ones, which then go unclassified, as they did
  before.
- **Control is what the gateway sends itself, and link protocols it bridges.**
  The gateway's own frames are its sockets' — how it is reached and managed,
  its ICMP echoes and errors, the queries it forwards for the network behind
  it — the socketless link frames it originates, ARP, LCP and IGMP among them,
  and whatever netpoll sends with interrupts off. A link protocol is one that
  never leaves its link: every frame that is not IP — ARP, PPPoE discovery, a
  session's own LCP, authentication and NCP frames, LLDP, spanning tree — and
  IGMP, neighbour discovery and MLD, and DHCP. One the bridge carries between
  ports is control too. Nothing a host sends *through* the gateway is: ICMP
  included, and a unicast DHCP renewal routed upstream, whose flow can be
  offloaded and so takes its flow's queue. A scrub erases the ingress index
  that says a frame was routed, so an IP link frame without a socket or one
  counts as the gateway's own only when it is addressed on the link — a
  multicast group, the limited broadcast, an IPv6 link-local address — as the
  kernel's own IGMP and DHCP are; anything a host shapes like a link protocol
  and routes into a PPPoE session is its traffic. A control frame whose
  connection names a leaf takes the leaf.
- **Control never takes the default leaf.** A `default` is commonly the lowest
  class, and a saturated class above it would starve an LCP echo there until
  the session dropped. Software HTB guarantees a default class its rate; CEETM
  has no per-queue guarantee to give it.
- **Control is bounded.** Class queue 7 is the highest priority and takes
  committed tokens, so a budget stands in front of it: a sixteenth of the top
  channel's committed rate, never under 64 kbit/s unless the channel is slower
  than twice that, with a burst of sixteen full-size frames. What exceeds it is
  sent as unclassified traffic, not dropped, and counted in
  `/proc/ask_flowtable/stats` as `qos_control_overruns`. The gateway's own link
  traffic may run a second burst beyond what its sessions and the hosts it
  bridges for have spent, so neither a bulk transfer from the gateway nor a
  host flooding broadcasts can
  push an ARP reply or an LCP echo off the top of the tree; nothing a host sends
  through the gateway touches the budget at all. A leaf can lose at most the
  budget to control traffic.
- **`default` is honoured**, as software HTB honours it and as mlx5 does. The
  software path puts the frame on the default leaf's Tx queue; the hardware
  path, in `cdx_get_txfqid()`, resolves a mark with no class — and one naming a
  class no leaf holds — to the same leaf, which covers flows, multicast members
  and SAs alike.
- **Without one**, a frame whose connection names no class goes where the
  hardware has always put its flow — class queue 0 of the top channel, the
  lowest strict priority — so a flow is on one queue before and after it is
  offloaded, over a PPPoE session or a tunnel as much as over a plain port. A
  leaf at `prio 7` holds that queue and then counts both. **Class queue 7 is
  not reserved**: a `prio 0` leaf on the top channel holds it, control traffic
  shares that leaf's queue and appears in its counters, and it keeps the
  priority it needs.
- **Every queue a frame can be resolved to competes for committed tokens.** The
  tree makes the top channel's class queues 0 and 7 eligible for both token
  buckets, at a leaf's depth, whenever no leaf holds them, and moves them with
  the top channel. That is the highest channel a class under the root *holds*:
  one whose class was deleted, or whose add failed after the claim, stays
  claimed for the next class but runs unshaped, so it never becomes the top
  and takes nothing out from under the cap. A leaf that takes one of the two
  queues and then fails to come into service hands it back eligible. Strict
  priority then decides between them and the leaves exactly as it does between
  leaves: control traffic above everything, unclassified traffic below every
  leaf -- the weighted group included, which is placed directly above class
  queue 0 for that reason -- sharing its queue only with a `prio 7` leaf.
- **None of it is unshaped.** Software HTB sends unclassified traffic with no
  default to its direct queue, which bypasses the tree. Here it stays on the
  top channel, under that channel's cap. That is deliberate: a link shaped to
  what the upstream will carry has to hold everything it sends to that rate,
  or the queue builds at the upstream, where no priority applies.
- **The driver's mark-based resolution is unreachable on a port with a tree.**
  `struct dpa_qdisc_ops.txq_fq` is handed the skb (by `sdk_dpaa`) and answers for
  ordinary Tx queues as well as leaf ones whenever the tree is live; only a
  port without a tree answers `NULL` and falls back to `skb->mark` and the
  legacy DSCP table. That also takes the legacy table's unlocked read off every
  port a DSCP filter can be installed on.

The consequence worth stating: without `default`, an unmarked flow is the
lowest priority on its channel, so a saturated leaf of any higher priority
still starves it — that is strict priority doing what it was asked. What no
longer starves is the traffic that keeps the link and the gateway alive, and
what no longer starves the leaves is anything that merely lost its conntrack on
the way. A tree that should carry unmarked flows alongside a busy class names a
`default`, or marks them.

### 5. Hardware statistics through ethtool

The existing `get_strings`/`get_sset_count`/`get_ethtool_stats` gain dequeued
frames, dequeued bytes and rejected frames per leaf class, read through a third
callback on the `struct dpa_qdisc_ops` increment 4 introduced.

Two things decide the shape.

**The count has to be a constant.** ethtool fetches the names and the values in
separate ioctls, so a count that moved with `tc class add` would leave userspace
lining one up against the other. There is therefore one set of counters per leaf
*slot* — sixteen, always — rather than per class in the tree, and a slot no class
holds reads zero. The driver answers even with no module registered, so the
number does not change when cdx loads either. The name carries the slot, and
leaf *N* is Tx queue `DPAA_ETH_TX_QUEUES + N`, which is what
`TC_HTB_LEAF_QUERY_QUEUE` answers for a classid.

After the sixteen slots come two more sets, named `[default]` and `[control]`:
the queue traffic that names no leaf goes to — the `default` leaf's, or the top
channel's class queue 0 — and the top channel's class queue 7, where control
traffic goes ([increment 4](#unclassified-traffic)). No leaf need hold either,
and without these that traffic was invisible; when a leaf does hold one, the
same queue is reported under its slot too. Every name fits `ETH_GSTRING_LEN`,
the longest with nothing to spare, and all of them are written with
`ethtool_sprintf()`.

**The counters are read without `QMAN_CEETM_FLAG_CLEAR_STATISTICS_COUNTER`**, so
repeated reads report totals rather than deltas. They have one owner in
hardware and `CMD_QM_QUERY_QUEUE` can clear them, which moves the baseline
underneath anyone else reading; a statistics call that cleared them would make
every other reader wrong.

*Proved on hardware, 2026-09-17.* A `rate 3gbit` class on `eth4`, a marked flow
through it, on the KASAN image. `ethtool -S` counted **1,951,317 frames,
2,954,241,583 bytes and 17,727 rejected** on leaf 0 where `tc -s class show`
counted **766 bytes in 11 packets** — the handshake, and nothing else, because
an offloaded flow never enqueues on the leaf's software qdisc.

The two account for the same traffic. iperf3 received 2.63 GBytes of TCP
payload; the frame bytes ethtool reports are 4.6% more, which is 1514/1448 —
the Ethernet, IP and TCP headers that payload does not count. The frames divide
into the bytes at exactly 1514, so every one was full-size. And the rejected
count is the shaper doing its job: 17,727 frames tail-dropped holding the flow
to its 3 Gbit ceiling, which no `tc` counter can see at all.

Read twice with no traffic in between, the values were identical — totals, not
deltas. `eth4` reported 48 CEETM counters before the tree existed, with it live
and after `tc qdisc del`, and leaf 0 read zero once no class held it. No KASAN,
BUG, WARNING or lockdep output.

*Effort: 2–3 days.*

**Consumers can be adapted from here.** Everything after this point improves
the offering rather than enabling it.

### 6. WRED

The CCG carries `wr_en_g/y/r` and `wr_parm_g/y/r` and always has. Nothing ever
wrote them: cdx touched those fields zero times, and the CQ configuration
command CMM can send carries four flags — shaper eligibility, weight, tail-drop
threshold, policer rate — with no WRED among them. So this is not a CMM feature
being ported. It is capability the hardware shipped with that no control plane
ever reached, which also means there is no parity bar to clear: nothing can
regress, because nothing used it.

**The control surface is `tc ... red` on a leaf class**, offloaded through
`TC_SETUP_QDISC_RED`. It is the only vocabulary in tc for what the congestion
group does, it ships everywhere, and sch_red hands the driver the class the
qdisc was grafted under — which is exactly the class queue whose congestion
group it configures. A RED qdisc anywhere else is not offloaded, because an
offloaded flow would never reach it: `tc qdisc show` omits `offloaded` for it
and the kernel log says why. "Anywhere else" includes a RED grafted one level
further down — under a qdisc that sits on a leaf — whose parent carries that
qdisc's major and a minor the tree may also use; the major is checked before
the minor is looked up, so it cannot program a class queue it does not sit on.

ECN is not offloaded either. This hardware drops; it cannot mark. Accepting
`ecn` would answer a request to mark by dropping instead.

**sch_red ignores the answer, so "not offloaded" has to be made true.** It
creates or changes the software qdisc whatever the driver returns. So a
refused or failed `REPLACE` also takes away the curve the class already had —
otherwise `tc qdisc change` to a refused setting would leave the old curve
running under a qdisc showing the new one — and the class queue goes back to
its frame-counted tail drop. The statistics call is what sets tc's `offloaded`
flag, and it answers only for a class whose curve the hardware took; it
reports no hardware counters, because what the class queue dropped for an
offloaded flow never reached the qdisc. Those are in `ethtool -S`, as the
leaf's rejected frames.

The running curve is recorded with the handle of the RED qdisc it came from,
and only that qdisc's change, statistics call or destroy acts on it.
`tc qdisc replace` of one RED qdisc by another creates the new one — whose
`REPLACE` programs the class queue — before it destroys the old one, and the
old one's destroy names the same class; answering it by class would take the
new curve off and leave the new qdisc reporting a curve the hardware no longer
runs. A replacement that is refused leaves the old curve in place until the old
qdisc's destroy, which follows, and the kernel log says which qdisc's curve the
queue keeps. The curve a replacement displaced is remembered until the
displaced qdisc's destroy: a replacement that fails after its `REPLACE`
programmed the queue — sch_red's qevents or estimator refusing — is destroyed
first, with the old qdisc still grafted, and the old curve goes back.

**The curve belongs to the class, not to the queue.** Moving a leaf to another
priority (`tc class change`) moves its curve to the class queue it now holds.
Deleting a leaf takes the curve off its queue, and so does a last child handing
its queue back to its parent: sch_htb deletes the class before it destroys the
RED qdisc on it, so the qdisc's own destroy arrives naming a class that is
gone. The hardware layer backs that up for every path — configuring a class
queue for a class, resetting one, and resetting a port all turn the curve off
— because a curve left behind is drawn for another class's depth, which no
qdisc describes and nothing would ever take away.

**Converting the curve is the whole of the work.** RED says "start dropping at
min, reach probability P at max". The CCG says "reach P at MaxTH, getting there
at Slope", so the minimum is implied rather than stored, and all three fields
are separately encoded mantissa-and-exponent. Two things that look like details
are not:

- the probability has to be taken back *out* of `Pn` before the slope is drawn
  from it, because `Pn` steps in quarters of a 256th and a slope drawn to the
  asked-for top puts the implied minimum somewhere else entirely;
- the slope has to be drawn to the `MaxTH` the field actually holds, not the one
  requested, because `MaxTH` rounds down to an eight-bit mantissa and on a band
  that is narrow beside its own depth that rounding is most of the band.

Both were caught by `tools/host_tests/ceetm_wred.py`, which asserts the
invariant that matters — the curve's *implied minimum* lands back on the
minimum that was asked for — across nine shapes rather than checking that each
field round-trips.

**Every class queue counts frames, a curve's included (A337).** A frame on a
class queue holds a buffer until the port sends it, however short the frame:
one of the pool every DPAA port receives into, or for an IPsec flow one of
SEC's output pool. The curve and its tail drop first moved to bytes, the unit
RED names its thresholds in, and a bound in bytes is no bound on buffers. A
10 Mbit class with `limit 4000000 min 1000000 max 3000000`, offered a flood of
64-byte UDP, held the whole Ethernet pool: the WAN port missed 2.49 million
frames, and twenty pings went unanswered. A group switched
between the two units with frames queued would also go on counting in the new
unit what it had counted in the old, because the hardware does not convert the
count it holds. So no group ever leaves frame mode, and RED's thresholds are
converted instead.

**The conversion divides by a standard frame on the wire**: the port's MTU or
1,500 bytes, whichever is smaller, plus a VLAN-tagged Ethernet header and the
24 bytes of preamble, gap and FCS — 1,542 bytes on a standard port
(`cdx_htb_red_frames()`). `limit` becomes the depth the queue asks for, never
less than a frame, and `min` and `max` the curve's band. Not the largest frame
a jumbo port admits: divided by 9,642 bytes, `min 20000 max 60000`, one of the
curves measured below, would be a band of two frames to six. A queue of small
frames therefore holds fewer bytes than the qdisc's limit names, and one of
jumbo frames more — on a 9,000-byte MTU about six times more, 9,042 bytes on
the wire against the 1,542 each frame is counted as, and six times as long to
drain at the limit. That is the trade-off, made deliberately: the curve keeps
the shape the qdisc asked for in frames, and what matters to the buffer pools
stays bounded, because every frame holds one buffer whatever its size and the
cap below bounds the frames. The band is never narrower than two frames: the
slope is at most 127 per frame against a maximum probability of up to 252
256ths, so a band of one frame is drawn gentler than asked, starting a frame
early (`ceetm_wred_min_band()`), and a band that rounded to nothing would be
refused outright. An MTU change (`NETDEV_CHANGEMTU`) redraws every RED curve on
the port.

**The tree is capped.** A tree's class queues together hold no more than the
port's share of the Ethernet pool — half of what the port seeds it with, 1,280
frames with four CPUs, the share its forwarding queues are held to — and all
live trees together no more than 2,048 of SEC's 3,584 output buffers: a class
queue carries SEC's frames among the rest and cannot tell them apart. The
queues counted are each leaf's and the top channel's queues 0 and 7 that
unclassified and control traffic take while no leaf holds them, sixty-six at
most (eighteen before [increment 12](#12-the-ceilings-raised-to-the-hardwares));
queue 0 keeps a single frame and takes no share while a `default` leaf takes the
unclassified traffic. Each asks for a depth — 128 frames for a plain leaf or
one of those two queues, its limit for a RED leaf — and a tree asks for what
its queues do, a frame for each queue it gave back that is still charged
against it, and a frame more for its next queue's start, never more than the
1,280 (`cdx_htb_asks()`). SEC's share is shared between the live trees max-min
fair by what each asks (`cdx_htb_budget()`): a tree asking no more than an even
share of what is left gets its ask, and the trees asking more split the rest
evenly. What the asks leave over is then shared between the trees the same
way, each up to the 1,280, as room: it moves no queue's depth, since a tree's
queues share its budget with their asks as caps, but it takes the frames a
tree's queues hold above what they now ask for. A lone tree's budget is the
1,280 — for one tree the Ethernet share is the tighter of the two — and one
asking all of that leaves another tree 768 of SEC's 2,048 before either is
shrunk. No tree gets less than an even share, 1,024 between two, nor less than
it asks where that is less, so another port's tree can shrink this one's no
further than that however many leaves it adds. The frame more is what keeps an
empty tree from being shut out where the asks take all of SEC's share and leave
nothing over: asking nothing, it would get nothing, the others would share all
2,048 out by depth, and its first leaf would find no room for its starting
frame, for good. What
the tree's own queues may share is its budget, and the 2,048 across trees, less
what is charged outside them: the queues it gave back while their entries may
still name them, a departing port's queues, frames on queues no tree uses, and,
for the 2,048, every other tree's queues (`cdx_htb_cap_shares()`). Shares of the
whole budget would promise frames those charges hold, which no shrink of the
tree's own gives back. That is shared between the tree's queues max-min fair
too (`cdx_htb_cap()`): a queue asking for no more than an even share gets what
it asks for, and the rest split what is left evenly. With nothing charged
outside, the shares are the whole budget's: a small tree's three queues get
their 128 each; sixteen leaves and the two queues get 71 each, where 128 each
would be 2,304; thirty device leaves and queue 0 get 41 each, alone or beside a
WAN tree asking no more than the 768 (42 with a `default` leaf), and 33 beside
a tree asking as much again (34). While something is charged outside, the
tree's queues share what it leaves and are kept short for it, and the regrow
work looks again until it has gone. Thirty classes added under the root back to
back beside a second tree — each moving the top channel and giving back the
last one's queue 0 — get 40 each until the release has run, then 41. The class
above, alone in its tree beside those two queues, asks for 2,594 frames and
gets the 1,024 they leave of the 1,280. A RED leaf given less than its limit
has its band scaled by what it got against what it asked for, so the curve
keeps its shape below the shallower tail drop: that class's 648 to 1,945
frames become 255 to 767. The shares are drawn again after every change to the
tree, to a RED curve and to the port's MTU, whenever a tree comes or goes on
any port — for a port that goes, once its CEETM context is released — and
whenever another tree's ask moves this one's budget, which moves the other way
or not at all. Every queue that shrinks is programmed before any that grows,
across trees as within one: a change that lowers other trees' budgets shrinks
them before its own tree's queues grow, and one that raises them grows them
only after its own tree has shrunk (`cdx_htb_cap()`). So the depths never add
up past the budgets, and while a queue will not shrink none grows. Until A421
SEC's share was 1,024 and divided evenly between the live trees whatever each
asked: thirty device leaves got 33 frames alone and 16 beside any WAN tree, an
empty one too.

**What is capped is what the queues may hold, not their depths alone (A348).**
Lowering a depth evicts nothing. A queue holding more than its new depth keeps
those frames until the port sends them, which a paused port never does, and
neither does a queue starved behind a strict-priority sibling; a queue a leaf
gives back — deleted, moved to another priority, turned into a channel, or one
of queues 0 and 7 when the top channel moves — keeps its frames too, and so
does every queue of a tree taken down until its drain. Counting depths alone,
a RED leaf filled to about 740 frames and shrunk to one while another grew and
filled, a few times over, would hold more than all of SEC's buffers, and
every SA's jobs would be refused; three such leaves on the rig, the LAN port
paused, held 2,048 of the Ethernet pool's. So once the shrinks are written,
the cap reads what every class queue holds — QMan's own count
(`ceetm_class_queue_backlog()`) — and charges each queue a tree uses the larger
of its depth and that count, since above its depth the count can only fall,
and every other queue what it holds. The queues that grow share, in the order
the tree lists them, what those charges leave of the tree's budget and of the
2,048 across every tree, whichever is less; growing up to what a queue already
holds itself costs nothing. Frames a tree's queues hold above what they now
ask for — a RED limit lowered under a full queue, a full queue given back —
fit in the room its budget has over its ask, so while SEC's share has room to
spare the tree's other queues keep their depths and a class added meanwhile
goes in; held to its ask alone, the tree would count them against what the
others ask, keeping those short and refusing the class until the port sent
them, however idle the pools. Only where the asks take all of SEC's share do
such frames keep the tree short until they leave. A
queue kept short stays at what it got, a RED
leaf's curve drawn for that depth, and the rest follows as the frames leave: a
work item looks again 100 ms after the change, then half as often each time a
queue is still short, down to once a second, holding only the qdisc's mutex and
never RTNL (`cdx_htb_regrow_work()`). A shrink the hardware refuses is tried
again the same way. A port paused for good keeps it polling once a second. The
queues of a port's tree stay charged at their depth after the port goes until
its CEETM context has been released and drained, and a channel whose drain
failed stays charged what it holds. The same three leaves on the rig held 920
buffers.

A queue given back is not left alone: the classifier entries installed while
it was a class's can still send to it until they have been retired or rebuilt
after the change — a flow's retirement starts with the command, a multicast
group's listener entries wait for a worker that needs RTNL. So the hardware
layer parks it at one frame rather than at its module-load default of eight
(`CEETM_PARKED_CQ_DEPTH`), and a tree taken down, or one whose port goes, has
every queue of its channels parked the same way before they are drained
(`ceetm_quiesce_port()`). And the cap charges it that frame, or what it holds
if more, against its tree's budget, which asks for it, and the 2,048 across
trees, from the moment
the tree stops using it — a leaf deleted, moved to another priority or turned
into a channel, queues 0 and 7 when the top channel moves, every queue of a
tree taken down — until the flowtable has shown the port's entries retired or
rebuilt since (`cdx_htb_given_back()`). The release below waits for that as it
does for a teardown, and redraws every tree's shares once it has. Counted only
by what it holds, each such queue left a frame out per change, and changes add
up: that was safe only while the SoC had 128 class queues in all, as many as the
frames of SEC's pool left over for its own jobs. With thirty-two channels there
are 512, and two 32-leaf trees churned and taken down in one retirement window
gave back 130 (A423). Charged, they cost a frame of budget each for the moments
the retirement takes, which the tree's own queues' shares give up meanwhile:
however fast a tree is built or churned, its classes go in, and the bound holds
for any number of changes and trees.
A port that goes moves what it gave back into its departing tree's queues,
charged at their depth until its context is released.

A class queue starts at one frame, never none, before the cap grows it, and
that frame is taken before the cap runs. The cap makes room for it by
shrinking the tree's queues to their new shares, and because those shares are
drawn around what is charged outside the tree's queues, the queues it gave
back, a departing port's and other trees' cost a starting queue nothing: a tree
built or churned however fast takes every class. What no shrink takes back is
frames the tree's own queues hold above their new shares — on a paused port, or
behind a busy sibling. So a command that would configure a class queue for a
class — a leaf added under the root or under a channel, a leaf's first child
taking its place (`TC_HTB_LEAF_TO_INNER`), a leaf moved to another priority or
into the weighted group (`TC_HTB_NODE_MODIFY`) — is refused with `-ENOBUFS`
when every queue, counted at what it may hold once the cap has shrunk it, would
leave no room for that frame in the tree's budget or in the 2,048 across trees,
unless the change adds nothing (a leaf kept on its own queue, a class's rate).
Other trees' depths never leave it none: every tree's budget, drawn with the
frame its ask keeps for its next queue, has room for that frame once the others
have been held to theirs, which every cap sees to before it returns. A RED
curve the hardware refuses in a cap moves its tree's ask, and with it budgets
the cap had drawn already; so the cap goes round again, over every live tree
whose budget moved — those that fell shrunk first, those that rose grown last —
until each tree's shares are drawn from the budget it has. Each time round
takes another curve away for good, so it ends. Left above a budget that had
fallen, a tree would hold frames another's first leaf needed, with nothing
kept short to make the regrow work look again.
tc says `no tail-drop room (N of M frames held); retry shortly`, for whichever
budget binds. Nothing is claimed or programmed first, and the command goes
through once those frames have gone. The bound then holds but for two things,
each one change's own. First, the top channel moving — a class under the root
added above it, or the one holding it deleted — takes queues 0 and 7 with it,
each starting at a frame on the new top channel: at most two frames past the
budget a move, and only while frames the tree's queues hold fill it. Those can
add up, since a deletion that moves the top channel is not admitted: while a
paused port's queues hold their frames, successive moves each take their two,
bounded by the channels the tree can move the top across (A424). Second, a
command admitted against queue counts read before its own shrinks: a busy tree
can refill the queues about to shrink to their old depths in between, leaving
that command's start frame past the budget until they send. That one does not
compound: the next command's admission reads the refilled counts and refuses
until they have gone. Deleting a leaf, its last child or the tree configures no class
queue but queues 0 and 7.

**A tree taken down keeps its channels until its entries are gone (A350).**
Its port's transmit path stops and its queues are drained at once, so egress
resumes on the port's forwarding queues without a stall. But whatever the
hardware still sends to those queues goes on putting frames on them until it
has been retired, or rebuilt against the port as it now is. Every HTB command
marks the port's flowtable entries for that (`cdx_ft_egress_changed()`), and
sch_htb takes each leaf away (`TC_HTB_LEAF_DEL`) before the tree, so a flow's
retirement starts at the first of those, while tc holds the RTNL its
readmission needs, and has normally finished before the channels go. What a
teardown does not retire is rebuilt instead, since nothing would offer it
again: an SA, by its own work, and a multicast group's listener entries, by
workers that wait for the RTNL the command and whatever follows it hold. Those,
and a retirement a burst of churn has not finished, are what outlive the
teardown. The channel stays mapped to the port it left, which no longer serves
it. Given straight back to the pool, it could be claimed meanwhile by a tree on
another port, and those frames — a group's replicas, typically — then left by
that port's link, to a neighbour they were not addressed to.

So the channels stay quarantined for the port (`ceetm_stop_qos()`): no other
port's claim gets one (`ceetm_assign_chnl()` refuses it, quietly, and the
claim takes the next). A claim that finds only such channels left is refused
with `-EBUSY`, and tc and the log say a channel is held until another port's
flowtable entries are retired or rebuilt, rather than `-ENOSPC` and that the
SoC has none left: the command succeeds once the release below has run, which
a drain the flowtable never confirms holds off for as long. The port's
own next tree may take one back at once — frames on it then leave by the port
they were meant for.

The release is a work item (`cdx_htb_release_work()`), armed by any command
that tears a tree down or gives a class queue back, and only after it has
marked the port's entries for re-installation. It holds the
netdev and waits, with no lock of CDX's held and no RTNL, for the flowtable to
say every entry it marked has been retired or rebuilt (`cdx_ft_egress_drain()`,
which rebuilds itself the multicast groups their workers have not got to, and
waits for the rest). Retired or rebuilt is not yet gone: a walk begun before an
unlink may still be inside what it unlinked — a group's old listener chain, an
SA's entry, a flow's key — until a host-command barrier completes, and a
rebuild whose barrier failed leaves that chain parked. So the drain also asks
the backend whether every unlink is proven (`cdx_ft_proven()`): nothing parked
or retired once a barrier it issues itself has completed, and no deletion
latched for want of proof while the ports still run (A357). Then it pops what
the entries left on the queues, frees their buffers and gives the channels back
(`ceetm_end_quarantine()`), and redraws every tree's shares, since those frames
were charged. A drain that
cannot say so yet, `-EAGAIN`, is asked again 100 ms later, then half as often
each time, down to once a second, and logged once;
a channel whose entries cannot be shown gone is never released. A teardown of
the same port while the release waits makes the next one wait for its own
marking. A port that goes forgets its release rather than waiting on the
flowtable — the release's wait needs the control mutex its caller holds — and
releasing the port's context ends the quarantine itself, classification having
stopped by then. Unloading cancels the release, holding nothing, and the
ports' contexts end the quarantines. Leftovers are also popped before any
channel is mapped to a port again and before its queues are freed at unload:
at most as many as the queue counts when asked, so a stream refilling it cannot
hold the claim, and a queue that will not give them up keeps the channel out
of service, as a failed drain does.

The locks, in order: RTNL, then `cdx_htb_mutex` (every tc command); the control
mutex, then `cdx_htb_mutex` (a port's going, and the adapter's status read of
the channels, leaves and classes when it holds the flowtable's transaction);
the DSCP mutex, then `cdx_htb_mutex` (a filter naming a class). The release
takes `cdx_htb_mutex` only around its own bookkeeping and never across its
wait on the flowtable, whose work takes the control mutex; nothing holding
either of those waits for the release. It takes no RTNL: the drain rebuilds multicast groups under the
flowtable's transaction and the learners' own locks, as it does for a tc
command holding RTNL, and waits for no worker that takes RTNL. The regrow work
and the release share only `cdx_htb_mutex`, each
for its own state; a release that frees charged frames arms regrowth through
the cap as any change does.

A refusal the regrow work meets again every second — a shrink, a curve, a
count the hardware will not give — is logged once, and again only after it has
been put right and comes back.

A RED curve the group already holds is not written again.
`tools/host_tests/htb_offload.py` checks both budgets on every write, counting
each queue at the larger of its depth and what the test has filled it with,
and a queue given back by the frame its entries can still add, with no slack
beyond the budget for either; it walks the
sequence above, a deleted leaf, a priority change, a leaf that becomes a
channel, the top channel moving, a second tree arriving, a port going, and a
shrink the hardware refuses, and a torn-down tree's release: another port's
tree given other channels until it has run, the flowtable asked without the
mutex, `-EAGAIN` retried, a claim refused as busy while only a held channel
is left, a teardown or the port's going while it waits, the same port taking
its channel back, and unloading with it due; a wide tree built with the
release never run between commands — thirty classes under the root beside a
second tree, sixty-four leaves on one port — takes every class, its queues
short by exactly what was given back until the release has run; and a queue's
starting frame is refused, with the count, only while a paused port's own
frames or another tree's fill the budget.
`tools/host_tests/qos_lifecycle.py` checks that a port going parks its queues,
that leftovers are popped before a channel is mapped again and before it is
freed, that a quarantined channel is refused to another port and given to its
own, and that the claim says `-EBUSY` only while a held channel is all that is
left — `-ENOSPC` once none is held, or the held one's drain failed. On the rig,
`test_destroyed_tree_frames_stay_on_their_port` takes a loaded LAN tree down
while a WAN tree claims every channel it can, ten times, and finds no frame
addressed to the LAN VM on the WAN link; it passed before the quarantine too,
the flows retired by the time the channels went.
`test_destroyed_tree_multicast_stays_on_its_port` does the same with eight
routed groups replicated in hardware through the LAN tree's unclassified queue,
while another process keeps RTNL busy, and finds no replica on the WAN link.
Each first checks that the WAN capture sees a frame of the shape it looks for,
sent out of the WAN port by the DUT itself.

**Congestion-state notification stays off**, which settles the question this
increment was asked to decide. Nothing consumes a notification: there is no CSCN
handler and `cscn_targ` is never set, so enabling it would deliver events to a
portal with no consumer. The visibility gap it was meant to close is closed
instead by increment 5 — the rejected-frame counter is the observable, and a
counter costs nothing where an interrupt would.

*Proved on hardware, 2026-09-17; re-measured in frames, 2026-10-09.* A
`rate 500mbit` class on the LAN port, four offloaded TCP streams saturating it,
and a sparse probe flow marked into the same class queue and offloaded as well,
which sends its next datagram only once the last is answered, so its round trip
is how deep the queue sits; idle, 0.345 ms. RED's thresholds are bytes, which
the class queue counts as frames of the port's MTU, 1,542 bytes on the wire:
`min 60000 max 150000` is 38 to 97 frames. Goodput was 470 Mbit/s in every row.

| leaf class queue | probe avg | probe max | probe loss | frames rejected |
| --- | --- | --- | --- | --- |
| tail drop only (128 frames) | 2.818 ms | 3.271 ms | 0 of 498 | 2,138 |
| `min 60000 max 150000 probability 0.02` | 2.223 ms | 2.535 ms | 4 of 401 | 5,357 |
| `min 20000 max 60000 probability 0.02` | 0.952 ms | 1.120 ms | 8 of 306 | 6,179 |
| `min 20000 max 60000 probability 0.20` | 0.818 ms | 1.059 ms | 5 of 378 | 4,159 |
| `min 5000 max 20000 probability 0.02` | 0.364 ms | 0.540 ms | 14 of 186 | 15,116 |

The baseline is bufferbloat, and measurably so: 128 frames of 1542 bytes drained
at 500 Mbit is 3.2 ms, and the probe's round trip sat at 2.8 against 0.345
idle. A band of 20,000 to 60,000 bytes takes it to a third of that, a tighter one
further. The probe shares the curve: an early drop takes whichever
frame arrives, so the sparse flow loses its share of them too, where the full
tail lost none of 498 probes. The 2026-09-17 run, with the curve in bytes and a
ping of fifteen through software as the sparse flow, had the reverse -- one of
fifteen lost to the tail, none to the curves -- and fifteen was too few to tell.

Latency falls monotonically as the band tightens and rejections rise with it,
across a twelvefold range of thresholds, which is what says the thresholds land
where they were asked to after their conversion into frames. Raising the
probability shortens the queue *and* drops less, which is the equilibrium moving
down a steeper curve rather than an anomaly. Too tight a band — five thousand
bytes is three frames — drops the sparse flow most of all, and is the far edge
of useful configuration rather than a better setting.

What that does **not** establish is the one number the SDK headers give no units
for. `MaxP = 4 * (Pn + 1)` is a fraction of something they never state; 256ths
is the reading under which the field spans exactly 1/64 to 1 across its six
bits, and every measurement above is consistent with it, but consistency across
one probability decade is not the reference manual. It is recorded as
`CEETM_WRED_MAXP_UNITS` with its reasoning attached, and a test fails if either
goes missing.

No KASAN, BUG, WARNING or lockdep output. Removing the RED qdisc returned the
class to its frame-counted tail drop, and tearing the tree down left sixteen Tx
queues and no bindings.

*Effort: 1 week.*

### 7. Retire the ASK mark

`ct->mark` is the classification key; `ct->qosconnmark` is gone, and with it
`skb->qosmark`, the two xtables modules, and the four `iptables-extensions/`
plugins. Increment 1 established the replacement and increment 4 moved the
software path onto it, so this increment is deletion — but it was not the
deletion the plan described, in two ways worth recording.

**The field was never in patch 060.** `nf_conn.qosconnmark`, `IPCT_QOSCONNMARK`,
`CTA_QOSCONNMARK`/`_PAD` and the ctnetlink dump and set paths were all in
**050**, the conntrack-offload patch, whose other contents ASK still needs;
`skb->qosmark` and its `__copy_skb_header` line were in **010**. So three
patches were regenerated surgically rather than one being dropped. What 060
actually carried besides the xtables modules is
`net/netfilter/comcerto_fp_netfilter.c` — the hooks that stamp a conntrack's
`comcerto_fp_info` for cmm, nothing to do with QoS. 060 keeps only those and is
renamed `060-ask-netfilter-fastpath-hooks.patch`. (With CMM retired nothing read
those stamps any more, and 060 was later dropped entirely, followed by 050's
`comcerto_fp_info` field and the ctnetlink dump of it, and then by the rest of
050: the `IPS_PERMANENT` pinning only CMM asked for.)

Removing `IPCT_QOSCONNMARK` also puts `IPCT_SYNPROXY` back on its mainline
value. It had been inserted mid-enum, shifting everything after it.

**The mark was writable after all**, by two paths the survey missed, and both
are now gone:

- `cmmCtChange()` served `CMMD_ACTION_UPDATE` on the IPv4 and IPv6 conntrack
  commands. It wrote the value into conntrack over ctnetlink and re-registered
  the flow, and that write was its only effect, so the action now falls through
  to `CMMD_ERR_UNKNOWN_ACTION`.
- `ffcontrol`'s `ipv4 update` / `ipv6 update` CLI verbs existed to reach it. The
  verbs, their `cmmCtChangeProcess4/6` senders and their dispatch are removed.

So the honest statement is not that nothing could write the mark — it is that
nothing in any shipped configuration did, which the maintainer confirmed.

**cmm keeps compiling and keeps its FCI layout.** `cmmQosmarkGet/Set` are gone
and `cmd.qosconnmark` is simply not filled; the structures `memset` to zero, so
every conntrack command now carries the zero that every shipped build already
carried. The `qosconnmark` field itself stays in `fpp.h` and `cdx/fe.h`, marked
reserved: it is a public header, and renaming it would break source
compatibility for out-of-tree FCI clients for no gain. cdx's side — the
`get_ctentry_qosmark_from_qosconnmark()` decode, `IP_get_qosconnmark()` and
their eight call sites — is removed, because a decode that can only ever
produce zero is worse than no decode. `union ctentry_qosmark` stays: it is the
*hardware* mark format that `cdx_get_txfq()` and `ceetm_get_egressfq()` use, not
the conntrack one.

`pfe_eth_get_queuenum()` loses its conntrack branch and falls through to
`skb->mark & EMAC_QUEUENUM_MASK`, then to `QOS_DEFAULT_QUEUE` — the standard
fallback that was already written beneath it.

**What this looks like it costs is asymmetric per-direction class**, and the
first version of this paragraph said so plainly: the 64-bit field packed two
classes into one word with bit 63 marking the reply half valid, and `ct->mark`
is 32 bits and carries one. That framing was too generous to what was lost;
[what the original actually did](#what-the-original-ask-did-with-asymmetry)
records why, and the short form is that on this platform the capability was
never reachable in the original either.

It is also less of a gap than it reads, because most of the asymmetry a gateway
wants does not live in the mark at all. The two directions leave by different
ports and so sit on different channels already — a channel nibble of zero means
"whichever channel this port owns" — so what the mark shares between them is
only the queue index within each port's own tree. The
[DSCP map](#9-the-dscp-map) is per port, and the
[ingress policer](#stage-2-proved-on-hardware-2026-09-17) matches one
direction's tuple on one port's ingress; both are already per-direction without
a single mark bit. What is genuinely not expressible is "this particular flow,
identified by its conntrack, takes a different queue index upstream from
downstream", and nothing has asked for that.

**It also ends per-flow classification in CMM mode**, which is the part to be
deliberate about now that cmm stays in the tree. CMM mode keeps its CEETM
scheduler — the `CMD_QM_*` commands are untouched — but has no classifier, so
every flow lands on the default class. That is what every shipped
configuration already did: `cmmqos` ships disabled, `CMD_QM_QOSENABLE` is never
sent, and with `priv->ceetm_en` false `cdx_get_txfq()` returns
`fwd_tx_fqinfo[0]` and bypasses CEETM entirely. Per-flow QoS lives in flowtable
mode, where `tc` builds the tree and `ct mark` selects the class. CMM mode has
since been removed from the image altogether.

The dead `ATTR_QOSCONNMARK` declaration in the libnetfilter-conntrack ASK patch
went first (**A146**); the patch itself went with the rest of CMM's conntrack
plumbing, which nothing in the flowtable stack links.

*Proved on hardware, 2026-09-17.* See the increment 4 re-run below.

*Effort: 3–4 days.*

### 8. Ingress policing

The class the mark carries now has a third nibble, and it selects one of the
eight FMAN RFC-2698 ingress profiles.

**The selection half is delivered. The rate half has no control surface in
flowtable mode, and that is a decision this increment could not make for
itself** — see below.

`cdx_ft_rule.qos` widens from 8 bits to 12: class queue, channel, ingress
policer, one nibble each.

**The policer nibble is the profile number directly, 0–7, and deliberately
unlike the channel nibble beside it.** The symmetry is tempting and it is
wrong. The channel nibble needs a sentinel because "the port's least-priority
channel" is a real, distinct answer from "channel 1". The policer nibble needs
none, because **there is no "no meter" state to express**: the hardware encoder
starts from profile 0 and only an `iqid`-carrying mark moves it, so profile 0
is what every flow that says nothing has always metered against. It is the
default profile — the one CMM spells `set qm ingress queue default`, which is
literally `queue_no = 0`.

A nibble reserved to mean "none" would therefore select profile 0 anyway and
collide with the nibble naming it. `cdx_ft_hw_add()` copies the nibble into
`iqid` and always raises `iqid_valid`; the bit is not a "policer wanted" flag,
since leaving it clear selects profile 0 just the same.

That makes **profile 0 special for whoever ends up configuring rates**: it is
the one that meters everything which does not say otherwise, so it needs a
defined default rather than being one slot of eight.

*Bit budget.* Twelve bits of a 32-bit `ct->mark` are spoken for, leaving twenty
to the operator's own policy routing or VPN marks. `qos_mark_mask` still places
the field anywhere in the word, and a mask narrower than twelve bits is not an
error: the nibbles it does not cover read zero, which every position spells
"unspecified".

*One hazard, and it is the reason to say this out loud.* The software Tx path
indexes `class_txq[256]` with the decoded class. Widening the decode without
masking would have read up to 3839 bytes past that array on any frame whose
mark named a policer. `cdx_htb_select_queue()` masks with
`CDX_FT_QOS_EGRESS_MASK` before indexing — the policer names an ingress meter
and says nothing about which queue a frame leaves by — and a static assertion
ties the table's size to that mask.

**No tc verb, and no invention.** There is no mainline tc verb for a policer
bound to a PCD classification result: `tc filter … action police` on a `clsact`
ingress qdisc polices a filter's own match, not a profile the keygen result
selects. So this stays a mark field.

#### The gap: nothing can set the rates

This is the part the plan did not anticipate, and it is worth recording
precisely because the doc above got it wrong.

The claim in [option C](#scheduler-configuration-swap-the-transport-keep-the-hardware-layer)
that "the QM command family is *not* sealed in flowtable mode" **is false.**
`comcerto_fpp_send_command()` refuses *every* family when
`cdx_flowtable_enabled()` (`cdx/cdx_cmdhandler.c:208`), `FC_QM` included. And
`/dev/cdx_ctrl` is not a route to the QM commands at all — its table carries
three ioctls, `CDX_CTRL_DPA_SET_PARAMS`, `CDX_CTRL_DPA_INIT_CHECK` and a debug
MURAM read (`cdx/cdx_dev.c`). The FCI commands travel over netlink, which is
the sealed path. Those classifier ioctls have since been removed by
[in-kernel PCD construction](../in-kernel-pcd.md); only the debug MURAM read remains.

So in flowtable mode the eight profiles cannot be configured, and the two
halves of a proof cannot meet in one boot:

- **flowtable mode** has the classifier but no way to set a rate;
- **CMM mode** can set a rate — `set qm ingress queue <1-7> cir … pir …` — but
  after increment 7 has no classifier, so no flow can select a profile. (CMM
  mode has since been removed, so only the flowtable half remains.)

Naming an unconfigured profile is harmless rather than a silent drop:
`cdx_get_policer_profile_id()` answers zero unless that profile is enabled, and
the encoder leaves `PREEMPT_POLICE_PKT` clear when it does. The selection is
therefore safe to ship ahead of the surface that configures it.

Three surfaces were weighed and **all three were rejected**, which is worth
recording because two of them look reasonable until a fact kills them.

1. **A module parameter on `ask_flowtable`.** Not a new surface — `qos_mark_mask`
   and the writable `flowtable_fail_stage` are already there. But a private knob
   with a private schema is not a kernel interface, and a consumer still has to
   learn something ASK-shaped.
2. **The policy JSON and `ask-flowtable`.** Same objection: `ask-flowtable` is
   already packaged everywhere, so it costs no packaging, but it is still an
   ASK-private vocabulary.
3. **Unseal the `FC_QM` ingress-policer subcommands.** This one looked strongest
   — one change restores per-port, aggregate and per-flow together, reusing
   handlers, validation and `CMD_QM_QUERY` read-back that already exist and are
   tested. **It does not work.** `fci` is not loaded in flowtable mode at all
   (`rmmod fci` on the DUT answers "not currently loaded"), and the only FCI
   client in the product is cmm, which does not run there either. Unsealing the
   commands would expose a surface nothing can speak; making it speakable means
   loading `fci` and writing and packaging a new FCI client for Armbian,
   OpenWrt and meta-ask. That is a per-consumer porting cost, which is the
   objection that retired option C for the scheduler.

**Decision: offload `FLOW_ACTION_POLICE`.** The scheduler already set the
pattern and it is the one to follow — `tc` for the tree, `ethtool -S` for the
counters, `ct mark` for classification, and no ASK-specific API anywhere. The
ingress meter should arrive the same way:

```sh
tc qdisc add dev eth4 clsact
tc filter add dev eth4 ingress matchall \
    action police rate 500mbit burst 64k conform-exceed drop
tc filter add dev eth4 ingress flower ip_proto udp dst_port 5004 \
    action police rate 20mbit peakrate 25mbit burst 32k conform-exceed drop
```

### Ingress policing through `tc`, in outline

**The mapping is close to one-to-one**, which is what makes this worth doing
rather than tolerating. `flow_action_entry.police` carries `rate_bytes_ps`,
`peakrate_bytes_ps`, `burst`, `burst_pkt`, `rate_pkt_ps`, `mtu` and an
`exceed`/`notexceed` pair of action ids. The hardware profile is
`e_FM_PCD_PLCR_RFC_2698`: CIR, PIR, CBS, PBS, and an action per colour. The
colours do not mean what tc's buckets mean, though. Linux passes a frame only
when it fits both of its buckets -- the rate's, `burst` deep, and the peak
rate's, `mtu` deep -- and treats a frame longer than `mtu` as exceeding
(`tcf_police_act()`), so a peak rate bounds bursts and the long-term rate stays
`rate`. RFC 2698's yellow, above CIR and within PIR, is excess there. So a tc
profile passes green alone and drops yellow and red: `rate_bytes_ps` is the
CIR and `burst` the CBS, the peak bucket is `mtu` deep (PBS) at
`peakrate_bytes_ps`, and with no peak rate it is refilled at 100 Gbit/s, which
leaves it a pure length check. Every dropped colour is reported to tc as a
drop. The port's boot-time rate and the SEC profile keep passing yellow, which
is what they are for. The first offload passed yellow too, and so delivered
the peak rate rather than the committed one (A322). Packet mode survives as
well, since `rate_pkt_ps` maps to packet mode and these profiles support it.
There is no peak bucket there and no length to check, so a packet rate with
an `mtu` stays in software.

What a frame costs follows Linux too. Linux charges a police rate the IP
datagram (`qdisc_pkt_len()` at tc ingress, after `skb_vlan_untag()` has moved
a tag out of the frame) and checks the length with the 14-byte Ethernet
header added back. A per-flow tc profile counts `e_FM_PCD_PLCR_L3_FRM_LEN`
(the port's does not, below), which the rig measured on untagged frames as
exactly that datagram: from the IP header
to the end of the frame without the FCS (`L2_FRM_LEN` adds the Ethernet header,
`FULL_FRM_LEN` the FCS as well); the parser places the IP header after any
tags. So the peak bucket is `mtu` less 14 deep, and a frame of exactly `mtu`
crosses (`test_flower_police_mtu_boundary`), and small datagrams are admitted
at Linux's rate (`test_flower_police_charges_ip_bytes`; charging the whole
frame admitted 16% fewer 64-byte ones, A323). The reference documents the
selections only by name; the rig's sweep is the source. NXP's profiles, the
boot rate and SEC's, keep metering whole frames.

What remains is small and on the lenient side. A second VLAN tag (QinQ) or a
PPPoE session header stays in Linux's count and not in the profile's: 4 or 8
bytes per frame less charged, and frames that much longer pass. With a peak
rate, the one PBS is both the length check and the peak bucket's depth, so
that bucket is 14 bytes shallower than Linux's.

**That holds for the per-flow profiles, not the port's.** L3 needs the parse
to have found an IP header, and a frame a profile measures without one is
flagged with a frame-length error (`FM_FD_ERR_PLCR_FRAME_LEN`), which the
port's receive discard mask drops. A per-flow profile meets only the frames of
a flow the classifier matched on its addresses and ports, so it always has
one. The port's profile, a matchall's, does not: the soft parser sends a PPPoE
session frame to it straight from the PPPoE header ("police the packet
first") and ends the parse there. Counting L3, a matchall on a PPPoE WAN
dropped every frame of the session while tc showed it metered, green and
undropped (A460). The port's profile therefore counts `L2_FRM_LEN`, from the
Ethernet header, which every frame has: 14 bytes a frame more than Linux
charges the rate, 18 with a VLAN tag still in the frame, so a matchall runs
under its rate rather than ever over it -- 0.9% at full-size frames, but 13%
fewer 92-byte datagrams than Linux admits untagged and 16% tagged, A323's
deficit back for the matchall on every WAN. The per-flow profiles keep
charging the IP datagram.
Its length check is a tag deeper than the `mtu`: exact for a tagged frame,
whose tag Linux has moved out before measuring, and 4 bytes lenient for an
untagged one. As deep as the `mtu` alone, an `mtu 1514` on a tagged WAN
turned away every full-size frame Linux passes.

A matchall meters the port's data path, not every frame. The soft parser
hands its profile UDP, ESP and TCP without SYN, FIN or RST over IP, and every
PPPoE session frame but LCP (`cdx_police_reaches()`; IPv4 and PPPoE session
traffic measured, 2000 of 2000 of each metered), but another IP protocol --
ICMP among them -- or a frame with no IP inside -- ARP, PPPoE discovery and
LCP, LLDP -- misses
the Ethernet table, whose miss action is the shared punt profile
(`CDX_EXPT_ETH_RATELIMIT`, `dpa_cfg.c`), and never meets the port's (0 of
2000 metered). NXP's CDX routes it the same way. That traffic is bounded by the
punt policer instead, which devlink exposes as the `punt` trap policer; a
matchall's rate does not cover it, where Linux's software matchall would
(A325).

Only the unit differs. The kernel gives bytes per second; the FMD's byte mode
takes Kbit/s (`GetInfoRateReg()` does `tmp *= 1000`), so the conversion is
`rate_bytes_ps * 8 / 1000` — the same unit confusion that made CMM validate a
packets-per-second range against a byte-mode profile.

**The meters are a finite pool, and finite meters are ordinary.** Profile 0
stays the default for everything unclassified, leaving the rest for distinct
police actions -- seven when this was built, sixty-three since
[increment 12](#12-the-ceilings-raised-to-the-hardwares); the SEC profile is
numbered separately and is not in this pool. One more distinct action than the
pool holds returns `-EOPNOTSUPP`, with the count, and tc leaves the filter in
software unless it was `skip_sw`, which is exactly how a driver with finite
meters is expected to behave.

**`TC_SETUP_BLOCK` is not handled today** — `cdx_setup_tc()` answers HTB, RED,
`TC_SETUP_ROOT_QDISC` and `TC_SETUP_FT`, and everything else falls to
`-EOPNOTSUPP`. That is the entry point this work adds.

**The one hard part is binding a filter to a flow.** `action police` attaches to
a *tc filter*; the FMAN selects a profile per *flowtable entry*, through the
`iqid` in that entry's own action. The two are created by different subsystems,
so something has to decide that a given admitted flow falls under a given
filter. Two stages, and the first needs none of it:

- **Stage 1 — `matchall`.** A port-wide meter needs no correlation at all: every
  flow on the port uses it. This restores the per-port fast-forward rate as a
  kernel verb, and is the whole of what most deployments want. **Delivered.**
- **Stage 2 — `flower`.** Offloading a 5-tuple match means recording the filter
  and consulting it when a flow is admitted, so `cdx_ft_hw_add()` can set
  `iqid` to the profile that filter allocated. The class nibble from
  increment 8 is the mechanism underneath; it stops being an operator-facing
  surface and becomes how the adapter tells the hardware what tc already
  decided. **Delivered.**

Revocation is the same constraint as classification: an offloaded flow never
re-enters the ingress path, so a filter added after admission does not reach
flows already in hardware. The existing stop → change → apply sequence is the
answer, as it is for the mark.

What this retires: the per-port fast-forward rate, the eight profiles and the
aggregate default all become `tc` verbs, and nothing in the QoS plane needs FCI
or CMM. That is the last QoS reason to keep either.

#### Stage 1, proved on hardware 2026-09-17

`cdx_setup_tc()` now answers `TC_SETUP_BLOCK` for a clsact ingress block, and
`cdx_police.c` turns a `matchall` filter's police action into the port's
profile. `CONFIG_NET_CLS_MATCHALL` had to be enabled — the classifier was
simply absent from both defconfigs, so `tc` answered "TC classifier not found"
before any of this was reachable.

The filter is genuinely offloaded, not accepted and ignored. `skip_sw` means
hardware or nothing, and `tc filter show` agrees:

```
filter protocol all pref 49152 matchall chain 0 handle 0x1
  skip_sw
  in_hw
	action order 1: police 0x1 rate 500Mbit burst 65500b mtu 2Kb action drop
```

And it meters. loki sending through the DUT's LAN port, policed on that port's
ingress:

| configured | measured |
| --- | --- |
| no filter | 109 Mbit/s |
| `rate 20mbit` | 17.6 Mbit/s |
| `rate 50mbit` | 41.1 Mbit/s |
| filter removed | 111 Mbit/s |

Goodput lands a little under each cap, which is what a token-bucket policer in
front of TCP should do: it drops rather than queues, the sender backs off, and
the profile meters the full frame while iperf3 reports payload. Removing the
filter returns the port to the rate it booted with rather than leaving the last
policed value in place.

Refusals reach the operator as themselves rather than a bare `EOPNOTSUPP`:

```
Error: cdx: police: rate rounds to zero at this profile's resolution.
Error: cdx: police: exceed action must be drop.
```

No BUG, WARNING or call trace across the run. Statistics were refused at this
stage and are delivered below.

#### Stage 2, proved on hardware 2026-09-17

A `flower` filter allocates one of the seven per-flow profiles, records what it
matched, and `cdx_ft_hw_add()` consults that when a flow is admitted — setting
`iqid` to the profile whose filter claims the flow. A tc filter outranks the
conntrack mark, because it is the more specific statement of the same intent;
with no filter matching, the mark's nibble stands.

The binding is made **at admission**, so a filter has to exist before the flow
does. `conntrack -F` is what forces re-admission in testing, and the stop →
change → apply sequence is what does it in service. This is the same contract
the mark already had, arriving from the other direction.

loki sending through the DUT's LAN port, with the flowtable bound.

**Measure above the software path's ceiling, or the number proves nothing about
where the policing happened.** Software forwarding tops out near 130 Mbit on
this rig, so a 30 Mbit result shows only that *something* enforced the rate —
the kernel could have. A multi-gigabit cap can be reached by an offloaded flow
and nothing else, so one number proves the flow is in hardware *and* that the
hardware meter is holding it:

| `flower src_ip <loki> action police …` | goodput |
| --- | --- |
| no filter | 9414 Mbit/s |
| `rate 5gbit burst 32m` | 4787 Mbit/s |
| `rate 2gbit burst 32m` | 1930 Mbit/s |
| filter removed | 9414 Mbit/s |

Both caps land within 4% of what was asked for, at rates the CPU could not
forward at all.

Selectivity, at a rate where it is easy to read:

| | goodput |
| --- | --- |
| `rate 30mbit burst 1m`, filter naming loki | 29.0 Mbit/s |
| same filter naming a different host | 9409 Mbit/s |

The meter reaches the flow the filter names and only that flow.

**The burst matters more than it looks, and the rig proved it twice.** The first
attempt measured 0.00 Mbit/s — `cdxdrv_modify_ingress_qos_policer_profile()`
was discarding the caller's burst and forcing its 2000-byte default, about one
and a third frames, which drops enough of every TCP window that the connection
collapses rather than settling. That is fixed; the FCI path passes the default
explicitly and is unaffected. Even then a burst has to be big enough for the
flow's burstiness, because a policer drops where a shaper would queue:

| burst, at `rate 30mbit` | goodput |
| --- | --- |
| 32k | 10.9 Mbit/s |
| 128k | 9.70 Mbit/s |
| 1m | 29.0 Mbit/s |
| 4m | 32.1 Mbit/s |

So an operator policing TCP should size the burst against the flow rather than
leave it small, and a rate under about a megabyte of burst will read low. That
is a property of policing, not of this hardware.

**The rule is the single truth, which is why the filter is resolved in the
adapter rather than in the backend.** The first cut looked it up in
`cdx_ft_hw_add()`, which worked but left `/proc/ask_flowtable/flows` reporting
`qos=000` for a flow that was being metered: the row printed the rule's nibble,
the one derived from the mark, while the hardware had been told something else.
`ft_parse()` now resolves it last, once the tuple is finished, so what the
hardware is given and what the row says are the same value:

```
 2 qos=000      # reply direction, arriving on the other port
 2 qos=100      # policed direction: policer nibble 1, profile 1
```

and with the filter naming a different host, all four rows read `qos=000`.

Last, rather than anywhere convenient, because a filter matches on the
finished tuple: the ports, the protocol and the ingress device all have to be
decided first. The harness pins that by refusing a lookup on a half-built rule.

#### Stage 3, the counters

`TC_CLSMATCHALL_STATS` and `FLOW_CLS_STATS` were refused through stages 1 and 2
because claiming them without wiring the counters would report every filter as
passing everything. They are answered now, and the whole of the work is the
arithmetic between what the hardware keeps and what tc expects.

**The profile counts frames per colour and nothing else.** There is no byte
counter anywhere in it: `e_FmPcdPlcrProfileCounters` offers green, yellow and
red packet totals and the two recoloured ones, and that is the complete list.
Green and yellow are enqueued and red is dropped, because the profile programs
`e_FM_PCD_PLCR_DROP_FRAME` on red, so the frames the meter saw are the sum of
the three totals and the ones it discarded are the red ones.

So `tc` is told frames and drops, and **zero bytes**. The two alternatives are
worse: multiplying frames by an assumed size would put an invented number in a
counter an operator sizes a policer from, and refusing statistics outright
loses the drop count — which is the one number no software counter can supply
for a flow that never reaches the CPU, and the reason to have this at all.

**Totals in, deltas out.** `flow_stats_update()` adds what a driver reports to
what the action already holds, and the hardware counters are free-running, so
every filter keeps the values it last read and reports the difference.

A counter that has gone *backwards* is the case worth stating. It was cleared
by another reader — the FCI query commands still clear these on request — and
not wrapped, so what it holds now is the whole of the delta. The other reading
is a 32-bit wrap, and at 10G with full-size frames the counters do wrap, in
about ninety minutes of saturation. Both readings are wrong some of the time
and the asymmetry decides it: treating a clear as a wrap credits a filter with
almost four billion frames it never saw, while treating a wrap as a clear loses
one wrap's counting from a filter nobody had polled in an hour and a half. An
invented four billion is the worse answer.

**A filter's baseline starts where the hardware is, not at zero.** The port's
limiter has been counting since the port came up, and a per-flow profile handed
back by one filter still holds the frames that filter metered — the pool is
seven profiles and they are reused. Without seeding, a new filter's first
report would credit it with everything anyone ever metered through that
profile. So `matchall` reads the port counters and `flower` reads the profile's
as the filter is created.

The records this needs are also what makes an unknown cookie answerable:
`matchall` had no per-filter state at all before, and both commands now return
`-ENOENT` for a filter the driver never recorded rather than handing back the
port's numbers under somebody else's name. The same records absorb tc's replay
of a filter onto a block callback that binds after it — the second arrival
reprograms the hardware and keeps the baseline, because the counters did not
restart.

The counter read itself happens **outside** `cdx_police_lock`.
`FM_PCD_PlcrProfileGetCounter()` takes the FMD's host-command path when one is
in use and sleeps there until answered, and that lock is taken from the flowtable's
admission path. The filter is therefore looked up twice: once to decide which
profile to read, and again afterwards to find the baseline, because it can be
destroyed in between.

`tools/host_tests/police.py` pins the arithmetic — the colour mapping, the
delta, the cleared counter, the seeded baseline, per-filter independence and
the unknown cookie. Two of those assertions were confirmed to fail without the
code that satisfies them.

With this, `CMD_QM_INGRESS_POLICER_QUERY_STATS` has a kernel-verb equivalent
and nothing in the ingress-policing plane needs FCI.

##### Proved on hardware, 2026-09-17

`ask.offload=flowtable` with `qos_mark_mask=0xf0` on the KASAN image, policy
applied (`bindings 2`), loki sending through the DUT's LAN port.

A `matchall action police rate 2gbit burst 32m` reported **`Sent 0 bytes 0 pkt`
the moment it was installed**, although the port's limiter had been metering
since link-up — which is the seeded baseline, and the one number that says the
filter reports its own traffic rather than the port's history. `tc` also showed
`in_hw` and `used_hw_stats immediate`.

Ten seconds of four-stream iperf3 then ran at **1.93 Gbit/s** — under the cap,
and an order of magnitude above the ~130 Mbit this rig forwards in software, so
the flow was in hardware and the hardware meter was holding it. The filter
reported **1,823,099 frames, 155,954 dropped**. iperf3's own sender counted
**156,001 retransmits**: the profile's red counter and the sender's losses agree
to 0.03%, which is what says red is the drops rather than something adjacent.

Read three times in a row with no traffic between, the filter reported
`1823099 pkt (dropped 155954)` **each time**. Under a driver handing back
totals the second read would have doubled it. That is the whole of the delta
contract in one observation.

Two `flower` filters then took profiles 1 and 2 on the same port, one naming
TCP port 5201 at `rate 1gbit`, the other 5202 at `rate 400mbit`; both installed
`in_hw` at `0 pkt`.

| | goodput | frames | dropped |
| --- | --- | --- | --- |
| 5201, `rate 1gbit` | 978 Mbit/s | 957,738 | 112,571 |
| 5202, `rate 400mbit` | 405 Mbit/s | 415,970 | — |

The independence is the point. After the first flow, filter 2 read exactly
zero. After the second, filter 1 read **exactly 957,738** again — unchanged to
the frame — so each filter's baseline is its own and each profile counts only
the flows the filter claims. `tc` reported the whole of it as
`Sent hardware … pkt` with `Sent software 0 bytes 0 pkt`, which is honest: an
offloaded flow never reaches the action in software.

Deleting the filters and the qdisc returned the port to an empty ingress block.
No BUG, WARNING, call trace or KASAN output across the run beyond KASAN's own
init banner.

#### The unit error, fixed

CMM validated ingress `cir`/`pir` against `1..20971250`, a packets-per-second
range, while `cdx_qos.c` programs those profiles in `e_FM_PCD_PLCR_BYTE_MODE`.
The FMD settles the unit beyond argument: in byte mode `GetInfoRateReg()` does
`tmp *= 1000; /* kb --> b */`, so the field is **Kbit/s**. The range is now
`1..10000000`, the fastest port's line rate.

Only that pair was wrong. The fast-forward rate really is packets per second —
`port_ff_lim_mode` is `e_FM_PCD_PLCR_PACKET_MODE` — and so is the SEC rate,
whose ceiling of 14880952 is the 64-byte frame rate of a 10G port and is
correct as it stands.

*Effort: 1 week.*

### 9. The DSCP map

The second classifier, and the last one reachable only by FCI.
`CMD_QM_DSCP_Q_MAP_CFG`, `_RESET`, `_STATUS` and
`CMD_QM_QUERY_IFACE_DSCP_FQID_MAP` fill a per-port table of sixty-four frame
queues, one per codepoint, which both paths consult for a frame that names no
class of its own. It becomes a `tc` filter on the port's egress:

```sh
tc filter add dev eth3 egress protocol ip flower ip_tos 0xb8/0xfc \
    action skbedit priority 1:10
```

**`skbedit priority` is how tc says "send this to that class".** It arrives as
`FLOW_ACTION_PRIORITY` carrying the handle verbatim, and mlxsw and ocelot
already consume it, so nothing here is invented. The handle is resolved against
the tree increment 3 built, which is what keeps one definition of what class
1:10 *is* — the alternative, a private DSCP-to-queue syntax, would be a second
one.

**The whole codepoint has to be matched.** The table has one entry per DSCP and
no way to express "these frames and not those", so a partial `ip_tos` mask, a
port, address or `ip_proto` match beside it — even an empty prefix such as
`src_ip 0.0.0.0/0`, which still asks for an address type — or a `ttl` would each
claim more traffic than the filter described. They are refused rather than narrowed. The ECN bits
share the byte and are not ours to match on.

**One filter per codepoint, and a replacement is still one.** A second filter
naming a DSCP that another already holds — from another preference, another
chain, or another protocol — is refused, because whichever was programmed last
would win with nothing saying so. `tc filter replace` is not a second filter,
although it looks like one here: flower offloads the new filter under a new
cookie and only then destroys the old one. A filter in the same instance (chain
and preference) with the same key, which flower never keeps twice, is therefore
taken as the replacement. It takes the codepoint over at once, and the old
filter's destroy leaves the codepoint with it instead of unmapping it — or, had
it been the port's last filter, turning the whole map off. If flower then fails
and destroys the replacement, or the replacement's class does not exist, the
codepoint goes back to the filter it was replacing.

**The microcode's copy of the table is a singleton.** `dscp_fq_map_ff_g` holds
one port id — "Now supporting only one interface", as the code enabling it says
— so the second port to ask is refused, and the first port's last filter hands
the table back. This is a hardware limit stated rather than worked around, the
same shape as the seven ingress policer profiles.

**The map tracks the tree.** A filter records the class an operator named, not
the `(channel, class queue)` it resolved to, so `tc class del` and a rebuild are
followed: every DSCP filter is resolved again after each HTB command, and a
codepoint whose class has gone selects nothing rather than whatever now holds
those indices.

**Turning the map on or off is an egress change.** Whether a classifier entry
consults the map is decided once, when the entry is built: an entry on a port
whose map is published gets the microcode's DSCP bit and keeps it. So an entry
built before a port's first filter never reads the map, however long it lives,
and one built while the map was on keeps reading it after the last filter is
gone. Both transitions therefore retire every entry on the port, through the
same hook an HTB command uses (`struct cdx_ft_egress_ops`); editing one
codepoint while the map stays on needs nothing, because an entry reads the
table per frame. The hook's registration is kept alive by SRCU rather than by
its callers' RTNL: both callers hold RTNL (tc takes it around the DSCP block's
callback, which is not registered unlocked), but the adapter's unload does not,
and the hook relies on no lock of the caller's. The adapter registers it before
anything can build an entry and unregisters it before cancelling the work it
queues. An SA being installed while the map turns is not on the watch list for
the hook to mark yet, so the install compares a count of egress changes across
its build and marks its own watch for the rebuild if one landed.

Multicast groups carry the bit too, one listener entry per port they replicate
to, and are rebuilt rather than retired: nothing re-offers a group the way a
packet re-offers a flow. The hook marks every installed group of either
learner whose chain has a listener on the port, and its learner's worker
replaces the whole chain against the port as it is now, though the membership
is unchanged. A bridged flow's chain includes the routed copies riding it, so
a route's port is covered by the flow that carries it. A group being built
while the map turns compares the same count of egress changes as an SA
install, and marks itself.

`drain()` cannot wait for either worker: both take RTNL — the bridged one to
ask the bridge, the routed one to derive — and the filter's caller holds it.
So `drain()` rebuilds every group still marked itself, in place, by replacing
its entry with the spec it was built from, recorded whole beside the entry in
the transaction that built it — ingress tags, the sender and the routed copies
included — with nothing to decide. That covers a group a worker has picked and
is deciding, which is the usual case: each worker keeps a group's entry and
recorded spec until it is inside its own transaction, and records what it
built before leaving it. A group being retired — a bridged flow with no
member left, or a routed group whose MFC entry is deleted — leaves the list
and the hardware in one transaction hold, and a routed group that has only
lost its last listener stays listed while its build's own transaction deletes
the entry. So `drain()`, which can only answer for what it finds listed, never
misses an entry still installed. A group `drain()` cannot vouch for — the spec went
with a device, or the replace failed and left the old chain — holds the map
as an unfinished drain does and is handed to its worker, whose own failed
replace withdraws it to software in one pass, leaving nothing reading the
map; the drain waits on no retry the refresh paces. An HTB change goes through
the same hook, so a group's listener entries follow a class that moved too.

With no adapter registered — one on its way out has unregistered the hook
before it retires its SAs and multicast groups — CDX asks the backend instead,
and the answer counts SAs and groups as well as flow directions.

Turning the map off is the sharp one, because the table carries no port id.
An entry with the bit reads whichever port's queues the table holds, so a
table handed to another port while an entry built under the first is still in
the classifier sends that entry's frames out of the wrong port — across the
LAN/WAN boundary, if that is where the map moved. The transition therefore
runs in order: unpublish (new entries stop getting the bit and the software
path stops reading the table), retire the port's entries, wait for the
retirement with the filter lock dropped (`drain()`), and only then release the
table. A port asking for the map meanwhile is told it is busy. A drain that
cannot prove the entries gone — a global invalidation whose recovery has not
finished, an unload in progress, an SA on the port whose rebuild is waiting
for its peer, an SA being deleted whose entries are not out of the hardware
yet, a multicast group it could not rebuild — leaves the table claimed and
says so in the kernel log; the next port to ask tries the drain again first,
and the port that let go can take its own table back without one.

The deleted SA is a case of its own because an outbound SA's egress entry
reads the map like any flow's, and its deletion takes its watch — what the
drain finds SAs by — off the list at once, in `xdo_dev_state_delete()`,
while the hardware delete waits for the retire work. So a deletion is counted
before its watch goes and uncounted inside the transaction that deletes it,
and the drain reads that count after the watches. It does not wait for the
retire work: that work can be waiting on a recovery that needs RTNL, which
the drain's caller holds.

The first filter is ordered the other way round for the same reason: the table
is claimed and programmed before it is published, so a first filter that
cannot be programmed gives back a table nothing ever read.

The software path's copy of the table is now read under RCU and freed after a
grace period. `cpe_fp_tx()` used to read it without any lock while the last
filter's deletion freed it.

#### It was dead on both paths, and both had to be fixed

Programming the table was not enough, and it took a measurement to find out: a
filter reported `in_hw`, EF traffic ran at the channel's full rate, and the leaf
counters showed 144 frames — the software handshake and nothing else.

- **Hardware.** `cdx_get_tx_dscp_fq_map()` set the microcode's enable bit only
  when `qosmark->markval` was zero. But `markval` is the whole 32-bit union, and
  increment 8 has `cdx_ft_hw_add()` raise `iqid_valid` for *every* offloaded
  flow — profile 0 is a real answer, so the bit is not a "policer wanted" flag.
  The word was therefore never zero. The test now reads the egress nibbles
  alone, which is what "this frame names no class" means; an ingress policer
  says nothing about which queue a frame leaves by. That is the same distinction
  `cdx_htb_select_queue()` already drew for the software path.
- **Software.** `dpa_tx()` reaches its DSCP branch only when
  `pfe_eth_get_queuenum()` returns zero, and that function answers
  `QOS_DEFAULT_QUEUE` — seven — for a frame with no `skb->mark`. It has returned
  nonzero for every such frame since increment 7 removed its conntrack arm. The
  branch is left alone and the class is chosen earlier instead, in
  `ndo_select_queue`, where increment 4 already resolves the conntrack mark:
  a frame whose mark names no class asks the DSCP table, and the answer is the
  same class the filter gave the hardware. One filter, two readers, and no
  change to the SDK driver. The codepoint is read from the innermost IP header
  of the frame as the port holds it — behind VLAN tags and a PPPoE session
  header, and inside an IP-in-IP frame the carried packet's. Reading only a
  frame whose own protocol was IP, as it first did, left every frame for a
  PPPoE session or an in-band tag out of the map in software while the
  hardware classified its flow by it.

Both are filed as **A151**.

*Proved on hardware, 2026-09-17.* `ask.offload=flowtable` with
`qos_mark_mask=0xf0` on the KASAN image, an HTB tree on `eth3` with leaves at
`prio 0` and `prio 1`, and a filter sending EF to the first.

| | leaf 0 frames | leaf 0 bytes |
| --- | --- | --- |
| before the fixes, after 1.08 GB of EF | 144 | 186,475 |
| after, 1.10 GB of EF | 819,163 | 1,240,171,105 |
| then 10 s of best-effort | +29 | +16,747 |

The middle row is the whole transfer arriving on the class the codepoint names
— 1.24 GB of frame bytes against 1.10 GBytes of iperf3 payload, the difference
being headers. The last row is the selectivity: a full best-effort transfer
moved that leaf by twenty-nine frames, the ARP and handshake residue, because
an unmarked frame with an unclaimed codepoint falls through to the default class
queue, which is not a leaf.

Refusals reach the operator as themselves:

```
Error: cdx: flower: the whole DSCP has to be matched, and the ECN bits cannot be.
Error: cdx: no such class on this port.
Error: cdx: that class is a channel, not a leaf queue.
Error: cdx: the hardware DSCP map serves one port at a time, and another port holds it.
```

and the last one is not permanent: deleting `eth3`'s filter handed the table
back, and the identical filter on `eth4` was then accepted. Tearing both ports
down left `ethtool -S` reporting its constant forty-eight CEETM counters. No
BUG, WARNING, call trace or KASAN output across the run beyond KASAN's own init
banner.

*Effort: 3–4 days.*

### 10. The exception and SEC rates

The last two `CMD_QM_*` families. `CMD_QM_EXPT_RATE` and
`CMD_QM_QUERY_EXPT_RATE` meter the punt path; `CMD_QM_SEC_POLICER_CONFIG`,
`_QUERY_STATS` and `_RESET` meter the crypto one. Neither has a netdev, so no
`tc` filter can reach either, and the question the plan left open was what they
should become instead.

**The exception rate is global, and that is now established rather than
suspected.** `cdxdrv_create_missaction_policer_profiles()` creates a *shared*
FMAN profile (`sharedProfile = 1`) and `dpa_cfg.c` installs it as the **miss
action** of the Ethernet and PPPoE-relay hash tables —
`FM_PCD_HashTableModifyMissNextEngine` with
`newRelativeProfileId = CDX_EXPT_ETH_RATELIMIT`. A frame that matches no
classifier entry meets that profile on its way to the CPU. The tables are per
FMAN and so is the profile: `cdx_set_expt_rate(fm_index, type, ...)` indexes
`fman_info[]` and an exception *type* (ETH, WIFI, and two that are declared and
unsupported), never a port. So option 2 from the plan — a `tc` filter on the
port whose punted traffic it governs — is not available, because there is no
such port.

**What the soft parser punts meets it too.** It ends the parse early for a TTL
or hop limit of 0 or 1, IPv4 options behind any protocol, an IPv6 hop-by-hop
header, IKE's non-ESP marker on the NAT-T port, a TCP SYN, FIN or RST, a PPPoE
LCP frame and a 6o4 or 4o6 frame under an outer CE, and assigns each `$hpnia`
the BMI's enqueue, which hands the frame to the CPU should a flow's entry
match it. The first four and the tunnel frames end it without confirming the
header they stop at, so no table keyed on that header is searched: a TTL,
options, hop-by-hop or tunnel frame meets only a receive port's Ethernet or
PPPoE lookup, where a bridged pair's entry carries it as the bridge would
(`test_l2_ttl_one_is_bridged`, `test_l2_ip_options_are_bridged`), and IKE no
UDP table, where the ESP-in-UDP SAs are; what those lookups miss meets this
profile. The TTL, IPv4 options and IKE checks also assigned `$nia` the
enqueue, which takes the frame from the parser straight to the CPU, past every
lookup and so past the meter: with the punt rate at 1000 packets a second,
8000 such frames offered over four seconds all arrived, where 8000 SYNs or LCP
frames came through as about 4060 with the rest dropped (A370). They now
assign only `$hpnia`, and on the WAN port each kind is held to the rate and
classified where no IP entry can carry it
(`test_punt_policer_meters_parser_punts`); the tunnel frames are Linux's for
RFC 6040's decapsulation (A372), and options and hop-by-hop headers for what
its stack does with them (A369). A SYN, FIN or RST is classified by its
5-tuple, and one that matches an offloaded tuple leaves through `$hpnia` rather
than the miss.

**And the kernel already has a name for it.** "Rate-limit the packets this
device sends to its CPU" is what `devlink-trap` policers are for:

```sh
devlink trap policer set pci/xxxx policer 1 rate 1000 burst 512
devlink trap policer show
```

`devlink_trap_policers_register()`, `trap_policer_set` and
`trap_policer_counter_get` are the exact shape of `CMD_QM_EXPT_RATE`,
`CMD_QM_QUERY_EXPT_RATE` and the per-colour counters behind them — a rate, a
burst and a drop count for traffic the hardware punts. mlxsw drives the same
hardware idea through it. This is a better answer than the `devlink param` the
plan reached for: a param is an untyped knob, a trap policer is the thing
itself, and `devlink trap group set ... policer N` is how an operator says which
punted traffic it governs.

*What it costs, and the one decision it needs.* This driver has no `devlink`
instance at all, so the work is a registration as much as a mapping: allocate
and register one against the FMAN device, declare the policer, and wire the two
callbacks onto `cdx_set_expt_rate()` and `get_plcr_counter()`. The open
question is **who owns that instance** — cdx, which configures the FMAN's PCD
and is where every other command in this document landed, or `sdk_dpaa`, which
owns the netdevs and would mean a kernel patch. cdx is the answer that needs no
patch and keeps the QoS plane in one module; the plumbing is the same either
way, so the choice moves the registration and nothing else.

The instance lands on the FMAN's own platform device, reached through
`mac_dev->fm_dev` — which the SDK's own `fm_get_handle()` casts to
`t_LnxWrpFmDev *`, so the pointer is that wrapper and nothing else. It is
registered by the DPA configuration once both meters' profiles exist — the
same wrapper is what cdx resolves the FMAN's PCD handle through — and
unregistered first when that configuration is rolled back or torn down, while
the profiles its callbacks program are still there. It belongs to the FMAN
rather than to a port: one profile meters every port's misses, and an instance
per port would be four handles onto one meter.

(It was first registered as the first ethernet interface came up, which is
earlier than either profile exists. See
[below](#what-devlink-reported-was-not-what-the-hardware-ran) for what that
cost.)

**No traps, and no groups.** The kernel binds policers to trap groups and groups
to traps, and a trap is something a driver *reports* — it hands every punted
packet to `devlink_trap_report()` so drop monitor can see it. This driver does
not, and declaring a trap taxonomy it does not report would claim more than the
hardware tells us. A policer on its own is listable and settable, which is the
whole of the verb being ported.

**The rate is packets per second, and so is the profile — but only by
configuration.** `expt_ratelim_mode` can put it in byte mode, and the FCI
command that fed it named its field `pkts_per_sec`, so packet mode is the
intent. A rate arriving in one unit and programmed as the other is the mistake
[the ingress range](#the-unit-error-fixed) already made once, so byte mode is
refused rather than reinterpreted. (The field's own comment in `cdx_ioctl.h`
said the opposite of what its defines spell; that is fixed.)

*Proved on hardware, 2026-09-17.* The image gained `iproute2-devlink`, without
which none of this could be driven from the DUT at all.

```
# devlink dev show
platform/1a00000.fman
# devlink trap policer show
  policer 1 rate 5000000 burst 2048
```

That first reading was the range's ceiling, not the profile: the punt meter ran
195312 packets a second in bursts of 64 all along, and the registration now
says so ([below](#what-devlink-reported-was-not-what-the-hardware-ran)).
Set to `rate 100000 burst 512` it reads back as asked. CMM's validated range
survives as the policer's own `min`/`max`, so devlink refuses what CMM refused,
with its own message rather than a driver error:

```
Error: Policer rate lower than limit.       # rate 10
Error: Policer rate higher than limit.      # rate 9000000
```

And it meters. At `rate 1000 burst 1` — the minimum — a TCP connection through
the DUT could not even be established, because the punt path is how a
software-forwarded flow starts, and `devlink -s trap policer show` counted
**8 dropped**. Read twice with no traffic between, it stayed at 8: a running
total, which is what devlink asks for, and unlike the `tc` statistics there is
no baseline to keep. Restoring the rate restored forwarding.

One behaviour worth knowing: **setting a rate clears the drop count.** Writing
the same `rate 1000 burst 1` again took the counter from 8 to 0, because
programming the profile goes through `FM_PCD_PlcrProfileSet`. An operator who
changes the rate loses the history.

No BUG, WARNING, call trace or KASAN output beyond KASAN's own init banner.

#### The SEC meter, as a second policer

Delivered on the same instance, as `policer 2`, and the reservation the plan
carried — that this one would have to be an untyped knob — turns out not to
hold.

```sh
devlink trap policer set platform/1a00000.fman policer 2 rate 200000 burst 1024
devlink -s trap policer show
```

**It is the same kind of object as the punt meter, so it gets the same verbs.**
Profile 8 reaches a frame exactly as the seven per-flow profiles do —
`create_preemptive_checks_hm()` puts a profile number in the ucode's `pp_no`.
What differs is who chooses: a flow whose egress goes to the SEC block takes
this profile *instead of* the one its own class names, and that substitution is
the hardware's. No filter can ask for it, because "bound for the crypto engine"
is not a property of any flow's tuple.

It was first delivered as two devlink *parameters*, and that was wrong for one
concrete reason: **a parameter cannot report a drop count.** Every other meter
in the system can be asked what it discarded — the port's and the seven
per-flow ones through `tc -s filter show`, the punt one through
`devlink -s trap policer show`. Making this one a policer closes that asymmetry
and leaves a single mechanism for both device-wide meters instead of two.

Its rate really is packets per second — the profile is created in
`e_FM_PCD_PLCR_PACKET_MODE` with the `QM_SECRATE` defaults — so unlike the punt
policer there is no mode to check and no unit to refuse.

*It is idle in flowtable mode today, and that is temporary.* `CMD_INIT(ipsec)`
is skipped when the flowtable owns the hardware and `to_sec_fqid` is set
nowhere else, so nothing selects this profile there yet: IPsec has not been
ported to the flowtable, it is backlog, and QoS went first. The policer is
registered unconditionally so that when IPsec lands the meter works with no
change here — gating it on the ownership mode would only leave a gate somebody
has to remember to remove.

*Proved on hardware, 2026-09-17.* Both policers appear on
`platform/1a00000.fman`, policer 2 then reporting `rate 14880952 burst 2048` —
`QM_SECRATE_MAX_CIR`, the 64-byte frame rate of a 10G port, which was the
range's ceiling rather than what the profile ran (see the next section). Set to
`rate 200000 burst 1024` it read back as asked, and CMM's range is enforced at
both edges: `rate 99999999` and `burst 4096` are both refused. `devlink dev
param show` is now empty, the parameters having been replaced rather than
duplicated. No BUG, WARNING or call trace.

#### What devlink reported was not what the hardware ran

Both policers were registered with the ends of their ranges as their initial
values — `rate 5000000 burst 2048` and `rate 14880952 burst 2048` — and devlink
reports a policer's initial values until a set succeeds. The profiles ran
something else entirely:

| policer | reported at boot | the profile ran |
| --- | --- | --- |
| 1, punt | `rate 5000000 burst 2048` | 195312 packets/s, burst 64 — CDX's startup defaults |
| 2, SEC | `rate 14880952 burst 2048` | committed 740000, peak 1060000 packets/s, bursts 32 and 64 |

So `devlink trap policer show` was wrong on every boot, "restoring" the values
it reported turned both meters effectively off until the next boot, and a set
naming only a rate took the fictional burst of 2048, because devlink keeps the
registered burst for an attribute a set leaves out.

The registration now carries the programmed values. It happens once both
profiles exist, which is what moved it out of the interface bring-up, and each
policer is built from what the hardware layer recorded beside its handle: the
punt profile's limit and burst, and the SEC profile's *peak* pair. The SEC
profile passes green and yellow alike and drops only red, so the peak rate and
burst are the whole of what it enforces, and 1060000 with a burst of 64 is what
policer 2 reports. A profile devlink cannot describe honestly is left out
rather than approximated: a punt profile configured off or metering bytes gives
no policer 1, a SEC profile that is off gives no policer 2, and a programmed
value outside the declared range is reported in the kernel log and not
registered, never clamped.

```
# devlink trap policer show
  policer 1 rate 195312 burst 64
  policer 2 rate 1060000 burst 64
```

The attach no longer enables the SEC profile either. It was created enabled
all along, so that call only ever returned an error nobody read.
`tools/host_tests/devlink_policer.py` compiles the chain from the loader's
defaults through profile creation to the registered descriptors, and
`cdx_startup.py` holds the instance to the profiles' lifetime through
every startup fault point.

**What this closes.** With the punt rate a trap policer and the SEC rate a
parameter, no `CMD_QM_*` family is left without a kernel-verb equivalent, and
nothing in the QoS plane needs FCI or CMM.

**The SEC rate is not a second mechanism.** `INGRESS_SEC_POLICER_QUEUE_NUM` is
`INGRESS_ALL_POLICER_QUEUES - 1` — profile 8 of the same ingress pool the seven
per-flow profiles come from, programmed through the same
`cdx_ingress_policer_modify_config()` that
[increment 8](#8-ingress-policing) already drove from `tc`. What makes it
different is only *who selects it*: the hardware does, when it steers a frame to
the SEC block, and no 5-tuple filter can say "the crypto engine's input" because
that is not a property of any flow's tuple.

So it is a meter on one internal engine's input, and the first reading of that
was that **no kernel verb describes it** — not a trap, not a filter's own
match — leaving a driver-specific `devlink param` as the only generic surface,
a knob rather than a model of the thing. That was recorded as the one place in
this document where goal 2 is met in letter and not in spirit.

**It was the wrong answer, and a parameter is what showed it: a parameter
cannot report a drop count.** Every other meter here can be asked what it
discarded. What this object actually is — a rate, a burst and a drop count — is
precisely a devlink policer, which is why it became [policer 2](#the-sec-meter-as-a-second-policer)
rather than two parameters. Both device-wide meters now answer the same three
verbs. The reservation stands only over the naming: devlink keeps policers in
the `trap` namespace, and this one throttles an internal engine rather than a
punt.

Its ceiling stays as it is: `QM_SECRATE_MAX_CIR = 14880952` is the 64-byte frame
rate of a 10G port, the profile really is programmed in
`e_FM_PCD_PLCR_PACKET_MODE`, and it is not the byte-mode unit confusion that
[the ingress range](#the-unit-error-fixed) was.

*Effort: 3–4 days for the exception rate, a day for the SEC one.*

### 11. DSCP remarking

The last parity gap against the original NXP ASK, and not a `CMD_QM_*` command
at all. `cdx_ehash.c` reads `qosmark->dscp_mark_flag` and `dscp_mark_value` —
bits 8 to 14 of the hardware mark — and writes the codepoint into the
header-manipulation block that already decrements TTL, so the remark rides an
opcode every routed flow carries anyway. **Nothing in the tree has ever written
those bits.** NXP left it to the operator's
`iptables -j QOSCONNMARK --set-mark`, which OpenWrt never packaged.

**It travels in the mark**, so `cdx_ft_rule.qos` widens from twelve bits to
nineteen: class queue, channel, ingress policer, then one flag and six bits of
codepoint. The field goes `u16 → u32` and the operator keeps thirteen bits of
`ct->mark` instead of twenty.

That is worth arguing for rather than assuming, because the obvious alternative
looks cheaper. A `tc` filter carries its own value, and
[increment 8's stage 2](#stage-2-proved-on-hardware-2026-09-17) already binds an
egress-side property to a flow by recording what a `flower` filter matched and
resolving it at admission. A remark filter on the port's egress would cost no
mark bits at all:

```sh
tc filter add dev eth3 egress protocol ip flower ip_proto udp dst_port 5004 \
    action pedit ex munge ip tos set 0xb8
```

**Three things rule it out, and the first is the consumer contract.** `act_pedit`
and `act_csum` are not in OpenWrt's core scheduler package. They ship only in
`kmod-sched`, a fifteen-module bundle — `sch_codel`, `gred`, `multiq`, `sfq`,
`teql`, `fq`, `ets`, `act_simple`, `act_skbmod` and four `em_` matches — which
also drags in `kmod-lib-crc32c` and `kmod-lib-textsearch`. That is a great deal
of kernel to ship for one action. `ct mark set` is nftables and is already in
every image.

Second, **the operator is already setting `ct mark`.** The class queue and the
policer nibble are read from it, so remarking rides a rule that has to exist
anyway: one value, set in one place. Taking the codepoint from a `tc` filter
instead would put a flow's class in the mark and its remark in a filter — two
sources of truth for one flow's QoS, which is the argument
[against classifying by HTB leaf](#why-htb-offload-does-not-classify) arriving
from a different direction.

Third, it cannot be keyed on the codepoint the way the
[DSCP class map](#9-the-dscp-map) is. The hardware's remark is a property of a
flow *entry*, and a flow has no DSCP — only its packets do — so the selector has
to be something the entry knows. The mark is exactly that.

*The bit budget.* Nineteen of thirty-two are spoken for, leaving thirteen: 8192
values for policy routing and VPN marks. `qos_mark_mask` still places the field
anywhere in the word, and the
[consumer contract](#the-consumer-contract) already asks for it to be biased
towards the top, because strongSwan's `connmark` plugin allocates small ascending
integers from the bottom.

*One hazard, the same one the policer nibble had.* The software Tx path indexes
`class_txq[]` with the decoded class, and that table is sized for the egress
class alone. The remark is no more an egress destination than the ingress
policer is, so `cdx_htb_select_queue()` keeps masking with
`CDX_FT_QOS_EGRESS_MASK` before it indexes, and the static assertion that ties
the table's size to that mask keeps saying so.

*Proved on hardware, 2026-09-17.* Booted `ask.offload=flowtable` with
`qos_mark_mask=0x7ffff` — the full nineteen bits, accepted at load, which is the
init validation tracking the widened encoding — and
`qos_default_class=0x5d000`: remark flag set, codepoint 46, which is EF.

Every installed rule reported `qos=5d000` in `/proc/ask_flowtable/flows`, whose field
widened from three hex digits to five along with the class. Then the wire, with
loki sending plain iperf3 and setting no DSCP of its own:

| | bulk packets on the WAN side |
| --- | --- |
| policy applied, flows in hardware | **40 of 40 at `tos 0xb8`** |
| `ask-flowtable stop`, same traffic in software | **40 of 40 at `tos 0x0`** |

Same sender, same invocation, same configured class: the only variable is
whether the flow is in hardware, which is what says the remark is the hardware's
and not something the sender or the stack did. The first capture of a fresh
connection shows the same thing from the inside — its handshake leaves at
`tos 0x0` and its data at `0xb8`, because admission happens in between.

No BUG, WARNING, call trace or KASAN output beyond the init banner.

*Only the codepoint, proved on hardware 2026-10-11.* The rewrite changes six
bits of a byte the ECN field shares, and in IPv6 a word the flow label shares,
so a sender that set neither would pass a rewrite that cleared both. The rig's
remark cases send each flow's datagrams through all four ECN encodings, and
from IPv6 under a flow label the sender leased; every datagram arrives at EF
with its own encoding and label, one hop fewer and with both checksums
verifying, from the hardware and the software path alike
(`flowtable_qos.py::test_dscp_remark_agrees_in_software` and its `_ipv6`
twin). Inside a 6o4 or 4o6 tunnel the remark is of the carried header, and
`flowtable_tunnel.py::test_remark_rewrites_the_carried_header` holds it to the
same: after the hardware's strip, and before its insert, where an
ECN-capable TCP connection's data segments keep ECT(0) and its bare
acknowledgements none.

#### The software path remarks too

That last observation was a defect, not a property. A flow changing codepoint
at the moment it is offloaded is exactly the switch
[the rule against classifying by HTB leaf](#why-htb-offload-does-not-classify)
exists to prevent, and a flow that is never offloaded was never remarked at
all. The software path now rewrites the frames it forwards, in the queue
selection that already decodes the same class from the same mark:

- **Routed frames only**, as in hardware, whose remark rides the opcode that
  decrements TTL: a frame with no socket that routing took, which it takes only
  when addressed to this host and leaves `PACKET_HOST`. The gateway's own
  frames keep whatever their sockets set, and a frame the bridge forwards —
  `PACKET_OTHERHOST`, or a broadcast or multicast — is left as the hardware
  leaves a bridged flow.
- **The DSCP, not the ECN bits.** `ipv4_change_dsfield()` or
  `ipv6_change_dsfield()` with the ECN mask kept, the IPv4 checksum updated in
  the same step. Neither family's pseudo-header includes the field, so a
  transport checksum left for the hardware is unaffected.
- **In the header the class was found for**, behind any VLAN tags and a PPPoE
  session header: the packet's own, or the one an IP-in-IP frame carries when
  the class is that connection's — the flow the hardware entry is for. A frame
  for a PPPoE session reaches the port with its conntrack scrubbed, and its
  class, remark included, comes from the connection found again by its tuple
  ([unclassified traffic](#unclassified-traffic)). The tunnel's own outer header
  is left as the tunnel wrote it, before the remark: a tunnel that copies the
  inner codepoint outward shows the upstream the old one. The hardware does
  the opposite, measured on a 4in6 `tclass inherit` tunnel (a 6in4 one cannot
  inherit in hardware): it remarks before it inserts, so an offloaded flow's
  outer header carries the remarked codepoint, and the two paths disagree
  there (A374).
- **On a port with no tree**, a class does nothing but remark, so the port asks
  the adapter about a frame only when some class it can decode carries a remark
  — the image's 0xf0 mask cannot, and its default class does not.
- **A frame that cannot be rewritten is sent as it is**, never dropped for a
  marking, and counted in `/proc/ask_flowtable/stats` as `qos_remark_failures`. A
  frame already at the codepoint costs no copy of a shared head.
- **Before the DSCP map is consulted**, so the map reads the codepoint the
  frame leaves with. In hardware the rewrite is an opcode of the entry's
  header manipulation and the map is read by the enqueue that ends it, which
  is the order this follows; `flowtable_qos.py::test_dscp_remark_agrees_in_software`
  checks it on the rig, and the order in `cdx_htb_select_queue()` is the one
  line to change if the hardware turns out to read the field first.

**Frames the software *flowtable* forwards carry their conntrack too.** The
kernel's flowtable fast path used to send a frame on without one, so a flow the
adapter declined — or one never offered to it, or one waiting for admission —
had no class to read once the flowtable took it over: every frame went to class
queue 7 of the top channel, above every class in the tree, and nothing was
remarked. Patch 147
attaches the flow's conntrack in `nf_flow_offload_forward()` and its IPv6 twin
the way act_ct does for its own flowtable: once the frame is committed to the
fast path, with a reference of its own, `IP_CT_ESTABLISHED` or
`IP_CT_ESTABLISHED_REPLY` by direction, and any conntrack the frame arrived
with dropped first. Nothing is accounted twice — the flowtable already updates
the conntrack's counters, and no hook between it and the wire does — and the
cost is the one reference per frame the stack's own lookup takes. That covers
a flow leaving by a plain port. One leaving by a PPPoE session or a tunnel —
with admission refusing a non-TCP IPv4 flow whose path MTU is below its ingress
port's, every UDP upload over a PPPoE WAN is one — loses the conntrack again at
`ppp_start_xmit()` or the tunnel's own scrub, and the port finds its connection
by the packet's tuple instead; `flowtable_pppoe.py::test_qos_upload_keeps_its_class`
checks that on the rig.
`flowtable.py::test_software_path_carries_the_conntrack` compiles the kernel's
forward step on the host, and
`flowtable_qos.py::test_declined_flow_keeps_its_class_in_software` checks the leaf
counters on the rig.

*Effort: 3–4 days.*

### 12. The ceilings, raised to the hardware's

A limit per device -- a channel each for the download, an ingress profile each
for the upload, with the mark picking the device's leaf -- needs some thirty of
each on one LAN port. ASK offered eight channels and seven profiles, and
neither number was the hardware's.

**Channels: the device tree's, thirty-two on LS1046A.** One QMan CEETM
instance has thirty-two channel schedulers, and the board says so:
`qman-ceetm@0` carries `fsl,ceetm-channel-range = <0 32>`
(`qoriq-qman-portals-sdk.dtsi`, read back from the rig's `/proc/device-tree`).
fsl_qbman seeds its channel allocator from that property and keeps no count, so
cdx reads the property itself (`ceetm_channel_count()`), from the node whose
LFQID range names the first FMan's DCP portal -- the test `fsl_ceetm_init()`
tells instances apart by. That count is how many channels
`ceetm_init_channels()` builds at load, sixteen class queues each, and the bound
every claim and lookup checks. `CDX_CEETM_MAX_CHANNELS`, now 32, is only what
the tables are sized to, one instance's architectural maximum; a tree offering
more is clamped, with a warning, and one offering none fails the load as a
failed first allocation always did. Two walks had stopped at eight regardless,
`NUM_CHANNEL_SHAPERS` in `ceetm_enable_or_disable_qos()`, so a channel past the
eighth would have kept whatever shaper it last had across a QoS enable or
disable; both walk the channels the board has now.

**Profiles: one pool for the FMan, not a share per port.** The seven were never
per port, which changes the question this was first put as. The per-flow
profiles are *shared* FMan profiles (`e_FM_PCD_PLCR_SHARED`), one set in
`struct cdx_fman_info` for the whole FMan, and a `flower` filter on any port
takes one from the same pool (`cdx_police_profile_get()`). There is no per-port
share of the 256 to pick: any port can already name every profile in the pool,
and partitioning it would strand profiles on ports with no filters. What bounded
the pool was `INGRESS_FLOW_POLICER_QUEUES`, now 64 -- profile 0, the default
everything unclassified meters against, and 63 a filter can take -- so one port
can hold all 63.

The 256 are spent like this:

| Profiles | Kind | Use |
| --- | --- | --- |
| relative 0-3 | shared | the punt path, one per exception type (`CDX_EXPT_MAX_EXPT_LIMIT_TYPES`) |
| relative 4-67 | shared | ingress profile 0, the default, and the 63 per-flow profiles |
| relative 68 | shared | the SEC meter (`INGRESS_SEC_POLICER_QUEUE_NUM`) |
| relative 69-143 | shared | spare |
| one per Ethernet port, at most 8 | port-private | the port's own rate limiter, `matchall`'s profile |
| the rest, 104 at least | unpartitioned | spare |

The shared count is the FMD's partition, which the SDK copy sets to 144
(`LNXWRP_FM_NUM_OF_SHARED_PROFILES`, sized for NXP's 128 egress class-queue
profiles, long removed; see [what CMM actually does](#what-cmm-actually-does)).
A profile created past it fails `FM_PCD_PlcrProfileSet()`, so cdx asserts at
build time that its last shared profile sits inside that header's number.

**Leaves: sixty-four per port.** Sixteen leaf classes would not hold thirty
devices, so `sdk_dpaa` reserves sixty-four Tx queues of headroom
(`DPAA_ETH_CEETM_LEAF_QUEUES`) and `CDX_HTB_MAX_LEAVES` follows it. That is
still well below what the hardware could give one port -- every channel's
sixteen class queues, 512 -- and stays there for three reasons. The frame
budget below already leaves sixty-four busy leaves about eight frames each, so
more leaves would be queues too shallow to shape with. Every Tx queue
`alloc_etherdev_mq()` allocates gets a child of the port's default qdisc from
`mq` while no hardware qdisc owns the port, so the headroom costs memory on
every port whether or not it is used: some 350 bytes of `netdev_queue` each,
and under OpenWrt's default `fq_codel` some 68 KiB, 3.2 MiB a port for the 48
queues this adds -- given back the moment a tree attaches. And `ethtool -S`
names three counters for each leaf slot, always: `ceetm rejected frames
[leaf 63]` fills `ETH_GSTRING_LEN` to the byte, so a three-digit slot would not
fit, which `dpaa_ethtool.c` asserts (at most 100).

**The class grows to twenty-three bits, and every field above the class queue
moves.** The channel field needs thirty-three values -- zero for "this port's
top channel" and one per channel -- and the policer field sixty-four, so each
takes six bits:

| Bits of the class | Field | Values |
| --- | --- | --- |
| 0-3 | class queue | 0-15 |
| 4-9 | channel | 0 = the egress port's top channel; *n* names channel *n*-1, up to 32 |
| 10-15 | ingress policer | 0 = the default profile; 1-63 |
| 16 | remark flag | |
| 17-22 | DSCP to remark to | 0-63 |

`CDX_FT_QOS_*_SHIFT` and `_BITS` in `cdx/cdx_flowtable_backend.h` state each
field once, and everything else -- the masks, the Tx path's class table, the
status report -- is drawn from them. A channel field of 33 to 63 is refused at
admission rather than truncated; one naming a channel the board does not have,
or one no tree on the port holds, resolves to the port's unclassified queue as
it always did. `union ctentry_qosmark`'s `chnl_id` and `iqid` widen into
reserved bits beside them; nothing else in it moves. The Tx path's class table
(`class_txq[]`) covers the ten-bit egress class, 1,024 entries a port.

**This is a contract change.** A mark written for the nineteen-bit layout names
something else under this one: its policer nibble lands across the channel and
policer fields, its remark flag in the policer's. The class queue is where it
was, so the common case -- a mask that stops at the queue, such as the test
image's `0xf0` -- marks exactly as before. Consumers stop restating the layout
at all: [the consumer contract](#the-consumer-contract) has the running adapter
report it.

**The mask has to be contiguous now**, and a mask with a hole in it is refused
at load. A field is read from one run of bits shifted down, so a hole never
made a narrower field, only one whose upper part came from somewhere else in the
mark; and the layout the adapter reports is one position and one width.

**Where it fits beside mwan3 and pbr.** The class queue, channel and policer
fields are sixteen bits together, one half of the word, and that is chosen:

| Also installed | Free runs of `ct->mark` | `qos_mark_mask` | What it carries |
| --- | --- | --- | --- |
| nothing | all 32 bits | `0xfffffe00` | the whole class, remark included, at the top |
| mwan3 (`mmx_mask 0x3f00`) | 14-31, 0-7 | `0xffff0000` | queue, channel, policer |
| pbr (`fw_mask 0x00ff0000`) | 0-15, 24-31 | `0x0000ffff` | queue, channel, policer |
| both | 0-7, 14-15, 24-31 | `0xff000000` | queue, and channels 0-14 only (field values 1-15) |

A remark needs all twenty-three bits, which fits beside neither; beside mwan3
the nineteen-bit class had fitted only with codepoints below 32 anyway. Beside
pbr the class sits in the low half, where strongSwan's `%unique` connmarks land
too ([the consumer contract](#the-consumer-contract)), so a box with both moves
one of them. Beside **both** mwan3 and pbr at their defaults no layout fits:
the largest free run is eight bits, and naming thirty-two channels takes ten
with the class queue. That box moves pbr's `fw_mask` to `0x000000ff` -- pbr
takes any eight bits -- and QoS takes `0xffff0000` again. A per-device upload
limit costs no mark bits in any of these, because a `flower` filter selects its
profile at admission.

**Tail drop, thirty leaves deep.** Thirty device leaves on the LAN port, one
channel each at `prio 0` -- so each holds its channel's class queue 7 -- and the
top channel's class queue 0 for unclassified traffic make thirty-one queues
asking 128 frames each. As first raised, the ceiling left that tree the 1,024
frames of SEC's share divided evenly between the live trees: 33 a queue alone,
16 beside any WAN tree, an empty one too, while a small WAN tree stranded what
it could not use -- about 2 ms at a 100 Mbit/s device limit, shallow for one
fast TCP flow over a long path (A421). SEC's share is now 2,048 of a pool grown
to 3,584 buffers, 16 MiB more, and shared between the trees by what each asks
([increment 6](#6-wred), "The tree is capped"). What bounds the
LAN tree then is the port's share of the Ethernet pool, 1,280 frames with four
CPUs: each queue gets 41, alone and beside a WAN tree that asks no more than
the 768 SEC's share has left -- an empty one, or an ISP's upload of one channel,
two leaves and its queue 0, asking 385. With `default` naming one of the
leaves, class queue 0 keeps one frame and takes no share: 42. Only a WAN tree
asking as much as the LAN's -- thirty queues of its own, or a RED leaf with a
limit of a thousand frames -- brings both to an even share, 1,024: 33 a queue,
or 34. A box whose only tree is the LAN's -- per-device download caps, with
uploads metered by `flower` profiles, which hold no class queue -- never met
the split at all; its 33 became 41 for the larger share alone. Forty-one frames is about 5 ms at a 100 Mbit/s device limit and 1.3 ms
at 400 Mbit/s. Each class's `qos_classes` row reports the depth its queue got
(`depth=`, [procfs.md](procfs.md)). A421 is resolved.

*Proved on hardware, 2026-10-28*, on the KASAN image.
`test_thirty_device_leaves_keep_their_depth_beside_a_wan_tree`: thirty classes
under the LAN port's root, a channel each at `prio 0`, read `depth=41` on every
row alone; with the ISP-shaped WAN tree beside them -- a channel of 1 Gbit/s,
leaves at `prio 0` and `1` -- still 41 each, and the WAN leaves 128; and 41
again once the WAN tree went. Before, the same rows would have read 33, then 16.

`test_paused_lan_tree_leaves_sec_its_buffers`: the LAN tree's one class, the
`default`, under a RED qdisc asking 2,594 frames, beside the same WAN tree; the
IPv6 tunnel's flow in hardware both ways, the LAN port paused (8,788 PAUSE
frames from the LAN VM), and 1,028,032 64-byte datagrams sent down the tunnel in
three seconds. The class read `depth=1279`, the port's share less the frame
its unclassified queue keeps, where the even split gave it 511, and held 1,249
decrypted frames: SEC's pool fell from 3,584 free to 2,332, 1,252 held, and
SEC refused no job of any kind -- `ipsec_sec_refused_buffer_depletion` 0 --
while the offline port refused the 1,026,783 the queue could not take. The
Ethernet pool's checks kept their margin under the deeper budget:
`test_red_leaf_leaves_the_pool` fell 886 frames below idle and
`test_shrunk_leaf_backlog_stays_charged` 899, both inside the port's 1,280, the
WAN port missing nothing. The scope -- `flowtable_qos` (the devlink file too),
the stalled-port files, `flowtable_service_ipsec_dscp` and the ISP profile's
QoS case -- passed whole, 70 tests, with no KASAN, BUG, WARNING or lockdep
output.

**What stays below the hardware, and why.**

- Leaves, 64 of 512 per port: the frame budget, the memory every allocated Tx
  queue costs, and the ethtool names.
- Per-flow profiles, 63, with 179 of the 256 still unused: the policer field is
  six bits, so that the destination-and-meter part of the class stays one
  half-word. A `flower` filter could name more without spending mark bits, but
  the rule and the mark share one layout, and splitting them would give a
  flow's class two encodings.

Channels, the strict and weighted class queues of each and the single DSCP map
port are at the hardware's.

**What a consumer can read, and what tc is told.** The capacity the hardware has
left is reported rather than left to be inferred
([the consumer contract](#the-consumer-contract)). A request beyond it is
refused with the resource and the count, never accepted and left in software:

```
Error: cdx: no CEETM channel free (32 of 32 held)
Error: cdx: no CEETM channel free yet (32 of 32 held, 2 retiring)
Error: cdx: no HTB leaf free on this port (64 of 64 held)
Error: cdx: no weighted class queue free on this channel (8 of 8 held)
Error: cdx: no tail-drop room (512 of 512 frames held); retry shortly
Error: cdx: flower: no ingress policer profile free (63 of 63 held)
```

The tail-drop refusal is the one that clears by itself: it means frames the
tree's own queues hold fill its budget, which a port that is sending gives
back within milliseconds ([increment 6](#6-wred)).

The HTB refusals fail the command, since HTB offload has no software half. A
`flower` filter added without `skip_sw` is kept by tc in software, and tc prints
the refusal as a warning; that flow's direction then stays in software too,
because a filter on its path runs there. A consumer that wants the refusal to
fail the command passes `skip_sw`.

*Proved on the host.* `htb_offload.py`, `police.py`, `qos_lifecycle.py`,
`flowtable.py`, `flowtable_qos_report.py` and their neighbours hold the layout,
the device-tree count, the pool, the sixty-four leaves, the full-load depths,
the given-back charge, the start-frame refusal and the report.

*Proved on hardware, 2026-10-27*, on the KASAN image, with the rig's 2 Gbit/s
cap and three times it offered, one flow at a time.

`test_sixteen_channels_shape_on_one_port`: sixteen classes under the LAN
port's root took channels 0 to 15 -- `qos_channels 32`, `qos_channels_used 16`,
the port's row `channels=0,...,15 leaves=16 leaves_free=48` -- and each flow
carried the mark its class's `qos_classes` row gave, `mark=0x170` for channel 0
up to `0x1070` for channel 15, whose channel field of 16 the old nibble could
not hold. Every flow's entry carried its class (`qos=000017` ... `000107`), and
every leaf held its flow at the cap:

| channels | shaped, leaf counters | goodput | rejected per dequeued | software frames |
| --- | --- | --- | --- | --- |
| 0-7 | 1999.3-2000.7 Mbit/s | 1909.4-1909.9 Mbit/s | 2.14 | 0-1 |
| 8-15 | 1999.5-2002.3 Mbit/s | 1909.9 Mbit/s | 2.14 | 0-1 |

`test_sixteen_policers_meter_on_one_port`: sixteen `skip_sw` flower filters on
the WAN port's ingress took profiles 1 to 16 (`qos_policers_used 16`, the
port's row `policers=16`), each flow's entry named its own (`qos=000400` ...
`004000`), and each meter held its flow at 1957.5 Mbit/s of goodput with
2.87-2.89 million red frames, the hardware's count equal to the flow's
packets.

`test_capacity_refusals_name_the_count`: thirty-two classes under one root held
every channel, sixty-four leaves on four channels filled the LAN port, and the
pool's sixty-three profiles went to filters; then:

```
Error: cdx: no CEETM channel free (32 of 32 held).
Error: cdx: no HTB leaf free on this port (64 of 64 held).
Error: cdx: flower: no ingress policer profile free (63 of 63 held).
```

No KASAN, BUG, WARNING or lockdep output; `debug_locks` stayed 1.

*Effort: 3–4 days.*

### Order and total

Increments 1 and 2a are independent, and both are written. 2b depends on 2a
and gates 3; 4 depends on 3; 5 on 3. 6, 7 and 8 each depend only on 1.
Roughly **six to eight weeks** of focused work to the end of increment 5,
where the feature becomes consumable, plus three weeks for 6 to 8.

Two risks stand out, and both are failures that a build cannot catch. 2b moves
the flowtable's binding path, where a mistake stops acceleration silently
rather than loudly. And increment 3's teardown paths run under a `sch_htb`
that discards the return value of both destroy commands, in a file whose
history — A21, A109, A122, A133 — is that exact failure mode.

## A port without a hardware qdisc

Offloaded frames never meet a qdisc, so on a port no HTB tree owns, cdx itself
bounds and shares out their egress queue (A313):

- **Bounded in time and in buffers.** The port's forwarding FQs
  (`create_fwd_tx_fqs()`, `cdx/devman.c`) belong to one QMan congestion group
  that drops at the tail by frames: as many of the largest frames the port's
  MTU admits -- tagged, with 24 bytes of preamble, gap and FCS -- as take
  `cdx.fwd_queue_us` (default 2000 µs) at the link's speed, never fewer than
  64 KiB holds, and never more than half of what the port seeds the Ethernet
  buffer pool with (`fwd_pool_frames()`), 1,280 with four CPUs. On a jumbo MTU
  that time is few of the largest frames on a slow link, 27 at a gigabit,
  where a TCP sender's 64 KiB bursts of standard frames would overflow it, so
  the bound is never below 128 frames, or 2 ms of standard frames where those
  are fewer: a gigabit's jumbo frames may then wait 9 ms. At 10 Gbit/s a jumbo
  MTU's 2 ms is 276 frames, above that floor. Frames, not
  bytes, because a queued frame holds a pool buffer however short it is: the
  group first counted bytes, which at 10 Gbit/s held some 30,000 minimum-size
  frames against a pool of 12,800 that every port receives into, so one paused port
  starved every port's receive, the kernel's own frames included (A341). At
  10 Gbit/s and a standard MTU the pool's share is what binds, 1.6 ms of
  full-size frames. The speed is the link's at registration and follows
  `NETDEV_UP`/`NETDEV_CHANGE`, the MTU `NETDEV_CHANGEMTU`; a port without a PHY
  reports none and is sized for its MAC's fastest. The parameter is writable at
  runtime and resizes every port.
- **Shared per flow.** A classifier entry enqueues to the forwarding FQ its
  flow's hash picks (`cdx_get_txfqid()`). The FQs share one work queue, served
  round-robin, so a bulk flow queues behind itself and not in front of other
  flows — the other direction's ACKs among them. A flow keeps one FQ, so its
  order holds. Multicast replicas use FQ 0. The tail drop is the group's, not
  each FQ's: while a bulk flow holds the group at its threshold, other flows'
  frames are refused too, and cumulative ACKs absorb that.
- **Counted at ingress.** A frame the group drops is counted in the BMI discard
  counter of the port that enqueued it — the receiving port's `fmbm_rfdc`,
  which its `rx_dropped` now includes, or the IPsec offline port's
  `fmbm_ofwdc` for what SEC returned, `ipsec_offline_port_rejected` in
  `/proc/ask_flowtable/stats`. The flow's own counters were incremented before the
  enqueue and count it as sent; the egress port's transmit counters come from
  its MAC and do not (statistics.md, "What a port sent and what it dropped").

Unbounded, a saturated 10G port held a standing 11.5 MB (9 ms) and the reverse
direction of a duplex transfer ran at 1.3–2.2 Gbit/s. Bounded at 2 ms and shared
per flow, both directions ran unpaced at 9.1–9.3 and 6.9–8.0 Gbit/s, with the
reverse RTT at 0.35 ms instead of 8.4. Counted in frames, at the pool's share
of 1,280, they ran at 9.15 and 7.07 Gbit/s with the reverse RTT at 0.3 ms, and
each direction alone at 9.4. With the LAN port paused, 64-byte frames
offloaded towards it now leave the pool alone: the WAN port misses none and
the DUT answers pings on it throughout (`flowtable_stalled_port_counters.py`). A port with an HTB tree uses its CEETM
class queues instead, which count frames too, with their own tail drop and
WRED, and hold together no more than the same share of the pool, or less where
SEC's pool is the tighter bound (sections 3 and 6, A337).

## The consumer contract

ASK is a dependency of several distributions — Armbian in production, OpenWrt
on the gateway, meta-ask on the bench — so what it exposes has to be a
*generic Linux* contract. Anything shaped like one consumer's configuration
system is wrong by construction, and a bespoke control binary is worse: it has
no ecosystem tooling and has to be packaged three times.

The flowtable controller already sets the precedent and should be matched
rather than improved on. `ask-flowtable` (`flowtable/src`) is a C service that
depends only on libc, over `/etc/ask/offload.conf`, `/proc/ask_flowtable/status`
and `stats`, `/sys/module`, `/sys/class/net`, a raw `NETLINK_ROUTE` socket and
the `nft` binary. No UCI, no
procd, no systemd, no distribution assumption anywhere; a consumer packages it
with its own init script. QoS should look the same.

| Concern | Generic interface | What a consumer does with it |
| --- | --- | --- |
| Scheduler tree | `tc` HTB offload via `ndo_setup_tc` | Armbian: `tc` directly. OpenWrt: render UCI to `tc`. Bench: script it. |
| Classification | `ct mark`, set by nftables or iptables | Whatever firewall the distribution already runs |
| Policy and state | `/etc/ask/` configuration plus a libc-only tool | Package the file; no code |
| Software shaping | Any qdisc or tc filter that runs in software: SQM's `cake` at a WAN root, its `ingress` + u32 mirred to an ifb carrying `cake`, an HTB without `offload` | Nothing: the directions it would shape stay in software |
| Capacity and the mark's layout | `/proc/ask_flowtable/status` (`qos_*`), `qos_ports`, `qos_classes`; `ask-flowtable status`, its `qos` object | Read what is free before asking `tc`; build marks from the layout and the class rows, not from constants |

**Software shaping is honoured by keeping what it shapes in software.** An
offloaded flow's frames never reach a qdisc or a tc filter, so a direction
whose path runs tc in software -- a qdisc that shapes or schedules on the way
out, a filter, tcx or XDP either way -- is refused, and one already installed
is retired within about a second of the shaper appearing. When it goes,
software offers the direction again where it forwards the direction's packets
itself. Nothing does while an xfrm policy is configured, nor for one arriving
through a tunnel, once its sibling is in hardware: within about a second of the
shaper going, that sibling is retired instead, and both directions come in on
the flow's next packet ([architecture](architecture.md#software-traffic-control-on-the-path)).
Each direction is judged on its own path, so SQM on the WAN port keeps the
upload in software and the download in hardware, or the reverse for its
ingress half. The hardware follows Linux's own path, no more and no less:
Linux's software fast path takes a download at the port, before a device
above it receives it, so SQM's ingress half on `pppoe-wan` shapes no download
in software unless an xfrm policy sends it up the slow path, and the download
stays in hardware just the same. A qdisc of the kinds Linux attaches by
default that never shape (`fq_codel`, `pfifo_fast`, `mq` over them, the
FIFOs) keeps nothing out, however it came there; `fq` and whatever
`net.core.default_qdisc` names keep nothing out as the kernel attaches them,
but one tc created counts -- an `fq` with a `maxrate` paces, and SQM's `cake`
shapes whatever the default is. HTB offload stays the hardware scheduler:
its tree, its leaves' FIFOs and RED curves are this plane's, and a direction
under it is in hardware at the rate it sets. The DSCP map is applied in
hardware and keeps nothing out of it. So are the police filters this plane
offloads -- a matchall rate limiter, flower per-flow meters -- for the routed
directions they reach, judged by the packet that reaches the port: they keep
no routed TCP or UDP direction that arrives as itself out of hardware, and the
rate limiter no ESP one either, nor one an SA decrypts, which arrives as ESP
(a flower meter does keep that one out). One arriving through a tunnel arrives
as the outer packet, which neither meters in hardware, so either keeps it out.
A bridged pair, a multicast group or another protocol's direction, which they
do not meter whole, stays in software under them. WireGuard's offload follows
the same answers, and a port's netdev chains with them: it seals onto no port
tc or a netdev chain runs on as it sends, hands a peer's datagrams to the
port's own receive while either runs on what the port receives, and forwards
a decrypted packet itself only while nothing runs ahead of the flowtable on
the WireGuard device -- SQM on a DHCP WAN shapes its tunnels both ways. A
police filter is sampled at admission, like the mark. `tc_refused` and
`tc_invalidations` in `/proc/ask_flowtable/stats` count what software shaping
kept out, and what was retired to let a direction it no longer keeps out back
in.

**Capacity is read from the adapter, not derived.** A consumer deciding per
device whether a limit goes to hardware or stays in software -- and saying
"hardware full" when it is -- reads what is free rather than counting what it
has asked for, because other consumers, a quarantined channel or a profile still
named by a retired filter's flows all hold capacity it did not ask for. These
are the supported interface, and the [procfs reference](procfs.md) has every
field:

- `/proc/ask_flowtable/status`, levels: `qos_channels`, `qos_channels_used`,
  `qos_channels_held` (quarantined for the port whose tree went, until its
  flowtable entries are gone) and `qos_channels_free`, SoC-wide;
  `qos_policers`, `qos_policers_used` (a profile whose filter has gone is used
  until its last flow is) and `qos_policers_free`, for the FMan's one pool;
  `qos_leaves_per_port`.
- The layout: `qos_class_<field>_shift` and `_bits` for `queue`, `channel`,
  `policer`, `remark` and `dscp`, where each sits in the class -- which is also
  what a flows row's `qos=` prints -- and `qos_mark_shift` and
  `qos_mark_bits`, where the active `qos_mark_mask` puts the class in
  `ct->mark`. A field the mask does not reach cannot be named by a mark.
- `/proc/ask_flowtable/qos_ports`, one row per port: its tree, the channels it
  holds and any held for it, its leaves in use and free, and the pool profiles
  its filters hold.
- `/proc/ask_flowtable/qos_classes`, one row per class of every live tree: the
  channel and class queue `tc` was given, the class value that names it, and
  `mark=`, the bits that select it in `ct->mark`. This is how a consumer learns
  which channel a class it created got: the hardware picks the channel, and a
  mark must name it.
- `ask-flowtable status` prints all of it as one `qos` object beside the raw
  `qos_mark_mask`.

A mark for a leaf is `ct mark set ct mark & ~mask | mark`, with `mark` from the
leaf's row. When `tc` asks for more than is free it is refused with the
resource and the count, as listed under [increment
12](#12-the-ceilings-raised-to-the-hardwares).

This is the decisive argument against a userspace FCI writer. `tc` is in
iproute2 on every distribution, is already the vocabulary for hardware queue
trees, and gives `tc -s class show` for free. A private binary over
`/dev/cdx_ctrl` would give one consumer a fast path and every other consumer a
porting task.

Three things must be decided on the ASK side, because no consumer can paper
over them.

- **Who owns the flowtable, and how a conflict is reported.** There are two
  conflicts and only one of them is already handled. ASK registers an *indirect*
  block callback (`flow_indr_dev_register`, `cdx/ask_flowtable.c:1417`), so a
  foreign flowtable declaring `flags offload` on a supported port binds the
  CDX backend too. The adapter accepts one table beside another, because that
  is also the shape of an atomic reload and of a consumer's probe
  (`ft_bind_admissible()`), and the controller, finding bindings it does not
  own, reports "another flowtable owns the backend bindings" and leaves them
  alone -- or, when its own table is already installed and the other one binds
  beside it, "another flowtable is bound beside this one" and keeps both,
  rather than replacing its own into a drain the other table holds up. That
  one is loud. The other is not: a foreign flowtable whose
  forward chain runs at a **lower priority number** than ASK's 10 wins
  `test_and_set_bit(IPS_OFFLOAD_BIT)` in `nft_flow_offload_eval()` and takes
  every flow. There is no packet state in which the earlier chain declines and
  ASK's accepts, so ASK receives nothing at all, silently, with no error
  anywhere. The generic fix is not to special-case a firewall manager: the
  controller should enumerate flowtables on its devices, and refuse to claim
  ownership while another one exists whose chain runs earlier.
- **Which mark bits, and prefer the high ones.** The mask must be
  configuration, not a constant; the policy schema already carries
  `mark: {value, mask}` and the decode should read its mask from there. Bias
  the default allocation towards the **top** of the word. The realistic
  contender for `ct mark` across distributions is strongSwan's `connmark`
  plugin, which is built and loaded by default in more than one of ours; when
  an operator configures `mark_in`/`mark_out` as `%unique`, strongSwan
  allocates small ascending integers from 1, i.e. squarely in the low bits.
- **Which hook the mark must arrive from.** The requirement is not simply
  "before priority 10" — it is *before the flow is admitted*, on a hook that
  sees the packet earlier in the same traversal. Prerouting and forward-mangle
  hooks qualify. Postrouting does not: a mark written there is visible only
  from the following packet, so the first established forward packet is
  evaluated against the old value. ASK should state that requirement and leave
  the mechanism entirely to the consumer, because there is no portable one —
  nftables can express `ct mark set` directly, but a given distribution's
  firewall front-end may have no vocabulary for it and may need a raw-ruleset
  include instead.

Once a flow is cached in hardware its packets bypass the forward hooks
entirely, so a mark written by a later rule change never reaches it. That is
the same constraint as the sampled-at-admission contract above, arriving from
the other direction, and the existing stop → change → apply revocation
sequence is the only way to re-evaluate.

Nothing here needs the flowtable to reach parity first: QoS is dormant in the
shipping build, so the increments add a capability rather than restore one.
What they do need is a decision, before step 1, on whether the product intends
to ship CEETM QoS at all. If it does not, the honest retirement is to delete
the plane rather than port it, and steps 1 and 5 collapse into removing the
`ct->mark` refusal at `ask_flowtable.c:562`.

## Transparency, and who declares the flowtable

CMM needed no configuration at all. It shadowed conntrack over netlink and
pushed flows to CDX without OpenWrt knowing it existed: install the packages,
and forwarding was accelerated. The flowtable is declarative, so *something*
has to name a flowtable on named devices, and a box where nothing does is a
box with no acceleration and no error. That is a real regression in
transparency and it should be recorded as one rather than argued away.

What rescues the user-visible behaviour is that **the adapter never asks whose
flowtable it is**. `ft_block_setup()` checks that the binder is a clsact
ingress block in the initial namespace, that the port is cdx-backed, that a
first bind sees an empty table, and that every binding belongs to one table
with no device bound twice (`cdx/ask_flowtable.c:1608`, `:1625`, `:1638`). It
never reads the table's name and never consults ASK policy. Any flowtable can
drive it — including OpenWrt's own.

That was first taken as the integration: set `flow_offloading_hw` by default,
let fw4 declare the flowtable, and have ASK bind to it — no ASK package on the
box at all. The route was abandoned for a better one (below), but the reading
that produced it is worth keeping, because it is the same evidence that decides
the alternative. Two details, read out of `firewall4-2025.03.17` in the OpenWrt
tree rather than assumed:

- `resolve_hw_offload_devices()` descends bridges and VLAN devices to their
  lower devices (`resolve_lower_devices()`, `fw4.uc:426`) before declaring the
  flowtable. It therefore hands the kernel **physical ports**, which is exactly
  and only what `cdx_ft_port_supported()` admits. The software path does not
  descend and offers bridge names directly.
- That descent is also why **the two-binding cap had to go first**. A WAN plus
  a single `br-lan` over two physical ports is already three devices, before
  any second bridge exists. The cap did not merely block ambitious topologies;
  it blocked the ordinary one.

A third thing had to change, and it was ours. fw4 renders `counter;` into every
flowtable it declares, unconditionally — it is not behind any option
(`templates/ruleset.uc:24`). The adapter used to refuse counter-enabled tables
outright, so binding would have succeeded and then every flow would have been
rejected: `bindings 4, entries 0`, silently, which is the same signature as the
priority clash below and a different cause. The refusal existed because the
hardware counts frames as they arrive and Netfilter counts what it forwards,
so publishing hardware deltas into conntrack accounting overstated every flow
by its framing. That is arithmetic, not an unknowable, and A153 subtracts it.
The two bounded residuals — sub-minimum frames whose padding cannot be
recovered from a total, and frames punted after their hit was counted — are
documented in `docs/flowtable/architecture.md` rather than paid for by
refusing to offload at all.

Both survive the change of route. The cap is needed by any topology with more
than two forwarding ports, whoever declares the table, and the counter refusal
was wrong on its own terms: it rejected a flow over a per-frame constant, and
any consumer that enables counters would have hit it.

Both changes were proved together on the rig, with the ruleset fw4 would have
written rather than one built to pass: a flowtable over three cabled ports
declaring `counter;` and `flags offload;` reaches `bindings 3`, where the same
ruleset was refused twice over before. Invalidating it with three bound —
`ip link add link eth3 ... type vlan id 9`, which is a dependency change on a
bound device — completed with `invalidation_done 1` and no kernel warning,
which is the drain walking all three rather than the first two. Through the
controller instead of by hand, a three-device policy applies to `bindings 3`
and reports `admission_ready: true`.

### The clash, which is automatic rather than accidental

ASK's admit chain runs at `filter` priority 10 (`flowtable/src/render.c`).
fw4's forward chain runs at `priority filter`, which is 0, and
`meta l4proto { tcp, udp } flow offload @ft` is its **first statement**
(`templates/ruleset.uc:135-138`). If fw4 offloads at all, it reaches every flow
first, `nft_flow_offload_eval()` sets `IPS_OFFLOAD_BIT`, and ASK's chain never
sees one: `bindings 2, entries 0`, forever, with no error anywhere.

The part that is not a user mistake is how a box arrives there. Before fw4
declares a hardware-offload flowtable it *probes* for one, by asking the kernel
to check a second table of its own:

```
add table inet fw4-hw-offload-test;
add flowtable inet fw4-hw-offload-test ft {
        hook ingress priority 0; devices = { ... }; flags offload; }
```

run through `nft -c` (`nft_try_hw_offload()`, `fw4.uc:477`). A checked
transaction still binds: `nft_register_flowtable_net_hooks()` calls the
driver and propagates its error (`net/netfilter/nf_tables_api.c:8513`), and for
a `flags offload` table `nf_flow_table_offload_setup()` returns exactly what
`ndo_setup_tc` returned (`nf_flow_table_offload.c:1273`). While the adapter
admitted one table at a time, a probe run with any table already bound was
refused with `-EBUSY`, the check failed, and fw4 did not stop — it warned
`Hardware flow offloading unavailable, falling back to software offloading`,
set `flow_offloading_hw` false, and installed the software offload that takes
every flow at priority 0. The adapter now binds a second table beside the
first, so the probe passes, and so does fw4's own reload, which binds its new
flowtable while preparing the transaction and unbinds the old one at commit.

So ASK's controller holding its own table, while fw4 has any offloading
enabled, degrades to the worst available outcome without anyone choosing it.
Only one component can declare the flowtable, and on a board that offloads
unconditionally the answer is ASK — which is what the fw4 patch below settles,
by removing the other declarer rather than negotiating with it.

One piece of good news, also verified rather than assumed: `fw4 reload` does
not disturb a table it does not own. Its teardown is scoped — `flush table
inet fw4` and `delete flowtable inet fw4 ft` — and there is no `flush ruleset`
anywhere in the package.

### Resolved by patching fw4, not by ASK

An earlier draft of this section prescribed detection on the ASK side: the
controller enumerating flowtables on its devices, comparing chain priorities
and refusing to `apply` while another table's chain runs earlier. That is not
being built, and the reason is worth recording, because reading what LuCI
actually does with these options settles it.

LuCI presents one selector, "Flow offloading type", with three values
(`luci-app-firewall/.../firewall/zones.js:80`): None, Software, Hardware.
Hardware writes both options at once. On a board where ASK offloads
unconditionally, every value of that selector is wrong: None gives hardware
acceleration, Software replaces it with something slower, and Hardware fails
fw4's probe and silently downgrades to the same slower thing. The best outcome
is the default nobody chooses, and no amount of detection on our side makes
that control mean what it says.

Mono builds its own OpenWrt image and does not upstream it, so the fix belongs
where the wrong assumption is. fw4 already has a vocabulary for an option that
does not apply — `UNSUPPORTED`, used for `custom_chains` and `disable_ipv6`,
which warns and drops the value (`fw4.uc:887`). Marking both offload options
that way is two lines, and because `resolve_offload_devices()` is the single
funnel for the flowtable and its `flow offload` rule alike, fw4 then declares
no flowtable whatever the configuration says — no probe, no `-EBUSY`, no
downgrade, and no ordering race for anyone to reason about. Setting the option
by hand logs `option 'flow_offloading_hw' is not supported by fw4` rather than
doing nothing quietly.

That patch lives in the OpenWrt tree. **Nothing is owed by this repository**,
which is why the controller keeps its current behaviour and gains no ownership
check: with fw4 declaring nothing and Armbian declaring nothing, no supported
consumer has a competing declarer left to detect.

### Transactional apply: withdrawn, and why

An earlier analysis proposed a validate-then-apply-with-rollback layer over
`tc` and `devlink`, mirroring what `nft -c` gives for nftables. It is not
being built, and the reasoning is worth keeping so it is not proposed again.

- **Mainline solved this for netfilter and nowhere else.** nftables has a real
  kernel transaction — `NFNL_MSG_BATCH_BEGIN`/`END` and the `->commit`/`->abort`
  pair. `net/sched/sch_api.c`, `net/core/rtnetlink.c` and
  `net/devlink/netlink.c` have no equivalent. `tc -batch` is a userspace loop,
  and its `-force` means *continue on error*, which is the opposite of atomic.
- **The kernel already does the verification.** Every bound described in this
  document is enforced in the driver, with an extack a human can read. A
  userspace layer would not move safety into userspace; it would add failing
  fast, and not being left half-applied.
- **CMM's own protocol was not atomic either.** `cmm/src/module_qm.c:1635`
  records "Not atomic: phase 2 flushes before phase 3 re-applies". What it had
  was a whole-config dry run, and the flowtable model mostly removes the need
  for the flush that made one necessary — `TC_HTB_NODE_MODIFY` works on a live
  tree.
- **The renderer that exists is a consumer's, not ASK's.** `package/mono/cmmqos`
  is a Mono package with no validation that delegates to cmm's `qm-config`. It
  has to be rewritten against `tc` and `devlink` regardless, and that rewrite
  is where a consumer's validation belongs.

### The budgets, in one place

What ASK does owe its consumers is the limits stated once, so that OpenWrt,
Armbian, VyOS and a bench image do not each re-derive them from the driver --
the hardware's, and beside them ASK's where it stops short, with the reason.
What is free of each at a given moment is not a number to compute from this
table: the running adapter reports it ([the consumer
contract](#the-consumer-contract)), under the names in the last column.

| Resource | Hardware | ASK | Scope | Where ASK enforces it | Reported as |
| --- | --- | --- | --- | --- | --- |
| CEETM channels | 32 (one CEETM instance; the device tree's `fsl,ceetm-channel-range`) | the same: the device tree's count | the whole SoC, shared by every port | `ceetm_channel_count()`, ceiling `CDX_CEETM_MAX_CHANNELS` | `qos_channels`, `_used`, `_held`, `_free`; each port's `channels=` in `qos_ports` |
| Leaf classes | 512 per port (32 channels × 16 class queues) | 64 per port: the frame budget, per-queue memory and the ethtool names ([increment 12](#12-the-ceilings-raised-to-the-hardwares)) | per port | `DPAA_ETH_CEETM_LEAF_QUEUES` (`sdk_dpaa`), `CDX_HTB_MAX_LEAVES` | `qos_leaves_per_port`; each port's `leaves=`, `leaves_free=` |
| Weighted leaves | 8 per channel (class queues 8-15, as one group or as A and B) | the same, all in group A | per channel | `qman_ceetm_cq_claim_A` | the refusal |
| Strict priorities | 8 per channel | the same | per channel | CEETM | the refusal |
| Tail-drop depth | the pools: what every queue holds is a buffer | 128 frames per leaf, or a RED leaf's limit in frames, asked for; the whole tree within the port's Ethernet share (1,280 with four CPUs) and, across every live tree, 2,048 of SEC's 3,584 buffers shared max-min fair by what each tree asks (an even share at least), what the asks leave over shared the same way as room, each queue counted at the larger of its depth and what it holds; reported per class as `depth=` | per tree, and across trees | `cdx_htb_cap()`, shared max-min fair between trees and between a tree's queues; the hardware default is 8, far too shallow | -- |
| Per-flow ingress profiles | 256 profiles on the FMan, of which 144 are the FMD's shared partition (set in the SDK copy) | 64 in one pool for every port, of which **63** are addressable: the policer field's six bits | the whole FMan, shared by every port | `INGRESS_FLOW_POLICER_QUEUES`, `CDX_FT_QOS_MAX_POLICER` | `qos_policers`, `_used`, `_free`; each port's `policers=` |
| Ingress rate limiter | 1 profile per port, private | the same | per port | `matchall`, one per port | -- |
| DSCP→class egress map | **1 port at a time** | the same | SoC-wide | "Now supporting only one interface", and the second port is refused | the refusal |
| Mark bits | 32 of `ct->mark` | a 23-bit class, anywhere in the word, contiguous | per box | `qos_mark_mask`, validated at load | `qos_mark_shift`, `qos_mark_bits`, `qos_class_*` |
| Flowtable bindings | -- | `MAX_PHY_PORTS` per table, 2 tables | one per cdx-backed port per table; the second table is a replacement or a probe | `CDX_FT_MAX_TABLE_DEVICES`, `CDX_FT_MAX_TABLES`; was 2 until A152 | `bindings` |
| Offloaded flows | the external hash table | 32768 | global, all ports together | `CDX_FT_MAX_ENTRIES`; admission budget, no eviction | `entries`, `max_entries` |

The one that bites a real configuration first is now the single DSCP map
port. The channels, which are SoC-wide, are the next: a two-port gateway with a
tree on each and thirty devices limited on its LAN port has spent all but one.

## What the original ASK did with asymmetry

Investigated in `~/Mono/ASK-NXP` (cdx 5.03.1, cmm 17.03.1) because the
[mark retirement](#7-retire-the-ask-mark) recorded asymmetric per-direction
class as a capability given up, and it is worth knowing what was actually given
up before spending anything recovering it.

**The design is better than "two classes in one word" suggests.** The 64-bit
field is two halves named by *direction of travel*, not by conntrack's
originator and replier:

```c
typedef union {                         /* cmm/src/fpp.h:348 */
	u_int64_t x;
	struct { u_int32_t x_us; u_int32_t x_ds; };
	struct { qosmark_t qosmark_us; qosmark_t qosmark_ds; };
} qosconnmark_t;
```

Upstream and downstream is what an operator means; originator and replier is an
accident of which packet conntrack saw first. cdx decodes per direction and the
reply half is gated
(`get_ctentry_qosmark_from_qosconnmark`, `cdx/cdx-5.03.1/cdx.h:69`): with
`REPLIER_CONNMARK_VALID` clear the reply direction decodes to **zero**, the
default class, rather than inheriting the originator's. `control_ipv4.c` then
writes two independent `CtEntry`s, so the hardware genuinely carried two
classes. The silicon was never the constraint and still is not: `union
ctentry_qosmark` is 32 bits *per direction*, and cdx writes both.

**It was set by hand-packing one integer.** The `QOSCONNMARK` target is a 64-bit
clone of `CONNMARK` — `--set-mark value[/mask]`, `--save-mark`, `--restore-mark`
— with no direction keyword, so an operator wrote the two halves and the valid
bit as a single number.

**And on this platform it was wired to nothing, twice over.**

- `cmmQosmarkGet()` (`cmm/src/conntrack.c:3896`) is
  `#ifdef USE_QOSCONNMARK` → the 64-bit `ATTR_QOSCONNMARK`, `#else` → the
  standard 32-bit `ATTR_MARK`. **`USE_QOSCONNMARK` appears exactly once in the
  entire NXP tree: in that `#ifdef`.** Nothing defines it. So cmm read
  `ct->mark` — a *different field* from the one the target wrote — and
  `forward_engine.c:336` is the only thing that fills the FCI command's
  `qosconnmark`, through that helper. The high half never left the kernel.
- The logic that reconciles "the operator said upstream/downstream" with "this
  conntrack's originator may be either" is `#if !defined(LS1043)`
  (`forward_engine.c:363`), and cmm builds with `-DLS1043`. It could not have
  compiled on this platform anyway: it dereferences `ds_flag`, a field that
  exists only in the non-LS1043 `qosmark_t`.

The kernel half really did ship — `CONFIG_NETFILTER_XT_QOSCONNMARK=m` in the
release config — so an operator could set all 64 bits. Nothing downstream read
them.

### So the gap is not worth closing

The conclusion this points to is that asymmetric per-flow class was designed,
built end to end, shipped as a module, and then left unconnected in the one
place that would have made it work. A capability that survives that long
without anyone noticing it does nothing is not one the product is waiting for.

Three things reinforce it. Most of the asymmetry a gateway actually wants is
already expressible, per the [note in increment 7](#7-retire-the-ask-mark) —
different ports, different channels, per-port DSCP maps, per-direction ingress
policers. The asymmetry that does matter on a real link is capacity, and the
answer to that is shaping egress and policing ingress, which this document
already delivers, not giving one flow two service classes. And Linux itself
treats the connection mark as a property of the connection: `ct mark` has no
direction, and neither fw4, `cake` nor `qosify` offers per-direction class.

**Decision: do not build it.** If a real requirement ever appears, the cheap
route is an egress `flower` filter naming the tuple — the machinery
[stage 2](#stage-2-proved-on-hardware-2026-09-17) already uses for the ingress
policer, at the cost of no mark bits at all.

*Two carriers were weighed and rejected first, and are recorded so they are not
re-proposed.* Restoring a 64-bit field means restoring the kernel patch, the
xtables module, the userspace extension and a per-distro packaging job, on
consumers whose firewall is nftables-native — which is the chain increment 7
was written to delete. Conntrack labels avoid all of that and offer 128 bits
with `CONFIG_NF_CONNTRACK_LABELS=y` already set, but nftables addresses them one
bit at a time: `ct label set 0x5d000` is rejected with *"bit 380928 out of range
(128 max)"*, and a nineteen-bit class becomes nineteen statements. Labels would
also need `nf_connlabels_get()` at init, because `nf_ct_labels_ext_add()` is a
no-op while `labels_used` is zero and every read would otherwise return NULL.

## Defects found while mapping this

None is on the flowtable path; all are in code a QoS increment would touch.
The first two were filed as **A149** and are fixed; the last is **A150**. They
were originally filed under numbers another pair of issues already held, which
made "see A141" ambiguous for as long as it lasted.

- `ceetm_get_egressfq()` mutated the shared `qman_fq.fqid` in place, OR-ing the
  policer-profile number into the top byte when the class-queue policer was on
  and `ff == 1`. The clearing branch was an `else if` requiring
  `cq_shaper_enable == DISABLE_POLICER`, so a subsequent `ff = 0` call hit
  neither branch. `ceetm_dscp_fq_map()` called it with `ff = 0` and then
  `ff = 1` on the same FQ, storing the *pointer* from the first call and the
  *value* from the second, so with the class-queue policer enabled the
  slow-path DSCP table ended up pointing at an FQ whose `fqid` carried the
  fast-path policer byte. **Fixed:** the two readings of an fqid are now two
  functions — `ceetm_get_egressfq()` hands back the queue and never writes to
  it, and `ceetm_egress_fqid()` composes the number the microcode wants, by
  value, at the one place that writes a parameter block.
- `ceetm_release_iface()` called `disable_dscp_fqid_map(qm_ctx - gQMCtx)` —
  array-index arithmetic — where every other caller passes
  `qm_ctx->port_info->portid`. They agreed only because `QM_GET_CONTEXT(portid)`
  is `&gQMCtx[portid]`. **Fixed** alongside the above: it passes the port id.
- `union ctentry_qosmark.vlan_pbits` and `.vlan_pbits_valid` are declared,
  carried through the whole command path, and read by nothing.
- In flowtable mode, `CMD_INIT(qm)` still builds 8 channels, 128 class queues,
  128 LFQs and 128 FMAN policer profiles that no command can reach, because
  unlike the IPsec family it is not gated on `cdx_flowtable_enabled()`. (The
  tree went on to serve the `tc` HTB offload; the profiles, which no frame
  could reach, were removed.)
