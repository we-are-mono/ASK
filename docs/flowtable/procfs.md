# The adapter's procfs surface

`ask_flowtable` reports what it has put in the hardware, and why it refused
the rest, through one procfs directory, `/proc/ask_flowtable/`. It replaces
the single file `/proc/cdx_flowtable`, which mixed about 120 scalars with
seven kinds of rows in one stream and rendered all of it under CDX's
transaction on every read.

```
/proc/ask_flowtable/
  status       levels and latches: what the backend holds now      transaction; qos_ keys a snapshot
  stats        events since the module loaded: only ever grows     none
  devices      one row per VLAN, PPPoE session and tunnel device   transaction
  flows        one row per routed unicast direction                transaction, per buffer
  l2           one row per bridged unicast station pair            transaction, per buffer
  mcast        one row per bridged multicast flow or membership    transaction + ft_mc_lock
  mroute       one row per routed multicast group                  transaction + ft_mr_lock
  qos_ports    one row per Ethernet port of cdx's                  cdx_htb_mutex, per port
  qos_classes  one row per class of every hardware qdisc tree      cdx_htb_mutex, per port
```

All nine are mode 0400, created when the module loads and removed before it
unloads.

## Rules

1. **The standard tool comes first.** Offloaded state shows up where an
   operator already looks: `conntrack -L` for flows, `ip -s link` for ports,
   VLAN, ppp and tunnel devices, `bridge mdb show` and `ip -s mroute` for
   multicast, and `ip -s xfrm state` for SAs. `/proc/ask_flowtable/` is the
   diagnostic that sits beside those tools. It holds what they cannot show:
   admission state, refusal reasons, hardware record slots, and the
   adapter's own event counts.
2. **Levels and events live in separate files**, as `/proc/meminfo` and
   `/proc/vmstat` are separate. `status` says what is true now and can go
   down. `stats` only grows. A consumer polling for a condition reads
   `status`. A consumer taking deltas reads `stats`.
3. **One kind of row per file.** A file that would mix row kinds is split. The
   exception is `devices`, whose three kinds are all "a logical device whose
   encapsulation the hardware carries". There, the leading tag tells them
   apart.
4. **A module parameter is read from sysfs, never repeated here.** The old
   header repeated six of them. They are gone from procfs, and readers take
   them from `/sys/module/*/parameters/`:

   | Old key | Now read from |
   |---|---|
   | `observe` | `/sys/module/cdx/parameters/flowtable_observe` (`Y`/`N`) |
   | `transit` | `/sys/module/cdx/parameters/transit` (`Y`/`N`) |
   | `mcast_enabled` | `/sys/module/ask_flowtable/parameters/multicast` (`Y`/`N`) |
   | `qos_mark_mask` | `/sys/module/ask_flowtable/parameters/qos_mark_mask` |
   | `qos_default_class` | `/sys/module/ask_flowtable/parameters/qos_default_class` |
   | `route_mark_mask` | `/sys/module/ask_flowtable/parameters/route_mark_mask` |

   A value that is *derived* from a parameter and from state stays in
   `status`. Examples: `l2_enabled` is the parameter *and* the bridge hook
   being registered; `detour` is the parameter *and* the offline port being
   up.
5. **The module that owns the state owns the directory.** `ask_flowtable`
   reloads and `cdx` is load-once, so the adapter's directory belongs to the
   adapter and to nothing else. It is a top-level entry, not under
   `/proc/net/`. The test shell runs in a network namespace, and a
   `/proc/net/` entry would show that namespace's view.
6. **Unprefixed keys belong to routed unicast**, the flowtable proper. Every
   other feature's keys carry its prefix: `ipsec_`, `mcast_`, `mroute_`,
   `l2_`, `detour_`, `qos_`, `wifi_`, `wg_`, `xlat_`, and the per-kind
   `session_`, `vlan_` and `tunnel_`. The old header already followed this
   rule, so no key is renamed. A translated direction is an entry like a
   routed one, so `entries`, the counts and the retirement causes include it;
   the `xlat_` keys say what of them is translated and what its client asked.

## Format

### `status` and `stats`

These use one `key:` and a value per line, laid out like `/proc/meminfo`. The
name and its colon are padded to 36 columns, and the value is right-aligned
in the next 12:

```
entries:                                      12
max_entries:                               32768
bindings:                                      2
fatal:                                         0
```

The values are unsigned decimal integers. A boolean is `0` or `1`. Keys are
at most 34 characters long, so at least one space always separates the
colon from the value, and a value wider than 12 digits simply runs on.
Parse each line by splitting at the first colon:

```python
state = {k: int(v) for k, v in (line.split(":", 1) for line in text.splitlines())}
```

```c
sscanf(line, "%63[^:]: %llu", key, &value);
```

### Row files

These are one record per line: a tag word, then whitespace-separated
`key=value` fields, in the style of `/proc/net/nf_conntrack`. No value
contains whitespace, so `"-"` stands for none. Readers should look fields
up by key, not by position. The tag stays on every line, even in files that
hold one kind, so a line still says what it is once it has been grepped or
pasted on its own.

## Inventory: what can be offloaded and where it is reported

| Offload | Hardware object | Standard tool | `/proc/ask_flowtable/` |
|---|---|---|---|
| Routed unicast IPv4/IPv6 TCP/UDP, including SNAT, MASQUERADE, DNAT, hairpin and IPv6 NAT | one classifier entry per direction | `conntrack -L` (`[HW_OFFLOAD]`, accounting), `/proc/net/stat/nf_flowtable` | `flows` rows; core keys in `status` and `stats` |
| Transit ESP, GRE, IPIP and 6in4, untranslated | the same entry, protocol 50/47/4/41 | `conntrack -L` | `flows` rows |
| A translated session (NAT64, SIIT), offered by its translator ([nat64.md](nat64.md)) | one classifier entry per direction, NAT-PT opcodes | the translator's own session table (`jool session display`) | `flows` rows with `xlat=`/`tos=`; `xlat_*` in `status` and `stats` |
| 802.1Q VLAN, up to two tags per direction | strip/insert opcodes and a plain stats record per VLAN device | `ip -s link show <vlan>` (folded) | `devices` `vlan` rows; `vlan_records`/`vlan_slots` in `status`; `in_vlan=`/`out_vlan=` on `flows` |
| PPPoE session | strip/insert opcodes and a timestamped record per ppp device | `ip -s link show ppp0` (folded); `/proc/net/pppoe` | `devices` `session` rows; `session_records`/`session_slots`; `in_ppp=`/`out_ppp=` |
| 6in4/4in6 tunnel hop | L3 insert/strip and a plain record per tunnel device | `ip -s link show <tunnel>` (folded) | `devices` `tunnel` rows; `tunnel_records`/`tunnel_slots`; `in_tnl=`/`out_tnl=` |
| Routed through a bridge | fields of the routed entry | none: the bridge device keeps no offloaded counter (see gaps) | `in_br=`/`out_br=` on `flows` |
| Bridged unicast between two ports | an Ethernet-table entry per direction of a station pair | none: `bridge fdb` has no offload flag for it (see gaps) | `l2` rows; `l2_*` in `status` and `stats` |
| Bridged multicast `(S,G)` | a multicast group with its listener chain | `bridge mdb show` (`offload`) | `mcast` rows; `mcast_*` in `status` and `stats` |
| Routed multicast (MFC) | the same encoder | `ip mroute show` (`offload`), `ip -s mroute` (folded on every read of `mroute`) | `mroute` rows; `mroute_*` |
| IPsec ESP packet offload | SEC descriptor and classifier entry per SA | `ip -s xfrm state` (`curlft` folded); `/proc/net/xfrm_stat` on kernels with `CONFIG_XFRM_STATISTICS` | `ipsec_sas`/`ipsec_sa_cache` in `status`; `ipsec_*` refusal counts in `stats`; `sa=`/`in_sa=` on `flows` |
| Wi-Fi VAP | VWD registration on an offline port | `/sys/class/vwd/vwd0/<ifname>` (cdx) | `wifi_vaps` in `status`; `wifi_refused` in `stats` |
| WireGuard device | a logical interface, its device record and one seal queue per QMan-affine CPU; for its download, a classifier entry per peer's outer tuple (up to 16) steering it to an ordered queue of its own, while a current peer sends from that tuple to the listen port (checked every second; a failed install is tried again, backing off to a minute) and the router's prerouting and input hooks are said to let its packets through (a tuple they could act on, or not yet judged, is kept without an entry), and no xfrm policy covering the tunnel's outer addresses, nor a blocking default, stands (one that does keeps the tuple without an entry, unjudged, the log saying so as it is held and when the reason changes, and while it stands the seal leaves the tunnel's packets to the device's own transmit: the socket's receive and WireGuard's send check such a policy, which the fast path would skip; a policy selecting other flows leaves both alone), and the port is in init_net and that namespace has no VRF, the port enslaved to it or not (either keeps the tuple without an entry and the seal off the same way, the log saying so: a VRF's own hooks, socket lookup and local routes, and another namespace's devices and routes, are not followed), and for the steer, no upper device has registered a receive handler on the port -- an ipvlan in any mode, a macvlan, a bridge (one keeps the tuple without an entry, the log saying so: the device the handler hands the peer's packets to is not followed); a congestion group for every device's seal queues and another for every peer's steer queues | `/proc/cdx_wireguard` (cdx, mode 0400: it renders under the transaction), one line per registered device with its counters, `steers_failed`, `steers_reclaimed` and `steers_held` among them; `refused` (of `dropped`, and of the steers installed now, datagrams WireGuard refused once it found their keypair: a forged tag, a replay, an inner packet it cannot take or whose source AllowedIPs refuses), `steers_quarantined` (steers taken out since the device registered for 8192 such refusals within a second that also came to four times what the steer authenticated in the last second, each said in one log line; its peer's packets take the policed miss path for ten seconds, what the steer's queue held until then its port's own receive at the exception policer's rate, then the tuple is noted again and judged as a new one, on a queue starting from the tunnel's rate before) and `steers_quarantined_now` (quarantined now; a slot is counted in at most one of `steers`, `steers_failed`, `steers_held` and `steers_quarantined_now`) | `wg_devs` in `status`; `wg_refused` in `stats` |
| Offline-port detour (IPv4 UDP larger than the path) | offline port | none | `detour`, `detour_flows` in `status`; `detour_*` in `stats`; `detour=` on `flows` |
| QoS: mark to class, DSCP remark, HTB/CEETM, policers | a class field on the entry, the CEETM tree, the ingress policer pool | `tc -s class show`, `tc -s filter show`, `ethtool -S` | `qos=` on `flows`; `qos_*` in `status` and `stats`; `qos_ports` and `qos_classes` rows |

Two candidates were considered for rows and rejected, each because a standard
door already shows the same thing:

- **Per-SA rows.** `ip -s xfrm state` lists every offloaded SA with
  its traffic. The flow rows' `sa=` and `in_sa=` are non-zero exactly when a
  direction is encrypted or decrypted, which is all their consumers ask.
- **Per-VAP rows.** The cdx file `/sys/class/vwd/vwd0/<ifname>` appears only
  for a VAP whose registration succeeded. `wifi_vaps` is the count to compare
  it with.

## `status`

Read under CDX's transaction, which several of these values require. The
file is a fixed set of lines with no walk over flows or groups, so the hold
is short. This is the file the controller's health probe and its drain wait
read. The `qos_` keys come last and are read after the transaction is let
go, with no lock they could wait on. The channel and leaf levels are a
snapshot CDX takes under its QoS mutex (`cdx_htb_mutex`) whenever they can
change, copied under a sequence count and read again if a write overlaps; the
policer counts are read under the policer pool's spinlock. So a tc command or
a release holding the QoS mutex never stalls the status read the controller's
health probe and drain wait time. A quarantine that a port's context release
ends shows once that release is done. `qos_ports` and `qos_classes` still
read under the QoS mutex, one port at a time.

| Key | Meaning |
|---|---|
| `entries` | directions in the hardware |
| `max_entries` | the admission bound, 32,768 directions |
| `bindings` | flowtables bound to the backend |
| `passive` | bound devices whose flows stay in software |
| `parked` | bindings parked behind an invalidation |
| `neighbour_refs`, `handle_refs` | references the entries hold |
| `invalidated` | the global invalidation latch (a lazy latch: `1` at idle is normal) |
| `invalidation_done` | the invalidation has finished its work |
| `fatal` | CDX's latch after a deletion it could not prove |
| `quarantine` | retirements waiting on a barrier or on CDX's proof |
| `owed` | retirements owed only a barrier |
| `rearm_ready` | admission may be rearmed |
| `bypassed` | the classifier ports run past the classifier, forwarding in software |
| `restarts`, `resume_failures` | datapath restarts, and ports one could not start again |
| `restart_budget_ms` | while the restart budget is spent, what is left of the 10-minute window that spent it: how long a restart waits at most; `0` while it would allow one, and at a limit of `0`, which waits until it is raised |
| `ipsec_sas`, `ipsec_sa_cache` | SAs the adapter installed; SAs CDX's cache holds |
| `stats_retained`, `stats_deferred` | device records held back from the pool, and how often a release has had to wait |
| `session_records`, `session_slots`, `vlan_records`, `vlan_slots`, `tunnel_records`, `tunnel_slots` | device records of each kind, and how many of them have a hardware counter slot |
| `detour`, `detour_flows` | the offline-port detour is up; the directions it carries |
| `mcast_hooked`, `mcast_groups`, `mcast_flows`, `mcast_installed`, `mcast_discarding`, `mcast_parked` | the bridged learner's hook, memberships, flows and what is in hardware |
| `mcast_group_ids4`, `mcast_group_ids6`, `mcast_group_id_slots` | group ids held per family, and how many each family has |
| `mroute_groups`, `mroute_installed`, `mroute_policy_rules`, `mroute_ruleset_settled` | the routed learner's groups, what is in hardware, and the policy rules and ruleset state that hold groups back |
| `l2_enabled`, `l2_entries`, `l2_hook_kinds`, `l2_confirming` | bridged unicast switching: active, pairs in hardware, the other bridge hooks present (an nftables chain or an unfollowed hook keeps every pair in software), whether frames confirm pairs (under br_netfilter alone) |
| `xlat_registered`, `xlat_sessions`, `xlat_entries`, `xlat_max_entries`, `xlat_pending` | translated sessions: whether a translator is registered, the sessions in hardware or being installed, their directions (counted in `entries` too), the most of `max_entries` they may take (half), and the offers queued and not yet decided |
| `wifi_vaps` | VAPs registered |
| `wg_devs` | WireGuard devices registered with cdx: every running one in the initial namespace cdx can offload, whether or not a flowtable lists it. One being retired leaves the count when its retirement starts, and `/proc/cdx_wireguard` lists it until cdx has let it go |
| `qos_channels`, `qos_channels_used`, `qos_channels_held`, `qos_channels_free` | the SoC's CEETM channels: how many the device tree gives (`fsl,ceetm-channel-range`, at most 32), how many are mapped to a port's tree, how many no tree may claim yet -- quarantined for a port whose tree went until its flowtable entries are retired or rebuilt, or out of service after a drain failed -- and the rest |
| `qos_policers`, `qos_policers_used`, `qos_policers_free` | the FMan-wide pool of ingress policer profiles a flower filter on any port draws from (63; profile 0 is the default and not the pool's); a profile still held for the flows of a filter that went counts as used |
| `qos_leaves_per_port` | the leaf classes a port's tree may have (64) |
| `qos_mark_shift`, `qos_mark_bits` | where `qos_mark_mask` puts the class in `ct mark`: its lowest bit, and its width; `0` bits is classification off |
| `qos_class_queue_shift`, `qos_class_queue_bits`, `qos_class_channel_shift`, `qos_class_channel_bits`, `qos_class_policer_shift`, `qos_class_policer_bits`, `qos_class_remark_shift`, `qos_class_remark_bits`, `qos_class_dscp_shift`, `qos_class_dscp_bits` | the class layout, field by field (below) |

`restarts`, `resume_failures` and `stats_deferred` are counts, but they are
read through CDX accessors that require the transaction. They describe the
latch machinery, which is what `status` is about, so they belong here and not
in `stats`.

The class layout is a constant of the build, stated once in
`cdx_flowtable_backend.h` (`CDX_FT_QOS_*_SHIFT` and `_BITS`). It is where each
field sits in the class, which is also what a flow row's `qos=` and a class
row's print, whether or not the mask reaches it: a flower filter writes the
policer field there all the same.

| Field | Shift | Bits | Values |
|---|---|---|---|
| `queue` | 0 | 4 | the class queue, 0-15 |
| `channel` | 4 | 6 | 0 the port's top channel; n is channel n-1, up to 32 |
| `policer` | 10 | 6 | 0 the default profile; 1-63 a profile of the pool |
| `remark` | 16 | 1 | remark egress frames with `dscp` |
| `dscp` | 17 | 6 | the codepoint |

`qos_mark_shift` and `qos_mark_bits` restate the `qos_mark_mask` parameter,
which stays in sysfs (rule 4), in the form a consumer composes a mark from:
the mask is one run of bits, which the module refuses to load without, so a
mark is `class << qos_mark_shift`, and a class whose bits run past
`qos_mark_bits` has no mark. Beside mwan3 (`0xffff0000`) that is shift 16 and
16 bits: queue, channel and policer, but no remark.

## `stats`

Read without the transaction. Every value is a counter that only grows while
the module is loaded. The reader loads each one with `READ_ONCE()` or
`atomic64_read()`, while the writers increment them under their own locks.

| Group | Keys |
|---|---|
| admission | `installs`, `deletes`, `rejects`, `errors`, `validated`, `busy`, `rearms`, `finals`, `destroy_deferrals` (Linux's deletions that found the transaction held and were left to the retirement worker, one for each direction deleted: Linux's teardown has already retired nearly every generation it deletes, so this counts deletions, not retirements) |
| counter reports | `stats_passes` (counter passes that reached every entry), `stats_requests` (Netfilter's own requests for a flow's counters, which a pass keeps it from making) |
| retirement causes | `neighbour_invalidations`, `route_invalidations`, `mtu_invalidations`, `link_invalidations`, `mac_invalidations`, `fdb_invalidations`, `stp_invalidations`, `qos_invalidations`, `admission_invalidations`, `ipsec_invalidations`, `ipsec_policy_invalidations`, `ipsec_next_hop_updates` |
| software traffic control | `tc_refused` (offers refused because tc, or a netdev chain at the egress hook or at the ingress hook -- ahead of the flowtable's for a direction the software fast path carries -- runs in software on a device the direction crosses, also counted in `rejects`), `tc_invalidations` (installed directions retired when it came to, and those retired when it went from what kept their sibling out, a sibling nothing else offers again -- a tunnel's strip, any direction while an xfrm policy is configured -- so the flow is offered again whole) |
| the router's own hooks | `outer_refused` (tunnel directions refused because a rule at output or postrouting could act on the outer packets their insert writes, or one at prerouting or input on those their tunnel's strip takes in, or nothing says it could not, also counted in `rejects`), `outer_invalidations` (installed tunnel directions retired when one came to) |
| receive handlers | `rx_handler_refused` (tunnel directions refused because a device their outer packets cross between the port and the tunnel has an upper device's receive handler -- an ipvlan's, a macvlan's -- also counted in `rejects`; installed ones it retires count in `link_invalidations`) |
| QoS | `qos_remark_failures`, `qos_control_overruns`, `qos_plain_flushed` (frames a tree's switch to CEETM left on its port's plain queues, sent once the port's entries were rebuilt) |
| IPsec | `ipsec_sec_refused` and `ipsec_sec_refused_<class>` for each class in `ft_sec_refusal[]`; `ipsec_offline_port_rejected`, `ipsec_sec_input_refused` |
| detour | `detour_delivered`, `detour_unknown`, `detour_failed`, `detour_errors` |
| bridged multicast | `mcast_refused`, `mcast_install_errors`, `mcast_observed`, `mcast_dropped`, `mcast_hook_errors`, `mcast_deferred`, `mcast_passes`, `mcast_forgets`, `mcast_port_probe_errors`, `mcast_discards_evicted`, `mcast_egress_rebuilds` |
| routed multicast | `mroute_refused`, `mroute_install_errors`, `mroute_lost`, `mroute_capped`, `mroute_xfrm_changes`, `mroute_ruleset_changes`, `mroute_confirm_errors`, `mroute_port_probe_errors`, `mroute_xtables_changes` |
| bridged unicast | `l2_installs`, `l2_refused`, `l2_port_full` (observations refused because the physical port they arrive by already holds its share, half the pair table), `l2_handed` (observations of frames br_netfilter handed to the IP hooks, never asked about), `l2_held`, `l2_retired`, `l2_dropped`, `l2_deferred`, `l2_unconfirmed`, `l2_ruleset_changes` |
| translated sessions | `xlat_offers` (offers queued, or folded into what already stands for the session), `xlat_dropped` (offers turned away for a full queue), `xlat_mtu_refused` (offers turned away before queueing for a route MTU certain to refuse them, nothing owed), `xlat_installs` (sessions installed, both directions), `xlat_refused` (queued offers refused, each answered by one `expired`, said once any retired entries of the session have left), `xlat_busy` (offers that waited for RTNL or the tc sample), `xlat_withdrawals` (sessions the translator withdrew), `xlat_expired` and `xlat_used` (the callbacks said), `xlat_restart_invalidations` (sessions retired by a datapath restart) |
| Wi-Fi | `wifi_refused` |
| WireGuard | `wg_refused` (running WireGuard devices cdx could offload that were not registered: cdx refused or could not build the registration, the device had stopped or was unregistering by the time it was tried, or there was no memory to track it; each is tried again only on the device's next event), `wg_outer_judged` (answers given cdx about the outer headers its seal asked about, and the peers' its steers and steer queues asked about), `wg_outer_held` (of them, those that kept a header's frames on the device's own transmit, or a peer's on the port's own receive with its steer held: a rule at output or postrouting -- for a peer's, at prerouting or input -- could act on them, or their conntrack entry translates, has a helper or is missing; packets the seal or a steer queue turns back for a policy covering the tunnel's outer addresses are not counted here, and a steer held for such a policy asks nothing and shows only in `steers_held`), `wg_outer_freed` (headers freed, no frame asking about them for ten seconds, or their device gone; frames turned back for such a policy do not count as asking, and a header only such frames carry gets no slot, so nothing judges it) |

## Row files

The fields of the first five are the ones `/proc/cdx_flowtable` carried. Only
where each kind lives has changed. `qos_ports` and `qos_classes` are new.

- **`flows`**: `flow cookie= in= out= in_vlan= out_vlan= in_br= out_br=
  in_ppp= out_ppp= in_tnl= out_tnl= family= src= dst= new_src= new_dst=
  proto= mtu= qos= sa= in_sa= detour= xlat= tos= nexthop= packets= bytes=
  lastused=`.
  - The file is paged by cookie-hash bucket. Each read holds the transaction
    for one buffer and resumes by bucket and offset, so a full read at
    capacity runs to several megabytes without one long hold.
  - A translated direction's row has `family=` for the tuple it arrives with
    and `xlat=` for the family it leaves in, `4` or `6` (`-` on every other
    row), and prints `new_src=`/`new_dst=` in that family. `tos=` is the TOS
    or traffic class it leaves with: `copy` for each packet's own, or a fixed
    value in hex. Both directions of a session carry its translator's cookie.
    `cookie=` prints it in hex, as on every row (a translator's cookie 20 is
    `cookie=14`), and joins the two directions with each other and with the
    translator's session.
    `nexthop=` is in the egress family, as for an SA of the other family.
    ```
    flow cookie=5e55 in=eth3 out=eth4 ... family=6 src=[fd00::2]:40001 dst=[64:ff9b::c633:640a]:5000 new_src=203.0.113.1:61001 new_dst=198.51.100.10:5000 proto=6 mtu=1500 ... detour=0 xlat=4 tos=copy nexthop=198.51.100.10 ...
    ```
- **`l2`**: `l2flow in= out= port_in= port_out= br= dst= src= type= vid=
  tagged= in_vlan= out_vlan= packets= bytes=`.
  - Paged the same way, by pair-hash bucket.
- **`devices`**: three row kinds, all joinable on the flow rows.
  - `session dev= ifindex= pppoe= lower= refs= slot= rx_packets= rx_bytes=
    tx_packets= tx_bytes=` joins on `in_ppp`/`out_ppp`.
  - `vlan dev= ifindex= refs= slot= rx_*= tx_*=`.
  - `tunnel dev= ifindex= tnl= lower= refs= slot= rx_*= tx_*=` joins on
    `in_tnl`/`out_tnl`.
  - The counts are the firmware's whole-frame totals. `ip -s link` shows the
    same records restated in the device's units.
- **`mcast`**: `mcast br= family= group= member_src= src= vid= ports= routed=
  in= in_vid= smac= dmac= state= packets= bytes=`.
  - One row per learned flow, and one per membership no flow speaks for yet.
- **`mroute`**: `mroute family= table= group= src= in= oifs= listeners=
  state= unconfirmed= adds= packets= bytes=`.
  - A read folds each group's hardware count into the MFC, so `ip -s mroute`
    and this file agree. A reader who wants `ip -s mroute` exact reads this
    file first.
- **`qos_ports`**: `port dev= tree= channels= spare= held= leaves=
  leaves_free= policers=`.
  - One row per Ethernet port of cdx's, with a hardware qdisc or not:
    ```
    port dev=eth3 tree=1 channels=0,1,2 spare=0 held=- leaves=30 leaves_free=34 policers=2
    ```
  - `tree` is whether an HTB tree is offloaded on the port. `channels` lists
    the CEETM channels its tree claimed, with or without a class, and `spare`
    counts those no class holds: its next class under the root takes one of
    them before it claims another. `held` lists the channels quarantined for
    the port after its tree went. A list is the channel numbers,
    comma-separated, or `-` for none.
  - `leaves` and `leaves_free` are the tree's leaf classes and the room for
    more (`qos_leaves_per_port` in all). `policers` counts the pool profiles
    the port's flower filters hold. The pool is the FMan's, so what is left
    of it (`qos_policers_free`) is left to every port alike.
- **`qos_classes`**: `class dev= classid= parent= kind= channel= queue= slot=
  depth= qos= mark=`.
  - One row per class of every port's tree, port by port, in the order the
    classes were made: which channel and class queue each got, the tail drop
    that queue runs, and the mark that selects it.
    ```
    class dev=eth3 classid=1:1 parent=1: kind=inner channel=0 queue=- slot=- depth=- qos=- mark=-
    class dev=eth3 classid=1:23 parent=1: kind=leaf channel=4 queue=7 slot=3 depth=41 qos=000057 mark=0x570000
    ```
  - `classid` and `parent` are as `tc` prints them: hex, the parent `1:` for
    a class directly under the qdisc. A class there holds a channel; one
    with children (`kind=inner`) is only that, with no class queue, leaf slot,
    depth or class value of its own (`-`).
  - `depth` is the tail drop the leaf's class queue runs now, in frames:
    what the cap gave the queue of its tree's budget (`docs/flowtable/qos.md`,
    "The tree is capped"), which can be less than the 128 frames, or the RED
    qdisc's limit, the class asked for. It is the depth the class actually
    gets, and moves with every change to its own tree or to what other
    ports' trees ask of SEC's share. A leaf whose class queue the hardware
    layer cannot report reads `0`.
  - `slot` is the leaf's Tx queue above the port's direct queues, which its
    `ethtool -S` counters are named by. `qos` is the class value that selects
    the leaf, printed as on the flow rows: the channel field is the channel
    plus one, since zero names the port's top channel. `mark` is
    `qos << qos_mark_shift`, the `ct mark` bits a consumer sets for the leaf,
    or `-` when the mask cannot carry the value -- the test image's `0xf0`
    reaches the queue field alone, and an eight-bit mask channels up to 14.
- Both are read under CDX's QoS mutex and nothing of the adapter's, one port
  at a time. Neither takes RTNL nor holds a port's netdev: a port is one of
  cdx's from its CEETM context being made until its interface goes, and its
  name is read where cdx knows the netdev to be there.

`mcast` and `mroute` are each rendered as one record. Their buffer is sized
up front from the learners' counts (`single_open_size()`), so a read at the
caps renders once rather than once per buffer doubling.

## What changed for readers

- **The controller (`flowtable/src`)** reads `status` and `stats`, and its
  parameters from sysfs.
  - Every key it uses is now required. A missing one fails the read, where
    before `entries` and the two masks quietly defaulted to zero and let a
    drain pass.
  - `ask-flowtable status` adds a `qos` object, built from the `qos_` keys,
    `qos_mark_mask`, and both QoS row files by a reader of its own: the
    health probe and the drain read none of it. Its fields are required the
    same way; it is `null` without the adapter. A port's classes come under
    the port, with `depth`, `qos` and `mark` as numbers, and `null` for what
    a row prints as `-`:

    ```json
    "qos": {"mark_mask": 4294901760, "mark_shift": 16, "mark_bits": 16,
            "class": {"queue": {"shift": 0, "bits": 4}, "channel": {"shift": 4, "bits": 6}, ...},
            "channels": {"total": 32, "used": 3, "held": 0, "free": 29},
            "policers": {"total": 63, "used": 2, "free": 61},
            "ports": {"eth3": {"tree": true, "channels": [0, 1, 2], "spare": 0, "held": [],
                               "leaves": {"total": 64, "used": 30, "free": 34},
                               "policers": {"total": 63, "used": 2, "free": 61},
                               "classes": [{"classid": "1:23", "parent": "1:", "kind": "leaf",
                                            "channel": 4, "queue": 7, "slot": 3, "depth": 41,
                                            "qos": 87, "mark": 5701632}]}}}
    ```

    A port's `policers.free` is the pool's, since any port may take what is
    left of it. The rest of the JSON is unchanged.
- **`qos=` on the flow rows** is six hex digits, where it was five: the class
  is 23 bits wide now. A reader that parses the field as a hex number, as
  every one in this tree does, reads it the same.
- **The test agent (`tools/askd_agent/observe.py`)**:
  - A `summary` reads `status` and `stats`, as the health probe does: one
    short hold of the transaction.
  - A `state` adds every row file, `qos_ports` and `qos_classes` among them,
    as lists of those names.
  - A snapshot streams `flows` into SQLite and parses the other files into
    its header, as before.
  - Both carry the six module parameters too, read from sysfs under their
    old key names. The test harness polls one place, and procfs still
    repeats nothing.
- **The rig helpers (`tools/tests/_flowtable_rig.py`)**:
  - `status_text()` parses both line forms.
  - `PROC` and `proc_paths()` name the files, so a test reads exactly what it
    needs, and `status_text()` parses the QoS rows into `qos_ports` and
    `qos_classes`.
- **Consistency checks that compare a level with a row count** read the two
  files back to back:
  - `entries` with the flow rows;
  - `l2_entries` with the `l2` rows.
  
  They already ran at rest. A full read was never a single snapshot, because
  every buffer was a transaction of its own.

## Other ASK procfs files (not changed here)

CDX owns a few procfs files of its own. None of them is offload state.

| File | What it is | Recommendation |
|---|---|---|
| `/proc/cdx_pcd_schemes` | KeyGen scheme hit counts | keep; a later cleanup could move CDX's files under a `/proc/cdx/` directory of their own |
| `/proc/fqid_stats/{tx,rx,pcd,sa}/…` | per-frame-queue QMan dumps, from NXP | keep; the IPsec tests address `sa/<in_sa>` |
| `/proc/ucode_frag/stats` | microcode fragmentation counters | keep |
| `/proc/ucode_frag/test_alloc_buf_n_free` | test-image hook (`CDX_DEBUG_FLOWTABLE`) that runs 128 BMan acquire/release cycles per read | keep in the test image only |
| `/proc/cdx/last_freed_key`, `/proc/cdx_split_key_fail`, `/proc/cdx_mc_hcsync_fail` | test-image hooks (`CDX_DEBUG_*`) | candidates for debugfs, where fault injection belongs |

## Known gaps this layout does not close

- **A bridge device keeps no offloaded counter.** `ip -s link show br-lan`
  misses traffic the hardware routed through the bridge; the physical ports
  count it ([statistics](statistics.md#what-is-not-carried-and-why)).
- **Bridged unicast pairs set no `offload` flag in `bridge fdb`.** The `l2`
  file is the only place a pair shows.
