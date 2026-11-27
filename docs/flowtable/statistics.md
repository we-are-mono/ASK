# Interface counters for offloaded traffic

How a port's and a VLAN device's byte and packet counters come to include the
frames the hardware forwarded on their behalf, why they read the way they do,
and what was measured to settle the units. Item 9 of the
[retirement roadmap](cmm-porting-roadmap.md), the last of its
merge-gating rows.

## The rule that shaped it

Every counter is read through Linux's own tooling. `ip -s link`, `/proc/net/dev`
and anything else that calls `dev_get_stats()` see the offloaded traffic on the
device it belongs to, in the units that device's own counters use. There is no
FCI query, no socket and no ASK binary on the reading side;
`/proc/ask_flowtable/devices` keeps its raw rows as a diagnostic, and that is
all it is.

CMM answered `cmm stat show vlan` and `cmm stat show interface` over FCI from
the same firmware records. Those records are what this increment reads; the
surface is the kernel's.

## Where the numbers come from

An offloaded frame never reaches the CPU, so nothing the driver counts sees it.
What does see it is the firmware: the classifier action list a flow installs
carries statistics pointers into a MURAM record area, and three of its opcodes
count into them.

- `UPDATE_ETH_RX_STATS` counts every frame the flow receives into the ingress
  **port's** record, and the enqueue at the end of the list counts every frame
  the flow transmits into the egress port's. These records have always existed:
  a physical port gets one when CDX registers it, in either ownership mode. A
  port's own transmit counters no longer come from the enqueue's count but from
  its MAC (below), since the enqueue counts frames QMan may then refuse.
- `STRIP_ALL_VLAN_HDRS` and `INSERT_VLAN_HDR` take one pointer per tag. This is
  where a **VLAN device's** counters come from, and where the legacy owner
  needed a registered VLAN interface to allocate against. The flowtable owner
  registers none, so until now it emitted no pointer at all for a tag — the
  same suppression the bridge path uses for tags with no device behind them.
- `STRIP_PPPoE_HDR` and `INSERT_PPPoE_HDR` take one pointer each, into a
  timestamped record. This is where a **ppp device's** counters come from; the
  [PPPoE increment](pppoe.md) already claimed the record, keyed on the
  session, and read it back through `/proc/ask_flowtable/devices` alone.

The adapter holds one record per logical device a flow's encapsulation crosses
(`struct cdx_ft_dev_stats` in `cdx/ask_flowtable_internal.h`): a plain one for each VLAN
device in the tag stack, a timestamped one for the ppp device a session runs
on. The path walk that derives the tag stack records which device each tag
belongs to (`cdx_ft_vlan.ifindex`, zero for a tag a vlan-aware bridge adds with
no device of its own); the ppp device is the direction's logical device
whenever it carries a session, because the walk takes the session hop only from
a device of that type. The binding carries one slot per tag and one per session
to the encoder, and the opcodes take their pointers from the flow's description
rather than from an interface lookup.

Keying the session's record on the ppp device rather than on the session
itself is what the fold needs and what the reader means: a ppp device carries
one session at a time, and a session renegotiated under a device that stays is
still that device's traffic. The `/proc` row keeps the session identity the
walk resolved — id, concentrator, the device it runs over — following the last
direction admitted, so it still joins with the flow rows.

### Read-back

The kernel patch `010-ask-fast-path-core.patch` has always hooked
`dev_get_stats()` in `net/core/dev.c` to a CDX callback,
`virt_iface_stats_callback()` in `cdx/devman.c`, which adds a registered
interface's firmware record to the `rtnl_link_stats64` the kernel is about to
return. That is how `ip -s link show eth4` under CMM included offloaded traffic
all along, and it is the one path the flowtable owner already had.

What is new is that a record can be *published* to a device by index rather
than by registration. `cdx_ft_ifstats_publish()` in `cdx/cdx_ifstats.c` puts a
slot on a list keyed by `ifindex`, with the per-packet framing to subtract;
`cdx_ft_ifstats_fold()` walks that list from the same callback and adds each
matching record. Both take `dpa_statslist_lock`, which is the allocator's own
lock and a process-context discipline, and `dev_get_stats()` is process context
under RCU or RTNL. Freeing a slot withdraws it under that lock, so a reader
finds a slot published with a live record or finds nothing.

### Packet counts past 32 bits

A record keeps 64 bits of bytes but only 32 of packets, and the word after the
packet count is reserved (plain) or padding (timestamped), so nothing carries
out of it: the count comes round after 2^32 frames, 289 s of minimum-size
frames at 10G. `cdx/cdx_ifstats.c` therefore keeps, per record and direction,
the raw count last read and a 64-bit total advanced by the difference modulo
2^32 on every read, and every reader — both folds and the `/proc` rows — reports
that total and restates bytes from it. A delayed work item reads every record
handed out every 30 s, so a count cannot come round twice between two reads
even if nothing asks; it lives as long as the `dev_get_stats()` hook and is
cancelled synchronously with it. Handing a record out resets its total.

### Lifetime

A device's record lives as long as the device, not as long as its flows. A slot
returned to the pool is zeroed when handed out again, so a record that came and
went with the flows would drop the device's counters back to zero every time it
went idle -- which is what the session-keyed record used to do. The record is
therefore claimed by the first flow that crosses the device and kept until the
device unregisters; `refs` counts the hardware directions whose opcodes name
its indices, and the record is freed by whichever comes last, the
unregistration or the last release, because the device can unregister while an
entry naming the record is still being retired and the slot has to outlive that
opcode. A record marked gone is never found by index again, so a device that
reuses the index starts a record of its own. The netdev notifier only marks,
and withdraws the record's publication at once -- a device moved to another
namespace keeps its index there and this one can hand it to a new device while
the old record waits, and the fold keys on the index alone; a work item then
takes the backend transaction and frees what nothing references.

Freeing is the adapter's release, not the record's return. The microcode writes
a record whenever it runs an entry's opcodes, and a delete whose barrier failed
leaves an entry CDX cannot yet prove is no longer walked. So each hardware
entry holds every record its opcodes name from the moment its key is linked,
and gives them back only once a barrier completes or the datapath is stopped;
until then the record stays off the free list, where its first word would be
the list's link and the next device would be handed a record the old entry
still counts into. `/proc/ask_flowtable/status` shows `stats_retained`, the records
freed by the adapter and held that way now, which returns to zero with every
completed recovery, and `stats_deferred`, how many frees have had to wait since
CDX loaded.

pppd normally creates a ppp device per dial and destroys it when the session
ends, so a ppp device's record lives exactly as long as its session; with
`demand`, which keeps the unit across sessions, it lives across them, which is
what the device's own counters do too.

The plain pool is 122 records deep and the timestamped one 4, both shared with
the legacy owner. Exhaustion is an ordinary outcome: the record exists, says it
has no slot, the encoder is told there is none, and the flow forwards without
counting. The answer a device got is the answer it keeps for as long as it has
the record, so a live connection's counters never begin halfway through its
life. A tag stack is all or nothing: the opcodes' list form has no way to skip
one tag, and index zero there is another owner's record, so one tag without a
slot costs the whole stack its counters rather than counting the rest into
somebody else's.

## Units, measured

The firmware counts whole frames without the FCS. The kernel's own counters do
not, so a record is restated before it is added — per packet, saturating at
zero, because padding on a minimum-size frame is counted by the firmware and
cannot be told apart from payload afterwards. What to subtract was measured
rather than inferred, with bursts of 64 UDP datagrams of 256 bytes (284-byte IP
packets) through a tagged LAN on the DK, reading the raw records off
`/proc/ask_flowtable/devices` and the devices' counters at the same time.

| Frame | On the wire | Port rx record | Device rx record | Device tx record |
| --- | ---: | ---: | ---: | ---: |
| one tag, `eth3.271` | 302 | 302 | 298 | 302 |
| two tags, `eth3.271` (outer) | 306 | 306 | 302 | 306 |
| two tags, `eth3.271.272` (inner) | 306 | 306 | 298 | 302 |
| session over a tag, `ppp0` | 310 | 310 | 302 | 306 |

So the port's record counts the frame as it arrived, and a tag's record counts
the frame **as it stands once that tag has been handled**: the strip counts it
with the tag already off, the insert with the tag already on, and a two-tag
stack is counted progressively, 302 then 298 on the way in and 302 then 306 on
the way out. The session's record is not quite the same on receive: the strip
counts the frame as it arrived less the session header alone, so the tag under
the session is still in although the tag strip ran first. On transmit the
insert runs before any tag goes on and has the eight-byte session header on.

That decides four things.

- **A port's receive counter subtracts the Ethernet header.** The SDK driver
  counts `skb->len` after `eth_type_trans()` has pulled it, so the driver's
  software frames and the firmware's hardware frames only add up once the
  record is restated by 14 bytes per packet. This applies to the legacy owner
  too, whose port fold was raw before. Transmit comes from the MAC, whose octets
  carry the FCS, so it is restated by 4 bytes per frame to the whole frame the
  driver counts.
- **A VLAN device's receive counter subtracts the Ethernet header, and its
  transmit counter the tag, at every depth.** An 802.1Q device counts a
  received frame after the port pulled the header and its own tag came off,
  which is exactly the frame the firmware counted less the header. On transmit
  `vlan_dev_hard_start_xmit()` moves the device's own tag into the skb's
  metadata before it takes `skb->len` (`reorder_hdr`, the default), so the
  device counts the frame *without* its tag while the firmware counted it
  with. The software fast path shows the convention directly: the same burst
  forwarded by the CPU leaves 298 per frame on `eth3.271` for 302 on the wire.
  A device configured with `reorder_hdr off` counts its tag and would read
  4 bytes per frame low here; the default is pinned rather than the flag
  followed, because the flag can change under a live record.
- **The insert's record list is innermost-first.** The firmware inserts the
  innermost header first and counts the k-th listed record after the k-th
  insertion, so listing the records outermost-first — the order the strip uses
  beside its VIDs, and the order the legacy path wrote — would hand the outer
  device the frame with only the inner tag on. The flow path lists them the
  other way; the legacy path, which no description reached once VLAN devices
  stopped registering, is gone.
- **A ppp device subtracts the Ethernet header plus one tag per VLAN device its
  session runs over on receive, and the Ethernet and session headers on
  transmit.** `ppp_generic.c` counts `skb->len - PPP_PROTO_LEN` both ways, the
  payload alone. The tag count is a property of the device -- a session's
  lower device is fixed for its life -- and is taken from the direction's own
  tag stack, which sits entirely under the session.

The residual is the one every restatement here shares: padding. A stream of
frames under 60 bytes reads high by what was padded, at most ten bytes each,
and the saturating subtraction is what keeps a total from wrapping when the
overhead exceeds it.

## The driver's own counters

Two things the driver counts were wrong or blind in ways this work had to
settle before the folded numbers could mean anything.

**A frame the software flowtable forwards was never counted** (ISSUES A159).
`_dpa_rx()` in `drivers/net/ethernet/freescale/sdk_dpaa/dpaa_eth_sg.c` counted
`rx_packets` and `rx_bytes` only when `netif_receive_skb()` returned something
other than `NET_RX_DROP`. That return is not a drop report:
`__netif_receive_skb_core()` initialises it to `NET_RX_DROP` and only a
delivered protocol handler overwrites it, so a frame consumed on the
`NF_NETDEV_INGRESS` hook comes back as `NET_RX_DROP` after being forwarded, and
the driver counted nothing — not even `rx_dropped`. GRO would have hidden it for
TCP, but `dpa_fix_features()` clears `NETIF_F_RXCSUM`, so every frame takes
that path. `sdk_dpaa` (in the SDK copy, `sdk/linux/`) now counts the frame
before the handoff, as every other driver does; the core's
own `rx_dropped` and `rx_nohandler` still record real drops.

**`ethtool -S` stays the driver's.** It reports the per-CPU software counters
and the CEETM class counters and nothing folded, which is deliberate: it is the
one native surface that separates what the CPU saw from what the hardware
forwarded, and the difference between it and `ip -s link` is the offloaded
traffic. The rig test uses exactly that to prove a burst went through
hardware.

## What a port sent and what it dropped

The enqueue counts a frame into the egress port's record before QMan decides
whether to take it. A port that stops sending -- its link partner pauses it,
as a congested switch or host does -- fills its queue, and QMan refuses the
rest, which FMan then drops with nothing told. So a paused 10G LAN port read
1,944,448 transmitted frames in `ip -s link` while its MAC put 12,489 on the
wire, and the port the frames had come in by counted none of the rest anywhere
the standard tools look (A338, A339).

A registered port's transmit counters therefore come from its MAC
(`port_tx_from_wire()` in `cdx/devman.c`): the driver's own counts as CDX
takes the port, read at registration so nothing offloaded before the first
reading is lost, carried on by the MAC's advance in good frames and their
octets less the FCS. A frame still queued then was counted by the driver as it
was enqueued and is counted again by the MAC as it leaves, so the base leaves
out what QMan holds for the port: the driver's transmit queues, each once, and
CDX's forwarding and SEC-output queues to it (A354). The base is only ever
taken from a reading that stood still: the driver's counts, the MAC's (whole,
below) and the queues', read twice one largest frame's time on the wire apart,
with nothing moved, so that no frame was between a queue and the MAC's count.
The time is at the speed the link's PHY reports; the driver's own record of
the MAC's speed is set at probe and never again. CDX holds the kernel's
transmit meanwhile, for 5 ms at most. A port that does not stand still in that
time, or whose link is too slow for it, reports as a port without a MAC -- the
driver's counts and the enqueue's -- until the statistics hook finds a reading
that does, with the enqueue's record unchanged across it too, and carries on
from exactly what it reported then. A paused port stands still with what it
was sending in its MAC's FIFO, and those few frames count twice; one a
hardware qdisc owns by then never gives such a reading, its class queues
counting no bytes. The MAC counts every frame that left, whoever queued it
-- the kernel's, offloaded unicast and multicast, ESP after SEC, a hardware
qdisc's -- and none that did not. The frames are its unicast, multicast and
broadcast counts (TUCA, TMCA, TBCA). Its count of all good frames (TFRM) and
its octets (TOCT) also hold the PAUSE frames it sends itself, transmit pause
being on, as measured on the rig with the DUT made to send some; so the octets
lose 64 per PAUSE frame (TXPF), and nothing is taken from the frames. A PAUSE
frame, or a data frame, sent between those reads would leave a reading a frame
or 64 octets out, so the reading is taken between two reads of the frames and
PAUSE counts that agree, or again, and each reading is the MAC's counts less
the base rather than a sum of steps, never reported below the one before
(A349). Its 64-bit counters are read upper half, lower, upper
again, since the octets' lower half wraps every few seconds at 10G. The
enqueue's count is still kept, and still read where there is no MAC.

Receive adds what the port took in and FMan then dropped
(`port_rx_drops_advance()`), from its BMI's counts. An enqueue a
congestion group refused counts as a BMI discard and goes to `rx_dropped`; so
does a frame an entry sends to the parked discard queue on purpose. So does a
frame an FMan engine refused, which the BMI counts as filtered: a policer's
red or yellow (the devlink punt and SEC meters, an offloaded `tc police`,
whose own counts report them too), the microcode's for a frame whose headers
run past the parser's reach or are in error (A367, [in-kernel-pcd.md](../in-kernel-pcd.md#the-parsers-reach)),
and a frame longer than the port's maximum. The filter count also holds the
MAC's cut-short frames below, which the BMI counts as bad as well, so
`rx_dropped` takes the filter count less the bad one, read in that order and
never reported lower than before (`rx_refused`): a bad frame between the two
reads is left out for a reading rather than counted twice. Measured: 32
over-length frames into the LAN port moved its large, filter and
`rx_dropped` counts by 32 and its bad count and `rx_missed_errors` by none;
the punt meter's devlink drops matched the WAN port's filter count. A frame
the port found no buffer for in the pools every DPAA port shares is a BMI
out-of-buffers discard and goes to `rx_missed_errors`, the counter Linux keeps
for exactly that. A stalled port's queue could once hold that whole pool, and
every port then missed everything it received; the queue's group now leaves it
half (A341, qos.md, "A port without a hardware qdisc"). Both are 32 bits, so
the statistics sampler reads them every 30 s besides every `dev_get_stats()`;
at 10G minimum-size frames take one round in under five minutes.

Only the CPU's receive puts buffers into that pool, once its per-CPU count --
what it seeded, less what it took out -- runs low, so a buffer the hardware
loses (A453) leaves every count as it was. A pool emptied that way stayed
empty: every port missed everything, no frame reached a CPU to refill it, and
nothing was logged (A454). The driver's pool watch (`dpaa_eth_pool.c` in the
SDK copy) reads the pool's BMan count once a second beside every port's
out-of-buffers discards. Dry at two readings in a row, with a frame discarded
for want of a buffer since the first, it logs `receive pool N ran dry` once,
with the per-CPU counts and the ports' counts; puts back what the counts hold
the pool to have, less the frames waiting for the CPU and within the pool's
size, without raising a count; tops it up while it holds less than half its
size; and logs `receive pool N is receiving again` once it holds half. An
episode adds at most the pool's size, so a loss that persists shows as
repeated episodes.
With two pools, FMan takes a frame into the smallest whose buffers hold it --
its start margin, the frame and the 32-byte end margin -- and, when that pool
is empty, into the jumbo one: nothing is discarded, and the standard pool,
which only the CPU's receive of its own buffers refills, would stay empty, every
standard frame charged a jumbo buffer again (measured on the DK: 1,000-byte
datagrams charged 11,178 bytes after `pool_leak` drained the standard pool).
Every receive that takes a frame from the ports' pools -- a port's own queues,
WireGuard's steer queues, the Wi-Fi forwarder's -- counts each such frame against
the pool it fits (`dpa_rx_spill()`),
and the watch reads those frames as that pool's loss, as it reads a port's
discards: two dry readings in a row with one since the first, and the same
episode. Only a frame that reaches the CPU is counted; one forwarded in hardware
is charged to no socket, and the first to reach the CPU in the jumbo pool
counts.
`ethtool -S` reports the same on every port: `bp free`, BMan's count beside
the driver's `bp count [TOTAL]` (at idle they match, and a gap is a loss),
`bp dry episodes` and `bp buffers reseeded`, all the receive pools together;
and each pool on its own, `bp0` the standard one and `bp1` the jumbo one, by
`bpid` and `size`, with its `count`, `free`, `dry episodes`, `buffers
reseeded` and `spilled`, the frames taken into a larger pool for want of one
of its buffers (the port's sysfs `bpids` lists them in that order). The test knob
(`/sys/module/cdx/parameters/pool_leak`) takes `N` or `all` from every pool,
or, after `standard ` or `jumbo `, from that one. Measured when the ports had one
pool, the jumbo one, with the knob taking all 12,696 of its buffers: the DUT
answered pings again 1.8 s later, after one
episode put back 12,696, and at idle BMan held what the driver counts again,
as it did on a second leak the same boot (`dpaa_rx_pool_recovery.py`);
without the watch it answered none for 16 minutes, until rebooted.

A frame the receive MAC had no room for in its own FIFO, because FMan had not
yet drained it, never reaches FMan whole. The MAC drops it, or passes it on
cut short and marked bad (`FM_FD_ERR_PHYSICAL`), which the port's discard mask
then throws away as a bad frame, not as a BMI discard: neither reaches
`rx_dropped`. The MAC's own count of both (RDRP) goes to `rx_missed_errors`
as well (`port_mac_rx_advance()`), from where it stood when CDX took the port
and past any reset of the MAC's counters (A352). It moved during line-rate
bursts of 128 KB TCP records with IPsec offloaded while the 10G receive ports
had NXP's 24 KB FIFOs, and 48 KB lost none of those bursts. It still moves
whenever a core streams memory beside line rate, which delays FMan's writes;
the board's device tree gives the ports 80 KB, which cuts those misses by
about 40% (A399).

Measured with the LAN VM pausing the LAN port by 802.3x PAUSE frames while the
WAN host sends down an offloaded flow
(`flowtable_stalled_port_counters.py`): full-size frames, 1,287 left of
1,851,264, and `ip -s link` reads 1,287 transmitted and 1,849,978 dropped on
WAN; 64-byte frames, 1,296 left of 1,908,608 and 1,907,312 dropped, none
missed, and the DUT answered every ping on WAN throughout. Before A341 the
64-byte stream left 12,615 of 1,940,864, the rest missed, and no ping came
back.

## Proof

`tools/tests/flowtable_ifstats.py`, on the DK with the KASAN image, 64
frames each way per case:

- **One tag.** Both flow rows count 64 frames of 302 and 298 bytes; the
  `eth3.271` record reads 64 × 298 received and 64 × 302 transmitted; `ip -s
  link` and `/proc/net/dev` on `eth3`, `eth4` and `eth3.271` move by the burst
  restated as above (64 × 284 received and 64 × 298 transmitted on the VLAN
  device) plus the handful of frames the CPU forwarded meanwhile, and
  `ethtool -S eth3` moves by those few frames only.
- **Two tags.** Each device's record reads the progressive numbers in the table
  above, and each device's native counters move by its own restatement — the
  outer device sees the frame with the inner tag still on, the inner device
  sees it bare.
- **Software path.** With a software flowtable bound, the port's `ethtool -S`
  receive count and its native counters both move by the burst, which they did
  not before A159's fix; and the VLAN device's own transmit counter, fed by
  Linux alone here, reads 298 per 302-byte frame, which is the convention the
  hardware fold restates to.
- **Session** (`flowtable_pppoe.py::test_session_counters`, a session over a tagged
  WAN). The record reads 64 × 302 received and 64 × 306 transmitted for 64
  frames of 284-byte payload; `ip -s link show ppp0` moves by 64 × 284 both
  ways plus the session's own LCP echoes; and retiring the connection leaves
  the record in place with no references, its totals intact.

Host tests carry what the bench cannot show cheaply: `ifstats.py` the
publication, fold, restatement and withdrawal against the real allocator on a
simulated MURAM, and the packet count carried across a wrap by reads and the
sampler in either order; `vlan_hm.py` the two opcodes' record lists, their order
and the all-or-nothing rule against the shipped SDK header; `flowtable.py`
the record's lifetime across flows, unregistration and reuse of an index.

`/proc/ask_flowtable/status` carries `vlan_records` and `vlan_slots`, and
`/proc/ask_flowtable/devices` one `vlan` row per device with a record beside
the `session` rows, which name the device too:

```
session dev=ppp0 ifindex=18 pppoe=1@00:11:22:33:44:55 lower=7 refs=2 slot=yes rx_packets=64 rx_bytes=19328 tx_packets=64 tx_bytes=19584
vlan dev=eth3.271 ifindex=16 refs=2 slot=yes rx_packets=64 rx_bytes=19072 tx_packets=64 tx_bytes=19328
```

The numbers there are the firmware's own, whole frames, with packets carried
past 32 bits as above; the device's `ip -s link` shows the same records
restated, so the two differ by the framing and nothing else. `slot=none` is a device the pool had nothing for; `dev=-` is a
device that has unregistered while a direction still names its record. A
session row's `pppoe=` is the session the last admitted direction named, in the
form the flow rows use.

## What is not carried, and why

- **A tag with no device behind it has no counter.** A vlan-aware bridge's own
  tag — an untagged port with a PVID, which is the configuration the product
  ships — reaches the wire as no tag at all, so there is no strip or insert
  opcode to count on, and a tagged bridge port whose VLAN has no `br-lan.N`
  device above it has nothing to fold into. The physical ports count that
  traffic; the bridge device itself does not. CMM had the same gap: its
  bridge path suppressed the pointer for exactly these tags.
- **The software fast path is blind to VLAN devices.** Netfilter's flowtable
  hook runs on the physical port and forwards from there, so a frame it handles
  in software is counted by the port (since A159's fix) but never reaches the
  8021q layer whose counters it would otherwise have crossed. That is the
  kernel's design, not a gap in the fold; the hardware path does not have it,
  because the record is the VLAN device's.
- **Frames handed to SEC are not counted by the enqueue.** The encoder emits no
  transmit pointer for a to-SEC enqueue (`stats_ptr = 0`), so an encrypted
  direction's egress bytes are not in the flow's own records. The egress
  port's transmit counters have them all the same, since they come from its
  MAC; a VLAN device above it does not.
- **Legacy attribution in QinQ.** The registered-interface path writes the
  insert's record list outermost-first, which, given the measured pairing,
  credits the outer interface with the frame before its own tag went on. It is
  left unchanged: that owner is being retired and nothing exercises its QinQ
  counters.
