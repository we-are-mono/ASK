# ASK Kernel-Module Security & Memory-Safety Issues

Working list from the security review of `cdx/`, `fci/`, and `auto_bridge/`.
Entries are short by design — each fix's reasoning lives in the commit
referenced as `Fixed: <hash>`. Read the commit message for context.

Closed items are collapsed to one-liners under **[Archive](#archive)**;
the full reasoning for each lives in its referenced commit and in this
file's git history. The **Open** section below is the live work list.

**Status legend:** `[ ]` todo · `[~]` in progress · `[x]` done · `[-]` wontfix/not-a-bug

An adversarial re-audit (2026-08-09, 12 grouped correctness passes over all
89 closed items) confirmed 74 closures on repo evidence and reopened the
items below. Every reopening is static-conclusive — none needs on-DUT
verification. Bookkeeping corrections from that audit (wrong commit hashes,
stale line refs) are folded into the archive one-liners.

## A135–A136 targeted validation — 2026-09-14

The A135–A136 fixes passed 43 host tests (including ASan/UBSan) and 13
DUT tests on a newly built, staged and TFTP-booted KASAN image. Zero failures
or skips in the final runs. The tunnel HM harness also passed under ARM64
QEMU with interface statistics enabled and disabled; the SDK header patch
sequence applies cleanly and reproduces the compiled header.

The old image delivered 300 6o4 echoes while tunnel RX increased by only 1,
failing the new accounting regression. With the fix, 300 echoes produced
300 tunnel RX packets and 12 software ingress packets. The 4o6 window
counted 300 tunnel RX packets and 13 software ingress packets. TX reached
9.13 Gbit/s with 39 software RX packets out of 6,489,126 ingress packets
and 20.00 bytes/packet encapsulation overhead. All ten edge goldens remained
unchanged when read through software-only counters.

Loaded kernel/CDX build IDs and userspace hashes matched the build. No
KASAN/UBSAN/BUG/WARN/lockdep findings; the DUT remains on the tested image.
This was targeted validation, not a rerun of the full suite below. The build
reported six existing forced-task/build-path notices and no compiler warnings.
Artifacts: `/tmp/ask-a135-a136/` on `vision` (report, XML, build/boot logs,
source manifest and image identity). Image SHA-256:
`8dc5959edbf7747a42e0cb3a584f6da2d36d3455e5b63bc06f9df1d9e82addd0`.

## Latest full validation — 2026-09-13

Release `mono-1.0.7` contains the production source tested at commit
`3d412fe39c6497b1201a32de8aa962b94487bb0c`; the release bookkeeping changes
only this ledger. Built with `KASAN=1 make ask-image`, staged with
`make stage-image`, and booted explicitly over TFTP.

| Suite | Passed | Duration |
| --- | ---: | ---: |
| Main: 33 host + 377 DUT tests | 410 | 79m 28s |
| Startup rollback: 15 checkpoints and normal unload | 1 | 11m 02s |
| Route recovery and SA teardown | 10 | 1m 12s |
| **Total** | **421** | **91m 41s** |

Zero failures, errors or skips. KASAN (generic), kmemleak, lockdep and
FAILSLAB were enabled; no KASAN/UBSAN/kernel BUG/WARN/lockdep findings.
Every startup checkpoint restored MURAM and port state, followed by normal
CDX initialization and unload. The leak scan found no unexpected objects
after excluding 12,798 known DPAA boot-pool objects under the existing policy.

Kernel/CDX build IDs and dpa_app/CMM/FMC hashes matched the build before and
after runtime testing. Main and route suites ran in the same normal boot.
Normal CMM was restored, test shims removed, fault controls disarmed, and
the DUT and WAN agents were healthy. The DUT remains on the tested image.

Image SHA-256: `03696b8ca2b5945562aa49e51bdbdd05162856ee96feaab26cbac79b3f8dc727`.
Kernel build ID: `406562256ec79675a08c3bfef8260c28b13157ed`.
CDX build ID: `6e5014fea8f0e26dec7b4e95613a9a6fd665d5fe`.

Build notices comprised three existing forced-task markers and three
embedded-build-path QA warnings. Pytest reported two JUnit property-format
warnings. The PPPoE traffic/offload test passed, but its optional CPU-usage
sample could not be parsed.

Artifacts on `vision`: `/tmp/ask-full-20260913-124324/` contains `report.md`,
`build-manifest.json`, all three suite XML/logs, per-test captures, initial
and final image identities, kernel diagnostics and `validation.json`.

## Teardown follow-up validation — 2026-09-13

Validated A133–A134 with 33 host ASan/UBSan tests (8.54s), all passing.
ARM64 compile checks for `cdx_main.c`, `control_qm.c` and SDK `fm_port.c`
passed with `-Werror` and no warnings. Each regression fails against its
previous implementation. The regenerated SDK patch applies to the pinned
vendor base and reproduces the tested source. The full image and DUT
validation above subsequently covered these changes.

Artifacts on `vision`: `/tmp/ask-teardown-followup-pt93edh9/` contains
`host.xml`, compiler commands/logs, patch verification and negative checks.

## Review follow-up validation — 2026-09-13

Validated A120–A132 on KASAN image commit `7636537`.
All 53 tests passed with zero failures, errors or skips:

| Suite | Passed | Duration |
| --- | ---: | ---: |
| Host ASan/UBSan | 32 | 8.53s |
| DUT startup rollback and unload | 1 | 11m 03s |
| Targeted runtime and ABI | 20 | 1m 55s |

Every one of the 15 startup failure checkpoints restored baseline MURAM
and port state, followed by successful normal load/unload in the same boot.
The leak scan found no unexpected objects after excluding 12,798 known DPAA
boot-pool objects. Runtime checks included 128 scheme lifecycle cycles,
all 128 QoS queues and forwarding offload. Kernel/CDX build IDs and userspace
hashes matched the build; final KASAN/UBSAN/BUG/WARN/lockdep checks were clean.
Native/compat ioctl wrappers and compat conversion also compile with active
kernel FORTIFY and `-Werror`, with KASAN disabled for those compiler checks.

Image SHA-256: `0831c0ee7920850b6aa6e90a61e8a5bb17931038260ec032c2de79aad1fc0f88`.
Artifacts on `vision`: `/tmp/ask-review-eytntij1/` (`validation.json`,
`build-manifest.json`, compiler logs, suite XML and per-test captures).
The full-suite record below describes the earlier September 12 image.

## Previous full validation — 2026-09-12

Built commit `12f7318b37395513de434d91ed37913bdbecbcc7` with
`KASAN=1 make ask-image`, staged it with `make stage-image`, and booted the
DUT over TFTP. KASAN (generic), kmemleak, lockdep and FAILSLAB were enabled.
Kernel/CDX build IDs and dpa_app/CMM hashes matched the build before and
after testing. Image SHA-256:
`144bbe9f2a53868b9e3fce40832c0ed9bd7c3496895a803f3fa9e06cb18ebd98`.

| Suite | Passed | Duration |
| --- | ---: | ---: |
| Main: 30 host + 377 DUT tests | 407 | 78m 57s |
| Dedicated startup rollback: 15 injected checkpoints | 1 | 10m 43s |
| Dedicated route recovery and SA teardown | 10 | 1m 17s |
| **Total** | **418** | **90m 57s** |

Zero failures, errors or skips. No KASAN, UBSAN, kernel BUG/WARN or lockdep
findings were reported; the final kernel log scan was clean. Startup rollback
restored baseline MURAM at all 15 checkpoints and allowed normal CDX loading
in the same boot. Its leak scan found no unexpected objects after the existing
test policy excluded 12,783 known DPAA boot-pool objects.

After startup testing, the DUT was rebooted normally. The main and route
suites then passed without another reboot; normal CMM was restored, fault
controls were disarmed, and DUT/WAN agents were healthy. The build completed
with three existing BitBake warnings for previously forced CDX, CMM and
dpa_app compile tasks.

Bench artifacts on `vision`: `/tmp/ask-full-20260912-205415/` contains
`report.md`, `build-manifest.json`, the three `*-suite.xml` reports and logs,
per-test captures, and `validation.json`. This dated record preserves the
result independently of those temporary files.

---

## Open

- [ ] **A500 — under bridge filtering every bridged pair stays in software, even connections the rules accept whole.**

  **Where:** the bridged L2 learner (`cdx/ask_flowtable_l2.c`), which since A476 refuses every pair while an
  nftables bridge chain is registered or br_netfilter hands the pair's frames to the IP hooks. Its hardware entry
  keys only the port, the MACs and the EtherType (`insert_l2_entry_in_classif_table()`, `cdx/cdx_ehash.c`), so it
  cannot carry part of a pair.

  **Why it matters:** traffic between devices on different ports of the router's own bridge is switched by the CPU
  whenever any bridge filtering is configured (an nftables bridge chain, or `bridge-nf-call-iptables=1`, which
  Docker on the router sets), even for connections the rules accept entirely. Correct, but a throughput cliff for
  filtered LAN-to-LAN switching. Default OpenWrt (no bridge rules) is unaffected, and devices behind an external
  switch on one LAN port never cross the router's bridge.

  **Next:** per-connection bridged entries: the port and 5-tuple in the TCP/UDP tables with a forward-unchanged
  action (no TTL or MAC rewrite), admitted only when the followed bridge and br_netfilter rules treat every packet
  of that connection alike — patch 148's port-dependence probe extended to bridged 5-tuples, with per-packet
  matches (limits, quotas, TCP flags, length) refusing — following bridged conntrack (br_netfilter or
  `nf_conntrack_bridge`) for establishment and teardown, and retired by the existing ruleset sweep. A476's pair
  refusal stays the fallback. Check first whether the ASK microcode offers a pure forward-unchanged action for a
  5-tuple entry; that decides the shape.

- [ ] **A498 — WireGuard's steered download and a tunnel's hardware strip skip the router's prerouting and input.**

  **Where:** the receive side of A472. A steered WireGuard frame goes from its steer queue to
  `wg_fastpath_receive()` (`cdx_wg_rxq_rx()`, `cdx/cdx_wg.c`), past the IP stack that would take the outer
  IPv4/UDP packet through prerouting and input and the UDP socket; the install worker (`cdx_wg_steer_work_fn()`)
  and the tick (`cdx_wg_steer_owned()`) ask only whether a live peer sends from the tuple. A 6o4/4o6 direction's
  strip removes the outer header in the classifier; admission's `ft_tunnel_inbound_allowed()`
  (`cdx/ask_flowtable_core.c`) asks only the xfrm input policy of the outer pair.

  **Why it matters:** a rule at prerouting or input that drops, marks or counts-and-limits the peer's or the tunnel
  remote's packets -- a firewall confining who may reach the router, a policy blocking one peer -- holds in software
  and not for the offloaded download: the steer keeps delivering the peer's frames to WireGuard, and the strip keeps
  forwarding the inner packets, until the device or the direction goes. The outer conntrack entry sees none of those
  packets either. Upload is judged (A472); this is its mirror, found by A472's review.

  **Next:** give patch 148's walks a local-input stream (prerouting and input, the outer packet's input device the
  port, the reply direction of the outer conntrack entry), judge it from `ask_flowtable_outer.c` as A472 judges the
  output side, and gate both receive paths on the answer: the steer's install and tick on a judged tuple, with a
  per-frame ruleset compare in the steer queue's dequeue as the seal has (a declined frame goes to the port's own
  receive, which crosses the hooks), and the strip in admission and `ft_entry_bounded()`, with the counter pass
  pushing the outer entry out as the insert's does. Host tests on both, then a rig drop rule at input for the peer's
  address and port, and for the tunnel remote.

- [ ] **A497 — a runtime stop or restart of ask-recovery.service under systemd can reboot the board.**

  **Where:** `integration/systemd/ask-recovery.service`: `TimeoutStopSec=1s` with
  `OnFailure=ask-recovery-reboot.service`, whose `SuccessAction=`/`FailureAction=` is `reboot-immediate`.

  **Why it matters:** `systemctl stop` or `restart` signals the unit's whole cgroup and SIGKILLs what is left a
  second later. A child sleeping uninterruptibly outlives both: since A466 the RTNL waiter (never killed by design,
  queued in `rtnl_lock()` for as long as RTNL is busy), before it the probe child the parent had already killed,
  and a backend reader queued for cdx's transaction (`ft_status_show()`). The stop then times out at the final
  SIGKILL, the unit is marked failed, OnFailure runs `recovery-failed` and reboots at once: an operator's restart
  costs a reset and a recovery attempt. Pre-existing; A466's waiter makes it likelier. From the unit files, not run.

  **Fix direction:** `KillMode=process` for the monitor (the probe bounds its own children, and the waiter has to
  outlive the probe anyway), or reboot only on the monitor's own failure -- its exit status or a watchdog timeout
  (`$SERVICE_RESULT` in an `ExecStopPost=`, or the monitor starting the reboot unit itself) -- not on any failed
  stop. Keep a hung monitor rebooting. Then a host check: the unit stops cleanly with a D-state child.

- [ ] **A496 — an unprivileged user can still hold RTNL 30 s and so cost a reset and a recovery attempt.**

  **Where:** the health probe's RTNL check (`FT_HEALTH_RTNL_MS`, `flowtable/src/health.c`). Since A466 one request
  stays outstanding and fails the probe once it has waited 30 s; it waits for the sum of the RTNL holds queued
  ahead of it, short ones included.

  **Why it matters:** with `CONFIG_USER_NS=y` (meta-ask, OpenWrt) any local user can make a user and network
  namespace and keep RTNL 30 s behind: ~10k tasks (systemd's default user `TasksMax`) each looping cheap
  `RTM_NEWLINK`/`RTM_DELLINK` at ~3 ms a hold, or one long hold -- `cleanup_net()`'s `default_device_exit_batch()`
  unregisters every device of a dying namespace under a single RTNL hold, each through ASK's netdev notifiers.
  Three such misses reset the board and spend one of three recovery attempts; once spent, offload stays off until
  the day-up retry. A466 raised the bar from 5 s (each probe stacking behind the last) to 30 s of board-wide RTNL
  latency; it did not remove it. From the code, not measured.

  **Fix direction:** a kernel patch (both lines' series) exporting how long RTNL's current holder has held it, as
  cdx's `flowtable_hold_ms` does for the transaction, so the A411 one-holder rule applies to RTNL too and a queue
  of short holds reads as progress. That covers only the queue: a single long hold (`default_device_exit_batch()`)
  still fails at whatever bound one holder gets, which stays a policy choice. Consumer mitigation meanwhile: disable unprivileged user namespaces on Armbian
  and OpenWrt images where nothing needs them (`user.max_user_namespaces=0`, which stops root's too, or a kernel
  without `CONFIG_USER_NS`).

- [x] **A499 — since A471 a standard frame was charged its 10.5 KiB jumbo buffer: a local socket got ~0.14 of its buffer.** A
  1,920-byte standard pool beside the jumbo one; a spill count reseeds it when FMan falls back (_:/^sdk_dpaa: receive a standard frame/_).

- [x] **A491 — WireGuard's fast-path AEAD self-test never ran its general-register branch past 128 bytes.** It now runs
  both at every length, never takes one it could not run, and zeroes the computed tag and tail (_:/^wireguard: test both/_).

- [x] **A490 — any user could hold up cdx's batched jobs by reading `/proc/cdx_wireguard` in a loop.** Its read takes
  the transaction, so each batch waited its 100 ms for the reader; now mode 0400 (_:/^cdx, wireguard: make the device counters root's/_).

- [x] **A485 — an HTB rate or ceil CEETM cannot hold was shaped at what was left of it.** Past ~16 Gbit/s the token
  rate's 11 bits narrowed it (20gbit shaped ~3.6), past 2^61 B/s `* 8` wrapped; both refused (_:/^cdx: refuse an HTB rate/_).

- [x] **A484 — on 6.12 an inbound SA behind an XFRM interface could be offloaded and paired with a flow.** Refused
  on add as 6.18's core does; one an update gives an if_id is never newly paired (_:/^flowtable: keep inbound SAs with an if_id/_).

- [x] **A483 — a UI reading OpenWrt's recovery state could find it empty: ask-recovery rewrote it in place.** Now
  replaced whole by rename, at the script's own path, 0644 (_:/^recovery: replace the OpenWrt state/_).

- [x] **A482 — `ask-flowtable status` printed a non-UTF-8 port name raw, which is not JSON text.** UTF-8 passes as
  it is; other bytes become `\udcXX`, which surrogateescape reads back exactly (_:/^flowtable: keep status JSON UTF-8/_).

- [x] **A481 — a tc police rate past 2^32 Kbit/s was narrowed into the profile.** `rate 4294967297kbit` metered at
  1 Kbit/s; byte, peak and packet rates that do not fit are now refused (_:/^cdx: refuse a police rate/_).

- [x] **A480 — a multicast root's early failure returned an uninitialized result.** One that read as the full bucket
  went unlogged as capacity; every way out before the add now says FAILURE (_:/^cdx: say FAILURE from a multicast root/_).

- [x] **A479 — netconsole on a DPAA port polled QMan portals that were another CPU's, or unset.** netpoll's budget-0
  poll now leaves the portal alone; no poll controller under the portal's NAPI (_:/^sdk_dpaa: keep netpoll off the QMan portals/_).

- [x] **A478 — cdx's timer tick took the control mutex unseen by `flowtable_hold_ms`.** A tick that kept it read as a
  free transaction, passing the probe for ever; it and module init now take the transaction (_:/^cdx: time the timer tick/_).

- [x] **A477 — an nft `flags offload` netdev chain bound cdx's police block callback.** A later tc clsact on the
  port then failed busy; only binds naming a qdisc (tc's) are taken now (_:/^cdx: bind filter callbacks for tc/_).

- [x] **A476 — one accepted frame admitted a bridged MAC pair, whose entry then carried what the bridge rules drop.** Pairs
  now stay in software under any nft bridge chain or a br_netfilter IP hand-off (_:/^cdx: carry a bridged pair only where/_).

- [x] **A310 — cdx's clsact police/DSCP block callbacks could outlive the module, on a failed init or an unload.** tc
  is served only once init can no longer fail, and each bound callback pins the module (_:/^cdx: let no tc filter/_).

- [x] **A474 — WireGuard receive steers outlived their peer, endpoint and listen port; a failed one never retried.** Taken
  out within a second, retried with backoff, own congestion group; per-steer policer declined (_:/^cdx, wireguard: take a receive steer out_).

- [x] **A473 — a decrypted packet carrying a flow's header behind another IP header reached the flow's offloaded entry.** The
  offline port's TCP/UDP keys now end with the first IP header's protocol; such packets go to Linux (_:/^cdx: key a decrypted frame/_).

- [x] **A472 — WireGuard's sealed upload and a tunnel's hardware insert skipped the router's output and postrouting.** Both
  now ask patch 148's walks of the outer packets, conntrack-aware, fail-closed (_:/^cdx, wireguard: keep outer packets_).

- [x] **A471 — a received frame was charged its length, not the 10.5 KiB buffer it pinned.** Incomplete fragments held
  10-14 times the reassembly limits; the buffer is charged, a frame up to 256 bytes copied (_:/^sdk_dpaa: charge a received frame/_).

- [x] **A470 — the FMan's sysfs register dumps were anyone's, and raced host commands on their registers.** KeyGen and
  policer dumps now run with no command in flight, root only, their waits bounded (_:/^sdk_fman: make the sysfs register dumps/_).

- [x] **A469 — a route, policy, SA or device event walked every offloaded flow under ft_watch_lock, bottom halves off.**
  Device and SA records now link their flows; route and policy changes are noted and matched by the retire worker (_:/^cdx: reach the flows a dependency change/_).

- [x] **A468 — LAN join/leave churn plus distinct-source multicast held the bridged worker in its drain.** A pass drains
  what the ring held; a membership forgets only its group's slots (_:/^cdx: keep the bridged learner deciding/_).

- [x] **A467 — past its cap the routed learner re-dumped every MFC entry under RTNL after each retirement.** Groups
  indexed by entry, a capped resync once per 5 s, other tables unfollowed, 2048 events a run (_:/^cdx: bound what a daemon/_).

- [x] **A466 — the health probe failed a busy RTNL as it would a dead one.** A late probe asked again behind the
  request it killed; one now stays outstanding, failing at 30 s unanswered: a higher bar, not a cure (A496) (_:/^flowtable: fail the health probe on an RTNL/_).

- [x] **A465 — a matchall police and the IPsec local-address check found a port by its boot-time name.** After a
  rename they reached another port's limiter or addresses; both now resolve the port by device (_:/^cdx: find a port by/_).

- [x] **A464 — tc offload served a DPAA port in any network namespace.** A user-namespace root holding a moved port
  could exhaust FMan-wide policer, DSCP and CEETM pools; hardware tc is now init_net-only (_:/^cdx: serve hardware tc/_).

- [x] **A463 — an XFRM-interface policy retired every hardware flow, and a marked one blocked all admission.** No
  admission lookup selects an `if_id` policy, so neither happens now (_:/^flowtable: ignore xfrm interface/_).

- [x] **A462 — WireGuard offload skipped software tc and netdev chains on its ports and wg0.** cdx copies the tc sample
  per port, fail-closed, and asks the chains itself (_:/^cdx, wireguard: keep the fast path off a port tc_).

- [x] **A461 — a LAN host's chosen MACs made bridged FDB events walk up to 4096 pairs under the bridge's lock.** Now one
  record per station takes the event, the worker marks pairs; hashes seeded; a port holds half (_:/^cdx: bound what a LAN/_).

- [x] **A460 — a matchall police on a PPPoE WAN dropped every frame of the session.** Its L3 count had no IP header
  (the soft parser ends PPPoE there); the port's profile counts from Ethernet, flower stays L3 (_:/^cdx: count a port's police/_).

- [x] **A459 — ask-flowtable did not build where the compiler predefines `_FORTIFY_SOURCE` (Ubuntu).** Six ignored
  write()/fgets() results now checked; host test builds it fortified (_:/^flowtable: check what write/_).

- [x] **A458 — attaching an HTB tree stranded what the port's plain queues held, for the tree's life.** Now sent
  once the entries are rebuilt; a failed attach no longer latches the port dead (_:/^cdx: send what a tree's switch_).

- [x] **A457 — WireGuard offload stranded its frames on a port an HTB tree took.** Its port check sat under a
  CEETM option no build has, and the seal asked only once a second; both now ask per packet
  (_:/^cdx, wireguard: keep the fast path off a port a hardware qdisc owns_).

- [ ] **A456 — a WireGuard receive steer went in 7.6 s and 10.2 s after its tunnel's first sealed frame.**

  **Where:** the steer worker (`cdx_wg_steer_work_fn()`, `cdx/cdx_wg.c`), which installs each tuple a seal noted
  (`cdx_wg_steer_note()`) under the control transaction. Until the entry is in, the peer's packets take the miss
  path (one Ethernet queue, the exception policer, the stack's UDP input) instead of the steer queue.

  **Why it matters:** `flowtable_wireguard::test_rate[4T-upload]` failed twice, both on one 6.18 KASAN boot, in
  full suites (tests 149 and 309): two tunnels' steers went in 7.6 s after the others, then one 10.2 s after
  (1 of 68,862 of its packets through cdx). It passed in four other full suites, in 90 runs of the rate cases
  alone and in two replays of the failing orders with the worker timed: note to worker start at most 451 ms,
  its wait for the transaction at most 1,011 ms, no single hold over a second. Ruled out by code and by the
  fixture: a stale slot or a device at a reused address (every registration is released between cases),
  a lost note, a full table. The worker predates the NAT64 branch (f138f4e6).

  **Done so far:** the worker is queued unbound rather than on the noting CPU, whose softirq can keep a bound
  worker off it (the shape A402 measured for flow retirement), and a steer that goes in more than a second
  after its first seal is logged with how long it took.

  **Next:** on a recurrence that log gives the delay; time the worker's wait for the transaction then (its
  holder's call site and duration), to tell a held transaction from a starved worker.
- [ ] **A455 — TCP into a WireGuard device above its MTU without DF waits in the fragment pool, outside its budget.**

  **Where:** a receive port's entry into a WireGuard seal queue (`create_enque_hm()`, fragmentation enabled), for TCP,
  which the MTU bound exempts (`ft_mtu_carried()`); the seal queues' bound, `CDX_WG_QUEUE_FRAMES` (`cdx/cdx_wg.c`).

  **Why it matters:** an IPv4 segment above the device's MTU (1420 by default) without DF is fragmented by the
  microcode into the fragmenter's 512 buffers, and the fragments wait in the seal queues under a 1024-frame bound
  sized for Ethernet-pool frames. A seal drain slower than the arrivals can hold every fragment buffer, and
  fragmentation fails for every other direction until it drains: transient, not a leak, but the same budget mismatch
  A453 refused for the offline port's entries. Rare, since TCP almost always sets DF. Found by A453's review.

  **Next:** measure first: non-DF TCP segments above 1420 through an installed WireGuard direction, counting the
  fragments sealed and the fragment pool's low point. Then either bound the seal queues' fragment-pool frames by a
  share of that pool, or set `FRAG_DISABLE` on WireGuard egress entries and prove that the seal's `-EMSGSIZE` slow
  path delivers an oversized segment as Linux's own path would.
- [x] **A454 — an empty receive pool stayed empty, and said nothing.** The driver's pool watch now logs a dry pool
  and puts back what its counts hold, on the same boot (_:/^sdk_dpaa: refill the receive pool when it runs dry_).
- [x] **A453 — an offline port's entry into a WireGuard or VAP queue lost a buffer per frame.** Its `rspid` copied each
  frame; without it the frame waits outside its pool's budget. Refused (_:/^cdx: no CPU egress from an offline port_).
- [ ] **A452 — A202's zero-payload fragments do not reproduce; the bound on non-TCP into a smaller path may be stale.**

  **Where:** `ft_mtu_carried()` and `ft_detours()` (`cdx/ask_flowtable_core.c`), and the offline-port detour
  (A385).

  **Why it matters:** the bound keeps IPv4 non-TCP directions into a smaller path in software, or on the detour,
  because A202 measured all-zero payloads in microcode fragments of port-received frames. If the microcode
  fragments correctly, IPv4 UDP into a PPPoE or tunnel uplink, or from a jumbo LAN, could fragment directly in
  hardware, without the detour's second pass or its exclusions (sessions, tunnels, jumbo ports). IPv6 stays in
  software regardless: a router may not fragment it.

  **Measured 2026-11-19** (stock 210.10.1, 6.18 test image; one patterned UDP datagram with DF clear per shape,
  reassembled and compared byte for byte, with an unfragmented control beside each):
  - Every payload came back byte-identical in 8 shapes:
    - hairpin eth4: plain NAT, NAT-PT 4to6, 6o4, PPPoE;
    - eth3→eth4: SNAT, into a PPPoE session and into a 4o6 tunnel (A202's own two shapes);
    - a 9000-byte frame into 1500 (A316's shape).
  - Restoring the pre-`b957f822` fragment pool (2048 × 1500 B) changed nothing.

  **Cause of A202's zeros:** unknown. Lead: the SDK's port-ICID fix landed the day before A202's commit, so its
  image may have run the fragmenter's DMA with zeroed ICIDs.

  **Next:** either bisect against a September image, or accept today's measurements. In both cases a full suite
  must pass before the bound is relaxed, for IPv4 only. The `cdx.xlat_test` hook the shapes above were installed
  through is gone: its successor, `ask_xlat_test.ko`, admits translated sessions through the adapter only, and
  admission applies this very bound, so re-measuring needs a hand-install path for plain directions again.
- [x] **A451 — CEETM teardown drained portal messages, whose callbacks take spinlocks, from an IPI.** Each portal
  CPU's worker syncs it now; 6.18's lockdep flags a drain from an IPI at once (_:/^cdx: sync CEETM portals from_).
- [x] **A450 — removing a port took the SDK QMan `cgr_lock`, a plain spinlock, in an IPI.** Lockdep's raw-nesting
  check (6.18) reported it; `cgr_lock` is raw now on both lines, as mainline did (_:/^qbman: take the congestion_).
- [x] **A449 — on 6.18 a TCP tuple reopened right after its close stayed in software.** Its closing flow, handle
  invalid, let the SYN past to a stale conntrack; now handed back first (_:/^netfilter: hand a closing TCP flow back_).
- [x] **A448 — the flowtable GC held its CPU while a route change retired thousands of flows.** Softirqs ran inside
  its unpreemptible walk at every TCP teardown (6.18) and interrupt exit, for up to 23 s; walks now batch them and the
  GC sleeps between batches, on both lines (_:/^netfilter: let flowtable walks give softirqs_).
- [ ] **A447 — a frame in flight when its SA is deleted can still be handed to SEC by handle.** Where: patch 040's
  output path in `xfrm_output()` (both lines): transport mode reaches it through `xfrm_output_one()`'s early `goto
  resume`, tunnel mode through `xfrm_dev_sec_output()`, with no `km.state == XFRM_STATE_VALID` check, unlike the input
  path (`xfrm_input.c`, `xfrm_state_sec_only()` callers). Why it matters: a frame on a stale bundle is encrypted
  under a state being torn down. Mitigated by cdx's `SA_DELETE` gate (`control_ipsec.c`), rotating handle
  allocation and `xfrm_bundle_ok()` revalidating `km.state`, so only frames already in flight. From review, not seen.
  Fix direction: drop them as `XFRMOUTSTATEINVALID` in the bundle-check block, as the software path does.
- [x] **A446 — 6.18 refused SEC-owned SAs' frames with IPv4 options and pre-empted ASK's bundle check.** Upstream's
  core checks now leave both to SEC for a state it owns, as 6.12 did (_:/^xfrm: leave SEC's own SAs' headers_).
- [x] **A445 — 6.12 lacked upstream's flowtable GC fix for pending offload work.** 6.12.113's fix, its two
  prerequisites and their two follow-ups were carried as patches 001-005 until 6.12.118 (_:/^netfilter: carry 6.12.113's flowtable_).
- [ ] **A444 — a DHCP renewal's unicast ACK was lost once on its way to the DUT.** Seen once on 6.18.63 (KASAN),
  `flowtable_dhcp::test_renewal_and_address_change` in the full suite after `flowtable_masquerade`: udhcpc sent its
  T1 renew to the server, dnsmasq logged the DHCPREQUEST and its DHCPACK, and the DUT's client never saw the ACK,
  while the case's offloaded UDP stream crossed the same WAN port (VLAN 3900) with no loss. The client's next try
  comes 22.5 s later, past the case's 75 s window. Alone, and replayed after `flowtable_masquerade`, it passed. Why
  it matters: a datagram for the DUT itself dropped while hardware forwards beside it would be a receive-path loss
  no counter has shown. Next: on a recurrence, `ip -s link`, `ethtool -S` and the port's discard counters for eth4
  and eth4.3900 around the renew, and a `tcpdump -w` under `timeout` on eth4 during the renewal window, to tell the
  switch from the DUT.

- [ ] **A442 — under WireGuard upload, QMan stopped answering a CPU's portal.** Seen once on 6.18.63 (KASAN),
  `flowtable_wireguard::test_rate[1T-upload]` after nine `mcast_e2e` cases (1 of 3 tries). The test's iperf had
  stalled from ~426 s; at 456 s CPU 0's HC enqueue found its ring full; at ~461 s CPU 3's accepted HC sync went
  unanswered, and so did a QUERYFQ_NP on CPU 3's portal for 287 s and more, with ERR_ISR 0 and ~524k free PFDRs.
  No WireGuard ORP enqueue waited 5 ms (no "rx order ... lost"), so frames had likely stopped arriving by then.
  Why it matters: offload and the datapath stop until a reboot; the HC description no longer waits on QMan for
  good, but that portal's next ordinary management command still would. Lead (from review, unproven): QMan
  stuck walking the steer queue's order restoration point (`orprws=5`, a 1024-frame window, auto-advance;
  `cdx_wg_rxq_create()`); the ~200 us all-rings-full stall measured before fits one walk of that list, and the
  queue's FQID 0x809a had been freed ~2 s before it was reused, so stale ORP state is a candidate trigger, as is
  a hole sent under the steer queue's own FQID. Next: on a recurrence, the HC timeout line says whether QMan
  answers and what each CPU's enqueue ring holds (all non-zero and no answer: a global stop); print the ORP
  fields (bounded query) right after the steer queue's `qman_init_fq()`; A/B a smaller window. On a silent QMan
  read only debugfs `query_fq_np` (gives up after 10 ms): the other debugfs queries (fq, wq, cgr, congestion,
  ceetm) still wait without bound, also for a timed-out query's late answer; bound them with this work, and give
  `cdx_wg_enqueue()` a ratelimited line when its 1 ms runs out (it counts only `dropped`/`tx_fail`). Whether 6.12
  can do it too is unknown (same code).

- [x] **A441 — `test_restart_budget_waits_in_software`'s second window armed a fault nothing tripped.**
  `Rig.clear_ct()` returned before the flowtable's GC retired the connection's entries, so the next admission saw
  the dying ones; it now waits for them, and a budget wait on an earlier case's window that ends sooner is let run
  out first (status `restart_budget_ms`) (_:/^tests, cdx: wait out a deleted connection's entries_).

- [x] **A440 — 6.18's software flowtable wrote an unresolved neighbour's address into NEIGH frames.** An entry not
  `NUD_CONNECTED` now goes through the neighbour's output, as `neigh_xmit()` did (_:/^netfilter: flowtable: resolve_).

- [x] **A439 — a host-command timeout wedged a CPU in its own diagnostic.** Its QMan queries waited unbounded with
  interrupts masked; they now wait within a bound, a portal's next command takes an abandoned one's late answer
  first, and QMan's silence is reported (A442) (_:/^sdk_fman, qbman: bound the host-command timeout's QMan queries_).

- [x] **A438 — a port's queues to the CPU were bounded by its probe order, not its own share.** Every port's bound is
  now half its own seed (1,280 frames each on the DK), as cdx's forwarding budget is (_:/^sdk_dpaa, cdx: bound_).

- [x] **A437 — with several WireGuard transmit lanes, the peer's sent bytes lost updates.** Every send and the seal
  now add to one atomic `tx_bytes` (_:/^wireguard: count a peer's sent bytes atomically_).

- [x] **A436 — offloaded WireGuard frames were miscounted.** The seal added the outer headers to the peer's sent
  bytes and never counted the device's TX, and the seal and open summed peer bytes from several CPUs without
  atomics; both ends' `ip -s link` and `wg show` now agree per tunnel
  (_:/^wireguard, cdx: count offloaded frames as WireGuard does_).

- [x] **A435 — a WireGuard egress ignored Netfilter's destination words.** They must now be zero, as for a ppp
  device (_:/^wireguard, cdx: count offloaded frames as WireGuard does_).

- [ ] **A434 — a QMan portal's interrupt can be moved off its CPU.** Where: the portal IRQs in
  `drivers/staging/fsl_qbman/qman_high.c` are requested without `IRQF_NOBALANCING`. Root or irqbalance can retarget
  one; the portal's NAPI then drains that portal from another CPU, without the stash-destination (SDEST) update the
  CPU-hotplug path makes, and the portal's cache-enabled region is mapped non-shareable, so DQRR reads can be stale.
  Why it matters: lost or corrupted dequeues on any box running irqbalance (an OpenWrt package). From review only, not
  reproduced. Fix direction: request portal IRQs with `IRQF_NOBALANCING`, and confirm on the rig that writing a
  portal IRQ's `smp_affinity` is refused.

- [ ] **A433 — netpoll polls a DPAA port's per-port NAPIs, whose portal is NULL.** Where: `dpaa_eth_poll()` and
  `dpaa_eth_poll_controller()` in `sdk_dpaa/dpaa_eth.c`, reached from netpoll's `poll_napi()`. With
  CONFIG_FSL_ASK_QMAN_PORTAL_NAPI the per-port NAPIs are never scheduled, so their `np->p` is never set (the only
  setter's callers are compiled out); `poll_napi()` still calls each one's poll with budget 0 on whatever CPU, which
  runs `qman_p_poll_dqrr(NULL)`, and the poll controller uses the same `np->p`. Why it matters: an oops whenever
  netconsole's transmit path is busy; needs root and netconsole (not in the meta-ask defconfig or OpenWrt's generic
  config; kmod-netconsole is installable). Predates the flowtable port; found reviewing the busy-poll fix. Fix
  direction: return 0 for netpoll's budget-0 pass, and have the poll controller drain the CPU's affine portal with
  DQRI masked.

- [x] **A432 — the cdx timer thread held an idle router's load average at 1.0.** Its 100 ms tick slept
  uninterruptibly; it now waits in TASK_IDLE (_:/^cdx: wait out the timer tick outside the load average_).

- [x] **A427 — the IPsec restart case's flows were expired under its proof.** The GC judged expiry before the driver's
  report and the case idled ~30 s (_:/^netfilter, tests: expire a hardware flow on its driver's_).

- [-] **A431 — a relayed PPPoE frame processed from the socket backlog may transmit on a freed device.** Wontfix:
  mainline relay mode (PPPOEIOCSFWD), unused on this device, from review only (_:/^ISSUES: close A431_).

- [x] **A430 — the PPPoE hook and transmit read the session's device and id unannotated while the PADT work, release
  and connect changed them.** Both are now marked; the state is volatile and needs none
  (_:/^ppp: mark the PPPoE session fields read without the socket lock_).

- [-] **A429 — a flow the adapter did not carry keeps its old PPPoE session after a redial changes the id.** Wontfix:
  demand only (the default's unit dies and its dst check re-walks), slow path only, mainline's too (_:/^ISSUES: close A429_).

- [x] **A428 — a session dialled on demand ended under a surviving ppp unit, and its flows stayed on the ended
  session.** The unit now announces a channel change, cdx retires its flows and re-checks a session at admission,
  and the walk defers while none is up (_:/^ppp, cdx: carry a session dialled on demand across its redial_).

- [x] **A426 — a flow whose walk reached a port the flowtable did not list yet stayed on its logical device.** The flow
  records the port, and the port joining the table retires it; a tunnel whose outer route fails caches nothing
  (_:/^netfilter: retire a flow cached above a port that joins the flowtable_).

- [x] **A425 — a VLAN deleted and created again often never carried offloaded flows again.** Its first packet met the
  client's neighbour unresolved and the flow was cached on the VLAN device, which admission refuses for good; patches
  140/143/162 now cache nothing while a VLAN or bridge neighbour, a tunnel's outer next hop or a bridge FDB entry is
  unresolved (_:/^netfilter: cache no flowtable path while its next hop resolves_).

- [ ] **A424 — the top channel's moves add their starting frames up past SEC's share while a paused port holds the
  rest.** Where: `cdx_htb_implicit_sync()` and the exception `cdx/cdx_htb.c` documents above `CDX_HTB_ETH_FRAMES`.
  Each change that moves a tree's top channel -- a class under the root added above it, or the one holding it deleted
  -- configures queues 0 and 7 on the new top at a frame each; admission leaves the top where it is, so no command is
  refused for them, and sch_htb discards a deletion's return value anyway. While a paused port keeps the tree's queues full, each such move adds two frames the cap
  grows nothing into but cannot take back, and successive moves add up, bounded only by the channels the top can move
  across. A randomized host run (consecutive root-class deletions, LAN port paused) took every tree together 7 frames
  past SEC's share on master and 8 with A421's sharing, where SEC's share is full more often. Why it matters: those
  frames come out of the 128 of SEC's pool left for its own jobs; 32 channels bound it at 64, half of them. Fix
  direction: keep the departing top channel's queues 0 and 7 serving until the new top's start frames fit, or charge
  the moved queues' frames against the next admission and refuse an addition above the top while they are owed; needs
  the A337/A348 paused-port sweep.

- [x] **A423 — class queues a `tc` change gave back, or configured on a full budget, could hold more frames than SEC's
  own reserve.** Safe only while the SoC had 128 class queues; given-back queues are now charged until the port's entries
  are confirmed retired, and a start frame with no room is refused (_:/^cdx, flowtable: raise the QoS ceilings_).

- [x] **A422 — QoS enable and disable shaped channels 0-7 only, and the ingress profile lookup read the first FMan
  whatever it was asked.** Both walks follow the board now (_:/^cdx, flowtable: raise the QoS ceilings_).

- [x] **A421 — thirty shaped leaves on one port got 16 frames of tail drop each beside any second tree.** SEC's share
  is shared by what each tree asks and grown to 2,048: 41 a leaf alone or beside an ISP tree
  (_:/^cdx: share SEC's pool between qdisc trees by what each asks_).

- [x] **A420 — ASK's QoS ceilings sat well below the hardware: 8 CEETM channels, 7 per-flow ingress profiles, 16
  leaves a port.** Channels follow the device tree (32), the FMan-wide profile pool holds 63, a port 64 leaves, the
  class is 23 bits, and the budget is reported (_:/^cdx, flowtable: raise the QoS ceilings_).

- [x] **A419 — the ask-flowtable worker showed as `exe` in ps, top and the kernel's reports.** The supervisor executes
  it through /proc/self/exe; it now names itself (_:/^flowtable: name the worker ask-flowtable_).

- [x] **A418 — bridge VLAN configuration stopped hardware admission globally, and every bridge join raised it.** A
  membership, filtering or protocol change now retires the flows using the device and sweeps its software flows, a
  bridge's on every port (_:/^cdx: retire a device's flows on an upper or bridge VLAN change_).

- [-] **A417 — every nexthop-object event stops hardware admission globally.** Wontfix: netifd creates no nexthop
  objects, and retiring flows is unsafe here, since a resilient group's bucket migration notifies without RTNL or a
  route-cache flush (`nh_res_table_upkeep_dw()`); only per-flow nexthop tracking would do, for FRR users alone.

- [ ] **A416 — removing a device a flow leaves by stops hardware admission globally, and an open Wi-Fi VAP is one.**
  `NETDEV_UNREGISTER` of an `FT_DEV_PORT` falls through to the upper-change latch (`ft_netdev_event()`). A port is any
  bound device or any flow's `rule.in`/`rule.out` (`ft_device_role()`), and an open VAP is an accepted egress
  (`cdx_ft_egress_supported()`), so a VAP that hostapd or `wifi` deletes and recreates flushes every hardware flow on
  the box until the table is recreated. Fix direction: for a device that is not bound, retire only the flows using it,
  as for a non-port device; keep the latch for a bound port's removal. Proving it needs a Wi-Fi client on the rig
  (none attached since 2026-10-11).

- [x] **A415 — an upper-device change on a bound port stopped hardware admission globally.** A bridge join or leave,
  or a VLAN device made or deleted on a port or a flow's device, now retires the flows using it and sweeps its software
  flows as an STP stop does (_:/^cdx: retire a device's flows on an upper or bridge VLAN change_).

- [x] **A414 — every `ip rule` add or delete stopped hardware admission until the table was recreated.** netifd adds one
  per delegated IPv6 prefix whenever the WAN comes up. A rule change now retires every flow as nexthop sync does, both
  re-route their SAs, and the table stays bound (_:/^cdx: retire every flow on a routing rule change_).

- [x] **A413 — an offloaded flow's conntrack counts arrived in bursts every three or four seconds.** cdx now folds every
  entry's counters into conntrack once a second, and Linux asks for none (_:/^netfilter, cdx: fold every hardware flow's counters_).

- [x] **A412 — IPTV bridged between the WAN port's and br-lan's VLAN devices stayed in software, `pending-source`.** A
  bridge port that is a stack of 802.1Q devices, on a port or on a second bridge, is now read down to the ports below; a
  stack it cannot key reads `refused-ingress` (_:/^cdx: carry a bridged group through a bridge port that is a stack_).

- [x] **A411 — the health probe failed a busy transaction as it would a dead one.** A read still waiting for cdx's
  transaction at the deadline now fails only if one holder has kept it that long (`flowtable_hold_ms`), and RTNL is
  asked first (_:/^cdx, flowtable: fail the health probe on a held transaction_).

- [x] **A410 — a peer flow went dark ~9 s at a case's start after a bridged case.** The LAN VM kept the bridge's MAC for
  its gateway; every case now starts with what the VM learned forgotten (_:/^tests: start every case with the LAN VM_).

- [ ] **A409 — an offloaded UDP conntrack is never ASSURED, so a full conntrack table evicts it first.** UDP becomes
  ASSURED only from a packet conntrack sees 2 s after the connection opened (`nf_conntrack_udp_packet()`), and the
  flowtable takes a UDP flow at its first established original datagram, normally well inside that: from then on
  conntrack sees none of its packets, so it stays unassured for as long as it is offloaded (`conntrack -L` shows
  `[HW_OFFLOAD]` without `[ASSURED]` on the rig; a teardown's stack packets assure it). Mainline lets both early-drop
  paths evict unassured offloaded UDP on purpose ("netfilter: nf_conntrack: allow early drop of offloaded UDP conns",
  aimed at act_ct, which keeps a UDP flow in software until it is assured): `early_drop_list()` and
  `gc_worker_can_early_drop()` in `nf_conntrack_core.c` check `IPS_ASSURED` only. So once the table nears
  `nf_conntrack_max` (a scan, a P2P client), every long-lived offloaded UDP stream on the box -- a VPN, a call, a game
  -- is a candidate ahead of every software one, and an eviction tears its flow down and opens a new conntrack. Fix
  direction: assure the conntrack where the flowtable carries the flow, as `nf_conntrack_udp_packet()` would have: a
  carried packet of a replied connection past its `stream_ts` (patch 175's `nf_flow_ct_seen_reply()` sites, plus the
  original direction); then test eviction with a full table on the rig. Low priority: it needs the table exhausted
  (262,144 entries on the DK; a busy home holds a few thousand), when new connections are already being dropped.

- [x] **A408 — a UDP conntrack whose replies only crossed outside it expired at a live teardown.** Carried replies now
  mark it replied, and a live teardown keeps the full timeout (_:/^netfilter: hand back a carried UDP flow's conntrack_).

- [x] **A407 — a burst of deletions dropped most flows' last delta.** Every unlink now reports it through the flow's
  handle, which holds the conntrack; the unbind sweep that recreated flows in a deleted table is gone (_:/^netfilter, cdx: report a hardware flow's last delta through its handle_).

- [x] **A406 — `nf_ct_acct_add()` truncates a hardware stats delta to 32 bits.** Widened to u64 in patch 140, so both
  the read's and the deletion's fold take a delta whole (_:/^netfilter, cdx: count a hardware flow's last delta_).

- [x] **A405 — a hardware flow's counts since its last stats pull were lost at teardown.** DESTROY answers with the
  last delta, which Linux folds, and cdx holds its own retirements' (_:/^netfilter, cdx: count a hardware flow's last delta_).

- [x] **A404 — ask-flowtable rendered its flowtable without `counter`; conntrack accounting stopped at offload.**
  Rendered now, and added in place to an older table (_:/^flowtable: count the flowtable's flows_).

- [x] **A403 — some datapath-restart failures still ended in "reboot required".** A restart now bypasses the classifier,
  the ports forwarding in software until it settles, and retries; nothing is terminal (_:/^sdk_fman, cdx: forward in software while a restart settles_).

- [x] **A402 — retiring thousands of flows after a route change held cdx's control mutex past the recovery deadline.**
  The retirement work stayed on the CPU that first queued it, whose softirq stretched 15 ms batches to a second, and one
  run visited every deferred deletion; now unbound, ≤256 a run. A probe can still wait behind a busy queue: A411
  (_:/^cdx: queue flow retirement unbound_).

- [x] **A401 — a host command timed out in production; offload stayed off until reboot.** Its answer queued behind a WQ0
  exception queue on CPU0; it now leads at WQ0, and a late one reopens the channel (_:/^sdk_fman, cdx: answer host commands first_).

- [ ] **A400 — a 10G MAC at 2500base-x would take a 1G MAC's interrupt and frame-limit slots.** `macdev2enetinterface()`
  (sdk_dpaa/mac-api.c in the SDK copy) gives SPEED_2500 `e_ENET_MODE_SGMII_2500`, whose speed is below 10000, so memac
  files MAC9/MAC10 as 1G MAC 0/1: MAC1's or MAC2's slots (MAC2 is live on the DK). 1000base-x already gets the 10G speed;
  2.5G cannot take the same rewrite, since `SetupSgmiiInternalPhy()` (memac.c) disables AN by matching
  `e_ENET_MODE_SGMII_2500` exactly. Fix direction: pass 2.5G to memac separately from the mode's speed field. Neither
  shipping RCW (0x1133, 0x1333) runs MAC9/MAC10 at 2.5G today.

- [x] **A399 — a 10G receive port can still overflow its MAC FIFO by a few frames under 128 KB TCP records with inbound
  IPsec.** A core streaming memory beside line rate exceeds the DUT's ~5 GB/s; 80 KB FIFOs from free MURAM cut the
  misses ~40%, and no FMan or CCI-400 priority setting helped (_:/^dts: give the 10G receive ports 80 KB_).

- [ ] **A397 — the multicast egress drains rebuild every marked group in one hold, under the RTNL a tc command holds.**
  `ft_mc_egress_drain()` and `ft_mr_egress_drain()` replace each group a port's queues or DSCP map changed under, all
  in one hold of the transaction, and their caller holds RTNL throughout. With hundreds of replicating groups that is
  seconds on the KASAN image, by A312's ~18 ms a group, and RTNL with it: the health probe's RTM_GETLINK and every
  other netlink writer wait. From the code, not measured; it takes an operator's tc or DSCP-map change while many
  groups replicate. Batching the transaction alone would not free RTNL, which the caller holds to know the rebuild
  done. Fix direction: measure first; then rebuild in batches after the tc command returns, the stale groups withdrawn
  to software until rebuilt, or bound how many a port may hold.

- [ ] **A396 — the hardware strip leaves an ECT(0) carried packet ECT(0) under an outer ECT(1).** RFC 6040 §4.2's
  table, and Linux's `INET_ECN_decapsulate()` (`include/net/inet_ecn.h`, `INET_ECN_set_ect1()`), make it ECT(1).
  From the code, not measured: Linux's own encapsulation copies the carried ECN outward, so only a path that
  rewrites ECT(0) to ECT(1) produces the pair. Unlike an outer CE (A372) it cannot go to the CPU wholesale: an
  outer ECT(1) is every frame of an L4S stream. Fix direction: compare the two fields in the soft parser (the outer
  one kept in a GPR across the inner header's schema), if a GPR is free, or a microcode change.

- [ ] **A395 — on the Wi-Fi offline port (10), a TTL or hop limit of 0 or 1 likely still reaches the CPU unmetered.**
  Inferred from the parser, not measured: `ethernetschema`'s offline-port correction exits unconfirmed
  (`cdx_sp.xml`, `$logicalportid ge 9`), so a frame the TTL check then leaves unconfirmed (A370) confirms no header,
  matches no KeyGen scheme and takes KeyGen's default action, a plain enqueue (`fm_kg.c`, `fman_kg_init()`). Its frames
  have crossed the CPU once already, on their way in from the Wi-Fi driver, so a flood costs the CPU there first.
  Fix direction: confirm Ethernet on port 10 as the receive ports do, then measure with the scheme counters.

- [x] **A398 — under any IPsec policy, a flow whose first offer could not be built stayed in software until it expired.**
  The return neighbour still resolving fails the rules; patch 140 retires the generation, so the next packet offers it
  again (_:/^flowtable: offer again a flow whose neighbour was resolving_).

- [-] **A394 — UDP from a jumbo LAN port into a standard path stays in software, not detoured.** Wontfix: a rare setup,
  correct in software; a jumbo flood through the offline port stalls the FMan HC (_:/^ISSUES: A393 and A394 stay_).

- [-] **A393 — a PPPoE download into a LAN path below 1492 stays in software, not detoured.** Wontfix: a rare setup,
  correct in software; the offline port's parser stops at the session (_:/^ISSUES: A393 and A394 stay_).

- [x] **A392 — the transit miss chain costs a bridged pair's 64-byte frames 13-18% (2.06-2.17 vs 2.50 Mpps).** cdx's
  `transit` parameter, off by default, restores 1.0.7's chain; the test image turns it on
  (_:/^flowtable: carry transit tunnels from PPPoE sessions, behind a switch_).

- [x] **A391 — a transit tunnel received in a PPPoE session stayed in software.** The routed three-tuple keys end with
  the PPPoE header's session ID; the way into a session and router SAs stay in software
  (_:/^flowtable: carry transit tunnels from PPPoE sessions, behind a switch_).

- [-] **A390 — the multicast learners' br_netfilter walks are coarser than needed.** Control-plane cost and a 5 s
  software blip at most; the routed learner may carry a bridged-source group for up to 5 s after br_netfilter loads,
  until any rule change. 1.0.7 never consulted the firewall for multicast. Wontfix.

- [x] **A389 — with br_netfilter loaded (Docker loads it), bridged multicast stayed in software.** A bridged flow is
  asked what the IP hooks br_netfilter hands it to do to its stream, as routed groups are, and its `input` hook counts
  nowhere (_:/^flowtable: carry bridged multicast past br_netfilter_).

- [x] **A388 — under br_netfilter, fw4's `flow add` took bridged connections into a flowtable that never carried
  them.** Patch 173 skips a packet whose route is br_netfilter's placeholder
  (_:/^flowtable: keep bridged connections out of the software flowtable_).

- [x] **A387 — with br_netfilter loaded (Docker loads it), no flow leaving through a bridge was offloaded.** Routed
  flows now ignore its hooks, and a bridged pair is carried once a frame of it has passed them all
  (_:/^flowtable: carry bridged traffic past br_netfilter_).

- [x] **A386 — transit ESP, GRE, IPIP and 6in4 were forwarded in software.** The flowtable carries them untranslated
  (patch 174), the adapter keys them on address pair and protocol, and tunnel frames' TCP/UDP misses reach that key
  (_:/^flowtable: carry transit ESP and IP tunnels_).

- [x] **A385 — UDP into a smaller path stayed in software: Rx-port microcode fragments carry zero payloads.** IPv4 UDP
  detours through offline port oh@4, whose fragments are whole (_:/^flowtable: carry UDP into a smaller path through an offline port_).

- [x] **A384 — a bridge whose port is a VLAN device (`br-lan` over `eth0.10`) kept every flow and station pair through it
  in software; 1.0.7 offloaded them.** The walk finds the bridge's port from below and descends from it, the
  bridged learner does the same, and patch 109 lets the port's MAC take the second tag such a port carries
  (_:/^flowtable: carry bridges whose port is a VLAN device_).

- [x] **A383 — a bridged pair the learner refused was asked of the bridge again every second it carried traffic.** A
  refusal now holds for at most ten seconds, as auto_bridge parked a pair CMM denied, unless an FDB event for either
  station, a port's or the bridge's change, a binding, a datapath restart or the colliding pair's retirement clears it
  first (_:/^flowtable: hold a refused bridged pair_).

- [x] **A382 — the bridged unicast learner retired and listed its pairs in one pass under the control mutex.** Its
  walks now go a batch per hold of the transaction, as routed retirement does (A327), and its `/proc` rows are records
  of their own (_:/^flowtable: walk the bridged pairs a batch at a time_).

- [x] **A381 — two stations on two LAN ports talked through the CPU; 1.0.7 switched them at line rate.** The bridged
  unicast learner installs each station pair in the ingress port's Ethernet table (_:/^flowtable: switch bridged station pairs_).

- [x] **A380 — three reboots inside a healthy hour, or three power cuts, turned hardware offload off for good.** A
  healthy shutdown refunds its attempt and a spent budget retries after a day up (_:/^recovery: refund healthy shutdowns_).

- [x] **A379 — a connection marked by mwan3 or pbr was never offloaded; 1.0.7 offloaded it.** The operator now names
  route-only bits, admitted and carried nowhere (_:/^flowtable: admit marks that only select a route_).

- [x] **A378 — an offer that lost `rtnl_trylock()` was waited for with no traffic to re-offer it.** Flaky
  `test_qinq`/`test_tcp` (`busy=2`, no flows); the helpers now keep sending (_:/^tests: keep sending while admission is awaited_).

- [x] **A377 — a station behind any br-lan port but the one whose address the bridge took got no hardware download.**
  Each direction now carries the source Linux sends with (_:/^cdx: carry each direction's Ethernet source_).

- [-] **A376 — a new UDP flow's first requests were lost once before the DUT counted them.** Not reproduced in 23
  runs since; `snat_warm()` keeps recording both ends' path counters on a failed warm-up (_:/^ISSUES: A375 and A376_).

- [-] **A375 — after a bridge bounce, a routed IPv6 IPTV group was once never carried again.** Not reproduced in 16
  runs since; `_ride()` keeps recording the row and both learners' tables on a timeout (_:/^ISSUES: A375 and A376_).

- [ ] **A374 — a remark under a `tclass inherit` 4o6 tunnel changes the outer codepoint when the flow is offloaded.**
  The hardware remarks the carried header before its insert copies it outward, so both leave at EF
  (`flowtable_tunnel.py::test_inherited_traffic_class_after_remark`). Linux's insert copies the carried codepoint
  first and the remark runs later, at the port's queue selection (`cdx_htb_select_queue()`): measured, AF11 requests
  through the same tunnel left Linux with the outer header at AF11 and the carried one at EF. So the outer codepoint the
  upstream sees moves at offload, the switch the remark design exists to prevent (docs/flowtable/qos.md, "The
  software path remarks too"). Fix direction: remark in software before the encapsulation, for example from an egress
  hook on tunnel devices, which both the forward path and the software flowtable reach.

- [ ] **A373 — a 4o6 tunnel with no configured flow label sends label 0 from hardware; Linux labels it.** Linux's
  ip6_tnl asks `ip6_make_flowlabel()` for a label: from the frame's hash where one is set (RPS sets it), otherwise from
  the tunnel's outer keys -- measured 0x7f1f9 for two different flows on the test image, which has no RPS. The insert
  template carries `p->flowinfo`'s label, zero (patch 143's `ip6_tnl_fill_forward_path()`), so the outer label changes
  when the flow is offloaded and an AFTR's ECMP gets no entropy from it (RFC 6438). A configured label is reproduced
  (`test_fixed_marking`). Fix needs a decision: one label per tunnel computed as Linux does without a hash, or one per
  flow from the inner tuple (RFC 6438), which matches Linux only where RPS hashed the frame.

- [x] **A372 — the hardware strip ignored an outer CE mark.** The soft parser leaves a 6o4 or 4o6 frame under an outer
  CE to Linux's RFC 6040 decapsulation, through the punt meter (_:/^cdx: leave an outer CE on a tunnel frame to Linux_).

- [x] **A371 — a `dscp inherit` 4o6 strip added the whole outer traffic class to the carried TOS.** Microcode copy, ECN
  bits and all; that strip is now Linux's (_:/^tunnels: prove the outer marking on the wire_).

- [x] **A370 — soft-parser punts that assigned `$nia` the enqueue bypassed the devlink punt meter.** They assign only
  `$hpnia` now, as TCP control does, and meet it (_:/^cdx: meter what the soft parser hands the CPU_).

- [ ] **A361 — the LAN port's FMan receive path filters a few minimum-size frames that arrive whole.** Seen by
  `flowtable_nat_throughput.py::test_packet_rate`: one paced NAT'd UDP flow of 64-byte frames at 1.9 Mpps lost 3-16 of
  6,000,000 frames, and 9 Mpps of overload ~8,700 of ~9.9 million the MAC passed, each counted in the receive port's
  `port_rx_filter_frame` (`/sys/devices/platform/soc/1a00000.fman/1a90000.port/statistics/`) while the mEMAC reports
  no RERR and the port no `port_rx_bad_frame`. 128-byte frames lose none below the ceiling, and under overload exactly
  the MAC's cut-short RERR frames. Counted, not silent, and inside the gate's 1e-4 loss share, so not a release
  blocker. Those paced samples predate the NIC queue rate cap: pktgen's average rate did not bound its catch-up bursts.
  Next: move the filter's bits from the RX port's discard mask (`fmbm_rfsdm`, BMI +0x68) to its error-enqueue
  mask (`fmbm_rfsem`, +0x6C) so those frames reach `priv_rx_error_dqrr` with their FD status, then tell a parse or
  KeyGen error at minimum length from an FMan resource limit.

- [x] **A369 — IPv4 packets with options, and IPv6 ones with hop-by-hop options, rode entries Linux would refuse.**
  The parser punts them, but hop-by-hop on the offline port, whose key refuses it, A473 (_:/^cdx: leave every IPv4 packet with options_).

- [x] **A368 — inbound tunnel ESP behind outer IPv6 extension headers or IPv4 options was never decrypted.** The submit
  gives SEC the outer header's length; IPv4 UDP behind options goes to the CPU (_:/^ipsec: describe a tunnel frame's outer header_).

- [x] **A367 — FMan dropped frames whose headers ran past byte ~158, counted only as filtered.** Its parser reaches
  256 − 96 (DTS FOF) bytes; documented as a limit, now counted in `rx_dropped` (_:/^ipsec: describe a tunnel frame's outer header_).

- [x] **A366 — transport headers past FMan's parse reach were dropped after SEC numbered them.** The bound is 132
  bytes, measured (A367), not the 256-byte window (_:/^ipsec: describe a transport frame's header to SEC both ways_).

- [x] **A365 — a transport packet with TTL or hop limit 1 was freed after SEC.** The offline port's check spares ESP
  (_:/^ipsec: describe a transport frame's header to SEC both ways_).

- [x] **A364 — inbound transport ESP behind IPv6 extension headers or IPv4 options was never decrypted.** The stack's
  submit describes the header; options reach the CPU (_:/^ipsec: describe a transport frame's header to SEC both ways_).

- [x] **A362 — IPv6 multicast looped back to a DUT socket on the oif was dropped above 76 bytes.** ip6mr's hop-limit
  rewrite left a stale `CHECKSUM_COMPLETE`; patch 170 keeps it valid (_:/^ipv6: keep a looped multicast copy_).

- [x] **A360 — a multicast group's replace leaked a displaced listener entry for good when its record could not be
  made.** The barrier now comes first; only what it fails to prove is parked (_:/^cdx: free a replaced chain its barrier proves gone_).

- [x] **A359 — an unlink the quarantine could not record for want of memory was owed no barrier.** It now counts as
  pending until one completes (_:/^cdx: keep the barrier an unrecorded unlink is owed_).

- [x] **A358 — the destroyed-tree test's WAN capture missed leaks after a bridged multicast case.** Test bug: the switch
  learned the LAN VM's MAC on the DUT's port for ~6 min; the capture now points it at this host first (_:/^tests: point the switch at this host_).

- [x] **A357 — a port's released channels and DSCP map could serve another port before its unlinks were proven.** The
  egress drain now holds until a barrier proves every unlink gone and no latch is live (_:/^cdx: release a port's hardware only once a barrier proves_).

- [x] **A356 — the stalled-port pool test passed whether or not the pause took hold.** Test bug: every case of the file
  now requires most of the flow refused at the paused port before its own checks (_:/^tests: require the pause to hold in every stalled-port case_).

- [x] **A355 — a close of many connections could outlast the caller's 60 s.** The peer's closes held 32 slots each
  for their whole wait; they now start 32 every 5 ms and are waited for together (_:/^tests: start a peer's closes in batches_).

- [x] **A354 — a port's transmit counts counted twice what was still queued when CDX took it.** Where they start
  leaves out what QMan holds for the port, read standing still (_:/^cdx: leave what is still queued out of where transmit_).

- [x] **A353 — the capacity test's last close outlived its 30 s.** Test bug: the peer closed ~8,300 TCP connections at
  once, and their FINs and lockstep retries burst through the punt path; it now closes 32 at a time (_:/^tests: close a peer's connections a few at a time_).

- [x] **A352 — line-rate bursts overflowed the 10G receive MACs' FIFOs, dropping frames no counter saw.** The 10G receive
  ports get 48 KB FIFOs, and the MAC's own drops count in `rx_missed_errors` (_:/^dts: give the 10G receive ports room_).

- [x] **A351 — counter reads and deletions for a port that does not own the flow took the backend transaction.** Patch 140
  names each direction's ingress for every command, and the other ports' visits are answered before it (_:/^cdx: answer other ports' visits without the transaction_).

- [x] **A350 — a destroyed hardware qdisc's multicast replicas could leave by the port that claimed its channel next.**
  A torn-down tree's channels stay held for its port until its entries are retired or rebuilt (_:/^cdx: hold a torn-down qdisc's channels for its port_).

- [x] **A348 — a hardware qdisc's class queues could hold more of SEC's pool than their budget.** Each queue is charged
  what it holds where that is more, and growth waits for it to drain (_:/^cdx: charge a qdisc's class queues what they hold_).

- [x] **A349 — a PAUSE frame sent between the MAC counter reads was counted as transmitted data for good.** Frames come
  from the MAC's per-cast counts, which hold no PAUSE, from a coherent reading less a base (_:/^cdx: read a port's transmit counts whole_).

- [x] **A289 — one accepted multicast packet authorized other, forbidden UDP ports.** Fixed: a
  confirmed routed group is carried only if `nft_port_dependent()` (patch 148) finds every packet treated alike, else `refused-ports` (_:/^cdx: keep a routed multicast group the ruleset tells apart by port_).

- [x] **A290 — routed multicast did not follow XFRM policy.** Fixed: an IPv4 group whose copy an
  output policy governs is `refused-xfrm`, re-asked on every policy change; ip6mr and bridges apply none (_:/^cdx: keep a routed multicast group an XFRM policy governs_).

- [x] **A291 — FMan enqueues QMan rejects were thought to leak buffers.** Not a bug: FMan portals
  run ED=1, so QMan discards and frees them itself; 1e6 discards left every pool at its count (_:/^cdx: drop a bridged multicast stream nobody wants_).

- [x] **A292 — a discarding multicast entry had no bound.** Fixed: a replicating add that finds no group id evicts the
  discard of its family that counted the fewest frames and retries at once; discards never displace each other (_:/^cdx: give a bridged discard's group id to a stream somebody wants_).

- [x] **A293 — on 6.18 an all-multicast bridge (a VIF on it) hands snooped multicast up; patch 161 did not say so.** Fixed:
  `BR_MCAST_TO_HOST_ALLMULTI`, counted by the learner as router/promiscuous delivery (_:/^bridge, cdx: count an all-multicast bridge as handing multicast up_).

- [x] **A294 — a port-selective iptables-legacy rule or tc filter was bypassed by a routed multicast group.** Fixed:
  `nf_xt_port_dependent()` (patch 148) walks x_tables (`refused-xtables`); software tc on the parent's or an oif's stack is `refused-tc` (_:/^cdx: keep a routed multicast group legacy iptables or tc tells apart in software_).

- [x] **A295 — memory pressure could make a classifier delete terminal.** Fixed: a delete that rebuilds a crowded
  bucket's node takes it outside the lock, from the allocator or a per-table spare every unreachable node refills (_:/^fm_ehash: back a classifier delete's node_).

- [x] **A296 — a terminal latch should restart the datapath, not demand a reboot.** Fixed: with every classifier port
  stopped and idle, CDX settles each possibly linked key, frees what it held and restarts the ports; terminal only when unprovable (_:/^cdx: restart the datapath after an unproven delete_).

- [x] **A297 — interleaved unwanted streams woke the bridged learner on every frame.** Fixed: 64×4 seeded dedup slots,
  one given up only an interval after it was taken; 32 interleaved streams cost 32 passes, not 1280 (_:/^cdx: bound the bridged learner's wakeups and respect port filters_).

- [x] **A298 — tc, XDP or a netdev chain on a bridge port was bypassed by a bridged multicast flow.** Fixed: tc on a flow's
  ports is `refused-tc`; its netdev chains go to patch 148's bridged probe, `refused-filter` (_:/^cdx: bound the bridged learner's wakeups and respect port filters_).

- [x] **A299 — a restart that never completed never went terminal.** Fixed: a port not idle or a barrier rejected is retried
  every 250 ms, and twelve unanswered tries in a restart (seconds) make the latch terminal; RTNL and the hold never count (_:/^cdx: give up a restart the hardware stops answering_).

- [x] **A300.** Bounded terminal/RTNL health checks and a three-boot U-Boot budget; OS watchdog configurations live in `integration/`.
  DUT: terminal failure, RTNL hard lock and stopped feeder reset cleanly; fourth attempt refused (_:/^flowtable: integrate datapath recovery with platform watchdogs_).

- [x] **A301.** Keep local multicast copies in Linux; routed forwarding remains eligible. 50 host tests pass.
  (_:/^cdx: keep local multicast delivery in software_).

- [x] **A302.** Preserve NPT in software and hardware flowtables; 12 NPT and four IPv6 DUT cases pass.
  (_:/^flowtable: preserve IPv6 prefix translation in both directions_).

- [x] **A303.** Software-SA updates already release temporary hardware SAs in the pinned kernel; DUT regression verifies cleanup and reuse.
  (_:/^tests: verify offload cleanup when updating a software SA_).

- [x] **A304.** Ignore switchdev events outside init_net; host tests and DUT bridge churn preserve both hardware directions.
  (_:/^cdx: ignore switchdev events from foreign network namespaces_).

- [x] **A139 — UDP loss when 16,384 connections restart at once.** Software-path capacity, not admission: ~7% offloaded,
  14% offload off, unchanged with no transaction wait; documented in capacity.md (_:/^cdx: decline other ports' offers outside_).

- [x] **A305 — both 10G ports stopped passing frames late in a same-boot run.** Not reproduced: a clean
  pre-release full suite and a drain-then-traffic soak on both sides of A327 (_:/^tests: soak a full table's retirement_).

- [x] **A307 — failslab tests saw unrelated flows reinstalled.** Test bug: they idled past the 30 s flow timeout while the
  fault guard staged over the UART; now kept alive until armed (_:/^tests: harden lifecycle checks_).

- [x] **A314 — 1.1.0's bridged multicast flow caps counted installed discards, keeping wanted streams out.** Fixed:
  the caps count only what may be carried, and a group's named source may displace an unnamed discard (_:/^cdx: let discards leave room_).

- [x] **A306 — a flow admitted plain under an optional ("level use") template stayed plain in hardware after its SA
  appeared, where Linux encrypts.** Fixed: a sending end is offloaded plain only where policy asks for no transform (_:/^cdx: keep a direction under an unresolved template in software_).

- [x] **A313 — offloaded egress queues were unbounded and shared by every flow (unpaced duplex 9.4/1.3-2.2 Gbit/s).**
  Fixed: per-port congestion group at `cdx.fwd_queue_us` of link speed, flows hashed over the FQs; now 9.2/7.0 (_:/^cdx: bound offloaded egress_).

- [x] **A316 — with jumbo frames a port's MTU did not bound what it received; oversize non-DF traffic was fragmented
  with zeroed payloads.** Fixed: per-port MAC max frame follows the MTU, arrivals bounded by the physical port (_:/^flowtable: support jumbo frames_).

- [x] **A318 — hardware IPsec decap overwrote the inner DSCP and ECN with the outer byte; Linux keeps both.** Fixed:
  decap keeps the inner byte, decap-dscp in and dont-encap-dscp/noecn out refused offload (_:/^cdx: mark IPsec tunnel traffic as Linux does_).

- [x] **A319 — an outer CE mark was not propagated to the inner header at hardware IPsec decap.** Fixed: RFC 6040
  decap ECN (`PDBOPTS_ESP_TECN`) unless `noecn` (_:/^cdx: mark IPsec tunnel traffic as Linux does_).

- [x] **A320 — an IPsec SA between IPv6 endpoints was refused packet offload; CMM offloaded it.** Fixed: routed and
  resolved in its family, outer header in wire order, NAT-T over IPv6 refused (_:/^cdx: offload IPsec SAs between IPv6 endpoints_).

- [x] **A322 — an offloaded tc police with a peakrate passed the peak rate, and frames over its mtu, where Linux holds
  both.** Fixed: tc profiles drop yellow, the peak bucket is mtu (+FCS) deep (_:/^cdx: police by Linux's two buckets_).

- [x] **A323 — offloaded tc police charged its rate bucket 18 bytes per frame more than Linux.** Fixed: tc profiles
  count the IP datagram (L3, rig-measured), peak bucket mtu - 14 (_:/^cdx: charge a police rate the IP datagram_).

- [x] **A325 — an offloaded matchall police never meters non-IP frames.** By design, as NXP's: non-IP misses the
  Ethernet table into the punt profile, which bounds it; PPPoE sessions are metered; documented (_:/^docs: say what a matchall meter covers_).

- [x] **A324 — two matchall police filters on one port shared its one rate limiter.** Fixed: a second is refused;
  each delete restored the boot rate under the other (_:/^cdx: police by Linux's two buckets_).

- [x] **A321 — an offloaded SA to a peer behind a router never followed the router's MAC moving.** Fixed: the watch
  matches neighbour events against the resolved next hop, not the peer (_:/^cdx: offload IPsec SAs between IPv6 endpoints_).

- [ ] **A317 — an untagged frame on a port with upper devices may exceed the port's MTU by its tag allowance.** Accepted
  limitation of A316's fix. The mEMAC allows no extra room for VLAN tags, so a port with any upper keeps one tag (two
  for 802.1ad/stacked VLANs) of headroom, which an untagged frame can use: 1501-1504 (1508) bytes on a 1500 port pass
  the MAC, and non-DF UDP of that size into an admitted 1500 path is fragmented with zeroed payloads (A202). The
  adapter deliberately does not count it (that would refuse every bridged 1500→1500 UDP direction); it needs a host
  sending more than its link's MTU. Close only if the mEMAC turns out to have a tag-aware length check.

- [x] **A315 — an evicted bridged discard a membership still names took a cap place with no entry.** It is parked now,
  outside the caps, no more of a family than it has ids (_:/^flowtable: park an evicted discard outside the caps_).

- [x] **A308 — an IPsec SA release that found a queue non-empty or SEC busy leaked the SA (and its key tag) for the boot.**
  Fixed: per-tick release steps drain each queue and retire FROM_SEC only once SEC is proven done, so late SEC output is no longer lost (_:/^cdx: never abandon an IPsec SA release_).

- [x] **A309 — the routed multicast learner followed groups without a cap, and a slow run never ended.** Fixed: 512
  groups per family (`mroute_capped`), a per-run decision budget (_:/^cdx: cap the routed multicast learner_).

- [x] **A311 — a Wi-Fi VWD slot could be rebound to a new VAP before an entry built for the old VAP left hardware.**
  Fixed: a VAP's entries leave hardware, proven, before its slot is released (_:/^cdx: empty a Wi-Fi VAP's slot before reusing it_).

- [x] **A312 — a bulk multicast retirement held the CDX transaction for seconds; the health probe could miss its 5 s
  deadline.** Both learners retire 16 groups to a hold and let waiters in between; /proc renders its header in one hold
  and the probe stops at the counters (_:/^flowtable: retire multicast groups in batches_).
- [x] **A327 — a route change under a full table blocked flowtable readers ~13 s and piled up offload kworkers.** Fixed:
  one barrier per 64-entry batch, and a deletion never waits for the transaction (_:/^cdx: retire flowtable entries in batches_).

- [x] **A330 — IPv6 into a smaller path trusted the advertised MTU, so a host ignoring it lost oversized packets with no Packet Too Big.** Fixed:
  one MAC-bounded MTU rule for both families, routed multicast included (_:/^flowtable: bound IPv6 by what the port accepts_).

- [x] **A328 — about one decrypted frame in 10^5 left SEC with its last four bytes zeroed, and the IPsec offline port dropped it.**
  The inbound counters ran before the decap output drained; not shared buffers (_:/^cdx: let SEC's decap output drain before the inbound counters_).

- [x] **A333 — SEC refused IPsec jobs in bursts under bulk load.** `other` is anti-replay LATE against the WAN host's reordered
  ESP; `buffer_depletion` was CPU-bound misses holding SEC's pool, now bounded and copied (_:/^cdx: leave SEC its output pool when frames go to the CPU_).

- [x] **A334 — Wi-Fi VAP forward queues could take SEC's output pool.** Every VAP's queues now share one
  frame-counted tail-drop group, a share of the pool; host-tested, no rig VAP flow (_:/^cdx: bound the Wi-Fi VAP forwarding queues_).

- [x] **A335 — an egress port's congestion group bounded bytes, not SEC's buffers.** A paused LAN port held all of pool 34
  and SEC refused 1.03M jobs; the offline port now has frame-counted queues per port (_:/^cdx: give the IPsec offline port its own frame-counted egress queues_).

- [x] **A337 — a hardware qdisc's class queues could hold SEC's pool and, under RED's byte limit, the Ethernet pool.** Every
  class queue counts frames, and a tree's depths share SEC's half of its doubled pool (_:/^cdx: bound a hardware qdisc's class queues by the buffers they hold_).

- [x] **A340 — a bridge whose MTU exceeds a member port's offloaded frames that port's MTU forbids.** A direction's MTU
  is now also bounded by what its physical port carries (_:/^flowtable: bound a direction's MTU by the port it leaves by_).

- [x] **A341 — a stalled port's forwarding queue could hold the Ethernet buffer pool every DPAA port shares.** Its group
  now counts frames, at most half the port's own seed (_:/^cdx: bound a port's forwarding queues by the buffers they hold_).

- [x] **A338 — an offloaded frame an egress group drops counted as transmitted.** A paused port read 1,944,448 sent
  for 12,489 on the wire; a port's TX now comes from its MAC (_:/^cdx: count a port's frames where they leave and where they are lost_).

- [x] **A339 — frames FMan drops after receiving them were counted nowhere standard.** Refused enqueues are now
  `rx_dropped`, no-buffer drops `rx_missed_errors` (_:/^cdx: count a port's frames where they leave and where they are lost_).

- [x] **A346 — a bridge raised above its port counted as receiving frames the port refuses.** What arrives is now the
  port's bound alone, before RTNL too (_:/^flowtable: bound what arrives by the port it arrives on_).

- [x] **A343 — FMan wedged once after a LAN port was held paused with ~12,500 offloaded frames queued.** Not reproduced
  in 56 PAUSE cases since A341 bounded what a paused port holds; reopen on any `EnQFrm` timeout (_:/^issues: close A343 as not reproduced_).

- [x] **A344 — the queues into SEC had no bound by default.** Every SA's input queue now joins one frame-counted group
  at a share of the Ethernet pool (_:/^cdx: bound SEC's input queues by the buffers they hold_).

- [x] **A347 — a flood the CPU could not keep up with could take the Ethernet buffer pool.** Each port's queues to the
  CPU, cdx's distribution queues included, now share a frame-counted group at half its seed (_:/^cdx: bound a port's queues to the CPU_, _:/^sdk_dpaa: give a port's queues to the CPU half its seed_).

- [x] **A345 — a flow relayed from one SA into another could hold SEC's own pool on the SAs' input queues.** Their group
  is now 512 frames, four shares of SEC's pool grown to 2,560 (_:/^cdx: budget SEC's input queues in SEC's own pool_).

- [x] **A342 — `ipsec_vlan_iperf_probe.py` failed when the WAN host's reordered ESP ACKs stalled a stream.** Each stream
  must stay in hardware through its SA, and only their total must move (_:/^tests: hold the IPsec iperf streams to their total_).

- [x] **A336 — frames the IPsec exception group drops were counted only in a register dump.** Now
  `ipsec_offline_port_rejected` in `/proc/cdx_flowtable`, from oh1's own count (_:/^cdx: count what the IPsec offline port could not enqueue_).

- [x] **A332 — the first datagram of a fresh flow lost before the DUT's IP stack.** The rig's LAN copper SFP
  module, since replaced: absent in every run with the new one (_:/^issues: close A332 as the LAN SFP module_).

- [ ] **A329 — detaching a full table holds Netfilter's `flow_block_lock` while the binding's entries are retired.**
  `nf_flow_table_block_setup()` calls `ft_release()` with the lock held for write. Retiring 32,768 entries takes 5.9 s
  on the KASAN image, and Linux's `nf_ft_offload_stats` workers for that table sleep on the lock meanwhile (~257 in D,
  load ~30). Readers and other tables are unaffected, since CDX's transaction is released between batches. An fw4
  reload with a full table pays this. Fix direction: hand the binding's entries to the retirement worker and return,
  once nothing reads `entry->binding` after release.

- [x] **A331 — lowering an egress device's IPv6 MTU sysctl left installed entries at the old path MTU.** Fixed:
  the stats pass and re-offer retire a direction its egress no longer carries (_:/^flowtable: retire an IPv6 direction whose egress MTU drops_).

- [x] **A276 — the data plane wedged twice under a flooded ESP SA.** An HC command
  timed out ("board reset required") because 11aa150's per-SA offline-port classification
  stranded an OH microcode task on a miss, starving the shared TNUM pool HC depends on
  FM-wide — fixed by reverting it (_:/^cdx: revert per-SA offline-port classification_).

## Feature enablement (not bugs)

Config-gated capabilities that are OFF in the current product — not defects.
Each path either never executes in this deployment or fails cleanly if invoked
(no corruption), so there is nothing to fix; each becomes a work item only when
the product decides to enable that feature. The enabling recipe is kept with
each so the open bug list stays honest.

- [ ] **A38 — macvlan hardware offload.** CMM sent
  FPP_CMD_MACVLAN_ENTRY/RESET on macvlan interface events (`itf.c`
  cmmFeMacVlanUpdate, gated on ITF_MACVLAN), but cdx never had an
  FC_MACVLAN/EVENT_MACVLAN handler, and the flowtable adapter has no macvlan
  path either. The gateway creates no macvlan netdevs today (CONFIG_MACVLAN
  built but unused).
  **Decision (2026-09-11): defer.** Traffic terminating on a local macvlan
  endpoint still needs kernel and application processing; a separate MAC
  does not make it an offloadable forwarding path. No concrete forwarding
  use case has been established. Revisit only after identifying one and
  confirming that CDX can accelerate it while preserving required kernel
  processing. Adding a command handler alone would not establish that.

- [x] **A39 — transport-mode ESP offload: the inbound half.** Rig-tested for both families, from the port and through
  the stack (_:/^ipsec: describe a transport frame's header to SEC both ways_).

- [x] **A103.** fmlib's PCD-modify/FrmReplic/VSPAlloc verbs skipped the handle→cookie conversion; moot, the ioctl
  plane and fmlib are gone (_:/^fman: retire the userspace FMD ioctl plane_).

- [x] **A150.** The CEETM tree was built in flowtable mode with no consumer, and the choice
  was to gate `qm_init()` or give the flowtable a way to use it —
  resolved by the second: the tree is the pool `tc` HTB offload claims from
  (`cdx_htb.c:6`, "nothing new is claimed here"), with the ingress policers and the DSCP
  map drawing on it too. Gating it would now break those. Not a resource spent on nothing.

---

<a name="archive"></a>
# Archive

Closed items, one line each. Detail lives in the referenced commit and in this
file's git history.

## Gating

- [x] **A279.** A VLAN/PPPoE/tunnel stats record went back to its LIFO pool while an entry whose delete was unproven still named it, so a late microcode write could corrupt the free list or count into the next device's record —
  fixed (_:/^cdx: hold a stats record until every entry naming it is proven gone_).

- [x] **A283.** SEC drew random 64-bit IVs for offloaded GCM, CCM and CTR SAs, which collide after about 2^32 frames and, under GCM, give away the authentication key —
  fixed (_:/^cdx: count counter-mode IVs up from a random start per SA_).

- [x] **A281.** A keying daemon re-adding an offloaded SA (MOBIKE, a NAT float) read its replay state up to a second stale, and SEC ran on until the retirement, so the new SA re-took accepted inbound frames and reused outbound numbers —
  fixed (_:/^cdx: carry an SA's replay state across a re-add from where SEC has it_).

- [x] **A284.** XFRM_MSG_NEWAE rewrote a packet-offloaded SA's replay state in xfrm's copy alone, which SEC never learns of and forward-only publication would have kept —
  fixed (_:/^patches: read an offloaded SA's replay state from its device, never write it_).

- [x] **A285.** An outbound SA overflowing the shared descriptor got NXP's extended one, which never stored its PDB back, so its sequence state was unordered across DECOs and never reached xfrm —
  fixed (_:/^cdx: build every SA on the descriptor that stores its PDB back_).

- [x] **A282.** An inbound SA's replay window between SEC's widths was carried on the next wider one, so SEC took late frames xfrm's check of the same state refuses —
  fixed (_:/^cdx: keep an inbound SA's replay window at exactly its width_).

- [x] **A286.** A transport-mode inbound SA with a 128-packet window got ARS128, which SEC's legacy transport protocol does not have —
  fixed (_:/^cdx: keep an inbound SA's replay window at exactly its width_).

- [x] **A280 / A287.** With shared offline-port classification a decrypted flow's entry keys on
  the port id and inner 5-tuple alone, so a hardware forwarding hit does not prove which SA
  decrypted the packet. A second authenticated peer can forge the first peer's inner tuple under
  its own SA: SEC decrypts it, the shared entry forwards it, and the software secpath/policy check
  the hardware path skips never runs -- reaching a peer's inbound flow (A280) or an outbound
  ESP/NAT-T root (A287). Distinct inner subnets do NOT close it: the attacker chooses the forged
  tuple. The exposure needs a second malicious authenticated peer with per-peer policy
  differentiation; a single-peer or uniform-policy VPN is unaffected, and it matches how
  CMM/CDX-5.03.1 shipped. Per-SA classification isolated this but folded the SA's FQID into the
  KeyGen key, stranding an offline-port task on a miss (A276), so it was reverted.
  Fixed on this hardware: SEC inserts an allocated SA identity in a private VLAN;
  FMan validates and removes it after the ordinary tuple lookup. CPU misses preserve
  both MACs and pass the executing SA to Linux's policy check. Identities remain
  reserved through queue/SEC/PCD retirement and uncertain deletion; rekey sharing
  and bounded exhaustion are handled. The hardened image passed 37 DUT regressions;
  five final-image checks also passed, including exact byte accounting and CBC/GCM
  iperf. Four-stream GCM reached 2.50 Gbit/s; CBC at a 1.50 Gbit/s aggregate target
  passed below Vision's diagnosed cryptd-queue saturation, both with no peer XFRM
  errors. Evidence and limits are in section 14 of
  `docs/flowtable/ipsec-sa-provenance.md` —
  fixed (_:/^cdx: bind post-SEC forwarding to the executing SA_).

- [x] **A288.** `ft_ipsec_paired_inbound()` chose a decrypted flow's inbound SA by address (the most recent), so a rekey with non-overlapping selectors bound the entry to an SA the peer does not use and left the flow in software —
  fixed (_:/^cdx: choose a decrypted flow's inbound SA by its selector_).
- [x] **A275.** Routed multicast copies left with the egress port's MAC rather than their oif's (a VLAN or bridge VIF), as ipmr sends them, and no chain followed an oif's MAC change —
  fixed (_:/^flowtable: send a routed multicast copy from its oif's address_).

- [x] **A273.** A software ESP SA routed out a noqueue device (dummy, bridge, VLAN, veth) returned -ENOMEM to local senders for every packet async SEC encryption took, so they resent it; upstream's 7.2 fix never reached 6.12.y —
  fixed (_:/^kernel: backport xfrm's -EINPROGRESS from validate_xmit_xfrm_).

- [x] **A274.** Offloaded ESP transforms were admitted without ever being proven against a peer —
  each is now proven interoperable with a Linux software peer (_:/^tests: prove every offloaded ESP transform against a software peer_).

- [x] **A236.** A cdx build with `DEVOH_DEBUG` failed at modpost: `display_iface_info()` was declared but never defined, and only devman.c's empty macro stood in for it —
  fixed (_:/^cdx: drop a debug helper that was declared and never defined_).

- [x] **A235.** Mark-steered uplinks: an inbound SA is offloaded only when the unmarked route to its peer leaves by its port, the one signal there is when it is added; it fails safe, and a source rule for the local address makes it hold —
  documented contract (_:/^cdx: offload a child SA whole or leave it to software_).

- [x] **A234.** The follow work set a watch stale again only after probing its unresolved peer, so an answer arriving in between was lost and the SA kept framing it had not been rebuilt for (a moved path MTU) until something else moved —
  fixed (_:/^cdx: look again at an SA's peer that answers the follow's own probe_).

- [x] **A233.** Under strongSwan's `hw_offload = auto`, a child SA whose outbound SA cdx refused came up with that SA in software, its outbound policy offloaded and its inbound SA in hardware: up and dead —
  fixed (_:/^cdx: offload a child SA whole or leave it to software_).

- [x] **A232.** An offloaded inbound SA's ESP that SEC was not given (another device or port, a refused queue, GRO) was decrypted in software against xfrm's copy of SEC's replay window, which SEC never learns from —
  fixed (_:/^xfrm: receive a hardware-held inbound SA through SEC alone_).

- [x] **A231.** An SA's MTU and expansion were fixed at install from the port's MTU, so a narrower hop to the peer (a route MTU, a PMTU learned later) or a lowered port left DF packets Linux answers crossing in hardware into frames the path drops —
  fixed (_:/^cdx: bound an SA's directions by its path's MTU, not the port's_).

- [x] **A230.** A direction into an SA was bounded by the port's MTU, not the flow's, so DF packets over an inner route's MTU (1401–1438 under a 1400 route) crossed in hardware where Linux answers Fragmentation Needed —
  fixed (_:/^cdx: bound a direction into an SA by the bundle's MTU_).

- [x] **A229.** get_ofport_info() collected an offline port's table types as bits of its flags word, where types 8, 9, 12 and 13 are OF_FQID_VALID, IN_USE and the port type —
  fixed (_:/^cdx: keep an offline port's table types out of its flags_).

- [x] **A228.** A group leaving a bridge, or freed, dropped its route's count since the last fold, and unload dropped its entry's, so `ip -s mroute` under-counted —
  fixed (_:/^flowtable: fold a routed group's last count when it stops being carried_).

- [x] **A227.** An SA added over netlink got an MTU less only its headers (the state is not yet valid then), so the DF check sent IPv4 DF packets up to ICV, trailer and padding over the SA's MTU to SEC and out larger than the port —
  fixed (_:/^cdx: program an SA's expansion as the whole of ESP's_).

- [x] **A226.** A failed split-key job (full ring, unmappable job, SEC error) still installed the HMAC SA with a key SEC never wrote, and its ~1 s timeout freed a descriptor the ring still owned —
  fixed (_:/^cdx: refuse an SA whose HMAC split key SEC failed to derive_).

- [x] **A225.** A group routed through a bridge took its fold baseline from zero when it derived the bridge again, so a bridge going down and back added the still-published route's whole count to `ip -s mroute` a second time —
  fixed (_:/^flowtable: fold a routed group's bridge count from where it stood_).

- [x] **A224.** Inbound IPsec read another driver's netdev private area as a DPAA port's: the driver's submit for ESP arriving on a bridge, VLAN-over-bridge or veth, and the exception queue for an SA whose local endpoint was on a Wi-Fi VAP —
  fixed (_:/^sdk_dpaa, cdx: take a DPAA port's private area only from a DPAA port_).

- [x] **A223.** The adapter ignored an HMAC's truncation, so an SA at a length SEC has no operation for (SHA-256 at 96 bits) failed the ICV check both ways, and `cmac(aes)`, which has no PF_KEY number, was offloaded unauthenticated —
  fixed (_:/^cdx: carry an HMAC's truncation, refusing lengths SEC lacks_).

- [x] **A222.** A routed group was decided without the events queued while the worker waited for RTNL, so a removed VIF, a new policy rule or the entry's own delete reached hardware a pass late —
  fixed (_:/^flowtable: apply what the chain queued before deciding a routed group_).

- [x] **A221.** Deleting one oif's device took its whole routed multicast group out of hardware and re-added it, instead of swapping the chain —
  fixed (_:/^flowtable: swap a routed multicast chain when one of its oifs goes_).

- [x] **A220.** An offloaded AES-GMAC (`rfc4543`) SA failed the ICV check both ways: SEC's GMAC leaves out the IV that RFC 4543 authenticates —
  refused for packet offload (_:/^cdx: refuse GMAC offload, whose SEC ICV leaves out the IV_).

- [x] **A194.** cdx and the kernel patches still carried CMM's dead FCI control plane, Wi-Fi fast path and bridge/conntrack hooks —
  removed (_:/^cdx: remove the FCI control plane_).

- [x] **A254.** Turning a port's DSCP map on or off retired nothing: flows and SAs (a deleted one too) kept reading it on whichever port took it next, and `cpe_fp_tx()` raced its free —
  fixed (_:/^flowtable: hold the DSCP map while a deleted SA is still in hardware_).

- [x] **A261.** Multicast listener entries kept the queue and DSCP-map bit of when they were built, so an HTB tree or DSCP map change left groups on a dead queue or another port's map —
  fixed (_:/^flowtable: retire a multicast entry in the transaction that unlists it_).

- [x] **A272.** Routed multicast in hardware reached every MFC oif, bypassing forward-chain drops (fw4's WAN-to-LAN policy) and a host membership's loopback copy —
  fixed (_:/^flowtable: never take a ruleset still being applied as settled_).

- [x] **A271.** Bridged multicast in hardware bypassed bridge netfilter (nftables bridge chains, ebtables, br_netfilter), so a drop rule stopped applying once a flow was offloaded —
  fixed (_:/^flowtable: keep bridged multicast in software while a bridge hook filters_).

- [x] **A270.** A port moved straight to another bridge kept its memberships, a reference and a listener, on the bridge it left —
  fixed (_:/^flowtable: drop a port's memberships on the bridge it leaves_).

- [x] **A269.** On NETDEV_UNREGISTER the multicast learners released a group's ingress before the worker deleted the entry that unsubscribes through it —
  fixed (_:/^flowtable: hold a multicast entry's ingress until the entry is deleted_).

- [x] **A268.** Patch 161 sent PORT_MROUTER=true on every per-family router transition, leaking a reference per extra true in drivers that count them (mlxsw) —
  fixed (_:/^patches: send PORT_MROUTER only when the bridge's union changes_).

- [x] **A267.** A failed routed multicast install spent all four retries within one worker pass and went refused-failed before anything could change —
  fixed (_:/^flowtable: retry a failed routed multicast install once per refresh_).

- [x] **A266.** Bridged memberships standing when the adapter loaded were never offloaded until joined afresh (nothing replayed them, and patch 160's replay could be dropped) —
  fixed (_:/^cdx: offload the bridged memberships standing when the adapter loads_).

- [x] **A265.** Bridged multicast ignored IGMPv3/MLDv2 source filters, so a source the bridge stopped forwarding to a port still reached it in hardware —
  fixed (_:/^cdx: ask the bridge where a bridged multicast flow's frames go_).

- [x] **A264.** A bridged group whose chain swap failed stayed counted installed on its old listener set, its route reported carried and the MFC flagged offloaded —
  fixed (_:/^flowtable: take a bridged multicast group out when its chain swap fails_).

- [x] **A263.** The multicast hook's dedup slot kept a frame recorded while no group matched, so a group created later stayed pending-source for as long as the stream ran —
  fixed (_:/^flowtable: forget the multicast hook's last frame when its answer changes_).

- [x] **A262.** Removing the multicast hook did not wait for frames inside it, which could rewrite the cleared dedup slot or queue the worker after exit cancelled it —
  fixed (_:/^flowtable: wait out the multicast hook's readers when it is removed_).

- [x] **A188.** A group both bridged and routed was carried by whichever learner claimed it first, leaving the other half in software —
  fixed (_:/^cdx: carry a stream both bridged and routed as one hardware group_).

- [x] **A191.** Bridged multicast rewrote the source MAC to the egress port's and sent tagged ingress to the CPU —
  fixed (_:/^cdx: bridge multicast with the sender's MAC and its ingress tag_).

- [x] **A196.** The microcode fragmented multicast replicas over a listener's MTU, where Linux sends Packet Too Big or drops —
  fixed (_:/^flowtable: keep a multicast group that could fragment in software_).

- [x] **A260.** CDX read any Ethernet netdev's private area as a DPAA port's, bridges and VLAN devices included, in registration, the FMan-port walk and the queue lookups —
  fixed (_:/^cdx: read netdev_priv as a DPAA port's only for a DPAA port_).

- [x] **A259.** ip6t_NPT rewrote a confirmed conntrack's reply tuple in place, so a related ICMPv6 error could leave a hashed entry holding a tuple it is not hashed under —
  fixed (_:/^netfilter: rewrite an NPT connection's reply tuple only before confirmation_).

- [x] **A258.** CPU-forwarded frames lost their QoS class (the software flowtable dropped the conntrack, PPPoE and tunnels scrubbed it) and took queue 7 above the tree, unremarked —
  fixed (_:/^cdx: classify frames by their headers, not by what a scrub left_).

- [x] **A255.** Traffic naming no HTB leaf took an unconfigured, excess-only queue 7 (a saturated leaf starved ARP, LCP and DHCP) or an unshaped claimed channel; `default` was ignored —
  fixed (_:/^cdx: keep unclassified traffic on a channel a class holds_).

- [x] **A243.** Unregistering a hook (`ndo_setup_tc`, TC_SETUP_FT, the Tx and SEC hooks) waited for no caller, so a racing tc command, bind or frame could run freed text —
  fixed (_:/^sdk_dpaa, cdx: wait out every call into a hook before its module goes_).

- [x] **A257.** `tc filter replace` of a DSCP filter was refused as a duplicate, and the old filter's destroy then unmapped the codepoint —
  fixed (_:/^cdx: keep a DSCP codepoint across tc filter replace_).

- [x] **A256.** A class's DSCP remark was applied only in hardware, so a flow changed codepoint when offloaded and one never offloaded was never remarked —
  fixed (_:/^cdx: remark forwarded frames in software as the hardware does_).

- [x] **A253.** A refused RED change left the old curve running under a qdisc showing the new one, stats cleared `offloaded`, and a RED could program an unrelated leaf's queue —
  fixed (_:/^cdx: make a RED qdisc's offload state what the class queue runs_).

- [x] **A252.** The devlink policers reported their ranges' ceilings until first set, so restoring what `show` reported switched both meters off —
  fixed (_:/^cdx: register the devlink policers with what the meters run_).

- [x] **A251.** `xfrm_state_update()` moved a packet-offloaded SA's NAT-T ports or output mark in place without telling the driver, leaving the hardware on the old ones —
  fixed (_:/^xfrm: refuse changing a packet-offloaded state's output mark in place_).

- [x] **A249.** Frames SEC never got were counted as sent (`tx toenc`, the Wi-Fi local path's count) and freed without a drop count, and every failed submit printed —
  fixed (_:/^sdk_dpaa: rate-limit SEC submit failures; count Wi-Fi SEC frames given_).

- [x] **A250.** SA peer lookups dropped the output mark, VRF, protocol and NAT-T ports (plain ESP took stale ports), so hardware and Linux could pick different next hops —
  fixed (_:/^xfrm: route plain ESP without the stack's leftovers for ports_).

- [x] **A248.** A transport-mode SA's frames were given the tunnel's DPOVRD, so SEC encrypted their IP header, named IPIP in the trailer and no peer could decode them —
  fixed (_:/^sdk_dpaa: describe a transport-mode frame's own IP header to SEC_).

- [x] **A247.** A bundle of two packet-offloaded transforms left with only the first applied —
  fixed (_:/^xfrm: refuse a nested packet-offload bundle_).

- [x] **A246.** GSO packets for a packet-offloaded SA hit `skb_checksum_help()`'s WARN and were dropped: all local TCP and GRO-merged forwarded traffic on the software path —
  fixed (_:/^xfrm: segment GSO packets for a packet-offloaded SA in software_).

- [x] **A245.** IPv6-in-IPv4 over a packet-offloaded SA failed every bundle without an IPv6 default route: the SA's IPv4 endpoints were looked up as IPv6 —
  fixed (_:/^xfrm: route a cross-family packet-offload tunnel by the flow_).

- [x] **A244.** A packet-offloaded SA's plaintext left in the clear by whatever device the bundle's route named once the peer route moved off the SA's port —
  fixed (_:/^xfrm: keep packet-offload plaintext on the SA's port_).

- [x] **A242.** A wedged host-command channel logged every failed sync retry, several lines each, for as long as the board ran —
  fixed (_:/^sdk_fman: report a run of HC sync failures once, and its end_).

- [x] **A241.** A failed ehash barrier leaked the cumulative node its delete or rebuilding add displaced, one per failure (A98's accepted residue) —
  fixed (_:/^sdk_fman: park the cumulative nodes a failed ehash barrier displaces_).

- [x] **A240.** Teardown left Netfilter able to call freed adapter text: a passive binding's indirect callback outlived unload, and a failed load kept its direct binds and works —
  fixed (_:/^flowtable: unwind a failed load's binds and work as unload does_).

- [x] **A239.** Flowtable mode never released entries a failed multicast or IPsec barrier parked, refusing unicast offload, the parked rearm and the adapter's load —
  fixed (_:/^cdx: release parked ehash entries on any completed barrier_).

- [x] **A238.** `display_pppoehdr_insert_opc()` decoded the big-endian PPPoE insert words through bitfields: session id byte-swapped, stats pointer byte-reversed —
  fixed (_:/^sdk_fman: decode the PPPoE insert opcode's big-endian words by shift_).

- [x] **A237.** A flowtable bound while an invalidation was latched was refused, so every atomic reload (fw4's included) failed whole and offload never rearmed —
  fixed (_:/^flowtable: park binds made during an invalidation instead of refusing them_).

- [x] **A219.** ask-flowtable took a second flowtable bound beside its own for a table to repair, and replaced its own into a drain the other held up —
  fixed (_:/^flowtable: keep the daemon's table while another is bound beside it_).

- [x] **A218.** Linux never asked for a partially offloaded flow's hardware counters while software kept refreshing it —
  fixed (_:/^netfilter: poll a partially offloaded flow's hardware counters_).

- [x] **A217.** A partially offloaded flow's periodic re-offer took RTNL for its installed half, and a lost trylock retired the whole generation —
  fixed (_:/^flowtable: answer a re-offered installed direction without RTNL_).

- [x] **A216.** Devices a path crosses without naming (a VLAN device under a session or tunnel, the ppp device under a tunnel) were neither held nor watched —
  fixed (_:/^flowtable: hold and watch the devices a path crosses without naming_).

- [x] **A202.** The microcode's IPv4 fragments of a frame received on an Ethernet port carry an all-zero payload, and a UDP direction into a smaller path was offloaded —
  fixed (_:/^flowtable: keep non-TCP IPv4 out of a path smaller than its ingress_).

- [x] **A215.** An MSTI remap or MST switched off stopped bridge ports without naming them, and their software flows were never swept —
  fixed (_:/^cdx: sweep a bridge whose MST events stop ports without saying which_).

- [x] **A214.** Software flows already through a port that stopped forwarding were never swept, and kept bypassing the bridge —
  fixed (_:/^cdx: sweep software flows off a port that stops forwarding_).

- [x] **A213.** The bridge's forward-path walk resolved a port STP or a VLAN state had stopped, so the software flowtable forwarded through it —
  fixed (_:/^bridge: keep flow offload off ports that are not forwarding_).

- [x] **A193.** Multicast quarantine on a failed hardware delete had no flowtable-mode driver —
  covered (_:/^tests: prove a failed multicast barrier parks and the next one frees_).

- [x] **A212.** The routed multicast fold wrote hardware counts over the MFC's, erasing ipmr's own and running `ip -s mroute` backwards —
  fixed (_:/^flowtable: take no multicast sample from a counter read that failed_).

- [x] **A201.** Oversized IPv6 into an SA was unmeasured — measured: SEC encrypts it whole and only the outer IPv4 packet is fragmented, so no bound
  is needed (_:/^tests: measure what an oversized IPv6 packet into an SA becomes_).

- [x] **A211.** IPsec frames SEC refused were counted nowhere Linux could see: FMan's microcode tallies and drops them globally, and nothing read the tally —
  fixed (_:/^cdx: count SEC's refusals from the FMan microcode's own tally_).

- [x] **A210.** Offloaded SAs started at sequence zero with a fixed 64-entry window, and SEC's numbering never reached xfrm —
  fixed (_:/^cdx: carry the IPsec starting sequence and replay window to SEC_).

- [x] **A209.** Offloaded IPsec SAs never accounted into xfrm's lifetimes, so byte and packet expiry never fired —
  fixed (_:/^cdx: account offloaded IPsec SAs into xfrm lifetimes_).

- [x] **A208.** Under `devices auto` any port's link change replaced the daemon's table, draining every offloaded flow —
  fixed (_:/^flowtable: follow auto device membership without replacing the table_).

- [x] **A207.** Interface packet counts stepped back by 2^32 at the firmware's 32-bit packet wrap —
  fixed (_:/^cdx: carry interface packet counts past the firmware's 32 bits_).

- [x] **A200.** Consumers did not advertise a smaller upstream's IPv6 MTU, so LAN-to-WAN IPv6 behind PPPoE or 6in4 stayed in software —
  superseded by A330: admission no longer reads it; the contract is the uplink MSS clamp (_:/^flowtable: bound IPv6 by what the port accepts_).

- [x] **A192.** VLAN and PPPoE admissions had no allocation-failure coverage —
  covered (_:/^tests: fail the allocations of tagged and session admissions_).

- [x] **A186.** A 6o4/4o6 tunnel whose outer packets leave by a PPPoE session was refused rather than offloaded —
  fixed (_:/^flowtable: offload a tunnel over a PPPoE session_).

- [x] **A206.** A flow admitted through a bridge port went on being bridged in hardware after STP blocked the port —
  fixed (_:/^flowtable: retire flows bridged through a port STP stops_).

- [x] **A205.** Hardware entries kept enqueuing to a port's old frame queues after an HTB tree switched it to or from CEETM —
  fixed (_:/^cdx: retire flows when a port's egress queues change_).

- [x] **A204.** A second flowtable bound at once was refused with EBUSY, failing every atomic reload and silently sending fw4's probe to software offload —
  fixed (_:/^flowtable: let a consumer reload its table in one transaction_).

- [x] **A203.** Every offloaded NAT-T SA sent and expected byte-swapped UDP ports, and a transport-mode one would have left as bare ESP —
  fixed (_:/^cdx: store NAT-T ports in host order, refuse transport-mode NAT-T_).

- [x] **A181.** ask-flowtable could validate a maximal policy and then refuse it at apply for overflowing the render buffer —
  fixed (_:/^flowtable: size the render buffer to what the validator accepts_).

- [x] **A187.** `display_l3hdr_insert_opc()` decoded the tunnel insert word's flag bits and stats pointer wrongly —
  fixed (_:/^cdx: decode the tunnel insert word's flag bits and stats pointer_).

- [x] **A197.** Two later upstream flowtable lifetime fixes (2014ac62df9d, e75a9fa1d44b) were missing from the tree —
  backported as patch 145 (_:/^netfilter: backport two upstream flowtable lifetime fixes_).

- [x] **A199.** CPU- and FMan-fed jobs of one SA reused ESP sequence numbers (the SDK zeroed the firmware's FMan port ICIDs) —
  fixed (_:/^sdk_fman: keep the boot firmware's port ICIDs_).

- [x] **A198.** The microcode fragmented forwarded IPv6 into a smaller path instead of Packet Too Big —
  fixed (_:/^flowtable: keep an IPv6 direction into a smaller path in software_).

- [x] **A195.** An offloaded flow's conntrack could expire under it (only gc_worker extended it) —
  fixed (_:/^flowtable: extend offloaded conntrack timeouts from the flowtable GC_).

- [x] **A190.** IPsec skipped the opposite LAN bridge/VLAN path and prevented flow offload —
  fixed (_:/^flowtable: resolve bridged LAN paths beside IPsec_).

- [x] **A158.** Multicast listener ceiling and replication across physical ports —
  hardware validation completed 2026-09-21 on a rebuilt, staged and TFTP-booted
  KASAN flowtable image. All four IPv4/IPv6 cases passed: eight exact hardware
  copies, whole-group software fallback at nine, recovery to eight, and simultaneous
  LAN/WAN replicas. Every expected receiver got all 256 sequences once per window;
  no malformed copies or kernel reports, and teardown left no test routes or devices.
  WAN replication uses the existing VLAN 3900 because this bench filters VLAN 320.
  See [measurements and artifacts](docs/flowtable/multicast-routed.md#a158-hardware-completion--2026-09-21).

- [x] **A189.** Routed bridge oifs omitted multicast router ports — fixed in kernel patch
  161 and `ft_mr_expand_bridge()`: snapshot the live MDB/router union per protocol and
  VLAN, deduplicate ports, and honour querier, forwarding and VLAN state. Router changes
  refresh the set; the five-second worker covers unreported changes without rebuilding
  unchanged chains. Unsupported/overflowing sets and failed replacements return the whole
  stream to software. No router cache or additional device references. Validation:
  154 ASan/UBSan snapshot scenarios, worker refresh/failure/device-removal/teardown cases,
  ten rejected regression mutations, 158 host tests, ARM64 `-Werror` checks and a full
  KASAN image build. The image was staged and booted for A158; its plain VLAN-oif
  cases do not cover A189's bridge/router semantics, whose DUT validation remains pending.
  See [routed multicast](docs/flowtable/multicast-routed.md#a189-follow-up--2026-09-21).

- [x] **A140.** Repeated teardown of a retiring flow cleared a newer flow's conntrack
  offload bit and shortened its timeout — fixed in _6e50c4f_: kernel patch 142 hands the
  conntrack back only on the first `NF_FLOW_TEARDOWN` transition. The 16,384-connection
  churn proof passed with zero conntracks reaped (82 before). Stale open entry archived
  2026-09-21; the patch remains included by the kernel recipe.

- [x] **A141.** The claim that `tx_init()` was never called was stale: current
  `cdx_cmdhandler_init()` starts with `CMD_INIT(tx)`, which registers the TX handler,
  seeds physical port IDs and sets `gDscpVlanPcpMapCtx.portid = NO_TX_PORT`.
  Closed on source verification 2026-09-21; no code change needed.

- [x] **A178.** moal could lose or double-complete scan requests during cancellation, timeout
  and teardown — fixed in driver patch 0008: all accepted scans (including cached scans and
  ACS) have an interface owner and generation under `scan_req_lock`; queued results carry
  that generation. Request preparation failures reject without completing, and accepted
  submission failures complete without also returning an error. Real timeouts complete even
  when firmware recovery is suppressed. Cleanup drains timer and result work before queue or
  interface removal, reset reopens admission, and competing firmware/cancel paths release the
  scan semaphore once. Validation: 134 ASan/UBSan scenarios, nine rejected regression mutations,
  155 host tests and full ARM64 `-Werror` Wi-Fi module build; DUT validation remains pending.

- [x] **A177.** IPsec exit and partial-init unwind left PCD queues and seeded buffers live —
  fixed (this commit): separate allocated PCD queues from embedded SA queues; drain callbacks
  before releasing the port, skb-backed pool and BPID mapping. SAs pin CDX until their queues
  are freed; failed SA creation now waits for retirement. CGR deletion runs on its owning CPU
  and retains resources on error. SDK patch 105 fixes zero-buffer seed failures and DMA-error
  double frees. Validation: 194 ASan/UBSan lifecycle cases, 154 host tests and ARM64 `-Werror`
  compilation of CDX and the SDK seeder; DUT validation remains pending.

- [x] **A33.** Routed multicast resolved listeners through `get_onif_by_name`, NULL for a `br-lan.N` —
  superseded: the flowtable learner hands the encoder ports and tag stacks, so there is no name (_pending_).

- [x] **A185.** `flowtable_bridge.py::test_fdb_roaming` (from da0b00a) read the bridge FDB once after the
  roam, but the parent carries the same MAC and its background traffic relearns the entry, so the
  single snapshot raced — fixed (this commit): re-send the tagged probe and poll until the roam port shows.

- [x] **A184.** sfp-led probing before sfp.c held MOD_DEF0 (sfp requests it only after its I²C adapter)
  won the line, and sfp's exclusive retry then failed for good — fixed (this commit): a port defers until
  the sfp device is bound, so it only ever borrows; KUnit `sfp_unbound` took the line without it.

- [x] **A183.** sfp-led put a borrowed MOD_DEF0 descriptor on deferred probe and unload: the sfp driver's
  line and active-low flag were released under it and a device ref it never took dropped — fixed (this
  commit): borrow without devm, put only an owned line; KUnit `shared_gpio` crashed UML without it.

- [x] **A182.** `flowtable_ipv6.py::test_mtu_recovery` flaked in the full suite: a readmission that lost
  `rtnl_trylock` (the sfp-led poll held RTNL 18×/s) needs two GC ticks, more than ten quick rounds — fixed
  (this commit): deadline settles with the busy path injected every run; the LED poll no longer takes RTNL.

- [x] **A176.** `moal_init_lock()` gave every mlan spinlock the one lockdep class of its single
  `spin_lock_init()` site, so the first client's ADDBA (command lock inside the TX ralist lock) reported
  "possible recursive locking" and switched lockdep off for the run — fixed (this commit): driver patch
  0006, a dynamic key per lock.

- [x] **A173.** moal reported scan results to cfg80211 under `scan_req_lock` (irqsave): GFP_KERNEL allocs,
  `bss_lock` taken `_bh`, and the first scan's waited ioctl — fixed (this commit): driver patch 0005
  reports outside the lock and completes only the request it took.

- [x] **A167.** `cdx_dpa_ipsec_init()` failing refused to load `cdx.ko`, so a board without the IPsec
  offline port or a SEC job ring had no offload at all — fixed (this commit): non-fatal, with
  `cdx_ipsec_ready()` refusing SA admission by both owners, the xfrmdev attachment and the encoder's
  table lookup; proved with `cdx.dpa_init_fail_site=cdx_dpa_ipsec_init`.

- [x] **A159.** A bound flowtable stopped the port's rx counters: the SDK driver counted a frame only
  when `netif_receive_skb()` returned other than `NET_RX_DROP`, which a frame stolen on the ingress
  hook always does — fixed (this commit): patch 104 counts before the handoff; hardware-forwarded
  frames come from the firmware records `dev_get_stats()` folds in, see `docs/flowtable/statistics.md`.

- [x] **A165.** The "single TX worker is the wire-to-Wi-Fi ceiling" was an instrumentation artifact:
  a production-config kernel (no KASAN/lockdep/kmemleak) with the flow offloaded runs 654 Mbit/s median,
  666 peak on VHT80 2x2 — the air ceiling, not the worker. The 160–201 figures were KASAN+lockdep
  roughly halving a CPU-borne path plus offload not engaged. Lock-churn lever landed in _c14ecd5_
  (patch 0007); the single-worker structural limit is dormant below a faster PHY. Numbers in memory.

- [x] **A175.** `ft_wifi_exit()` blocked on RTNL with the CDX transaction held, the reverse of the bind
  path's order (transaction under RTNL via `dpa_setup_tc`) — a lock inversion lockdep reports at unload
  once a table has been bound; hidden until A174 restored lockdep — fixed (this commit): RTNL first.

- [x] **A174.** The netlink cb_mutex lockdep name table stopped at 33 while `MAX_LINKS` is 64, and moal's
  socket sits at 63: a nameless class WARNs, `debug_locks_off()` disables lockdep and sets the console
  to level 15 on every test-image boot since the radio was added — fixed (this commit): patch 093 names
  every slot.

- [x] **A172.** VWD drained its queues through `eth0`'s NAPI, which is enabled only while `eth0` is
  open — never, on this board — so the portal's dequeue interrupt stayed masked and only the WAN port's
  transmit confirmations kept the path moving — fixed (this commit): VWD owns a NAPI per CPU and portal.

- [x] **A166.** `dpaa_get_vap_fwd_fq()` dereferenced a slot whose queues may not exist yet (legacy
  owner creates the record before the open) — fixed (this commit): failing return, all callers check.

- [x] **A164.** `process_vap_rx_fwd_pkt()` took the global `vaplock` and a `dev_hold`/`dev_put` pair per
  frame — fixed (this commit): RCU read section; the retire path publishes with release semantics.

- [x] **A171.** A non-DPAA device in an offload flowtable (a VAP, which fw4 always lists once Wi-Fi
  is in the LAN bridge) was refused, which fails the whole table and drops every port to software —
  fixed (this commit): bound passively, its flows declined into the software fast path.

- [x] **A170.** `dpa_get_ifinfo_by_netdev()` matched a VAP record by address alone, and the record
  outlives its device by one workqueue hop — fixed (this commit): VWD must still own the device.

- [x] **A169.** The VAP-id allocator rotated through all 32 slots before reusing one, and each slot's
  65 frame queues live until module exit, so restarts grew the table to 2080 queues —
  fixed (this commit): prefer a free slot whose queues exist, bounded by peak concurrent VAPs.

- [x] **A168.** `dpaa_vwd_init()` failing refused to load `cdx.ko`, so a board without the Wi-Fi
  offline port had no offload at all — fixed (this commit): non-fatal; `dpaa_vwd_ready()` gates
  every later use.

- [x] **A163.** The IPsec egress encoder passed hash 0 to `dpaa_get_vap_fwd_fq()`, pinning every
  encrypted flow to a VAP onto queue 0 and one CPU — fixed (this commit): spread by SA handle.

- [x] **A162.** `moal` defaulted `tx_skb_clone=1` and so `pskb_copy`'d every transmitted frame on
  its single TX worker, the second-largest item on the pegged core — fixed (this commit): default 0,
  the cloned/headroom predicate it bypassed still copies what needs copying (patch 0004).

- [x] **A161.** Use-after-free in the Wi-Fi driver's transmit path: `wlan_dequeue_tx_packet()` read
  `ptr->sta` after the send helpers dropped `ra_list_spinlock`, racing `wlan_wmm_delete_peer_ralist()`
  on a station leaving under load — fixed (this commit): re-validate under the lock (patch 0003).

- [x] **A160.** Read Wi-Fi RX descriptors before handing off or freeing their skb (patch 0002); 64 EasyMesh drop callbacks pass under DUT KASAN.
  (_:/^mwifiex: read receive ownership before freeing the packet_).

- [x] **A157.** Bridged multicast looked installed-but-never-matching on the
  first rig run; not a defect — the injector used a plain UDP socket, whose
  default multicast TTL of 1 the soft parser excepts before classification.
  With TTL 64 the group matches every frame (_9550336_).

- [x] **G1.** `/dev/cdx_ctrl` ioctl dispatcher was ungated — added a CAP_NET_ADMIN
  check ahead of the command-table lookup (_815a0ca_).

- [x] **N1.** FCI/abm/NETLINK_KEY ipsec-offload bus had no capability gate —
  fixed: per-message `netlink_capable(skb, CAP_NET_ADMIN)` on all three handlers (`test_fci_netlink_caps.py`).

- [x] **G2.** Single-open gate had a mis-rejection window — replaced with a single
  atomic_cmpxchg(1→0).

## Critical

- [x] **C1.** auto_bridge L2FLOWA_IP_SRC/DST memcpy trusted attacker nla_len into a
  16-byte union — nla_policy caps NLA_BINARY len to the field size.

- [x] **C2.** FCI inbound trusted sender nlmsg_len for OOB-sized payloads —
  validate fci_msg->length against skb->len and FCI_MSG_MAX_PAYLOAD.

- [x] **C3.** IPR release loop walked FMAN-supplied num_entries unbounded — cap
  against reassly_bp->size / entry-size before the release loop.

- [x] **C4.** IPR ref_count (uint8_t) could wrap on double-decrement — zero-check
  and drop before decrementing.

- [x] **C5.** IPR deinit was a stub leaving the timer kthread and FQs live (UAF on
  unload) — full kthread-stop + FQ retire/oos/destroy + bpool free.

- [x] **C6.** dpa_cfg scaled allocations by attacker-influenced counts — sanity
  caps + kcalloc, num_fmans==0 rejected, sub-counts allow legit zero.

- [x] **C7.** Six fm_index checks used `> num_fmans` (one index OOB) — all flipped
  to `>=`.

- [x] **Bonus.** cdx_ctrl_deinit (.text) referenced cdx_cmdhandler_exit
  (.exit.text) — dropped __exit so the section reference is legal.

- [x] **C8.** queue_no/port_idx/dscp used as unchecked array indices from userspace
  — entry bounds checks added in dpa_cfg.c and cdx_ehash.c.

- [x] **C9.** Test ioctl kzalloc overflow — mooted (_815a0ca_): the buggy code
  was deleted with the testapp scaffolding (see C9b), not sanity-capped.

- [x] **C9b.** Dead testapp scaffolding remained compiled-in — deleted dpa_test.c,
  testapp.c and the CDX_CTRL_DPA_CONNADD ioctl + structs (moots H10).

- [x] **C10.** Raw netlink `.input` handlers (FCI cap-fail ack/`fci_outbound_err`
  over-read, `ipsec_nlkey_rcv` short-skb memcpy) got no core length validation —
  fixed: all bounded against `skb->len`. Distinct from C2 (payload-parse path).

## High

- [x] **H1.** Concurrent CDX_CTRL_DPA_SET_PARAMS ioctls could UAF fman_info —
  dpa_cfg_lock mutex, -EBUSY re-init reject, err_ret unwind (_815a0ca_).

- [x] **H3.** IPsec shared-desc error paths leaked auth/cipher key DMA maps —
  two-label unwind + SA_SH_DESC_BUILT rollback on add failure.

- [-] **H4.** CAAM shared-desc map-then-unmap suspected bug — wontfix: deliberate
  cache-flush idiom; SEC reads the desc via the ipsecsa handle; documented.

- [x] **H5.** NAT-T SPI slot check used `> MAX_SPI_PER_FLOW`, letting the "full"
  sentinel index the array — reject with `>=`.

- [-] **H6.** auto_bridge per-bucket lock-drop iteration suspected UAF — wontfix:
  no state crosses the drop; entries rebound per bucket under lock.

- [x] **H8.** abm sysctls lacked a capability gate and abm_max_entries accepted 0 —
  CAP_NET_ADMIN check + proc_douintvec_minmax bounds 1..1e6.

- [x] **H9.** Static query-snapshot cursors raced concurrent enumerators — per-file
  query mutexes + mc bucket spinlocks; mutator walks tracked under A2.

- [x] **H10.** strncpy_from_user truncation unchecked — mooted: all four sites
  lived in dpa_test.c, deleted with the C9b test-scaffolding removal.

- [x] **H7 (partial).** net_device stored without dev_hold — dev_hold/balanced
  dev_put added; the drain's sleep-under-spinlock residual closed as H7-r.

- [x] **H7-r.** `rtnl_lock()` under `spin_lock_bh(&abm_lock)` on the abm drain —
  fixed: `bridge_list_rtevent` spliced to a local list under the lock, notify
  after unlock (`test_abm_port_flap.py`).

- [x] **H2 (partial).** IPsec keys not zeroed on free — kfree_sensitive on the
  SA-context keys; the query-snapshot sibling leak is reopened as H2-r.

- [x] **H11.** `abm_fdb_can_expire` took `abm_lock` with plain `spin_lock`
  (self-deadlock / `{SOFTIRQ-ON-W}` lockdep hazard) — fixed: all three sites
  switched to `spin_lock_bh`.

- [x] **N3.** `cdx_get_ipsec_fq_hookfn` had no unregister (failed init wedged
  every later load until reboot) — fixed (_81421c2_ patch 010 regen, _b2342ce_
  cdx): all five hook families get unregister-on-deinit. Sibling filed as N7.

- [x] **H2-r.** SA query snapshots memcpy'd full cipher/auth keys and were
  plain-`kfree`d — fixed (_5376281_): frees switched to `kfree_sensitive`,
  fill slice zeroed. Closes H2 fully.

- [x] **N5.** Five CAAM/bman `dma_map_single` results tested with `!addr` (real
  failures reached hardware) — fixed (_5376281_): all use `dma_mapping_error()`.

- [x] **N8.** Five iface stats getters dropped `dpa_devlist_lock` between lookup
  and use — fixed (_062484a_, _9c103b9_): lock held across read/reset, eth HW
  teardown moved outside the lock. Non-FCI walkers filed as N10.

## Medium

- [x] **M1.** Query of 6-8 listener groups OOB'd the reply buffer — pagination
  reserves 2 cmds/group, pages via bIsValidEntry look-ahead.

- [-] **M2.** dev_get_by_name leaks (control_vlan) — wontfix: control_vlan paths
  are NULL-guarded and balanced; a missed dpa_wifi sibling is filed as N4.

- [x] **M3.** Unbounded sprintf chain in the fqid_stats procfs handler — converted
  to seq_file; two ucode_frag siblings of the same class filed as N2.

- [x] **M4.** %px and raw %p handle prints in cdx debug output — %px removed,
  sensitive handle prints flipped to %pK; hashed %p left per policy.

- [x] **M5.** auto_bridge netlink dispatch used signed nlmsg_type with no default
  arm — narrowed to u16, unknown types return -EINVAL.

- [x] **M6.** auto_bridge exit hot-spun on bare schedule() waiting for l2flow drain
  — bounded 5s wait with 1-jiffy sleeps and pr_warn on timeout.

- [x] **M7.** IPsec table-entry add left the shared descriptor dangling on failure
  (explicit TBD) — SA_SH_DESC_BUILT rolled back, entry/ct/info freed on unwind.

- [x] **M8.** Full-group mcast delete unlinked shared list state lock-free —
  list_del now under the bucket spinlock, sleeping HW teardown after unlock.

- [x] **M9.** mcast ADD unwind could leak pCtEntry/pRtEntry if a future path failed
  after wiring them — err_ret now frees both, defense in depth (_c23817b_).

- [x] **M10.** Cdx_GetMcastMemberId returned ids stale across dropped bucket locks
  — mc_mutators_mutex serializes ADD/REMOVE/UPDATE at the dispatcher.

- [x] **M11.** GetMcastGrp returned a group pointer freeable after the bucket lock
  dropped — the same mc_mutators_mutex closes the window.

- [x] **M12.** REMOVE fast path keyed on count alone; wrong names wiped the group —
  every listener pre-validated, mismatch returns ERR_MC_CONFIG.

- [x] **M13.** Duplicate names in REMOVE still tripped the count-match full delete —
  member_id bitmap dedupes, repeats rejected with ERR_MC_CONFIG.

- [x] **M14.** cmm_parse_rtattr logged rta->rta_len after loop exit (OOB read on
  a truncated rtattr) — fixed: logs remaining length only.

- [x] **M15 (partial).** FMAN PCD didn't replicate IPv4 mcast to listener subifs
  — fixed: dev_mc_add/del + wmb before ADD publish; UPDATE barrier → M15-r.

- [x] **N2.** `/proc/ucode_frag/*` read handlers sprintf'd into the `__user`
  buffer (M3's class) — fixed (_b593f93_): converted to seq_file, proc entries
  removed at deinit, NULL `bp->pool` deref dropped.

- [x] **M15-r.** UPDATE-path mcast publish lacked the ADD-path's `wmb()`, and the
  REMOVE unlink's invalid-flag store used a host-order macro on BE flags —
  fixed (_5376281_): barrier added, store now ORs `cpu_to_be16(1<<15)`. Closes M15.

- [x] **N4.** `dpaa_vwd_init`'s `err7` unwind nulled `vwd.eth_priv` without
  dropping the `get_eth_priv` ref — fixed (_5376281_): `dev_put` added.

- [x] **N9.** `alloc_iface_stats` returned SUCCESS with a NULL slot on freelist
  exhaustion — fixed (_1f996c0_): frees `last_stats` and returns FAILURE; add
  cascades free stats on `dpa_add_port_to_list` failure.

- [x] **N11.** The VAP ioctl state machine slept under `spin_lock_bh(vaplock)` —
  fixed (_7510673_): ADD claims the slot `VAP_ST_CONFIGURING`, sleeps unlocked,
  publishes under the re-taken lock. Lifetime residue filed as N13.

- [x] **N12.** Deinit never freed the interface list (`dpa_release_iflist` had
  zero callers) — fixed (_a34063c_): pop-under-lock/release-outside sweep,
  registered after `tx_exit`. Adjacent teardown leaks filed as N14.

- [x] **N13.** VAP REMOVE/RESET tore down state lock-free consumers could still
  reach — fixed (_de0aef4_): rtnl-held `vwd_unpublish_vap` + `synchronize_rcu`
  grace before `vwd_vap_down`. Residue filed as N15.

- [x] **N14.** Teardown gaps (un-ifdef'd `destroy_fwd_tx_fqs`, unreclaimed proc
  dirs, fqid tracking nodes, stats MURAM carve) — fixed (_79089f1_). Failed-
  injection MURAM/HW residue accepted.

- [x] **N15.** VAP/netdev lifetime residue — fixed (_f094aba_): NETDEV_UNREGISTER
  notifier, VLAN aliases republished on re-ADD, rtnl-held ioctl drain; cdx.ko
  now depends on 8021q.ko.

- [x] **N19.** CBC+HMAC wire showed 26x the seq-duplicates of GCM (per-job PDB
  STORE was GCM-only) — fixed (_1055403_): extended to every cipher, CBC dupes
  0.154%→0.006%.

- [x] **N18.** Descriptor KEY commands DMA-read key bus addresses unmapped at
  build time (fatal under IOMMU/SWIOTLB) — fixed (_14722d1_): mappings live in
  the SA context, released in `cdx_ipsec_sec_sa_context_free`.

- [-] **N17.** "cmm-programmed IPsec inner flows heavily lossy" — not-a-bug: not
  reproducible on a clean boot (TCP 2.54 Gbit/s, 99.996% classified); evidence
  was test/boot artifacts, the one real residual refiled as N19.

- [x] **N10.** Devlist discipline sweep (OH `itf_id` 0 aliasing onif 0, non-FCI
  walkers lockless, missing `dpa_add_wlan_if` checks) — fixed (_26b408a_).
  Sleeping-under-vaplock and deinit list leak filed as N11/N12.

## Low / Hardening

- [x] **L1.** Fixed-seed Jenkins/jhash on attacker-chosen L2-flow keys — fixed
  (_89e5b32_ + _bf8c453_): per-boot-keyed hsiphash/siphash; jenk_hash.h deleted.

- [x] **L2.** strcpy into equal-sized IF_NAME_SIZE buffers across cdx control paths
  — full sweep to strscpy(dst, src, sizeof(dst)); none remain.

- [x] **L3.** sprintf into small fixed name buffers in cdx procfs — snprintf
  bounded by sizeof(node->name).

- [x] **L4.** proc_create("fci", 0, ...) left permissions implicit — mode set to
  0444, read-only intent explicit.

- [x] **L5.** Dead unimplemented ioctl prototypes in cdx_ioctl.h — stubs plus
  supporting structs/macros removed (incl. a cmd-number collision).

- [x] **L6.** Reassembly release misnamed cpu_to_be* on BE-to-host reads — renamed
  be*_to_cpu, u8→u16 zero-extend documented; no-op on LE.

- [x] **L7.** UBSAN array-bounds on the flex-array subscript in create_ethernet_hm
  — store converted to pointer arithmetic, semantics unchanged.

- [x] **L8.** cmm sig_term_hdlr logged benign ENOENT for an already-removed pidfile
  — both cleanup sites report only errno != ENOENT.

- [x] **N6.** `abm_retransmit_delay` accepted 0 (work spins) and negatives (work
  parked ~forever) — fixed (_d8083c6_): handler rejects `<= 0` with -EINVAL,
  restores the previous value.

- [x] **N16.** eth4 (LAN) FMAN ingress came up dead on a fraction of boots (rx=0,
  link up) — closed as a one-off (not reproduced since; test tooling gates each
  boot on eth4 rx>0 with static neighbors). Reopen if it recurs.

## Corrections to the original review (wontfix / not-a-bug)

- [-] **A363 (wontfix, upstream).** `ipv6_change_dsfield()` leaves a `CHECKSUM_COMPLETE` value stale; on this box it
  takes a legacy ip6tables DSCP rule on routed multicast that the router itself listens to, which fw4 never builds.

- [-] **A326 (wontfix, toolchain).** KASAN images trip `buildpaths` QA: GCC's ASan global metadata (`asan_add_global()`)
  stores raw header paths, ignoring `-f*-prefix-map` (GCC 14.3 and 15.2); test-image only, and GCC stays unpatched.

- [-] **A142 (wontfix, CMM retirement).** Interface-statistics offsets truncating
  past record 121 — reachable only through CMM's interface registration, now retired (this commit).

- [-] **A79 (wontfix, CMM retirement).** `cmmUpdateFlows` iterator invalidation —
  CMM no longer runs; the source is kept only as reference (this commit).

- [-] **A156 (wontfix, CMM retirement).** A failed legacy multicast UPDATE in
  `cdx_update_mcast_group()` leaves listeners from earlier in the batch live,
  so FCI receives failure while hardware keeps the partial update. Closed on
  2026-09-21 under the CMM retirement decision: its callers are the IPv4/IPv6
  FCI handlers and the legacy ADD-on-existing-group path. Flowtable ownership
  rejects FCI dispatch in `comcerto_fpp_send_command()`. Both flowtable multicast
  learners instead call `cdx_mc_group_replace()`, which builds the new chain
  unpublished, frees it on build failure, and publishes only after all listeners
  succeed. The legacy defect is retained until that control path is removed.

- [-] **A155 (wontfix, CMM retirement).** One DUT reset was observed during a
  CMM-owned IPsec UDP transfer (400 Mb/s, 1300-byte datagrams, WAN to LAN,
  non-KASAN image). No console trace was captured, and the LAN segment was
  flapping; the root cause remains unconfirmed. Closed by scope decision on
  2026-09-21: CMM is being retired, so further legacy-mode reproduction and
  repair are out of scope.

- [-] **N20 (not a bug).** "Same-SPI reinstall blackholes the tunnel" was a test
  artifact — reinstalling one peer's SA rewinds ESP seq to 1, the other peer
  correctly rejects the rewound seqs (RFC 4303); no cdx defect.

- [-] **X1.** "256B memset + partial fill info leak" — wontfix: memset(p,0,256)
  zeros the full rbuf before the partial fill; surplus bytes are zeros.

- [-] **X2.** "strcpy IF_NAME_SIZE overflow" — wontfix/fixed: downgraded to L2 and
  swept to strscpy (_89e5b32_); all cdx name copies now dst-size bounded.

- [-] **X3.** "dpaa_eth_refill_bpools suspected leaks" — wontfix: the skb
  backpointer lives in the BMan hardware-owned frag pool; error paths free clean.

- [-] **A9 (not a bug).** "Tunnel TX encap never offloads — ucode `INSERT_L3_HDR`
  punts" — the oracle was wrong, not the ucode; rig re-test measured encap
  offloaded at 9.14 Gbit/s with the A72s 96.4% idle. Residue filed as A135-A136.

- [-] **A12.** "PPPoE RX-decap missing classifier install" — wontfix: the PPPoE
  strip is an HM chained on the inner CT entry, not a table.

- [-] **A15.** "cmm has no incoming xfrm subscription" — wontfix: the af_key km
  hook broadcasts SA events on NETLINK_KEY grp1, cmm binds via libfci; restart
  confirmed no resync gap (recoverable via `ip xfrm state flush`).

- [-] **N7.** "vwd nf hooks leak on cdx unload with fast path enabled" —
  wontfix/not-a-bug: hooks registered at module init (toggle only flips the gate
  flag), every path unregisters exactly once.

## Architectural themes

- [x] **A1.** External command fields validated ad hoc per cmdproc — fixed: FCI
  bus + cdx dispatcher routed through one validator-table idiom (2 latent bugs fixed).

- [x] **A1a.** No shared bounds-check idiom — fixed (_cf1fa1b_): added
  cdx_cmd_validator.{h,c} (spec table + cdx_dispatch_cmd).

- [x] **A1b.** control_vlan migrated as the prototype — VlanCommand length + action
  validator, cmdproc reduced to a dispatch tail-call (_f2f3a82_, _c4d3965_).

- [x] **A1c.** Remaining 13 cmdprocs (~120 codes) migrated to validator tables with
  per-command length bounds.

- [x] **A1d.** /dev/cdx_ctrl ioctl switch replaced by table-driven
  cdx_ioctl_table[] with CAP_NET_ADMIN gate + ENOTTY on unknown cmd (_ed082ea_).

- [x] **A1e.** Per-subsystem inner cmd_code switches removed — each cmdproc is a
  one-line dispatch tail-call.

- [x] **A2.** Locking assumptions were implicit per-file folklore — top-of-file
  Concurrency: blocks + sparse __must_hold() across cdx/abm/fci (_d99bb62_).

- [x] **A3a.** IPR init leaked bpools/kthread/FQs on failure — fixed (_b5a7bf8_ +
  _78ac2af_): nested unwind cascade; deinit tears down FQs via ipr_fqs[].

- [x] **A3b.** fqid procfs mkdirs left earlier dirs on later failure — nested
  err_remove_* cascade; deinit proc_removes the whole tree.

- [x] **A3c.** l2flow_cache leaked when brroute_cache creation failed —
  destroy+NULL l2flow_cache on that error path.

- [x] **A3d.** abm_init leaked earlier subsystems on later init failure — goto
  cascade runs each matching _fini/_exit in reverse order.

- [x] **A3e-r.** `dpa_add_eth_if` cascade leaked the netdev ref + stats slot, eth
  removal leaked `last_stats`/`priv->ifinfo` — fixed (_dffbbd6_): guarded
  `dev_put`, `err_stats` unwind, eth arm in `free_stats`. Closes A3; N8/N9 filed.

- [x] **A4.** Debug scaffolding shipped as production — dpa_test.c removed, IPR
  deinit stub implemented, %px/%p prints flipped to %pK.

- [x] **A5.** Sanitizer bring-up surfaced 4 vendored-kernel bugs (qbman, sdk_dpaa,
  sdk_fman, netlink) — fixed as patches 090-093, shipped to both images.

- [x] **A5a.** qbman dpa_alloc_new kmalloc'd GFP_KERNEL under spin_lock_irq —
  patch 090 preallocates all list nodes before the lock, frees leftovers after.

- [x] **A5b.** dpa_get_channel held a spinlock over qman_alloc_pool (sleeps) —
  patch 091 swaps it for a mutex; the only caller is probe-time process context.

- [x] **A5c.** A shared lockdep class made FmPcdLockTryLockAll's inner locks look
  recursive — patch 092 adds a SINGLE_DEPTH_NESTING try-lock variant.

- [x] **A5d.** NETLINK_L2FLOW=33 got a NULL lockdep name from the 0..32-only
  cb_mutex string table — patch 093 names indices 32 (KEY) and 33 (L2FLOW).

- [x] **A6.** Tunnel handlers walked 16-byte FCI name fields as C strings (KASAN
  OOB) — fixed (_9f9b69d_): HASH_TUNNEL_NAME/M_tnl_get_by_name take maxlen.

- [x] **A7.** Fuzzer only hit dispatcher length checks — fixed (_0bf177b_): 30
  payload-body mutation cases (10 cmds × all_ff/high_enum/no_nul_str) + oracle.

- [x] **A8.** cdx never freed its CAAM job ring, tripping the caam_jr busy check on
  reboot — idempotent release from the deinit chain + reboot notifier.

- [x] **A9 (decap portion).** TX-offload test was a false positive (stale
  baseline) — fixed: reframed as a tripwire; RX decap proven offloaded (6o4+4o6).
  TX-encap residual stays open as A9.

- [x] **A10.** RouteEntry.id stored the U32 wire route id as U16, silently
  truncating on ADD — widened to U32; API/hash/wire already U32 (_d61c50f_).

- [x] **A11.** FORTIFY warned on memcpy into [0]-tails in fm_ehash.h (patch 099 not
  in SRC_URI) — all 7 tails now C99 flex arrays, recipe ships 099 (_e499b98_).

- [x] **A13.** Vendored CPE_FAST_PATH hunk took rtnl_lock under all_ppp_mutex —
  NEWLINK now sent after mutex drop via dev_hold (patch 070).

- [x] **A14.** H2 key-zeroing was unobservable — test-image-only probe snapshots the
  post-kfree_sensitive cipher_key to /proc/cdx (_5358b5b_).

- [x] **A16.** NAT-T fast-path push threw away the classification-entry rc (reply
  stayed NO_ERR) — fixed (_d5be3ae_): rc captured, propagated as ERR_CREATION_FAILED.

- [x] **A17.** SET_KEYS wrote through sa before the NULL check — stale-sagd
  NULL-deref; assignment moved after the ERR_SA_UNKNOWN return (_d5be3ae_).

- [x] **A18.** NAT-T push wrote sa->ct->natt_in_refcnt after ignoring add-entry
  failure — now bails to err_ret; the callee frees+NULLs sa->ct (_d5be3ae_).

- [x] **A19.** Three SA leaks (procfs wrapper on mkdir-fail, release-path wrapper,
  shdesc_mem) — symmetric kfrees added (_cd0548c_).

- [x] **A20.** ipsec_nlkey_rcv took x->lock without BH disable vs the softirq
  xfrm_timer — fixed (patch 040, _d5be3ae_): three NLKEY pairs → spin_lock_bh.

- [x] **A21.** Deinit from a failed init crashed in qman_ceetm_sp_release(sp=
  NULL) — fixed (_d236aa3_): SP claim passed explicitly + NULL-guarded, init
  failure propagates.

- [x] **A22.** gateway-dk cdx_cfg.xml OH portid 8/9 tripped the espschema
  `$logicalportid lt 9` gate, breaking ESP recognition — fixed (_d5be3ae_):
  restored to NXP 9/10.

- [x] **A23.** ipsec_bp registered but never seeded — SEC hit BPDERR, silent drops;
  dpaa_bp_alloc_n_add_buffs(512, act_skb=1) added with unwind (_d5be3ae_).

- [x] **A24.** DNCPE-2358: two SEC descriptor defects (SAVECTX carried GCM class-1
  context forward; cross-DECO refetches unordered vs PDB.seq writeback) — fixed
  (_451bc18_): SERIAL without SAVECTX + per-job PDB+stats STORE; GCM re-enabled.

- [x] **A25.** AES-128-CTR lacked the RFC 3686 nonce trim and CTR PDB fields —
  fixed (_d5be3ae_): extra_size=4 trim + ctr_nonce/ctr_initial=1 in both PDBs.

- [x] **A26.** ASK patch stack compiled with ~52 warnings — fixed (_3b93e0e_):
  010/040 regenerated warning-free.

- [x] **A27.** IPsec SA handle set by a lockless `xfrm_state_handle++` (aliased
  handles, u16 wrap → ERR_SA_DUPLICATED rekey blackhole) — fixed (patch 040):
  assigned at byh-insert under xfrm_state_lock with dedup, counter seeded once.

- [x] **A28.** xfrm_input inbound-offload submit passed x->handle to SEC before
  the XFRM_STATE_VALID check, and x->offloaded was never cleared on delete —
  fixed (patch 040): submit gated on VALID, `__xfrm_state_delete` clears it.

- [x] **A29.** af_key SET_OFFLOAD could re-mark a DEAD SA offloaded — fixed
  (_bad0464_): sets `offloaded=1` only under `km.state==XFRM_STATE_VALID` inside
  `x->lock`; clearing stays unconditional.

- [x] **A30.** `ctnetlink_change_permanent()` short-circuited the whole ct update
  when CTA_STATUS carried IPS_PERMANENT, dropping bundled attrs — fixed (patch
  050): gates on the IPS_PERMANENT *delta*, pin via atomic set_bit.

- [x] **A31.** `ctnetlink_change_permanent` unpin-on-IPS_PERMANENT-absence looked
  unsafe — proven safe (patch 050): the sole controller (cmm) always echoes full
  status and clears the bit only on a deliberate teardown; routine updates send
  no CTA_STATUS. Invariant documented in the handler, no behavior change.

- [x] **A32.** Forwarded NATed flows through a vlan-aware bridge (`br-lan.N`) ran
  on the CPU (not a cdx onif → ingress/egress resolution failed) — fixed
  (_d85724d_): physical-port substitution + `underlying_input_itf` fallback.

- [x] **A34.** cmm `VLAN_FILTER` build asymmetry (`make cmm` omitted it, the
  recipe defined it) — fixed (_25f85e8_): `cmm/Makefile` carries the single
  authoritative define list; also fixed a short netlink attribute space.

- [x] **A35.** Two patch-010 TODOs — fixed: (a) `skb_fraglist_to_sg_fd`
  linearizes oversized-fragment frames instead of dropping (_8ffdd9c_); (b) the
  `skb_scrub_packet` ipsec_offload secpath exemption proven correct, TODO
  replaced with a rationale (_639ca25_).

- [x] **A36.** Five audit smells confirmed + **fixed** (_051b8c4_): ehash lock leaks,
  sysfs IRQ-off returns (new patch 101), RICP clobber, libnfnetlink UAF, fmc dedup.

- [x] **A37.** Two IPsec-FQ setup leaks in cdx `dpa_ipsec.c` — fixed (_dd37089_):
  `err_ret` unwinds the exception FQs, `err_ret2` releases the fqid range.

- [x] **A40.** fmc's `fmc_exec_htnode` marshalled fmlib's 88-byte struct into the
  120-byte uapi ioc struct, so every ehash node got `table_type=0` (wrong ucode
  AD class) — fixed (_953051c_): struct made layout-identical + ioc buffer memset.

- [x] **A41.** The kas dpa_app build didn't enforce `-Wall -Werror` (its recipe
  CFLAGS override dropped them), so the shipped binary escaped the warning-free
  policy — fixed (`dpa-app_1.0.bb` CFLAGS append).

- [x] **A44.** `ipv4/ipv6_reassly_offset` in `FM_PCD_CcRootBuild` were declared
  uninitialized yet written into every non-ETHERNET table's AD (stack residue
  into ucode descriptors) — fixed (_953051c_): both init to the 0xff sentinel.

- [x] **A45.** `externalHash` type-confusion — real but unreachable; dead surface
  excised (_bd9f289_), marshalling half already resolved (_953051c_).

- [x] **A42.** Socket-update mutate-then-fail — already fixed (_dd96e1d_): HEAD is
  validate-then-commit (entry was stale). The confirm pass surfaced four live
  same-shape route-ref bugs → A48-A51.

- [x] **A46.** `FM_PCD_HashTableAddKey` type confusion on the
  `FM_PCD_IOC_HASH_TABLE_ADD_KEY` path — fixed (_e690063_): ioctl case deleted,
  function removed, entry param tightened so the confusion is a compile error.

- [x] **A47.** FMan sysfs handlers used `local_irq_save` as an illusory
  pseudo-lock; `show_fm_risc_load` even slept 1s under it — fixed (_this
  commit_): removed the illegal sleep-with-IRQs-off and dropped the guard from
  15 read-only/inner-locked handlers. 3 debug-only register-select handlers keep
  a documented weak guard (a real FM-level lock is deferred, near-zero payoff).

- [x] **A52.** `/dev/fmX` FM_PCD modify/query ioctls dereferenced a user-supplied
  `param->id` as a kernel `t_Handle` (NXP-labelled "Security Hole") — fixed
  (patch 010): the 12 runtime modify/query verbs are stubbed to
  `E_INVALID_SELECTION` (A46 pattern), re-verified caller-free against the shipped
  fmc (build tree, not the incomplete `sources/fmc`). The six `*Delete` verbs are
  deliberately left live — fmc's teardown calls them, so stubbing them would
  break PCD teardown (don't "finish the family"); accepted unvalidated given the
  0600-root node and dormant delete path. DUT-boot (PCD still builds) is the gate.

- [x] **A43.** cmm MSP socket surface — closed (verified 2026-08-18, no code
  change needed): cmm-side deletions shipped in _dd96e1d_, cdx's
  `ERR_WRONG_SOCK_TYPE` rejection is the desired terminal state.

- [x] **A48.** cdx v4 socket-open resolved `route_id` twice, leaking one `nbref`
  per open — fixed (_6a62e61_): drop the orphan get, mirror v6. Runtime-confirmed.

- [x] **A49.** cdx `tunnel_free` was a bare `kfree` with no `L2_route_put`,
  leaking a route ref per tunnel delete — fixed (_6a62e61_): NULL-safe put +
  release before `remove_onif_by_index`. Runtime-confirmed.

- [x] **A50/A51.** cdx tunnel/SA route-set handlers dropped the old route then
  took the new one unchecked, committing a routeless binding with `NO_ERR` —
  fixed (_69ab942_): resolve-then-commit; cmm smells split to A54/A55.

- [x] **A53.** Dangling `RouteEntry->itf` slab-UAF on interface teardown (pinned
  routes survived `remove_onif_by_index` with the pointer intact) — fixed
  (_7432ef6_): pinned routes quarantined, deref sites NULL-guarded, onifs removed
  before free. KASAN-validated. Residue filed as A63/A64.

- [x] **A54.** cmm assumed the pre-A42 "cdx drops the old route on failure"
  contract, so a rejected route swap orphaned the fpp route handle — fixed
  (_733c599_): CTs torn out of HW on rejected re-register, holders roll back +
  re-arm `FPP_NEEDS_UPDATE`. Residue A66; A65/A67/A68 surfaced en route.

- [x] **A55.** cmm `module_socket.c` error-code truncation (negative rc narrowed
  to 65535) — fixed (_42379cb_): `int rc`, alloc failure → `CMMD_ERR_MEMORY`,
  negative transport errors keep their sign. Reporting residue filed as A75.

- [x] **A56.** `ipsec_push_sa_to_fast_path` installed the HW entry before
  resolving the xfrm state, and overwrote `sa->xfrm_state` without putting the
  prior ref — fixed (_02d4968_): unwind via `cdx_ipsec_delete_fp_entry` on lookup
  failure, put the old ref first; adjacent NAT-T `sa->ct` dangle also fixed.

- [x] **A57.** `M_tnl_add` hash-linked the tunnel before the fallible
  `dpa_add_tunnel_if` and discarded its result (real failure reported `NO_ERR`)
  — fixed (_02d4968_): program HW first, hash-link only on success, release onif
  + route on the failure arm (`test_tunnel_failslab.py`).

- [x] **A58.** `M_ipsec_sa_cache_create` linked the SA onto `sa_cache_by_fqid`
  before the fallible `sa_add` — fixed (_42379cb_): `sa_add` first, fqid link
  only on success, failure arm releases the SEC context.

- [x] **A59.** `struct _cdx_ctrl.lock` was a dead spinlock (never acquired; timer
  wheels run under `ctrl.mutex`) with a misdescribing concurrency comment —
  fixed (_6b6d9f2_): field/init deleted, comment rewritten.

- [x] **A60.** MURAM `dc zva` oops: socket-open `memset` of the MURAM stats block
  faulted on Device-nGnRE memory and wedged `ctrl.mutex` — fixed (_849b90f_): all
  five generic mem-ops switched to `memset_io`/`memcpy_fromio`. Comment falsehood
  tracked as A61.

- [x] **A61.** Patch 010's `etc/memcpy.c` aliased the IO copy helpers to plain
  `memcpy()` with a false "MURAM is cacheable" comment — comment fixed
  (_6b6d9f2_) and call-sites converted (_bad0464_): fm_replic + `fmbm_spliodn`
  use `_fromio`/`_toio` bounces.

- [x] **A62.** cdx RTP-relay opcode wrote truncated 64-bit VAs where the ucode
  expects MURAM offsets — fixed (_dd37089_): convert via
  `MURAM_VIRT_TO_PHYS_ADDR`.

- [x] **A63.** `mc4_exit`/`mc6_exit` leaked every live mcast group on unload —
  fixed (_f9afea9_): teardown extracted to a shared `cdx_mcast_group_destroy()`
  called by both the DELETE arm and a new exit drain.

- [-] **A64.** "insert_*_in_classif_table don't unwind `add_incoming_iface_info`
  on error" — closed (2026-08-20, not a bug): its only success effect is a scalar
  `entry->inPhyPortNum` copy (no alloc/refcount/link); nothing to unwind.

- [x] **A65.** cmm `sa_lock` ABBA inversion — fixed (_6b61392_): `sa_lock` is now
  a leaf taken after the canonical `itf → ct → rt → neigh` chain at every
  multi-lock site (`test_cmm_lock_order.py`). Review residue filed as A69–A73.

- [x] **A67.** `__cmmRouteNew` passed the tunnel's/SA's own family to the
  route-match helpers, so the family filters never fired — fixed (_42379cb_):
  both scans pass the route event's `rtm->rtm_family`.

- [x] **A68.** `__cmmSATunnelRegister` dereferenced `__cmmNeighAdd()`'s result
  with no NULL check (malloc failure crashed the daemon) — fixed (_6b6d9f2_):
  result checked, SA waits for the real neighbor event on failure.

- [x] **A69.** cmm `cmmCtShow` stack overflow: the render offset into the 1024-
  byte stack buffer was never clamped against `snprintf`'s would-be length —
  fixed (_23166a5_): offset clamped after every render call, terminated on error.

- [x] **A70.** cmm zombie SA on flow-update failure — fixed (_ae77bad_):
  `cmmSADelete`/`cmmSASetState` record the failure and still run `__cmmSARemove`
  (safe: `cmmUpdateFlows` unlinks every conntrack first).

- [x] **A71.** cmm `cmmSAFlush` could not report failure — fixed (_42379cb_): a
  per-entry `cmmUpdateFlows()` failure records `rc=-1`, flush still removes every
  entry, keytrack answers FCI_CB_STOP.

- [x] **A72.** cmm sa_table walk without `sa_lock` from the client-daemon thread
  (`cmmCtChange → … → cmmSAFind` racing `cmmSACreate`'s insert) — fixed
  (_42379cb_): `cmmCtChange` takes `sa_lock` (leaf) around the registration.

- [x] **A73.** cmm `cmm_print` called libcli's `cli_vabufprint` on the shared CLI
  handle from four threads unlocked, corrupting the buffer — fixed: the existing
  leaf `logMutex` now spans the whole output block, and is init'd unconditionally
  at startup (was gated on a logfile being configured). Lock-order test green.

- [x] **A74.** `cmmFeReset` dangling holder refs, missing `sa_lock`, fpp-route
  leaks — fixed (_ae77bad_): reset detaches SA/tunnel holders before the drains,
  releases ct/socket fpp-route refs, takes `sa_lock` innermost, `__cmmCtRemove`
  unlinks tunnel-route hash nodes. KASAN-validated.

- [x] **A75.** cmm client error reporting gaps (A55 residue) — fixed (_f9afea9_):
  daemon puts `CMMD_ERR_UNKNOWN` for transport `rc<0`, `cmmSendToDaemon`
  distinguishes msgrcv from `daemon_errno` failure, `getErrorString` names the
  five 32000-range codes.

- [x] **A76.** unbounded local-registration recursion — fixed (_f9afea9_): a
  function-static depth counter in `____cmmCtLocalRegister` saturates at 4
  (safe: `ctMutex` serializes entry). Iterator-invalidation half is residue A79.

- [x] **A77.** RT_POLICY routes escaped `cmmFeReset`'s rt drain — fixed
  (_f9afea9_): the ct drain releases each conntrack's policy-route reference per
  direction, the `rt_table_by_gw_ip` unlink handled inside `__cmmRouteRemove`.

- [-] **A78.** "Whether the forward engine preserves tunnel objects across
  `FPP_CMD_IPV4/IPV6_RESET`" — closed (2026-08-20, not a bug): the reset handlers
  tear down only cts/sockets/routes; tunnels freed solely via `TNL_handle_DELETE`.

- [x] **A81.** cmm `cmmd.h` hard-coded MC error wire values — fixed (_eb594f0_):
  `CMMD_ERR_MC_*` now alias the `FPP_ERR_MC_*` constants so drift is a compile
  error (numerically identical).

- [x] **A82.** cmm `CMMD_CMD_SOCKET_SHOW` missing length check — fixed
  (_eb594f0_): added a `cmd_len < sizeof(*cmd)` guard before the first deref.

- [x] **A83.** cdx `rtp_flow_free`'s NULL-MURAM-handle leak branch is provably
  unreachable (fm0 handle is a write-once init global, non-NULL whenever
  `rtp_info` exists) — invariant documented in-code, no behavior change.

- [x] **A86.** cdx sdk_dpaa `dpaa_submit_{outb,inb}_pkt_to_SEC` rewrote
  `skb->data` in place, corrupting a live tcpdump clone on the offload iface —
  fixed (_99013a7_): `skb_cow_head` before the in-place writes (net-header
  pointer re-derived after; audit-confirmed COW-safe). Diagnostic-only.

- [x] **A87.** cdx sdk_dpaa `dpa_add_dummy_eth_hdr` (cellular offload inbound)
  wrote a dummy Ethernet header into a possibly-shared head — fixed (patch 010):
  `skb_cow_head` before the in-place write (after the existing realloc, no
  double-realloc; audit-confirmed). Same class as A86.

- [x] **A88.** cdx sdk_dpaa `dpaa_submit_inb_pkt_to_SEC` handed Linux a shifted
  `skb->data`/inflated `len` on its post-shift give-to-linux failure returns —
  fixed (patch 010): a shared `err_giveback` path restores data/len (delta form,
  realloc-safe) on all three post-shift returns. Error-path only.

- [x] **A89.** cdx sdk_dpaa enqueue-failure recycled the SGT buffer with a stale
  skb `opaque` + unreleased DMA maps — fixed (patch 010): unmap + clear opaque
  before recycle. Defensive hygiene (audit: opaque was dangling-but-shadowed,
  unmaps no-op on this coherent-DMA SoC); sibling paths → A90.

- [x] **A91.** `ip_output()` ipsec-offload early-return leaked `rcu_read_lock` on
  mainline 6.12.103 (rcu-wraps `ip_output`, unlike NXP 6.12.49) — fixed (patch 040):
  unlock before the offload return. Surfaced by the mainline-regen audit.

- [x] **A92.** `xfrm_output_one()` overflow guard leaked ≤6 `xfrm_state` refs + the skb
  on ≥6-transform bundles — fixed (patch 040): `goto out` → `goto error_nolock`. Latent,
  inherited verbatim from NXP; sibling A94 (async path) left open.

- [x] **A93.** mcast failslab sweeps flaked under KASAN — `fail-nth` counted page-alloc
  faults (`CONFIG_FAIL_PAGE_ALLOC`), burning the sweep window before the cdx allocs —
  fixed (ask.cfg): dropped `FAIL_PAGE_ALLOC` so `fail-nth` counts slab only. A70 residual.

- [x] **A69.** CT register leaked the main-route refs on the tunnel-route failure
  path (`ct_free()` never released the orig/rep `L2_route_get` nbrefs, pinning
  the routes forever), same family as A48/A49/A50 — fixed (_616db95_): new
  `ct_free_unresolved()` releases all four refs; register sites funnel through it.

- [x] **A70.** Intermittent failslab-sweep failures ("never drove <alloc> to
  NULL") — root-caused and fixed (harness-only): the askd-agent's per-request
  flip of the *global* `failslab/ignore-gfp-wait` knob left sweeps running with
  GFP_KERNEL exempt. Fix: set it once at startup, arming read-verifies + fails loud.

- [x] **A90.** A89's SGT-recycle siblings (`dpaa_submit_outb_pkt_to_SEC`,
  `dpa_ipsec_ern_cb`) — fixed (_5dedd89_): outbound mirrors the A89 unwind, the
  ERN cb fully unwinds software SGT FDs; bman-release scrub + bounded walks folded in.

- [x] **A94.** `xfrm_output_one()` async `-EINPROGRESS` exit leaked the collected
  offload vec refs — fixed (_466d0e7_, patch 040); unreachable under valid
  config, hardening only.

- [x] **A85.** Raw kernel `t_Handle`s crossing the FM_PCD ioctl + cdx
  `SET_PARAMS` boundaries — fixed (_6781310_): generation-tagged cookie
  registry in the FMD wrapper, translation on both boundaries (fmc/dpa_app
  unchanged). Folded in from the audit: a MATCH_TABLE_SET heap overflow
  (toothless `ASSERT_COND` → hard reject), the `pcd_handle` fd type check
  (`fm_file_is_pcd`), and a `release_cfg_info` kfree-of-userspace-pointer on
  error unwinds. Residue A102-A104.

- [x] **A80.** mcast REMOVE clear-before-HC-sync leak — fixed (_5261828_):
  pending-free quarantine drained on the next successful sync; DeleteKey gained a
  tri-state so pre-unlink failures leak loudly instead of deferred-freeing live
  chains. Residue filed as A95-A97.

- [x] **A95.** Free-after-failed-DeleteKey on the non-mcast paths (ct_remove,
  socket, rtp, ipsec, l2br) — fixed (_42ad324_): quarantine generalized to
  cdx_ehash.c, a central `cdx_ehash_delete_entry()` owns handle disposition,
  CT gets a no-reoffload latch and the bridge a tombstone on pre-unlink
  failures. Residue filed as A98-A101.

- [x] **A98.** AddKey published the replacement cumulative node before its sync,
  then returned -1 on sync failure — every caller freed the still-linked entry
  (hardware UAF) — fixed (_334bb26_): the add stands (returns the index),
  the replaced node leaks loudly; -1 now strictly means never-linked.

- [x] **A96.** DeleteKey's pre-unlink bails left `EN_INVALID_CUMULATIVE_NODE`
  set on a still-linked node — fixed (_2a13911_): both arms restore the
  flag before returning; the unsynced arms keep it on the replaced (unlinked)
  node, where it belongs.

- [x] **A100.** SA caches walked from atomic context (dqrr `by_fqid`, the
  datapath hook on `by_h`) racing `ctrl.mutex` writers — fixed (_3bc8a5e_,
  a/b/d bullets in _2a13911_): one irqsave `sa_cache_lock` around every list
  mutation and both atomic readers, copy-out before unlock; per-SA skip
  replaces the bucket-wide SA_DELETE abort.

- [x] **A101.** L2 bridge flows leaked on unload (`M_bridge_handle_reset` was a
  stub, `CMD_RX_L2BRIDGE_FLOW_RESET` a no-op) — fixed (_402c01b_): reset
  flushes all buckets via `l2flow_remove()` under `ctrl.mutex`, command wired.

- [x] **A102.** FM_VSP ioctl family leaked/deref'd raw kernel VSP handles over
  /dev/fmX — fixed (_d564bb5_): 9th cookie class `FM_PCD_COOKIE_VSP` through
  the seven VSP verbs; non-Rx `p_fm_tx_port` rejected (A103-coupled). Residue A105.

- [x] **A104.** `cdxdrv_set_miss_action` fed CC-node (EXACT_MATCH) handles to the
  hash-only `FM_PCD_HashTableModifyMissNextEngine` (wrong-offset near-NULL MMIO
  read, exercised for any PCD with CC-nodes) — fixed (_876d051_): skip non-hash
  `dpa_type`s via the `get_cctbl_info` predicate.

- [x] **A105.** Six `LnxwrpFmPcdIOCTL` arms (VSP `INIT`/`FREE` +
  `FM_PCD_IOC_FRM_REPLIC_GROUP_DELETE`, compat+native each) returned `E_OK` on a
  `copy_from_user` fault (bare `break` → E_OK tail) — fixed (_1d21c8f_): all
  now `RETURN_ERROR(MINOR, E_WRITE_FAILED, NO_MSG)`, whole class closed.

- [x] **A99.** Re-add-after-failed-delete duplicate-key residuals (socket v4/v6,
  RTP, ipsec) — fixed (_ceaa861_): v4/RTP/ipsec capture the delete rc and
  refuse the re-add on hard FAILURE (tombstone for retry); v6's make-before-break
  keeps its intentional transient duplicate, logging a failed trailing delete
  without failing the command.

- [-] **A97 (not a bug).** `cdx_delete_mcast_group_member` returning NO_ERR on
  `cdx_mcast_group_destroy`'s hard-FAILURE arm is by design — that arm is the
  accepted A95-class leak (abandoned + logged loudly) and the group is already
  software-gone, so an error return buys nothing but a compounding retry.

- [x] **A106.** Late CDX SET_PARAMS failures leaked queues, interfaces, policers and statistics —
  fixed (_2cf97d1_): stop producers, drain queues and unwind dependents; 15 KASAN hardware checkpoints pass.

- [x] **A66.** Route-event retries reused rolled-back tunnel/socket/SA bindings and stale next-hops —
  fixed (_1e02d82_): retry through route-swap transactions; host faults and six hardware recovery cases pass.

- [x] **A107.** SA deletion and hard expiry retained the last FPP route —
  fixed (_81155da_): detach flows and delete the SA before its counted route; use CDX for expiry route deletion.

- [x] **A108.** Partial SDK `SetPcd` failures pinned classifier bindings —
  fixed (_cf1e3a7_): unwind completed stages and failed classification-plan acquisition.

- [x] **A109.** Forced CEETM draining discarded descriptors and leaked buffers —
  fixed (_cf1e3a7_): preserve portal results and reclaim every returned FD in CDX.

- [x] **A110.** Interface removal freed TX FQs during asynchronous retirement —
  fixed (_cf1e3a7_): drain every queue and finish callbacks before destroying storage.

- [x] **A111.** Public SDK PCD setup/delete leaked locks and ownership on errors —
  fixed (_9a15ccf_): track completed acquisitions, preserve unfinished cleanup and balance retries.

- [x] **A112.** SDK port destruction dereferenced discarded initialization parameters —
  fixed (_8f1063b_): retain charged dequeue depth and release successfully acquired FM resources once.

- [x] **A113.** Whole-tree replacement leaked bindings and omitted PCD locks —
  resolved (_37534e1_): remove the implementation; retain APIs/ioctl numbers with explicit unsupported errors.

- [x] **A114.** Reassembly scheme teardown retained stale handles and hid failures —
  resolved (_1685a5a_): remove unsupported SDK/ASK reassembly; reject creation and attachment at API/ioctl boundaries.

- [x] **A115.** FM port allocation left partial charges and locked error exits —
  fixed (_ee9e210_): validate before committing resources; serialize updates and preserve failed FIFO resize state.

- [x] **A116.** Scheme deletion discarded live software ownership before hardware success —
  fixed (_42c8b34_): preserve refused/failed deletion state; commit once and retire the scheme lock atomically.

- [x] **A119.** Public KG scheme flags used the SDK layout and mishandled cookies/missing netenvs —
  fixed (_bada8ce_): translate kernel/fmlib flags and validate before mutation; native/compat and KASAN lifecycle tests pass.

- [x] **A117.** SDK HC failures recycled hardware-owned frames —
  fixed (_bd99777_): separate acceptance/completion, quarantine timeouts and require board reset; guard pool/PCD recovery.

- [x] **A118.** Scheme creation/modification published partial state on failure —
  fixed (_12f7318_): program a locked private candidate and commit netenv ownership only on success; host/KASAN tests pass.

- [x] **A120.** FORTIFY rejected intentional kernel/fmlib scheme-tail copies and an oversized compat union copy —
  fixed (_5326829_): copy through enclosing objects with correct bounds; real ARM64 FORTIFY/`-Werror` and 30 host tests pass.

- [x] **A121.** Forwarding TX queue teardown volatile-dequeued through a NULL callback —
  fixed (_86326e5_): register a drain-only callback; native descriptor/empty-completion tests cover 8 and 16 queues.

- [x] **A122.** CEETM fallback drains retried forever and one failure force-popped later queues —
  fixed (_555acd9_, _7636537_): bound each drain, retain failed CQs/device refs for retry and guard late NULL-device skb notifications.

- [x] **A123.** CDX/FMC setup and cleanup forced port enable state or left the Linux path stopped —
  fixed (_555acd9_, _7636537_): query/save/restore actual state; detach failed PCD before rollback and preserve initially down ports.

- [x] **A124.** Legacy SDK root retargeting could corrupt external-hash ownership —
  resolved (_555acd9_): reject both SDK entry points and fmlib; the native/compat ioctls were already blocked.

- [x] **A125.** Scheme publication could overwrite dynamic owners; failed create locking could clear another operation —
  fixed (_555acd9_): publish under the scheme spinlock and acquire the operation flag atomically; userspace was already serialized.

- [x] **A126.** Missing SDK sources silently skipped host regressions and EQCR lacked UBSan halt-on-error —
  fixed (_555acd9_): fail missing dependencies explicitly and enable the same sanitizer environment for EQCR.

- [x] **A127.** The fmlib scheme serializer depended on an unchecked cross-struct tail layout —
  fixed (_555acd9_): add a compile-time layout assertion alongside the enclosing-object FORTIFY copy.

- [x] **A128.** Compat hash copy-out failures leaked cookies and busy deletes discarded mappings —
  fixed (_555acd9_): release failed creations and retire mappings only on the last accepted delete; shared aliases remain valid.

- [x] **A129.** Normal CDX unload omitted PCD queues and private/shared policer cleanup —
  fixed (_555acd9_, _7636537_): quiesce before subsystem teardown and release resources before FMAN metadata; host retry and KASAN unload checks pass.

- [x] **A130.** FM_PORT_SetPCD dereferenced a missing netenv —
  fixed (_555acd9_): reject NULL before locking or mutating port state; RX/offline host cases pass.

- [x] **A131.** The loader shifted signed 1 by an unchecked config port ID —
  fixed (_555acd9_): reject IDs outside the bitmap and use `1U`; boundary tests include bits 0/31 and invalid 32.

- [x] **A132.** Bridge command allowlist reasons and CMM help described nonexistent behavior —
  fixed (_555acd9_): describe actual fixed-buffer reads and remove the nonexistent set-ipsec branch.

- [x] **A133.** Terminal port and QoS retries held RTNL throughout hardware-fault waits —
  fixed (_3d412fe_).

- [x] **A134.** Detaching an initialized port without PCD made rollback and unload fail —
  fixed (_3d412fe_).

- [x] **A135.** Tunnel-decap stats pointers were shifted and the DSCP display was false —
  fixed (this commit): serialize/decode the whole BE word; DSCP enable encoding was already correct on ARM64.

- [x] **A136.** Tests mistook combined netdev statistics for software counters —
  fixed (this commit): use SDK ethtool software RX plus delivery; retain totals for accounting and preserve capture names.

- [x] **A143.** Enabling QoS drove the excess rate of an already-shaped channel to
  zero, starving every class queue on it —
  fixed (this commit): hold the excess rate in `shaper_info` so all five programming sites pass the same value.

- [x] **A144.** Disabling QoS left the LNI shaper enabled, so a port could only ever be
  enabled once; the second attempt failed inside `ceetm_setup_lni` with the port half committed —
  fixed (this commit): disable the shaper on the way out, which is what makes a qdisc rebuild or a QOSENABLE toggle work.

- [x] **A145.** `cpe_fp_tx()` confirmed on a frame queue chosen by class-queue id rather than
  by sending Tx queue, so every DSCP-classified frame confirmed on `conf_fqs[0]` whichever core sent it —
  fixed (this commit): index by `skb_get_queue_mapping()`, which is what the non-CEETM branch already used.

- [x] **A147.** Ingress policer rates had no surface in flowtable mode (the FCI
  family that reaches them is sealed and its only client does not run there) —
  fixed (this commit): `tc action police` offloads via `TC_SETUP_BLOCK`, `matchall`
  onto the port profile and `flower` onto the seven per-flow profiles, bound to
  flows at admission; the per-flow path was also discarding the caller's burst.

- [x] **A146.** The libnetfilter-conntrack ASK patches still declared `ATTR_QOSCONNMARK`,
  `CTA_QOSCONNMARK` and their build/parse/copy/compare/print helpers, mirroring a kernel
  attribute that no longer exists, which made it look as though rebuilding cmm with
  `-DUSE_QOSCONNMARK` would still work —
  fixed (this commit): both patches regenerated against their upstream tags with the QoS
  hunks dropped, verified by applying each to a pristine tree and diffing the result.

- [x] **A153.** Counter-enabled flowtables were refused, which refuses every flow under the
  configuration consumers ship — OpenWrt renders `counter` unconditionally —
  fixed (this commit): `ft_l2_overhead()` restates each delta in Netfilter's units.

- [x] **A152.** The adapter refused a third binding (`ft_bound >= 2`, the proof of concept's
  acceptance limit), and invalidation snapshotted bound devices into a two-element array —
  fixed (this commit): both sized by `CDX_FT_MAX_BINDINGS`, asserted equal to `MAX_PHY_PORTS`.

- [x] **A151.** The DSCP egress map was unreachable on both paths: the hardware enable tested the
  whole `qosmark` word, which `cdx_ft_hw_add()` never leaves zero because it always raises
  `iqid_valid`, and the software branch tested `pfe_eth_get_queuenum()`, which answers
  `QOS_DEFAULT_QUEUE` for an unmarked frame —
  fixed (this commit): the hardware enable reads the egress nibbles only, and the software path is
  served from `ndo_select_queue` off the same published table rather than from `dpa_tx()`.

- [x] **A149.** `ceetm_get_egressfq()` ORed the class-queue policer's profile number into the
  shared `qman_fq`'s own fqid, where the clearing branch could not undo it and the software Tx
  path would have enqueued to it — the DSCP map stored the pointer from one call and the value
  from the next —
  fixed (this commit): the fqid is composed by value in `ceetm_egress_fqid()`, the lookup no
  longer writes, and one channel resolver serves both readings. Was filed as a second A141.

- [x] **A148.** Unload left the flow_block_cb of a direct bind in a live flowtable, so the next
  offload work called freed module text (`flow_offload_work_handler` oops) — latent since the
  driver grew an `ndo_setup_tc` and `flow_indr_dev_unregister()` unwinds only indirect binds —
  fixed (this commit): drain the driver block list on exit under each table's `flow_block_lock`.
