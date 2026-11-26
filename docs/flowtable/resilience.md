# Flowtable resilience testing

Status: controller reconciliation, bounded nft execution, controller crash
supervision, allocation-failure recovery, routed VLAN recovery and bridge VLAN
membership, route, next-hop, IPv6 and routed multicast recovery validated
2026-09-21–22; broader fault
coverage remains planned.
This document separates that implementation from the
remaining recovery requirements. Hardware validation is recorded below.

The objective is to prove both safe behavior during a failure and automatic
return to the desired service after recovery becomes possible. The scope is
native Linux flowtables, the ASK adapter/CDX backend, and their production
control plane, including interactions with IPsec, multicast and QoS. CMM is
being retired; new coverage must use the native interfaces.

## Recovery contract

| Condition | Required behavior |
| --- | --- |
| Transient allocation, admission or apply failure | Preserve policy and resource safety; retry automatically after the fault clears and restore eligible hardware forwarding within a defined deadline. |
| A route, interface, VLAN, neighbour or other prerequisite is unavailable | Retire stale hardware, follow Linux forwarding/drop behavior, preserve unaffected traffic where possible, and accelerate again when the responsible configuration owner restores the prerequisite. |
| Acceleration is intentionally disabled or stopped for maintenance | Respect the stop. Recovery must not race firewall updates or recreate admission while an authorized stop is in effect. |
| Desired configuration is malformed | Reject it and report the error. Follow the existing transaction contract for preserving the previous policy or leaving acceleration disabled; do not invent configuration or restore an obsolete security policy. Recover when valid desired configuration is supplied. |
| Another owner controls a table or backend binding | Refuse the conflict and report it; do not take ownership by deleting foreign objects. Reconcile when the conflict is legitimately resolved. |
| Hardware deletion cannot be proven | Stop the classifier ports until they are idle and send them past the classifier, so the datapath forwards in software within moments; settle the possibly linked key with nothing walking the tables; and give the classifier back in the same boot (usually a second or two; see the [architecture](architecture.md#datapath-restart)). Whatever that waits for -- a port that will not go idle, a barrier the channel refuses, a key the table refuses, a malformed table, a port outside the configuration, a spent restart budget or a limit of zero -- it waits for in software, retrying for as long as it takes; nothing is ever left for a reboot, and the health probe passes throughout (A403). |

Automatic recovery cannot make an invalid topology valid or repair a permanent
hardware fault. Its responsibilities are to reach a safe state, report why
service is degraded, and converge when prerequisites permit it. Zero packet
loss is not a universal requirement: each scenario needs a measured outage/loss
budget. Firewall, isolation and IPsec requirements remain mandatory throughout.

The controller owns only its admission table and backend lifecycle. It must
not recreate deliberately deleted routes/VLANs, change firewall permissions,
or bring back an intentionally disabled feature. See the
[policy transaction and revocation contract](policy.md#firewall-ordering-and-revocation).

## Controller reconciliation — 2026-09-21

The controller now checks policy and observed backend health every five
seconds, with interface-triggered checks and retries capped at 30 seconds.
It repairs missing owned tables and invalidated bindings even when the desired
configuration hash is unchanged. Healthy checks leave working tables intact.

Manual `apply` and `stop` retain authority through a pause under the same lock
as reconciliation. `resume` hands authority back to the daemon's configured
policy; it does not select a candidate or certify that recovery has finished.
The pause survives process restarts, protecting temporary policies and firewall
maintenance. See the [command contract](policy.md#automatic-recovery-and-manual-control).

[Host regressions](../../tools/host_tests/flowtable_recovery.py) exercise the
real C controller, process I/O and locks under ASan/UBSan with isolated nft and
backend boundaries. The original controller failed all three initial cases:
quiet apply failure, missing table and invalidation. Additional cases cover
healthy no-ops, disable/malformed policy, manual ownership, foreign objects,
inspection errors, inactive/fatal providers, queued stops and event storms.

The [DUT service suite](../../tools/tests/flowtable_service.py) uses the actual
boot service and configuration, surviving TCP/UDP sockets, new connections and
negative firewall probes. It requires controller readiness within 12 seconds
and completed directional hardware-counter proof within 35 seconds of fault
injection. The maintenance test explicitly resumes after proving that stop
survives a service restart; autonomous fault cases issue no repair command.

Expanded failslab coverage and fatal hardware reset policy remain outstanding.
The one-shot nft failure in this first DUT suite is a controlled process failure,
not an allocation-failure coverage claim.

Validation on the rebuilt, staged non-KASAN image (controller-only changes):
202 host tests passed, including 21 controller recovery cases under ASan/UBSan
and four service authority/exit-status cases. The four new DUT service cases
and two existing default-on/startup cases passed in 232.15 seconds.
The two existing live-policy revocation/foreign-ownership cases also passed
(73.88 seconds). Maintenance was repeated with an explicit PID-change
assertion (42.51 seconds): the replacement daemon preserved the pause.

| Injected fault | Controller ready | Directional hardware proof completed |
| --- | ---: | ---: |
| Missing owned table | 5.30 s | 14.68 s |
| Backend invalidation with unchanged policy | 5.51 s | 14.89 s |
| One failed nft commit | 7.03 s | 16.43 s |

The hardware proof includes a timed traffic window after admission; its
completion time is not a claim that forwarding was unavailable until then.
Existing TCP/UDP sockets survived, new connections offloaded, forbidden UDP
never reached the WAN receiver, and teardown balanced resources without new
backend errors. Maintenance stop stayed in effect across service restart
until explicit resume.

## Bounded nft execution — 2026-09-21

Every inspection, check, install and delete now has a five-second execution
deadline. A guardian pumps stdin and combined output concurrently and kills
and reaps the job on deadline or controller death. It handles descendants
that retain pipes or the transaction lease, including children that detach
from the original process group. Only complete, bounded output can be parsed.

The controller allows one further second for cleanup, then reports uncertainty
if cleanup remains incomplete. The guardian keeps the lease until every child
has exited; an unkillable kernel task cannot authorize a replacement. A timed
out invocation ends the current transaction. Subsequent reconciliation observes
the real table: a committed policy whose reply was lost stays installed if
healthy, while an uncommitted attempt is retried. Manual apply still preserves
the pause, including after a lost reply. See the
[process and transaction contract](policy.md#firewall-ordering-and-revocation)
for Linux dependencies and failure semantics.

The [process fault tests](../../tools/host_tests/flowtable_nft_process.py)
exercise input backpressure, output before input, silent/continuous-output
hangs, closed output with a live child, oversized output, early exit, partial
errors, pipe-holding and detached descendants, controller death, and delayed
cleanup retaining the lease after a bounded caller return. The real-controller
tests also verify automatic retry and inspection after a committed transaction
loses its reply. These run under ASan/UBSan. The original implementation failed
the delayed-writer regression by waiting for and committing the old transaction.

The DUT service suite adds a hung wrapper with a detached delayed writer and a
successful real commit followed by a hung reply. Recovery must occur within
20 seconds, retain the service PID and boot, reap every injected process, and
pass hardware checks for existing TCP/UDP sockets and a new TCP flow, plus
forbidden-traffic checks.
Neither autonomous case issues a repair command. Hardware proof must complete
within 35 seconds. Controller crash supervision is covered separately below.

Validation: all 218 host tests passed (70.04 seconds), including 37 controller
and process fault cases under ASan/UBSan. All controller sources compiled
warning-free with GCC 15.2. After rebuilding and staging the non-KASAN image,
all eight DUT service/default-on/startup cases passed (356.78 seconds).

| Injected fault | Controller ready | Directional hardware proof completed |
| --- | ---: | ---: |
| Hung install with a detached delayed writer | 12.21 s | 23.03 s |
| Committed install with a hung reply | 10.14 s | 21.00 s |

Both cases retained daemon/boot identity, reaped the injected processes,
preserved existing sockets, offloaded a new connection, blocked forbidden
traffic and balanced resources on teardown without new backend errors. The
lost reply required no duplicate install. The DUT was restored to a fresh
default-policy boot.

## Controller crash supervision — 2026-09-21

The shipping service supervises one foreground controller. Unexpected exits
restart with 1/2/4/8/16/30-second capped backoff, resetting after 60 seconds of
stable uptime. Lifecycle commands use a protected control socket and separate
control/supervisor locks; PID files are never used to authorize signalling.
Only one controller can hold the daemon lifetime lock. The supervisor checks
the offload owner before spawning and idles while flowtable ownership is absent.

Service stop disables respawning before terminating and reaping the controller,
then performs the existing pause-and-drain transaction. Worker crashes and
service restarts preserve manual pauses. A failed drain remains an error; it
does not silently restart admission. Killing the supervisor kills its worker
through a parent-death signal; automatically replacing the supervisor itself
still requires PID 1 supervision, which the current BusyBox image does not
provide. The nft guardians independently retain transaction cleanup authority.

The [supervisor host tests](../../tools/host_tests/flowtable_supervisor.py)
exercise crashes at retirement/install/commit boundaries, unexpected zero
exits, paused-worker crashes, stop during backoff, concurrent lifecycle calls,
stale PID files, inactive ownership, capped/resetting crash delays, failed drain,
supervisor death and a stalled logger. Both ASan and UBSan diagnostics are
retained even for automatically restarted workers.

The DUT wrapper kills the actual controller after real table deletion, before
installing its replacement, or immediately after a successful real commit. It
records ancestry, stage and backend state. Each test publishes a valid changed
policy to initiate replacement, then only observes and sends traffic after the
crash. Recovery requires the same supervisor and boot, one replacement worker,
the new policy hash, retired old writers, existing TCP/UDP sockets, a new
hardware TCP flow and blocked forbidden traffic. A committed healthy replacement
must not be installed twice. Readiness is required within 20 seconds and a
completed hardware-counter proof within 35 seconds of publishing the policy.
Separate maintenance checks crash a paused worker and prove an intentional
service stop stays stopped; restarting the service preserves the pause.

Host validation: all 234 tests passed (96.44 seconds), including 16 new
supervisor cases under ASan/UBSan. All controller sources compiled without
warnings under GCC 15.2. Independent review also exercised 24 overlapping
lifecycle commands, repeated controller crashes, supervisor death and the
stalled-logger regression.

Hardware validation used the rebuilt and staged non-KASAN image. All 12
service/default-on/startup cases passed (589.74 seconds). After making the
test's policy publication atomic, all three crash cases passed again
(170.49 seconds) on the same boot:

| Controller killed | Controller ready | Directional hardware proof completed |
| --- | ---: | ---: |
| After real table deletion | 7.09 s | 17.80 s |
| Before replacement install | 7.53 s | 18.33 s |
| After successful replacement commit | 6.60 s | 17.31 s |

Each crash replaced exactly one worker under the same supervisor, retired
the old transaction processes and recovered without harness repair. Existing
TCP/UDP sockets survived, a new TCP connection offloaded and forbidden traffic
remained blocked. Paused-worker crashes and explicit service restarts preserved
the pause; intentional service stop remained stopped.

The DUT remains on boot `f507eb7a-2f08-4df9-90da-7946d9d7fa93`, with the normal
policy resumed and test-owned faults removed. Final accumulated installs and
deletes both equal 142, with zero entries, handle/neighbour references, backend
errors, quarantine or fatal state. One rearm records the intentional invalidation
test. Kernel taint remains the out-of-tree baseline of 4096, with no kernel
splats. There was no cleanup reboot or counter reset.

The final audit retained the existing kmemleak report without clearing it or
forcing another scan. Its 15,977 objects all have boot-time DPAA/CDX buffer-pool
allocation stacks, consistent with the hardware-owned pool baseline. This is
not an allocation-failure sweep or a general leak-free claim.

## Allocation-failure recovery — 2026-09-21

A transient allocation failure must not strand a partially offloaded flow.
Software forwarding normally retries admission when it refreshes a flow's
timeout. However, traffic confined to an already installed hardware direction
can keep the generation alive through hardware statistics, without a software
refresh retrying the missing direction.

Adapter entry and hardware-owner allocation failures now invalidate that
flow's shared handle. Native admission work, flow-rule and action-array
allocation failures do the same for tables that opt into handles. Selective
retirement and ordinary native GC then permit a fresh generation of the same
connection. The admission table and unrelated hardware flows remain installed.
Pending work, unsupported match/action construction, capacity refusal and
statistics/deletion work allocation failures retain their existing behavior.

The [failslab suite](../../tools/tests/flowtable_failslab.py) uses actual
kernel slab allocation failures. Stack filters target seven paths: physical
binding, block callback, admission work, native rule, action array, adapter
entry and hardware owner. This reaches softirq and worker allocations without
injecting failures into the test agent. The hardware-owner case also exercises
unwind after acquiring the flow handle, devices and neighbour reference.

An [independent fault lease](../../tools/tests/_flowtable_failslab_guard.py)
holds a test lock, refuses an active injector, snapshots the settings and
restores them after consumption, cancellation or a 20-second deadline. It
never repairs policy or flows. Each test requires a consumed fault, exactly one
failslab diagnostic and a stack naming the selected path; `times=1` alone is
not accepted as proof of exactly one fault under concurrent allocation.

Binding cases leave the shipping controller to repair a deliberately missing
table. Admission cases retain two established control flows and require the
new TCP/UDP socket to recover through continued traffic alone. Checks include
unchanged control cookies and monotonic counters, directional hardware traffic,
blocked forbidden traffic, unchanged service/boot identity and balanced fixture
teardown. Readiness must return within 20 seconds, with the timed hardware
proof completed within 40 seconds. DUT cases inject at the first eligible
allocation in each selected path; the host matrix additionally covers failure
after the peer direction is already installed.

Both the adapter and native host regressions fail against the previous code.
The initial full host run passed 241 tests in 93.18 seconds, including ASan/UBSan
coverage of both directional rule allocations, partially installed generations,
unwind and unaffected non-fault paths. The guard tests cover consumption,
cancellation, lease expiry, partial setup failure and refusal to overwrite an
active injector. Independent review verified the production changes and guard.

On the rebuilt and staged KASAN image, all 12 DUT cases passed in 920.49
seconds: two binding failures and five admission paths for both TCP and UDP.
Binding readiness returned in 5.89–5.96 seconds; admission checks completed in
1.62–1.83 seconds. Every directional hardware proof met the 40-second limit,
control flows retained their cookies and advancing counters, and denied traffic
remained blocked. Every injection consumed exactly one fault in its selected
path and restored the original injector settings. Teardown balanced all hardware
installs/deletes and handle/neighbour references with zero backend errors.

The first hardware attempt exposed physical UART input overruns during fixture
cleanup. Target-console writes now use short paced chunks under the shared
port lock, without replaying commands whose outcome is unknown. The UART and
guard regressions pass together (ten tests in 12.12 seconds), including lost
guard-launch acknowledgements. Guard scripts are staged and read back through
the management agent before injection; their independent lease and UART cleanup
remain available if management fails. This
also keeps setup within the traffic peer's idle deadline. Failed attempts are
retained with the successful run's evidence. The final harness change also
passed a repeat of TCP hardware-owner recovery (73.35 seconds) on the same boot.

Two consecutive kmemleak scans found zero objects owned by the tested native
flow/handle, rule/action, binding/callback and adapter admission paths. Both
reports were saved without clearing the existing boot history. Owner filtering
excludes the known boot-time DPAA buffer-pool reports; this is a scoped unwind
check, not a claim that the whole kernel is leak-free.

The normal policy is resumed on boot
`f9bfb4a5-1875-4e6e-b40d-e8572800e06c`, with test-owned faults removed and every
failslab setting restored. Accumulated installs/deletes are both 107, with
zero entries, handle/neighbour references, backend errors, quarantine or fatal
state. The five admission invalidations are retained. There are no kernel
splats, and taint remains the out-of-tree baseline of 4096. The only boot change
was loading the rebuilt, staged KASAN image before validation; there was no
cleanup reboot, counter reset or kmemleak clear.

This named-path sweep does not claim every allocation in the native/SDK stack,
or IPv6, XFRM, multicast and topology-failure coverage. Those remain separate
extensions of this recovery contract.

## Routed VLAN prerequisite recovery — 2026-09-21

The [service VLAN test](../../tools/tests/flowtable_service_vlan.py) deletes
and recreates a routed LAN VLAN three times under the shipping service. It
retains the same tagged TCP/UDP sockets and separate untagged control sockets.
The VLAN stays absent for at least six seconds per cycle: affected hardware
entries and the VLAN counter record must retire, tagged UDP must stop reaching
the WAN, and untagged traffic must continue. The controller must leave the
missing VLAN absent.

The harness restores only the VLAN, address, route and neighbour. It verifies
a new interface index, then requires original-socket hardware admission within
20 seconds and completed directional hardware proof within 40 seconds.
Forbidden traffic remains blocked before and after each cycle. The controller
and supervisor identities, policy hash and boot identity remain unchanged.
After convergence, a complete health-check interval must pass without another
policy install or hardware generation replacement. A new TCP connection must
also offload after all three cycles.

The existing KASAN image passed the three-cycle test in 164.04 seconds, without
product changes or a new boot. All 243 host tests passed in 94.17 seconds.
The existing missing-table service regression also passed (81.29 seconds),
checking the shared service fixture and untagged hardware-counter assertions.

| Cycle | Admission checks complete | Directional hardware proof complete | Policy installs |
| --- | ---: | ---: | ---: |
| 1 | 5.38 s | 13.56 s | 2 |
| 2 | 5.66 s | 13.84 s | 2 |
| 3 | 5.54 s | 13.72 s | 2 |

Timings start after network restoration. TCP records remained intact; UDP
loss was observed during the deliberate outage. Each restored VLAN had one
counter record and one slot, and teardown returned both to zero with balanced
flow references and hardware installs/deletes. No backend errors were added.
Validation ended with normal policy resumed on the original boot, test-owned
network state removed, accumulated installs/deletes both at 170 and six rearms
retained. Entries, flow references, VLAN records/slots and backend errors were
zero. There were no kernel splats or new taint, and no reboot or counter reset.

This covers routed VLAN netdevice recreation. Bridge VLAN-membership changes
are covered separately below; other missing prerequisites and combined fault
sequences remain separate service-recovery cases.

## Bridge VLAN membership recovery — 2026-09-22

The [service bridge test](../../tools/tests/flowtable_service_bridge.py) uses
a VLAN-aware bridge with untagged trusted traffic and tagged guest traffic on
the same physical LAN port. It removes only the guest VLAN membership three
times, retaining both VLAN interfaces, addresses, routes and pinned neighbours.
The shipping controller must leave membership absent until the harness restores
it; no policy apply, resume or service restart is allowed during recovery.

During each outage, all guest hardware entries must retire within five seconds.
After a 200 ms allowance for in-flight traffic, guest UDP must stop reaching the
WAN. Reverse probes use the existing hardware UDP reply tuple and deliberately
invalid payload serials: even one delivered probe fails the guest receiver.
Trusted TCP/UDP must continue, and membership remains absent for at least six
seconds. Interface identities and the remaining network configuration must stay
unchanged.

Restoring only membership must recover the original guest TCP/UDP sockets and
their hardware admission within 20 seconds, with directional counter proof
completed within 40 seconds. Forbidden traffic remains blocked, resource counts
return to baseline, and a full health-check interval must pass without another
policy install or flow generation replacement. A new TCP connection must also
offload after all three cycles. The controller, supervisor and boot identities
remain unchanged.

The existing KASAN image passed all three cycles in 169.14 seconds, without
product changes or a new boot. Each outage blocked all 18 reverse probes and
guest uplink UDP while trusted TCP/UDP continued. TCP records survived and
UDP loss was observed during each deliberate outage.

| Cycle | Admission checks complete | Directional hardware proof complete | Policy installs |
| --- | ---: | ---: | ---: |
| 1 | 6.54 s | 14.72 s | 2 |
| 2 | 6.53 s | 14.72 s | 2 |
| 3 | 6.51 s | 14.70 s | 2 |

Timings start after restoring membership; the hardware proof includes an
eight-second traffic window. Final cleanup removed the test bridge, VLANs,
guest namespace and WAN route, restored the physical LAN configuration and
resumed normal policy on boot `f9bfb4a5-1875-4e6e-b40d-e8572800e06c`.
Accumulated installs/deletes both reached 230, with 12 rearms retained and zero
entries, flow references, VLAN records/slots or backend errors. Failslab settings,
kernel taint and running binaries were unchanged, with no kernel splats.

Since A418 a membership change retires only the flows through the port and
leaves the table bound, so the test now requires no policy install and no
rearm across a cycle; the outage requirements are unchanged.
No reboot or counter reset was used.

## Route and next-hop recovery — 2026-09-22

The [service route tests](../../tools/tests/flowtable_service_route.py) keep
the shipping service running while one destination's route is withdrawn or
its next hop stops answering ARP. The destination uses a loopback address in
a LAN namespace reached through a distinct gateway address. Separate control
TCP/UDP connections use the ordinary LAN path.

Route withdrawal removes only the destination's host route. A preinstalled
blackhole fallback prevents an unrelated default route from hiding the outage.
Next-hop failure leaves routing unchanged, suppresses the gateway's ARP replies
and requests a real neighbour probe. The test requires a failed or incomplete
neighbour, then restores only ARP replies. It never inserts a neighbour entry
to make recovery pass. The ARP suppression has an independent 15-second expiry.

Each fault repeats three times. The affected hardware directions must retire
within five seconds, and a six-second observation window must show no completed
TCP records or validated UDP replies after allowing 200 ms for in-flight data.
Control traffic must continue with its original hardware cookies and monotonic
counters. The running service must preserve the missing prerequisite and leave
the healthy admission table installed: zero policy reinstalls or global rearms
are allowed throughout either case.

Restoring the route or ARP replies must recover the original TCP/UDP sockets,
with hardware readmission checks complete within 20 seconds and directional
hardware proof within 40 seconds. The UDP receiver keeps its loss-tolerant
window open while neighbour queues drain. Forbidden traffic remains blocked,
a full health-check interval must pass without hardware churn, and a new TCP
connection must offload after the final cycle. Teardown restores neighbour
timers and removes the namespace, test routes and dynamically learned next hop.

Both final DUT cases passed on the existing KASAN image in 321.44 seconds,
with three cycles each and no product changes. All 243 host tests passed in
94.57 seconds. The ranges below cover the three cycles of each fault:

| Fault | Hardware retired | Admission checks complete | Directional hardware proof complete |
| --- | ---: | ---: | ---: |
| Route withdrawn | 0.41–0.43 s | 7.13–7.16 s | 15.30–15.35 s |
| Next hop unreachable | 0.93–0.97 s | 1.67–2.63 s | 9.82–10.80 s |

Retirement is measured from injection; recovery timings start after restoring
the prerequisite and include the eight-second hardware proof window where
applicable. Control cookies survived all cycles, with zero policy reinstalls
or global rearms. TCP records remained intact, UDP loss was observed during
the deliberate outages, and forbidden probes stayed blocked.

An initial attempt failed during the final new-connection check when the LAN
client received a DHCP NAK and lost its address for three seconds. Its six
fault cycles had passed; the failed run and DHCP journal were retained. The
final tests also count late validated UDP replies in the outage observer.

Normal policy is resumed on the original boot
`f9bfb4a5-1875-4e6e-b40d-e8572800e06c`. Installs/deletes both equal 322, with
12 rearms retained from earlier tests and 12 each of route and neighbour
invalidations retained across both attempts. Entries, handle/neighbour
references, VLAN records/slots and backend errors are zero. Final audit found
no test routes, next-hop entry or namespace, restored neighbour timers and
unchanged failslab settings, running binaries and taint, with no kernel splats.
There was no reboot or counter reset.

## IPv6 recovery — 2026-09-22

The [IPv6 service suite](../../tools/tests/flowtable_service_ipv6.py) keeps
IPv4 TCP/UDP controls alongside routed IPv6 TCP/UDP connections. It exercises
three cycles each of IPv6 route withdrawal, failed neighbour discovery and
owned-table deletion, then one stack-filtered failslab hit during action
allocation and hardware admission for each transport. All seven cases passed
on the existing KASAN boot in 824.18 seconds, without product changes.

| Fault | Hardware retired | Admission checks complete | Directional hardware proof complete |
| --- | ---: | ---: | ---: |
| IPv6 route withdrawn | 0.36–0.49 s | 5.86–7.43 s | 14.14–15.75 s |
| IPv6 next hop stops answering NS | 0.96–0.97 s | 7.49–7.78 s | 15.80–16.10 s |
| Owned admission table deleted | — | 6.36–6.40 s | 14.67–14.70 s |
| TCP/UDP action or hardware allocation fails | — | 1.62–1.67 s | 9.90–11.08 s |

Route and neighbour recovery timings begin after restoring the prerequisite;
table and allocation timings begin at injection. Hardware proof includes an
eight-second traffic window. Route/ND failures retire only the affected
connections: IPv4 cookies survive, with no policy reinstall or global rearm.
NS suppression has an independent expiry in the test namespace. Recovery
removes that rule and relies on real NDP, without inserting a neighbour.
Missing-table recovery performs one policy install per cycle. Existing sockets
survive, new connections offload, and forbidden IPv4/IPv6 probes stay blocked.

The native controller's address selectors currently accept IPv4; these IPv6
cases use its family-independent port selectors and assert every admitted
tuple. The fixture uses routed IPv6 without NAT. A separate, non-permitting
counter chain measures software forwarding for the reserved test port pair in
both directions. Whole-port software counters remain recorded, but unrelated
bench traffic no longer determines that assertion. This was needed after an
initial run passed its hardware packet checks and exceeded the aggregate WAN
software-traffic threshold. Setup failures and that failed run were retained.

The final IPv6 drain balanced 706 installs/deletes, with no entries, handle or
neighbour references, quarantine, backend errors or kernel splats. The 12
earlier rearms and all accumulated invalidation counters remain intact. No
cleanup reboot or counter reset occurred. Subsequent subsystem tests exposed
production defects and required booting rebuilt images for their validation.

## Routed multicast recovery — 2026-09-22

The [routed multicast suite](../../tools/tests/flowtable_service_multicast.py)
passed all ten IPv4/IPv6 cases on a rebuilt KASAN image in 977.37 seconds:
three withdrawal/restoration cycles per family, plus one actual failslab hit
in each of hardware-key ownership, ADD notification, DELETE notification and
group allocation. Listeners receive exactly 256 unique tagged payloads per
hardware window, with no duplicates, the correct source, and decremented TTL
or hop limit. Removed routes deliver no target traffic; the independent group
and unicast TCP/UDP connections keep working.

| Fault | Hardware retired | Readmitted after restoration |
| --- | ---: | ---: |
| Route withdrawal | 0.02–0.04 s | 0.03–0.04 s |
| Hardware ownership allocation | 0.04 s | 6.85–6.93 s |
| ADD notification allocation | 0.03–0.04 s | 6.79–7.07 s |
| Group allocation | 0.03–0.04 s | 6.86–7.01 s |
| DELETE notification allocation | 6.69–7.00 s | 0.04 s |

The original implementation lost multicast state when event/group allocation
failed. A consumed DELETE-notification fault reproduced hardware forwarding
past withdrawal and left one stale software group. The learner now marks that
family uncertain, withdraws/refuses its hardware entries, and retries a
complete authoritative multicast-routing dump. An incomplete capture or apply
keeps the retry pending. Successful recovery reconciles deleted groups as well
as additions, while unchanged groups retain their counters and hardware.

All fault leases restored their original settings. No service restart, policy
reinstall or global rearm repaired the tested transitions. The final drain had
zero multicast groups, hardware entries, handle/neighbour references and device
records, with unicast installs/deletes balanced at 112 and no backend errors
or quarantine. The six lost-event/group allocations and two ownership
allocation failures remain visible in counters. The pre-fix failure was saved;
rebooting was required to load the production fixes, never to make a failed
recovery appear successful. Bridged multicast has separate coverage.

## IPsec recovery implementation

The [SA recovery suite](../../tools/tests/flowtable_service_ipsec.py) withdraws
and restores each tunnel direction while the original TCP/UDP sockets remain
open. It also injects SA-context allocation failures. The
[policy suite](../../tools/tests/flowtable_service_ipsec_policy.py) changes
forwarding and output policies, required templates, packet marks, default
policies and policy lifetimes. Unprotected controls, denied traffic and a
plaintext injection probe run alongside the protected connections. Physical
WAN captures establish ESP use; directional hardware counters and software
forwarding counters distinguish acceleration from successful software fallback.

A per-network policy generation now invalidates both native flowtable lookup
and ASK hardware admission. Admission checks the current policies and repeats
generation checks across publication. A published entry's handle is then
watched (`nf_flow_offload_handle_watch()`, patch 140). From then on the
generation no longer retires the flow in Linux, and a policy notification,
which names the policy, retires only the entries whose tuples that policy's
selector can match. The tuples are those leaving, those between the NAT
translations, the reverse direction's, and the two receiving ones. A changed
default, a mark or interface in the policy's key, or a tunnelled entry still
retires conservatively. A CHILD_SA rekey therefore retires only the flows its
own selectors name, not every offloaded flow on the gateway. An XFRM
interface's policy (an `if_id`) retires nothing: only a lookup naming that
interface selects it, every lookup admission makes names none, and a path
through an XFRM interface is never admitted.
Forwarding checks retain the received security path and enforce required
transforms, including packet-offloaded policies. Marked policies conservatively
exclude hardware admission when their selectors cannot be represented safely;
an XFRM interface's marked policy does not, since no lookup admission makes
can select it (patch 140).
Restoring the policy permits automatic admission without recreating SAs or
restarting the controller. SA retirement reserves its bookkeeping before
installation, revokes dependent flows and waits for their hardware retirement
before deleting the SA.

XFRM states and offloaded policies retain the provider module and a stable
callback table until final destruction. Acquired states take their own
reference; failed setup releases it. Bonding rejects a dynamically owned
provider rather than forwarding through callbacks it cannot retain. Host
regressions cover detached devices, delayed state destruction, error unwind,
module unload transitions and admission-generation races.

Completed SEC input buffers now release their payload DMA mappings, original
skb and mapping-device reference through one completion path. A bounded worker
reaps returned buffers even while the tunnel is idle, so the last packet cannot
retain a deleted SA and pin its provider indefinitely. The SGT keeps its original
pool DMA mapping, with explicit ownership synchronization; per-packet mapping
failures unwind only the entries that succeeded. Synchronous enqueue failure
preserves the skb for Linux fallback, while asynchronous rejection releases it.
Pool initialization rolls back partial seeding, and shutdown drains completed
inputs before freeing both SG pools. Sanitized host tests cover these ownership
paths, fragmented packets, partial mappings, bounded reaping and repeated
initialization failure and retry.

The software receive path now initializes the complete security-path extension,
balances state references across NAPI deferral and drops, and transfers DMA
buffer ownership once. Pool buffers use page-backed storage so secondary
scatter-gather fragments retain their data after their skb shell is freed.
Failed scatter-gather-table DMA recycling releases its old storage.

Repeated policy recovery exposed a separate SEC receive-pool exhaustion bug:
refill used the Ethernet pool's per-CPU count. Ethernet refill could hide SEC
consumption until the dedicated 512-buffer pool emptied, after which software
IPsec traffic could no longer produce receive callbacks. A separate debt
counter and bounded worker now replenish consumed SEC buffers. Failed
allocation or DMA mapping retains the debt and retries even with no arriving
packets. The SEC enqueue attempt counter alone is not proof that an empty-pool
enqueue succeeded.

Since A333 software receive no longer consumes SEC buffers at all: it copies
each contiguous frame and returns the buffer, so only a scatter/gather frame,
which SEC does not produce into this pool's buffer size, still leaves a debt.
The exhaustion test became its converse. With every refill allocation failing,
a stream the CPU receives must leave the pool full, ask the failing allocator
for nothing, and cause no buffer-depletion refusal
(`test_receive_leaves_the_pool`). Before the change the same stream emptied the
pool.

An initial continuous-fault run also exposed an injector limitation: softirq
receive processing can interrupt a refill worker and retain its function in
the stack. The pool filter now rejects softirq ancestry, and continuous fault
logging is rate-limited. A finite, very large fault budget supplies a kernel
hit count even for allocations that suppress diagnostics with `__GFP_NOWARN`.
Production allocation failure messages are also rate-limited. The failed run's fault lease expired
and its pool returned to 512 buffers on the same boot; the serial-console
flood and resulting stall warnings remain recorded as a failed test.

On the rebuilt KASAN image, receive-pool exhaustion consumed 139 injected
allocation failures and drained the pool to zero. Clearing only the injector
returned all 512 buffers while protected traffic was idle. The original
TCP/UDP connections and a new connection subsequently passed directional
hardware checks, with unchanged SAs, no controller restart and no plaintext
leak. The first post-fault pool observation was already full; its measurement
time is not a precise refill-latency claim.

Three cycles each of forwarding-default and output-default block/recovery
passed. The test control connection has narrowly scoped XFRM exceptions for
both its original and NAT-translated tuples. The protected data ports remain
subject to the default block. Hard policy expiry restored hardware forwarding
without a policy-repair command. A receive-path allocation failure dropped
exactly one of 64 UDP exchanges, followed by successful hardware recovery.
The provider-lifetime test explicitly sends through software SEC submission,
leaves traffic idle, then proves references fall from four to two to zero as
states and packet policies are removed. Unload remains refused while either
kind of object still owns a reference.

All five policy-change cases also passed on the final image in 813.16 seconds:
forwarding block, required forwarding transform, output block, marked
forwarding block and packet-offloaded forwarding transform. Each repeated
three times, preserving the original sockets and SAs and proving both blocked
traffic during revocation and hardware forwarding after restoration.

Both SA directions passed three withdrawal/restoration cycles, and both
SA-context allocation faults were consumed before successful restoration.
Admission checks completed in 4.56–5.23 seconds after SA restoration, with
directional hardware proof complete in 15.28–16.05 seconds. Allocation-fault
cases completed those checks within 11.04 and 22.20 seconds respectively.
The control flows retained their cookies; required policies remained in force
while each SA was absent, with no plaintext delivery.

A further admission test recreates the protected UDP conntrack 24 times while
protected TCP and ordinary controls remain active. All 24 cycles passed with
exact delivery, two new hardware directions per cycle, balanced resource
counts and no rearm. The final hardware and plaintext-blocking checks passed.
Its bidirectional WAN capture contains 83,272 outbound and 84,310 inbound ESP
packets with no missing or duplicate sequence numbers. One inbound pair was
reordered, within the peer's replay window.

One earlier SA-test baseline timed out on its fourth protected UDP exchange,
before any fault injection. Both TCP streams completed their 128 records.
The same-boot retry and the subsequent 24 admission cycles passed. The failure
matches the ESP sequence-number reuse later found and fixed (ipsec.md, "Two
feeders, one sequence counter"). A protected datagram encrypted on the CPU path
while hardware traffic ran on the same SA reused a sequence number, and the peer
dropped it as a replay.

An instrumented repeat followed the original SA-test order. All four fresh
admissions delivered their first 128 UDP requests and replies exactly once,
matched across LAN captures and decrypted WAN ESP captures. The original LAN
journal showed no DHCP or link event around the timeout. This repeat does not
establish a cause for the earlier loss. The third case's recovery assertions
passed, but an unrelated Wi-Fi log split a UART acknowledgement during teardown;
the fourth case continued separately after restoring the saved configuration
on the same boot. UART script staging now retries only private-file preparation
and hash verification; uncertain execution of a test operation is never retried.
Six host checks cover that distinction.

All 250 host tests passed, including the sanitized ownership and lifecycle
regressions. Bridge multicast and tunnel validation remains in progress.
Bridge wire checks exposed a source-MAC rewrite in the existing multicast
encoder. The [hardware investigation](multicast-hardware.md) records
the relevant NXP manuals and diagnostic action sequences; those experiments
do not count as passing recovery coverage.

## Atomic reload during invalidation

A consumer that reloads atomically binds its new flowtable while the old one is
still bound: Netfilter binds at prepare and releases the old table only at
commit. fw4 reloads this way. After a global invalidation the adapter used to
refuse that bind until every old binding had gone, and Netfilter propagated the
refusal, so every later fw4 reload failed outright and hardware offload could
never rearm. Only a consumer that deleted, drained and re-added in separate
transactions recovered, which the ask-flowtable daemon does.

A bind the hardware cannot take now never fails the transaction:

| Condition at bind | Binding | Flows |
| --- | --- | --- |
| Invalidation latched, old bindings still bound or hardware not drained | Parked: counted in `bindings` and `parked`, every flow declined | Software, until rearm |
| Invalidation latched and drained | Rearmed at once, as the first bind after a detach always was | Hardware |
| Deletion failure CDX is restarting after, however long it waits | Parked if an invalidation is latched, else live; every flow declined until the restart | Software, until the restart rearms it |
| Past the binding bound | Passive | Software |
| First binding after a detach, candidate table not empty | Refused, as before | - |

Rearm happens in the backend transaction of whichever event completes the
drain: the release of the last binding that was live at the invalidation (the
commit of an atomic reload), the worker publishing `invalidation_done`, or the
parking bind itself. It makes every parked binding live, clears the
invalidation and counts one `rearms`. A declined flow keeps a valid handle, so
Netfilter's next refresh, at most a second later under traffic, offers it
again and it enters hardware with no reload. While an XFRM policy exists
Netfilter bypasses the software fast path, so the offer waits for the flow to
expire, up to the 30-second flowtable timeout. If only an unproven hardware
deletion remains, the parked binding retries that barrier every second until it
completes. A deletion that could not be proven at all holds the rearm back until
CDX has restarted the datapath, which it always does in the end, and the
restart asks for the rearm itself. The binding bound is passive rather than
parked because a binding past it could not be flushed by the invalidation
worker.

A parked table keeps making software flows, so the latch cannot simply absorb
a global event raised meanwhile, as it does when nothing is parked. Such an
event is counted, `invalidation_done` reads 0 again, and the worker runs another
pass that flushes the bound devices' flows before anything goes live. A parking
bind into a table that already holds flows, a device added to it, is counted
the same way, since those flows may predate the latch. The rearm clears the
latch before its last look at the count, so an event a notifier counts at that
moment keeps the table parked for its own pass.

[Host coverage](../../tools/host_tests/flowtable.c) (`test_rearm`,
`test_parked_rearm`) checks parking against every condition that holds a rearm
back. It also checks that a parked binding declines a flow without touching its
handle or RTNL, and that each of the three events rearms at the right moment.
An event raised while parked, one counted in the rearm's last window, and a
non-empty table joining must each wait for a flushing pass, and a stale pass
must do nothing. Both passive cases, a third table's refusal and reference and
allocation balance on every path are covered too. The
[rig case](../../tools/tests/flowtable_offload.py)
`flowtable_offload.py::test_reload_invalidated` latches an invalidation by failing
both deletions' retirement barriers with the table bound, then performs fw4's
reload. The reload must commit and admission must reopen at commit, with exact
hardware counters afterwards. It then latches again and replaces the table
while the old one stays bound. The flow must forward through the parked table's
software path (conntrack `[OFFLOAD]`, CPU transmit, parked refusals counted),
and return to hardware with exact counters once the old table is deleted. No
further change to the new table is allowed. Hardware validation is pending.

## Coverage before this slice

The following observations motivated the work:

- [`cmd_daemon()`](../../flowtable/src/main.c) previously waited indefinitely for
  interface events, retried failed applies only on later events, and skipped
  unchanged desired hashes without checking observed backend health. The first
  slice replaces those decisions with reconciliation.
- The [boot service](../../meta-ask/recipes-ask/config/files/S50ask-flowtable)
  previously backgrounded the daemon once with `start-stop-daemon`. The
  supervisor now replaces crashed controllers.
- [Flowtable fault tests](../../tools/tests/flowtable_offload.py) already
  exercise add failures, invalidation/rearm and unproven deletion failures.
  Their explicit table recreation and cleanup prove those operations, rather
  than autonomous service recovery. Global invalidation deliberately requires
  a fresh binding/reconciliation boundary; recovery must preserve that barrier.
  An atomic reload is such a boundary once the old bindings are gone (see
  [above](#atomic-reload-during-invalidation)).
- The [homelab profile](../../tools/tests/profile_homelab.py) withdraws and
  restores a VLAN on the LAN port with no policy reapplied: the flows through
  the port retire and return to hardware with the table bound. The separate
  service bridge test above proves the same under the shipping controller.
- The [IPsec failslab sweep](../../tools/tests/ipsec_failslab.py) exercises
  native XFRM installation with isolated `fail-nth` injection. It is a useful
  pattern for allocation coverage, with additional recovery assertions needed.

Keep the existing low-level tests. Add a separate service resilience suite
that leaves the shipping daemon running and uses the real desired policy.
Fixtures that stop the daemon and construct their own table cannot prove this
service contract.

## Scenario priorities

Start with deterministic cases that expose missing recovery mechanisms.

| Priority | Scenario | Main assertion |
| --- | --- | --- |
| First | Fail one apply, then leave interfaces quiet | Retry succeeds without a new interface event or a test-issued apply. |
| First | Delete the owned admission table while desired configuration is unchanged | The service detects the missing table and safely restores the enabled policy. |
| First | Leave the policy installed but globally invalidate the backend | The service detects stopped admission and performs the required safe reconciliation. |
| First | Kill the daemon during drain/install and immediately after nft commit | Product supervision restarts it; observed state determines recovery, and an older transaction cannot commit after a newer owner. |
| Next | Fail allocations during binding, flow admission, neighbour tracking, XFRM installation and multicast updates | Rollback balances resources; subsequent valid operations and hardware admission succeed. |
| Next | Lose a netlink reply, hold the apply lock temporarily, or fail an nft operation | Recovery distinguishes an uncommitted operation from a committed operation whose reply was lost, and retries safely. |
| Next | Remove/recreate VLANs, flap links, change routes/neighbours, and exhaust/release admission resources | Stale forwarding stops; unaffected traffic follows its contract; eligible flows return to hardware after prerequisites recover. |
| Next | Supply malformed policy, disable policy, request maintenance stop, or introduce foreign ownership | Recovery respects intent and ownership; it resumes only when the relevant blocking condition is resolved. |
| Later | Repeat faults, combine events in recorded sequences, and restart with incomplete runtime state | No cumulative leak, retry storm, stale state or dependence on a pristine fixture. |
| Same boot | Force unproven hardware deletion of each kind -- a flow, a multicast group, an IPsec SA | The classifier is bypassed while the test image's hold is set: the ports run, traffic crosses in software, the health probe passes, a port reopens; released, the datapath restarts within two seconds, the ports stopped for no more than a moment of it, and forwarding returns in hardware. |
| Same boot | An unproven deletion past the restart budget, and with restarts disabled (`test_restart_budget_waits_in_software`) | The datapath waits in software, healthy, with no reboot line; raising `flowtable_restart_limit` at runtime restores hardware forwarding at once. |
| Separate destructive suite | CDX unload (`ASK_FLOWTABLE_UNLOAD=1`) | Evidence survives, and the ports return to Linux; only a fresh boot loads CDX again. |

Deleting the owned table is a deliberate fault test. It does not make arbitrary
external edits to that table a supported interface. Its configuration-hash
comment is not a tamper detector; checking the hash alone cannot validate
arbitrary rule contents.

## Allocation and hardware fault injection

Sweep deterministic failure positions before adding probabilistic stress.
For each operation, fail successive eligible allocation points, record whether
the fault was consumed, and attribute the failure to the intended path. A
refusal somewhere in a netlink/crypto allocation prefix is not evidence that
every adapter allocation was exercised.

Linux provides per-task `fail-nth` injection, slab cache/stack filters, and
separate page-allocation injection. `fail-nth` counts eligible fault points
and can affect more than slab allocation; record the enabled capabilities and
filters. Follow the [kernel fault-injection documentation](https://docs.kernel.org/fault-injection/fault-injection.html)
and verify which facilities the built DUT kernel supports.

Per-task injection in the request sender does not follow asynchronous work
onto another worker. Flow installation and multicast learning need coverage
in the context that performs the work. Use narrowly scoped allocation hooks
or suitable filters, with hit counters or traces proving the target was
reached. Avoid broad injection that primarily breaks the test agent.

Keep explicit hardware failure hooks as well: failslab does not model every
DMA/resource allocation, programming, synchronization or deletion failure.
The existing one-shot `flowtable_fail_stage` and unlink hooks are starting
points. Inject errors through the real failure/unwind path, including
partial programming, rather than merely setting a final status flag.

For every covered point, require safe unwind, no invalid references or growing
resource debt, and successful operation after injection stops. A missing ACK
must trigger inspection of actual state before retrying or deleting an object.
Run memory-path sweeps on a KASAN image and use resource accounting/kmemleak
where applicable; absence of a crash alone is insufficient.

## Test protocol and pass criteria

1. Establish the real desired policy through the production service. Record
   image/module identities, boot ID, policy, topology and backend health.
2. Establish permitted traffic and prove directional hardware activity. Keep
   an unaffected control flow and negative probes for forbidden traffic.
3. Inject one named fault and prove it fired. Exercise both existing
   connections and attempts to establish new connections during the fault.
4. Assert the scenario's behavior while degraded: correct forwarding/drop
   policy, no stale destination or plaintext IPsec bypass, bounded resources,
   and no unexpected kernel diagnostics.
5. Remove only the injected fault or restore its missing prerequisite. Leave
   repair of the flowtable integration to the production components.
6. Wait for observable recovery within the scenario's deadline. Check service
   state, bindings/admission, actual hardware packet deltas in both directions,
   application traffic, and resource balance after quiescence.
7. Repeat to expose accumulation. Preserve a failure snapshot before teardown.

The harness must not call `apply`, restart the daemon, recreate its table or
reboot the DUT to make the recovery assertion pass. Product-issued retries,
supervised restarts and a specified product reboot policy are the behavior
under test. Harness rescue remains available after failure and is recorded
as a failed recovery, not a pass.

Define per-scenario detection, recovery and traffic-loss budgets before making
the tests gating. Use monotonic deadlines and state polling rather than fixed
sleeps. Measure recovery from the relevant point: fault occurrence for
detection, and fault removal/prerequisite restoration for convergence. Record
retry counts and distinguish time spent blocked from time spent recovering.
An unconsumed injection is missing coverage, not a successful fault test.

Exercise IPv4/IPv6 and TCP/UDP, then representative NAT, bridge/VLAN, PPPoE,
IPsec and multicast paths according to their feature contracts. Existing
sockets should survive recoverable transitions where the contract preserves
conntrack; a reboot has a separate connection-loss expectation. Multicast
checks must include absence of traffic on removed listeners.

For QoS, target approximately **2 Gbit/s** and offer traffic well above the
cap, for example 6 Gbit/s on this bench. This is below the roughly 9 Gbit/s
line rate and above software forwarding capacity. After recovery, require
delivery near the configured cap plus hardware admission and packet/drop
counters. During software fallback, apply the correctness and outage budget;
do not require 2 Gbit/s from the CPU. See the [QoS guide](qos.md).

## Product work implied by the tests

- Reconcile desired configuration with observed table and backend health.
  Combine relevant events with periodic checks and bounded retry backoff so
  quiet periods and lost events cannot strand the system. Healthy checks must
  leave working tables alone.
- Reuse the existing serialized validate/drain/install/verify transaction.
  Preserve kernel invalidation and fatal-state barriers; do not clear latches
  to manufacture apparent health.
- Define maintenance-stop ownership/inhibition before adding retries. A
  reconciler must cooperate with firewall revocation and explicit disable,
  including across daemon restarts.
- Add crash supervision and observable recovery state: reason, last failure,
  attempts, last success, and whether progress is blocked by configuration,
  resource pressure or a fatal hardware condition.
- Specify reset escalation separately: diagnostics first, bounded attempts,
  restart/boot-loop protection, and degraded operation -- forwarding in
  software, the reason published -- rather than a state only a reboot leaves,
  while recovery waits. CDX's datapath restart is the model: it is never
  terminal (A403).

[Devlink health](https://docs.kernel.org/networking/devlink/devlink-health.html)
is a useful design reference for reporting errors, collecting diagnostics and
rate-limiting automatic recovery. The initial implementation can expose these
semantics through our existing status/control plane; adopting devlink is not a
prerequisite for this suite.

## Execution and evidence

Implement host tests for reconciliation decisions and transaction races, then
run service recovery cases on the DUT. Build and stage the intended image
before hardware validation and verify the running identities. Keep allocation
sweeps, repeated/seeded fault sequences and terminal reset tests as distinct
groups so normal regression runs remain bounded.

Preserve independent UART rescue. Faults should be one-shot or have bounded
duration, with cleanup available outside the process being faulted. Do not
change persistent boot/TFTP settings as part of a runtime resilience test.

Store the scenario and seed/failure index, injection-hit evidence, timeline,
policy/topology snapshots, process/boot identities, backend/resource counters,
directional traffic measurements, kernel logs and any rescue action. Redact
secrets such as IPsec key material. After a pass or captured failure, remove
test-owned state and verify the intended policy before the next case. Keep the
DUT on the same boot after validation, preserving accumulated runtime state
and counters for subsequent tests. Do not reboot merely to obtain a clean
baseline. Booting the rebuilt image before testing and a separately justified
terminal recovery reset are distinct operations; record their reasons and
boot identities.

The next deliverables extend allocation coverage and add repeated fault
sequences and missing-prerequisite recovery tests. Keep
this document's status and evidence current as each recovery guarantee is
implemented and verified.
