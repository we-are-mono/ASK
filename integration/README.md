# Platform recovery integration

These files connect ASK's health check to the **OS-owned hardware watchdog**.
They are installed by the consumer's ASK package; the ASK test image does not
enable automatic recovery because fault tests deliberately stop the datapath.

## Shared requirements

- Enable the board's watchdog in the kernel and device tree. Gateway-DK uses
  `CONFIG_IMX2_WDT` (`imx2-wdt`), not SP805.
- Install `fw_printenv` and `fw_setenv`. The platform must supply a verified
  `/etc/fw_env.config` for the firmware medium it actually boots from. ASK
  neither guesses flash offsets nor changes the firmware's boot/slot variables.
- Install `ask-recovery-monitor` as `/usr/libexec/ask-recovery-monitor`, mode 0755.
- Gate **all ASK hardware activation** on the recovery budget and monitor being
  ready, including flowtables created by a firewall or another service. Remove
  unconditional adapter autoload when it would bypass that gate. With the budget
  exhausted or the watchdog unavailable, leave ASK disabled and Linux networking
  available; keep the OS watchdog running.

`ask-flowtable health` returns 0 while networking is responsive, 75 while RTNL
is busy (below), and 1 on invalid diagnostics, RTNL held by one holder for 30
seconds while a request waits for it, or CDX's transaction held by one holder
for five seconds. A probe
takes five seconds at most. It checks RTNL even when no flow exists. It runs as
the service user (root) only: it keeps its RTNL record in the private
`/run/ask-flowtable`, so anyone else's `ask-flowtable health` fails with
"unsafe runtime directory".

A request queued for RTNL cannot be withdrawn: `rtnl_lock()` sleeps
uninterruptibly, so a requester killed at a deadline keeps its place. The probe
therefore keeps one RTM_GETLINK outstanding at most, across probes and
processes: a waiter process, holding `/run/ask-flowtable/health-rtnl.lock`
until its answer is recorded in `/run/ask-flowtable/health-rtnl`, is never
killed, and a probe that finds it waiting waits for its answer rather than
asking again. Each probe takes the first answer it has not already been given:
its own request's, the outstanding one's, or one that came after an earlier
probe's five seconds were up (A466).

RTNL's waiters queue in order and a passed-over head waiter is handed the next
release, so a request waits for the sum of the holds queued ahead of it, short
ones included -- and an unprivileged user can queue thousands of cheap link
changes from their own user and network namespaces. So the request's age is no
verdict. ASK's kernel series exports how long RTNL's current holder has held
it, read without RTNL: `/proc/sys/net/core/rtnl_hold_ms` (`net.core`), 0 while
it is free. While a request waits and no holder has kept RTNL 30 seconds, the
probe exits 75: busy, no miss, the rest of the probe healthy, however old the
request. A holder that has kept it 30 seconds fails every probe at once, as
does an answered request's lock still held that long. On a kernel without the
export the request's own age is the rule: unanswered for 30 seconds, it fails.
The monitor gives up on a wedge within 45 seconds: its holder's 30 s, up to 5 s
until a probe sees it, and two more misses 5 s apart.

One holder keeping RTNL 30 seconds still fails, by design: it is what a wedge
looks like. With unprivileged user namespaces enabled, any local user can hold
RTNL that long: a dying namespace's devices are unregistered under a single
RTNL hold. One held through three probes, some 40 seconds, trips the health
probe, resets the board and spends a recovery attempt; done again after each
boot, it spends the whole budget and leaves hardware offload off. Deployments
that do not need unprivileged user namespaces should set
`user.max_user_namespaces=0` (which stops root's too), or build the kernel
without `CONFIG_USER_NS` (A496). A request left unanswered
while no holder keeps RTNL -- its waiter stopped, or stalled outside RTNL --
keeps the probe at 75: no miss, and no proof to clear the budget or refund an
attempt on.

Its read of `/proc/ask_flowtable/status` waits for the transaction behind
every caller queued for it; still waiting at the deadline while the
transaction changes hands (`/sys/module/cdx/parameters/flowtable_hold_ms`, how
long the current holder has held it, below five seconds), the datapath is busy,
not dead, and the probe passes (A411). A CDX datapath restart after an
unproven deletion is healthy however long it waits: the classifier is bypassed
and the ports forward in software meanwhile (`bypassed: 1` in
`/proc/ask_flowtable/status`, the wait in
`/sys/module/cdx/parameters/flowtable_degraded_reason`). A blocked kernel
reader cannot prevent the command's parent from reporting.

The monitor resets the platform after three consecutive failed probes; nothing
resets it at once. A slow but live datapath (a probe over its deadline, a
transient diagnostics error) therefore costs no reboot and no recovery attempt
unless it persists for about half a minute. A probe that exits 75 is no miss
and ends a run of misses, as a pass does. The monitor keeps feeding the
service watchdog meanwhile, since it is itself running; a hung monitor still
lets the watchdog expire.

`recovery-arm` reserves one recovery attempt per kernel boot in the separate
U-Boot variable `ask_recovery` (`count boot-UUID reason`). Return 2 means three unconfirmed boots have already been
allowed; return 1 means the environment or hook failed. Both prevent activation.
Repeated starts in the same boot do not spend another attempt. `recovery-failed`
saves the failure -- and what a datapath restart waited for, if one was under
way -- without acquiring RTNL. An abrupt hard hang retains
the previously stored “armed; detail unavailable” record. Read the reason
before arming the next boot; arming also logs the previous record.

The monitor calls `recovery-clear` after one continuous hour of successful
probes, on one that returned 0 rather than 75. This is a consecutive-boot limit, independent of RTC time or persistent
root storage. An operator can also clear the budget after repair and restart the
services.

`recovery-clean` refunds the attempt a boot spent when the system shuts down
in order and the datapath still passes `health` (0; a 75 answered nothing, and
refunds nothing) -- a reboot or poweroff, not a plain stop or restart of the
service, which neither refunds nor writes the budget. A hang or a watchdog
reset never runs a shutdown, a teardown that wedged on the way down fails the
health check, and a failure recorded after a refund takes the attempt back. So
a box rebooted a few times in its first hour keeps its offload, while a power
loss, which cannot be told from a hang, still counts.

`recovery-retry` turns an exhausted budget into one more attempt. The platform
calls it after a day up in software with the budget spent, so a passing cause
does not keep hardware offload off for good, and a datapath that still hangs
costs at most one reset a day. It does nothing otherwise. The day is uptime: a
box rebooted every night never gets there and needs `recovery-clear`.

Only `recovery-arm` records the boot it ran in, so a start later in a boot
that `retry` or `clear` ran in still spends its attempt -- as does a start
after a refund in the same boot. A sysupgrade stops services without their
stop scripts, so it never refunds: three flashes inside an hour turn offload
off until the retry a day later. The budget carries
over a firmware upgrade unchanged; clearing it on first boot would let an image
that hangs reset the count every time, and the retry already recovers a box
whose new image fixed the cause.

Environment writes happen at arm, failure, refund, retry and confirmation, not
on each probe.

## systemd: Armbian, NixOS, VyOS

These units use PID 1 as the watchdog owner. Merge the manager settings with
the platform's existing watchdog configuration. The supplied paths match Armbian.
NixOS/VyOS packaging should translate paths
and service names to its own service definitions.

1. Install `systemd/ask-watchdog.conf` in `/etc/systemd/system.conf.d/`, the
   four `ask-recovery*.service` files and `ask-recovery-retry.timer` in
   `/etc/systemd/system/`, and enable the timer. The budget unit's `ExecStop`
   is the shutdown refund, gated on `health`.
2. Install `systemd/ask-flowtable.service.d/recovery.conf` in the matching
   `/etc/systemd/system/ask-flowtable.service.d/` directory. Apply the same
   dependencies to any earlier service that activates ASK hardware.
3. Apply the manager settings at the next boot. Verify that PID 1 owns
   `/dev/watchdog0`; the budget service checks this before reserving an attempt.
   Starting the consumer's `ask-flowtable.service` pulls in recovery automatically.

The monitor sends systemd a heartbeat after every probe it completes, misses
included. Only the monitor's own failure activates
`ask-recovery-reboot.service`, which records the reason and requests an
immediate reboot: the monitor giving up after three misses (its exit status), a
stalled monitor (the watchdog, `WatchdogSec=`), or one something killed. The
unit's `ExecStopPost=` reads that from `$SERVICE_RESULT`. A stop or restart of
the unit is no failure: it signals the monitor alone (`KillMode=process`) and
leaves what it started to end on its own -- a probe within five seconds, and the
probe's RTNL waiter once RTNL answers. That waiter sleeps uninterruptibly in
`rtnl_lock()` and is never killed; a stop that signalled it with the rest and
waited for it timed out, marked the unit failed, and an `OnFailure=` reboot
turned an operator's restart into a reset and a recovery attempt (A497). A
stop that times out all the same resets nothing, nor does a start that times
out before the monitor is ready, which keeps ASK's hardware off; a monitor that
exits non-zero resets, before it is ready too. Immediate reboot bypasses normal
filesystem shutdown; use it here because orderly shutdown may wait on the same
stuck networking locks. The hardware watchdog covers a stuck PID 1 or reboot.
Budget failure itself has **no** reboot action.

## OpenWrt

1. Install `openwrt/ask-recovery` as `/etc/init.d/ask-recovery`, mode 0755,
   then enable it. It uses the existing `ubus`, `jsonfilter`, and procd APIs.
   Its stop at a system shutdown refunds a healthy boot's attempt; with the
   budget exhausted it runs a `retry` instance that calls `recovery-retry`
   after a day up, and it writes `armed`, `exhausted`, `unavailable` or
   `stopped` to `/var/run/ask-recovery.state` for a UI to show.
2. In the consumer's ASK activation path, require successful
   `/etc/init.d/ask-recovery start` **and** `ask-flowtable recovery-arm` before
   loading/enabling the hardware adapter. An rcS order alone is not a failure
   dependency: a failed earlier init script does not stop later scripts.
3. Keep the firewall in software mode when that gate fails. Do not enable
   hardware flow offload through a separate path before the gate succeeds.

procd owns `/dev/watchdog`. The init script enables its hardware watchdog if
necessary, preserves a running watchdog's settings, and checks the returned
status. Its per-service watchdog restarts a
stalled monitor. On datapath failure the monitor saves the reason and asks
procd to stop feeding **without magic close**, allowing the hardware to reset.
No ASK process opens the watchdog device. Stopping this service deliberately
removes ASK health monitoring; the general OS watchdog continues running. A
stop never resets: procd signals the monitor alone, waits for it and nothing
else, and has no failure action -- only the monitor's own loop stops the
hardware feed.

## Qualification

ASK's KASAN test image passed actual hardware resets after a datapath failure
that was then terminal (since A403 none is), a CPU hard-locked holding RTNL,
and a stopped external watchdog feeder. The fourth attempt was refused;
reasons/counts survived TFTP boots and all non-ASK U-Boot variables were
preserved. Host checks exercise the health timeout, budget, and platform hooks;
systemd unit validation uses version 257.

Before enabling these files in a consumer image, test a CPU stuck holding
RTNL, a probe that times out, and three consecutive resets on that image. The OS service
manager, its shutdown path, and firmware watchdog handoff are part of the test.
Configuration validation and ASK initramfs tests do not establish that a
different consumer image's complete recovery path works.
