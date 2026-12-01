"""What the DUT received on a VLAN port across a case, from both ends, kept as
artifacts on every run.

A datagram addressed to the DUT itself can be lost at the far end (logged as
sent but never transmitted, or transmitted late), on the wire, in FMan before
any CPU sees it (a policer's red, a congestion group's refusal, a pool with no
buffer, the MAC's FIFO), in the kernel's stack (a filter, the reverse path, a
checksum) or at the socket it was meant for. Each leaves a different mark: a
frame in one capture and not the next, a counter that moved, or a freed skb
and its reason. A case that waits on such a datagram records all of them, so
its rare failure arrives with the evidence rather than a request to reproduce
it.

Nothing here changes what the case does. Captures are bounded in packets,
bytes a packet and lifetime, are never promiscuous, and are not in immediate
mode: a capture woken for every packet competes for the CPU with the process
it watches, on the DUT at the moment that process sends. Every step is
best-effort, its failure recorded in the index rather than raised, and every
process or tracing instance started here is stopped through the case's
cleanup stack, on failure too.

The artifacts, under the case's artifact directory and the given prefix:

    <prefix>-evidence.json            the index: devices, filters, each capture's
                                      own report (packets captured, dropped by
                                      the kernel), and any step that failed
    <prefix>-dut-<dev>.pcap           the DUT's receive, on the VLAN's parent
                                      (tagged frames only) and on the VLAN device
    <prefix>-wan-<dev>.pcap           the far end: its own device, and the WAN
                                      host's physical port when one is found
    <prefix>-dut-drops.txt            every IPv4 skb the DUT's kernel freed as a
                                      drop (skb:kfree_skb), with where and why
    <prefix>-counters-<label>.json    the DUT's port, FMan, pool, policer, stack
                                      and socket counters, and the far end's
    <prefix>-dmesg-<label>.json       the DUT's kernel log across a window
"""

from __future__ import annotations

import asyncio
import base64
from functools import partial
import gzip
import json
import os
from pathlib import Path
import signal
import subprocess
import time

import pytest

from ask_orch.artifacts import artifact_dir
from ask_orch.commands import console_command, console_python
from _native_process import dut_process

# DHCP both ways, the DUT's port unreachables, and the neighbour exchanges a
# unicast reply waits on.
FILTER = "udp port 67 or udp port 68 or icmp or arp"
# A whole DHCP message with its Ethernet, VLAN, IP and UDP headers.
SNAPLEN = 600
PACKETS = 400
# Seconds; the case's cleanup stops the captures long before this.
LIFETIME = 600
# Per CPU. The DUT frees few IPv4 skbs as drops while hardware forwards.
TRACE_KB = 64
FAILURES = (Exception, pytest.fail.Exception)

DUT_SNAPSHOT = r'''
import base64, glob, gzip, json, os, re, subprocess, time
P = json.loads(PARAMS)
COUNT = re.compile(r'(-?\d+)\s*$')

def text(path, limit=1 << 18):
    try:
        with open(path, errors='replace') as stream:
            return stream.read(limit)
    except OSError as error:
        return '<%s>' % error

def value(path):
    raw = text(path).strip()
    found = COUNT.search(raw)
    return int(found.group(1)) if found else raw

def values(pattern):
    return {os.path.basename(path): value(path) for path in sorted(glob.glob(pattern))}

def run(*argv, keep=None):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=10)
    except Exception as error:
        return {'error': repr(error)}
    out = done.stdout
    if keep:
        out = '\n'.join(line for line in out.splitlines() if re.search(keep, line))
    return {'rc': done.returncode, 'out': out[-(1 << 18):], 'err': done.stderr[-2048:]}

parent, device = P['parent'], P['device']
snap = {'realtime': time.time(), 'monotonic': time.monotonic(), 'uptime': text('/proc/uptime').strip()}
snap['netdev'] = {dev: values('/sys/class/net/%s/statistics/*' % dev) for dev in (parent, device)}
snap['ip_link'] = {dev: run('ip', '-s', '-s', 'link', 'show', 'dev', dev) for dev in (parent, device)}
snap['mac'] = {name: text('/sys/class/net/%s/%s' % (parent, name))
               for name in ('mac_rx_stats', 'mac_tx_stats', 'bpids')}
snap['fman_ports'] = {path.split('/')[-2]: values(path + '/*')
                      for path in sorted(glob.glob('/sys/devices/platform/soc/*.fman/*.port/statistics'))}
snap['pools'] = values('/sys/devices/platform/soc/*.bman/pool_count/*')
snap['ethtool'] = run('ethtool', '-S', parent)
snap['devlink_policers'] = run('devlink', '-j', '-s', 'trap', 'policer', 'show')
snap['proc'] = {name: text('/proc/' + name) for name in
                ('net/snmp', 'net/netstat', 'net/softnet_stat', 'interrupts', 'loadavg', 'pressure/cpu')}
snap['proc']['stat'] = '\n'.join(text('/proc/stat').splitlines()[:8])
snap['ask_flowtable'] = {name: text('/proc/ask_flowtable/' + name) for name in ('status', 'stats', 'flows', 'l2')}
snap['conntrack'] = run('conntrack', '-L', '-p', 'udp', '-o', 'extended', keep=P['ports'])
snap['conntrack_stats'] = run('conntrack', '-S')
snap['conntrack_count'] = text('/proc/sys/net/netfilter/nf_conntrack_count').strip()
udp = text('/proc/net/udp', 1 << 20).splitlines()
snap['udp_sockets'] = udp[:1] + [line for line in udp[1:]
                                 if line.split()[1:2] and line.split()[1].endswith(tuple(P['socket_ports']))]
clients = []
for path in glob.glob('/proc/[0-9]*/cmdline'):
    try:
        argv = open(path, 'rb').read().split(b'\0')
    except OSError:
        continue
    if b'dhc' in os.path.basename(argv[0]):
        clients.append({'pid': int(path.split('/')[2]), 'argv': [a.decode(errors='replace') for a in argv if a]})
snap['dhcp_clients'] = clients
snap['neigh'] = run('ip', '-4', 'neigh', 'show')
snap['addr'] = run('ip', '-4', 'addr', 'show', 'dev', device)
snap['route'] = run('ip', '-4', 'route', 'show')
snap['nft'] = run('nft', 'list', 'ruleset')
print('SNAPSHOT ' + base64.b64encode(gzip.compress(json.dumps(snap).encode())).decode())
'''

TRACE_READ = r'''
import base64, gzip
print('TRACE ' + base64.b64encode(gzip.compress(open(PATH, 'rb').read())).decode())
'''


def _marked(stdout, marker):
    """The gzipped, base64 payload a DUT script printed after `marker`."""
    for line in stdout.splitlines():
        if line.startswith(marker + " "):
            return gzip.decompress(base64.b64decode(line[len(marker) + 1:]))
    raise AssertionError(f"no {marker} line in DUT output: {stdout[-2000:]!r}")


def _run(*argv, keep=None):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError) as error:
        return {"error": repr(error)}
    out = done.stdout
    if keep:
        out = "\n".join(line for line in out.splitlines() if keep in line.lower())
    return {"rc": done.returncode, "out": out[-(1 << 18):], "err": done.stderr[-2048:]}


class ReceiveEvidence:
    """Captures on the DUT's VLAN port and at the far end, the DUT's drop
    trace, and counter snapshots around the windows a case names.

    `parent`/`device`/`vid` are the DUT's port, its VLAN device and the tag;
    `namespace`/`peer` the far end's network namespace and device on the WAN
    host, whose `lower` device carries it; `mac` the DUT device's address;
    `root` a DUT directory the case removes at its end; `ports` the UDP ports
    whose sockets and connections the snapshots list."""

    def __init__(self, r, console, stack, *, prefix, root, parent, device, vid, namespace, peer,
                 lower, mac, ports=(67, 68)):
        self.r, self.console, self.stack = r, console, stack
        self.prefix, self.root = prefix, root
        self.parent, self.device, self.vid = parent, device, vid
        self.namespace, self.peer, self.lower, self.mac = namespace, peer, lower, mac.lower()
        # How a command runs at the far end.
        self.wan_exec = ["ip", "netns", "exec", namespace]
        self.ports = tuple(ports)
        self.trace = f"/sys/kernel/tracing/instances/ask_{prefix}_drops"
        self.bridge = self.port = None
        self.dut_captures, self.wan_captures, self.names = [], [], []
        self.windows, self.errors = {}, []
        self.index = {"devices": {"dut": [parent, device], "vid": vid,
                                  "wan": {"namespace": namespace, "peer": peer, "lower": lower}},
                      "filter": FILTER, "snaplen": SNAPLEN, "packets": PACKETS, "captures": {},
                      "snapshots": [], "errors": self.errors}

    def _name(self, what):
        name = f"{self.prefix}-{what}"
        if name not in self.names:
            self.names.append(name)
        return name

    def pointer(self):
        """Where a failure's evidence is, for its assertion message."""
        return (f"receive evidence in {artifact_dir()}: {self.prefix}-evidence.json indexes "
                + ", ".join(self.names))

    async def _attempt(self, step, awaitable):
        try:
            return await awaitable
        except FAILURES as error:
            self.errors.append({"step": step, "error": repr(error), "at": time.time()})
            return None

    async def start(self):
        """Start every capture and the drop trace. Their stops, and the
        collection of what they wrote, are on the stack."""
        self.stack.push(self._collect)
        await self._attempt("drop trace", self._trace_start())
        for dev, bpf in ((self.parent, f"vlan {self.vid} and ({FILTER})"), (self.device, FILTER)):
            await self._attempt(f"DUT capture {dev}", self._dut_capture(dev, bpf))
        await self._attempt("WAN captures", self._wan_captures())
        await self._attempt("captures listening", self._listening())

    # -- the DUT -----------------------------------------------------------

    async def _trace_start(self):
        # A killed run's instance goes first; mkdir then fails loudly if
        # tracefs is not there at all.
        await console_command(self.console, "sh", "-c", f"rmdir {self.trace} 2>/dev/null; mkdir {self.trace}")
        self.stack.push(self._trace_stop)
        events = f"{self.trace}/events/skb/kfree_skb"
        # The monotonic clock, so a drop lines up with the snapshots' clocks
        # and through them with the captures' wall-clock stamps.
        await console_command(self.console, "sh", "-c",
                              f"echo {TRACE_KB} > {self.trace}/buffer_size_kb && "
                              f"{{ echo mono > {self.trace}/trace_clock || true; }} && "
                              f"echo 'protocol == 2048' > {events}/filter && echo 1 > {events}/enable")
        self.index["drop_trace"] = self._name("dut-drops.txt")

    async def _trace_stop(self):
        try:
            await console_command(self.console, "sh", "-c",
                                  f"echo 0 > {self.trace}/events/skb/kfree_skb/enable", check=False)
            # Compressed on the DUT: the UART carries hex at 115200 baud.
            result = await console_python(self.console, TRACE_READ.replace("PATH", repr(f"{self.trace}/trace")),
                                          timeout=60)
            (artifact_dir() / f"{self.prefix}-dut-drops.txt").write_bytes(_marked(result["stdout"], "TRACE"))
        except FAILURES as error:
            self.errors.append({"step": "drop trace read", "error": repr(error), "at": time.time()})
        # The instance is rig state; a failure to remove it is the case's.
        return await console_command(self.console, "rmdir", self.trace, check=False)

    async def _dut_capture(self, dev, bpf):
        base = f"{self.root}/capture-{dev}"
        self.dut_captures.append((dev, base))
        self.index["captures"][self._name(f"dut-{dev}.pcap")] = {"side": "dut", "dev": dev, "filter": bpf}
        await dut_process(self.stack, self.console,
                          ["tcpdump", "-p", "-n", "-U", "-Z", "root", "-i", dev, "-s", str(SNAPLEN),
                           "-c", str(PACKETS), "-w", base + ".pcap", bpf],
                          base=base, lifetime=LIFETIME)

    async def _dut_log(self, base):
        result = await self.r.target.fs_read(self.r.session, base + ".log", max_bytes=16384)
        return bytes.fromhex(result["content_hex"]).decode(errors="replace") if result["errno"] == 0 else ""

    async def _collect(self):
        for dev, base in self.dut_captures:
            name = f"{self.prefix}-dut-{dev}.pcap"
            await self._attempt(f"collect {name}", self._fetch(base + ".pcap", name))
            self.index["captures"][name]["report"] = await self._attempt(f"collect {name} log",
                                                                         self._dut_log(base))
        for name, log in self.wan_captures:
            self.index["captures"][name]["report"] = log.read_text(errors="replace") if log.exists() else None
        self.r.record(f"{self.prefix}-evidence", self.index)

    async def _fetch(self, path, name):
        result = await self.r.target.fs_read(self.r.session, path, max_bytes=2 << 20)
        assert result["errno"] == 0, (path, result)
        (artifact_dir() / name).write_bytes(bytes.fromhex(result["content_hex"]))

    async def _dut_snapshot(self):
        params = json.dumps({"parent": self.parent, "device": self.device,
                             "ports": r"[sd]port=(%s)\b" % "|".join(map(str, self.ports)),
                             "socket_ports": [f":{port:04X}" for port in self.ports]})
        result = await console_python(self.console, DUT_SNAPSHOT.replace("PARAMS", repr(params)), timeout=150)
        return json.loads(_marked(result["stdout"], "SNAPSHOT"))

    # -- the far end -------------------------------------------------------

    def _find_port(self):
        """The WAN host's physical port toward the DUT: the lower device's
        parent, or the one member of it with a device behind it when it is a
        bridge, else the member the bridge last saw the DUT's address on."""
        shown = json.loads(subprocess.run(["ip", "-j", "link", "show", "dev", self.lower], check=True,
                                          capture_output=True, text=True, timeout=10).stdout)[0]
        parent = shown.get("link")
        if not parent:
            return
        members = Path(f"/sys/class/net/{parent}/brif")
        if not members.is_dir():
            self.port = parent
            return
        self.bridge = parent
        physical = sorted(p.name for p in members.iterdir() if (Path("/sys/class/net") / p.name / "device").exists())
        if len(physical) == 1:
            self.port = physical[0]
            return
        fdb = json.loads(subprocess.run(["bridge", "-j", "fdb", "show", "br", parent], check=True,
                                        capture_output=True, text=True, timeout=10).stdout)
        self.port = next((row["ifname"] for row in fdb
                          if row.get("mac", "").lower() == self.mac and row.get("ifname") != parent), None)

    async def _wan_captures(self):
        await self._attempt("WAN port", asyncio.to_thread(self._find_port))
        specs = [(self.peer, self.wan_exec, FILTER)]
        if self.port:
            specs.append((self.port, [], f"vlan {self.vid} and ({FILTER})"))
        self.index["devices"]["wan"].update(bridge=self.bridge, port=self.port)
        artifact_dir().mkdir(parents=True, exist_ok=True)
        for dev, prefix, bpf in specs:
            name = self._name(f"wan-{dev}.pcap")
            pcap = artifact_dir() / name
            log = pcap.with_suffix(".log")
            self.index["captures"][name] = {"side": "wan", "dev": dev, "filter": bpf}
            # -Z root: tcpdump otherwise drops to its own user before opening
            # the savefile, and the artifact directory is root's.
            with log.open("wb") as stderr:
                process = subprocess.Popen(
                    [*prefix, "timeout", "-k", "2", str(LIFETIME), "tcpdump", "-p", "-n", "-U", "-Z", "root",
                     "-i", dev, "-s", str(SNAPLEN), "-c", str(PACKETS), "-w", str(pcap), bpf],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr, start_new_session=True)
            self.stack.push(partial(self._stop_local, process))
            self.wan_captures.append((name, log))

    async def _stop_local(self, process):
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.to_thread(process.wait, 5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                await asyncio.to_thread(process.wait, 5)

    def _wan_snapshot(self):
        snap = {"realtime": time.time(), "monotonic": time.monotonic(),
                "peer_link": _run("ip", "-n", self.namespace, "-s", "-s", "link", "show", "dev", self.peer),
                "peer_snmp": _run(*self.wan_exec, "cat", "/proc/net/snmp"),
                "peer_neigh": _run("ip", "-n", self.namespace, "neigh", "show"),
                "lower_link": _run("ip", "-s", "-s", "link", "show", "dev", self.lower)}
        if self.port:
            snap["port_link"] = _run("ip", "-s", "-s", "link", "show", "dev", self.port)
            snap["port_ethtool"] = _run("ethtool", "-S", self.port)
        if self.bridge:
            snap["fdb"] = _run("bridge", "fdb", "show", "br", self.bridge, keep=self.mac)
        return snap

    # -- both --------------------------------------------------------------

    async def _listening(self):
        """Until every capture says it is listening, for at most 15 s: a frame
        sent before a capture attached is not evidence of anything."""
        deadline = time.monotonic() + 15
        waiting = {base for _, base in self.dut_captures} | {log for _, log in self.wan_captures}
        while waiting and time.monotonic() < deadline:
            for item in list(waiting):
                text = (await self._dut_log(item) if isinstance(item, str)
                        else item.read_text(errors="replace") if item.exists() else "")
                if "listening on" in text:
                    waiting.discard(item)
            if waiting:
                await asyncio.sleep(0.25)
        assert not waiting, ("captures not listening after 15 s", sorted(map(str, waiting)))

    async def snapshot(self, label):
        """Both ends' counters now, as <prefix>-counters-<label>.json."""
        name = self._name(f"counters-{label}.json")
        record = {"label": label,
                  "dut": await self._attempt(f"DUT snapshot {label}", self._dut_snapshot()),
                  "wan": await self._attempt(f"WAN snapshot {label}", asyncio.to_thread(self._wan_snapshot))}
        self.r.record(name.removesuffix(".json"), record)
        self.index["snapshots"].append(name)

    async def open(self, label):
        """Open a window: counters now, and the DUT's kernel log from now
        until close(label). Never raises for its own sake."""
        await self.snapshot(f"{label}-before")
        self._name(f"counters-{label}-after.json")
        self._name(f"dmesg-{label}.json")
        self.windows[label] = await self._attempt(f"dmesg {label}",
                                                  self.r.target.capture_start(self.r.session))

    async def close(self, label):
        """Close a window open() opened; nothing if it never was."""
        if label not in self.windows:
            return
        capture = self.windows.pop(label)
        if capture:
            await self._attempt(f"dmesg {label}", self._dmesg(f"{self.prefix}-dmesg-{label}", capture))
        await self.snapshot(f"{label}-after")

    async def _dmesg(self, name, capture):
        result = await self.r.target.capture_stop(self.r.session, capture)
        lines = []
        artifact = result.get("artifact")
        if artifact:
            lines = json.loads(await self.r.target.artifact(self.r.session, artifact["id"]))["lines"]
            await self.r.target.request(self.r.session, "artifact/release", {"id": artifact["id"]})
        self.r.record(name, {"complete": result.get("complete"), "error": result.get("error"),
                             "splats": result.get("splats"), "lines": lines})
