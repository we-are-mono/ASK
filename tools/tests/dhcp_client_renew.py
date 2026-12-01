"""A forced DHCP renewal completes from the server's unicast ACK (A444).

busybox udhcpc sent its RENEWING request (RFC 2131 §4.4.5) from a socket of
its own, opened for that one send: bound to the lease address and port 68,
connected to the server, closed after the write. For the server's ACK that
socket is a better match than the client's listening socket on *:68, so an
ACK that arrived before close() was queued on it, and close() dropped it,
counted nowhere. The client then heard nothing: after SIGUSR1 it rebinds by
broadcast once its wait (-T) runs out, at T1 it waits half the remaining
lease. The image's busybox sends the renew from the listening socket
(meta-ask/recipes-core/busybox).

strace holds every close() of the client for half a second, so the ACK is
always back before the client could close anything. The renewal must still
complete from that ACK: `lease ... obtained` with no `broadcasting renew`
before it, within BOUND_S of the signal by strace's clock (one held close()
on the way; a rebind takes over four seconds). A held close() inside the
renewal proves the hold was in place.
"""

import asyncio
from functools import partial
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile

import pytest

from ask_orch.artifacts import record
from ask_orch.commands import console_command, console_python
from ask_orch.uart import Console
from _native_process import dut_process
from _topology import TARGET_WAN_IF, TopologyStack, dut_vlan_subif

pytestmark = pytest.mark.requires("udhcpc", "strace")
SERVER, CLIENT = "198.18.115.1", "198.18.115.10"
# The WAN host's standing bench VLAN (_topology.py); its device there is wan3900.
VID = 3900
# How long strace holds each close(): far longer than the ACK takes to return.
HOLD_US = 500_000
# Signal to `lease ... obtained`: the ACK plus one held close(). A rebind adds
# the two-second wait (-T 2) and four more held closes.
BOUND_S = 1.5
STAMP = re.compile(r"^(\d\d):(\d\d):(\d\d\.\d+) ")


async def local(*argv):
    result = await asyncio.to_thread(subprocess.run, argv, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result.stdout


async def stop_local(process):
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


def stamp(line):
    hours, minutes, seconds = STAMP.match(line).groups()
    return int(hours) * 3600 + int(minutes) * 60 + float(seconds)


@pytest.mark.rfc("2131", section="4.4.5")
async def test_forced_renewal_completes_from_the_unicast_ack(aiohttp_session, target_agent):
    con = Console.target()
    stack = TopologyStack()
    namespace = f"ask-renew-{os.getpid()}"
    loop = asyncio.get_running_loop()

    async def dut_text(path):
        result = await target_agent.fs_read(aiohttp_session, path, max_bytes=1 << 18)
        assert result["errno"] == 0, (path, result)
        return bytes.fromhex(result["content_hex"]).decode(errors="replace")

    with tempfile.TemporaryDirectory(prefix="ask-renew-") as directory:
        root = Path(directory)
        client, trace = str(root / "client"), str(root / "strace")
        texts = {}
        try:
            await local("ip", "netns", "add", namespace)
            stack.push(partial(local, "ip", "netns", "del", namespace))
            # wan3900 is permanent bench furniture. Only its namespaced
            # macvlan child belongs to this test.
            await local("ip", "link", "add", "link", "wan3900", "name", "dhcp0",
                        "netns", namespace, "type", "macvlan", "mode", "bridge")
            for dev in ("lo", "dhcp0"):
                await local("ip", "-n", namespace, "link", "set", dev, "up")
            await local("ip", "-n", namespace, "addr", "add", SERVER + "/24", "dev", "dhcp0")
            with (root / "server.log").open("w") as log:
                server = subprocess.Popen(
                    ["ip", "netns", "exec", namespace, "timeout", "120", "/usr/sbin/dnsmasq",
                     "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts", "--no-resolv",
                     "--port=0", "--user=root", "--group=root", "--interface=dhcp0", "--bind-interfaces",
                     f"--dhcp-range={CLIENT},{CLIENT},255.255.255.0,2m", "--dhcp-authoritative",
                     f"--dhcp-leasefile={root / 'leases'}", f"--pid-file={root / 'server.pid'}",
                     "--log-dhcp", "--log-facility=-"],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            stack.push(partial(stop_local, server))

            iface = await dut_vlan_subif(stack, target_agent, aiohttp_session, parent=TARGET_WAN_IF, vid=VID)
            hook = ('#!/bin/sh\n'
                    'case "$1" in\n'
                    'deconfig) ip -4 addr flush dev "$interface" ;;\n'
                    'bound|renew) ip addr replace "$ip/$mask" dev "$interface" ;;\n'
                    'esac\n')
            await console_python(con, f'''
from pathlib import Path
root = Path({str(root)!r}); root.mkdir()
hook = root / 'hook'; hook.write_text({hook!r}); hook.chmod(0o700)
''')
            stack.push(partial(console_command, con, "rm", "-rf", str(root)))
            await dut_process(stack, con, ["udhcpc", "-f", "-n", "-i", iface, "-s", str(root / "hook"),
                                           "-p", str(root / "client.pid"), "-t", "3", "-T", "2"],
                              base=client, lifetime=120)

            async def until(path, done, what, timeout):
                deadline = loop.time() + timeout
                while True:
                    text = await dut_text(path)
                    if done(text):
                        return text
                    assert server.poll() is None, (root / "server.log").read_text()
                    assert loop.time() < deadline, (what, text)
                    await asyncio.sleep(0.2)

            before = await until(client + ".log", lambda text: "obtained" in text, "initial lease", 25)
            pid = int(await dut_text(str(root / "client.pid")))

            # From here every close() the client makes waits HOLD_US first.
            # (No poll in the filter: arm64 has only ppoll, and strace
            # refuses a name the architecture lacks.)
            await dut_process(stack, con, ["strace", "-tt", "-s", "64", "-o", trace + ".txt", "-p", str(pid),
                                           "-e", "trace=%network,read,write,close",
                                           "-e", f"inject=close:delay_enter={HOLD_US}"],
                              base=trace, lifetime=60)
            await until(trace + ".log", lambda text: "attached" in text, "strace attached", 10)
            await console_python(con, f'''
import os,pathlib,signal
pid = {pid}
args = pathlib.Path('/proc/%d/cmdline' % pid).read_bytes().split(b'\\0')
assert {str(root / 'hook').encode()!r} in args, 'DHCP PID changed owner'
os.kill(pid, signal.SIGUSR1)
''')
            # The old client obtains the lease too, by rebinding, in about
            # five seconds; either outcome ends the wait.
            log = await until(client + ".log", lambda text: text.count("obtained") > before.count("obtained"),
                              "renewed lease", 20)
            # Detached before the trace is read: strace has written all of it
            # once it has exited, and the client is not left traced.
            await console_python(con, f'''
import json,os,pathlib,signal,time
owner = json.loads(pathlib.Path({trace + '.owner'!r}).read_text())
try:
    os.killpg(owner['pid'], signal.SIGTERM)
except ProcessLookupError:
    pass
stat, status = pathlib.Path('/proc/%d/stat' % owner['pid']), pathlib.Path('/proc/{pid}/status')
for _ in range(100):
    try:
        fields = stat.read_text().split()
        running = fields[21] == owner['start'] and fields[2] != 'Z'
    except FileNotFoundError:
        running = False
    if not running and 'TracerPid:\\t0\\n' in status.read_text():
        break
    time.sleep(0.1)
else:
    raise TimeoutError('strace did not detach from the DHCP client')
''')
            texts = {"client": log, "strace": await dut_text(trace + ".txt")}
            renewal = log[len(before):]
            assert "sending renew to server" in renewal, renewal
            lines = texts["strace"].splitlines()
            signalled = next((i for i, line in enumerate(lines) if "--- SIGUSR1 " in line), None)
            assert signalled is not None, ("no SIGUSR1 in the trace", lines)
            obtained = next((i for i, line in enumerate(lines)
                             if i > signalled and 'write(2, "udhcpc: lease of' in line), None)
            assert obtained is not None, ("no lease in the trace after SIGUSR1", lines[signalled:])
            assert any("(DELAYED)" in line for line in lines[signalled:obtained + 1]), (
                "strace held no close() inside the renewal; the race was not set up", lines[signalled:])
            assert "broadcasting renew" not in renewal, (
                "the ACK to the unicast renew never reached the client, which rebound by broadcast "
                "(the renew went out of a per-send socket that took the ACK and was then closed)",
                renewal, lines[signalled:obtained + 1])
            took = (stamp(lines[obtained]) - stamp(lines[signalled])) % 86400
            assert took < BOUND_S, (f"renewal took {took:.2f} s", lines[signalled:obtained + 1])
        finally:
            try:
                if (root / "server.log").exists():
                    texts["server"] = (root / "server.log").read_text()
                for name, path in (("client", client + ".log"), ("strace", trace + ".txt")):
                    if name not in texts:
                        result = await console_command(con, "cat", path, check=False)
                        texts[name] = result["stdout"]
                record("dhcp-renew-logs", texts)
            finally:
                await stack.teardown("DHCP client renewal")
