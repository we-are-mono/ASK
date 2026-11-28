"""No QMan or BMan portal's interrupt can be moved off its CPU."""

import json

from ask_orch.commands import console_python
from ask_orch.uart import Console

# A portal is one CPU's: what drives it outside its interrupt handler excludes
# the handler by masking that CPU's interrupts only, and the handler's own work
# (QMan's NAPI and congestion queries, BMan's depletion queries and release
# ring cursor) runs where the interrupt does. Moved to another CPU, it races
# them (A434). So the kernel must refuse a write to a portal interrupt's
# smp_affinity -- root's, or irqbalance's -- and keep each portal interrupt on
# the CPU its name gives ("QMan portal 2" is CPU 2's). The host side is
# tools/host_tests/qman_portal_irq_affinity.py.
#
# The probe first writes each interrupt's own CPU, which moves nothing whatever
# the kernel answers; only once that is refused does it try another CPU. So a
# kernel that still lets the interrupt move fails here without a portal ever
# leaving its CPU, and a move that somehow went through is put back at once.
PROBE = r"""
import errno, json, os, re

def read(path):
    with open(path) as f:
        return f.read().strip()

def write(path, text):
    # An open the kernel refuses is an answer too, as a refused write is.
    fd = None
    try:
        fd = os.open(path, os.O_WRONLY)
        os.write(fd, text.encode())
        return "accepted"
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error.errno))
    finally:
        if fd is not None:
            os.close(fd)

def cpus(text):
    out = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        out += range(int(first), int(last or first) + 1)
    return out

online = cpus(read("/sys/devices/system/cpu/online"))
portals = []
for line in open("/proc/interrupts"):
    match = re.match(r"\s*(\d+):.*\s([QB])Man portal (\d+)\s*$", line)
    if not match:
        continue
    irq, cpu = int(match.group(1)), int(match.group(3))
    base = f"/proc/irq/{irq}"
    entry = {"irq": irq, "kind": match.group(2) + "Man", "cpu": cpu,
             "affinity": read(f"{base}/smp_affinity_list"),
             "effective": read(f"{base}/effective_affinity_list")}
    entry["same"] = write(f"{base}/smp_affinity", format(1 << cpu, "x"))
    others = [c for c in online if c != cpu]
    if entry["same"] != "accepted" and others:
        entry["other"] = write(f"{base}/smp_affinity", format(1 << others[0], "x"))
    entry["after"] = read(f"{base}/smp_affinity_list")
    entry["effective_after"] = read(f"{base}/effective_affinity_list")
    if entry["after"] != entry["affinity"]:
        entry["restored"] = write(f"{base}/smp_affinity_list", entry["affinity"])
    portals.append(entry)
print(json.dumps({"online": online, "portals": portals}))
"""


async def test_portal_interrupts_stay_on_their_cpus(splat_window):
    result = await console_python(Console.target(), PROBE, timeout=60)
    out = json.loads(result["stdout"].strip().splitlines()[-1])
    online, portals = out["online"], out["portals"]
    assert len(online) > 1, ("one CPU online: a portal interrupt has nowhere to move", out)
    for kind in ("QMan", "BMan"):
        assert sorted(p["cpu"] for p in portals if p["kind"] == kind) == online, (
            f"not one {kind} portal interrupt per online CPU", out)
    for portal in portals:
        assert portal["affinity"] == portal["effective"] == str(portal["cpu"]), (
            "a portal interrupt is not on its own CPU", portal)
        assert portal["same"] == "EPERM", (
            "a write to a portal interrupt's smp_affinity is accepted: root or irqbalance can "
            "move it off its CPU", portal)
        assert portal["other"] == "EPERM", ("a portal interrupt was moved to another CPU", portal)
        assert (portal["after"], portal["effective_after"]) == (
            portal["affinity"], portal["effective"]), ("a portal interrupt moved", portal)
