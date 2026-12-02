"""Frame queues QMan has lost track of, checked after every DUT module.

A cdx queue (/proc/fqid_stats) that holds frames, the same number a second
later, truly scheduled, while QMan reports its channel's work queue empty: it
is in no list QMan serves, so nothing will ever dequeue it, and every frame on
it holds a buffer of its pool until reboot. One such queue, an eth4 classifier
queue on CPU 3's channel, was found once at the end of a full suite (1.7.2's
first release run), 336 frames on it, linked only to its neighbour; a replay
of the modules before it did not orphan one. So the suite looks after every
module, and the first module that leaves one fails at its teardown with the
queue named, rather than a pool reading hours later.
"""

import json

import pytest

from ask_orch.artifacts import artifact_dir

# Runs on the DUT: prints one JSON object, {"orphans": [...], "held": N}.
SCRIPT = r'''
import json, os, re, time
D = "/sys/kernel/debug/qman"
if not os.path.isdir(D):
    os.system("mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null")


def scan():
    held = {}
    for root, dirs, files in os.walk("/proc/fqid_stats"):
        for name in files:
            try:
                text = open(os.path.join(root, name)).read()
            except OSError:
                continue
            frames = re.search(r"frame count\s+(\d+)", text)
            if frames and int(frames.group(1)):
                held[os.path.join(root, name)] = {
                    "frames": int(frames.group(1)),
                    "channel": int(re.search(r"channel\s+(\w+)", text).group(1), 16),
                    "wq": int(re.search(r"Wq\s+(\d+)", text).group(1)),
                    "state": int(re.search(r"state\s+(\d+)", text).group(1)),
                    "fqid": int(re.search(r"::fqid \w+\((\d+)\)", text).group(1)),
                }
    return held


def query(name, value):
    with open(f"{D}/{name}", "w") as stream:
        stream.write(value)
    return open(f"{D}/{name}").read()


first = scan()
time.sleep(1)
orphans = []
held = scan()
for path, q in sorted(held.items()):
    if q["state"] != 3 or first.get(path, {}).get("frames") != q["frames"]:
        continue
    lengths = query("query_wq_lengths", str(q["channel"]))
    length = int(re.search(rf"wq{q['wq']}_len\s*:\s*(\d+)", lengths).group(1))
    if length:
        continue
    np = query("query_fq_np_fields", hex(q["fqid"]))
    link = re.search(r"fq_link: (0x[0-9a-f]+)", np)
    orphans.append({"queue": path, **q, "wq_len": length, "fq_link": link and link.group(1)})
print(json.dumps({"orphans": orphans, "held": len(held)}))
'''


def check(dut_uart, module):
    """The orphaned queues on the DUT now, recorded under the module's
    artifacts when there are any."""
    result = dut_uart.python(SCRIPT)
    assert result["rc"] == 0, result
    found = json.loads(result["stdout"].strip().splitlines()[-1])
    if found["orphans"]:
        artifact_dir().mkdir(parents=True, exist_ok=True)
        (artifact_dir() / "queue-orphans.json").write_text(
            json.dumps({"module": module, **found}, indent=2) + "\n")
    return found["orphans"]


@pytest.fixture(scope="module", autouse=True)
def queue_orphans(request, dut_uart):
    """After the module, no queue QMan has stopped serving (see above). Not
    after a module whose selected cases end the boot (unloading cdx, removing
    a driver): what is left of cdx there is no longer the datapath's."""
    yield
    if any(item.get_closest_marker("destructive") for item in request.session.items
           if item.module is request.module):
        return
    orphans = check(dut_uart, request.module.__name__)
    assert not orphans, (f"{request.module.__name__} left frame queues QMan no longer serves", orphans)
