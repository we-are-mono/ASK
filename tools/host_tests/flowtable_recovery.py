"""Exercise the real controller, locks and daemon with a fake nft/kernel boundary."""

from ask_orch.process import run_process

from _host_flowtable_recovery import (AUTO, POLICY, QOS_ROWS, QOS_STATUS, RTNL_WAITING, STATS, STATUS,
                                      following, relist, rtnl_log, rtnl_outstanding, statements)
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
import subprocess
import threading
import time

import pytest


def test_admission_guard_follows_both_mark_masks(controller):
    """The controller reads the adapter's class mask and its route-only mask
    from its parameters and renders their union into the admission guard -- the
    applied table and `render` alike -- and no guard when every bit is
    admitted."""
    c = controller
    c.backend(qos_mark_mask=0xf0, route_mark_mask=0x3f00)
    with c.daemon():
        c.wait(c.ready)
    applied = c.calls("-f")[-1]["script"].splitlines()
    assert "  ct mark & 0xffffc00f != 0x0 return" in applied, applied
    assert "  ct mark & 0xffffc00f != 0x0 return" in c.run("render").stdout.splitlines()
    c.backend(qos_mark_mask=0, route_mark_mask=0xffffffff)
    assert "ct mark &" not in c.run("render").stdout


def test_every_backend_key_is_required(controller):
    """A status or stats file a key short fails the read, whichever key it is:
    one read as zero would let a drain pass with directions still in the
    hardware, or render an admission guard from masks that are not the
    adapter's. So would a parameter that cannot be read."""
    c = controller
    for name, keys in (("backend", STATUS), ("stats", STATS)):
        path = c.root / name
        full = path.read_text()
        for key in keys:
            path.write_text("".join(line for line in full.splitlines(True)
                                    if not line.startswith(key + ":")))
            short = c.run("status", check=False)
            assert short.returncode != 0 and "incomplete backend" in short.stderr, (key, short)
        path.write_text(full)
    assert c.status()["backend"]["present"]
    (c.root / "qos_mark_mask").write_text("all\n")
    garbled = c.run("status", check=False)
    assert garbled.returncode != 0 and "qos_mark_mask" in garbled.stderr, garbled


# What the adapter reports of the hardware QoS on a LAN port with three
# channels and two policed hosts, beside mwan3's half of the mark.
QOS_LEVELS = dict(
    qos_channels=32, qos_channels_used=3, qos_channels_held=2, qos_channels_free=27,
    qos_policers=63, qos_policers_used=2, qos_policers_free=61, qos_leaves_per_port=64,
    qos_mark_shift=16, qos_mark_bits=16,
    qos_class_queue_shift=0, qos_class_queue_bits=4, qos_class_channel_shift=4,
    qos_class_channel_bits=6, qos_class_policer_shift=10, qos_class_policer_bits=6,
    qos_class_remark_shift=16, qos_class_remark_bits=1, qos_class_dscp_shift=17,
    qos_class_dscp_bits=6)
QOS_PORTS = (
    "port dev=eth3 tree=1 channels=0,1,2 spare=0 held=- leaves=30 leaves_free=34 policers=2\n"
    'port dev=wan"0 tree=0 channels=- spare=0 held=5,6 leaves=0 leaves_free=64 policers=0\n')
QOS_CLASSES = (
    "class dev=eth3 classid=1:1 parent=1: kind=inner channel=0 queue=- slot=- depth=- qos=- mark=-\n"
    "class dev=eth3 classid=1:a parent=1:1 kind=leaf channel=0 queue=5 slot=0 depth=128 qos=000015 "
    "mark=0x150000\n"
    "class dev=eth3 classid=1:23 parent=1: kind=leaf channel=4 queue=7 slot=3 depth=41 qos=000057 "
    "mark=0x570000\n"
    "class dev=eth3 classid=1:24 parent=1: kind=leaf channel=20 queue=2 slot=1 depth=1 qos=000152 "
    "mark=-\n"
    # A port made after the ports were read: not reported until it is listed.
    "class dev=eth9 classid=2:1 parent=2: kind=leaf channel=9 queue=0 slot=0 depth=128 qos=0000a0 "
    "mark=0xa00000\n")


def qos_world(c):
    c.backend(qos_mark_mask=0xffff0000, **QOS_LEVELS)
    (c.root / "qos_ports").write_text(QOS_PORTS)
    (c.root / "qos_classes").write_text(QOS_CLASSES)


def test_status_reports_the_hardware_qos(controller):
    """`status` carries what the hardware QoS has to give and what holds it:
    the class's place in ct->mark and the class layout, the SoC's channels,
    the policer pool, and each port's tree with every class and the mark that
    selects it -- a port's name escaped as any JSON string."""
    c = controller
    qos_world(c)
    status = c.status()
    qos = status["qos"]
    assert list(status)[-1] == "qos"
    assert list(qos) == ["mark_mask", "mark_shift", "mark_bits", "class", "channels",
                         "policers", "ports"], list(qos)
    leaves = lambda used: {"total": 64, "used": used, "free": 64 - used}  # noqa: E731
    assert qos == {
        "mark_mask": 0xffff0000, "mark_shift": 16, "mark_bits": 16,
        "class": {"queue": {"shift": 0, "bits": 4}, "channel": {"shift": 4, "bits": 6},
                  "policer": {"shift": 10, "bits": 6}, "remark": {"shift": 16, "bits": 1},
                  "dscp": {"shift": 17, "bits": 6}},
        "channels": {"total": 32, "used": 3, "held": 2, "free": 27},
        "policers": {"total": 63, "used": 2, "free": 61},
        "ports": {
            "eth3": {"tree": True, "channels": [0, 1, 2], "spare": 0, "held": [],
                     "leaves": leaves(30), "policers": {"total": 63, "used": 2, "free": 61},
                     "classes": [
                         {"classid": "1:1", "parent": "1:", "kind": "inner", "channel": 0,
                          "queue": None, "slot": None, "depth": None, "qos": None,
                          "mark": None},
                         {"classid": "1:a", "parent": "1:1", "kind": "leaf", "channel": 0,
                          "queue": 5, "slot": 0, "depth": 128, "qos": 0x15, "mark": 0x150000},
                         {"classid": "1:23", "parent": "1:", "kind": "leaf", "channel": 4,
                          "queue": 7, "slot": 3, "depth": 41, "qos": 0x57, "mark": 0x570000},
                         {"classid": "1:24", "parent": "1:", "kind": "leaf", "channel": 20,
                          "queue": 2, "slot": 1, "depth": 1, "qos": 0x152, "mark": None}]},
            'wan"0': {"tree": False, "channels": [], "spare": 0, "held": [5, 6],
                      "leaves": leaves(0), "policers": {"total": 63, "used": 0, "free": 61},
                      "classes": []}}}
    # At the most a board can have: every channel listed on eight ports, each
    # with a full tree.
    names = [f"eth{i}" for i in range(8)]
    every = ",".join(map(str, range(32)))
    (c.root / "qos_ports").write_text("".join(
        f"port dev={n} tree=1 channels={every} spare=0 held={every} leaves=64 leaves_free=0 "
        "policers=63\n" for n in names))
    (c.root / "qos_classes").write_text("".join(
        f"class dev={n} classid=ffff:{m:x} parent=ffff:{m + 1:x} kind=leaf channel=31 queue=15 "
        f"slot={m} depth=20 qos=00020f mark=0x20f0000\n" for n in names for m in range(64))
        + "".join(f"class dev={n} classid=ffff:{0x100 + m:x} parent=ffff: kind=inner channel={m} "
                  "queue=- slot=- depth=- qos=- mark=-\n" for n in names for m in range(32)))
    big = c.status()["qos"]["ports"]
    assert list(big) == names
    assert all(len(p["classes"]) == 96 and p["held"] == list(range(32)) for p in big.values())


def test_status_port_names_stay_utf8_and_their_own(controller):
    """JSON text is UTF-8 (RFC 8259, 8.1) and a netdev's name need not be. A
    name that is UTF-8 comes out as it is. Each byte of one that is not comes
    out as the lone surrogate \\udcXX, which reads back as that byte under
    surrogateescape (os.fsdecode()'s convention): every port keeps its own
    key, byte for byte, and none can collide with another's -- \\u00e4 for a
    Latin-1 0xe4 would read back as the UTF-8 name "wän" beside it."""
    c = controller
    c.backend(qos_mark_mask=0xffff0000, **QOS_LEVELS)
    names = [
        b"w\xc3\xa4n",              # UTF-8 "wän"
        b"w\xe4n",                  # the same name in Latin-1
        b"x\xe2\x82", b"x\xe2\x82y",  # a sequence cut short, at the end and before more
        b"\xc0\xaf",                # an overlong '/'
        b"\xed\xa0\x80",            # a surrogate, which UTF-8 never encodes
        b"\xf4\x90\x80\x80",        # past U+10FFFF
        b"\xf0\x9f\x98\x80",        # four bytes, well formed
        b"del\x7f", b'q"\\',        # what JSON takes as it is, and what it escapes
    ]
    (c.root / "qos_ports").write_bytes(b"".join(
        b"port dev=" + name + b" tree=0 channels=- spare=0 held=- leaves=0 leaves_free=64 "
        b"policers=0\n" for name in names))
    result = run_process([str(c.binary), "status"], env=c.env, capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr
    text = result.stdout.decode("utf-8")
    ports = json.loads(text)["qos"]["ports"]
    assert [name.encode("utf-8", "surrogateescape") for name in ports] == names, list(ports)
    assert '"wän"' in text and r'"w\udce4n"' in text and '"\U0001f600"' in text


def test_status_needs_every_qos_field(controller):
    """Every QoS key and field `status` prints is the adapter's: one missing or
    garbled fails the read rather than reading as zero or none. The health
    probe and the drain never read any of it, so neither notices."""
    c = controller
    qos_world(c)
    path = c.root / "backend"
    full = path.read_text()
    for key in QOS_STATUS:
        path.write_text("".join(line for line in full.splitlines(True)
                                if not line.startswith(key + ":")))
        short = c.run("status", check=False)
        assert short.returncode != 0 and "incomplete backend" in short.stderr, (key, short)
        assert c.run("health", check=False).returncode == 0
    path.write_text(full)
    for name, text in (("qos_ports", QOS_PORTS), ("qos_classes", QOS_CLASSES)):
        row = text.splitlines()[0]
        tag, *fields = row.split()
        bad = [" ".join([tag] + fields[:i] + fields[i + 1:]) for i in range(len(fields))]
        bad += [row.replace("dev=eth3", "dev="), row + " " + "x" * 600,
                " ".join([tag, fields[0], "", *fields[1:]])]
        if tag == "port":
            bad += [row.replace("spare=0", "spare=x"), row.replace("spare=0", "spare=-1"),
                    row.replace("channels=0,1,2", "channels=0,,2"),
                    row.replace("channels=0,1,2", "channels=0,32"),
                    row.replace("tree=1", "tree=2")]
        else:
            bad += [row.replace("channel=0", "channel=x"), row.replace("kind=inner", "kind=root"),
                    row.replace("classid=1:1", "classid=1"), row.replace("queue=-", "queue=3"),
                    row.replace("depth=-", "depth=41")]
        assert row not in bad
        for line in bad:
            (c.root / name).write_text(line + "\n")
            broken = c.run("status", check=False)
            assert broken.returncode != 0 and "QoS" in broken.stderr, (line, broken)
            assert c.run("health", check=False).returncode == 0
        (c.root / name).write_text(text)
    assert c.status()["qos"]["ports"]["eth3"]["tree"]


def test_status_without_the_adapter_has_no_qos(controller):
    """No adapter, no QoS to report: `"qos": null`, as `devices` is null with
    no table to read it from. That includes an adapter unloading between the
    reads, whichever file it took with it first."""
    c = controller
    qos_world(c)
    for name in ("backend", *QOS_ROWS):
        saved = (c.root / name).read_text()
        (c.root / name).unlink()
        status = c.status()
        assert status["qos"] is None, (name, status)
        assert status["backend"]["present"] == (name != "backend"), name
        (c.root / name).write_text(saved)
    assert c.status()["qos"]["mark_bits"] == 16


def test_quiet_network_retries_failed_apply(controller):
    c = controller
    (c.root / "fail-install").touch()
    with c.daemon():
        c.wait(lambda: (c.root / "fault-consumed").exists())
        c.wait(c.ready)
        assert len(c.calls("-f")) == 2


def test_health_waits_behind_a_busy_transaction(controller):
    """A read of the backend still waiting for CDX's transaction at the deadline
    is not a failure while the transaction changes hands: CDX says how long its
    current holder has held it, and the probe fails on one held past the
    deadline, which nothing behind it gets past -- not on a queue, however long,
    of holders that each let it go (A411)."""
    c = controller
    hold = c.root / "cdx/parameters/flowtable_hold_ms"
    (c.root / "backend").unlink()
    os.mkfifo(c.root / "backend")  # a read that never gets its turn
    hold.write_text("120\n")
    started = time.monotonic()
    busy = c.run("health", check=False)
    assert busy.returncode == 0 and not busy.stderr, busy
    assert time.monotonic() - started < 2
    hold.write_text("600\n")  # past the 500 ms deadline these tests build with
    stuck = c.run("health", check=False)
    assert stuck.returncode == 1 and "held for 600 ms" in stuck.stderr, stuck
    hold.unlink()
    unsaid = c.run("health", check=False)
    assert unsaid.returncode == 1 and "deadline" in unsaid.stderr, unsaid


def test_health_rides_out_a_busy_rtnl(rtnl_stand_in):
    """RTNL that answers every request, each later than the probe's window --
    7 s against 5 s, here 700 ms against 500 -- is busy, not dead: no probe at
    the monitor's cadence is a miss, and the probes take the answers as they
    come. A probe that asked again behind the request it killed failed every
    time, and three such probes reset the board (A466)."""
    c = rtnl_stand_in
    (c.root / "rtnl-delay-ms").write_text("700\n")
    results = []
    for _ in range(8):
        results.append(c.run("health", check=False))
        time.sleep(0.5)  # the monitor's 5 s between probes
    codes = [r.returncode for r in results]
    assert set(codes) <= {0, RTNL_WAITING}, results
    assert codes.count(0) >= 3, results
    assert all("RTNL" in r.stderr for r in results if r.returncode == RTNL_WAITING), results
    assert sum(what == "answered" for what, _, _ in rtnl_log(c)) >= 3, rtnl_log(c)
    rtnl_outstanding(c)


def test_health_keeps_one_rtnl_waiter(rtnl_stand_in):
    """However many probes run, at once or in a row -- the monitor's, a
    shutdown's refund gate -- RTNL holds a place for one of their requests at
    most: a probe that finds one outstanding waits for its answer instead of
    queueing another behind it, and nothing kills the one waiting, whose
    place a real kernel keeps anyway (A466)."""
    c = rtnl_stand_in
    (c.root / "rtnl-delay-ms").write_text("700\n")
    for _ in range(3):
        with ThreadPoolExecutor(3) as pool:
            results = list(pool.map(lambda _: c.run("health", check=False), range(3)))
        rtnl_outstanding(c)
        assert {r.returncode for r in results} <= {0, RTNL_WAITING}, results
    c.wait(lambda: rtnl_outstanding(c) is None)


@pytest.mark.parametrize("export", [None, "unreadable\n"])
def test_health_fails_a_wedged_rtnl_within_its_bound(rtnl_stand_in, export):
    """Where the kernel does not say how long RTNL's holder has held it, a
    request RTNL never answers fails the probe once it has waited the bound
    -- 30 s, here 3 s -- and every probe after it at once, none asking
    again; until then each probe is still waiting, not a miss. Once RTNL
    answers, the probe passes again in the same boot (A466)."""
    c = rtnl_stand_in
    if export:
        (c.root / "rtnl_hold_ms").write_text(export)
    (c.root / "rtnl-wedged").touch()
    started = time.monotonic()
    while True:
        result = c.run("health", check=False)
        if result.returncode != RTNL_WAITING:
            break
        assert time.monotonic() - started < 4, result
        time.sleep(0.2)
    failed = time.monotonic() - started
    assert result.returncode == 1 and "RTNL has not answered" in result.stderr, result
    assert 3.0 <= failed < 4, failed
    began = time.monotonic()
    again = c.run("health", check=False)
    assert again.returncode == 1 and "RTNL has not answered" in again.stderr, again
    assert time.monotonic() - began < 0.5  # no window waited out
    assert [what for what, _, _ in rtnl_log(c)] == ["asked"], rtnl_log(c)
    (c.root / "rtnl-wedged").unlink()
    c.wait(lambda: rtnl_outstanding(c) is None)
    healthy = c.run("health", check=False)
    assert healthy.returncode == 0 and not healthy.stderr, healthy


def test_health_rides_out_a_queue_of_short_rtnl_holds(rtnl_stand_in):
    """A request queued behind a long line of short RTNL holds -- an
    unprivileged user's link changes, looping from their own user and
    network namespaces -- waits for the whole line, past the bound one
    holder gets. While the kernel says RTNL's current holder has held it
    for less than that, the line is moving: every probe is still waiting
    (75), never a miss, however old its request. The request's age alone
    failed them at the bound, three such probes a reset (A496)."""
    c = rtnl_stand_in
    (c.root / "rtnl_hold_ms").write_text("3\n")
    (c.root / "rtnl-wedged").touch()
    started = time.monotonic()
    while time.monotonic() - started < 4.5:  # past the 3 s these tests build with
        result = c.run("health", check=False)
        assert result.returncode == RTNL_WAITING and "RTNL busy" in result.stderr, result
        time.sleep(0.2)
    assert [what for what, _, _ in rtnl_log(c)] == ["asked"], rtnl_log(c)
    (c.root / "rtnl-wedged").unlink()
    c.wait(lambda: rtnl_outstanding(c) is None)
    healthy = c.run("health", check=False)
    assert healthy.returncode == 0 and not healthy.stderr, healthy


def test_health_fails_one_rtnl_holder_past_its_bound(rtnl_stand_in):
    """What nothing queued behind it gets past is one holder keeping RTNL:
    held that long, past the bound -- 30 s, here 3 s -- it fails the probe
    at once, however young the request waiting behind it, and every probe
    after it, none asking again. RTNL changing hands is waited for again,
    and once it answers the probe passes in the same boot (A496)."""
    c = rtnl_stand_in
    hold = c.root / "rtnl_hold_ms"
    hold.write_text("3000\n")
    (c.root / "rtnl-wedged").touch()
    began = time.monotonic()
    held = c.run("health", check=False)
    assert held.returncode == 1 and "RTNL held for 3000 ms by its current holder" in held.stderr, held
    assert time.monotonic() - began < 1, held  # no request's age waited out
    again = c.run("health", check=False)
    assert again.returncode == 1 and "RTNL held for 3000 ms" in again.stderr, again
    assert [what for what, _, _ in rtnl_log(c)] == ["asked"], rtnl_log(c)
    hold.write_text("40\n")
    moving = c.run("health", check=False)
    assert moving.returncode == RTNL_WAITING and "RTNL busy" in moving.stderr, moving
    (c.root / "rtnl-wedged").unlink()
    c.wait(lambda: rtnl_outstanding(c) is None)
    healthy = c.run("health", check=False)
    assert healthy.returncode == 0 and not healthy.stderr, healthy


def test_health_fails_a_waiter_lock_kept_past_its_answer(rtnl_stand_in):
    """The waiter's lock still held once its request is answered -- by a
    waiter stopped before it exits, or a probe stopped before it closed the
    lock it forked the waiter with -- is no request still waiting: it fails
    the probe once the answer is as old as a request may wait, instead of
    holding every probe at 75 for ever."""
    c = rtnl_stand_in
    answered = c.run("health", check=False)
    assert answered.returncode == 0, answered
    with open(c.root / "health-rtnl.lock", "r+") as keeper:
        fcntl.flock(keeper, fcntl.LOCK_EX)
        started = time.monotonic()
        while True:
            result = c.run("health", check=False)
            if result.returncode != RTNL_WAITING:
                break
            assert time.monotonic() - started < 4, result
            time.sleep(0.2)
        assert result.returncode == 1 and "still held" in result.stderr, result
        assert 2.5 <= time.monotonic() - started < 4
    assert [what for what, _, _ in rtnl_log(c)] == ["asked", "answered"], rtnl_log(c)
    healthy = c.run("health", check=False)
    assert healthy.returncode == 0 and not healthy.stderr, healthy


def test_health_fails_a_held_record_within_its_window(controller):
    """The RTNL record's lock is held for a read or a write alone: one that
    stays held fails the probe, inside the probe's own window."""
    c = controller
    c.run("health")
    with open(c.root / "health-rtnl", "r+b") as keeper:
        fcntl.flock(keeper, fcntl.LOCK_EX)
        began = time.monotonic()
        held = c.run("health", check=False)
        assert held.returncode == 1 and "held past its bound" in held.stderr, held
        assert time.monotonic() - began < 0.5, held
    c.run("health")


def test_health_reads_the_backend_while_rtnl_waits(rtnl_stand_in):
    """RTNL still within its bound says nothing of the backend, which the
    probe reads meanwhile under the same rule as ever (A411): behind a
    transaction changing hands the probe is still only waiting on RTNL,
    behind one held past the deadline it fails, and so it does where cdx
    does not say."""
    c = rtnl_stand_in
    hold = c.root / "cdx/parameters/flowtable_hold_ms"
    (c.root / "backend").unlink()
    os.mkfifo(c.root / "backend")  # a read that never gets its turn
    (c.root / "rtnl-wedged").touch()
    hold.write_text("120\n")
    busy = c.run("health", check=False)
    assert busy.returncode == RTNL_WAITING and "RTNL" in busy.stderr, busy
    hold.write_text("600\n")
    stuck = c.run("health", check=False)
    assert stuck.returncode == 1 and "held for 600 ms" in stuck.stderr, stuck
    hold.unlink()
    unsaid = c.run("health", check=False)
    assert unsaid.returncode == 1 and "deadline" in unsaid.stderr, unsaid


def test_platform_health_and_reboot_budget(controller):
    """The OS owns resets; ASK spends a persistent attempt once per boot.

    A datapath restart is never a reason for one: while CDX settles an
    unproven deletion the classifier is bypassed and the ports forward in
    software, however long that takes and whatever it waits for, so the probe
    passes. What it says it waits for goes into the record of a failure that
    does reset, as context."""
    c = controller
    c.run("health")
    c.backend(fatal=1, bypassed=1)
    c.run("health")
    reason = c.root / "cdx/parameters/flowtable_degraded_reason"
    reason.write_text("restart budget exhausted\n")
    healthy = c.run("health", check=False)
    assert healthy.returncode == 0 and not healthy.stderr, healthy
    (c.root / "backend").unlink()
    c.run("health")  # deliberately unloaded ASK, ordinary Linux networking
    (c.root / "backend").write_text("bypassed:                                      0\n")
    assert c.run("health", check=False).returncode == 1  # a status missing keys
    (c.root / "backend").unlink()
    os.mkfifo(c.root / "backend")
    started = time.monotonic()
    failed = c.run("health", check=False)
    assert failed.returncode == 1 and "deadline" in failed.stderr
    assert time.monotonic() - started < 2
    recorded = "datapath health check failed or timed out; classifier bypassed: restart budget exhausted"

    # Both utilities share one stand-in environment. Script input must contain
    # only the ASK key; the firmware's rollback state must survive every update.
    for name in ("fw_printenv", "fw_setenv"):
        tool = c.root / name
        tool.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
root = pathlib.Path(os.environ["FT_TEST_ROOT"])
if (root / "env-error").exists(): sys.exit(1)
path = root / "environment"
env = json.loads(path.read_text())
if pathlib.Path(sys.argv[0]).name == "fw_printenv":
    for key, value in env.items(): print(f"{key}={value}")
else:
    assert sys.argv[1] == "ask_recovery" and len(sys.argv) == 3
    env["ask_recovery"] = sys.argv[2]
    path.write_text(json.dumps(env))
    with (root / "env-writes").open("a") as out: out.write("write\\n")
''')
        tool.chmod(0o755)
    platform = {"bootcount": "2", "bootlimit": "3", "upgrade_available": "1", "slot": "b"}
    envfile = c.root / "environment"
    envfile.write_text(json.dumps(platform))
    for boot in range(1, 5):
        (c.root / "boot_id").write_text(f"00000000-0000-0000-0000-{boot:012d}\n")
        result = c.run("recovery-arm", check=False)
        assert result.returncode == (2 if boot == 4 else 0), result.stderr
        if boot < 4:
            writes = (c.root / "env-writes").read_text()
            c.run("recovery-arm")
            assert (c.root / "env-writes").read_text() == writes
            c.run("recovery-failed")
        record = json.loads(envfile.read_text())
        assert record["ask_recovery"].split(" ", 2)[0] == str(min(boot, 3))
        assert record["ask_recovery"].split(" ", 2)[2] == recorded
        assert {key: record[key] for key in platform} == platform
    def count():
        return json.loads(envfile.read_text())["ask_recovery"].split(" ", 2)

    def writes():
        return (c.root / "env-writes").read_text()

    # A clear in a boot that never armed -- this one was exhausted -- keeps
    # the record's earlier boot, so a start later in it still spends its
    # attempt; a second clear writes nothing.
    c.run("recovery-clear")
    assert count()[0] == "0"
    before = writes()
    c.run("recovery-clear")
    assert writes() == before
    c.run("recovery-arm")
    assert count()[0] == "1" and "armed" in count()[2]
    before = writes()
    c.run("recovery-arm")  # a restart in an armed boot spends nothing more
    assert writes() == before

    # A healthy shutdown refunds the attempt its boot spent, once; a start in
    # the same boot spends it again; a failure recorded after a refund takes
    # the attempt back; a boot that recorded a failure keeps it.
    (c.root / "boot_id").write_text("00000000-0000-0000-0000-000000000005\n")
    c.run("recovery-arm")
    assert count()[0] == "2"
    c.run("recovery-clean")
    assert count()[0] == "1" and "refunded" in count()[2]
    before = writes()
    c.run("recovery-clean")
    assert writes() == before
    # A start after the refund, in the same boot, spends it again; a second
    # refund then puts it back once more.
    c.run("recovery-arm")
    assert count()[0] == "2" and "armed" in count()[2]
    c.run("recovery-clean")
    assert count()[0] == "1" and "refunded" in count()[2]
    c.run("recovery-failed")
    assert count()[0] == "2" and count()[2] == recorded
    c.run("recovery-clean")
    assert count()[0] == "2"
    # A refund never reaches another boot's attempt.
    (c.root / "boot_id").write_text("00000000-0000-0000-0000-000000000006\n")
    c.run("recovery-clean")
    assert count()[0] == "2"

    # A failure reported in a boot the record does not name is refused and
    # writes nothing.
    before = writes()
    assert c.run("recovery-failed", check=False).returncode == 1
    assert writes() == before

    # Spent, then a day in software allows exactly one more attempt, keeping
    # the failure it follows. A retry in a boot that armed is still that
    # boot's attempt and moves nothing. A start in the retrying boot spends
    # the attempt at once rather than passing as armed, and neither a second
    # retry nor a refund attempt moves it again.
    c.run("recovery-arm")
    assert count()[0] == "3"
    before = writes()
    c.run("recovery-retry")
    assert writes() == before and count()[0] == "3"
    (c.root / "boot_id").write_text("00000000-0000-0000-0000-000000000007\n")
    assert c.run("recovery-arm", check=False).returncode == 2
    c.run("recovery-retry")
    assert count()[0] == "2" and count()[2].startswith("one more attempt after a day; last: ")
    before = writes()
    c.run("recovery-retry")
    c.run("recovery-clean")
    assert writes() == before
    c.run("recovery-arm")
    assert count()[0] == "3" and "armed" in count()[2]
    (c.root / "boot_id").write_text("00000000-0000-0000-0000-000000000008\n")
    assert c.run("recovery-arm", check=False).returncode == 2
    c.run("recovery-clear")
    # A clean in that boot after the clear has nothing to refund.
    before = writes()
    c.run("recovery-clean")
    assert writes() == before

    # A box that never armed: a clear writes a record that still parses,
    # under a boot no kernel reports, and the next arm spends.
    record = json.loads(envfile.read_text())
    del record["ask_recovery"]
    envfile.write_text(json.dumps(record))
    c.run("recovery-clear")
    assert json.loads(envfile.read_text())["ask_recovery"] == \
        "0 00000000-0000-0000-0000-000000000000 recovery budget cleared"
    c.run("recovery-arm")
    assert count()[0] == "1"

    record = json.loads(envfile.read_text())
    for bad in ("-1", "4", "junk", ""):
        record["ask_recovery"] = bad + " " + record["ask_recovery"].split(" ", 1)[1]
        envfile.write_text(json.dumps(record))
        assert c.run("recovery-arm", check=False).returncode == 1
    (c.root / "env-error").touch()
    assert c.run("recovery-arm", check=False).returncode == 1


def test_hung_install_cannot_commit_after_timeout(controller):
    c = controller
    (c.root / "hang-install").touch()
    started = time.monotonic()
    result = c.run("apply", check=False)
    elapsed = time.monotonic() - started
    assert (c.root / "fault-consumed").exists()
    assert result.returncode != 0, result.stdout
    assert "deadline" in result.stderr
    assert elapsed < 1.8, elapsed
    # A new owner can commit safely; the timed-out writer cannot wake later
    # and restore its older generation after this stop released the lease.
    c.run("stop")
    time.sleep(2)
    assert not (c.root / "table").exists()


@pytest.mark.parametrize("fault,commits", [("hang-install", 2), ("commit-hang", 1)])
def test_daemon_recovers_hung_transaction_from_observed_state(controller, fault, commits):
    c = controller
    (c.root / fault).touch()
    with c.daemon() as daemon:
        c.wait(lambda: (c.root / "fault-consumed").exists())
        c.wait(c.ready)
        time.sleep(0.5)
        assert daemon.poll() is None
        assert len(c.calls("-f")) == commits
        assert not c.calls("delete")  # a lost reply cannot force a healthy rebind
        assert "deadline" in (c.root / "daemon.log").read_text()


def test_manual_lost_reply_reports_uncertainty_and_keeps_pause(controller):
    c = controller
    (c.root / "commit-hang").touch()
    result = c.run("apply", check=False)
    assert result.returncode != 0 and "outcome requires inspection" in result.stderr
    assert c.ready() and c.status()["reconciliation_paused"]
    assert len(c.calls("-f")) == 1


def test_quiet_network_restores_missing_table(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        original = c.status()["policy_hash"]
        run_process([str(c.root / "nft"), "delete", "table", "inet", "ask_flowtable"],
                       env=c.env, check=True)
        c.wait(c.ready)
        assert c.status()["policy_hash"] == original
        assert len(c.calls("-f")) == 2


def test_quiet_network_repairs_invalidated_backend(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        original = c.status()["policy_hash"]
        c.backend(invalidated=1)
        c.wait(c.ready)
        assert c.status()["policy_hash"] == original
        assert len(c.calls("delete")) == 1
        assert len(c.calls("-f")) == 2


def test_healthy_checks_do_not_rebuild(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        time.sleep(0.6)
        assert len(c.calls("list")) >= 4
        assert len(c.calls("-f")) == 1
        assert not c.calls("delete")


def test_stop_survives_daemon_restart_until_resume(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        c.run("stop")
        time.sleep(0.4)
        assert not c.ready()
        assert c.status()["reconciliation_paused"]
    with c.daemon():
        time.sleep(0.4)
        assert not c.ready()
        assert len(c.calls("-f")) == 1
        c.run("resume")
        c.wait(c.ready)
        assert not c.status()["reconciliation_paused"]


def test_manual_temporary_policy_retains_authority(controller):
    c = controller
    custom = c.root / "temporary.conf"
    custom.write_text(POLICY + "exclude tcp 443\n")
    with c.daemon():
        c.wait(c.ready)
        original = c.status()["policy_hash"]
        c.run("apply", "--config", str(custom))
        manual = c.status()["policy_hash"]
        assert manual != original
        custom.unlink()
        time.sleep(0.5)
        assert c.status()["policy_hash"] == manual
        assert c.status()["reconciliation_paused"]
        c.run("resume")
        c.wait(lambda: c.status()["policy_hash"] == original)


def test_failed_manual_apply_does_not_restore_obsolete_policy(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        (c.root / "fail-install").touch()
        result = c.run("apply", check=False)
        assert result.returncode != 0 and "injected" in result.stderr
        time.sleep(0.5)
        assert not c.ready()
        assert c.status()["reconciliation_paused"]
        assert len(c.calls("-f")) == 2


def test_disabled_configuration_stays_disabled_and_can_be_enabled(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        (c.root / "policy").write_text("enabled no\n")
        c.wait(lambda: not c.ready())
        time.sleep(0.4)
        assert len(c.calls("-f")) == 1
        assert len(c.calls("delete")) == 1
        assert not c.status()["reconciliation_paused"]
        (c.root / "policy").write_text(POLICY)
        c.wait(c.ready)


def test_stop_and_disabled_policy_withdraw_multicast(controller):
    """Multicast follows no flowtable: an enabled policy switches the adapter's
    multicast acceleration on after its table, and a stop or a disabled policy
    switches it off first. A stop returns only once both learners' groups have
    left hardware, and a disabled policy rewrites the switch on every check,
    which is how an adapter reloaded with it on again is caught."""
    c = controller
    switch = c.root / "multicast"

    def multicast():
        """The parameter as last written; it starts at the module's Y."""
        return switch.read_text() if switch.exists() else None

    with c.daemon():
        c.wait(lambda: c.ready() and multicast() == "Y\n")
        c.backend(mcast_installed=2, mroute_installed=1)
        stop = subprocess.Popen([str(c.binary), "stop"], env=c.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            c.wait(lambda: multicast() == "N\n")
            c.backend(mcast_installed=0)
            time.sleep(0.3)
            assert stop.poll() is None  # a routed group is still in hardware
            c.backend(mroute_installed=0)
            out, err = stop.communicate(timeout=3)
            assert stop.returncode == 0, err
            drained = json.loads(out)["drained"]
            assert drained["mcast_installed"] == drained["mroute_installed"] == 0, drained
        finally:
            if stop.poll() is None:
                stop.kill()
                stop.wait()
        time.sleep(0.3)
        assert multicast() == "N\n" and not c.ready()
        c.run("resume")
        c.wait(lambda: c.ready() and multicast() == "Y\n")
        (c.root / "policy").write_text("enabled no\n")
        c.wait(lambda: not c.ready() and multicast() == "N\n")
        switch.write_text("Y\n")
        c.wait(lambda: multicast() == "N\n")


def test_malformed_configuration_preserves_policy_and_does_not_block_stop(controller):
    c = controller
    with c.daemon():
        c.wait(c.ready)
        before = c.status()["policy_hash"]
        (c.root / "policy").write_text("enabled maybe\n")
        time.sleep(0.4)
        assert c.status()["policy_hash"] == before
        assert len(c.calls("-f")) == 1
        c.run("stop")
        c.run("resume")
        time.sleep(0.3)
        assert not c.ready()
        (c.root / "policy").write_text(POLICY)
        c.wait(c.ready)


@pytest.mark.parametrize("bindings", [0, 2])
def test_foreign_table_is_never_modified(controller, bindings):
    c = controller
    foreign = 'table inet ask_flowtable { comment "foreign"; }\n'
    (c.root / "table").write_text(foreign)
    c.backend(bindings=bindings)
    with c.daemon():
        time.sleep(0.5)
        result = c.run("apply", check=False)
        assert result.returncode != 0 and "ownership marker" in result.stderr
        assert (c.root / "table").read_text() == foreign
        assert not c.calls("delete") and not c.calls("-f") and not c.calls("--check")


def test_foreign_backend_bindings_are_never_replaced(controller):
    c = controller
    c.backend(bindings=2)
    with c.daemon():
        time.sleep(0.5)
        assert not c.calls("delete") and not c.calls("-f") and not c.calls("--check")
        c.backend(bindings=0)
        c.wait(c.ready)


def test_foreign_table_bound_beside_ours_is_left_alone(controller):
    """The adapter binds a second flowtable beside this one: a consumer's own,
    or its offload probe mid-transaction. The backend then counts more
    bindings than this table has devices. Replacing this table would delete it
    and wait on a drain the other table holds up, so the daemon keeps it, says
    why once, and refuses an explicit apply until the other table is gone."""
    c = controller
    with c.daemon():
        c.wait(c.ready)
        installs = len(c.calls("-f"))
        c.backend(bindings=4)
        time.sleep(0.6)
        assert not c.calls("delete") and len(c.calls("-f")) == installs
        assert c.log().count("bound beside") == 1, c.log()
        result = c.run("apply", check=False)
        assert result.returncode != 0 and "bound beside" in result.stderr, result.stderr
        assert not c.calls("delete") and len(c.calls("-f")) == installs
        c.backend(bindings=2)
        time.sleep(0.4)
        assert c.ready() and not c.calls("delete") and len(c.calls("-f")) == installs


@pytest.mark.parametrize("field,value", [("fatal", 1), ("observe", 1)])
def test_inactive_or_fatal_backend_is_not_rearmed(controller, field, value):
    c = controller
    c.backend(**{field: value})
    with c.daemon():
        time.sleep(0.5)
        assert not c.calls("delete") and not c.calls("-f") and not c.calls("--check")
        if field != "fatal":
            c.backend(**{field: 0})
            c.wait(c.ready)


def test_restarting_datapath_is_waited_for_and_backed_off(controller):
    """CDX restarts the datapath after a deletion it could not prove. That is
    usually over in moments; while it is not, the classifier is bypassed and
    the ports forward in software, for as long as what the restart waits for
    takes -- minutes, hours. The controller leaves its table alone meanwhile,
    says so once an episode, asks again soon and then ever less often, so a
    long episode costs a check every FT_RETRY_MAX_MS rather than one at the
    shortest interval, and is ready once the latch clears, however long it
    held. Nothing about an episode is a reboot's."""
    c = controller
    with c.daemon():
        c.wait(c.ready)
        installs = len(c.calls("-f"))
        c.backend(fatal=1, bypassed=1)
        c.wait(lambda: not c.ready())
        checks = len(c.calls("list"))
        time.sleep(2)
        # 50, 100, 200 and then 400 ms apart: about seven checks in this
        # window, where the shortest interval would have made forty.
        made = len(c.calls("list")) - checks
        assert 3 <= made <= 20, made
        assert not c.calls("delete") and len(c.calls("-f")) == installs
        assert c.log().count("datapath restarting after an unproven deletion") == 1
        status = c.status()["backend"]
        assert status["fatal"] == 1 and status["bypassed"] == 1, status
        assert "fatal_terminal" not in status, status
        c.backend(fatal=0, bypassed=0, restarts=1, resume_failures=1)
        c.wait(c.ready)
        # A port that would not start again is reported, and holds nothing up:
        # the tables are settled, and the netdev is the operator's to restart.
        status = c.status()["backend"]
        assert status["restarts"] == 1 and status["resume_failures"] == 1
        assert status["bypassed"] == 0
        assert not c.calls("delete") and len(c.calls("-f")) == installs
        # The next episode starts from the shortest interval again, and is
        # said again -- once the daemon has seen this one end, which its
        # longest interval bounds.
        time.sleep(0.6)
        c.backend(fatal=1, bypassed=1)
        c.wait(lambda: c.log().count("datapath restarting after an unproven deletion") == 2)
        c.backend(fatal=0, bypassed=0, restarts=2)
        c.wait(c.ready)
        assert "fresh boot" not in c.log()
        assert not c.calls("delete") and len(c.calls("-f")) == installs


def test_drain_waits_out_a_restart(controller):
    """A stop while CDX restarts the datapath waits for the restart like any
    other drain rather than failing, and one that outlasts the drain's
    deadline says the datapath is restarting -- never that it needs a boot."""
    c = controller
    c.run("apply")
    c.backend(fatal=1, bypassed=1)

    def restarted():
        time.sleep(0.3)
        c.backend(fatal=0, bypassed=0, restarts=1)

    worker = threading.Thread(target=restarted)
    started = time.monotonic()
    worker.start()
    c.run("stop")
    worker.join()
    assert time.monotonic() - started >= 0.3
    c.run("apply")
    c.backend(fatal=1, bypassed=1)
    result = c.run("stop", check=False)
    assert result.returncode != 0 and "fresh boot" not in result.stderr, result
    assert "datapath restarting after an unproven deletion" in result.stderr, result


def test_absent_adapter_is_retried_until_it_returns(controller):
    """CDX without the adapter (e.g. across an ask_flowtable reload) keeps
    the controller running: it installs nothing, then recovers by itself."""
    c = controller
    backend = c.root / "backend"
    header = backend.read_text()
    backend.unlink()
    with c.daemon():
        time.sleep(0.5)
        assert not c.calls("-f") and not c.calls("--check")
        backend.write_text(header)
        c.wait(c.ready)


def test_inspection_error_does_not_authorize_install(controller):
    c = controller
    (c.root / "inspect-error").touch()
    with c.daemon():
        time.sleep(0.5)
        assert not c.calls("-f") and not c.calls("--check")
        (c.root / "inspect-error").unlink()
        c.wait(c.ready)


def test_pause_write_failure_prevents_stop_mutation(controller):
    c = controller
    c.run("apply")
    (c.root / "paused").unlink()
    (c.root / "paused").mkdir()
    result = c.run("stop", check=False)
    assert result.returncode != 0 and "cannot set reconciliation pause" in result.stderr
    (c.root / "paused").rmdir()
    assert c.ready()
    assert not c.calls("delete")


@pytest.mark.parametrize("name", ["lock", "paused", "daemon.lock", "control.lock", "service.lock"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "directory", "shared"])
def test_runtime_files_refuse_untrusted_objects(controller, name, kind):
    c = controller
    path = c.root / name
    victim = c.root / "victim"
    victim.write_text("untouched")
    victim.chmod(0o600)
    if kind == "symlink":
        path.symlink_to(victim)
    elif kind == "hardlink":
        os.link(victim, path)
    elif kind == "fifo":
        os.mkfifo(path, 0o600)
    elif kind == "directory":
        path.mkdir()
    else:
        path.touch(mode=0o666)
        path.chmod(0o666)
    verbs = {"lock": ("status",), "paused": ("status", "stop", "resume"),
             "daemon.lock": ("daemon",), "control.lock": ("service-start",),
             "service.lock": ("supervise",)}
    for verb in verbs[name]:
        result = c.run(verb, check=False)
        assert result.returncode != 0, (verb, result)
    assert victim.read_text() == "untouched"
    assert not c.calls()


def test_runtime_directory_permissions_are_not_repaired(controller):
    c = controller
    c.root.chmod(0o777)
    try:
        result = c.run("status", check=False)
        assert result.returncode != 0 and "unsafe runtime directory" in result.stderr
        assert c.root.stat().st_mode & 0o777 == 0o777
        assert not c.calls()
    finally:
        c.root.chmod(0o700)


def test_stop_waiting_for_install_cannot_be_undone_by_daemon(controller):
    c = controller
    (c.root / "block-install").touch()
    with c.daemon():
        c.wait(lambda: (c.root / "install-blocked").exists())
        stop = subprocess.Popen([str(c.binary), "stop"], env=c.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(0.1)
            assert stop.poll() is None
            (c.root / "block-install").unlink()
            _, err = stop.communicate(timeout=3)
            assert stop.returncode == 0, err
            time.sleep(0.4)
            assert not c.ready() and c.status()["reconciliation_paused"]
            assert len(c.calls("-f")) == 1
        finally:
            (c.root / "block-install").unlink(missing_ok=True)
            if stop.poll() is None:
                stop.kill()
                stop.wait()


def test_event_storm_cannot_starve_recovery_or_defeat_backoff(controller):
    c = controller
    (c.root / "inspect-error").touch()
    done = threading.Event()
    events = os.open(c.root / "events", os.O_RDWR | os.O_NONBLOCK)

    def storm():
        while not done.wait(0.001):
            try:
                os.write(events, b"event")
            except BlockingIOError:
                pass

    thread = threading.Thread(target=storm)
    thread.start()
    try:
        with c.daemon():
            time.sleep(0.8)
            attempts = [r["time"] for r in c.calls("list") if r["args"][1] == "table"]
            assert 2 <= len(attempts) <= 5, attempts
            assert all(b - a >= 0.04 for a, b in zip(attempts, attempts[1:])), attempts
            (c.root / "inspect-error").unlink()
            c.wait(c.ready)
    finally:
        done.set()
        thread.join(timeout=2)
        os.close(events)


def test_missing_explicit_config_does_not_fall_back_to_default(controller):
    c = controller
    result = c.run("apply", "--config", str(c.root / "missing"), check=False)
    assert result.returncode != 0 and "cannot open" in result.stderr
    assert not c.calls()


def test_resume_rejects_candidate_configuration(controller):
    c = controller
    c.run("stop")
    result = c.run("resume", "--config", str(c.root / "policy"), check=False)
    assert result.returncode == 2
    assert c.status()["reconciliation_paused"]


def test_auto_ports_are_followed_in_place(controller):
    """Under `devices auto` a port joining or leaving is added to or deleted
    from the live flowtable. The table is not deleted, nothing drains, the
    ports that stay are not rebound, and the policy hash, which `check`
    computes without resolving any port, does not move. A swap is one
    transaction."""
    c = controller
    (c.root / "policy").write_text(AUTO)
    with c.daemon():
        c.wait(lambda: following(c, ["eth3", "eth4"]))
        configured = json.loads(c.run("check").stdout)["policy_hash"]
        assert c.status()["policy_hash"] == configured
        # Hardware flows on the ports that stay: a drain would have to empty them.
        c.backend(entries=6, handle_refs=6, neighbour_refs=6)
        for ports, update in ((["eth3", "eth4", "eth5"], [("add", ["eth5"])]),
                              (["eth3", "eth4"], [("delete", ["eth5"])]),
                              (["eth3", "eth5"], [("add", ["eth5"]), ("delete", ["eth4"])])):
            before = len(c.calls("-f"))
            c.ports(*ports)
            c.wait(lambda: following(c, ports))
            calls = c.calls("-f")[before:]
            assert [statements(call) for call in calls] == [update], calls
            status = c.status()
            assert status["policy_hash"] == configured, status
            assert status["backend"]["entries"] == 6, status
        # Only the first install checked, installed a table and drained.
        assert not c.calls("delete") and len(c.calls("--check")) == 1
        assert len(c.calls("-f")) == 4


def test_explicit_device_list_change_replaces_the_table(controller):
    """An explicit device list is configuration: changing it is a new policy,
    installed by the full delete, drain, check and install transaction."""
    c = controller
    with c.daemon():
        c.wait(c.ready)
        original = c.status()["policy_hash"]
        c.backend(entries=6, handle_refs=6, neighbour_refs=6)
        (c.root / "policy").write_text("enabled yes\ndevices eth3 eth4 eth5\nscope any\n")
        c.wait(lambda: following(c, ["eth3", "eth4", "eth5"]))
        status = c.status()
        assert status["policy_hash"] != original
        assert status["backend"]["entries"] == 0, status
        assert len(c.calls("delete")) == 1 and len(c.calls("--check")) == 2
        assert all(call["script"].startswith("table inet ask_flowtable") for call in c.calls("-f"))


def test_auto_below_two_ports_keeps_the_installed_table(controller):
    """With no table, fewer than two up ports install nothing and retry. Once
    a table stands, dropping below two keeps it as it is, with one notice and
    no retries; a different second port is then followed from that table. An
    unhealthy table is still never replaced by one that cannot forward."""
    c = controller
    (c.root / "policy").write_text(AUTO)
    c.ports("eth3")
    with c.daemon():
        c.wait(lambda: "deferred: fewer than two offload-capable ports are up" in c.log())
        assert not c.calls("-f") and not c.ready()
        c.ports("eth3", "eth4")
        c.wait(lambda: following(c, ["eth3", "eth4"]))
        c.backend(entries=6, handle_refs=6, neighbour_refs=6)
        deferred = c.log().count("deferred")
        c.ports("eth3")
        c.wait(lambda: "keeping the installed devices" in c.log())
        time.sleep(0.5)  # several more checks
        assert following(c, ["eth3", "eth4"]) and c.status()["backend"]["entries"] == 6
        assert c.log().count("keeping the installed devices") == 1, c.log()
        assert c.log().count("deferred") == deferred, c.log()
        assert len(c.calls("-f")) == 1 and not c.calls("delete")
        c.ports("eth3", "eth5")
        c.wait(lambda: following(c, ["eth3", "eth5"]))
        assert statements(c.calls("-f")[-1]) == [("add", ["eth5"]), ("delete", ["eth4"])]
        assert not c.calls("delete") and c.status()["backend"]["entries"] == 6
        c.ports("eth3")
        c.backend(invalidated=1)
        c.wait(lambda: c.log().count("deferred: fewer than two") > 1)
        assert not c.calls("delete") and sorted(c.status()["devices"]) == ["eth3", "eth5"]
        c.ports("eth3", "eth5")
        c.wait(lambda: following(c, ["eth3", "eth5"]))
        assert len(c.calls("delete")) == 1


def test_explicit_device_listed_under_its_primary_name_is_kept(controller):
    """nft accepts a device's alternative name and lists its primary one. An
    explicit list is identified by its hash, not by comparing names with the
    listing, which would replace such a table on every check."""
    c = controller
    with c.daemon():
        c.wait(c.ready)
        relist(c, "eth4", "wan0")
        time.sleep(0.5)  # several checks
        assert sorted(c.status()["devices"]) == ["eth3", "wan0"] and c.ready()
        assert len(c.calls("-f")) == 1 and not c.calls("delete")


def test_auto_listing_it_cannot_read_is_judged_by_bindings(controller):
    """A listing whose devices do not read back degrades to the binding count
    with one warning, never to a replacement on every check. A change in
    count is then all it can see, and the full transaction handles it."""
    c = controller
    (c.root / "policy").write_text(AUTO)
    with c.daemon():
        c.wait(lambda: following(c, ["eth3", "eth4"]))
        relist(c, "eth4", "e;h4")
        c.wait(lambda: "cannot read the installed flowtable's devices" in c.log())
        time.sleep(0.5)  # several checks
        assert c.status()["devices"] is None and c.ready()
        assert c.log().count("cannot read the installed flowtable's devices") == 1, c.log()
        assert len(c.calls("-f")) == 1 and not c.calls("delete")
        c.ports("eth3", "eth4", "eth5")
        c.wait(lambda: following(c, ["eth3", "eth4", "eth5"]))
        assert len(c.calls("delete")) == 1


@pytest.mark.parametrize("fault", ["fail-update", "short-bind"])
def test_failed_device_update_falls_back_to_replacement(controller, fault):
    """A device update that fails, or commits without the bindings it should
    have acquired, falls back to the full transaction in the same check. The
    replacement converges where retrying the update alone could not."""
    c = controller
    (c.root / "policy").write_text(AUTO)
    with c.daemon():
        c.wait(lambda: following(c, ["eth3", "eth4"]))
        original = c.status()["policy_hash"]
        (c.root / fault).touch()
        c.ports("eth3", "eth4", "eth5")
        c.wait(lambda: following(c, ["eth3", "eth4", "eth5"]))
        assert (c.root / "fault-consumed").exists()
        assert c.status()["policy_hash"] == original
        installs = c.calls("-f")
        assert [statements(call) for call in installs] == [[], [("add", ["eth5"])], []], installs
        assert installs[2]["script"].startswith("table inet ask_flowtable")
        assert len(c.calls("delete")) == 1
        assert "device update failed" in c.log()


COUNT = "add flowtable inet ask_flowtable fast { hook ingress priority 0; counter; flags offload; }\n"


def uncount(c):
    """Make the live table one an older controller rendered: no `counter`."""
    table = c.root / "table"
    text = table.read_text()
    assert " counter; flags offload;" in text, text
    table.write_text(text.replace(" counter; flags offload;", " flags offload;"))


def counted(c):
    """Whether the live table counts; a replacement has none for a moment."""
    try:
        return " counter; flags offload;" in (c.root / "table").read_text()
    except FileNotFoundError:
        return False


@pytest.mark.parametrize("policy", [POLICY, AUTO])
def test_uncounted_table_is_counted_in_place(controller, policy):
    """A table rendered without `counter` keeps no conntrack accounting for an
    offloaded flow, and its policy hash is the same, so nothing else would ever
    replace it. The check that finds it adds the flag in place: one update that
    names no device, so nothing is deleted or drained and every binding and
    flow stays; once counted, nothing more is sent."""
    c = controller
    (c.root / "policy").write_text(policy)
    with c.daemon():
        c.wait(lambda: following(c, ["eth3", "eth4"]))
        assert counted(c)
        original = c.status()["policy_hash"]
        c.backend(entries=6, handle_refs=6, neighbour_refs=6)
        before = len(c.calls("-f"))
        uncount(c)
        c.wait(lambda: counted(c))
        assert [call["script"] for call in c.calls("-f")[before:]] == [COUNT]
        time.sleep(0.5)  # several more checks
        assert len(c.calls("-f")) == before + 1 and not c.calls("delete")
        status = c.status()
        assert status["policy_hash"] == original and status["backend"]["entries"] == 6, status
        assert following(c, ["eth3", "eth4"]) and c.log().count("counting in place") == 1, c.log()


def test_failed_counter_update_falls_back_to_replacement(controller):
    """A counter update that fails falls back to the full transaction in the
    same check, which renders the flag with the rest of the table."""
    c = controller
    with c.daemon():
        c.wait(c.ready)
        before = len(c.calls("-f"))
        (c.root / "fail-update").touch()
        uncount(c)
        c.wait(lambda: counted(c) and c.ready())
        assert (c.root / "fault-consumed").exists()
        installs = c.calls("-f")[before:]
        assert installs[0]["script"] == COUNT, installs
        assert installs[-1]["script"].startswith("table inet ask_flowtable")
        assert len(c.calls("delete")) == 1 and "counter update failed" in c.log()


def test_uncounted_table_is_counted_beside_another(controller):
    """A flowtable bound beside this one keeps it from being replaced, not
    from being counted: the update names no device and binds nothing."""
    c = controller
    with c.daemon():
        c.wait(c.ready)
        c.backend(bindings=4)
        c.wait(lambda: "bound beside" in c.log())
        before = len(c.calls("-f"))
        uncount(c)
        c.wait(lambda: counted(c))
        assert [call["script"] for call in c.calls("-f")[before:]] == [COUNT]
        assert not c.calls("delete") and c.status()["backend"]["bindings"] == 4


def test_held_uncounted_table_is_counted_in_place(controller):
    """With fewer than two ports up the table is kept as it stands, and still
    counted in place. An update that fails there has no replacement to fall
    back on: it is said once and tried again at the next check, the table
    kept meanwhile."""
    c = controller
    (c.root / "policy").write_text(AUTO)
    with c.daemon():
        c.wait(lambda: following(c, ["eth3", "eth4"]))
        c.ports("eth3")
        c.wait(lambda: "keeping the installed devices" in c.log())
        before = len(c.calls("-f"))
        (c.root / "fail-update").touch()
        uncount(c)
        c.wait(lambda: counted(c))
        assert (c.root / "fault-consumed").exists()
        assert [call["script"] for call in c.calls("-f")[before:]] == [COUNT, COUNT]
        assert not c.calls("delete")
        log = c.log()
        assert log.count("counter update failed") == 1, log
        assert log.count("keeping the installed devices") == 1, log
