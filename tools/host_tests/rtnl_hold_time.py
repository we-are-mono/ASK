"""RTNL's hold time (kernel patch 095), compiled from the line's patched
net/core/rtnetlink.c: what the health probe's RTNL check reads to tell one
holder that keeps RTNL from a queue of short holds (A496)."""

from ask_orch.process import run_process

from _host_flowtable import function
from _kernel_source import kernel_source
import os
from pathlib import Path
import re

# Every call on RTNL's own mutex in rtnetlink.c, by the function it is in.
# Those that take it are the ways in, each stamped and each exercised by
# rtnl_hold_time.c; one ignored here only reads or releases it. A call this
# does not know -- a way in a later kernel adds -- fails the test until it is
# stamped and listed: unstamped, its holder would read as a free RTNL however
# long it kept it, and a wedge would never fail the probe.
TAKES = {
    "rtnl_lock": "mutex_lock",
    "rtnl_lock_interruptible": "mutex_lock_interruptible",
    "rtnl_lock_killable": "mutex_lock_killable",
    "rtnl_trylock": "mutex_trylock",
    "refcount_dec_and_rtnl_lock": "refcount_dec_and_mutex_lock",
}
OTHERS = {
    ("__rtnl_unlock", "mutex_unlock"),
    ("rtnl_is_locked", "mutex_is_locked"),
    ("lockdep_rtnl_is_held", "lockdep_is_held"),
}
# The interruptible way in is 6.18's alone.
OPTIONAL = {"rtnl_lock_interruptible"}


def rtnl_mutex_calls(source):
    """(function, call) for each call naming &rtnl_mutex, in source order."""
    definitions = [(m.start(), m.group(1)) for m in
                   re.finditer(r"^\w[^\n;]*?\b(\w+)\([^;{]*\)\s*\{", source, re.M)]
    calls = []
    for match in re.finditer(r"\b(\w+)\(\s*(?:\w+\s*,\s*)?&rtnl_mutex\b", source):
        inside = [name for start, name in definitions if start < match.start()]
        calls.append((inside[-1] if inside else None, match.group(1)))
    return calls


def check_and_run(tmp_path, source):
    calls = rtnl_mutex_calls(source)
    # Each mention of the mutex is one of those calls: guard(mutex)(&rtnl_mutex)
    # or anything else that takes it in another shape is not let past.
    assert len(re.findall(r"&rtnl_mutex\b", source)) == len(calls), calls
    takes = [(name, call) for name, call in calls if (name, call) not in OTHERS]
    assert sorted(set(OTHERS) - set(calls)) == [], calls
    assert all(TAKES.get(name) == call for name, call in takes), \
        f"a way into RTNL this test does not know; stamp it and list it: {takes}"
    assert len(takes) == len({name for name, _ in takes}), takes
    assert {name for name, _ in takes} | OPTIONAL >= set(TAKES), takes
    stamp = re.search(r"^static unsigned long rtnl_held_since;$", source, re.M)
    assert stamp, "no rtnl_held_since in rtnetlink.c"
    # Every way in is in this file only while the mutex stays private to it.
    assert re.search(r"^static DEFINE_MUTEX\(rtnl_mutex\);$", source, re.M), \
        "rtnl_mutex is no longer static: a way into RTNL elsewhere would go unseen"
    names = ["rtnl_taken", "rtnl_held_ms", *(name for name, _ in takes), "__rtnl_unlock"]
    (tmp_path / "rtnl_hold_production.inc").write_text(
        stamp.group(0) + "\n" + "".join(function(source, name) for name in names))
    interruptible = ["-DRTNL_INTERRUPTIBLE"] if "rtnl_lock_interruptible" in names else []
    binary = tmp_path / "rtnl_hold_time"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        *interruptible, str(Path(__file__).with_name("rtnl_hold_time.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_rtnl_hold_time(tmp_path):
    """Every way into RTNL stamps when its holder took it and a failed attempt
    leaves the stamp alone; the one way out clears it before the mutex is let
    go; the age reads in milliseconds, 0 while RTNL is free, never wrapped."""
    check_and_run(tmp_path, (kernel_source() / "net/core/rtnetlink.c").read_text())
