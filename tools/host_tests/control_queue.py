"""cdx's control plane runs on a workqueue of its own, at high priority.

Under a saturating download every CPU is in softirq, NAPI's mostly at the exit
of the portals' interrupts, on top of whatever task they interrupted, and
process context gets what that leaves. A work item at nice 0 on the kernel's
shared queues shares that with ksoftirqd and every other task on its CPU:
with four WireGuard tunnels saturating the PERF image, control items started
up to 3.4 s late there, the counter pass that retires a tunnel direction for
a new rule 2.7 s (A504), a steer's install 428 ms (A456); on cdx_ctl_wq,
1.5 s for most, 2.2 s for the outer worker and 3 ms for the install. So
every work item that puts the hardware in line with what Linux decided --
all of the adapter's, and cdx's WireGuard steers, its restart after an
unproven deletion and its policer rewrites -- goes on cdx_ctl_wq: unbound
and WQ_HIGHPRI (nice -20), without a rescuer, whose queue-wide flush would
close a cycle with RTNL. What only frees, samples or refills stays on the
shared queues, file by file, each named below with its reason. And an item
that loses a trylock comes back after a while: at nice -20, queued again at
once, it spins on the holder's CPU.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CDX = ROOT / "cdx"
CONTROL = sorted(CDX.glob("ask_flowtable*.c")) + [
    CDX / "cdx_wg.c", CDX / "cdx_flowtable_backend.c", CDX / "cdx_qos.c"]
# The rest of cdx's work, which nothing waits on to stop the hardware acting
# against Linux's state. A new file that queues work is placed in one or the
# other.
MAINTENANCE = {
    "cdx_detour.c": "frees a retired detour's record once its grace is over",
    "cdx_ifstats.c": "samples counters every 30 s against a wrap of 289 s or more",
    "cdx_htb.c": "regrows and releases class queues at its own pace",
    "dpa_ipsec.c": "refills SEC's output pool, the data path's buffers, not the hardware's state",
    "cdx_portal_faults.c": "probes a portal on that portal's own CPU, highpri per CPU",
}
SHARED = re.compile(r"\bsystem_\w*wq\b")
SCHEDULE = re.compile(r"\bschedule_(?:delayed_)?work(?:_on)?\s*\(")
QUEUE = re.compile(r"\b(?:queue_work|queue_work_on|queue_delayed_work|queue_delayed_work_on|"
                   r"mod_delayed_work|mod_delayed_work_on|queue_rcu_work)\s*\(")
WORK = re.compile(r"\bDECLARE_(?:DELAYED_)?WORK\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)")
TRY = re.compile(r"\b(?:rtnl_trylock|cdx_ft_admission_begin|cdx_ft_trybegin|mutex_trylock)\s*\(")
NOISE = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"", re.S)


def code(path):
    """The source without its comments and string literals."""
    return NOISE.sub(lambda m: '""' if m.group(0).startswith('"') else " ", path.read_text())


def first_argument(text, start):
    """The first top-level argument of the call whose '(' is just before start."""
    depth, arg = 1, ""
    for char in text[start:]:
        depth += (char == "(") - (char == ")")
        if depth == 0 or (depth == 1 and char == ","):
            return arg.strip()
        arg += char
    raise AssertionError(f"unbalanced call at {start}")


def body(text, name):
    """The body of work function `name`, defined in text."""
    match = re.search(r"^(?:static )?void " + name + r"\(struct work_struct \*\w*\)\s*\{",
                      text, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[match.end():end]


def queues(text):
    """Where text queues work, by its own count: every call that names a
    queue or implies the shared one."""
    return len(QUEUE.findall(text)) + len(SCHEDULE.findall(text))


def test_control_work_goes_on_the_control_queue():
    named = set()
    for path in CONTROL:
        text = code(path)
        assert not SHARED.findall(text), f"{path.name} names a shared workqueue"
        assert not SCHEDULE.findall(text), f"{path.name} queues on system_wq"
        for call in QUEUE.finditer(text):
            assert first_argument(text, call.end()) == "cdx_ctl_wq", (
                path.name, text[call.start():call.end() + 60])
            named.add(path.name)
    # Not passing by finding no queueing at all.
    assert {"cdx_wg.c", "ask_flowtable_core.c", "ask_flowtable_outer.c",
            "cdx_flowtable_backend.c"} <= named, named


def test_the_rest_of_cdx_is_maintenance():
    control = {p.name for p in CONTROL}
    queueing = {p.name for p in CDX.glob("*.c") if p.name not in control and queues(code(p))}
    assert queueing == set(MAINTENANCE), (
        "place each file that queues work in CONTROL or MAINTENANCE", queueing)


def test_a_lost_trylock_comes_back_later():
    """A control item that tries for RTNL or the transaction and does not get
    it requeues itself with a delay, never as plain work: queued again at once
    at nice -20 it would run again on the CPU of the very holder it waits for,
    leaving that holder what softirq leaves of it."""
    sources = {path.name: code(path) for path in CONTROL}
    # The file that defines each work function, which need not declare it.
    defined = {m: name for name, text in sources.items()
               for m in re.findall(r"^(?:static )?void (\w+)\(struct work_struct \*\w*\)\s*\{",
                                   text, re.M)}
    trying = []
    for work, fn in (w for text in sources.values() for w in WORK.findall(text)):
        assert fn in defined, fn
        fn_body = body(sources[defined[fn]], fn)
        if not TRY.search(fn_body):
            continue
        trying.append(fn)
        assert not re.search(r"\bqueue_work\s*\(\s*cdx_ctl_wq\s*,\s*&\s*" + work + r"\s*\)",
                             fn_body), (defined[fn], fn, "requeued at once")
        assert not re.search(r"\b(?:queue|mod)_delayed_work\s*\(\s*cdx_ctl_wq\s*,\s*&\s*" + work +
                             r"\s*,\s*0\s*\)", fn_body), (defined[fn], fn, "requeued at once")
    # The workers known to try, so the check cannot pass by finding none.
    assert {"ft_wg_work_fn", "ft_wifi_work_fn", "ft_l2_workfn", "ft_xlat_workfn"} <= \
        set(trying), trying


def test_the_queue():
    backend = code(CDX / "cdx_flowtable_backend.c")
    alloc = re.search(r"cdx_ctl_wq\s*=\s*alloc_workqueue\(\s*\"\"\s*,([^;]*)\)\s*;", backend)
    assert alloc, "cdx_ctl_wq allocated in cdx_flowtable_backend.c"
    flags, max_active = alloc.group(1).rsplit(",", 1)
    # No WQ_MEM_RECLAIM: with a rescuer, flush_work() takes the queue's own
    # lockdep map, and the egress drain flushes the retirement under RTNL that
    # the tc sample and the learners take on this queue; and
    # check_flush_dependency() would warn at the invalidation's flush of
    # Netfilter's own queues.
    assert {f.strip() for f in flags.split("|")} == {"WQ_UNBOUND", "WQ_HIGHPRI", "WQ_SYSFS"}, flags
    assert max_active.strip() == "0", max_active
    assert re.search(r"alloc_workqueue\(\s*\"cdx_ctl\"",
                     (CDX / "cdx_flowtable_backend.c").read_text()), "named cdx_ctl"
    assert re.search(r"EXPORT_SYMBOL_NS_GPL\(cdx_ctl_wq,", backend), "exported for the adapter"
    init = code(CDX / "cdx_main.c")
    module_init = init[init.index("cdx_module_init(void)"):]
    module_init = module_init[:module_init.index("\n}\n")]
    # Before anything that can queue on it, and torn down after all of it:
    # the deinit chain runs backwards, so its teardown is registered first.
    assert module_init.index("cdx_ctl_init()") < \
        module_init.index("cdx_flowtable_guard_init()"), module_init
    assert module_init.index("register_cdx_deinit_func(") == \
        module_init.index("register_cdx_deinit_func(cdx_ctl_exit)"), "cdx_ctl_exit registered first"
