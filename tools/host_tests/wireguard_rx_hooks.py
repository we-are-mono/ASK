"""What the router's prerouting and input hooks make of a steered WireGuard
download, compiled from cdx.

A peer's datagrams arrive on the port and, in software, cross prerouting and
input on their way to WireGuard's socket, so a rule there -- a drop for the
peer's address and port, a limit, a mark -- applies to each of them. cdx's
steer took them from the port straight to WireGuard past both, asking only
whether a live peer sends from the tuple (A498). A steer now goes in only on
the flowtable adapter's answer that those hooks let the peer's packets through
untouched, judged as the seal's outer header is (wireguard_outer_hooks.py).
A new tuple has none standing, and the worker has the adapter judge it there
and then, installing in the same pass: waiting for the adapter's worker and
the tick its answer kicks put some two seconds of a saturating download on the
miss path. With an answer that holds it, or none to be had, the tuple waits
HELD, and the tick installs it once an answer clears it -- its own judgement,
or at once on the adapter's worker's, which kicks it. Two judges answer, so a
walk a commit overtook must not displace the other's answer under what
replaced it: it is dropped, and installs nothing. The tick takes out an
installed steer an answer comes to hold, keeping
its tuple; and the steer queue asks the answer of every frame, under the
ruleset in force, sending one nothing clears to the port's own receive. A
saturating download starves the adapter's worker and the tick for seconds at
a time, so a frame judges its own header when the answer it found stands no
more or is half its age: one frame walks, the rest go by the answer standing,
and an answer in use never runs out. A
steer's own asks are no use of the header: the outer conntrack entry is pushed
out for frames that went past the hooks, not for the steer's bookkeeping.
"""

import os
from pathlib import Path
import re

from ask_orch import kernel_line
from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "cdx/cdx_wg.c"
HEADER = ROOT / "cdx/cdx_wg.h"
OUTER_FUNCTIONS = ("cdx_wg_outer_same", "cdx_wg_outer_answer", "cdx_wg_outer_holds",
                   "cdx_wg_outer_keep", "cdx_wg_outer_find",
                   "cdx_wg_outer_ask", "cdx_wg_outer_judge_on",
                   "cdx_wg_outer_release", "cdx_wg_outer_xfrm_plain", "cdx_wg_outer_xfrm_oif",
                   "cdx_wg_vrf", "cdx_wg_foreign", "cdx_wg_rx_handled",
                   "cdx_wg_outer_plain",
                   "cdx_wg_outer_store", "cdx_wg_outer_rejudge",
                   "cdx_wg_outer_may", "cdx_wg_dev_open_rcu", "cdx_wg_outer_get",
                   "cdx_wg_outer_set", "cdx_wg_outer_free",
                   "cdx_wg_outers_drop", "cdx_wg_outer_forget")
STEER_FUNCTIONS = ("cdx_wg_live", "cdx_wg_find_open", "cdx_wg_find_gone", "cdx_wg_steer_same",
                   "cdx_wg_steer_outer",
                   "cdx_wg_steer_note", "cdx_wg_may_receive", "cdx_wg_steer_unlinked",
                   "cdx_wg_rxq_tear",
                   "cdx_wg_steer_unlink", "cdx_wg_steer_take", "cdx_wg_steer_clear",
                   "cdx_wg_steer_hold", "cdx_wg_punt_meter", "cdx_wg_rxq_meter",
                   "cdx_wg_rx_tripped", "cdx_wg_steer_install",
                   "cdx_wg_steer_backoff", "cdx_wg_steer_owned", "cdx_wg_steer_hooks",
                   "cdx_wg_steer_failed", "cdx_wg_steer_say_held", "cdx_wg_rx_authenticated",
                   "cdx_wg_rx_rate_now", "cdx_wg_steer_quarantine",
                   "cdx_wg_steer_late", "cdx_wg_steer_kick",
                   "cdx_wg_steer_tick_fn", "cdx_wg_steer_work_fn", "cdx_wg_steers_take")


def function(source, name):
    match = re.search(r"^(?:static )?\w[^\n]*\b" + name + r"\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def _code(source):
    return re.sub(r"/\*.*?\*/", "", source, flags=re.S)


def _tx():
    """struct wg_fastpath_tx as the line's patch 180 declares it."""
    patch = (kernel_line.patches() / "180-wireguard-fastpath.patch").read_text()
    match = re.search(r"^\+struct wg_fastpath_tx \{\n(?:\+.*\n)*?\+\};\n", patch, re.M)
    assert match, "struct wg_fastpath_tx in patch 180"
    return "".join(line[1:] + "\n" for line in match.group().splitlines())


def test_steers_stand_only_past_hooks_that_let_the_peer_through(tmp_path):
    source = SOURCE.read_text()
    header = HEADER.read_text()
    declared = re.search(r"^#define CDX_WG_OUTERS\b.*?^static inline bool cdx_wg_ruleset_eq\(.*?^\}\n",
                         header, re.M | re.S)
    assert declared, "the outer headers' declarations in cdx_wg.h"
    slots = re.search(r"^enum \{\n\tCDX_WG_OUTER_EMPTY,.*?^static DEFINE_SPINLOCK\(cdx_wg_outer_lock\);\n",
                      source, re.M | re.S)
    assert slots, "the outer header slots in cdx_wg.c"
    answers = re.search(r"^enum \{\n\tCDX_WG_OUTER_OTHER = -1,.*?^#define CDX_WG_OUTER_ASK_GAP\b.*?\n",
                        source, re.M | re.S)
    assert answers, "a slot's answers and the adapter's pass in cdx_wg.c"
    steers = re.search(r"^enum \{\n\tCDX_WG_STEER_EMPTY,.*?^\} cdx_wg_steers\[CDX_WG_STEERS\];\n",
                       source, re.M | re.S)
    assert steers, "the steer slots"
    defines = "".join(re.findall(
        r"^#define CDX_WG_STEER_(?:RETRY_MAX|TICK|REFUSED_WINDOW|QUARANTINE)\s.*\n", source, re.M))
    assert defines.count("#define") == 4, defines
    # What /proc/cdx_wireguard shows of a device's steers, as cdx sums it.
    stats = re.search(r"^struct cdx_wg_rx_stats \{\n.*?^\};\n", source, re.M | re.S)
    assert stats, "the steers' statistics"
    (tmp_path / "wireguard_rx_hooks_types.inc").write_text(_tx() + declared.group())
    (tmp_path / "wireguard_rx_hooks_production.inc").write_text(
        slots.group() + answers.group()
        + "".join(function(source, name) for name in OUTER_FUNCTIONS)
        + steers.group() + defines
        + "".join(function(source, name) for name in STEER_FUNCTIONS)
        + stats.group() + function(source, "cdx_wg_steers_stats"))
    # At the harness's own HZ, the image's (1000) and a common other (250):
    # a tripped queue's meter caps its bucket by a tick's worth of the rate.
    for hz in (None, 1000, 250):
        binary = tmp_path / f"wireguard_rx_hooks{'' if hz is None else f'_hz{hz}'}"
        run_process([
            os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
            # As the kernel builds the production code: its round-robin CPU pick
            # mixes the registration's signed CPU with an unsigned one.
            "-Wno-sign-compare",
            *([] if hz is None else [f"-DHZ={hz}"]),
            "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
            str(Path(__file__).with_name("wireguard_rx_hooks.c")), "-o", str(binary),
        ], check=True)
        result = run_process([str(binary)], text=True, capture_output=True, timeout=30)
        assert result.returncode == 0, (hz, result.stdout + result.stderr)
        assert "steers stand only past hooks that let the peer through" in result.stdout, hz


def test_the_steer_queue_asks_of_every_frame():
    """The steer queue's dequeue asks cdx_wg_may_receive() of every frame,
    which the first test proves, before the raw forward and WireGuard, and a
    frame it declines takes the port's own receive -- and so does every frame
    of a queue past its burst of refusals, before anything is asked (A535);
    the queue carries the steer's outer header from its install;
    /proc/cdx_wireguard counts the tuples held."""
    source = _code(SOURCE.read_text())
    rx = function(source, "cdx_wg_rxq_rx")
    assert ("port_rx = READ_ONCE(q->quarantined) || cdx_wg_rx_tc(port) || "
            "!cdx_wg_may_receive(q);") in rx
    # Only the meter drops a tripped queue's frame (cdx_wg_rx_tripped()).
    tripped = rx[rx.index("dpa_rx_spill("):rx.index("port_rx = ")]
    assert tripped.count("goto release") == 1
    assert re.search(r"if \(unlikely\(READ_ONCE\(q->quarantined\)\) && "
                     r"!cdx_wg_rx_tripped\(q, dpa_fd_length\(fd\)\)\)\s*goto release;", tripped)
    assert re.search(r"if \(!port_rx && cdx_wg_rx_raw\(q, fd, s\)\)", rx)
    assert re.search(r"if \(port_rx\) \{\s*netif_receive_skb\(skb\);", rx)
    assert rx.index("cdx_wg_may_receive(q)") < rx.index("o->receive(wg, skb);")
    install = function(source, "cdx_wg_steer_install")
    assert "const struct cdx_wg_outer rx = cdx_wg_steer_outer(s);" in install
    assert "q = cdx_wg_rxq_create(&rx, w, gen, cpu, ordered, &s->hole);" in install
    assert "q->rx = *rx;" in function(source, "cdx_wg_rxq_create")
    show = function(source, "cdx_wg_show")
    assert "steers_held %u" in show and "st.held" in show
