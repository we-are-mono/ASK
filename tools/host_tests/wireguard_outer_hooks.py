"""What the router's own output and postrouting hooks make of a sealed
WireGuard frame, compiled from cdx.

WireGuard sends its outer packets itself, through ip_local_out(), so a rule
at output or postrouting -- a drop for the peer's address and port, a mark, a
masquerade -- applies to every one of them in software. cdx's seal put the
outer packet straight on the WAN port and crossed neither hook: a drop rule
held for the tunnel's handshakes and nothing else (A472). The seal now asks
cdx_wg_may_send() of every packet, with the outer header it would write, and
seals only on an answer the flowtable adapter gave for that header under the
ruleset in force; anything else -- no answer yet, one past its age, one given
under a ruleset since changed, a header past the last slot, every header once
the adapter forgot them -- goes to the device's own transmit, which crosses
the hooks. A frame declined for want of an answer under the ruleset in force
asks the adapter for a pass now, at most once a CDX_WG_OUTER_ASK_GAP, so that
a commit costs the seal a walk rather than the adapter's interval.

That pass is unbound work, which a saturating download starved for up to
thirty seconds, every answer in use running out meanwhile and its packets
sent the slow way. So a packet judges its own header, from softirq, when the
answer it found stands no more -- a header just noted, a commit, its age -- or
is half its age: one packet walks, the rest go by the answer standing, and an
answer in use never runs out.

The same slots hold a peer's header, which a steer queue asks of every frame
(A498, wireguard_rx_hooks.py): a slot of its own beside a sent header of the
same fields, one ruleset -- prerouting's and input's hook lists in it -- for
both ways, and answers that kick the steers' tick when they come or change.
"""

import os
from pathlib import Path
import re

from ask_orch import kernel_line
from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "cdx/cdx_wg.c"
HEADER = ROOT / "cdx/cdx_wg.h"
FUNCTIONS = ("cdx_wg_outer_same", "cdx_wg_outer_answer", "cdx_wg_outer_holds",
             "cdx_wg_outer_keep", "cdx_wg_outer_find",
             "cdx_wg_outer_ask", "cdx_wg_outer_judge_on",
             "cdx_wg_outer_release", "cdx_wg_outer_xfrm_plain", "cdx_wg_outer_xfrm_oif", "cdx_wg_vrf", "cdx_wg_foreign", "cdx_wg_rx_handled",
             "cdx_wg_outer_plain",
             "cdx_wg_outer_store", "cdx_wg_outer_rejudge",
             "cdx_wg_outer_may", "cdx_wg_may_send", "cdx_wg_dev_open_rcu",
             "cdx_wg_outer_get", "cdx_wg_outer_set",
             "cdx_wg_outer_free", "cdx_wg_outers_drop", "cdx_wg_outer_forget")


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


def _outer_header():
    """struct wg_fastpath_outer as the line's patch 180 declares it."""
    patch = (kernel_line.patches() / "180-wireguard-fastpath.patch").read_text()
    match = re.search(r"^\+struct wg_fastpath_outer \{\n(?:\+.*\n)*?\+\};\n", patch, re.M)
    assert match, "struct wg_fastpath_outer in patch 180"
    return "".join(line[1:] + "\n" for line in match.group().splitlines())


def test_the_seal_sends_only_what_the_hooks_let_through(tmp_path):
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
    (tmp_path / "wireguard_outer_hooks_types.inc").write_text(_outer_header() + declared.group())
    (tmp_path / "wireguard_outer_hooks_production.inc").write_text(
        slots.group() + answers.group()
        + "".join(function(source, name) for name in FUNCTIONS))
    binary = tmp_path / "wireguard_outer_hooks"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("wireguard_outer_hooks.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "seals only what the router's hooks let through" in result.stdout


def test_the_seal_asks_and_a_registration_lets_go():
    """The seal hands cdx_wg_may_send() to WireGuard's fast path, which the
    first test proves; the release of a registration frees the headers it
    noted, and so does cdx's exit."""
    source = _code(SOURCE.read_text())
    assert re.search(r"o->seal\(\s*dev,\s*cdx_wg_can_tx,\s*cdx_wg_may_send,", source)
    release = function(source, "cdx_wg_dev_del")
    assert "cdx_wg_outers_drop(w->dev);" in release
    # A table port registering anywhere, as a namespace move does, has the
    # next frame held for a port outside init_net say so again; the first
    # test proves it says so once.
    assert re.search(r"if \(event == NETDEV_REGISTER && cdx_wg_port\(dev, NULL\)\)\s*"
                     r"WRITE_ONCE\(cdx_wg_foreign_said, false\);",
                     function(source, "cdx_wg_netdev_event"))
    assert "cdx_wg_outers_drop(NULL);" in function(source, "cdx_wg_exit")
    assert "seqcount_init(&cdx_wg_outers[i].seq);" in function(source, "cdx_wg_init")
    # The first decline may ask at once, as the first test starts it.
    assert "cdx_wg_outer_asked = jiffies - CDX_WG_OUTER_ASK_GAP;" in function(source, "cdx_wg_init")
    # The fast path asks of every packet, after the port check.
    patch = (kernel_line.patches() / "180-wireguard-fastpath.patch").read_text()
    assert "+\treturn t && t->dev && can_tx(t->dev) && may_send(&t->outer, &t->cookie) ?" in patch
