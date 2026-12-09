"""WireGuard receive steers, reclaimed once no peer sends on them, and a
failed install tried again, compiled from cdx.

Each outer tuple the seal reports becomes a classifier entry steering the
peer's datagrams straight to WireGuard, past the exception policer, conntrack,
rp_filter and -- where they let the peer's packets through, which
wireguard_rx_hooks.py proves and this stands in for -- prerouting and input
(cdx/cdx_wg.c). A slot went only with its
device's registration: a changed listen port, a removed peer or a roamed
endpoint raised no event, so the stale steer kept its path to WireGuard (on the
rig, `wg set wgt0 listen-port 51999` left it installed), and a slot whose
install failed stayed FAILED for good (A474). A tick now asks WireGuard every
second whether a current peer still sends from each tuple to the listen port
(wg_fastpath_owns(), patch 180) and takes out every one none does, nor installs
one noted from a template that predates the change; and it tries a FAILED
slot again after a backoff that doubles from a second to a minute.
"""

import os
from pathlib import Path
import re

from ask_orch import kernel_line
from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "cdx/cdx_wg.c"
HEADER = ROOT / "cdx/cdx_wg.h"
# The router's prerouting and input hooks are stood in for, letting every
# peer's packets through: wireguard_rx_hooks.py judges the steers by them.
FUNCTIONS = ("cdx_wg_live", "cdx_wg_find_open", "cdx_wg_find_gone", "cdx_wg_steer_same",
             "cdx_wg_steer_outer",
             "cdx_wg_steer_note", "cdx_wg_steer_unlinked", "cdx_wg_rxq_tear", "cdx_wg_steer_unlink",
             "cdx_wg_steer_take", "cdx_wg_steer_clear",
             "cdx_wg_steer_hold", "cdx_wg_steer_install", "cdx_wg_steer_backoff",
             "cdx_wg_steer_owned", "cdx_wg_steer_failed", "cdx_wg_steer_say_held", "cdx_wg_steer_late",
             "cdx_wg_steer_work_fn", "cdx_wg_steer_tick_fn", "cdx_wg_steers_take")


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


def _outer():
    """struct cdx_wg_outer, the header a steer queue's frames carry, and the
    answers a slot gives for one, from cdx."""
    header = re.search(r"^struct cdx_wg_outer \{\n.*?^\};\n", HEADER.read_text(), re.M | re.S)
    assert header, "struct cdx_wg_outer in cdx_wg.h"
    answers = re.search(r"^enum \{\n\tCDX_WG_OUTER_OTHER = -1,.*?^\};\n", SOURCE.read_text(),
                        re.M | re.S)
    assert answers, "a slot's answers in cdx_wg.c"
    return header.group() + answers.group()


def test_steers_go_with_their_peer_and_failures_are_retried(tmp_path):
    source = SOURCE.read_text()
    steers = re.search(r"^enum \{\n\tCDX_WG_STEER_EMPTY,.*?^\} cdx_wg_steers\[CDX_WG_STEERS\];\n",
                       source, re.M | re.S)
    assert steers, "the steer slots"
    defines = "".join(re.findall(r"^#define CDX_WG_STEER_(?:RETRY_MAX|TICK)\s.*\n", source, re.M))
    assert defines.count("#define") == 2, defines
    (tmp_path / "wireguard_steer_reclaim_types.inc").write_text(_tx() + _outer())
    (tmp_path / "wireguard_steer_reclaim_production.inc").write_text(
        steers.group() + defines + "".join(function(source, name) for name in FUNCTIONS))
    binary = tmp_path / "wireguard_steer_reclaim"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        # As the kernel builds the production code: its round-robin CPU pick
        # mixes the registration's signed CPU with an unsigned one.
        "-Wno-sign-compare",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("wireguard_steer_reclaim.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "a steer goes once no peer sends on it" in result.stdout


def test_the_tick_is_armed_and_stopped():
    """The install worker arms the tick, which re-arms only while a slot
    holds a tuple and cdx is not stopping; exit cancels it after the worker
    that arms it, before the inline tick it arms in turn."""
    source = _code(SOURCE.read_text())
    work = function(source, "cdx_wg_steer_work_fn")
    assert "queue_delayed_work(cdx_ctl_wq, &cdx_wg_steer_tick, CDX_WG_STEER_TICK);" in work
    exit_ = function(source, "cdx_wg_steers_exit")
    assert exit_.index("cancel_work_sync(&cdx_wg_steer_work);") < \
        exit_.index("cancel_delayed_work_sync(&cdx_wg_steer_tick);") < \
        exit_.index("cancel_delayed_work_sync(&cdx_wg_inline_work);")
    # Both groups of queues: the seal's own and the steers' own.
    assert "cdx_wg_fq_opts(&opts, sq->fq.fqid, qman_affine_channel(cpu), &cdx_wg_cgr);" in source
    assert "cdx_wg_fq_opts(&opts, q->fq.fqid, qman_affine_channel(cpu), &cdx_wg_rx_cgr);" in source
    init = function(source, "cdx_wg_init")
    assert "cdx_wg_cgr_init(&cdx_wg_cgr, CDX_WG_QUEUE_FRAMES)" in init
    assert "cdx_wg_cgr_init(&cdx_wg_rx_cgr, CDX_WG_RX_QUEUE_FRAMES)" in init
    teardown = function(source, "cdx_wg_exit")
    assert "cdx_wg_cgr_exit(&cdx_wg_cgr);" in teardown and "cdx_wg_cgr_exit(&cdx_wg_rx_cgr);" in teardown
