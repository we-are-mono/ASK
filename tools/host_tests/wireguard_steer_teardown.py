"""A WireGuard steer queue torn down while another CPU's ring still holds its
frames (A442).

A steered tunnel's ordered queue sits on the port's pool channel, which every
CPU's portal dequeues, avoiding blocking, so up to fifteen of its frames can
wait in each portal's dequeue ring; and its order restoration point means
every frame owes QMan one command naming the queue -- the frame sent on in
order, or a hole. The teardown (cdx_wg_steer_unlink() through
cdx_destroy_fqs()) used to retire the queue, drain it, take it out of service
and release its FQID and lookup key once the callbacks already running had
returned, without waiting for what QMan or the other CPUs still held of it:
entries already in another portal's ring, which the SDK dispatches by the
lookup key at the time it polls them; commands in an enqueue ring QMan has not
consumed; rejections (ERNs) in a message ring, routed by the same key -- and a
hole's named the steer queue itself. Nor was any of its waits bounded.

This compiles the production code that does it -- the steer's install, hold,
clear and dequeue callbacks, a device's steers taken out together, and the
queue drain from cdx, and from the SDK the portal's rings, its dequeue and
message dispatch, the frame-queue lookup, the management commands and the
enqueue paths -- against a modelled QMan with four portals
(wireguard_steer_teardown.c). The model lets a scenario mute one CPU's portal
interrupt for a time (as the DUT's wg_steer_mute knob does), stall a portal's
enqueue ring, stop answering or refuse a command, or put cdx in its exit, and
checks QMan's side of every invariant: nothing out of service or released
while a ring still names it, no frame dispatched to an object other than the
one it was queued for, no rejection naming a queue it can outlive, no
dequeue of an empty queue, no queue left while cdx is not live, every buffer
back, and every wait bounded.
"""

import os
from pathlib import Path
import re

import pytest

from ask_orch import kernel_line
from ask_orch.process import run_process
from qman_mc_timeout import function

ROOT = Path(__file__).resolve().parents[2]
QBMAN = Path("drivers/staging/fsl_qbman")

# The scenarios wireguard_steer_teardown.c runs, each in its own process.
SCENARIOS = (
    # The router's hooks hold the steer and an answer clears it again, a
    # CPU's portal muted from the unlink until after the reinstall.
    "held-reinstalled",
    # The same, unmuted while the steer is held, its queue released.
    "held-released",
    # A real teardown (no peer sends on the tuple any more) and another
    # steer installed meanwhile, unmuted after it.
    "cleared-reused",
    # A real teardown, unmuted within a few milliseconds: during it.
    "cleared-brief",
    # A tunnel received on one CPU (wg_rx_spread=0): its own channel's
    # portal muted across the teardown.
    "unordered",
    # QMan consumes a CPU's enqueue ring only late, and that CPU's portal
    # is muted while the rejections of its holes come back.
    "rejections",
    # QMan stops answering the portal the teardown runs on.
    "unanswered",
    # The retirement's last notification never comes.
    "no-fqrl",
    # The device goes with two steers, a portal muted across its release:
    # one drain and one wait for the portals for both queues.
    "deleted",
    # The same, muted past the bound: both left within that one bound.
    "deleted-stuck",
    # The device goes with two steers, one of whose ORL never empties: the
    # other goes on without it, and it alone is left.
    "stuck-one",
    # cdx in its exit, the teardown's retirement answered past its bound at
    # once: its FQRNI says the queue retired, and the drain finishes.
    "late-retire",
    # A pending retirement meets an earlier owner's FQRNI for its FQID: it
    # must not end it.
    "stale-fqrni",
    # cdx in its exit, muted past the bound: nothing may be left, the
    # teardown waits on until the portal gets there.
    "not-live",
    # The teardown's portal still owes an earlier command's answer for a
    # while: its commands go again, nothing left.
    "owed-answer",
    # QMan refuses an out of service once: never a dequeue of an empty
    # queue, whose completion carries no frame.
    "refused",
)

LOW_FUNCTIONS = (
    "EQCR_PTR2IDX", "EQCR_INC", "qm_eqcr_start_no_stash", "qm_eqcr_start_stash",
    "qm_eqcr_pvb_commit", "qm_eqcr_cce_prefetch", "qm_eqcr_cce_update", "qm_eqcr_set_ithresh",
    "qm_eqcr_get_avail", "qm_eqcr_taken", "DQRR_PTR2IDX", "DQRR_INC", "qm_dqrr_current",
    "qm_dqrr_next", "qm_dqrr_pvb_update", "qm_dqrr_cdc_consume_1ptr", "qm_dqrr_vdqcr_set",
    "qm_dqrr_put_by_now", "MR_PTR2IDX", "MR_INC", "qm_mr_current", "qm_mr_next",
    "qm_mr_pvb_update", "qm_mr_cci_consume", "qm_mr_put_by_now", "qm_mc_settle", "qm_mc_start",
    "qm_mc_abort", "qm_mc_commit", "qm_mc_result", "qm_mc_result_timeout", "qm_mc_start_timeout",
    "__qm_isr_read", "__qm_isr_write",
)
HIGH_FUNCTIONS = (
    "fq_set", "fq_clear", "fq_isset", "fq_isclear", "table_push_fq", "table_del_fq",
    "table_find_fq", "find_empty_fq_table_entry", "clear_fq_table_entry", "get_fq_table_entry",
    "cpu_to_hw_fqd", "hw_fqd_to_cpu", "cpu_to_hw_fd", "hw_fd_to_cpu", "fq_state_change",
    "__poll_portal_slow", "clear_vdqcr", "__poll_portal_fast", "portal_ring_past",
    "qman_portals_quiesce", "mcr_result_str", "qman_create_fq", "qman_destroy_fq", "qman_fq_state",
    "qman_init_fq", "query_start", "query_result", "__qman_retire_fq", "qman_retire_fq",
    "qman_retire_fq_timeout", "__qman_oos_fq", "qman_oos_fq", "qman_oos_fq_timeout",
    "set_p_vdqcr", "set_vdqcr", "wait_vdqcr_start", "qman_volatile_dequeue", "update_eqcr_ci",
    "try_p_eq_start", "try_eq_start", "__wait_eq_start", "wait_eq_start", "qman_enqueue",
    "qman_enqueue_orp", "__qman_query_fq_np", "qman_query_fq_np_timeout",
)
PRIVATE_FUNCTIONS = (
    "qman_cgrs_get", "qman_cgrs_cp", "qman_cgrs_and", "qman_cgrs_xor", "qman_ccgrs_get",
    "qman_ccgrs_cp", "qman_ccgrs_and", "qman_ccgrs_xor",
)
DEVMAN_FUNCTIONS = ("cdx_fq_may_leave", "cdx_fq_unanswered", "cdx_fq_step", "cdx_fq_oos",
                    "cdx_fq_abandon", "cdx_drain_fqs", "cdx_destroy_fqs", "cdx_destroy_fq")
WG_FUNCTIONS = (
    "cdx_wg_fq_opts", "cdx_wg_steer_outer", "cdx_wg_orp_enqueue", "cdx_wg_enqueue", "cdx_wg_skip",
    "cdx_wg_rxq_dqrr", "cdx_wg_ern_orp", "cdx_wg_hole_ern", "cdx_wg_rxq_create",
    "cdx_wg_rxq_tear", "cdx_wg_rxq_release", "cdx_wg_rxq_destroy", "cdx_wg_rxqs_release",
    "cdx_wg_steer_unlinked",
    "cdx_wg_rxq_abandon", "cdx_wg_steer_unlink", "cdx_wg_steer_take", "cdx_wg_steer_clear",
    "cdx_wg_steer_hold", "cdx_wg_punt_meter", "cdx_wg_rxq_meter",
    "cdx_wg_steer_install", "cdx_wg_steers_take", "cdx_wg_holes_destroy",
    "cdx_wg_holes_create",
)
WG_DEFINES = ("CDX_WG_WQ", "CDX_WG_ORP_WAIT_NS", "CDX_WG_ENQ_WAIT_NS", "CDX_WG_ORP_WINDOW",
              "cdx_wg_count")


def in_order(source, names):
    """The definitions of `names`, in the order the source has them, so each
    one's callees come first as they do there."""
    return "\n".join(text for _, text in sorted(function(source, name) for name in names))


def block(source, pattern, what):
    match = re.search(pattern, source, re.M | re.S)
    assert match, what
    return match.group(0) + "\n"


def defines(source, names):
    """Each `#define NAME`, with its continuation lines."""
    out = []
    for name in names:
        match = re.search(r"^#define\s+" + re.escape(name) + r"\b(?:.*\\\n)*.*\n", source, re.M)
        assert match, name
        out.append(match.group(0))
    return "".join(out)


def generate(directory):
    sdk = kernel_line.sdk()
    header = (sdk / "include/linux/fsl_qman.h").read_text()
    private = (sdk / QBMAN / "qman_private.h").read_text()
    low = (sdk / QBMAN / "qman_low.h").read_text()
    high = (sdk / QBMAN / "qman_high.c").read_text()
    devman = (ROOT / "cdx/devman.c").read_text()
    portdefs = (ROOT / "cdx/portdefs.h").read_text()
    wg = (ROOT / "cdx/cdx_wg.c").read_text()
    wg_h = (ROOT / "cdx/cdx_wg.h").read_text()

    (directory / "wgst_qman.inc").write_text(header)
    (directory / "wgst_private.inc").write_text(
        block(private, r"^enum qm_isr_reg \{.*?^\};", "enum qm_isr_reg")
        + block(private, r"^struct qman_cgrs \{.*?^\};", "struct qman_cgrs")
        + block(private, r"^struct qman_ccgrs \{.*?^\};", "struct qman_ccgrs")
        + defines(private, ("QM_VDQCR_FQID_MASK", "QM_DQAVAIL_MASK", "qm_isr_status_read",
                            "qm_isr_status_clear", "qm_isr_enable_read", "qm_isr_enable_write",
                            "QMAN_CEETM_MAX"))
        + in_order(private, PRIVATE_FUNCTIONS))
    # The portal's registers and their accessors, then its rings' state,
    # verbatim; then the ring and command operations the paths here use.
    registers = block(low, r"^#define QM_MC_DELAY_US.*?(?=^/\* Portal modes\.)", "register assists")
    rings = block(low, r"^enum qm_eqcr_pmode \{.*?(?=^u32 qm_portal_get_sdqcr)", "portal structures")
    (directory / "wgst_low.inc").write_text(
        registers + rings
        + defines(low, ("EQCR_CARRYCLEAR", "EQCR_COMMIT_CHECKS", "DQRR_CARRYCLEAR", "MR_CARRYCLEAR"))
        + in_order(low, LOW_FUNCTIONS))
    (directory / "wgst_high.inc").write_text(
        defines(high, ("DQRR_MAXFILL", "EQCR_ITHRESH"))
        + block(high, r"^struct qman_poll_ctx \{.*?^\};", "struct qman_poll_ctx")
        + block(high, r"^struct qman_portal \{.*?^\};", "struct qman_portal")
        + block(high, r"^enum \{ QUIESCE_DQRR,.*?^static const char \*const quiesce_ring\[.*?;$",
                "the quiesce's rings")
        + in_order(high, HIGH_FUNCTIONS))
    (directory / "wgst_cdx_types.inc").write_text(
        block(wg_h, r"^struct cdx_wg_outer \{.*?^\};", "struct cdx_wg_outer")
        + defines(wg, WG_DEFINES)
        + block(wg, r"^enum \{\n\tCDX_WG_STEER_EMPTY,.*?^\} cdx_wg_steers\[CDX_WG_STEERS\];",
                "the steer slots and their queues")
        + block(wg, r"^struct cdx_wg_seq \{.*?^\};", "struct cdx_wg_seq"))
    (directory / "wgst_cdx.inc").write_text(
        block(portdefs, r"^struct cdx_fq_drain \{.*?^\};", "struct cdx_fq_drain")
        + block(devman, r"^#define CDX_FQ_TEARDOWN_NS.*?^\};", "the drain's bounds and states")
        + in_order(devman, DEVMAN_FUNCTIONS) + in_order(wg, WG_FUNCTIONS))


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    directory = tmp_path_factory.mktemp("wireguard_steer_teardown")
    generate(directory)
    binary = directory / "wireguard_steer_teardown"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Werror",
        "-Wno-unused-function", "-Wno-address-of-packed-member", "-fno-strict-aliasing",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
        "-I", str(directory), str(Path(__file__).with_name("wireguard_steer_teardown.c")),
        "-o", str(binary),
    ], check=True)
    return binary


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_steer_teardown(harness, scenario):
    # A queue the teardown abandons is leaked by design, its module pinned.
    result = run_process([str(harness), scenario], text=True, capture_output=True, timeout=120,
                         env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1",
                              "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"})
    assert result.returncode == 0 and f"{scenario}: ok" in result.stdout, \
        result.stdout + result.stderr
