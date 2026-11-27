"""What a received frame is charged, against what it pins, compiled from the
kernel.

ASK's defconfig receives with the jumbo layout (CONFIG_FSL_DPAA_ETH_JUMBO_FRAME),
into two pools every private port shares: a standard class, carved from the
page fragment cache, and a jumbo class of 10,112-byte buffers, carved three to
an order-3 page. FMan takes each frame into the smallest buffer it fits whole,
behind the receive headroom and ahead of the end margin, so every frame is in
one buffer -- which the offload paths rely on at MTU 9000 -- and the skb built
over that buffer holds it, its page's share, until it is freed. Every limit on
received memory -- socket receive buffers, reassembly, backlogs, qdiscs --
charges skb->truesize, so an skb charged less than it pins lets the limit
admit that many times the memory it bounds (A471: 8,000 incomplete IPv4 first
fragments pinned 41 MB under the 4 MiB reassembly limit). And a standard frame
charged a jumbo buffer's 10,752 bytes left a socket a seventh of the window
its buffer was sized for (A499): one has to be charged no more than 3 KiB.

The pools as the first port makes, programs and seeds them
(dpa_priv_bp_probe(), dpaa_eth_init_rx_port(), dpa_priv_bp_seed()), their
refill and carve, the port's receive (priv_rx_default_dqrr() through _dpa_rx()
and contig_fd_to_skb()), the Wi-Fi forwarder's (process_vap_rx_fwd_pkt()
through contig_fd_to_vwd_skb()) and WireGuard's for a packet opened in place
(cdx_wg_rx_open_stack()) or a frame its steer queue hands the port's receive
(cdx_wg_rxq_rx()) are production code; they run over a model of the
pages, the page fragment cache, the DMA mappings, BMan's pools, FMan's choice
of pool and the kernel's skb allocators (build_skb(), napi_alloc_skb()) that
keeps the kernel's truesize arithmetic. A small frame has to arrive copied
into an skb sized to it, with the headroom an skb over its buffer has, its
buffer back in its pool at once, mapped for the device, with the skb the
buffer was seeded with untouched and the pool's per-CPU count as it was; a
large one built over its buffer, uncopied, charged the buffer. Both carry the
parse results' checksum verdict and the frame's timestamp, read before the
buffer went back; a buffer is poisoned as it goes back, so nothing may read it
after; every buffer goes back to the pool it came from, unmapped and mapped
for that pool's size; each pool is refilled against its own count, a frame on
the error queue refilling its own (priv_rx_error_dqrr()); and a frame in no
pool of the port's goes back unconverted. Every buffer a pool holds is charged
exactly what it pins: eight jumbo buffers a call, three to a page, leave every
third page holding two, each pinning half of it, as does a page a failed
allocation left short. FMan takes a frame into a larger pool when the one it
fits is empty, which the port does not count; every receive that takes a
frame from a port's pools -- the port's own, WireGuard's steer queue, the
Wi-Fi forwarder -- counts it against that pool (dpa_rx_spill()), for the pool
watch to reseed it.

Built without timestamping, as the perf build is, a sent skb's buffer may be
recycled into a receive pool (skb_to_contig_fd()) and is then charged as one
of its buffers: one the port received into has to go back to its own class,
and neither a head larger than a class's buffer nor a frame reaching past the
class's buffer size, all the buffer is mapped for, may join it. A
scatter/gather frame over both pools (sg_fd_to_skb()) unmaps and counts each
buffer by its own pool.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process
from _kernel_source import kernel_source

ROOT = Path(__file__).resolve().parents[2]
SDK = Path("drivers/net/ethernet/freescale/sdk_dpaa")
DEFINITION = r"^(?:\w[\w *]*\n)?(?:\w[^\n;]*?[\s*])?{}\s*\([^;]*?\)\s*\{{"


def function(source, name):
    """A function definition by name, the return type on its line or alone
    on the line above (`static struct dpa_bp * __cold`); a prototype, which
    ends in `;`, does not match."""
    match = re.search(DEFINITION.format(name), source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def macro(source, name):
    match = re.search(r"^#define " + name + r"\b(?:[^\n]*\\\n)*[^\n]*", source, re.M)
    assert match, name
    return match.group() + "\n"


def definition(source, kind, name):
    """A struct definition, through its closing brace."""
    match = re.search(rf"^{kind} {name} \{{.*?^\}};\n", source, re.M | re.S)
    assert match, f"{kind} {name}"
    return match.group(0)


def optional(source, name, extract):
    """What only a driver of size-classed pools, or one with the receive
    copy, defines; without it the callers below do not use it either."""
    try:
        return extract(source, name)
    except AssertionError:
        return ""


def run_model(tmp_path, *defines):
    """The model over the production code, built with `defines`, run to
    its end."""
    kernel = kernel_source() / SDK
    header = (kernel / "dpaa_eth.h").read_text()
    common_header = (kernel / "dpaa_eth_common.h").read_text()
    eth = (kernel / "dpaa_eth.c").read_text()
    common = (kernel / "dpaa_eth_common.c").read_text()
    sg = (kernel / "dpaa_eth_sg.c").read_text()
    wifi = (ROOT / "cdx/dpa_wifi.c").read_text()
    wireguard = (ROOT / "cdx/cdx_wg.c").read_text()
    sizes = re.search(r"^#define DPA_BP_RAW_SIZE_STD\b.*?^#endif\n", header, re.M | re.S)
    assert sizes, "the Rx buffer sizes"
    classes = "DPA_BP_END_MARGIN" in header
    # A driver that charges a buffer its page's share (dpa_bp_charge()), and
    # one that charges a recycled skb by what it carries.
    charge = "".join(optional(sg, name, function) for name in (
        "dpa_bp_charge", "dpa_bp_charge_bufs", "dpa_bp_recycle_charge"))
    if "dpa_bp_recycle_charge" in charge:
        defines += ("HAVE_DPA_BP_RECYCLE_CHARGE",)
    elif charge:
        defines += ("HAVE_DPA_BP_CHARGE",)
    (tmp_path / "dpaa_rx_truesize_production.inc").write_text(
        "".join(macro(header, name) for name in (
            "DPA_TX_PRIV_DATA_SIZE", "dpa_get_rx_extra_headroom", "DPA_RX_PRIV_DATA_SIZE",
            "DPA_PARSE_RESULTS_SIZE", "DPA_TIME_STAMP_SIZE", "DPA_HASH_RESULTS_SIZE",
            "DPA_MAX_FD_OFFSET", "DPA_SKB_SIZE", "DPA_WRITE_SKB_PTR",
            "DPA_READ_SKB_PTR", "FM_L4_PARSE_RESULT_TCP", "FM_FD_STAT_L4CV",
            "fm_l4_frame_is_tcp", "DPA_RECYCLE_MAX_SIZE"))
        + "".join(optional(header, name, macro) for name in (
            "dpa_bp_size", "DPA_BP_SIZE", "DPA_BP_RAW", "dpa_bp_jumbo_size",
            "DPA_BP_END_MARGIN", "DPA_STD_FRM_LEN", "DPA_PRIV_BP_MAX"))
        + sizes.group()
        + definition(header, "struct", "dpa_buffer_layout_s")
        + function(header, "dpa_fd_length") + function(header, "dpa_fd_offset")
        + function(header, "dpa_get_headroom") + function(header, "_dpa_bp_free_pf")
        + "".join(optional(header, name, function) for name in (
            "dpa_bp_std_size", "dpa_priv_bp", "dpa_bp_count", "dpa_rx_spill"))
        + macro(common_header, "dpaa_eth_init_port")
        + macro(eth, "DPA_CSUM_VALID")
        + macro(sg, "DPA_JUMBO_PAGE_ORDER")
        + optional(sg, "DPA_RX_COPYBREAK", macro)
        + definition(sg, "struct", "dpa_jumbo_carve")
        + function(eth, "_dpa_process_parse_results")
        + "".join(function(sg, name) for name in ("dpa_jumbo_buf", "dpa_jumbo_end"))
        + charge
        + "".join(function(sg, name) for name in (
            "_dpa_bp_add_8_bufs", "dpaa_eth_refill_bpools", "dpa_bp_recycle_frag",
            "dpa_skb_is_recyclable", "dpa_buf_is_recyclable"))
        + optional(sg, "dpa_recycle_bp", function) + function(sg, "skb_to_contig_fd")
        + optional(sg, "dpa_rx_copy", function) + optional(sg, "dpa_rx_copybreak", function)
        + function(sg, "contig_fd_to_skb") + function(sg, "sg_fd_to_skb") + function(sg, "_dpa_rx")
        + (function(eth, "dpa_priv_bp_probe") if classes else "")
        + function(eth, "dpa_priv_bp_seed") + optional(eth, "dpa_rx_spill", function)
        + function(eth, "priv_rx_default_dqrr")
        + "".join(function(eth, name) for name in (
            "dpa_csum_validation", "_dpa_rx_error", "priv_rx_error_dqrr"))
        + function(common, "dpaa_eth_init_rx_port")
        + macro(wifi, "INCR_PER_CPU_STAT")
        + function(wifi, "contig_fd_to_vwd_skb") + function(wifi, "process_vap_rx_fwd_pkt")
        + macro(wireguard, "cdx_wg_count") + function(wireguard, "cdx_wg_rx_open_stack")
        + function(wireguard, "cdx_wg_rxq_rx"))
    binary = tmp_path / "dpaa_rx_truesize"
    # The kernel builds without -Wsign-compare, which the SDK's offsets (an
    # ssize_t against the u16 headroom) would otherwise trip.
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        *(f"-D{name}" for name in defines),
        str(Path(__file__).with_name("dpaa_rx_truesize.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=120, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DPAA receive charge: every case holds" in result.stdout, result.stdout


def test_rx_charge_matches_what_it_pins(tmp_path):
    """The shipped build, with timestamping."""
    run_model(tmp_path)


def test_rx_charge_holds_without_timestamping(tmp_path):
    """The perf build (ask-perf.cfg), without timestamping: a sent buffer may
    be recycled into a receive pool, which charges it as one of the pool's
    buffers -- its head no larger than one, and the frame it sends within the
    pool's buffer size -- and a scatter/gather frame may span both pools."""
    run_model(tmp_path, "DPAA_NO_TS")
