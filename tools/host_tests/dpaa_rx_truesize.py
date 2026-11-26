"""What a received frame is charged, against what it pins, compiled from the
kernel.

ASK's defconfig receives into jumbo buffers (CONFIG_FSL_DPAA_ETH_JUMBO_FRAME):
10,560 bytes each, carved three to an order-3 page, each holding a page
reference that the skb built over it keeps until it is freed. Every limit on
received memory -- socket receive buffers, reassembly, backlogs, qdiscs --
charges skb->truesize, so an skb charged less than it pins lets the limit
admit that many times the memory it bounds (A471: 8,000 incomplete IPv4 first
fragments pinned 41 MB under the 4 MiB reassembly limit).

The port's receive (priv_rx_default_dqrr() through _dpa_rx() and
contig_fd_to_skb()), the Wi-Fi forwarder's (process_vap_rx_fwd_pkt() through
contig_fd_to_vwd_skb()) and WireGuard's for a packet opened in place
(cdx_wg_rx_open_stack()) are production code, as are the pool's refill and
its jumbo carve; they run over a model of the pages, the DMA mappings, the
BMan pool and the kernel's skb allocators (build_skb(), napi_alloc_skb()) that
keeps the kernel's truesize arithmetic. A small frame has to arrive copied
into an skb sized to it, with the headroom an skb over its buffer has, its
buffer back in the pool at once, mapped for the device, with the skb the
buffer was seeded with untouched and the per-CPU count as it was; a large one
built over its buffer, uncopied, charged the buffer. Both carry the parse
results' checksum verdict and the frame's timestamp, read before the buffer
went back; a buffer is poisoned as it goes back, so nothing may read it after.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process
from _kernel_source import kernel_source

ROOT = Path(__file__).resolve().parents[2]
SDK = Path("drivers/net/ethernet/freescale/sdk_dpaa")
DEFINITION = r"^(?:\w[\w ]*\*?[ \t]*\n)?(?:\w[^\n;]*?[\s*])?{}\s*\([^;]*?\)\s*\{{"


def function(source, name):
    """A function definition by name, the return type on its line or alone
    on the line above; a prototype, which ends in `;`, does not match."""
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


def optional(source, name, extract):
    """What only a driver with the receive copy defines; without it the
    callers below do not use it either."""
    try:
        return extract(source, name)
    except AssertionError:
        return ""


def test_rx_charge_matches_what_it_pins(tmp_path):
    kernel = kernel_source() / SDK
    header = (kernel / "dpaa_eth.h").read_text()
    eth = (kernel / "dpaa_eth.c").read_text()
    sg = (kernel / "dpaa_eth_sg.c").read_text()
    wifi = (ROOT / "cdx/dpa_wifi.c").read_text()
    wireguard = (ROOT / "cdx/cdx_wg.c").read_text()
    sizes = re.search(r"^#define DPA_BP_RAW_SIZE_STD\b.*?^#endif\n", header, re.M | re.S)
    assert sizes, "the Rx buffer sizes"
    (tmp_path / "dpaa_rx_truesize_production.inc").write_text(
        "".join(macro(header, name) for name in (
            "DPA_TX_PRIV_DATA_SIZE", "dpa_get_rx_extra_headroom", "DPA_RX_PRIV_DATA_SIZE",
            "DPA_MAX_FD_OFFSET", "dpa_bp_size", "DPA_SKB_SIZE", "DPA_WRITE_SKB_PTR",
            "DPA_READ_SKB_PTR", "FM_L4_PARSE_RESULT_TCP", "FM_FD_STAT_L4CV",
            "fm_l4_frame_is_tcp"))
        + sizes.group()
        + macro(eth, "DPA_CSUM_VALID")
        + macro(sg, "DPA_JUMBO_PAGE_ORDER")
        + optional(sg, "DPA_RX_COPYBREAK", macro)
        + re.search(r"^struct dpa_jumbo_carve \{.*?^\};\n", sg, re.M | re.S).group()
        + function(header, "dpa_fd_length") + function(header, "dpa_fd_offset")
        + function(eth, "_dpa_process_parse_results")
        + "".join(function(sg, name) for name in (
            "dpa_jumbo_buf", "dpa_jumbo_end", "_dpa_bp_add_8_bufs", "dpaa_eth_refill_bpools",
            "dpa_bp_recycle_frag"))
        + optional(sg, "dpa_rx_copy", function) + optional(sg, "dpa_rx_copybreak", function)
        + function(sg, "contig_fd_to_skb") + function(sg, "_dpa_rx")
        + function(eth, "priv_rx_default_dqrr")
        + macro(wifi, "INCR_PER_CPU_STAT")
        + function(wifi, "contig_fd_to_vwd_skb") + function(wifi, "process_vap_rx_fwd_pkt")
        + macro(wireguard, "cdx_wg_count") + function(wireguard, "cdx_wg_rx_open_stack"))
    binary = tmp_path / "dpaa_rx_truesize"
    # The kernel builds without -Wsign-compare, which the SDK's offsets (an
    # ssize_t against the u16 headroom) would otherwise trip.
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("dpaa_rx_truesize.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=60, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DPAA receive charge: every case holds" in result.stdout, result.stdout
