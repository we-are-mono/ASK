"""The receive pools every private DPAA port shares, and what each consumer is
given of them, compiled from the kernel and cdx.

A frame is received into one buffer, whatever its size up to MTU 9000: the
offload paths that rewrite a frame where it lies (WireGuard's seal, the
detour, the Wi-Fi forwarder, the fragmenter) rely on it. Charged the buffer
it pins (A471), a standard frame in a jumbo buffer was charged 10,752 bytes,
which left a socket a seventh of its buffer as window (A499). So the first
port makes two pools (dpa_priv_bp_probe()): a standard class sized for a
standard frame behind the board's receive headroom, carved from the page
fragment cache and charged at most 3 KiB, and a jumbo class for the largest
frame; FMan takes each frame into the smallest buffer that holds it whole
(dpaa_eth_init_rx_port() gives the port both, and an end margin, which a seal
grows a frame into), and so does the storage profile cdx gives Wi-Fi egress
copies (dpa_add_virt_storage_profile()). The pools cdx's own pools borrow a
device from are found by size among a port's pools as devman records them
(get_eth_pool_info(), get_phys_port_poolinfo_bysize()): SEC's output pool and
the fragment pool, which take whole frames, have to find the jumbo pool. The
end margin's setters are FMan's own (FM_PORT_ConfigBufEndMargin(),
FM_VSP_ConfigBufEndMargin()); the FMan wrapper hands the margin to the port
and to the port's default storage profile, which stores what the port
receives once the port has profiles.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process
from _kernel_source import kernel_source

ROOT = Path(__file__).resolve().parents[2]
DPAA = Path("drivers/net/ethernet/freescale/sdk_dpaa")
FMAN = Path("drivers/net/ethernet/freescale/sdk_fman")
DEFINITION = r"^(?:\w[\w *]*\n)?(?:\w[^\n;]*?[\s*])?{}\s*\([^;]*?\)\s*\{{"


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


def definition(source, kind, name):
    match = re.search(rf"^{kind} {name} \{{.*?^\}};\n", source, re.M | re.S)
    assert match, f"{kind} {name}"
    return match.group(0)


def optional(source, name, extract):
    """What only a driver of size-classed pools defines."""
    try:
        return extract(source, name)
    except AssertionError:
        return ""


def test_each_consumer_gets_the_pools_a_frame_fits(tmp_path):
    kernel = kernel_source()
    header = (kernel / DPAA / "dpaa_eth.h").read_text()
    common_header = (kernel / DPAA / "dpaa_eth_common.h").read_text()
    eth = (kernel / DPAA / "dpaa_eth.c").read_text()
    common = (kernel / DPAA / "dpaa_eth_common.c").read_text()
    flib = (kernel / FMAN / "inc/flib/fsl_fman.h").read_text()
    port = (kernel / FMAN / "Peripherals/FM/Port/fm_port.c").read_text()
    sp = (kernel / FMAN / "Peripherals/FM/SP/fm_sp.c").read_text()
    vsp = (ROOT / "cdx/vsp_cfg.c").read_text()
    devman = (ROOT / "cdx/devman.c").read_text()
    ipsec = (ROOT / "cdx/dpa_ipsec.c").read_text()
    ipsec_header = (ROOT / "cdx/dpa_ipsec.h").read_text()
    ehash = (ROOT / "cdx/cdx_ehash.c").read_text()
    sizes = re.search(r"^#define DPA_BP_RAW_SIZE_STD\b.*?^#endif\n", header, re.M | re.S)
    assert sizes, "the Rx buffer sizes"
    classes = "DPA_BP_END_MARGIN" in header
    setters = (optional(port, "FM_PORT_ConfigBufEndMargin", function),
               optional(sp, "FM_VSP_ConfigBufEndMargin", function))
    pool_info = optional(devman, "get_eth_pool_info", function)
    (tmp_path / "dpaa_rx_pools_production.inc").write_text(
        "".join(macro(header, name) for name in (
            "DPA_TX_PRIV_DATA_SIZE", "dpa_get_rx_extra_headroom", "DPA_RX_PRIV_DATA_SIZE",
            "DPA_PARSE_RESULTS_SIZE", "DPA_TIME_STAMP_SIZE", "DPA_HASH_RESULTS_SIZE",
            "DPA_MAX_FD_OFFSET", "DPA_SKB_SIZE"))
        + "".join(optional(header, name, macro) for name in (
            "dpa_bp_size", "DPA_BP_SIZE", "DPA_BP_RAW", "dpa_bp_jumbo_size",
            "DPA_BP_END_MARGIN", "DPA_STD_FRM_LEN", "DPA_PRIV_BP_MAX"))
        + sizes.group()
        + definition(header, "struct", "dpa_buffer_layout_s")
        + function(header, "dpa_get_headroom") + function(header, "_dpa_bp_free_pf")
        + optional(header, "dpa_bp_std_size", function)
        + macro(common_header, "dpaa_eth_init_port")
        + (function(eth, "dpa_priv_bp_probe") if classes else "")
        + function(common, "dpaa_eth_init_rx_port")
        + macro(flib, "OFFSET_UNITS") + macro(flib, "MAX_EXT_BUFFER_OFFSET")
        + (("#define HAVE_PORT_END_MARGIN 1\n#define HAVE_VSP_END_MARGIN 1\n" + "".join(setters))
           if all(setters) else "")
        + function(vsp, "dpa_add_virt_storage_profile")
        + (("#define HAVE_POOL_INFO 1\n" + pool_info) if pool_info else "")
        + function(devman, "get_phys_port_poolinfo_bysize")
        + macro(ipsec_header, "IPSEC_BUFSIZE") + macro(ehash, "CDX_FRAG_BUFF_SIZE")
        + macro(ipsec, "CDX_MAX_SG_BUFF_SIZE"))
    binary = tmp_path / "dpaa_rx_pools"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-Wno-sign-compare", "-Wno-unused-function",
        "-Wno-missing-field-initializers", "-fsanitize=address,undefined", "-fno-pie",
        "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("dpaa_rx_pools.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=60, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DPAA receive pools: every case holds" in result.stdout, result.stdout


def test_the_fman_wrapper_hands_the_end_margin_on():
    """fm_set_rx_port_params() keeps the end margin the driver asks for; the
    port's configuration sets it before FM_PORT_Init(), for a receive port;
    and a port with storage profiles stores what it receives by its default
    one, whose end margin is set before FM_VSP_Init()."""
    wrapper = (kernel_source() / FMAN / "src/wrapper/lnxwrp_fm_port.c").read_text()
    assert re.search(r"->rxBufEndMargin\s*=\s*params->buf_end_margin;",
                     function(wrapper, "fm_set_rx_port_params"))
    init = wrapper[wrapper.index("static t_Error InitFmPortDev("):]
    init = init[:init.index("FM_PORT_Init(p_LnxWrpFmPortDev->h_Dev)")]
    call = re.search(r"if \(\(\(p_LnxWrpFmPortDev->settings\.param\.portType ==\s*"
                     r"e_FM_PORT_TYPE_RX_10G\)\s*\|\|\s*\(p_LnxWrpFmPortDev->settings\.param\."
                     r"portType ==\s*e_FM_PORT_TYPE_RX\)\)\s*&& p_LnxWrpFmPortDev->rxBufEndMargin\)"
                     r"\s*\{[^}]*FM_PORT_ConfigBufEndMargin\(p_LnxWrpFmPortDev->h_Dev,\s*"
                     r"p_LnxWrpFmPortDev->rxBufEndMargin\)", init)
    assert call, "the receive port's end margin is not configured before FM_PORT_Init()"
    adv = wrapper[wrapper.index("static t_Error CheckNSetFmPortAdvArgs"):]
    adv = adv[:adv.index("FM_VSP_Init(p_LnxWrpFmPortDev->h_DfltVsp)")]
    assert re.search(r"FM_VSP_ConfigBufEndMargin\(p_LnxWrpFmPortDev->h_DfltVsp,\s*"
                     r"p_LnxWrpFmPortDev->rxBufEndMargin\)", adv), (
        "the default storage profile's end margin is not configured before FM_VSP_Init()")
