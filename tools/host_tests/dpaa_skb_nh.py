"""The DPAA transmit path's walk to a frame's IP header, compiled from the SDK.

dpa_get_skb_nh() (production code, sdk/linux's dpaa_eth_sg.c, which every
line's tree overlays unchanged) steps over VLAN tags and PPPoE session headers
to the IPv4 or IPv6 header, which the outbound IPsec submit rewrites in place
and the CEETM DSCP map reads. It reads only the frame's linear data, gives up
past a fixed depth of tags, and finds a header only when the whole fixed IP
header is there; frames are allocated to their exact length, so a read past
one is an AddressSanitizer report.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
SG = ROOT / "sdk/linux/drivers/net/ethernet/freescale/sdk_dpaa/dpaa_eth_sg.c"


def function(source, name):
    match = re.search(r"^\w[^\n;]*\b" + name + r"\s*\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def test_walk_stays_in_the_frame(tmp_path):
    source = SG.read_text()
    defines = re.findall(r"^#define (?:ETH|VLAN|PPPOE)_HDR_SIZE\b.*$|^#define DPA_SKB_NH_\w+.*$",
                         source, re.M)
    (tmp_path / "dpaa_skb_nh_production.inc").write_text(
        "\n".join(defines) + "\n" + function(source, "dpa_get_skb_nh"))
    binary = tmp_path / "dpaa_skb_nh"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-parameter", "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("dpaa_skb_nh.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DPAA network header walk: every case holds" in result.stdout, result.stdout


def test_ipsec_submit_fails_without_a_header():
    """The outbound IPsec submit takes its failure path -- the frame dropped
    and counted, not handed to SEC, and said in a rate-limited line --
    whenever the walk finds no header, the second walk after skb_cow_head()
    included; the CEETM path reads the header only when there is one."""
    source = re.sub(r"/\*.*?\*/", "", SG.read_text(), flags=re.S)
    submit = function(source, "__dpaa_submit_outb_pkt_to_SEC")
    walks = re.findall(r"skb_nh = dpa_get_skb_nh\(skb, &l3_proto, &l3_offset\);\s*"
                       r"if \(!skb_nh\) \{\s*net_err_ratelimited\([^;]*\);\s*"
                       r"err = -EINVAL;\s*goto sec_submit_failed;\s*\}",
                       submit)
    assert len(walks) == submit.count("dpa_get_skb_nh(") == 2, submit
    failed = submit[submit.index("sec_submit_failed:"):]
    assert re.match(r"sec_submit_failed:\s*dev_core_stats_tx_dropped_inc\(net_dev\);\s*"
                    r"kfree_skb\(skb\);\s*return err;", failed), failed
    xmit = function(source, "__cpe_fp_tx")
    assert re.search(r"skb_nh = dpa_get_skb_nh\(skb, &l3_proto, &l3_offset\);\s*if \(skb_nh\)", xmit)
