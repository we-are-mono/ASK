"""The IPv6 extension header walks stop at IP6_MAX_EXT_HDRS_CNT (A549).

Upstream 3744b0964d52 bounds ipv6_skip_exthdr(), ipv6_find_hdr(),
ip6_tnl_parse_tlv_enc_lim() and ip6_protocol_deliver_rcu() by a count, not
by the packet's length alone: 6.18 has it since 6.18.66, and the 6.12 series carries it
as 000. ipv6_skip_exthdr() is compiled from the line's kernel tree over a
modelled skb; the others are read for the same bound.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process
from _host_flowtable import function
from _kernel_source import kernel_source


def test_extension_header_walks_are_bounded(tmp_path):
    kernel = kernel_source()
    ipv6 = (kernel / "include/net/ipv6.h").read_text()
    core = (kernel / "net/ipv6/exthdrs_core.c").read_text()
    limit = re.search(r"^#define IP6_MAX_EXT_HDRS_CNT\s+\d+$", ipv6, re.M)
    assert limit, "include/net/ipv6.h defines no IP6_MAX_EXT_HDRS_CNT"
    (tmp_path / "exthdr_types.inc").write_text(limit.group() + "\n")
    (tmp_path / "exthdr_production.inc").write_text(
        function(core, "ipv6_ext_hdr") + function(core, "ipv6_skip_exthdr"))
    binary = tmp_path / "ipv6_exthdr_limit"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-I", str(tmp_path),
        str(Path(__file__).with_name("ipv6_exthdr_limit.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "abort_on_error=1", "UBSAN_OPTIONS": "halt_on_error=1",
    })

    bound = "exthdr_cnt++ >= IP6_MAX_EXT_HDRS_CNT"
    assert bound in function(core, "ipv6_find_hdr")
    tunnel = (kernel / "net/ipv6/ip6_tunnel.c").read_text()
    assert bound in function(tunnel, "ip6_tnl_parse_tlv_enc_lim")
    deliver = function((kernel / "net/ipv6/ip6_input.c").read_text(), "ip6_protocol_deliver_rcu")
    assert bound in deliver and "IPV6_TOO_MANY_EXTHDRS" in deliver
