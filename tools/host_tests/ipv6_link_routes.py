"""IPv6's link sync reports the route changes lookups see (patch 140).

fib6_ifdown() and fib6_ifup() mark nexthops in place on carrier loss and
return, and on a multipath member's device going down or up; they delete
nothing, so no route event came of them, and a flowtable driver kept
forwarding to where lookups no longer went. Compiled from the line's kernel
tree, over a modelled FIB.
"""

from ask_orch.process import run_process
import os
import re
from pathlib import Path

from _host_flowtable import function
from _kernel_source import kernel_source


def test_link_transitions_report_routes(tmp_path):
    source = (kernel_source() / "net/ipv6/route.c").read_text()
    header = (kernel_source() / "include/net/ip6_route.h").read_text()
    # The rebalance the sync runs is the line's own, as is what decides which
    # routes are members of one multipath route.
    names = ["rt6_multipath_first_sibling", "rt6_is_dead", "rt6_multipath_total_weight",
             "rt6_upper_bound_set", "rt6_multipath_upper_bound_set", "rt6_multipath_rebalance",
             "fib6_ifup", "rt6_multipath_uses_dev", "rt6_multipath_flush",
             "rt6_multipath_dead_count", "rt6_multipath_nh_flags_set", "fib6_ifdown"]
    (tmp_path / "ipv6_link_production.inc").write_text(
        re.search(r"^struct arg_netdev_event \{.*?^\};\n", source, re.M | re.S).group()
        + function(header, "rt6_qualify_for_ecmp")
        + "".join(function(source, name) for name in names))
    binary = tmp_path / "ipv6_link_routes"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("ipv6_link_routes.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
