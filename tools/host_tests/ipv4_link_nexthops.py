"""IPv4's nexthop sync says which nexthops it gives back to lookups (patch 140).

fib_sync_up() reports every nexthop it clears a flag on with
FIB_EVENT_NH_ADD, a carrier coming back as much as a device or its address
coming back, and the notifier sees the flags only after the clearing. A
link-down flag that the device does not ignore was never read by a lookup, so
a flowtable driver that treated every such report as a revival retired every
IPv4 flow on each carrier return (A511). The report now says whether lookups
passed the nexthop over until then. Compiled from the line's kernel tree, over
a modelled FIB.
"""

from ask_orch.process import run_process
import os
import re
from pathlib import Path

from _host_flowtable import function
from _kernel_source import kernel_source


def test_link_transitions_report_revivals(tmp_path):
    kernel = kernel_source()
    source = (kernel / "net/ipv4/fib_semantics.c").read_text()
    header = (kernel / "include/net/ip_fib.h").read_text()
    # The multipath iterations, which the file defines first.
    iterate = "".join(re.search(r"^#define " + name + r"\(fi\) \{.*?[^\\]\n", source,
                                re.M | re.S).group()
                      for name in ("for_nexthops", "change_nexthops"))
    # A multipath route's shares (fib_rebalance()), which multipath lookups
    # pick a member by, are the real ones.
    names = ["fib_rebalance", "call_fib_nh_notifiers", "fib_sync_down_dev", "fib_sync_up"]
    if "fib_notify_rebalanced(" in source:
        names.insert(1, "fib_notify_rebalanced")
    if "fib_nh_passed_over(" in source:
        names.insert(0, "fib_nh_passed_over")
    (tmp_path / "ipv4_link_production.inc").write_text(
        re.search(r"^struct fib_nh_notifier_info \{.*?^\};\n", header, re.M | re.S).group()
        + iterate + "#define endfor_nexthops(fi) }\n"
        + "".join(function(source, name) for name in names))
    binary = tmp_path / "ipv4_link_nexthops"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("ipv4_link_nexthops.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
