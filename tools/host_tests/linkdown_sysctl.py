"""A change to ignore_routes_with_linkdown is announced as a route change (A546).

Every lookup reads the setting as it runs, so a change to it moves the
lookups whose routes have their link down, yet devinet_conf_proc() and
addrconf_fixup_linkdown() told only user space (RTM_NEWNETCONF), and
inet_set_link_af() no one, and a flowtable driver kept forwarding where
lookups no longer went. Patch 140 has each raise its family's route netevent
for the whole family once every cached route is invalid, when the value
lookups read changes. Compiled from the line's kernel tree, over a modelled
namespace.
"""

from ask_orch.process import run_process
import os
import re
from pathlib import Path

from _host_flowtable import function
from _kernel_source import kernel_source


def _optional(source, name):
    return function(source, name) if f"{name}(" in source else ""


def test_linkdown_setting_is_announced(tmp_path):
    kernel = kernel_source()
    devinet = (kernel / "net/ipv4/devinet.c").read_text()
    addrconf = (kernel / "net/ipv6/addrconf.c").read_text()
    uapi = (kernel / "include/uapi/linux/ip.h").read_text()
    # The setting's index, and every other's, as the line numbers them.
    start = re.search(r"^enum\s*\{\s*IPV4_DEVCONF_FORWARDING=1,", uapi, re.M).start()
    (tmp_path / "linkdown_types.inc").write_text(uapi[start:uapi.index("};", start) + 3])
    (tmp_path / "linkdown_production.inc").write_text(
        _optional(devinet, "devinet_linkdown_changed")
        # An interface's value set by RTM_SETLINK, IFLA_INET_CONF, rather
        # than by its sysctl. IPv6's IFLA_INET6_CONF is not settable.
        + function(devinet, "inet_set_link_af")
        + function(devinet, "devinet_conf_proc")
        + function(addrconf, "addrconf_linkdown_change")
        + _optional(addrconf, "addrconf_linkdown_changed")
        + function(addrconf, "addrconf_fixup_linkdown"))
    binary = tmp_path / "linkdown_sysctl"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("linkdown_sysctl.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
