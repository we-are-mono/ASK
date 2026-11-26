"""netpoll against the DPAA port, compiled from the kernel.

OpenWrt's kmod-netconsole turns on CONFIG_NET_POLL_CONTROLLER (A479), and
every ASK build polls each QMan portal from the portal's own NAPI
(CONFIG_FSL_ASK_QMAN_PORTAL_NAPI). netpoll then calls the port's NAPI poll
with a budget of 0 on every CPU's NAPI, scheduled or not, and the port's poll
controller if it has one; each reached a portal that is another CPU's, or
not yet set. The poll (dpaa_eth_poll(), production code) has to leave the
portal alone at a budget of 0, and the controller must not be compiled in
under the portal's NAPI, as the preprocessor sees the driver's guards.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process
from _kernel_source import kernel_source

SDK = Path("drivers/net/ethernet/freescale/sdk_dpaa")
OPTIONS = ["-DCONFIG_NET_POLL_CONTROLLER", "-DCONFIG_FSL_ASK_QMAN_PORTAL_NAPI"]


def function(source, name):
    match = re.search(r"^\w[^\n;]*\b" + name + r"\s*\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def guard(lines, pattern):
    """The preprocessor condition the first line matching `pattern` sits
    under: the nearest #if above it."""
    at = next(i for i, line in enumerate(lines) if re.search(pattern, line))
    return next(line for line in reversed(lines[:at]) if line.startswith("#if"))


def test_netpoll_leaves_the_portals_alone(tmp_path):
    source = (kernel_source() / SDK / "dpaa_eth.c").read_text()
    lines = source.splitlines()
    for what, pattern in (("the controller", r"^static void dpaa_eth_poll_controller\("),
                          ("its netdev op", r"\.ndo_poll_controller\s*=")):
        probe = tmp_path / "guard.c"
        probe.write_text(f"{guard(lines, pattern)}\ncompiled_in\n#endif\n")
        result = run_process([os.environ.get("HOSTCC", "cc"), "-E", "-P", *OPTIONS, str(probe)],
                             text=True, capture_output=True, check=True)
        assert "compiled_in" not in result.stdout, (
            f"{what} is compiled in under CONFIG_FSL_ASK_QMAN_PORTAL_NAPI")

    (tmp_path / "dpaa_netpoll_production.inc").write_text(function(source, "dpaa_eth_poll"))
    binary = tmp_path / "dpaa_netpoll"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-parameter", "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("dpaa_netpoll.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DPAA netpoll: every case holds" in result.stdout, result.stdout
