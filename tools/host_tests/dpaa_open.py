"""A DPAA netdev's open, through the MAC's start and into phy_start().

An open that fails -- a port its owner holds fenced, a MAC that will not
start -- leaves NAPI off, the PHY let go and every port disabled, and answers
with an errno, so that the next open works once the port may start.
"""

import os
from pathlib import Path
import re
import sys

import pytest

from ask_orch import kernel_line
from ask_orch.process import run_process
from _kernel_source import kernel_source

FREESCALE = Path("drivers/net/ethernet/freescale")


def function(source, name):
    # The SDK's wrapper puts a space before the parameter list.
    match = re.search(r"^(?:static )?\w[^\n]*\b" + name + r"\s*\([^;]*?\)\s*\{", source, re.M)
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


def run_open(tmp_path, source, *args):
    kernel = source / FREESCALE
    errors = (kernel / "sdk_fman/inc/error_ext.h").read_text()
    wrapper = (kernel / "sdk_fman/src/wrapper/lnxwrp_fm.c").read_text()
    memac = (kernel / "sdk_fman/inc/flib/fsl_fman_memac.h").read_text()
    mac = (kernel / "sdk_dpaa/mac.h").read_text()
    api = (kernel / "sdk_dpaa/mac-api.c").read_text()
    common = (kernel / "sdk_dpaa/dpaa_eth_common.c").read_text()
    eth = (kernel / "sdk_dpaa/dpaa_eth.c").read_text()
    (tmp_path / "dpaa_open_production.inc").write_text(
        macro(errors, "ERROR_CODE") + macro(errors, "GET_ERROR_TYPE")
        + macro(memac, "MEMAC_IEVNT_LOC_FAULT") + macro(memac, "MEMAC_IEVNT_REM_FAULT")
        + macro(memac, "MEMAC_IEVNT_MGI")
        + macro(mac, "for_each_port_device")
        + "".join(function(wrapper, name) for name in (
            "fm_port_enable", "fm_port_disable", "fm_port_enable_rx_l4csum",
            "fm_port_suspend", "fm_port_resume"))
        + function(api, "start") + function(api, "stop")
        + function((kernel / "sdk_dpaa/mac.c").read_text(), "fm_mac_xgmii_ready")
        + "".join(function(common, name) for name in (
            "dpa_sfp_present", "dpa_sfp_set_carrier", "dpa_sfp_poll", "dpa_start", "dpa_stop"))
        + function(eth, "dpa_eth_priv_start"))
    binary = tmp_path / "dpaa_open"
    # Keep non-PIE and leak detection on the Linux runner.
    linux = sys.platform == "linux"
    # The kernel builds without -Wsign-compare, which the SDK's port loop
    # (an int against ARRAY_SIZE()) would otherwise trip.
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-sign-compare", "-fsanitize=address,undefined",
        *(["-fno-pie", "-no-pie"] if linux else []),
        "-I", str(tmp_path),
        str(Path(__file__).with_name("dpaa_open.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary), *args], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": f"detect_leaks={int(linux)}:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def test_failed_open_unwinds(tmp_path):
    assert "DPAA failed opens unwind: passed" in run_open(tmp_path, kernel_source())


@pytest.mark.parametrize("port, carrier", [("fixed", "up"), ("sfp", "down"), ("in-band", "up")])
def test_carrier_at_phy_start(tmp_path, port, carrier):
    """Start a fixed-rate cage down until presence and PCS link are known.
    Preserve carrier on ordinary fixed links and ports with in-band status."""
    # Both kernel lines overlay these SDK files unchanged.
    assert run_open(tmp_path, kernel_line.sdk(), port).strip() == carrier


@pytest.mark.parametrize("scenario, states", [
    ("sfp-link", ["down", "down", "up", "down"]),
    ("sfp-fault", ["down", "down", "down", "up", "down", "up", "down", "up"]),
    ("sfp-rebind", ["down", "down", "up"]),
    ("sfp-retry", ["down", "up", "up", "down", "up"]),
    ("sfp-close", ["down", "up", "down"]),
])
def test_sfp_carrier(tmp_path, scenario, states):
    assert run_open(tmp_path, kernel_line.sdk(), scenario).splitlines() == states
