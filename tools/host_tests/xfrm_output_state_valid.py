"""xfrm_output() hands SEC only a live state's frames, compiled from the
patched tree (kernel patch 040).

A packet-offloaded state's frame goes on to SEC by the state it carries, and
neither way there checks the state again: transport mode passes through
xfrm_output_one(), which skips a packet-offloaded state's checks, and tunnel
mode goes straight to the device. So a frame on a bundle cached before its
state was deleted would be encrypted under a state being torn down (A447).
xfrm_output() refuses it first, as the software transform does: dropped and
counted as XfrmOutStateInvalid. A state that is not packet-offloaded is passed
on to the software transform, whose own check refuses it.
"""

from ask_orch.process import run_process

import os
from pathlib import Path
import re

from _host_qos_lifecycle import function
from _kernel_source import kernel_source


def test_xfrm_output_refuses_a_dead_offloaded_state(tmp_path):
    kernel = kernel_source()
    text = (kernel / "net/xfrm/xfrm_output.c").read_text()
    snmp = (kernel / "include/uapi/linux/snmp.h").read_text()
    (tmp_path / "xfrm_output_mib.inc").write_text(
        re.search(r"^enum\s*\{\s*LINUX_MIB_XFRMNUM = 0,.*?^\};", snmp, re.S | re.M).group()
        + "\n")
    (tmp_path / "xfrm_output_state_valid.inc").write_text(function(text, "xfrm_output"))
    binary = tmp_path / "xfrm_output_state_valid"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("xfrm_output_state_valid.c")),
        "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
