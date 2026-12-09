"""The offline port driver's table of enabled ports, compiled from
sdk_dpaa/offline_port.c: a device name whose indices are past the table is
refused both where probe records a port and where cdx looks one up."""

from ask_orch.process import run_process

import os
import re
from pathlib import Path

from _host_policer import function as lift

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "sdk/linux/drivers/net/ethernet/freescale/sdk_dpaa/offline_port.c"


def test_offline_port_table_bounds(tmp_path):
    source = SOURCE.read_text()
    table = re.search(r"^static struct fman_offline_port_info offline_port_info\[.*?\];$",
                      source, re.M)
    assert table
    (tmp_path / "offline_port_info.inc").write_text(
        table.group(0) + "\n"
        + "".join(lift(source, name) for name in (
            "oh_port_info_slot", "oh_port_driver_get_port_info", "oh_port_register_info")))
    binary = tmp_path / "offline_port_info"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("offline_port_info.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30,
                         env={**os.environ, "ASAN_OPTIONS": "abort_on_error=1",
                              "UBSAN_OPTIONS": "halt_on_error=1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "offline port table" in result.stdout
