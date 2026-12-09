"""The report of a frame left on an offline port's own queue, compiled from cdx.

ofport_rx_report() (production code, cdx/devoh.c) logs a frame no owner took
on the IPsec or Wi-Fi offline port: its descriptor and the parser's summary of
it, and none of the frame's bytes, which on the IPsec port are decrypted
traffic. The harness gives it frames whose payload, and whatever lies between
the parse result and the payload, carry a marker, and reads the log back.
"""

import os
import re
from pathlib import Path

from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]


def function(source, name):
    match = re.search(r"^\w[^\n;]*\b" + name + r"\s*\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def test_report_logs_no_frame_bytes(tmp_path):
    devoh = (ROOT / "cdx/devoh.c").read_text()
    eth = (ROOT / "sdk/linux/drivers/net/ethernet/freescale/sdk_dpaa/dpaa_eth.h").read_text()
    production = re.search(r"^#define DPA_TX_PRIV_DATA_SIZE\b.*$", eth, re.M).group(0) + "\n"
    production += function(devoh, "ofport_rx_report")
    (tmp_path / "ofport_rx_report_production.inc").write_text(production)
    binary = tmp_path / "ofport_rx_report"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-parameter", "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("ofport_rx_report.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "offline port report: every case holds" in result.stdout, result.stdout
