"""The report of a frame left on an offline port's own queue, compiled from cdx.

The IPsec and Wi-Fi offline ports' default and error queue callbacks
(production code, cdx/devoh.c) log a frame no owner took by its descriptor
alone: none of the frame's bytes, which on the IPsec port are decrypted
traffic, and no parse result, which the buffer need not hold for this frame.
Its buffer goes back to its pool only when the descriptor names a pool and an
address. The harness gives them frames whose buffers carry a marker
throughout, as an earlier frame's bytes would, and reads the log and the
release back.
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
    production = "".join(function(devoh, name) for name in (
        "ofport_rx_report", "ofport_rx_drop", "ofport_rx_defa", "ofport_rx_err"))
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
