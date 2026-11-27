"""Which frames WireGuard's upload seals where they lie, compiled from cdx.

The seal (cdx_wg_seal()) reads and rewrites a frame as one buffer and sends
its FD on with the format it arrived in. A scatter/gather frame would have
its table sealed as if it were the frame, and the port would then read the
rewritten entries as the addresses of buffers to send. No such frame reaches
a seal queue today; one that did is dropped, counted, by the slow path
(cdx_wg_seal_slow()), as the receive side declines one before its raw
forward.
"""

import os
from pathlib import Path

from ask_orch.process import run_process
from _host_flowtable import ROOT, function

SOURCE = ROOT / "cdx/cdx_wg.c"


def test_only_a_contiguous_frame_is_sealed(tmp_path):
    source = SOURCE.read_text()
    (tmp_path / "wireguard_seal_format_production.inc").write_text(
        function(source, "cdx_wg_seal") + function(source, "cdx_wg_seal_slow"))
    binary = tmp_path / "wireguard_seal_format"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("wireguard_seal_format.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "only a contiguous frame is sealed" in result.stdout
