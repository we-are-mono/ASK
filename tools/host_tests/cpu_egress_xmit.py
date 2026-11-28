"""What a CPU egress -- a WireGuard device, a Wi-Fi VAP -- is handed of a packet
its entry enqueued whole: what Linux's own forwarding would hand it.

A CPU egress's entry fragments nothing (FRAG_DISABLE, create_enque_hm()): the
microcode's fragments would wait in the queues the CPU drains, which bound
frames, not the fragmenter's 512 buffers (A455). So a TCP segment above the
device's MTU without DF reaches the CPU whole, and cdx_cpu_egress_xmit()
(cdx/cdx_ehash.c) fragments it as ip_do_fragment() does for a packet Linux
forwards, through the kernel's own ip_frag_init() and ip_frag_next(): each
fragment the device's MTU at most, the Ethernet header the entry wrote in front
of each for a VAP. What Linux would answer instead -- DF, IP options, IPv6 --
is kept for Linux before it gets there (the entry's DF check, the parser,
admission); one that slips past an MTU change is dropped, counted, never cut.
Compiled with WireGuard's slow path (cdx_wg_seal_slow(),
cdx/cdx_wg.c) and the VAP's (vwd_send_to_vap(), cdx/dpa_wifi.c), and the two
fragmenting helpers from the patched kernel tree (net/ipv4/ip_output.c).
"""

import os
from pathlib import Path
import re

from ask_orch.process import run_process
from _host_flowtable import ROOT, function
from _host_pppoe_hm import declaration
from _kernel_source import kernel_source


def test_cpu_egress_fragments_as_linux_forwards(tmp_path):
    ehash = (ROOT / "cdx/cdx_ehash.c").read_text()
    wg = (ROOT / "cdx/cdx_wg.c").read_text()
    wifi = (ROOT / "cdx/dpa_wifi.c").read_text()
    output = (kernel_source() / "net/ipv4/ip_output.c").read_text()
    ip = (kernel_source() / "include/net/ip.h").read_text()
    pc = re.search(r"^struct cdx_wg_dev_pc \{.*?^\};\n", wg, re.M | re.S)
    assert pc, "struct cdx_wg_dev_pc"
    (tmp_path / "cpu_egress_kernel.inc").write_text(
        declaration(ip, "ip_frag_state")
        + function(output, "ip_copy_metadata") + function(output, "ip_frag_init")
        + function(output, "ip_frag_next"))
    (tmp_path / "cpu_egress_types.inc").write_text(pc.group())
    (tmp_path / "cpu_egress_production.inc").write_text(
        function(ehash, "cdx_cpu_egress_xmit") + function(wg, "cdx_wg_seal_slow")
        + function(wifi, "vwd_send_to_vap"))
    binary = tmp_path / "cpu_egress_xmit"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("cpu_egress_xmit.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "a CPU egress is handed what Linux's forwarding hands it" in result.stdout
