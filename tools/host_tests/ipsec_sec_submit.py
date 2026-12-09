"""How the DPAA driver hands a packet-offloaded frame to SEC, compiled from
the driver.

SEC takes the IP header length, the next-header offset and the next header
from DPOVRD instead of from the SA's PDB whenever the override bit is set, so
that value decides what a frame is encrypted as: a tunnel's names the inner
protocol, a transport SA's has to describe the frame's own IP header. And the
submit's answer decides what the port counts: `tx toenc` for a frame SEC was
given, a transmit drop for one freed instead.
"""

from ask_orch.process import run_process

import os
import re
from pathlib import Path

from _host_qos_lifecycle import (function)
from _kernel_source import (kernel_source)

# The header sizes, the DPOVRD values and the parser's reach the submits use,
# wherever the driver keeps them: by name, not by the span of text they share.
DEFINES = ("ETH_HDR_SIZE", "VLAN_HDR_SIZE", "PPPOE_HDR_SIZE", "ETHHDR_MACEND_OFFSET",
           "DPOVRD_ENABLE", "DPOVRD_TUNNEL_DECAP_LEN", "DPA_IPSEC_PARSE_REACH",
           "DPA_IPSEC_TRANSPORT_HDR_MAX", "DPA_SKB_NH_MAX_TAGS")


def defines(source):
    found = []
    for name in DEFINES:
        match = re.search(rf"^#define {name}\b(?:[^\n]*\\\n)*[^\n]*\n", source, re.M)
        assert match, name
        found.append(match.group(0))
    return "".join(found)


def definition(source, name):
    """A function by name, whatever its return type: the first line opening
    with an identifier that names it and opens a body."""
    match = re.search(r"^\w[^\n;]*\b" + name + r"\s*\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def test_ipsec_sec_submit(tmp_path):
    kernel = kernel_source()
    source = (kernel / "drivers/net/ethernet/freescale/sdk_dpaa/dpaa_eth_sg.c").read_text()
    # The header sizes, the L3 finder, the DPOVRD choice and the submit.
    (tmp_path / "ipsec_sec_submit.inc").write_text(
        defines(source) + "".join(definition(source, name) for name in (
            "dpa_get_skb_nh", "dpa_ipsec_transport_dpovrd", "dpa_ipsec_dpovrd",
            "__dpaa_submit_outb_pkt_to_SEC", "dpaa_submit_outb_pkt_to_SEC")))
    binary = tmp_path / "ipsec_sec_submit"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("ipsec_sec_submit.c")),
        "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_ipsec_inbound_submit_device(tmp_path):
    """Which frames the driver hands SEC on the way in, by the device they
    reached the stack on.

    xfrm_input() finds a packet-offloaded state by address and SPI and asks
    the driver to submit whatever arrived, on a bridge or a veth as readily
    as on a port, and the submit borrows the device's private area as a
    DPAA port's. The state's own port, or a VLAN or PPPoE session over it, is
    submitted as before; anything else, another port included, is given back
    untouched, for xfrm_input() to drop. Every device that is not a port
    keeps its private area on an unreadable page, so borrowing it fails the
    run.

    A transport SA's frame is described to SEC as the stack found it: its IP
    header up to ESP, options and extension headers included, and the byte
    naming ESP. ESP anywhere the SA's would not be, and a header longer than
    the IPsec offline port reliably parses past, go back untouched. A tunnel
    SA's frame gives SEC everything ahead of ESP to strip, the UDP header of
    ESP-in-UDP included, up to the twelve bits SEC takes, if it came in UDP
    exactly when its state has an encapsulation.
    """
    kernel = kernel_source()
    source = (kernel / "drivers/net/ethernet/freescale/sdk_dpaa/dpaa_eth_sg.c").read_text()
    (tmp_path / "ipsec_inbound_submit.inc").write_text(
        # The header sizes and the parser's reach the DPOVRD value is bound by.
        defines(source)
        + function(source, "dpa_ipsec_transport_dpovrd")
        + function(source, "dpa_netdev_is_dpaa_port")
        + function(source, "dpa_inb_port_ok")
        + function(source, "dpa_ipsec_inb_dpovrd")
        + function(source, "__dpaa_submit_inb_pkt_to_SEC")
        + function(source, "dpaa_submit_inb_pkt_to_SEC"))
    binary = tmp_path / "ipsec_inbound_submit"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("ipsec_inbound_submit.c")),
        "-o", str(binary),
    ], check=True)
    # The harness reports a touch of the guard page itself, by name.
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1:handle_segv=0",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
