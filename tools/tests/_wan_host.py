"""The WAN host as a peer of the DUT: its commands, its interface toward the
DUT, and the checksum of the frames it builds by hand."""

import json
import os
import struct
import subprocess

import pytest


def host(*argv):
    """A command on this host, the WAN host."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result.stdout


def inject_interface():
    """The WAN host's interface toward the DUT: ASK_WAN_INJECT_IF, or the one
    holding the WAN traffic endpoint."""
    configured = os.environ.get("ASK_WAN_INJECT_IF")
    if configured:
        return configured
    endpoint = os.environ.get("ASK_WAN_IPERF_IP", "")
    for link in json.loads(host("ip", "-j", "-4", "addr")):
        if any(a.get("local") == endpoint for a in link["addr_info"]):
            return link["ifname"]
    pytest.fail("set ASK_WAN_INJECT_IF to the WAN host's interface toward the DUT")


def checksum(data: bytes) -> int:
    """The Internet checksum (RFC 1071) of `data`."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF
