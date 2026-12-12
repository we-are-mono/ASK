"""What a DUT capture's read counts (tools/tests/_dut_capture.py): the script
the DUT runs over a savefile, run here over savefiles written to its format.
Every packet held whole is counted, and SYN, FIN and RST among TCP segments
through VLAN tags, over IPv4 and IPv6; a packet the capture was still writing
is not, nor the flags of a later IPv4 fragment or of UDP."""

import json
import struct
import subprocess
import sys

import pytest

from _dut_capture import COUNT, COUNTS, SNAPLEN


def _ethernet(kind, payload, tags=0):
    head = b"\x02" * 6 + b"\x04" * 6
    for _ in range(tags):
        head += b"\x81\x00" + struct.pack("!H", 100)
    return head + kind + payload


def _ipv4(proto, payload, fragment=0, options=b""):
    return struct.pack("!BBHHHBBH4s4s", 0x45 + len(options) // 4, 0, 20 + len(options) + len(payload),
                       0, fragment, 64, proto, 0,
                       b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02") + options + payload


def _ipv6(proto, payload):
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), proto, 64,
                       b"\xfd" + b"\x00" * 15, b"\xfd" + b"\x00" * 14 + b"\x01") + payload


def _tcp(flags):
    return struct.pack("!HHIIBBHHH", 5201, 40000, 1, 0, 5 << 4, flags, 1024, 0, 0)


def _savefile(path, frames, order, truncated=None, magic=0xa1b2c3d4):
    data = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, SNAPLEN, 1)
    for frame in frames:
        kept = frame[:SNAPLEN]
        data += struct.pack(order + "IIII", 1, 0, len(kept), len(frame)) + kept
    if truncated:
        data += struct.pack(order + "IIII", 1, 0, len(truncated), len(truncated)) + truncated[:10]
    path.write_bytes(data)


@pytest.mark.parametrize("magic", [0xa1b2c3d4, 0xa1b23c4d], ids=["microseconds", "nanoseconds"])
@pytest.mark.parametrize("order", ["<", ">"], ids=["little-endian", "big-endian"])
def test_capture_counts(tmp_path, order, magic):
    frames = [
        _ethernet(b"\x08\x00", _ipv4(6, _tcp(0x02))),                       # SYN
        _ethernet(b"\x08\x00", _ipv4(6, _tcp(0x11))),                       # FIN ACK
        _ethernet(b"\x08\x00", _ipv4(6, _tcp(0x04)), tags=2),               # RST, QinQ
        _ethernet(b"\x86\xdd", _ipv6(6, _tcp(0x03)), tags=1),               # SYN FIN
        _ethernet(b"\x08\x00", _ipv4(17, b"\x00" * 8 + b"\x02" * 20)),      # UDP
        _ethernet(b"\x08\x00", _ipv4(6, _tcp(0x02), fragment=100)),         # later fragment
        _ethernet(b"\x08\x00", _ipv4(6, _tcp(0x10) + b"\x00" * 400)),       # ACK, cut to snaplen
        _ethernet(b"\x08\x00", _ipv4(6, _tcp(0x04), options=b"\x01" * 8)),  # RST, IP options
    ]
    path = tmp_path / "capture.pcap"
    _savefile(path, frames, order, truncated=_ethernet(b"\x08\x00", _ipv4(6, _tcp(0x04))),
              magic=magic)
    result = subprocess.run([sys.executable, "-I", "-c", COUNT.replace("PATH", repr(str(path)))],
                            capture_output=True, text=True, timeout=30, check=True)
    counts = json.loads(COUNTS.search(result.stdout).group(1))
    assert counts == {"packets": 8, "syn": 2, "fin": 2, "rst": 2}, counts
    # An empty savefile, the capture just attached: nothing.
    path.write_bytes(b"")
    result = subprocess.run([sys.executable, "-I", "-c", COUNT.replace("PATH", repr(str(path)))],
                            capture_output=True, text=True, timeout=30, check=True)
    assert json.loads(COUNTS.search(result.stdout).group(1))["packets"] == 0
