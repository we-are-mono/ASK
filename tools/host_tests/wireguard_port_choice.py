"""Which ports WireGuard's fast path sends from, compiled from cdx.

The seal and the decrypted-inner forward ask cdx_wg_can_tx() of every frame
whether its egress port may take it straight onto the port's forwarding
queues. A port a hardware qdisc owns (cdx's HTB tree over CEETM, which marks
it with dpa_enable_ceetm()) sends from its class queues instead, and QMan
stops serving the channel the forwarding queues are on: such a port has to
keep its WireGuard frames on the slow path for as long as the tree is there,
or they wait on those queues until it goes (A457).

Those queues meet no qdisc and no tc filter either, and neither does a
steered datagram received from the port: a port tc runs something on in
software -- SQM's cake and its ifb, a police, a drop filter -- has to keep
the fast path off it, each way, and so does one nothing has said that of
lately: before the flowtable adapter's first tc sample, a port its last pass
did not note, and once the sample is dropped (A462). A netdev chain counts as
tc does: one on the port's egress keeps the seal off it, one on its ingress
other than the flowtable's own hook hands steered datagrams to its receive.
"""

import os
from pathlib import Path
import re

from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "cdx/cdx_wg.c"
HEADER = ROOT / "cdx/cdx_wg.h"
FUNCTIONS = ("cdx_wg_port_set", "cdx_wg_port", "cdx_wg_can_tx", "cdx_wg_rx_tc",
             "cdx_wg_tc_note", "cdx_wg_tc_publish", "cdx_wg_tc_forget")


def function(source, name):
    # The line has to begin with a word, the return type: a comment line that
    # names `foo()' would otherwise match and run on to the next definition.
    match = re.search(r"^(?:static )?\w[^\n]*\b" + name + r"\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def _code(source):
    """C source without its comments, which name functions too."""
    return re.sub(r"/\*.*?\*/", "", source, flags=re.S)


def test_wireguard_keeps_off_a_port_it_may_not_send_on(tmp_path):
    source = SOURCE.read_text()
    table = re.search(r"^#define CDX_WG_PORTS .*?^static unsigned long cdx_wg_tc_next = 1;\n",
                      source, re.M | re.S)
    assert table, "cdx_wg_ports and the tc answer's pass"
    bits = re.findall(r"^#define CDX_WG_TC_(?:TX|RX)\s.*$", HEADER.read_text(), re.M)
    assert len(bits) == 2, bits
    (tmp_path / "wireguard_port_choice_bits.inc").write_text("\n".join(bits) + "\n")
    (tmp_path / "wireguard_port_choice_production.inc").write_text(
        table.group() + "".join(function(source, name) for name in FUNCTIONS))
    binary = tmp_path / "wireguard_port_choice"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("wireguard_port_choice.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "keeps off a port tc or a netdev chain runs on" in result.stdout


def test_both_fast_paths_ask_the_port_choice():
    """The seal and the decrypted-inner forward are the two places cdx puts a
    WireGuard frame on a port's forwarding queues; both are handed the choice
    the first test proves."""
    source = _code(SOURCE.read_text())
    assert re.search(r"o->seal\(\s*dev,\s*cdx_wg_can_tx,", source), "seal"
    assert re.search(r"o->ft_raw\([^;]*\bcdx_wg_can_tx\b", source), "ft_raw"


def test_steered_datagrams_take_the_port_receive_under_tc():
    """A steered datagram is received from its port's queue, past the port's
    tc ingress: when tc runs something in software there, or nothing says it
    does not (cdx_wg_rx_tc(), proved by the first test), the frame goes to
    the port's own receive -- neither the raw forward nor WireGuard's receive
    takes it. So does one the router's prerouting and input hooks are not
    said to let through (cdx_wg_may_receive(), wireguard_rx_hooks.py), asked
    only when tc lets the frame by. A queue past its burst of refusals
    sends every frame that way before either is asked (A535)."""
    rx = _code(function(SOURCE.read_text(), "cdx_wg_rxq_rx"))
    asked = re.search(r"\b(\w+)\s*=\s*READ_ONCE\(q->quarantined\)\s*\|\|\s*"
                      r"cdx_wg_rx_tc\(\s*port\s*\)\s*\|\|\s*"
                      r"!cdx_wg_may_receive\(\s*q\s*\);", rx)
    assert asked, "cdx_wg_rx_tc(port) || !cdx_wg_may_receive(q)"
    flag = asked.group(1)
    assert re.search(r"if\s*\(\s*!" + flag + r"\s*&&\s*cdx_wg_rx_raw\(", rx), "raw forward"
    assert len(re.findall(r"\bcdx_wg_rx_raw\(", rx)) == 1, "raw forward asked once"
    to_stack = re.search(r"if\s*\(\s*" + flag + r"\s*\)\s*\{\s*netif_receive_skb\(skb\);", rx)
    assert to_stack, "port receive"
    assert asked.start() < rx.index("cdx_wg_rx_raw(") < to_stack.start()
    # Before the checks that hand it to WireGuard, which is called nowhere
    # else.
    assert to_stack.start() < rx.index("cdx_wg_rx_check(skb)") < rx.index("o->receive(")
    assert len(re.findall(r"\bo->receive\(", rx)) == 1
