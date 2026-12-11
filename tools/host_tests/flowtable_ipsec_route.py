"""Compile the kernel route builder at the bridge/IPsec boundary, and the
forward-path walk under it."""

from ask_orch.process import run_process
import os
from pathlib import Path
import re

from _host_flowtable import function as definition
from _host_qos_lifecycle import (function)
from _kernel_source import (kernel_source)


def _run(tmp_path, harness, includes, flags=()):
    for include, production in includes.items():
        (tmp_path / include).write_text(production)
    binary = tmp_path / Path(harness).stem
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", *flags, "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name(harness)), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def _source(path=None):
    """A kernel file; by default the route builder's, which 6.18 moved out of
    nft_flow_offload.c into nf_flow_table_path.c."""
    if path is None:
        path = "net/netfilter/nf_flow_table_path.c"
        if not (kernel_source() / path).exists():
            path = "net/netfilter/nft_flow_offload.c"
    return (kernel_source() / path).read_text()


def test_flowtable_ipsec_route(tmp_path):
    source = _source()
    route = function(source, "nft_flow_route")
    # 6.12's builder walks a route for a table without neighbour output only
    # when neither direction is transformed; 6.18's walks each NEIGH
    # direction on its own, for every table.
    both = re.search(r"xmit_type\s*== FLOW_OFFLOAD_XMIT_NEIGH &&\s*"
                     r"route->tuple\[!dir\]\.xmit_type\s*== FLOW_OFFLOAD_XMIT_NEIGH\)", route)
    _run(tmp_path, "flowtable_ipsec_route.c", {
        "route_walks.inc": "#define WALKS_NEED_BOTH_NEIGH\n" if both else "",
        "route_production.inc":
            source[source.index("static enum flow_offload_xmit_type nft_xmit_type"):
                   source.index("static bool nft_is_valid_ether_device")]
            + route})


def test_flowtable_forward_path_unresolved_hops(tmp_path):
    """A flow's first packet can meet a hop of its path not resolved yet: the
    client's neighbour on a VLAN or bridge just created again, a tunnel's
    outer next hop or outer route after the WAN link flapped, the client's FDB
    entry after it aged out. A table with neighbour output then caches no flow
    -- one cached on the logical device would never be walked again -- and
    asks for the neighbour where there is one to ask; a tunnel hop defers for
    every table, and so does a ppp unit with no session up, as pppd dialling
    on demand keeps the unit while the session is down. Ports, tables without
    neighbour output, a PPPoE session that is up, a multilink bundle and a
    bridge port that is not forwarding keep their behaviour. A walk that
    reaches a port the table does not list falls back, and records the port
    when the fallback names a device above it, so that the port joining the
    table can retire the flow. A direction leaving by a 4o6 tunnel carries the
    flow label Linux gives its packets: the configured one, or one made from
    the flow's hash as ip6_make_flowlabel() makes it (A373)."""
    source = _source()
    dev = _source("net/core/dev.c")
    api = _source("net/netfilter/nf_tables_api.c")
    ipv6 = _source("include/net/ipv6.h")
    route = function(source, "nft_flow_route")
    walk = source[source.index("static enum flow_offload_xmit_type nft_xmit_type"):
                  source.index(route[:-1]) + len(route)]
    _run(tmp_path, "flowtable_forward_path.c", {
        # The namespace's labelling modes, and the label the line's IPv6
        # output makes from a packet's hash: the first definition, the one
        # built with IPv6.
        "forward_path_flowlabel.inc":
            "".join(re.findall(r"^#define IP6_AUTO_FLOW_LABEL_[A-Z]+\s+\d+\n", ipv6, re.M))
            + definition(ipv6, "ip6_make_flowlabel"),
        # How the line's software path sends a NEIGH direction: 6.12 hands
        # it to neigh_xmit() on the routed destination's device, 6.18 to
        # dev_queue_xmit() on the device the route names in out.ifindex. Read
        # from the code alone: 6.18's comments name neigh_xmit() too.
        "forward_path_xmit.inc":
            "#define NEIGH_XMIT_BY_DST\n"
            if "neigh_xmit(" in _code(_source("net/netfilter/nf_flow_table_ip.c")) else "",
        "forward_path_devices.inc":
            function(dev, "dev_fwd_path") + function(dev, "dev_fill_forward_path")
            + function(_source("net/8021q/vlan_dev.c"), "vlan_dev_fill_forward_path")
            + function(_source("net/bridge/br_device.c"), "br_fill_forward_path")
            + function(_source("net/ipv6/sit.c"), "ipip6_fill_forward_path")
            + function(_source("net/ipv6/ip6_tunnel.c"), "ip6_tnl_fill_forward_path")
            + function(_source("drivers/net/ppp/ppp_generic.c"), "ppp_fill_forward_path")
            + function(_source("drivers/net/ppp/pppoe.c"), "pppoe_fill_forward_path"),
        # From nft_xmit_type to the end of nft_flow_route, and the lookup of a
        # hook's registration for a device where a hook holds one per device
        # its name matches (6.16).
        "forward_path_production.inc":
            (function(api, "nft_hook_find_ops_rcu") if "nft_hook_find_ops_rcu(" in api else "")
            + walk,
    # The hooks compare an int count with ARRAY_SIZE(), as the kernel, which
    # builds without this warning, lets them.
    }, flags=("-Wno-sign-compare",))


def _code(source):
    """C source without its comments, which name the fields too."""
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)


def test_pppoe_session_fields_marked():
    """The walk reaches a PPPoE channel under RCU through the unit it is
    attached to, and the channel transmits under ppp_generic's channel
    lock, neither under the socket's. Both read the session's device while
    the PADT work and release clear it before they unregister the channel,
    and its id, which the relay path reads on another socket that connect
    hashes and marks connected before it writes the id. Each reads both
    once, through READ_ONCE(), and so does the device flush's scan the
    device, holding the hash lock but not the socket's; every write of
    either goes through WRITE_ONCE(). The state is left alone: sk_state is
    volatile, which KCSAN already treats as marked."""
    pppoe = _code(_source("drivers/net/ppp/pppoe.c"))
    for name in ("pppoe_fill_forward_path", "__pppoe_xmit"):
        body = function(pppoe, name)
        for field in ("po->pppoe_dev", "po->num"):
            assert body.count(f"READ_ONCE({field})") == 1, f"{name} reads {field} without READ_ONCE()"
            assert len(re.findall(rf"\b{re.escape(field)}\b", body)) == 1, \
                f"{name} reads {field} more than once"
    assert "READ_ONCE(po->pppoe_dev) != dev" in function(pppoe, "pppoe_flush_dev")
    assert not re.findall(r"->pppoe_dev\s*=(?!=)", pppoe), "a plain write of pppoe_dev"
    # The flush, the PADT work, release, and connect's reset, bind and error
    # path.
    assert pppoe.count("WRITE_ONCE(po->pppoe_dev, ") == 6
    assert not re.findall(r"->num\s*=(?!=)", pppoe), "a plain write of num"
    # Connect's reset and its store of the new id.
    assert pppoe.count("WRITE_ONCE(po->num, ") == 2
