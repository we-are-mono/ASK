"""Exercise the production flowtable decoder and directional lifecycle on the host.

Only kernel infrastructure and the firmware boundary are simulated. Rule parsing,
replace/remove, counter deltas, and invalidation are compiled from CDX itself.
"""

from ask_orch.process import run_process

from _host_flowtable import (ROOT, flowtable_source, function)
from _kernel_source import (kernel_source)
import os
from pathlib import Path
import re


def test_decoder_and_lifecycle(tmp_path):
    source = flowtable_source()
    kernel = kernel_source()
    hashes = (kernel / "include/linux/jhash.h").read_text()
    (tmp_path / "flowtable_hash.inc").write_text(
        # From __jhash_mix, not __jhash_final: jhash2 needs both macros.
        hashes[hashes.index("#define __jhash_mix"):hashes.index("/* jhash -")]
        + function(hashes, "jhash2")
        + function(hashes, "__jhash_nwords") + function(hashes, "jhash_3words"))
    hardware = (ROOT / "cdx/cdx_flowtable_backend.h").read_text()
    xlat_api = (ROOT / "cdx/ask_xlat.h").read_text()
    (tmp_path / "flowtable_types.inc").write_text(
        # From the encapsulation bound, not the rule: the rule embeds the tag
        # type and its depth, so slicing past them leaves an incomplete struct.
        hardware[hardware.index("#define CDX_FT_VLAN_MAX"):hardware.index("/* Process-context transactions")]
        + source[source.index("struct cdx_ft_binding {"):
                 source.index("\n", source.index("#define CDX_FT_HASH_BITS")) + 1]
        # The translation client's interface, as a translator compiles it.
        + xlat_api[xlat_api.index("#define ASK_XLAT_TOS_COPY"):xlat_api.index("/* The one client:")]
        # The framing a VLAN device's record is published with, as the
        # adapter defines it: the cases below assert the published values.
        + "\n".join(re.findall(r"^#define FT_(?:VLAN|PPP)_[RT]X_OVERHEAD\s.*$", source, re.M)) + "\n"
        # What the tc sample says of a device, as the adapter reads it.
        + "\n".join(re.findall(r"^#define FT_TC_(?:NF_)?(?:TX|RX\w*)\s.*$", source, re.M)) + "\n"
        # The retirement bounds, as defined: the cases below count batches
        # and barriers by them.
        + re.search(r"^#define FT_RETIRE_BATCH\s.*$", source, re.M).group() + "\n"
        + re.search(r"^#define FT_RETIRE_VISIT_BATCH\s.*$", source, re.M).group() + "\n"
        + re.search(r"^#define FT_SETTLE_BOUND\s.*$", source, re.M).group() + "\n"
        # The counter pass's batch and the state it keeps, as defined.
        + re.search(r"^#define FT_STATS_BATCH\s.*$", source, re.M).group() + "\n"
        + re.search(r"^static unsigned int ft_stats_ms\b.*$", source, re.M).group() + "\n"
        + re.search(r"^#define FT_STATS_XLAT_MS\s.*$", source, re.M).group() + "\n"
        + re.search(r"^u32 ft_stats_pass;$", source, re.M).group() + "\n"
        # What the bridge-port walk keeps between its callbacks.
        + re.search(r"^struct ft_bridge_port_walk \{.*?^\};\n", source, re.M | re.S).group()
        # One tuple a policy's selector is asked about.
        + re.search(r"^struct ft_policy_tuple \{.*?^\};\n", source, re.M | re.S).group()
    )
    names = ["ft_fault", "ft_devices_hold", "ft_devices_put", "ft_rule_names", "ft_rule_devices", "ft_crossed_hold", "ft_crossed_hold_all",
             "ft_crossed_put_all",
             "ft_find", "ft_retire_kick", "ft_retire_marked", "ft_handle_invalidate", "ft_owner_invalidate",
             "ft_owner_attach", "ft_nf_owner_hold", "ft_owner_release", "ft_owner_is_handle", "ft_neigh_invalidate", "ft_neigh_matches",
             "ft_neigh_table", "ft_neigh_check", "ft_neigh_moved", "ft_neigh_resolve", "ft_nexthop_usable",
             "ft_route_next_hop", "ft_next_hop", "ft_dst_current", "ft_routes_valid", "ft_offer_routes_current", "ft_offer_current", "ft_policy_selects",
             "ft_policy_change_of", "ft_policy_covers", "ft_fdb_key",
             # The device and SA records, ahead of the publication that
             # links an entry to them.
             "ft_dep_hash", "ft_dep_find", "ft_dep_role", "ft_dep_add", "ft_deps_resolve", "ft_dep_invalidate",
             "ft_watch_publish", "ft_neigh_attach", "ft_neigh_detach", "ft_neigh_used",
             # What the route and policy notifiers note, and the worker's
             # match of it.
             "ft_prefix_holds", "ft_prefix_start", "ft_route_find", "ft_route_common", "ft_route_merge",
             "ft_route_changed", "ft_policy_changed", "ft_route_covered", "ft_route_noted",
             "ft_routes_cover", "ft_family_cover", "ft_changes_cover", "ft_changes_apply",
             "ft_route_event", "ft_route6_event", "ft_neigh_event", "ft_retire_all", "ft_retire_family", "ft_retire_tunnels",
             "ft_nh_synced", "ft_fib_event", "ft_nexthop_event",
             "ft_ppp_rx_overhead", "ft_tunnel_under",
             "ft_dev_stats_release",
             "ft_dev_stats_get", "ft_dev_stats_put", "ft_dev_stats_gone",
             "ft_dev_stats_reap", "ft_dev_stats_drop_all", "ft_stats_attach",
             "ft_stats_detach", "ft_stats_binding",
             "ft_l2_overhead", "ft_delta_read", "ft_reported", "ft_delta_report",
             "ft_unlink", "ft_settle", "ft_remove",
             # The records of refusals for tc nothing offers again, ahead of
             # the deferred deletion that forgets one.
             "ft_tc_held_find", "ft_tc_held_note", "ft_tc_held_spend", "ft_tc_held_forget",
             # And of refusals for a full bucket, which it forgets too.
             "ft_full_find", "ft_full_drop", "ft_full_note", "ft_full_held", "ft_full_forget",
             "ft_destroy_defer", "ft_retire_deferred", "ft_deferred_destroys_drop", "ft_retire_batch",
             "ft_owner_retired", "ft_retire_workfn", "ft_settle_workfn", "ft_endpoint", "ft_exact6", "ft_qos_class_valid", "ft_qos_class", "ft_qos_remarks", "ft_qos_params_check", "ft_tuple_matches", "ft_nat_edit", "ft_translation",
             "ft_vlan_lower", "ft_bridge_vlan", "ft_bridge_port_one", "ft_bridge_port", "ft_tunnel_dev", "ft_tunnel_hop", "ft_session_current", "ft_path_stack", "ft_same_tags", "ft_vlan_match", "ft_vlan_actions", "ft_port_arriving", "ft_mtu_less", "ft_port_mtu", "ft_rule_stripped", "ft_arriving", "ft_handed_on", "ft_rule_handed_on", "ft_mtu_carried", "ft_detours", "ft_ipv6_dev_mtu", "ft_egress_mtu_current", "ft_mtu_refused", "ft_fast_path", "ft_software_reoffers", "ft_tc_rx_bit", "ft_tc_side", "ft_nf_dev_bits", "ft_nf_index_bits", "ft_nf_side", "ft_rule_tc_soft", "ft_tc_offer_refused", "ft_bridge_egress_filtered", "ft_rule_tunnel", "ft_tunnel_vrf_held", "ft_rx_handled", "ft_tunnel_side_rx_handled", "ft_tunnel_rx_handled", "ft_tunnel_inbound_allowed", "ft_parse", "ft_same_key", "ft_key_hash",
             "ft_key_holder", "ft_entry_alloc", "ft_install", "ft_install_current",
             # What a tc answer letting go of something retires, and what a
             # direction's admission retires after a scan that missed it: a
             # direction whose sibling nothing but a retirement offers again.
             "ft_tc_sibling_sides", "ft_tc_sibling_rx", "ft_tc_sibling_kept",
             "ft_sibling_installed", "ft_tc_held_admitted", "ft_tc_sibling_let_in",
             "ft_tc_loosened",
             "ft_replace", "ft_entry_bounded",
             "ft_stats", "ft_request_owned", "ft_offer_installed", "ft_admission_fault", "ft_rule_callback",
             "ft_invalid_complete", "ft_drained", "ft_can_rearm", "ft_rearm", "ft_rearm_workfn",
             "ft_retire_list", "ft_retire_bound", "ft_release",
             # What an SA's deletion retires, which runs at once, under the
             # watch lock, before its handle can be reused.
             "ft_ipsec_retire_sa"]
    # The translated sessions' admission source, behind the install it
    # shares with Netfilter's and ahead of the module's exit and the
    # restart hook, which reach it: its owner and the table naming its ops,
    # then its queue, path resolution, worker and registration.
    xlat_owner = ["ft_xlat_of", "ft_xlat_owner_valid", "ft_xlat_owner_invalidate", "ft_xlat_expire",
                  "ft_xlat_owner_account", "ft_xlat_owner_used", "ft_xlat_heir", "ft_xlat_put",
                  "ft_xlat_owner_release"]
    xlat = ["ft_xlat_retire", "ft_xlat_tuple_valid", "ft_xlat_flow_valid", "ft_xlat_tuple_clean",
            "ft_xlat_route", "ft_xlat_mtu_refused", "ft_xlat_fold",
            "ask_xlat_offer", "ask_xlat_withdraw", "ft_xlat_port", "ft_xlat_path",
            "ft_xlat_rule", "ft_xlat_admissible", "ft_xlat_keys_free", "ft_xlat_admit",
            "ft_xlat_requeue", "ft_xlat_refuse", "ft_xlat_entry_of", "ft_xlat_retire_queued",
            "ft_xlat_workfn", "ask_xlat_register", "ft_xlat_unqueue",
            "ask_xlat_unregister", "ft_xlat_restarted", "ft_xlat_exit"]
    tail = ["ft_bind_admissible", "ft_passive_callback", "ft_bind_passive",
             "ft_block_setup", "ft_bind", "cdx_ft_setup_tc",
             "ft_any_entry", "ft_invalidate_work", "ft_entry_crosses", "ft_entry_uses", "ft_device_used", "ft_device_role", "ft_device_retire", "ft_through", "ft_port_stopping",
             "ft_port_stopped", "ft_stopped_clean", "ft_stopped_workfn", "ft_netdev_event",
             "ft_out_port", "ft_fdb_event", "ft_stp_stopped", "ft_swdev_event", "ft_egress_changed", "ft_egress_drain", "ft_egress_restarted", "ft_block_drain", "ft_hw_settle", "ft_init_fault", "ft_proc_init", "ask_flowtable_init", "ask_flowtable_exit", "ft_flow_at", "ft_flows_start", "ft_flows_next", "ft_l2_at", "ft_l2_start", "ft_l2_next", "ft_rows_stop",
             "ft_stats_period_ms", "ft_stats_kick", "ft_stats_report", "ft_stats_workfn"]
    # The owner every Netfilter direction's entry takes: its ops over the
    # handle stub, and the table naming them, ahead of everything that sets
    # or compares an entry's owner.
    owner = ["ft_nf_handle", "ft_nf_owner_valid", "ft_nf_owner_invalidate", "ft_nf_owner_account",
             "ft_nf_owner_used", "ft_nf_owner_release"]
    (tmp_path / "flowtable_production.inc").write_text(
        # What a policy change keeps of its policy, past the harness's own
        # selector; and the set the route and policy notifiers note changes
        # in, with its bounds, as declared.
        re.search(r"^struct ft_policy_change \{.*?^\};\n", source, re.M | re.S).group()
        + source[source.index("#define FT_ROUTE_CHANGES"):
                 source.index("/* Whether @addr is in the prefix")]
        # The stopped-port sweep's queue, lock and work item, as declared.
        + source[source.index("struct ft_stopped {"):source.index("static void ft_port_stopped(")]
        # Whether the retirement worker has to walk the table, and the record
        # a deletion that found the transaction held leaves it instead, with
        # the list they wait on, as declared.
        + re.search(r"^static atomic_t ft_retire_scan\b.*$", source, re.M).group() + "\n"
        # The records of refusals for tc nothing offers again, their bound
        # and the scans they are judged by, as declared.
        + source[source.index("#define FT_TC_HELD"):
                 source.index("\n", source.index("static u32 ft_tc_scans;")) + 1]
        # The records of refusals for a full bucket, their hold and bound,
        # as declared.
        + source[source.index("#define FT_FULL_HOLD"):
                 source.index("\n", source.index("static unsigned int ft_fulls;")) + 1]
        # And what the work has taken off that list and not yet looked at.
        + source[source.index("struct ft_deferred_destroy {"):
                 source.index("\n", source.index("static LLIST_HEAD(ft_deferred_destroys);")) + 1]
        # The translated sessions' bounds, types and state, as declared: the
        # core reads whether a client is active and how many directions it has.
        + source[source.index("#define FT_XLAT_RING"):
                 source.index("/* ---------------------------------------------------------------- owner */")]
        + "\n".join(function(source, name) for name in owner)
        + re.search(r"^static const struct ft_owner_ops ft_nf_owner_ops = \{.*?^\};\n",
                    source, re.M | re.S).group()
        + "\n".join(function(source, name) for name in names)
        + "\n".join(function(source, name) for name in xlat_owner)
        + re.search(r"^static const struct ft_owner_ops ft_xlat_owner_ops = \{.*?^\};\n",
                    source, re.M | re.S).group()
        + "\n".join(function(source, name) for name in xlat)
        + "\n".join(function(source, name) for name in tail))
    binary = tmp_path / "flowtable"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_translated_sessions_reach_the_global_paths():
    """The two paths test_decoder_and_lifecycle stubs, read off the source: a
    global invalidation latches with a translation client registered and
    nothing bound, which no binding's release would otherwise cover; and both
    the unload and a load unwinding its own failure retire the translated
    directions themselves, with their worker stopped, after every chain that
    could reach them is gone and before the barrier that proves the hardware
    has let them go."""
    source = flowtable_source()
    invalidate = function(source, "ft_invalidate")
    assert "!READ_ONCE(ft_bound) && !READ_ONCE(ft_xlat_active)" in invalidate, invalidate
    for name in ("ask_flowtable_exit", "ask_flowtable_init"):
        body = function(source, name)
        drain = body.index("ft_xlat_exit();")
        assert body.index("unregister_netdevice_notifier(") < drain, name
        assert body.index("cdx_unregister_ft_egress();") < drain, name
        assert drain < body.index("ft_hw_settle();"), name
    xlat_exit = function(source, "ft_xlat_exit")
    assert xlat_exit.index("cancel_delayed_work_sync(&ft_xlat_work);") < \
        xlat_exit.index("ft_retire_list(&ft_xlat_list)")
    # Unregistration proves the retirement before it returns.
    unregister = function(source, "ask_xlat_unregister")
    assert unregister.index("ft_retire_list(&ft_xlat_list)") < \
        unregister.index("ft_hw_settle();") < unregister.index("ft_xlat_client = NULL;")


def test_hardware_ownership(tmp_path):
    hardware = (ROOT / "cdx/cdx_flowtable_backend.h").read_text()
    source = (ROOT / "cdx/cdx_flowtable_hw.c").read_text()
    # The real port-table size, not a stub one: the backend asserts that the
    # binding bound equals it, and an invented value would assert nothing.
    system = re.search(r"^#define MAX_PHY_PORTS\s+\d+", (ROOT / "cdx/system.h").read_text(), re.M)
    assert system
    (tmp_path / "hardware_types.inc").write_text(
        system.group() + "\n" +
        hardware[hardware.index("#define CDX_FT_VLAN_MAX"):hardware.index("/* Process-context transactions")])
    (tmp_path / "physical_production.inc").write_text(
        function((ROOT / "cdx/devman.c").read_text(), "dpa_get_ifinfo_by_netdev") +
        function((ROOT / "cdx/devman.c").read_text(), "dpa_netdev_is_physical"))
    # The outer header a tunnel egress inserts, and the types the builder is
    # written against -- the real IP headers and the real mode numbers, so a
    # field reordered or a mode renumbered fails here rather than compiling
    # into bytes the legacy owner and this one disagree about.
    common = (ROOT / "cdx/cdx_common.h").read_text()
    tunnel = (ROOT / "cdx/control_tunnel.h").read_text()
    (tmp_path / "tunnel_types.inc").write_text(
        "#define ENDIAN_LITTLE 1\n"
        + re.search(r"^#define IPV6_ADDRESS_LENGTH\s.*$", common, re.M).group() + "\n"
        + "\n".join(re.findall(r"^#define\s+IPPROTOCOL_(?:IPIP|IPV6)\s.*$",
                               (ROOT / "cdx/fe.h").read_text(), re.M)) + "\n"
        + re.search(r"enum TNL_MODE \{[^}]*\};", tunnel, re.S).group() + "\n"
        + "\n".join(re.findall(r"^#define\s+(?:INHERIT_TC|DSCP_COPY)\s.*$",
                               tunnel, re.M)) + "\n"
        + re.search(r"typedef struct\s+IPv4_HDR_STRUCT\b.*?\}\s*\w+\s*;",
                    common, re.S).group() + "\n"
        + re.search(r"typedef struct\s+IPv6_HDR_STRUCT\b.*?\}\s*\w+\s*;",
                    common, re.S).group() + "\n"
        + re.search(r"#define IPV6_SET_VER_TC_FL.*?while \(0\)\n",
                    (ROOT / "cdx/control_ipv6.h").read_text(), re.S).group())
    (tmp_path / "tunnel_production.inc").write_text(
        function((ROOT / "cdx/cdx_hal.h").read_text(), "__WRITE_UNALIGNED_INT")
        + "#define WRITE_UNALIGNED_INT(var, val) __WRITE_UNALIGNED_INT(&(var), (val))\n"
        + function((ROOT / "cdx/control_tunnel.c").read_text(), "tnl_build_header"))
    session = function((ROOT / "cdx/cdx_ehash.c").read_text(), "fill_session_key")
    # The session bytes an entry's key ends with and those the scheme
    # extracts (cdx_pcd_session_key()) are one size.
    size = int(re.search(r"#define CDX_PCD_SESSION_KEY\s+(\d+)",
                         (ROOT / "cdx/cdx_pcd.h").read_text())[1])
    assert f"memset(key, 0, {size});" in session and f"return {size};" in session, session
    (tmp_path / "hardware_production.inc").write_text(
        # The key body is shared with the receive steer, which has no entry
        # to read the family and protocol from; fill_tunnel_key() only
        # unpacks an entry's into it.
        function((ROOT / "cdx/cdx_ehash.c").read_text(), "fill_tunnel_key_proto")
        + function((ROOT / "cdx/cdx_ehash.c").read_text(), "fill_tunnel_key")
        + session
        + source[source.index("struct cdx_ft_hw {"):])
    backend = (ROOT / "cdx/cdx_flowtable_backend.c").read_text()
    (tmp_path / "backend_production.inc").write_text(backend[backend.index("static bool ft_observe"):])
    binary = tmp_path / "flowtable_hw"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_hw.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_neighbour_fallback(tmp_path):
    kernel = kernel_source()
    source = (kernel / "net/netfilter/nf_flow_table_ip.c").read_text()
    offload = (kernel / "net/netfilter/nf_flow_table_offload.c").read_text()
    (tmp_path / "neigh_fallback_production.inc").write_text(
        function(source, "nf_flow_dst_check")
        # The predicate the accessor is built on, not a detail of it: which
        # transmit types keep a destination in that union is the whole
        # question this test asks, so it is compiled rather than stubbed.
        + function(offload, "nf_flow_offload_has_dst")
        + function(offload, "nf_flow_offload_dst"))
    binary = tmp_path / "flowtable_neigh"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_neigh.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_stats_poll(tmp_path):
    kernel = kernel_source()
    offload = (kernel / "net/netfilter/nf_flow_table_offload.c").read_text()
    header = (kernel / "include/net/netfilter/nf_flow_table.h").read_text()
    core = (kernel / "net/netfilter/nf_flow_table_core.c").read_text()
    stats = function(offload, "nf_flow_offload_stats")
    # What applies a driver's report, which the gate tries before asking; a
    # tree that applies it in the gate itself has no helper for it.
    refresh = (function(offload, "nf_flow_offload_refresh")
               if "nf_flow_offload_refresh(" in offload else "")
    handle = re.search(r"^struct nf_flow_offload_handle \{.*?^\};\n", core, re.M | re.S).group()
    (tmp_path / "stats_poll_production.inc").write_text(
        handle + function(core, "nf_flow_offload_handle_counting")
        + function(core, "nf_flow_offload_handle_used")
        + function(core, "nf_flow_offload_handle_reported")
        + function(header, "nf_flow_timeout_delta") + refresh + stats)
    binary = tmp_path / "flowtable_stats_poll"
    run_process([
        # Upstream compares the signed timeout delta with the unsigned
        # timeout, which the kernel's flags never warn about and -Wextra does.
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Wno-sign-compare",
        "-Werror", "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_stats_poll.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_teardown_stats(tmp_path):
    """The flow's hardware handle, compiled from the kernel, holds its
    conntrack and folds what a driver reports through it, in 64 bits and as
    the table counted at its last command about the flow, after the flow is
    gone; a reply counted, by a read or as a last delta, marks the conntrack
    replied; the delete work folds nothing from its reply, every command names
    its direction, and an unbind sweeps none of the device's flows."""
    kernel = kernel_source()
    flowtable = (kernel / "net/netfilter/nf_flow_table_core.c").read_text()
    offload = (kernel / "net/netfilter/nf_flow_table_offload.c").read_text()
    header = (kernel / "include/net/flow_offload.h").read_text()
    table = (kernel / "include/net/netfilter/nf_flow_table.h").read_text()
    acct = (kernel / "include/net/netfilter/nf_conntrack_acct.h").read_text()
    core = (kernel / "net/netfilter/nf_conntrack_core.c").read_text()

    def declaration(source, start):
        return re.search(r"^" + re.escape(start) + r".*?^\};\n", source, re.M | re.S).group()

    (tmp_path / "teardown_stats_types.inc").write_text(
        declaration(table, "enum flow_offload_xmit_type {")
        + declaration(table, "enum nf_flow_flags {")
        + declaration(header, "enum flow_cls_command {")
        + declaration(header, "struct flow_stats {")
        + declaration(header, "struct flow_cls_common_offload {")
        + declaration(header, "struct flow_cls_offload {")
        # The accounting entry point as declared: its parameter types decide
        # how much of a delta survives the call.
        + re.search(r"^void nf_ct_acct_add\(.*?\);\n", acct, re.M | re.S).group())
    (tmp_path / "teardown_stats_production.inc").write_text(
        function(core, "nf_ct_acct_add")
        # The handle and everything defined with it, as defined.
        + flowtable[flowtable.index("struct nf_flow_offload_handle {"):
                    flowtable.index("/* A policy change retires every flow")]
        + function(offload, "nf_flow_offload_ingress")
        + function(offload, "nf_flow_offload_init")
        + function(offload, "nf_flow_offload_has_dst")
        + function(offload, "nf_flow_offload_dst")
        + function(offload, "nf_flow_offload_dst_cookie")
        # From the per-direction command to the work handler: the replace,
        # delete and statistics work, and whatever they share.
        + offload[offload.index("static int nf_flow_offload_tuple("):
                  offload.index("static void flow_offload_work_handler(")]
        + function(offload, "nf_flow_table_offload_setup"))
    binary = tmp_path / "flowtable_teardown_stats"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Wno-unused-parameter", "-Wno-unused-function",
        "-Werror", "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_teardown_stats.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_teardown_hands_back_the_timeout(tmp_path):
    """A flow's teardown, compiled from the kernel, hands its conntrack back
    once, with its protocol's timeout for the state it is in: whole for a
    flow torn down while it still carried traffic, and less the flowtable's
    own timeout only for one that expired idle. An unanswered UDP conntrack
    handed back live does not expire on the spot. The first teardown
    invalidates the flow's hardware handle while the conntrack still carries
    IPS_OFFLOAD, so no successor can take the conntrack before its predecessor
    is invalid."""
    kernel = kernel_source()
    core = (kernel / "net/netfilter/nf_flow_table_core.c").read_text()
    table = (kernel / "include/net/netfilter/nf_flow_table.h").read_text()
    netns = (kernel / "include/net/netns/conntrack.h").read_text()
    common = (kernel / "include/uapi/linux/netfilter/nf_conntrack_common.h").read_text()
    tcp = (kernel / "include/uapi/linux/netfilter/nf_conntrack_tcp.h").read_text()

    def declaration(source, start):
        return re.search(r"^" + re.escape(start) + r".*?^\};\n", source, re.M | re.S).group()

    (tmp_path / "teardown_ct_types.inc").write_text(
        declaration(common, "enum ip_conntrack_status {")
        + declaration(tcp, "enum tcp_conntrack {")
        + "".join(re.findall(r"^#define IP_CT_TCP_FLAG_\w+\s+0x\w+\n", tcp, re.M))
        + "".join(declaration(netns, start) for start in (
            "struct nf_generic_net {", "struct nf_tcp_net {", "enum udp_conntrack {",
            "struct nf_udp_net {"))
        + declaration(table, "enum nf_flow_flags {"))
    (tmp_path / "teardown_ct_production.inc").write_text(
        function(table, "nf_flow_timeout_delta")
        + function(core, "nf_flow_has_expired")
        + function(core, "flow_offload_fixup_tcp")
        + function(core, "flow_offload_fixup_ct")
        + function(core, "flow_offload_teardown"))
    binary = tmp_path / "flowtable_teardown_ct"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_teardown_ct.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_idle_counts_what_the_other_backends_own():
    """With no adapter registered, CDX asks the backend whether anything the
    adapter installed is still in the hardware. SAs and multicast groups go in
    through backends of their own, and an adapter on its way out retires them
    only after it has unregistered the hook that would otherwise answer; so
    each backend counts what it holds, on the one path that hands an object
    back and the one that consumes it, and the answer includes both: that
    cdx_ft_idle() reads both counts is test_hardware_ownership's, against the
    compiled backend."""
    for path, add, delete, counter in (
            ("cdx/cdx_ipsec_backend.c", "cdx_ipsec_sa_add", "cdx_ipsec_sa_del",
             "cdx_ipsec_sa_owned"),
            ("cdx/dpa_control_mc.c", "cdx_mc_group_add", "cdx_mc_group_del",
             "cdx_mc_groups_owned")):
        source = (ROOT / path).read_text()
        body = function(source, add)
        assert body.count(counter + "++") == 1, add
        # After every way out that installed nothing, before the success.
        assert body.rindex("goto ") < body.index(counter + "++") < \
            body.index("return 0;"), add
        assert function(source, delete).count(counter + "--") == 1, delete


def test_qos_flow_class(tmp_path):
    """The adapter's classifier for the software Tx path finds a frame's
    connection again when a scrub took its conntrack, by the inverse of the
    packet's own tuple, and gives back the reference the lookup took."""
    kernel = kernel_source()
    uapi = (kernel / "include/uapi/linux/netfilter/nf_conntrack_common.h").read_text()
    start = "enum ip_conntrack_info {"
    (tmp_path / "qos_flow_class_types.inc").write_text(
        uapi[uapi.index(start):uapi.index("};", uapi.index(start)) + 3])
    source = flowtable_source()
    (tmp_path / "qos_flow_class_production.inc").write_text(
        function(source, "ft_qos_class") + function(source, "ft_qos_flow_class"))
    binary = tmp_path / "qos_flow_class"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("qos_flow_class.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_software_path_carries_the_conntrack(tmp_path):
    """The software flowtable's forward step, compiled from the kernel, hands
    every frame it forwards its flow's conntrack with a reference of its own,
    and none to a frame it gives back to the stack; a reply it forwards marks
    the conntrack replied, as the stack would have."""
    kernel = kernel_source()
    source = (kernel / "net/netfilter/nf_flow_table_ip.c").read_text()
    uapi = (kernel / "include/uapi/linux/netfilter/nf_conntrack_common.h").read_text()
    (tmp_path / "flowtable_ct_types.inc").write_text("".join(
        uapi[uapi.index(start):uapi.index("};", uapi.index(start)) + 3]
        for start in ("enum ip_conntrack_info {", "enum ip_conntrack_status {")))
    # A line with a closing state (6.14) hands a closing flow back before a
    # frame bypasses it.
    header = (kernel / "include/net/netfilter/nf_flow_table.h").read_text()
    bypass = bool(re.search(r"\bNF_FLOW_CLOSING,", header))
    assert bypass == ("static void nf_flow_bypass(" in source), "closing state without its hand-back"
    (tmp_path / "flowtable_ct_production.inc").write_text(
        function(source, "nf_flow_ct_set")
        + ("#define HAVE_FLOW_BYPASS\n" + function(source, "nf_flow_bypass") if bypass else "")
        + function(source, "nf_flow_pppoe_peer_valid")
        + function(source, "nf_flow_offload_forward")
        + function(source, "nf_flow_offload_ipv6_forward"))
    binary = tmp_path / "flowtable_ct"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_ct.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
