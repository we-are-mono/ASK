"""A189: run the actual routed worker through refresh, faults and teardown."""

from ask_orch.process import run_process
import os
from pathlib import Path
import re

from _host_pppoe_hm import (declaration)
from _host_flowtable import (flowtable_source)
from _host_mroute_learner import (mr_structs)
from _host_qos_lifecycle import (function)

ROOT = Path(__file__).resolve().parents[2]


def test_mroute_refresh(tmp_path):
    source = flowtable_source()
    header = (ROOT / "cdx/cdx_mcast_backend.h").read_text()
    # The bounds the cases count against -- the restarts a run may take, the
    # groups a family may follow and the events a run applies -- as the
    # worker defines them.
    bounds = "".join(re.search(rf"^#define {name}\b.*\n", source, re.M).group(0)
                     for name in ("FT_MR_MAX_RESTARTS", "FT_MR_MAX_GROUPS",
                                  "FT_MR_QUEUE_BUDGET"))
    (tmp_path / "mroute_backend.inc").write_text(
        bounds
        + declaration(header, "cdx_mc_listener")
        + declaration(header, "cdx_mc_group_spec"))
    start = source.index("enum ft_mr_state {")
    structs = mr_structs(source)
    # What a group routed through a bridge publishes, as the adapter
    # declares it.
    route = source[source.index("struct ft_mc_route {"):
                   source.index("struct ft_mc_tap {")]
    (tmp_path / "mroute_types.inc").write_text(
        route + source[start:source.index("};", start) + 3] + structs)
    # The confirmation table and the ruleset it is armed for, as declared:
    # the watch and the poll's pace in the private header, the table and its
    # state with the probes.
    (tmp_path / "mroute_confirm_types.inc").write_text(
        source[source.index("struct ft_mr_watch {"):source.index("/* ask_flowtable_core.c */")]
        + source[source.index("#define FT_MR_WATCH_BUCKETS"):
                 source.index("/* The ruleset in force, as the packet path reads it.")])
    (tmp_path / "mroute_refresh.inc").write_text("\n".join(
        function(source, name) for name in [
            # What Linux itself forwarded: the table the hook fills, the
            # ruleset it is good for, and the admission they decide.
            "ft_mr_kick",
            "ft_mr_ruleset_read", "ft_mr_ruleset_applying", "ft_mr_ruleset_current",
            "ft_mr_watch_bucket",
            "ft_mr_watch_complete", "ft_mr_confirm_seen", "ft_mr_ruleset_sync",
            "ft_mr_ruleset_wait", "ft_mr_watch_arm", "ft_mr_watch_drop",
            "ft_mr_xt_dependent", "ft_mr_ports_matter", "ft_mr_admit",
            "ft_mr_ruleset_fn",
            "ft_mr_refusal", "ft_mr_state_text", "ft_mr_plan_same",
            "ft_mr_plan_put", "ft_mr_offload_flag", "ft_mr_route_baseline",
            "ft_mr_counters", "ft_mr_route_retire",
            "ft_mr_release_copies", "ft_mr_release_set", "ft_mr_group_free",
            "ft_mr_unlink", "ft_mr_capped_room",
            "ft_mr_dirty_family",
            "ft_mr_device_gone", "ft_mr_may_list", "ft_mr_egress_mark",
            "ft_mr_egress_drain", "ft_mr_key_taken", "ft_mr_queue_behind",
            "ft_mr_publish", "ft_mr_record", "ft_mr_work_fn", "ft_mr_stats_fn",
            "ft_mr_exit",
        ]))
    binary = tmp_path / "refresh"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("mroute_refresh.c")),
        "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
