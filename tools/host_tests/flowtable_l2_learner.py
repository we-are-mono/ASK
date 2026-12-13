"""Run the bridged unicast learner from its source, over a stub bridge.

cdx/ask_flowtable_l2.c is compiled whole, after its includes, so whatever the
learner gains -- a list, a lock, a helper -- is in the build without a list
here having to learn its name. The cases are about what a LAN station can make
it do with addresses it chooses: what one FDB event costs in the atomic path
however many pairs name its station, where addresses chosen offline against the
unkeyed hashes land under the per-boot seed, how much of the table one ingress
port may take, and which pairs the worker retires for an event."""

import os
import re
from pathlib import Path

from _host_flowtable import ROOT
from _host_policer import after_includes
from _host_pppoe_hm import declaration
from _kernel_source import kernel_source
from ask_orch.process import run_process


def test_l2_learner(tmp_path):
    internal = (ROOT / "cdx/ask_flowtable_internal.h").read_text()
    backend = (ROOT / "cdx/cdx_flowtable_backend.h").read_text()
    hashes = (kernel_source() / "include/linux/jhash.h").read_text()
    (tmp_path / "l2_types.inc").write_text(
        # The rule a pair is installed by and what it reads back, and the
        # binding its ports are found bound by, as the adapter declares them.
        re.search(r"^#define CDX_FT_VLAN_MAX\b.*\n", backend, re.M).group()
        + declaration(backend, "cdx_ft_vlan") + declaration(backend, "cdx_ft_counters")
        + declaration(backend, "cdx_ft_l2_rule") + declaration(internal, "cdx_ft_binding")
        # The other bridge hooks, the tc sample's bits and the retirement
        # batch, as defined.
        + "".join(re.findall(r"^#define (?:FT_BRIDGE_HOOK_\w+|FT_TC_(?:NF_)?(?:TX|RX\w*)|FT_RETIRE_BATCH)\s.*\n",
                             internal, re.M)))
    # jhash, as the line's kernel has it.
    (tmp_path / "l2_jhash.inc").write_text(
        hashes[hashes.index("#define __jhash_mix"):hashes.index("/* jhash2 -")])
    (tmp_path / "l2.inc").write_text(after_includes((ROOT / "cdx/ask_flowtable_l2.c").read_text()))
    binary = tmp_path / "l2_learner"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("flowtable_l2_learner.c")),
        "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=60, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
