"""nf_tables' answer for a local stream, as patch 148's walk gives it: the
outer packets an offload sends in the router's place (A472), walked at output
and postrouting, and those it takes in in the router's place -- a WireGuard
peer's, a tunnel remote's -- walked at prerouting and input (A498), over
rulesets laid out the way nf_tables lays them out.

The walk is the kernel tree's own nf_tables_port_probe.c, compiled whole but
for what these cases do not reach -- sets and maps, objects, NAT statements,
byteorder (port_probe_byteorder.py's), range, the device stacks and the
forwarded stream's own passes -- which the harness stands in for, refusing.
The expressions' private data, the rule blob, the register stores and the
uapi come from the kernel tree; the tables, chains and hooks are restated with
the fields the walk reads.
"""

import os
from pathlib import Path
import re

from ask_orch.process import run_process
from _kernel_source import kernel_source

# Not reached by a local stream, or modelled by tests of their own
# (port_probe_byteorder.py): the harness defines these, each refusing.
STUBBED = (
    "nft_probe_range", "nft_probe_byteorder_apply", "nft_probe_byteorder",
    "nft_probe_set_dynamic", "nft_probe_elem_breaks", "nft_probe_verdict_eq",
    "nft_probe_push", "nft_probe_elem", "nft_probe_vmap", "nft_probe_lookup",
    "nft_probe_obj_type", "nft_probe_objref", "nft_probe_range_known",
    "nft_probe_nat", "nft_probe_on_dev", "nft_probe_bridged",
    "nft_probe_lower_walk", "nft_probe_followed", "nft_probe_below",
    "nft_probe_bridge_chains", "nft_probe_packet", "nft_probe_stream",
)


def _block(text, head):
    """A declaration from its head through the first line that closes it at
    the left margin."""
    start = text.index(head)
    end = text.index("\n}", start)
    end = text.index("\n", end + 2)
    return text[start:end + 1]


def _inline(header, name):
    match = re.search(r"^static inline [^\n]*\b" + re.escape(name) + r"\(", header, re.M)
    assert match, name
    return header[match.start():header.index("\n}\n", match.start()) + 3]


def _without(source, name):
    """The source with function `name`'s definition taken out."""
    match = re.search(r"^static [^;{]*?\b" + re.escape(name) + r"\([^;{]*?\)\s*\{",
                      source, re.M | re.S)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[:match.start()] + source[end:]


def test_the_walk_judges_a_local_stream(tmp_path):
    kernel = kernel_source()
    tables = (kernel / "include/net/netfilter/nf_tables.h").read_text()
    core = (kernel / "include/net/netfilter/nf_tables_core.h").read_text()
    meta = (kernel / "include/net/netfilter/nft_meta.h").read_text()
    api = (kernel / "include/net/netfilter/nf_port_probe.h").read_text()
    probe = (kernel / "net/netfilter/nf_tables_port_probe.c").read_text()

    # The tree's own uapi: its keys and operations are the ones the walk
    # names, which the build host's headers may predate.
    (tmp_path / "nft_local_probe_uapi.h").write_text(
        (kernel / "include/uapi/linux/netfilter/nf_tables.h").read_text())
    decls = probe.index("/* Rule evaluations and set elements looked at by one probe. */")
    funcs = probe.index("static enum nft_probe_res nft_probe_stop(")
    (tmp_path / "nft_local_probe_types.inc").write_text(
        _block(tables, "struct nft_verdict {") + "\n"
        + _block(tables, "struct nft_data {") + "\n"
        + re.search(r"^#define NFT_REG32_NUM\b.*\n", tables, re.M).group()
        + _block(tables, "struct nft_expr {") + "\n"
        + _inline(tables, "nft_expr_priv")
        + _inline(tables, "nft_expr_next")
        + _inline(tables, "nft_reg_store8")
        + _inline(tables, "nft_reg_store16")
        + _block(tables, "struct nft_rule_dp {") + "\n"
        + _inline(tables, "nft_rule_next")
        + _block(tables, "struct nft_rule_blob {") + "\n"
        + _block(tables, "enum nft_chain_types {") + "\n"
        + "".join(_block(core, "struct " + name + " {") + "\n" for name in (
            "nft_bitwise_fast_expr", "nft_cmp_fast_expr", "nft_cmp16_fast_expr",
            "nft_immediate_expr", "nft_ct", "nft_payload", "nft_cmp_expr", "nft_bitwise"))
        + _block(meta, "struct nft_meta {") + "\n"
        + _block(api, "struct nft_probe_conntrack {") + "\n"
        + _block(api, "struct nft_port_probe {") + "\n"
        + probe[decls:funcs])
    body = probe[funcs:]
    for name in STUBBED:
        body = _without(body, name)
    body = re.sub(r"^struct nft_probe_walk \{.*?^\};\n", "", body, flags=re.M | re.S)
    (tmp_path / "nft_local_probe_production.inc").write_text(body)

    binary = tmp_path / "nft_local_probe"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-Wno-sign-compare", "-Wno-missing-field-initializers",
        "-fno-strict-aliasing", "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
        "-I", str(tmp_path), str(Path(__file__).with_name("nft_local_probe.c")),
        "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=60, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "local streams judged" in result.stdout
    assert "input ones at prerouting and input" in result.stdout

    # A local stream reaches the stubs through these alone, and never the
    # forwarded stream's passes: the local walk is its own.
    assert re.search(r"if \(probe->local\)\s*nft_probe_local\(ctx\);\s*else\s*"
                     r"nft_probe_stream\(ctx\);", probe)
