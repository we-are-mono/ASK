"""Compile the ingress-police offload over the policer layer it programs, against
a stub FMan, and exercise it."""

from ask_orch.process import run_process

import os
import re
import shutil
from pathlib import Path

import pytest

from _host_policer import ROOT, after_includes, function, policer_layer
from _kernel_source import kernel_source


# The walk through the verbs, then the cases that stand apart from it: each a
# failure of the hardware, run in a process of its own so that one assertion
# failing does not hide the next case.
CASES = ["verbs", "renamed", "block_reference", "nft_bind", "matchall_deferred",
         "matchall_destroy_deferred",
         "matchall_refused_destroy", "flower_destroy_deferred", "pool",
         "counters_unread", "channel_shut", "locking"]


@pytest.fixture(scope="module")
def binary(tmp_path_factory):
    compiler = os.environ.get("CC", "cc")
    assert shutil.which(compiler), f"C compiler required: {compiler}"
    tmp_path = tmp_path_factory.mktemp("police")
    policer_layer(tmp_path)
    # The kernel's block-callback helpers, which bind the filter callback and
    # free it with the release it was given.
    kernel = kernel_source()
    offload = (kernel / "net/core/flow_offload.c").read_text()
    header = (kernel / "include/net/flow_offload.h").read_text()
    (tmp_path / "police_flow_block.inc").write_text(
        function(header, "flow_block_cb_add") + function(header, "flow_block_cb_remove")
        + "".join(function(offload, name) for name in [
            "flow_block_cb_alloc", "flow_block_cb_free", "flow_block_cb_lookup",
            "flow_block_cb_is_busy"]))
    htb = (ROOT / "cdx/cdx_htb.c").read_text()
    (tmp_path / "police_block.inc").write_text(
        function(htb, "cdx_tc_block_release") + function(htb, "cdx_tc_block_setup"))
    (tmp_path / "police_production.inc").write_text(
        # What cdx_police_reaches() answers in, as the header defines it.
        "\n".join(re.findall(r"^#define CDX_POLICE_\w+\s.*$",
                             (ROOT / "cdx/cdx_police.h").read_text(), re.M)) + "\n"
        + after_includes((ROOT / "cdx/cdx_police.c").read_text()))
    binary = tmp_path / "police"
    run_process([
        compiler, "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-parameter", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path), "-I", str(ROOT / "cdx"),
        "-I", str(Path(__file__).parent),
        str(Path(__file__).with_name("police.c")), "-o", str(binary),
    ], check=True)
    return binary


@pytest.mark.parametrize("case", CASES)
def test_offload(binary, case):
    result = run_process([str(binary), case], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"police {case}: passed" in result.stdout
