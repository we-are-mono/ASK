"""The SDK drivers' device-tree lookups and bindings, compiled from the
kernel.

Each lookup that returns a node, a device or a clock hands the caller a
reference, as does each bind of an FMan or a port, and each frame queue a
driver creates is a reference QMan's FQ table holds on its struct. The DPAA
timestamp query runs on every unprivileged `ethtool -T`, and the probes and
FMan readers on every probe: each has to give back what it took, on every
path, and use nothing after giving it back.
"""

from ask_orch.process import run_process

import os
from pathlib import Path
import re

from _host_policer import after_includes
from _kernel_source import kernel_source

FREESCALE = Path("drivers/net/ethernet/freescale")


def function(source, name, returns=""):
    """One definition; `returns' stands in for a return type written on the
    lines above the name, as NXP's declarations sometimes are."""
    head = r"^" if returns else r"^(?:static )?\w[^\n]*\b"
    # The SDK's wrapper puts a space before the parameter list.
    match = re.search(head + name + r"\s*\([^;]*?\)\s*\{", source, re.M)
    assert match, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return returns + source[match.start():end] + "\n"


def compile_and_run(tmp_path, name, production, banner):
    (tmp_path / f"{name}.inc").write_text(production)
    binary = tmp_path / name
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra",
        "-Werror", "-Wno-sign-compare", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name(f"{name}.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert banner in result.stdout


def test_dpaa_lookups_put_their_references(tmp_path):
    """dpaa_get_ts_info() and dpa_mac_probe() put the nodes and the device
    they look up, and dpa_mac_probe() reads the MAC node's timer while it
    still holds the node; dpa_bp_probe() puts every buffer pool node it
    reads, the last one included, whether it succeeds or fails."""
    dpaa = kernel_source() / FREESCALE / "sdk_dpaa"
    ethtool = (dpaa / "dpaa_ethtool.c").read_text()
    common = (dpaa / "dpaa_eth_common.c").read_text()
    base = (dpaa / "dpaa_eth_base.c").read_text()
    compile_and_run(
        tmp_path, "dpaa_of_refs",
        function(ethtool, "dpaa_get_ts_info")
        + function(common, "dpa_mac_probe", returns="struct mac_device *")
        + function(base, "dpa_bp_cmp")
        + function(base, "dpa_bp_probe", returns="struct dpa_bp *"),
        "DPAA OF references")


def test_fman_readers_put_their_references(tmp_path):
    """ReadFmDevTreeNode() puts the clock it reads the rate from, and
    ReadFmPortDevTreeNode() puts the FMan device it finds and refuses a port
    whose FMan node has none."""
    wrapper = kernel_source() / FREESCALE / "sdk_fman/src/wrapper"
    fm = (wrapper / "lnxwrp_fm.c").read_text()
    port = (wrapper / "lnxwrp_fm_port.c").read_text()
    compile_and_run(
        tmp_path, "fman_of_refs",
        function(fm, "HasFmPcdOfNode") + function(fm, "ReadFmDevTreeNode")
        + function(port, "ReadFmPortDevTreeNode"),
        "FMan OF references")


def test_mac_probe_unwinds(tmp_path):
    """mac_probe() gives back on each error exit what it took before it --
    FMan's binding, each port's, the TBI node, the PHY node and a fixed link
    it registered -- and returns an error with no driver data; a probe that
    succeeds leaves driver data, and mac_remove() gives back the rest."""
    mac = (kernel_source() / FREESCALE / "sdk_dpaa/mac.c").read_text()
    supported = re.search(r"^#define MEMAC_SUPPORTED \\\n(?:.*\\\n)*.*\n", mac, re.M)
    table = re.search(r"^static const struct of_device_id mac_match\[\] = \{.*?^\};\n", mac,
                      re.M | re.S)
    assert supported and table
    compile_and_run(
        tmp_path, "mac_probe",
        supported.group() + table.group() + function(mac, "free_macdev")
        + function(mac, "mac_probe") + function(mac, "mac_remove"),
        "MAC probe")


def test_offline_port_destroys_its_queues(tmp_path):
    """oh_port_probe() destroys every frame queue it created -- the ingress
    and egress duples' and the TX queues -- before any of their structs is
    freed, on each error exit; oh_port_remove() destroys them all and unbinds
    the port; and either gives back every node and device reference."""
    dpaa = kernel_source() / FREESCALE / "sdk_dpaa"
    header = (dpaa / "offline_port.h").read_text()
    common = (dpaa / "dpaa_eth_common.h").read_text()
    structs = [re.search(rf"^struct {name} \{{.*?^\}};\n", header, re.M | re.S)
               for name in ("fq_duple", "dpa_oh_config_s")]
    init_port = re.search(r"^#define dpaa_eth_init_port\((?:.*\\\n)*.*\n", common, re.M)
    assert all(structs) and init_port
    (tmp_path / "offline_port_queues_types.inc").write_text(
        "".join(s.group() for s in structs) + init_port.group())
    compile_and_run(tmp_path, "offline_port_queues",
                    after_includes((dpaa / "offline_port.c").read_text()),
                    "offline port queues")


def test_fman_extended_args_put_their_nodes(tmp_path):
    """The FMan's and each port's extended-args readers put the nodes they
    hold on every exit: a property of the wrong length, a dma-aid-mode they
    do not know or a configuration call refusing fails the reader, and
    leaves no reference behind."""
    wrapper = kernel_source() / FREESCALE / "sdk_fman/src/wrapper"
    fm = (wrapper / "lnxwrp_fm.c").read_text()
    port = (wrapper / "lnxwrp_fm_port.c").read_text()
    compile_and_run(
        tmp_path, "fman_adv_args",
        function(fm, "GetFmAdvArgsDevTreeNode") + function(fm, "CheckNConfigFmAdvArgs")
        + function(port, "GetFmPortAdvArgsDevTreeNode")
        + function(port, "CheckNConfigFmPortAdvArgs") + function(port, "CheckNSetFmPortAdvArgs"),
        "FMan extended args")
