"""A port record stands for its device, whatever the device is called now: the
lookups devman.c resolves a port by, compiled over stubbed devices."""

from ask_orch.process import run_process

import os
from pathlib import Path
import shutil

from _host_policer import ROOT, function


def test_renamed_port_keeps_its_record(tmp_path):
    compiler = os.environ.get("CC", "cc")
    assert shutil.which(compiler), f"C compiler required: {compiler}"
    source = (ROOT / "cdx/devman.c").read_text()
    (tmp_path / "devman_identity.inc").write_text(
        "".join(function(source, name) for name in [
            "dpa_get_eth_iface_by_netdev", "dpa_iface_dev_rcu", "dpa_netdev_has_address",
            "dpa_get_iface_info_by_ipaddress"]))
    binary = tmp_path / "devman_identity"
    run_process([
        compiler, "-std=gnu11", "-g", "-O1", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("devman_identity.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
    assert result.returncode == 0, result.stdout + result.stderr
    assert "devman identity: passed" in result.stdout
