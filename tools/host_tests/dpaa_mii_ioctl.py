"""DPAA MII ioctl dispatch, compiled from the production driver."""

import os
import re
from pathlib import Path

import pytest

from ask_orch.process import run_process
from _kernel_source import kernel_source


SDK = Path("drivers/net/ethernet/freescale/sdk_dpaa")


def function(source, name):
    match = re.search(
        rf"^int {name}\([^;]*?\)\s*\{{",
        source,
        re.M,
    )
    assert match, name

    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1

    return source[match.start():end] + "\n"


def run_model(tmp_path, source, defines):
    (tmp_path / "dpaa_mii_ioctl_production.inc").write_text(
        function(source, "dpa_ioctl")
    )

    binary = tmp_path / "dpaa_mii_ioctl"

    run_process([
        os.environ.get("HOSTCC", "cc"),
        "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie",
        "-I", str(tmp_path),
        *(f"-D{name}" for name in defines),
        str(Path(__file__).with_suffix(".c")),
        "-o", str(binary),
    ], check=True)

    return run_process(
        [str(binary)],
        text=True,
        capture_output=True,
        timeout=30,
        env={
            **os.environ,
            "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
            "UBSAN_OPTIONS": "halt_on_error=1",
        },
    )


@pytest.mark.parametrize(
    "defines",
    [
        (),
        ("CONFIG_FSL_DPAA_TS",),
        ("CONFIG_FSL_DPAA_1588",),
        ("CONFIG_FSL_DPAA_TS", "CONFIG_FSL_DPAA_1588"),
    ],
    ids=["no-ptp", "ts", "1588", "ts-and-1588"],
)
def test_mii_ioctl_dispatch(tmp_path, defines):
    source = (
        kernel_source() / SDK / "dpaa_eth_common.c"
    ).read_text()

    result = run_model(tmp_path, source, defines)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "DPAA MII ioctl: PASS" in result.stdout
